package main

// `openctemio-sensor edge …`: the edge mode (internal/edge). The sensor runs
// outside a customer network, works only inside the public scope the
// platform signed and hands sealed pages to a mailbox. It never listens.
//
//	edge pair --code XXXX-XXXX-XXXX-XXXX   pair with the platform (one code)
//	edge run                               the edge daemon
//	edge status                            local counters, no key material
//	edge relay-key                         the relay host's outbox client key
//	edge-relay add                         write the relay's mailbox file
//
// The relay side (a sensor inside the network that carries the sealed
// objects for the platform) is the daemon with SENSOR_EDGE_MAILBOXES set
// (edgeRelayMailboxes).

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/edgesync"
	"github.com/openctemio/sdk-go/pkg/mailbox"
	"github.com/openctemio/sdk-go/pkg/mailbox/outbox"
	"github.com/openctemio/sdk-go/pkg/sensorkit"
	"github.com/openctemio/sdk-go/pkg/sensorkit/health"
	"github.com/openctemio/sdk-go/pkg/tool"

	"github.com/openctemio/sensor/internal/edge"
	"github.com/openctemio/sensor/internal/recon"
	"github.com/openctemio/sensor/internal/toolrun"
)

// edgeDeps are what the edge commands reach outside the process (tests
// replace them).
type edgeDeps struct {
	getenv func(string) string
	setenv func(key, value string) error
	// stdinTTY reports whether standard input is a terminal (a person
	// typing).
	stdinTTY func() bool
	stdin    io.Reader
	// installed reports which recon tools the image has.
	installed func(context.Context) map[string]bool
	// readSecret asks a question at the terminal without showing the answer.
	readSecret func(prompt string) (string, error)
}

var defaultEdgeDeps = edgeDeps{getenv: os.Getenv, setenv: os.Setenv, stdinTTY: stdinIsTerminal, stdin: os.Stdin, installed: installedRecon, readSecret: readTerminalSecret}

func stdinIsTerminal() bool {
	st, err := os.Stdin.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

const edgeUsage = `Usage: openctemio-sensor edge <command> [flags]

Edge mode: this sensor runs outside your network, checks only the public
scope the platform signed, and hands sealed results to a mailbox. It never
listens and sends nothing anywhere but the mailbox.

Commands:
  pair        pair this edge with the platform (one code, one approval)
  run         run the edge (passive discovery, and active checks where the
              scope allows them)
  status      print local counters and the scope expiry
  relay-key   (on the relay host) create the outbox client key and print its
              pin for the edge host's openctem-outbox --client-pin

The relay host's mailbox file: openctemio-sensor edge-relay add.

Environment: SENSOR_EDGE_MAILBOX, SENSOR_EDGE_INBOX, SENSOR_EDGE_STATE_DIR,
SENSOR_EDGE_PAIR_CODE, SENSOR_EDGE_PAIR (docs/EDGE.md).
`

// runEdgeCommand runs `edge …` and returns the exit code: 0 done, 1 failed,
// 2 usage.
func runEdgeCommand(args []string, stdout, stderr io.Writer, d edgeDeps) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		_, _ = fmt.Fprint(stderr, edgeUsage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	switch args[0] {
	case "pair":
		return runEdgePair(args[1:], stdout, stderr, d)
	case "run":
		return runEdgeRun(args[1:], stdout, stderr, d)
	case "status":
		return runEdgeStatus(args[1:], stdout, stderr, d)
	case "relay-key":
		return runEdgeRelayKey(args[1:], stdout, stderr)
	}
	_, _ = fmt.Fprintf(stderr, "Unknown edge command %q\n\n%s", args[0], edgeUsage)
	return 2
}

// edgeFlags are the flags every edge command that opens the mailbox takes.
type edgeFlags struct {
	stateDir, mailbox, inbox *string
}

func addEdgeFlags(fs *flag.FlagSet, d edgeDeps) edgeFlags {
	return edgeFlags{
		stateDir: fs.String("state-dir", firstNonEmpty(d.getenv(edge.EnvStateDir), edge.DefaultStateDir), "Edge state folder: keys and chain, 0700 (or "+edge.EnvStateDir+")"),
		mailbox:  fs.String("mailbox", d.getenv(edge.EnvMailbox), "Mailbox: dir:<folder>, outbox:<folder> or a mailbox file (or "+edge.EnvMailbox+")"),
		inbox:    fs.String("inbox", d.getenv(edge.EnvInbox), "Outbox mode: the folder scope documents arrive in (or "+edge.EnvInbox+")"),
	}
}

func (f edgeFlags) open() (*edgesync.Edge, *edge.Mailbox, error) {
	if err := edge.EnsurePrivateDir(*f.stateDir); err != nil {
		return nil, nil, err
	}
	e, err := edgesync.Open(*f.stateDir, Version, nil)
	if err != nil {
		return nil, nil, err
	}
	mb, err := edge.OpenMailbox(*f.mailbox, *f.inbox, *f.stateDir)
	if err != nil {
		return nil, nil, err
	}
	return e, mb, nil
}

// runEdgePair pairs the edge. The code comes from --code or
// SENSOR_EDGE_PAIR_CODE, or is typed at the prompt. With
// SENSOR_EDGE_PAIR=deny only a code a person typed on this host's terminal
// is accepted (the console's install command cannot start pairing).
func runEdgePair(args []string, stdout, stderr io.Writer, d edgeDeps) int {
	fs := flag.NewFlagSet("edge pair", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ef := addEdgeFlags(fs, d)
	codeFlag := fs.String("code", "", "Pairing code from the console (visible in the process list; prefer "+edge.EnvPairCode+" in the environment)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	mode := strings.ToLower(strings.TrimSpace(d.getenv(edge.EnvPair)))
	if mode != "" && mode != "console" && mode != "deny" {
		_, _ = fmt.Fprintf(stderr, "Error: %s=%q: use console (default) or deny\n", edge.EnvPair, mode)
		return 2
	}
	tty := d.stdinTTY()
	code := *codeFlag
	if code != "" {
		_, _ = fmt.Fprintf(stderr, "Warning: --code puts the pairing code in the command line, which every user of this host sees in the process list. Prefer %s in the environment (docker run --env-file /dev/stdin) or the prompt.\n", edge.EnvPairCode)
	}
	envCode := d.getenv(edge.EnvPairCode)
	switch {
	case mode == "deny" && code == "" && envCode != "":
		_, _ = fmt.Fprintf(stderr, "Error: %s=deny: this host accepts only a code typed here; unset %s and run `edge pair` in a terminal\n", edge.EnvPair, edge.EnvPairCode)
		return 1
	case mode == "deny" && !tty:
		_, _ = fmt.Fprintf(stderr, "Error: %s=deny: pairing needs a person at this host's terminal (standard input is not a terminal)\n", edge.EnvPair)
		return 1
	case code == "":
		code = envCode
	}
	if code == "" && tty {
		_, _ = fmt.Fprint(stdout, "Pairing code from the console: ")
		line, _ := bufio.NewReader(io.LimitReader(d.stdin, 256)).ReadString('\n')
		code = strings.TrimSpace(line)
	}
	if code == "" {
		_, _ = fmt.Fprintf(stderr, "Error: give the pairing code from the console (--code or %s)\n", edge.EnvPairCode)
		return 2
	}
	norm, err := syncfeed.NormalizePairingCode(code)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "Error: that is not a pairing code (four groups of four characters)")
		return 2
	}
	e, mb, err := ef.open()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	defer func() { _ = mb.Close() }()
	check, err := pairEdge(e, mb, norm, *ef.stateDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	printPairCheck(stdout, check, true)
	return 0
}

// pairEdge pairs e under code and explains the failure in plain words.
func pairEdge(e *edgesync.Edge, mb *edge.Mailbox, code, stateDir string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	check, err := e.Pair(ctx, mb, code)
	switch {
	case errors.Is(err, edgesync.ErrPaired):
		return "", fmt.Errorf("this edge is already paired (state in %s); `edge status` shows it", stateDir)
	case errors.Is(err, mailbox.ErrNotFound):
		return "", errors.New("no pairing offer for this code in the mailbox yet (the relay sensor puts it there within a few minutes; codes expire after 30 minutes)")
	case err != nil:
		return "", fmt.Errorf("pairing failed: %w", err)
	}
	return check, nil
}

// printPairCheck prints the one block a person needs to approve the edge.
func printPairCheck(w io.Writer, check string, thenRun bool) {
	_, _ = fmt.Fprintf(w, "\n  Check: %s\n\n  Type this check in the console to approve this edge.\n", check)
	if thenRun {
		_, _ = fmt.Fprint(w, "  The edge starts once it reads its first scope document:\n    openctemio-sensor edge run\n")
	} else {
		_, _ = fmt.Fprint(w, "  The edge starts once it reads its first scope document.\n")
	}
	_, _ = fmt.Fprintln(w)
}

// runEdgeRun runs the edge daemon.
func runEdgeRun(args []string, stdout, stderr io.Writer, d edgeDeps) int {
	fs := flag.NewFlagSet("edge run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ef := addEdgeFlags(fs, d)
	policyPath := fs.String("local-policy", "", "Sensor-local policy file (or "+core.EnvLocalPolicy+"); it can only narrow what the scope allows")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	logger := slog.New(slog.NewTextHandler(stderr, nil))
	// An edge checks the internet only: the switch that lets a sensor scan
	// private ranges is refused here, whatever else the host sets.
	if strings.TrimSpace(d.getenv(core.EnvSensorAllowPrivateTargets)) == "1" {
		_, _ = fmt.Fprintf(stderr, "Error: %s=1: an edge checks public addresses only; unset it\n", core.EnvSensorAllowPrivateTargets)
		return 2
	}
	// So is the host's consent file: 0 wins over it, here and in every tool.
	if err := d.setenv(core.EnvSensorAllowPrivateTargets, "0"); err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}
	lp, err := core.LoadLocalPolicy(core.LocalPolicyOptions{Path: *policyPath})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}
	e, mb, err := ef.open()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	defer func() { _ = mb.Close() }()
	if !e.Paired() {
		// One command on the edge host: with the console's code in the
		// environment the edge pairs, prints the check and waits for the
		// approval. SENSOR_EDGE_PAIR=deny needs `edge pair` in a terminal.
		code := strings.TrimSpace(d.getenv(edge.EnvPairCode))
		mode := strings.ToLower(strings.TrimSpace(d.getenv(edge.EnvPair)))
		if code == "" || mode == "deny" {
			_, _ = fmt.Fprintln(stderr, "Error: this edge is not paired: run `openctemio-sensor edge pair` first")
			return 1
		}
		norm, err := syncfeed.NormalizePairingCode(code)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "Error: %s is not a pairing code (four groups of four characters)\n", edge.EnvPairCode)
			return 2
		}
		check, err := pairEdge(e, mb, norm, *ef.stateDir)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
			return 1
		}
		printPairCheck(stdout, check, false)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done, err := edgeToolDirs(d.getenv, d.setenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: the tools have no place for their settings: %v (mount a tmpfs on /tmp)\n", err)
		return 1
	}
	defer done()
	have := d.installed(ctx)
	for _, need := range []string{"subfinder", "dnsx"} {
		if !have[need] {
			_, _ = fmt.Fprintf(stderr, "Error: %s is not in this image; edge mode needs the default sensor image\n", need)
			return 1
		}
	}
	// No tool may read the edge's keys or the mailbox's credentials.
	activeOff, err := edge.InstallSandbox(append([]string{*ef.stateDir}, edge.SecretPaths(*ef.mailbox)...), logger.Info)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}
	// Every tool task is admitted against the host's local policy (narrow
	// only), as in the daemon.
	toolrun.SetAdmission(kitPolicy{current: func() *core.LocalPolicy { return lp }}, tool.Daemon)
	src := &edge.Recon{
		Version:   Version,
		Run:       runReconTool,
		Gate:      edge.NewGate(e.Scope, lp, nil),
		ActiveOff: activeOff,
		HTTP:      have["httpx"],
		Ports:     have["naabu"],
		Log:       logger.Info,
	}
	if !src.HTTP {
		logger.Info("edge: httpx is not in this image; active checks are off")
	}
	loop := &edge.Loop{Edge: e, Mailbox: mb, Source: src, Stopped: lp.KillSwitchEngaged, Log: logger.Info}
	// Only now: an edge that cannot start must not read as working.
	reportEdgeHealth(ctx, sensorkit.ResolveStateDir(d.getenv(sensorkit.EnvStateDir)), stderr)
	logger.Info("edge: running", "mailbox", mb.Kind, "link", e.Link().String())
	err = loop.Run(ctx)
	if errors.Is(err, edge.ErrRevoked) {
		_, _ = fmt.Fprintln(stdout, "The platform revoked this edge. Its keys and state are deleted; pair again to restart it.")
		return 0
	}
	if ctx.Err() != nil {
		return 0
	}
	_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
	return 1
}

// edgeToolDirs makes sure the tools can write their settings and cache
// directories: they do not start without one, and in a read-only container
// the home directory is none. It sets only what is unset and not writable,
// to a private directory that the returned function removes.
func edgeToolDirs(getenv func(string) string, setenv func(k, v string) error) (func(), error) {
	base := ""
	done := func() {
		if base != "" {
			_ = os.RemoveAll(base)
		}
	}
	for _, x := range []struct{ env, sub string }{{"XDG_CONFIG_HOME", ".config"}, {"XDG_CACHE_HOME", ".cache"}} {
		if getenv(x.env) != "" {
			continue
		}
		if home := getenv("HOME"); home != "" && dirWritable(filepath.Join(home, x.sub)) {
			continue
		}
		if base == "" {
			var err error
			if base, err = os.MkdirTemp("", "openctem-edge-"); err != nil {
				return func() {}, err
			}
		}
		dir := filepath.Join(base, x.sub)
		if err := os.Mkdir(dir, 0o700); err != nil {
			done()
			return func() {}, err
		}
		if err := setenv(x.env, dir); err != nil {
			done()
			return func() {}, err
		}
	}
	return done, nil
}

// dirWritable reports whether dir can be made and written.
func dirWritable(dir string) bool {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false
	}
	f, err := os.CreateTemp(dir, ".openctem-")
	if err != nil {
		return false
	}
	_ = f.Close()
	return os.Remove(f.Name()) == nil
}

// edgeHealthEvery is how often a running edge renews its health report.
const edgeHealthEvery = time.Minute

// reportEdgeHealth writes the report `openctemio-sensor health` reads (the
// image's health check) until ctx ends. An edge has no platform connection
// and one cycle can take hours, so it says that the edge runs and no more.
func reportEdgeHealth(ctx context.Context, dir string, stderr io.Writer) {
	rec := health.NewRecorder(dir, func(format string, args ...any) {
		_, _ = fmt.Fprintf(stderr, "Warning: "+format+"\n", args...)
	})
	rec.Set(health.Working, "", 0, edgeHealthEvery)
	go func() {
		t := time.NewTicker(edgeHealthEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				rec.Set(health.Working, "", 0, edgeHealthEvery)
			}
		}
	}()
}

// installedRecon reports which recon tools this image has.
func installedRecon(ctx context.Context) map[string]bool {
	out := map[string]bool{}
	for _, name := range []string{"subfinder", "dnsx", "httpx", "naabu"} {
		s, err := recon.New(name)
		if err != nil {
			continue
		}
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		ok, _, _ := s.IsInstalled(c)
		cancel()
		out[name] = ok
	}
	return out
}

// runReconTool runs a recon tool the way a job runs it (out of process,
// admitted, paced by the per-host budget), with the scope's rate.
func runReconTool(ctx context.Context, name string, targets []string, opts *core.ScanOptions) (*core.ScanResult, error) {
	s, err := recon.New(name)
	if err != nil {
		return nil, err
	}
	setReconOptions(s.Recon(), "", false) // naabu: a connect scan, never raw packets
	return s.ScanTargets(ctx, targets, opts)
}

// runEdgeStatus prints the edge's local counters. It never prints key
// material.
func runEdgeStatus(args []string, stdout, stderr io.Writer, d edgeDeps) int {
	fs := flag.NewFlagSet("edge status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", firstNonEmpty(d.getenv(edge.EnvStateDir), edge.DefaultStateDir), "Edge state folder (or "+edge.EnvStateDir+")")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	e, err := edgesync.Open(*stateDir, Version, nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	printEdgeStatus(stdout, e, time.Now())
	return 0
}

func printEdgeStatus(w io.Writer, e *edgesync.Edge, now time.Time) {
	if !e.Paired() {
		_, _ = fmt.Fprintln(w, "Paired: no (run `openctemio-sensor edge pair`)")
		return
	}
	st := e.Stats()
	_, _ = fmt.Fprintf(w, "Paired: yes (link %s)\n", e.Link())
	_, _ = fmt.Fprintf(w, "Pages written: %d (kept from %d)\n", st.PageSeq, st.FirstRetained)
	_, _ = fmt.Fprintf(w, "Scope documents read: %d\n", st.ScopeSeq)
	_, _ = fmt.Fprintf(w, "Left out: %d outside the scope, %d internal, %d of another type, %d without their asset\n",
		st.Dropped.OutOfScope, st.Dropped.Internal, st.Dropped.Type, st.Dropped.Orphan)
	s := e.Scope()
	if s == nil {
		_, _ = fmt.Fprintln(w, "Scope: none yet (approve the edge in the console)")
		return
	}
	state := "in force"
	if !now.Before(s.ExpiresAt) {
		state = "expired: passive discovery only until a new document arrives"
	}
	_, _ = fmt.Fprintf(w, "Scope: %d roots, %d ranges, %d exclusions, active checks on %d; expires %s (%s)\n",
		len(s.Roots), len(s.Ranges), len(s.Exclusions), len(s.Active), s.ExpiresAt.UTC().Format(time.RFC3339), state)
	_, _ = fmt.Fprintf(w, "Plan: passive every %s, active every %s, at most %d requests a second\n",
		time.Duration(s.Plan.PassiveEveryS)*time.Second, time.Duration(s.Plan.ActiveEveryS)*time.Second, s.Plan.MaxRate)
}

// defaultRelayKey is where `edge relay-key` keeps the relay's outbox key.
const defaultRelayKey = "/var/lib/openctem/state/edge-outbox.key"

// runEdgeRelayKey creates (or reads) the relay host's outbox client key and
// prints its pin, which the edge host gives openctem-outbox --client-pin.
// The key file is 0600 and never overwritten.
func runEdgeRelayKey(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("edge relay-key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("key-file", defaultRelayKey, "Outbox client key file (32-byte seed, 0600); the mailbox file's key_file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	key, created, err := relayKey(*path)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	pin, err := outbox.Pin(key.Public())
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	verb := "Using the existing key"
	if created {
		verb = "Created the key"
	}
	_, _ = fmt.Fprintf(stdout, "%s %s (keep it on this host only).\n\nGive the edge host this pin:\n  openctem-outbox --client-pin %s\n", verb, *path, pin)
	return 0
}

func relayKey(path string) (ed25519.PrivateKey, bool, error) {
	if _, err := os.Stat(path); err == nil {
		k, err := sensorkit.LoadOutboxClientKey(path)
		return k, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, false, err
	}
	if _, err := f.Write(seed); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, false, err
	}
	if err := f.Close(); err != nil {
		return nil, false, err
	}
	return ed25519.NewKeyFromSeed(seed), true, nil
}

// edgeRelayMailboxes reads SENSOR_EDGE_MAILBOXES for the relay side: nil
// when unset, an error when the file is unreadable or not private.
func edgeRelayMailboxes(getenv func(string) string) (map[string]mailbox.Mailbox, error) {
	path := strings.TrimSpace(getenv(sensorkit.EnvEdgeMailboxes))
	if path == "" {
		return nil, nil
	}
	boxes, err := sensorkit.LoadEdgeMailboxes(path, syncfeed.WriterPlatform)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", sensorkit.EnvEdgeMailboxes, err)
	}
	if len(boxes) == 0 {
		return nil, fmt.Errorf("%s: the file names no mailbox", sensorkit.EnvEdgeMailboxes)
	}
	return boxes, nil
}
