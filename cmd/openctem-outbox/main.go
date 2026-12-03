// Command openctem-outbox serves an edge's outbox folder over HTTPS to the
// relay sensor inside a customer network (research/544, mode "outbox"): the
// relay reads sealed pages and writes sealed scope documents; the outbox
// itself holds no key of the link and can read none of what it serves.
//
// It is its own binary and image on purpose: the edge sensor never listens,
// and this program runs no tool. It binds the WireGuard address by default;
// a public address needs --public and an --allow-from list.
//
//	openctem-outbox init --tls-key-file /etc/openctem-outbox/tls.key
//	openctem-outbox --outbox-dir /srv/outbox --inbox-dir /srv/inbox \
//	    --tls-key-file /etc/openctem-outbox/tls.key --client-pin <relay pin>
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/openctemio/contract/addrscope"
	"github.com/openctemio/sdk-go/pkg/mailbox/outbox"
	"github.com/openctemio/sdk-go/pkg/mailbox/outboxserver"
)

// Version is set at build time (-X main.Version=...).
var Version = "dev"

// DefaultListen is the WireGuard address of the edge host in the install
// kit: only a peer inside the tunnel reaches it.
const DefaultListen = "10.77.0.1:8443"

// maxScan bounds the walk of a served folder for key files.
const maxScan = 100000

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, serve))
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

// config is the checked configuration.
type config struct {
	listen     netip.AddrPort
	public     bool
	outboxDir  string
	inboxDir   string
	key        ed25519.PrivateKey
	clientPins []string
	allowFrom  []netip.Prefix
}

type serveFunc func(ctx context.Context, cfg config, log *slog.Logger) error

const usage = `Usage:
  openctem-outbox init --tls-key-file FILE
      create the TLS key (once) and print the server certificate the relay pins
  openctem-outbox [flags]
      serve the outbox folder (read-only) and the inbox folder (write-only)

Flags:
`

func run(args []string, stdout, stderr io.Writer, serve serveFunc) int {
	if len(args) > 0 && args[0] == "init" {
		return runInit(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("openctem-outbox", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, usage); fs.PrintDefaults() }
	listen := fs.String("listen", envOr("OUTBOX_LISTEN", DefaultListen), "Address to listen on (or OUTBOX_LISTEN); the WireGuard address by default")
	public := fs.Bool("public", os.Getenv("OUTBOX_PUBLIC") == "1", "Allow a public or all-interfaces address (needs --allow-from) (or OUTBOX_PUBLIC=1)")
	outboxDir := fs.String("outbox-dir", os.Getenv("OUTBOX_DIR"), "Folder of the edge's sealed objects, served read-only; mount it read-only (or OUTBOX_DIR)")
	inboxDir := fs.String("inbox-dir", os.Getenv("OUTBOX_INBOX_DIR"), "Folder scope documents are written into (or OUTBOX_INBOX_DIR)")
	keyFile := fs.String("tls-key-file", os.Getenv("OUTBOX_TLS_KEY_FILE"), "TLS key: a 32-byte seed, 0600 (openctem-outbox init) (or OUTBOX_TLS_KEY_FILE)")
	var pins, allow list
	fs.Var(&pins, "client-pin", "Pin of a relay's outbox key (openctemio-sensor edge relay-key); repeatable")
	fs.Var(&allow, "allow-from", "Source range allowed to connect (CIDR); repeatable; required with --public")
	version := fs.Bool("version", false, "Print the version")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *version {
		_, _ = fmt.Fprintf(stdout, "openctem-outbox %s\n", Version)
		return 0
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	pins = append(pins, splitEnv("OUTBOX_CLIENT_PINS")...)
	allow = append(allow, splitEnv("OUTBOX_ALLOW_FROM")...)
	cfg, warn, err := check(*listen, *public, *outboxDir, *inboxDir, *keyFile, pins, allow)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 2
	}
	if warn != "" {
		_, _ = fmt.Fprintf(stderr, "WARNING: %s\n", warn)
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, cfg, log); err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}

func envOr(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

func splitEnv(name string) []string {
	var out []string
	for _, v := range strings.Split(os.Getenv(name), ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// check validates the configuration and returns the warning to print.
func check(listen string, public bool, outboxDir, inboxDir, keyFile string, pins, allow []string) (config, string, error) {
	var cfg config
	ap, err := netip.ParseAddrPort(listen)
	if err != nil {
		host, port, serr := net.SplitHostPort(listen)
		if serr != nil || host != "" {
			return cfg, "", fmt.Errorf("--listen %q: give an IP address and a port (e.g. %s)", listen, DefaultListen)
		}
		// ":443" means every interface.
		if ap, err = netip.ParseAddrPort("0.0.0.0:" + port); err != nil {
			return cfg, "", fmt.Errorf("--listen %q: %v", listen, err)
		}
	}
	cfg.listen, cfg.public = ap, public
	for _, a := range allow {
		p, err := netip.ParsePrefix(strings.TrimSpace(a))
		if err != nil {
			return cfg, "", fmt.Errorf("--allow-from %q is not a range (CIDR)", a)
		}
		cfg.allowFrom = append(cfg.allowFrom, p.Masked())
	}
	warn := ""
	if exposed(ap.Addr()) {
		if !public || len(cfg.allowFrom) == 0 {
			return cfg, "", fmt.Errorf("--listen %s is reachable from outside a private network: give --public and at least one --allow-from range, or listen on the WireGuard address (default %s)", ap, DefaultListen)
		}
		warn = fmt.Sprintf("this opens port %d to the listed addresses (%s); unknown clients are refused at the TLS handshake", ap.Port(), joinPrefixes(cfg.allowFrom))
	}
	if outboxDir == "" || inboxDir == "" {
		return cfg, "", errors.New("give --outbox-dir and --inbox-dir")
	}
	o, err := realDir(outboxDir)
	if err != nil {
		return cfg, "", fmt.Errorf("--outbox-dir: %w", err)
	}
	i, err := realDir(inboxDir)
	if err != nil {
		return cfg, "", fmt.Errorf("--inbox-dir: %w", err)
	}
	if o == i || within(o, i) || within(i, o) {
		return cfg, "", errors.New("--outbox-dir and --inbox-dir must be two different folders, neither inside the other")
	}
	cfg.outboxDir, cfg.inboxDir = o, i
	if keyFile == "" {
		return cfg, "", errors.New("give --tls-key-file (create it with: openctem-outbox init --tls-key-file FILE)")
	}
	if k, err := filepath.Abs(keyFile); err == nil {
		if rk, err := filepath.EvalSymlinks(k); err == nil {
			k = rk
		}
		if within(o, k) || within(i, k) {
			return cfg, "", errors.New("the TLS key file must not be inside a served folder")
		}
	}
	for _, d := range []string{o, i} {
		if f, err := keyFileIn(d); err != nil {
			return cfg, "", err
		} else if f != "" {
			return cfg, "", fmt.Errorf("%s holds a key file (%s): a served folder never holds keys; this process must not be able to read the edge's keys", d, f)
		}
	}
	if cfg.key, err = readKey(keyFile); err != nil {
		return cfg, "", err
	}
	if len(pins) == 0 {
		return cfg, "", errors.New("give at least one --client-pin (the relay prints it: openctemio-sensor edge relay-key)")
	}
	for _, p := range pins {
		q, err := outbox.ParsePin(strings.TrimSpace(p))
		if err != nil {
			return cfg, "", fmt.Errorf("--client-pin %q: %v", p, err)
		}
		cfg.clientPins = append(cfg.clientPins, q)
	}
	return cfg, warn, nil
}

// exposed reports whether an address can be reached from outside a private
// network: every interface, or a public address.
func exposed(a netip.Addr) bool {
	// An IPv4-mapped address ([::ffff:0.0.0.0], [::ffff:8.8.8.8]) is the
	// IPv4 address it wraps: unmap first, or the unspecified form slips
	// past the guard (addrscope treats 0.0.0.0/8 as internal).
	a = a.Unmap()
	return a.IsUnspecified() || !addrscope.IsInternal(a)
}

func joinPrefixes(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}

func realDir(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	r, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(r)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", fmt.Errorf("%s is not a folder", p)
	}
	return r, nil
}

func within(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, "../")
}

// keyFileIn returns the first file named like a key (*.key) in dir.
func keyFileIn(dir string) (string, error) {
	found, n := "", 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		n++
		if n > maxScan {
			return fmt.Errorf("%s holds more than %d entries", dir, maxScan)
		}
		if !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".key") {
			found = p
			return filepath.SkipAll
		}
		return nil
	})
	return found, err
}

// readKey reads the TLS key: a 32-byte seed in a file only its owner reads.
func readKey(path string) (ed25519.PrivateKey, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("--tls-key-file: %w (create it with: openctem-outbox init)", err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("--tls-key-file %s must not be readable by others (chmod 600)", path)
	}
	seed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("--tls-key-file %s must hold a 32-byte seed", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// runInit creates the TLS key once and prints the certificate the relay
// pins (the mailbox file's server_cert).
func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("openctem-outbox init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("tls-key-file", os.Getenv("OUTBOX_TLS_KEY_FILE"), "TLS key file to create (0600); an existing one is kept")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *keyFile == "" {
		_, _ = fmt.Fprintln(stderr, "Error: give --tls-key-file")
		return 2
	}
	key, err := initKey(*keyFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	cert, err := outbox.SelfSigned(key)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Server certificate (the relay's mailbox file, \"server_cert\"):\n%s\n", outbox.CertificateText(cert))
	return 0
}

func initKey(path string) (ed25519.PrivateKey, error) {
	if _, err := os.Stat(path); err == nil {
		return readKey(path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(seed); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// serve runs the outbox until ctx ends.
func serve(ctx context.Context, cfg config, log *slog.Logger) error {
	srv, err := outboxserver.NewServer(outboxserver.ServerConfig{
		OutboxDir: cfg.outboxDir, InboxDir: cfg.inboxDir, TLSKey: cfg.key,
		ClientPins: cfg.clientPins, AllowFrom: cfg.allowFrom, Logger: log,
	})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.listen.String())
	if err != nil {
		return err
	}
	log.Info("outbox: serving", "listen", cfg.listen.String(), "clients", len(cfg.clientPins), "allow_from", joinPrefixes(cfg.allowFrom), "version", Version)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	case err := <-errc:
		return err
	}
}
