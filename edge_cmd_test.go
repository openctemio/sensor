package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/mailbox"
	"github.com/openctemio/sdk-go/pkg/sensorkit"
	"github.com/openctemio/sdk-go/pkg/sensorkit/health"

	"github.com/openctemio/sensor/internal/edge"
	"github.com/openctemio/sensor/internal/edge/edgetest"
)

func edgeEnv(m map[string]string, tty bool) edgeDeps {
	return edgeDeps{getenv: func(k string) string { return m[k] }, setenv: func(k, v string) error { m[k] = v; return nil }, stdinTTY: func() bool { return tty }, stdin: strings.NewReader(""),
		installed: func(context.Context) map[string]bool { return map[string]bool{} }}
}

// offerIn makes a platform and puts its pairing offer in a dir mailbox.
func offerIn(t *testing.T, box string) *edgetest.Platform {
	t.Helper()
	p, err := edgetest.New(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	plat, err := mailbox.OpenDir(box, syncfeed.WriterPlatform)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.PutOffer(context.Background(), plat); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEdgePairPrintsCheckAndKeepsKeysPrivate(t *testing.T) {
	box := t.TempDir()
	state := filepath.Join(t.TempDir(), "edge")
	p := offerIn(t, box)
	var out, errb bytes.Buffer
	env := map[string]string{edge.EnvMailbox: "dir:" + box, edge.EnvStateDir: state, edge.EnvPairCode: p.Code}
	if code := runEdgeCommand([]string{"pair"}, &out, &errb, edgeEnv(env, false)); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	plat, _ := mailbox.OpenDir(box, syncfeed.WriterPlatform)
	check, err := p.TakeHello(context.Background(), plat)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Check: "+check) || !strings.Contains(out.String(), "Compare it with the check in the console, then approve there") {
		t.Fatalf("output does not show the console's check %s:\n%s", check, out.String())
	}
	for _, f := range []string{"sign.key", "enc.key", "state.json"} {
		st, err := os.Stat(filepath.Join(state, f))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, st, err)
		}
	}
	// A second pair is refused (one code, one host).
	if code := runEdgeCommand([]string{"pair"}, &out, &errb, edgeEnv(env, false)); code == 0 {
		t.Error("paired twice")
	}
}

func TestEdgePairDenyRefusesConsoleCodes(t *testing.T) {
	box := t.TempDir()
	p := offerIn(t, box)
	base := map[string]string{edge.EnvMailbox: "dir:" + box, edge.EnvPair: "deny"}
	// From the environment (the console's install command): refused.
	env := map[string]string{edge.EnvPairCode: p.Code, edge.EnvStateDir: filepath.Join(t.TempDir(), "edge")}
	for k, v := range base {
		env[k] = v
	}
	var out, errb bytes.Buffer
	if code := runEdgeCommand([]string{"pair"}, &out, &errb, edgeEnv(env, true)); code == 0 || !strings.Contains(errb.String(), "deny") {
		t.Fatalf("env code accepted under deny: %d %s", code, errb.String())
	}
	// --code without a terminal (a script): refused.
	env2 := map[string]string{edge.EnvStateDir: filepath.Join(t.TempDir(), "edge")}
	for k, v := range base {
		env2[k] = v
	}
	if code := runEdgeCommand([]string{"pair", "--code", p.Code}, &out, &errb, edgeEnv(env2, false)); code == 0 {
		t.Fatal("--code without a terminal accepted under deny")
	}
	// Typed on the terminal: accepted.
	out.Reset()
	if code := runEdgeCommand([]string{"pair", "--code", p.Code}, &out, &errb, edgeEnv(env2, true)); code != 0 {
		t.Fatalf("typed code refused: %s", errb.String())
	}
	// An unknown mode is a usage error.
	env2[edge.EnvPair] = "maybe"
	if code := runEdgeCommand([]string{"pair", "--code", p.Code}, &out, &errb, edgeEnv(env2, true)); code != 2 {
		t.Fatalf("SENSOR_EDGE_PAIR=maybe: exit %d", code)
	}
}

func TestEdgeStatusPrintsNoKeyMaterial(t *testing.T) {
	box := t.TempDir()
	state := filepath.Join(t.TempDir(), "edge")
	p := offerIn(t, box)
	env := map[string]string{edge.EnvMailbox: "dir:" + box, edge.EnvStateDir: state, edge.EnvPairCode: p.Code}
	var out, errb bytes.Buffer
	if code := runEdgeCommand([]string{"pair"}, &out, &errb, edgeEnv(env, false)); code != 0 {
		t.Fatal(errb.String())
	}
	out.Reset()
	if code := runEdgeCommand([]string{"status"}, &out, &errb, edgeEnv(env, false)); code != 0 {
		t.Fatal(errb.String())
	}
	if !strings.Contains(out.String(), "Paired: yes") || !strings.Contains(out.String(), "Scope: none yet") {
		t.Fatalf("status:\n%s", out.String())
	}
	for _, f := range []string{"sign.key", "enc.key"} {
		k, _ := os.ReadFile(filepath.Join(state, f))
		for _, enc := range []string{hex.EncodeToString(k[:16]), base64.StdEncoding.EncodeToString(k[:15]), base64.RawURLEncoding.EncodeToString(k[:15])} {
			if strings.Contains(out.String(), enc) {
				t.Errorf("status prints %s", f)
			}
		}
	}
}

func TestEdgeRelayKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "edge-outbox.key")
	var a, b bytes.Buffer
	if code := runEdgeCommand([]string{"relay-key", "--key-file", path}, &a, &b, edgeEnv(nil, false)); code != 0 {
		t.Fatal(b.String())
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key %v %v", st, err)
	}
	pin := regexp.MustCompile(`--client-pin (\S+)`).FindStringSubmatch(a.String())
	if pin == nil {
		t.Fatalf("no pin:\n%s", a.String())
	}
	a.Reset()
	if code := runEdgeCommand([]string{"relay-key", "--key-file", path}, &a, &b, edgeEnv(nil, false)); code != 0 || !strings.Contains(a.String(), pin[1]) {
		t.Fatalf("second run changed the key or failed:\n%s", a.String())
	}
	// A key readable by others is refused, not used.
	_ = os.Chmod(path, 0o644)
	if code := runEdgeCommand([]string{"relay-key", "--key-file", path}, &a, &b, edgeEnv(nil, false)); code == 0 {
		t.Fatal("loose key file used")
	}
}

func TestEdgeRelayMailboxes(t *testing.T) {
	get := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if b, err := edgeRelayMailboxes(get(nil)); b != nil || err != nil {
		t.Fatalf("unset: %v %v", b, err)
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "mailboxes.json")
	body := `{"mailboxes":{"edge1":{"type":"dir","path":"` + filepath.Join(dir, "box") + `"}}}`
	if err := os.WriteFile(file, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := edgeRelayMailboxes(get(map[string]string{"SENSOR_EDGE_MAILBOXES": file})); err == nil {
		t.Fatal("a mailbox file readable by others was accepted")
	}
	_ = os.Chmod(file, 0o600)
	b, err := edgeRelayMailboxes(get(map[string]string{"SENSOR_EDGE_MAILBOXES": file}))
	if err != nil || len(b) != 1 {
		t.Fatalf("%v %v", b, err)
	}
	if _, err := edgeRelayMailboxes(get(map[string]string{"SENSOR_EDGE_MAILBOXES": filepath.Join(dir, "missing.json")})); err == nil {
		t.Fatal("a missing file was accepted")
	}
}

// `edge run` with the console's code pairs, prints the check and goes on
// (here it stops at the missing tools); under SENSOR_EDGE_PAIR=deny it
// refuses.
func TestEdgeRunPairsWithConsoleCode(t *testing.T) {
	box := t.TempDir()
	state := filepath.Join(t.TempDir(), "edge")
	p := offerIn(t, box)
	own := t.TempDir()
	env := map[string]string{edge.EnvMailbox: "dir:" + box, edge.EnvStateDir: state, sensorkit.EnvStateDir: own, edge.EnvPairCode: p.Code, edge.EnvPair: "deny"}
	var out, errb bytes.Buffer
	t.Setenv("SENSOR_LOCAL_POLICY", "")
	if code := runEdgeCommand([]string{"run"}, &out, &errb, edgeEnv(env, false)); code != 1 || !strings.Contains(errb.String(), "not paired") {
		t.Fatalf("deny: exit %d %s", code, errb.String())
	}
	env[edge.EnvPair] = ""
	out.Reset()
	errb.Reset()
	code := runEdgeCommand([]string{"run"}, &out, &errb, edgeEnv(env, false))
	if code != 1 || !strings.Contains(errb.String(), "subfinder is not in this image") {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "Check: ") {
		t.Fatalf("no check printed:\n%s", out.String())
	}
	if _, err := os.Stat(filepath.Join(state, "sign.key")); err != nil {
		t.Fatal(err)
	}
	// It stopped before it ran, so its health check must not say it works.
	if r := health.Check(own, false); r.OK {
		t.Fatalf("health of an edge that did not start: %+v", r)
	}
}

// A paired edge that starts writes the report the image's health check reads.
// It runs as its own process: a run sets the process's sandbox.
func TestEdgeRunReportsItsHealth(t *testing.T) {
	if os.Getenv("OPENCTEM_TEST_EDGE_RUN") == "1" {
		d := defaultEdgeDeps
		d.installed = func(context.Context) map[string]bool { return map[string]bool{"subfinder": true, "dnsx": true} }
		os.Exit(runEdgeCommand([]string{"run"}, os.Stdout, os.Stderr, d))
	}
	box, own := t.TempDir(), t.TempDir()
	p := offerIn(t, box)
	cmd := exec.Command(os.Args[0], "-test.run=^TestEdgeRunReportsItsHealth$")
	cmd.Env = append(os.Environ(), "OPENCTEM_TEST_EDGE_RUN=1", "SENSOR_LOCAL_POLICY=", sensorkit.EnvSandbox+"=off", sensorkit.EnvSandboxNetwork+"=off",
		edge.EnvMailbox+"=dir:"+box, edge.EnvStateDir+"="+filepath.Join(t.TempDir(), "edge"), sensorkit.EnvStateDir+"="+own, edge.EnvPairCode+"="+p.Code, edge.EnvPair+"=")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	for deadline := time.Now().Add(30 * time.Second); !health.Check(own, false).OK; time.Sleep(50 * time.Millisecond) {
		select {
		case err := <-done:
			t.Fatalf("the edge ended: %v\n%s", err, out.String())
		default:
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			<-done
			t.Fatalf("no report: %+v\n%s", health.Check(own, false), out.String())
		}
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("stop: %v\n%s", err, out.String())
	}
}

// An edge cycle can take hours, so its report does not wait for one.
func TestEdgeReportsWhileItRuns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		file := filepath.Join(dir, health.FileName)
		ctx, cancel := context.WithCancel(t.Context())
		reportEdgeHealth(ctx, dir, io.Discard)
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		time.Sleep(edgeHealthEvery + time.Second)
		synctest.Wait()
		if err := os.Remove(file); err != nil {
			t.Fatalf("no second report: %v", err)
		}
		cancel()
		time.Sleep(time.Hour)
		synctest.Wait()
		if _, err := os.Stat(file); err == nil {
			t.Fatal("a stopped edge still reports")
		}
	})
}

func TestEdgeRunRefusesPrivateTargets(t *testing.T) {
	env := map[string]string{"SENSOR_ALLOW_PRIVATE_TARGETS": "1", edge.EnvMailbox: "dir:" + t.TempDir(), edge.EnvStateDir: filepath.Join(t.TempDir(), "edge")}
	var out, errb bytes.Buffer
	if code := runEdgeCommand([]string{"run"}, &out, &errb, edgeEnv(env, false)); code != 2 || !strings.Contains(errb.String(), "public addresses only") {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
}

// The file that lets a sensor scan private networks (core.HostPrivateFile)
// does not count on an edge: a switch of 0 wins over it.
func TestEdgeRunIgnoresThePrivateTargetsFile(t *testing.T) {
	env := map[string]string{edge.EnvMailbox: "dir:" + t.TempDir(), edge.EnvStateDir: filepath.Join(t.TempDir(), "edge")}
	var out, errb bytes.Buffer
	if code := runEdgeCommand([]string{"run"}, &out, &errb, edgeEnv(env, false)); code != 1 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if got := env[core.EnvSensorAllowPrivateTargets]; got != "0" {
		t.Fatalf("an edge runs with %s=%q, want 0", core.EnvSensorAllowPrivateTargets, got)
	}
}

func TestEdgePairCodeFlagWarnsAboutProcessList(t *testing.T) {
	box := t.TempDir()
	p := offerIn(t, box)
	var out, errb bytes.Buffer
	env := map[string]string{edge.EnvMailbox: "dir:" + box, edge.EnvStateDir: filepath.Join(t.TempDir(), "edge")}
	if code := runEdgeCommand([]string{"pair", "--code", p.Code}, &out, &errb, edgeEnv(env, true)); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "process list") {
		t.Fatalf("no warning about --code: %s", errb.String())
	}
}

// A read-only container gives the tools no place for their settings, and
// they do not start without one: the edge gives them a private directory
// and keeps what the operator set.
func TestEdgeToolsHaveASettingsDirectory(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes everywhere")
	}
	t.Setenv("TMPDIR", t.TempDir())
	locked := t.TempDir()
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	start := func(env map[string]string) func() {
		t.Helper()
		done, err := edgeToolDirs(func(k string) string { return env[k] }, func(k, v string) error { env[k] = v; return nil })
		if err != nil {
			t.Fatal(err)
		}
		return done
	}
	env := map[string]string{"HOME": locked}
	done := start(env)
	for _, k := range []string{"XDG_CONFIG_HOME", "XDG_CACHE_HOME"} {
		st, err := os.Stat(env[k])
		if err != nil || st.Mode().Perm() != 0o700 {
			t.Fatalf("%s=%q: %v %v", k, env[k], st, err)
		}
	}
	made := env["XDG_CONFIG_HOME"]
	done()
	if _, err := os.Stat(made); !os.IsNotExist(err) {
		t.Fatalf("left behind: %v", err)
	}
	// The operator's own choice, and a home that can be written, stay.
	env = map[string]string{"HOME": locked, "XDG_CONFIG_HOME": "/own/config", "XDG_CACHE_HOME": "/own/cache"}
	start(env)()
	if env["XDG_CONFIG_HOME"] != "/own/config" || env["XDG_CACHE_HOME"] != "/own/cache" {
		t.Fatalf("overwritten: %v", env)
	}
	env = map[string]string{"HOME": t.TempDir()}
	start(env)()
	if len(env) != 1 {
		t.Fatalf("a writable home was replaced: %v", env)
	}
}
