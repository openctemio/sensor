package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/mailbox/outbox"
)

type fixture struct {
	out, in, key, pin string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	root := t.TempDir()
	f := fixture{out: filepath.Join(root, "outbox"), in: filepath.Join(root, "inbox"), key: filepath.Join(t.TempDir(), "tls.key")}
	for _, d := range []string{f.out, f.in} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	seed := make([]byte, ed25519.SeedSize)
	_, _ = rand.Read(seed)
	if err := os.WriteFile(f.key, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	f.pin, _ = outbox.Pin(pub)
	return f
}

func (f fixture) args(extra ...string) []string {
	return append([]string{"--outbox-dir", f.out, "--inbox-dir", f.in, "--tls-key-file", f.key, "--client-pin", f.pin, "--listen", "10.77.0.1:8443"}, extra...)
}

// runCheck runs the command with a serve that records the configuration.
func runCheck(t *testing.T, args []string) (int, string, *config) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	var got *config
	code := run(args, &stdout, &stderr, func(_ context.Context, c config, _ *slog.Logger) error {
		got = &c
		return nil
	})
	return code, stderr.String(), got
}

func TestStartsOnTheWireGuardAddress(t *testing.T) {
	f := newFixture(t)
	code, errOut, cfg := runCheck(t, f.args())
	if code != 0 || cfg == nil {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if strings.Contains(errOut, "WARNING") {
		t.Errorf("a warning on the WireGuard address: %s", errOut)
	}
	if cfg.listen.String() != "10.77.0.1:8443" || cfg.public {
		t.Errorf("config %+v", cfg)
	}
}

func TestPublicNeedsFlagAndAllowList(t *testing.T) {
	f := newFixture(t)
	for _, listen := range []string{"0.0.0.0:443", "[::]:443", ":443", "203.0.113.5:443", "[::ffff:0.0.0.0]:443", "[::ffff:8.8.8.8]:443"} {
		for _, extra := range [][]string{nil, {"--public"}, {"--allow-from", "198.51.100.0/24"}} {
			args := append(f.args("--listen", listen), extra...)
			if code, errOut, cfg := runCheck(t, args); code == 0 || cfg != nil {
				t.Errorf("%s %v: started (%s)", listen, extra, errOut)
			}
		}
		code, errOut, cfg := runCheck(t, f.args("--listen", listen, "--public", "--allow-from", "198.51.100.0/24"))
		if code != 0 || cfg == nil {
			t.Fatalf("%s with --public and --allow-from: exit %d %s", listen, code, errOut)
		}
		if !strings.Contains(errOut, "this opens port 443 to the listed addresses (198.51.100.0/24)") {
			t.Errorf("%s: no clear warning: %s", listen, errOut)
		}
	}
}

func TestRefusesLooseKeyFile(t *testing.T) {
	f := newFixture(t)
	if err := os.Chmod(f.key, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, errOut, cfg := runCheck(t, f.args()); code == 0 || cfg != nil || !strings.Contains(errOut, "chmod 600") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestRefusesSameOrNestedFolders(t *testing.T) {
	f := newFixture(t)
	nested := filepath.Join(f.out, "in")
	_ = os.Mkdir(nested, 0o700)
	link := filepath.Join(t.TempDir(), "alias")
	_ = os.Symlink(f.out, link)
	for name, in := range map[string]string{"same": f.out, "nested": nested, "symlink to the same": link} {
		g := f
		g.in = in
		if code, errOut, cfg := runCheck(t, g.args()); code == 0 || cfg != nil {
			t.Errorf("%s: started: %s", name, errOut)
		}
	}
}

func TestRefusesKeyFileInServedFolder(t *testing.T) {
	for _, which := range []string{"out", "in"} {
		f := newFixture(t)
		dir := f.out
		if which == "in" {
			dir = f.in
		}
		sub := filepath.Join(dir, "l", "abc")
		_ = os.MkdirAll(sub, 0o700)
		if err := os.WriteFile(filepath.Join(sub, "sign.key"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, errOut, cfg := runCheck(t, f.args()); code == 0 || cfg != nil || !strings.Contains(errOut, "key file") {
			t.Errorf("%s: exit %d: %s", which, code, errOut)
		}
	}
	// The TLS key itself inside a served folder.
	f := newFixture(t)
	inside := filepath.Join(f.out, "tls")
	seed, _ := os.ReadFile(f.key)
	_ = os.WriteFile(inside, seed, 0o600)
	g := f
	g.key = inside
	if code, errOut, cfg := runCheck(t, g.args()); code == 0 || cfg != nil {
		t.Errorf("TLS key inside the outbox folder: started: %s", errOut)
	}
}

func TestRefusesWithoutPins(t *testing.T) {
	f := newFixture(t)
	args := []string{"--outbox-dir", f.out, "--inbox-dir", f.in, "--tls-key-file", f.key}
	if code, _, cfg := runCheck(t, args); code == 0 || cfg != nil {
		t.Fatal("started with no client pin")
	}
	if code, _, cfg := runCheck(t, append(args, "--client-pin", "not-a-pin")); code == 0 || cfg != nil {
		t.Fatal("started with a bad pin")
	}
}

func TestInitCreatesPrivateKeyOnce(t *testing.T) {
	key := filepath.Join(t.TempDir(), "k", "tls.key")
	var a, b bytes.Buffer
	if code := run([]string{"init", "--tls-key-file", key}, &a, io.Discard, nil); code != 0 {
		t.Fatalf("init exit %d", code)
	}
	st, err := os.Stat(key)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file %v %v", st, err)
	}
	if code := run([]string{"init", "--tls-key-file", key}, &b, io.Discard, nil); code != 0 {
		t.Fatalf("second init exit %d", code)
	}
	if a.String() != b.String() || !strings.Contains(a.String(), "server_cert") {
		t.Fatalf("certificate changed or missing:\n%s\n%s", a.String(), b.String())
	}
}

// The real server starts on a private address and stops on cancel.
func TestServeStartsAndStops(t *testing.T) {
	f := newFixture(t)
	cfg, _, err := check("127.0.0.1:0", false, f.out, f.in, f.key, []string{f.pin}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, slog.New(slog.DiscardHandler)) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("did not stop")
	}
}

// The outbox binary and the scanner stay apart: the outbox links no tool
// host, no sandbox, no sensor runtime and nothing of the sensor's own
// packages; it cannot start a program.
func TestLinksNoScannerOrToolHost(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-json", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	forbidden := []string{
		"github.com/openctemio/sdk-go/pkg/sensorkit",
		"github.com/openctemio/sdk-go/pkg/tool",
		"github.com/openctemio/sdk-go/pkg/edgesync",
		"github.com/openctemio/sdk-go/pkg/core",
		"github.com/openctemio/sensor/internal",
		"os/exec",
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	n := 0
	for dec.More() {
		var p struct{ ImportPath string }
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		n++
		for _, f := range forbidden {
			if p.ImportPath == f || strings.HasPrefix(p.ImportPath, f+"/") {
				t.Errorf("openctem-outbox links %s", p.ImportPath)
			}
		}
	}
	if n < 10 {
		t.Fatalf("go list returned %d packages", n)
	}
}
