package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/httpsec"
	"github.com/openctemio/sdk-go/pkg/sensorkit/identity"
	"github.com/openctemio/sdk-go/pkg/sensorproto/pairing"
)

type pairCall struct {
	called bool
	opts   identity.PairOptions
}

func fakePairDeps(env map[string]string, c *pairCall) pairDeps {
	return pairDeps{
		getenv: func(k string) string { return env[k] },
		pair: func(_ context.Context, o identity.PairOptions) (*identity.Identity, error) {
			c.called, c.opts = true, o
			return &identity.Identity{SensorID: "s-1"}, nil
		},
	}
}

func runPair(t *testing.T, env map[string]string, args ...string) (int, string, *pairCall) {
	t.Helper()
	var out, errw bytes.Buffer
	c := &pairCall{}
	code := runPairCommand(args, &out, &errw, fakePairDeps(env, c))
	return code, out.String() + errw.String(), c
}

func paired(t *testing.T, dir string) *identity.Identity {
	t.Helper()
	st := identity.NewStore(dir)
	sg, err := st.EnsureKey()
	if err != nil {
		t.Fatal(err)
	}
	id := &identity.Identity{SensorID: "11111111-2222-3333-4444-555555555555", Name: "dmz-01", KeyID: sg.KeyID(), PairedAt: time.Now()}
	if err := st.Save(id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestPairCommandForwardAndReverse(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{"SENSOR_API_URL": "https://platform.example", "SENSOR_STATE_DIR": dir, "SENSOR_PLATFORM_KEY": "SHA256:abc"}
	code, out, c := runPair(t, env)
	if code != 0 || !c.called || c.opts.Code != "" || c.opts.PlatformKeyPin != "SHA256:abc" || c.opts.Retry || c.opts.NewKey {
		t.Fatalf("forward: code %d %+v\n%s", code, c.opts, out)
	}
	if c.opts.Store.Dir() != filepath.Join(dir, identity.DirName) || c.opts.Host.Product != binName {
		t.Fatalf("store %s host %+v", c.opts.Store.Dir(), c.opts.Host)
	}
	code, _, c = runPair(t, env, "K7QM-4ZTD")
	if code != 0 || c.opts.Code != "K7QM-4ZTD" {
		t.Fatalf("reverse: code %d %+v", code, c.opts)
	}
}

func TestPairCommandRefusals(t *testing.T) {
	dir := t.TempDir()
	if code, out, c := runPair(t, map[string]string{"SENSOR_STATE_DIR": dir}); code != 2 || c.called || !strings.Contains(out, "SENSOR_API_URL") {
		t.Fatalf("no URL: %d %s", code, out)
	}
	env := map[string]string{"SENSOR_API_URL": "https://platform.example", "SENSOR_STATE_DIR": dir}
	if code, out, c := runPair(t, env, "-repair"); code != 2 || c.called {
		t.Fatalf("repair without identity: %d %s", code, out)
	}
	if code, out, c := runPair(t, env, "a", "b"); code != 2 || c.called {
		t.Fatalf("two codes: %d %s", code, out)
	}
	t.Cleanup(func() { httpsec.SetAPIPinnedCA(nil) })
	bad := map[string]string{"SENSOR_API_URL": "https://platform.example", "SENSOR_STATE_DIR": dir, "SENSOR_CA_FINGERPRINT": "zz"}
	if code, out, c := runPair(t, bad); code != 2 || c.called || !strings.Contains(out, "SENSOR_CA_FINGERPRINT") {
		t.Fatalf("bad CA pin: %d %s", code, out)
	}
	ipPin := map[string]string{"SENSOR_API_URL": "https://10.0.0.5:8443", "SENSOR_STATE_DIR": dir,
		"SENSOR_CA_FINGERPRINT": strings.Repeat("ab", 32)}
	if code, out, c := runPair(t, ipPin); code != 2 || c.called || !strings.Contains(out, "IP address") {
		t.Fatalf("IP URL with a pin: %d %s", code, out)
	}
}

func TestPairCommandAlreadyPairedAndRepair(t *testing.T) {
	dir := t.TempDir()
	id := paired(t, dir)
	env := map[string]string{"SENSOR_API_URL": "https://platform.example", "SENSOR_STATE_DIR": dir}
	code, out, c := runPair(t, env)
	if code != 1 || c.called || !strings.Contains(out, "already paired") || !strings.Contains(out, "pair -repair") {
		t.Fatalf("already paired: %d %s", code, out)
	}
	code, out, c = runPair(t, env, "-repair")
	if code != 0 || !c.called || c.opts.RepairSensorID != id.SensorID || !c.opts.NewKey {
		t.Fatalf("repair: %d %+v %s", code, c.opts, out)
	}
	// Without a name the re-pair proposes the current one, not the host name.
	if c.opts.Host.Name != id.Name {
		t.Fatalf("repair proposes name %q, want the current %q", c.opts.Host.Name, id.Name)
	}
	// A name given now wins (flag, then SENSOR_NAME).
	if _, _, c = runPair(t, env, "-repair", "-name", "dmz-02"); c.opts.Host.Name != "dmz-02" {
		t.Fatalf("repair -name proposes %q, want dmz-02", c.opts.Host.Name)
	}
	env["SENSOR_NAME"] = "dmz-03"
	if _, _, c = runPair(t, env, "-repair"); c.opts.Host.Name != "dmz-03" {
		t.Fatalf("repair with SENSOR_NAME proposes %q, want dmz-03", c.opts.Host.Name)
	}
}

// RFC-052 D-7: an identity others can read stops the command with the fix.
func TestPairCommandRefusesLoosePermissions(t *testing.T) {
	dir := t.TempDir()
	paired(t, dir)
	key := filepath.Join(dir, identity.DirName, identity.KeyFile)
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, c := runPair(t, map[string]string{"SENSOR_API_URL": "https://platform.example", "SENSOR_STATE_DIR": dir}, "-repair")
	if code != 1 || c.called || !strings.Contains(out, "chmod 0600 "+key) {
		t.Fatalf("loose key: %d %s", code, out)
	}
}

// pair --join pairs into the organization of the command and only with the
// platform it names.
func TestPairCommandJoin(t *testing.T) {
	env := map[string]string{"SENSOR_API_URL": "http://localhost:1", "SENSOR_STATE_DIR": t.TempDir()}
	value := testJoinValue(t)
	j, err := pairing.ParseJoin(value)
	if err != nil {
		t.Fatal(err)
	}
	code, out, c := runPair(t, env, "-join", value)
	if code != 0 || c.opts.Organization != "acme" || c.opts.PlatformKeyPin != j.PlatformKey || c.opts.JobSigningRoot != j.JobSigningRoot {
		t.Fatalf("code %d %+v\n%s", code, c.opts, out)
	}
	if code, out, c := runPair(t, env, "-join", value[:40]); code != 2 || c.called || !strings.Contains(out, "Copy the whole command again") {
		t.Fatalf("damaged: code %d %s", code, out)
	}
	env["SENSOR_PLATFORM_KEY"] = "SHA256:abc"
	if code, out, c := runPair(t, env, "-join", value); code != 2 || c.called || !strings.Contains(out, "SENSOR_PLATFORM_KEY") {
		t.Fatalf("contradiction: code %d %s", code, out)
	}
}
