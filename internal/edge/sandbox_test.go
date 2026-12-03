package edge

import (
	"context"
	"testing"

	"github.com/openctemio/sdk-go/pkg/edgesync"
	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
)

func TestSandboxActiveOff(t *testing.T) {
	ok := executor.Status{Mode: executor.ModeAuto, Sandboxed: true, Landlock: 1, NetworkEnforced: true}
	cases := []struct {
		name    string
		mode    executor.Mode
		netMode executor.Mode
		st      executor.Status
		want    bool // active checks refused
	}{
		{"fully confined", executor.ModeAuto, executor.ModeAuto, ok, false},
		{"sandbox off", executor.ModeOff, executor.ModeAuto, executor.Status{Mode: executor.ModeOff}, true},
		{"network confinement off", executor.ModeAuto, executor.ModeOff, ok, true},
		{"network not enforced", executor.ModeAuto, executor.ModeAuto, executor.Status{Mode: executor.ModeAuto, Sandboxed: true, Landlock: 1}, true},
		{"control missing", executor.ModeAuto, executor.ModeAuto, executor.Status{Mode: executor.ModeAuto, NetworkEnforced: true}, true},
		{"required unmet", executor.ModeAuto, executor.ModeRequired, executor.Status{Mode: executor.ModeAuto, Sandboxed: true, Landlock: 1, RequiredUnmet: "network"}, true},
	}
	for _, c := range cases {
		if got := SandboxActiveOff(c.mode, c.netMode, c.st) != ""; got != c.want {
			t.Errorf("%s: refused=%v want %v", c.name, got, c.want)
		}
	}
}

func TestNoActiveWhenSandboxIsOff(t *testing.T) {
	f := &fakeTools{names: []string{"www.example.com"}}
	s := testScope(t)
	r := newRecon(f, s)
	r.ActiveOff = "SENSOR_SANDBOX=off"
	var logged []string
	r.Log = func(msg string, _ ...any) { logged = append(logged, msg) }
	if _, _, err := r.Pull(context.Background(), edgesync.Run{Scope: s, Active: true}, nil); err != nil {
		t.Fatal(err)
	}
	if n := len(f.ran("httpx")) + len(f.ran("naabu")); n != 0 {
		t.Fatalf("%d active runs with the sandbox off", n)
	}
	if len(f.ran("subfinder")) != 1 || len(f.ran("dnsx")) != 1 {
		t.Fatalf("passive stage must still run: %+v", f.calls)
	}
	found := false
	for _, m := range logged {
		found = found || m == "edge: active checks are off on this host, passive discovery continues"
	}
	if !found {
		t.Fatalf("no clear log line: %v", logged)
	}
}
