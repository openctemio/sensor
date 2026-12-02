package edge

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/contract/syncfeed"
	ctis "github.com/openctemio/ctis/v2"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/edgesync"
	"github.com/openctemio/sdk-go/pkg/edgesync/conformance"
)

var t0 = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

// call is one tool run the fake runner saw.
type call struct {
	tool    string
	targets []string
	rate    int
}

// fakeTools answers each tool with a fixed CTIS report and records the
// calls. Its reports hold what the adapter must drop: internal addresses
// and names, out-of-scope names, a DNS record pointing inside.
type fakeTools struct {
	mu    sync.Mutex
	calls []call
	names []string // what subfinder "finds"
	fail  string   // a tool that fails
}

func (f *fakeTools) run(_ context.Context, tool string, targets []string, opts *core.ScanOptions) (*core.ScanResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, call{tool: tool, targets: slices.Clone(targets), rate: opts.RateLimit})
	f.mu.Unlock()
	if tool == f.fail {
		return nil, errors.New("refused: unconfined sandbox")
	}
	r := ctis.NewReport()
	r.Tool = &ctis.Tool{Name: tool, Version: "1.0.0"}
	r.Metadata.GeneratedAt = t0
	// Tool metadata that must never leave the edge host.
	r.Metadata.Targets = []ctis.TargetOutcome{{Target: "edge-host.internal", State: "done"}}
	add := func(t ctis.AssetType, v, id string) {
		r.Assets = append(r.Assets, ctis.Asset{ID: id, Type: t, Value: v})
	}
	switch tool {
	case "subfinder":
		for i, n := range f.names {
			add(ctis.AssetTypeDomainName, n, "s"+string(rune('a'+i)))
		}
	case "dnsx":
		for i, n := range targets {
			add(ctis.AssetTypeDomainName, n, "d"+string(rune('a'+i)))
		}
		add(ctis.AssetTypeIPAddress, "203.0.113.10", "ip1")
		add(ctis.AssetTypeIPAddress, "10.20.30.40", "ip2") // internal: dropped
		r.Relationships = append(r.Relationships, ctis.Relationship{Type: "resolves_to", FromRef: "da", ToRef: "ip1"})
		r.Relationships = append(r.Relationships, ctis.Relationship{Type: "resolves_to", FromRef: "da", ToRef: "ip2"})
		// A public name whose details name an internal address.
		r.Assets = append(r.Assets, ctis.Asset{ID: "leaky", Type: ctis.AssetTypeDomainName, Value: "www.example.com",
			Properties: ctis.Properties{"a": []any{"192.168.1.7"}, "cname": "db.corp"}})
	case "httpx":
		for i, n := range targets {
			add(ctis.AssetTypeWebOrigin, "https://"+n, "w"+string(rune('a'+i)))
		}
		add(ctis.AssetTypeWebOrigin, "http://printer.local", "wi") // internal name
	case "naabu":
		for i, n := range targets {
			add(ctis.AssetTypeService, n+":443/tcp", "p"+string(rune('a'+i)))
		}
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return &core.ScanResult{ScannerName: tool, RawOutput: raw}, nil
}

func (f *fakeTools) ran(tool string) []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []call
	for _, c := range f.calls {
		if c.tool == tool {
			out = append(out, c)
		}
	}
	return out
}

func testScope(t *testing.T) *syncfeed.Scope {
	t.Helper()
	s, _, err := syncfeed.BuildScope(syncfeed.ScopeInput{
		Roots:      []string{"example.com", "example.net"},
		Ranges:     []string{"203.0.113.0/24"},
		Exclusions: []string{"secret.example.com", "203.0.113.99/32"},
		Active:     []string{"example.com"},
		Plan:       syncfeed.Plan{PassiveEveryS: 3600, ActiveEveryS: 6 * 3600, MaxRate: 7},
		ExpiresAt:  t0.Add(24 * time.Hour),
	}, t0)
	if err != nil {
		t.Fatal(err)
	}
	return &s
}

// lookupTable resolves names from a table; anything else does not resolve.
func lookupTable(m map[string]string) func(context.Context, string) ([]net.IP, error) {
	return func(_ context.Context, h string) ([]net.IP, error) {
		if a, ok := m[h]; ok {
			return []net.IP{net.ParseIP(a)}, nil
		}
		return nil, errors.New("no such host")
	}
}

func newRecon(f *fakeTools, s *syncfeed.Scope) *Recon {
	return &Recon{
		Version: "1.2.3", Run: f.run, HTTP: true, Ports: true,
		Now: func() time.Time { return t0 }, Jitter: func() float64 { return 1 },
		Gate: NewGate(func() *syncfeed.Scope { return s }, testPolicy(), lookupTable(testDNS)),
	}
}

// testDNS is the tests' DNS.
var testDNS = map[string]string{
	"example.com":        "203.0.113.1",
	"www.example.com":    "203.0.113.2",
	"a.example.com":      "203.0.113.3",
	"rebind.example.com": "10.0.0.1",        // resolves inside: refused
	"meta.example.com":   "169.254.169.254", // cloud metadata: refused
	"excl.example.com":   "203.0.113.99",    // an excluded address: refused
	"b.example.net":      "203.0.113.4",
	"secret.example.com": "203.0.113.5",
}

// testPolicy is a host without a policy file (the built-in deny list),
// resolving through testDNS.
func testPolicy() *core.LocalPolicy {
	lp, err := core.LoadLocalPolicy(core.LocalPolicyOptions{
		DefaultPath: "/nonexistent/sensor-policy.yaml",
		LookupEnv:   func(string) (string, bool) { return "", false },
		LookupIP:    lookupTable(testDNS),
	})
	if err != nil {
		panic(err)
	}
	return lp
}

func TestConformance(t *testing.T) {
	f := &fakeTools{names: []string{"www.example.com", "a.example.com", "b.example.net"}}
	s := conformance.DefaultScope(t0)
	conformance.Run(t, newRecon(f, s), conformance.Options{Scope: s, Now: func() time.Time { return t0 }})
}

// The active stage touches only names the scope allows active checks on,
// that are not excluded and that resolve to public, not excluded
// addresses; never a passive-only root's names, never an internal address.
func TestActiveOnlyInsideActiveScope(t *testing.T) {
	f := &fakeTools{names: []string{
		"www.example.com", "a.example.com", "b.example.net", "secret.example.com",
		"rebind.example.com", "meta.example.com", "excl.example.com", "unresolved.example.com",
		"other.org", "host.internal",
	}}
	s := testScope(t)
	r := newRecon(f, s)
	b, _, err := r.Pull(context.Background(), edgesync.Run{Scope: s, Active: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com", "a.example.com", "www.example.com"}
	for _, tool := range []string{"httpx", "naabu"} {
		calls := f.ran(tool)
		if len(calls) != 1 {
			t.Fatalf("%s ran %d times", tool, len(calls))
		}
		if !slices.Equal(calls[0].targets, want) {
			t.Errorf("%s targets = %v, want %v", tool, calls[0].targets, want)
		}
		if calls[0].rate != 7 {
			t.Errorf("%s rate = %d, want the plan's 7", tool, calls[0].rate)
		}
	}
	// dnsx resolves only names inside the scope (never other.org or an
	// internal name, never an excluded one).
	for _, n := range f.ran("dnsx")[0].targets {
		if !s.InScope(n) {
			t.Errorf("dnsx was given %s, outside the scope", n)
		}
	}
	assertClean(t, b.Reports)
}

func TestNoActiveWhenRunIsPassive(t *testing.T) {
	f := &fakeTools{names: []string{"www.example.com"}}
	s := testScope(t)
	r := newRecon(f, s)
	if _, _, err := r.Pull(context.Background(), edgesync.Run{Scope: s, Active: false}, nil); err != nil {
		t.Fatal(err)
	}
	if n := len(f.ran("httpx")) + len(f.ran("naabu")); n != 0 {
		t.Fatalf("%d active runs in a passive run", n)
	}
	if len(f.ran("subfinder")) != 1 || len(f.ran("dnsx")) != 1 {
		t.Fatalf("passive stage did not run: %+v", f.calls)
	}
}

func TestNoActiveWithoutGate(t *testing.T) {
	f := &fakeTools{names: []string{"www.example.com"}}
	s := testScope(t)
	r := newRecon(f, s)
	r.Gate = nil
	if _, _, err := r.Pull(context.Background(), edgesync.Run{Scope: s, Active: true}, nil); err != nil {
		t.Fatal(err)
	}
	if n := len(f.ran("httpx")); n != 0 {
		t.Fatalf("httpx ran without a gate")
	}
}

func TestCursorSchedulesStages(t *testing.T) {
	f := &fakeTools{names: []string{"www.example.com"}}
	s := testScope(t)
	now := t0
	r := newRecon(f, s)
	r.Now = func() time.Time { return now }
	run := edgesync.Run{Scope: s, Active: true}
	_, cur, err := r.Pull(context.Background(), run, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.NextDue(run); !got.Equal(t0.Add(time.Hour)) {
		t.Fatalf("next due %v, want the passive interval", got)
	}
	now = t0.Add(30 * time.Minute) // nothing due
	if b, _, err := r.Pull(context.Background(), run, cur); err != nil || len(b.Reports) != 0 {
		t.Fatalf("a pull before anything is due returned %d reports, %v", len(b.Reports), err)
	}
	now = t0.Add(61 * time.Minute) // passive due, active not
	if _, cur, err = r.Pull(context.Background(), run, cur); err != nil {
		t.Fatal(err)
	}
	if len(f.ran("subfinder")) != 2 || len(f.ran("httpx")) != 1 {
		t.Fatalf("subfinder %d, httpx %d", len(f.ran("subfinder")), len(f.ran("httpx")))
	}
	now = t0.Add(6*time.Hour + time.Minute) // active due
	if _, _, err = r.Pull(context.Background(), run, cur); err != nil {
		t.Fatal(err)
	}
	if len(f.ran("httpx")) != 2 {
		t.Fatalf("httpx %d, want 2", len(f.ran("httpx")))
	}
}

// assertClean fails on anything internal or outside the scope in reports,
// and on any detail of the tool's metadata.
func assertClean(t *testing.T, reps []*ctis.Report) {
	t.Helper()
	if len(reps) == 0 {
		t.Fatal("no reports")
	}
	for _, r := range reps {
		raw, _ := json.Marshal(r)
		for _, bad := range []string{"10.20.30.40", "192.168.1.7", "db.corp", "printer.local", "host.internal", "edge-host", "other.org", "secret.example.com", "169.254"} {
			if strings.Contains(string(raw), bad) {
				t.Errorf("report holds %q: %s", bad, raw)
			}
		}
		if err := r.Validate(); err != nil {
			t.Errorf("report does not validate: %v", err)
		}
	}
}

func TestTextInternal(t *testing.T) {
	for s, want := range map[string]bool{
		"203.0.113.5":                       false,
		"10.1.2.3":                          true,
		"see 10.1.2.3:8080 for details":     true,
		"http://intranet.corp/login":        true,
		"https://www.example.com/a/b":       false,
		"[fd00::1]:443":                     true,
		"fe80::1":                           true,
		"Home":                              false,
		"Welcome to nginx":                  false,
		"db.internal":                       true,
		"router.home.arpa":                  true,
		"localhost":                         true,
		"version 1.2.3 build 12:30:45":      false,
		"192.168.0.0/16":                    true,
		"go to /admin on mail.example.com.": false,
	} {
		if got := textInternal(s); got != want {
			t.Errorf("textInternal(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestSplitLargeReport(t *testing.T) {
	s := testScope(t)
	r := ctis.NewReport()
	r.Tool = &ctis.Tool{Name: "dnsx", Version: "1"}
	for i := range 1200 {
		n := "h" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + "-" + itoa(i) + ".example.com"
		r.Assets = append(r.Assets, ctis.Asset{ID: "n" + itoa(i), Type: ctis.AssetTypeDomainName, Value: n})
	}
	r.Assets = append(r.Assets, ctis.Asset{ID: "ip", Type: ctis.AssetTypeIPAddress, Value: "203.0.113.7"})
	r.Relationships = []ctis.Relationship{{Type: "resolves_to", FromRef: "n1100", ToRef: "ip"}}
	reps, _ := cleanReports(s, r, t0)
	if len(reps) != 3 {
		t.Fatalf("%d reports, want 3", len(reps))
	}
	total := 0
	for _, rep := range reps {
		if len(rep.Assets) > maxAssetsPerReport+1 {
			t.Errorf("a report has %d assets", len(rep.Assets))
		}
		if err := rep.Validate(); err != nil {
			t.Error(err)
		}
		total += len(rep.Relationships)
	}
	if total != 1 {
		t.Errorf("relationships kept %d, want 1", total)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// A failing active tool does not hold back the passive results; the active
// stage is retried within the hour.
func TestActiveFailureKeepsPassiveResults(t *testing.T) {
	f := &fakeTools{names: []string{"www.example.com"}, fail: "httpx"}
	s := testScope(t)
	r := newRecon(f, s)
	b, _, err := r.Pull(context.Background(), edgesync.Run{Scope: s, Active: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Reports) == 0 {
		t.Fatal("passive results dropped")
	}
	if next := r.NextDue(edgesync.Run{Scope: s, Active: true}); !next.Equal(t0.Add(time.Hour)) {
		t.Fatalf("next due %v, want within the hour", next)
	}
}
