package edge

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/edgesync"
	"github.com/openctemio/sdk-go/pkg/mailbox"

	"github.com/openctemio/sensor/internal/edge/edgetest"
)

func scopeInput(now time.Time) syncfeed.ScopeInput {
	return syncfeed.ScopeInput{
		Roots:      []string{"example.com", "example.net"},
		Ranges:     []string{"203.0.113.0/24"},
		Exclusions: []string{"secret.example.com"},
		Active:     []string{"example.com"},
		Plan:       syncfeed.Plan{PassiveEveryS: 3600, ActiveEveryS: 6 * 3600, MaxRate: 5},
		ExpiresAt:  now.Add(24 * time.Hour),
	}
}

// pairOver pairs an edge through mb (the edge's view) with the platform
// side reading and writing through plat, and puts the first scope.
func pairOver(t *testing.T, mb *Mailbox, plat mailbox.Mailbox, stateDir string) (*edgetest.Platform, *edgesync.Edge) {
	t.Helper()
	ctx := context.Background()
	now := time.Now()
	p, err := edgetest.New(now)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.PutOffer(ctx, plat); err != nil {
		t.Fatal(err)
	}
	e, err := edgesync.Open(stateDir, "1.0.0", nil)
	if err != nil {
		t.Fatal(err)
	}
	check, err := e.Pair(ctx, mb, p.Code)
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.TakeHello(ctx, plat)
	if err != nil || got != check {
		t.Fatalf("hello: check %q vs %q, %v", got, check, err)
	}
	if err := p.PutScope(ctx, plat, scopeInput(now)); err != nil {
		t.Fatal(err)
	}
	return p, e
}

// End to end through a dir mailbox: whatever internal names and addresses
// the tools return, the pages the platform opens hold none, and nothing
// of the edge host's tool metadata.
func TestPagesHoldNothingInternal(t *testing.T) {
	ctx := context.Background()
	box := t.TempDir()
	mb, err := OpenMailbox("dir:"+box, "", filepath.Join(t.TempDir(), "edge"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mb.Close() }()
	plat, _ := mailbox.OpenDir(box, syncfeed.WriterPlatform)
	stateDir := filepath.Join(t.TempDir(), "edge")
	p, e := pairOver(t, mb, plat, stateDir)

	if err := e.SyncScope(ctx, mb); err != nil {
		t.Fatal(err)
	}
	f := &fakeTools{names: []string{"www.example.com", "a.example.com", "intranet.corp", "10.9.8.7", "b.example.net", "secret.example.com"}}
	r := newRecon(f, e.Scope())
	r.Now = time.Now
	r.Gate = NewGate(e.Scope, testPolicy(), lookupTable(testDNS))
	n, err := e.Publish(ctx, mb, r)
	if err != nil || n == 0 {
		t.Fatalf("publish: %d pages, %v", n, err)
	}
	pages, err := p.TakePages(ctx, plat)
	if err != nil || len(pages) == 0 {
		t.Fatalf("platform read %d pages: %v", len(pages), err)
	}
	assets := 0
	for _, pg := range pages {
		raw := string(pg.Raw)
		for _, bad := range []string{"10.20.30.40", "192.168.1.7", "db.corp", "printer.local", "intranet.corp", "10.9.8.7", "edge-host", "secret.example.com"} {
			if strings.Contains(raw, bad) {
				t.Errorf("a page holds %q", bad)
			}
		}
		assets += strings.Count(raw, `"type":"domain_name"`)
	}
	if assets == 0 {
		t.Fatal("no domain made it to a page")
	}
	// The active stage ran on the allowed names only.
	if c := f.ran("httpx"); len(c) != 1 || strings.Join(c[0].targets, ",") != "example.com,a.example.com,www.example.com" {
		t.Errorf("httpx calls %+v", c)
	}
}

// Keys are 0600 in a 0700 folder; the state folder is never a mailbox.
func TestPairStoresPrivateKeys(t *testing.T) {
	box := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "edge")
	mb, err := OpenMailbox("dir:"+box, "", stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mb.Close() }()
	plat, _ := mailbox.OpenDir(box, syncfeed.WriterPlatform)
	pairOver(t, mb, plat, stateDir)
	for _, f := range []string{"sign.key", "enc.key", "state.json"} {
		st, err := os.Stat(filepath.Join(stateDir, f))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s is %v, want 0600", f, st.Mode().Perm())
		}
	}
	st, _ := os.Stat(stateDir)
	if st.Mode().Perm() != 0o700 {
		t.Errorf("state folder is %v", st.Mode().Perm())
	}
	// Nothing key-like in the mailbox.
	_ = filepath.WalkDir(box, func(p string, d os.DirEntry, _ error) error {
		if strings.HasSuffix(p, ".key") || strings.HasSuffix(p, "state.json") {
			t.Errorf("mailbox holds %s", p)
		}
		return nil
	})
}

func TestOpenMailboxRefusals(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "edge")
	for name, c := range map[string]struct{ spec, inbox string }{
		"empty":                   {"", ""},
		"state is the mailbox":    {"dir:" + state, ""},
		"state inside mailbox":    {"dir:" + root, ""},
		"outbox without inbox":    {"outbox:" + filepath.Join(root, "out"), ""},
		"outbox same as inbox":    {"outbox:" + filepath.Join(root, "out"), filepath.Join(root, "out")},
		"inbox inside outbox":     {"outbox:" + filepath.Join(root, "out"), filepath.Join(root, "out", "in")},
		"state inside outbox":     {"outbox:" + root, filepath.Join(t.TempDir(), "in")},
		"missing mailbox file":    {filepath.Join(root, "nope.json"), ""},
		"outbox file not allowed": {writeFile(t, `{"mailboxes":{"a":{"type":"outbox","url":"https://x","key_file":"/k","server_cert":"x"}}}`), ""},
		"two mailboxes":           {writeFile(t, `{"mailboxes":{"a":{"type":"dir","path":"`+filepath.Join(root, "a")+`"},"b":{"type":"dir","path":"`+filepath.Join(root, "b")+`"}}}`), ""},
	} {
		t.Run(name, func(t *testing.T) {
			if mb, err := OpenMailbox(c.spec, c.inbox, state); err == nil {
				_ = mb.Close()
				t.Fatal("opened")
			}
		})
	}
}

func writeFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mailbox.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Outbox mode: the edge writes into the folder the outbox serves and reads
// scope documents from the folder the outbox writes into.
func TestOutboxModeSplitsFolders(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	out, in := filepath.Join(root, "outbox"), filepath.Join(root, "inbox")
	stateDir := filepath.Join(t.TempDir(), "edge")
	mb, err := OpenMailbox("outbox:"+out, in, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mb.Close() }()
	// The platform side as the outbox server sees it: reads edge objects
	// from out, writes its own into in.
	outR, _ := mailbox.OpenDir(out, syncfeed.WriterNone)
	inW, _ := mailbox.OpenDir(in, syncfeed.WriterPlatform)
	plat := &serverView{out: outR, in: inW}
	p, e := pairOver(t, mb, plat, stateDir)
	if err := e.SyncScope(ctx, mb); err != nil || e.Scope() == nil {
		t.Fatalf("scope not read from the inbox: %v", err)
	}
	f := &fakeTools{names: []string{"www.example.com"}}
	r := newRecon(f, e.Scope())
	r.Now = time.Now
	r.Gate = NewGate(e.Scope, testPolicy(), lookupTable(testDNS))
	if _, err := e.Publish(ctx, mb, r); err != nil {
		t.Fatal(err)
	}
	pages, err := p.TakePages(ctx, plat)
	if err != nil || len(pages) == 0 {
		t.Fatalf("%d pages from the outbox folder: %v", len(pages), err)
	}
	// Nothing of the edge's in the inbox.
	_ = filepath.WalkDir(in, func(p string, d os.DirEntry, _ error) error {
		if d != nil && !d.IsDir() && syncfeed.WriterOf(strings.TrimPrefix(p, in+"/")) == syncfeed.WriterEdge {
			t.Errorf("edge object %s in the inbox", p)
		}
		return nil
	})
}

type serverView struct{ out, in *mailbox.Dir }

func (s *serverView) Get(ctx context.Context, name string) ([]byte, error) {
	return s.out.Get(ctx, name)
}
func (s *serverView) Create(ctx context.Context, name string, b []byte) error {
	return s.in.Create(ctx, name, b)
}
func (s *serverView) Replace(context.Context, string, []byte) error { return errors.New("no") }

// A revoked scope ends the loop and deletes the keys; the kill switch stops
// every cycle before any tool runs.
func TestLoopRevokeAndKillSwitch(t *testing.T) {
	ctx := context.Background()
	box := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "edge")
	mb, err := OpenMailbox("dir:"+box, "", stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mb.Close() }()
	plat, _ := mailbox.OpenDir(box, syncfeed.WriterPlatform)
	p, e := pairOver(t, mb, plat, stateDir)
	f := &fakeTools{names: []string{"www.example.com"}}
	r := newRecon(f, nil)
	r.Now = time.Now
	stopped := true
	l := &Loop{Edge: e, Mailbox: mb, Source: r, Stopped: func() bool { return stopped }}
	if s := l.once(ctx); s.err != nil || len(f.calls) != 0 {
		t.Fatalf("kill switch: %+v, %d tool runs", s, len(f.calls))
	}
	stopped = false
	if s := l.once(ctx); s.err != nil || len(f.ran("subfinder")) != 1 || s.wait < minSleep {
		t.Fatalf("cycle: %+v, %d subfinder runs", s, len(f.ran("subfinder")))
	}
	in := scopeInput(time.Now())
	p.Now = time.Now()
	if err := p.PutScopeRevoked(ctx, plat, in); err != nil {
		t.Fatal(err)
	}
	if s := l.once(ctx); !errors.Is(s.err, ErrRevoked) {
		t.Fatalf("revoke: %+v", s)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "sign.key")); !os.IsNotExist(err) {
		t.Errorf("signing key still there after revoke: %v", err)
	}
}

// An idle scope (every root and range excluded) runs nothing and says so,
// apart from "waiting for the first document".
func TestLoopIdleScopeRunsNothingAndSaysSo(t *testing.T) {
	ctx := context.Background()
	box := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "edge")
	mb, err := OpenMailbox("dir:"+box, "", stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mb.Close() }()
	plat, _ := mailbox.OpenDir(box, syncfeed.WriterPlatform)
	p, e := pairOver(t, mb, plat, stateDir)
	in := scopeInput(time.Now())
	in.Exclusions = []string{"example.com", "example.net", "203.0.113.0/24"}
	in.Active = nil
	in.Plan.ActiveEveryS = 0
	p.Now = time.Now()
	if err := p.PutScope(ctx, plat, in); err != nil {
		t.Fatal(err)
	}
	f := &fakeTools{names: []string{"www.example.com"}}
	r := newRecon(f, nil)
	var logged []string
	l := &Loop{Edge: e, Mailbox: mb, Source: r, Log: func(m string, _ ...any) { logged = append(logged, m) }}
	if s := l.once(ctx); s.err != nil || len(f.calls) != 0 {
		t.Fatalf("idle scope: %+v, %d tool runs", s, len(f.calls))
	}
	if !slices.ContainsFunc(logged, func(m string) bool { return strings.Contains(m, "scope is idle") }) {
		t.Fatalf("no idle message: %v", logged)
	}
}
