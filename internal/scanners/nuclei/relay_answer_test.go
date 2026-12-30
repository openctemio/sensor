//go:build linux

package nuclei

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/adapt"
	"github.com/openctemio/sdk-go/pkg/runlog"
	"github.com/openctemio/sdk-go/pkg/sensorkit/egress"
	"github.com/openctemio/sensor/internal/egressenv"
	"github.com/openctemio/sensor/internal/runchecks"
)

var testKey = egress.NewHashKey()

// tracedRun is the run log of a confined run whose trace holds lines and
// whose relay lists before when the run starts and after when it ends (nil:
// it does not say).
func tracedRun(t *testing.T, before, after *egress.NoAnswer, lines ...string) (runlog.Summary, []adapt.Gap) {
	t.Helper()
	return tracedRunIn(t, "", before, after, lines...)
}

// tracedRunIn is tracedRun with the run's template directory.
func tracedRunIn(t *testing.T, templates string, before, after *egress.NoAnswer, lines ...string) (runlog.Summary, []adapt.Gap) {
	t.Helper()
	now := before
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != egress.NoAnswerPath || now == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(now)
	}))
	defer s.Close()
	t.Setenv(egressenv.EnvProxy, s.URL)
	rec := runlog.NewRecorder()
	ctx := runlog.WithRecorder(context.Background(), rec)
	tr := startCheckTrace(ctx)
	if tr == nil {
		t.Fatal("no trace")
	}
	now = after
	if err := os.WriteFile(tr.path, []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	// The run was stopped: the relay is asked all the same.
	ended, cancel := context.WithCancel(ctx)
	cancel()
	gaps := tr.finish(ended, annotation{roots: []string{templates}})
	return rec.Summary(), gaps
}

func withoutAnswer(s runlog.Summary) string {
	var out []string
	for _, n := range s.ChecksNotRun {
		out = append(out, n.Check+"@"+strings.Join(n.Hosts, ","))
	}
	return strings.Join(out, " ")
}

func short(s runlog.Summary) bool {
	n := 0
	for _, c := range s.ChecksNotRun {
		n += max(1, len(c.Hosts))
	}
	return s.ChecksNotRunTotal > n
}

func undelivered(t *testing.T, u string, count int, from ...string) egress.Undelivered {
	t.Helper()
	at := func(u string) egress.Address {
		a, ok := testKey.AddressOf(u)
		if !ok {
			t.Fatalf("no address: %s", u)
		}
		return a
	}
	out := egress.Undelivered{Address: at(u), Count: count}
	for _, f := range from {
		out.From = append(out.From, at(f))
	}
	return out
}

// The relay's own page looks like an answer in the trace. What the relay
// lists is no answer, and a listed request nobody accounts for never leaves a
// check answered.
func TestARequestTheRelayAnsweredGotNoAnswer(t *testing.T) {
	group := "cluster-" + strings.Repeat("0a", 32)
	lines := []string{
		line("one", "http://a.example.com:8080/x?q=1", "a.example.com:8080", "none"),
		line("two", "http://A.example.com:8080/x", "", "none"),
		line("two", "http://a.example.com:8080/y", "", "none"),
		line("start", "http://a.example.com:8080/start", "", "none"),
		line("other", "http://a.example.com:8080/z", "", "none"),
		line(group, "http://b.example.com/", "", "none"),
		line("b-other", "https://b.example.com/x", "", "none"),
		line("c", "https://c.example.com/", "", "none"),
	}
	allA := "one@a.example.com other@a.example.com start@a.example.com two@a.example.com"
	for name, c := range map[string]struct {
		list   egress.NoAnswer
		before egress.NoAnswer
		want   string
		short  bool
	}{
		"nothing": {},
		"the address of one check, with its query": {list: egress.NoAnswer{Requests: []egress.Undelivered{undelivered(t, "http://a.example.com:8080/x?q=1", 1)}},
			want: "one@a.example.com"},
		"an address two checks asked": {list: egress.NoAnswer{Requests: []egress.Undelivered{undelivered(t, "http://a.example.com:8080/x", 1), undelivered(t, "http://a.example.com:8080/x?q=1", 1)}},
			want: "one@a.example.com two@a.example.com"},
		"a query written in another way": {list: egress.NoAnswer{Requests: []egress.Undelivered{undelivered(t, "http://a.example.com:8080/x?q=2", 1)}},
			want: "one@a.example.com two@a.example.com"},
		"a group of joined templates": {list: egress.NoAnswer{Requests: []egress.Undelivered{undelivered(t, "http://b.example.com/", 1)}},
			want: group + "@b.example.com"},
		"a redirect that led there": {list: egress.NoAnswer{Opaque: true, Requests: []egress.Undelivered{
			undelivered(t, "http://other.test/login", 1, "http://a.example.com:8080/start")}},
			want: "start@a.example.com"},
		"a redirect of an address nobody asked": {list: egress.NoAnswer{Requests: []egress.Undelivered{
			undelivered(t, "http://a.example.com:8080/x", 3, "http://b.example.com/unknown")}}, want: "?"},
		"a path written in another way": {list: egress.NoAnswer{Requests: []egress.Undelivered{undelivered(t, "http://a.example.com:8080/./x", 1)}},
			want: allA},
		"the same, and a redirect may have been unseen": {list: egress.NoAnswer{Opaque: true, Requests: []egress.Undelivered{undelivered(t, "http://a.example.com:8080/./x", 1)}},
			want: allA, short: true},
		"nuclei's first look at a host": {list: egress.NoAnswer{Opaque: true, Requests: []egress.Undelivered{undelivered(t, "http://b.example.com/", 2)}},
			want: "b-other@b.example.com " + group + "@b.example.com"},
		"a host nobody asked":       {list: egress.NoAnswer{Requests: []egress.Undelivered{undelivered(t, "http://other.test/", 1)}}, short: true},
		"the relay's list is short": {list: egress.NoAnswer{Requests: []egress.Undelivered{}, Short: true}, short: true},
		"an earlier run of the task": {
			before: egress.NoAnswer{Requests: []egress.Undelivered{undelivered(t, "http://other.test/", 5), undelivered(t, "http://a.example.com:8080/x", 1)}},
			list:   egress.NoAnswer{Requests: []egress.Undelivered{undelivered(t, "http://other.test/", 5), undelivered(t, "http://a.example.com:8080/x", 1)}},
		},
	} {
		if c.list.Requests == nil {
			c.list.Requests = []egress.Undelivered{}
		}
		if c.before.Requests == nil {
			c.before.Requests = []egress.Undelivered{}
		}
		c.before.Key, c.list.Key = testKey, testKey
		s, gaps := tracedRun(t, &c.before, &c.list, lines...)
		if c.want == "?" { // exact and the whole of the redirecting host
			c.want = "b-other@b.example.com " + group + "@b.example.com " + allA
		}
		if got := withoutAnswer(s); got != c.want || short(s) != c.short || len(gaps) != 0 || s.ChecksNotRun == nil {
			t.Errorf("%s: %q (short %v, gaps %v), want %q, %v", name, got, short(s), gaps, c.want, c.short)
		}
		if slices.Contains(s.Checks, group) {
			t.Errorf("the group is listed as a check: %v", s.Checks)
		}
	}
	empty := &egress.NoAnswer{Key: testKey, Requests: []egress.Undelivered{}}
	for name, r := range map[string][2]*egress.NoAnswer{"at the start": {nil, empty}, "at the end": {empty, nil}} {
		if s, _ := tracedRun(t, r[0], r[1], lines...); !short(s) {
			t.Errorf("a relay that does not say %s: %q, not short", name, withoutAnswer(s))
		}
	}
}

// Through a proxy nuclei asks for the host in a template's own Host header, not
// for its target: over http:// such a check gets no answer. The other checks
// of the target keep theirs.
func TestACheckWithAHostHeaderOfItsOwnGetsNoAnswerOverHTTP(t *testing.T) {
	dir := t.TempDir()
	file := func(id, body string) string {
		p := filepath.Join(dir, id+".yaml")
		if err := os.WriteFile(p, []byte("id: "+id+"\n"+body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	own := file("own", "http:\n  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: {{randstr}}.tld\n")
	header := file("header", "http:\n  - path: [\"{{BaseURL}}/\"]\n    headers:\n      host: 127.0.0.1\n")
	usual := file("usual", "http:\n  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n        X-Forwarded-Host: evil.test\n")
	inline := file("inline", `http:\n  - raw: ["GET / HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n"]`)
	lines := []string{
		line(own, "http://a.example.com/", "", "none"), line(own, "https://s.example.com/", "", "none"),
		line(header, "http://a.example.com/", "", "none"),
		line(usual, "http://a.example.com/", "", "none"), line(inline, "http://a.example.com/", "", "none"),
	}
	elsewhere := []egress.Undelivered{undelivered(t, "http://abc.tld/", 1), undelivered(t, "http://127.0.0.1/", 1)}
	for name, c := range map[string]struct {
		list  []egress.Undelivered
		want  string
		short bool
	}{
		"each request accounted for": {list: elsewhere, want: "header@a.example.com own@a.example.com"},
		"delivered to that host":     {list: []egress.Undelivered{}, want: "header@a.example.com own@a.example.com"},
		"nuclei's first look at the host too": {list: append(slices.Clone(elsewhere), undelivered(t, "http://a.example.com/", 6)),
			want: "header@a.example.com inline@a.example.com own@a.example.com usual@a.example.com"},
		"one request more":          {list: append(slices.Clone(elsewhere), undelivered(t, "http://other.test/", 1)), want: "header@a.example.com own@a.example.com", short: true},
		"a path none of them asked": {list: append(slices.Clone(elsewhere), undelivered(t, "http://other.test/x", 1)), want: "header@a.example.com own@a.example.com", short: true},
	} {
		s, _ := tracedRunIn(t, dir, &egress.NoAnswer{Key: testKey, Requests: []egress.Undelivered{}}, &egress.NoAnswer{Key: testKey, Requests: c.list}, lines...)
		if got := withoutAnswer(s); got != c.want || short(s) != c.short {
			t.Errorf("%s: %q (short %v), want %q, %v", name, got, short(s), c.want, c.short)
		}
	}
}

// One dead port under 5,000 templates and a healthy host: the dead one is a
// coverage gap, and the healthy one is still judged by a list that is whole.
func TestAHostWithTooManyUnansweredChecksIsAGap(t *testing.T) {
	const templates = 5000
	var lines []string
	listed := &egress.NoAnswer{Key: testKey, Requests: []egress.Undelivered{}}
	for i := range templates {
		dead := fmt.Sprintf("http://dead.example.com:8080/%d", i%1500)
		lines = append(lines, line(fmt.Sprintf("t-%d", i), dead, "", "none"),
			line(fmt.Sprintf("t-%d", i), fmt.Sprintf("https://ok.example.com/%d", i), "", map[bool]string{true: timeout, false: "none"}[i == 7]))
	}
	for i := range 1500 {
		n := templates / 1500
		if i < templates%1500 {
			n++
		}
		listed.Requests = append(listed.Requests, undelivered(t, fmt.Sprintf("http://dead.example.com:8080/%d", i), n))
	}
	over := &egress.NoAnswer{Key: testKey, Requests: []egress.Undelivered{}, Hosts: map[string]int{"dead.example.com": templates}, Opaque: true}
	for name, list := range map[string]*egress.NoAnswer{"the list overflows": listed, "the relay's list overflows": over} {
		s, gaps := tracedRun(t, &egress.NoAnswer{Key: testKey, Requests: []egress.Undelivered{}}, list, lines...)
		if len(gaps) != 1 || gaps[0].Host != "dead.example.com" || gaps[0].Reason != adapt.GapChecksUnanswered {
			t.Errorf("%s: gaps %v", name, gaps)
		}
		if got := withoutAnswer(s); got != "t-7@ok.example.com" || short(s) {
			t.Errorf("%s: %.200q (total %d)", name, got, s.ChecksNotRunTotal)
		}
	}
}

func TestFitNotRunTakesTheLargestHostsFirst(t *testing.T) {
	var list []runlog.NotRun
	add := func(host string, n int) {
		for i := range n {
			e := runlog.NotRun{Check: fmt.Sprintf("c-%d", i)}
			if host != "" {
				e.Hosts = []string{host}
			}
			list = append(list, e)
		}
	}
	add("small", 3)
	add("large", 9)
	add("middle", 5)
	add("", 2)
	for room, want := range map[int]string{19: "", 18: "large", 10: "large", 9: "large middle", 4: "large middle small", 1: "large middle small"} {
		kept, gaps := fitNotRun(list, room, nil)
		var hosts []string
		for _, g := range gaps {
			hosts = append(hosts, g.Host)
		}
		if got := strings.Join(hosts, " "); got != want || (room > 1 && len(kept) > room) || len(kept) < 2 {
			t.Errorf("room %d: gaps %q, %d kept; want %q", room, got, len(kept), want)
		}
	}
}

// Several runs of one task share the room of the list.
func TestTheRunsOfATaskShareTheList(t *testing.T) {
	set := runchecks.New()
	set.AddNotRun(slices.Repeat([]runlog.NotRun{{Check: "x", Hosts: []string{"h"}}}, runlog.MaxNotRun-1), 0)
	if set.Room() != 1 {
		t.Fatalf("room %d", set.Room())
	}
}

// A template whose id cannot be read is listed under the name of its file,
// which its findings may not carry: without an answer, any check may be the one.
func TestACheckWithoutAKnownIDMakesTheListShort(t *testing.T) {
	dir := t.TempDir()
	put := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	named := put("named.yaml", "id: its-id\n")
	noID, gone := put("no-id.yaml", "info: {}\n"), filepath.Join(dir, "gone.yaml")
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	if err := os.WriteFile(outside, []byte("id: other\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const u = "http://a.example.com/x"
	empty := &egress.NoAnswer{Key: testKey, Requests: []egress.Undelivered{}}
	for _, c := range []struct {
		name string
		line string
		list []egress.Undelivered
		want string
		// short: the platform takes any check for one without an answer.
		short bool
	}{
		{name: "known, no answer", line: line(named, u, "", timeout), want: "its-id@a.example.com"},
		{name: "an id in place of a file, no answer", line: line("by-id", u, "", timeout), want: "by-id@a.example.com"},
		{name: "known, not sent", line: typedLine("tcp", named, "a.example.com", "a.example.com:21", "none"), want: "its-id@"},
		{name: "no id, answered", line: line(noID, u, "", "none")},
		{name: "gone, answered", line: line(gone, u, "", "none")},
		{name: "no id, no answer", line: line(noID, u, "", timeout), want: "no-id@a.example.com", short: true},
		{name: "gone, no answer", line: line(gone, u, "", timeout), want: "gone@a.example.com", short: true},
		{name: "outside the run's directories, no answer", line: line(outside, u, "", timeout), want: "outside@a.example.com", short: true},
		{name: "no id, one of two answered", line: line(noID, u, "", "none") + line(noID, u, "", timeout), want: "no-id@a.example.com", short: true},
		{name: "no id, not sent", line: typedLine("tcp", noID, "a.example.com", "a.example.com:21", "none"), want: "no-id@", short: true},
		{name: "no id, the relay answered", line: line(noID, u, "", "none"), list: []egress.Undelivered{undelivered(t, u, 1)}, want: "no-id@a.example.com", short: true},
	} {
		list := &egress.NoAnswer{Key: testKey, Requests: append([]egress.Undelivered{}, c.list...)}
		s, _ := tracedRunIn(t, dir, empty, list, c.line)
		if got := withoutAnswer(s); got != c.want || short(s) != c.short {
			t.Errorf("%s: %q (short %v), want %q, %v", c.name, got, short(s), c.want, c.short)
		}
	}
}
