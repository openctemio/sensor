//go:build linux

package nuclei

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/runlog"
	"github.com/openctemio/sdk-go/pkg/sensorkit/egress"
	"github.com/openctemio/sensor/internal/egressenv"
)

// tracedRun is the run log of a run whose trace holds lines.
func tracedRun(t *testing.T, lines ...string) runlog.Summary {
	t.Helper()
	rec := runlog.NewRecorder()
	ctx := runlog.WithRecorder(context.Background(), rec)
	tr := startCheckTrace(ctx)
	if tr == nil {
		t.Fatal("no trace")
	}
	if err := os.WriteFile(tr.path, []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	// The run was stopped: the relay is asked all the same.
	ended, cancel := context.WithCancel(ctx)
	cancel()
	tr.finish(ended, annotation{})
	return rec.Summary()
}

func withoutAnswer(s runlog.Summary) (out []string) {
	for _, n := range s.ChecksNotRun {
		out = append(out, n.Check+"@"+strings.Join(n.Hosts, ","))
	}
	return out
}

func relayThatSays(t *testing.T, status int, body string) {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != egress.NoAnswerPath {
			t.Errorf("the relay was asked %s", r.URL)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(s.Close)
	t.Setenv(egressenv.EnvProxy, s.URL)
}

// The relay's own page looks like an answer in the trace. A check that asked
// a port the relay never got an answer from has none, also when another port
// of the host answered it; a group of joined templates keeps its entry, so
// the platform knows that members of it were not answered on that host.
func TestACheckOnlyTheRelayAnsweredGotNoAnswer(t *testing.T) {
	group := "cluster-" + strings.Repeat("0a", 32)
	lines := []string{
		line("on-dead-port", "http://a.example.com:8080/x", "a.example.com:8080", "none"),
		line("on-both", "http://A.example.com:8080/x", "", "none"),
		line("on-both", "https://a.example.com/x", "", "none"),
		line("on-live-port", "https://a.example.com/x", "", "none"),
		line("other-host", "http://b.example.com/x", "", "none"),
		line("refused", "http://[2001:db8::1]/x", "", "none"),
		line("same-port-by-tls", "https://a.example.com:8080/x", "", "none"),
		line(group, "http://a.example.com:8080/", "", "none"),
	}
	relayThatSays(t, 200, `{"ports":["a.example.com:8080","[2001:db8::1]:80"]}`)
	s := tracedRun(t, lines...)
	want := []string{group + "@a.example.com", "on-both@a.example.com", "on-dead-port@a.example.com", "refused@2001:db8::1"}
	if got := withoutAnswer(s); !slices.Equal(got, want) || s.ChecksNotRunTotal != len(want) {
		t.Errorf("without an answer: %v (total %d), want %v", got, s.ChecksNotRunTotal, want)
	}
	if slices.Contains(s.Checks, group) {
		t.Errorf("the group is listed as a check: %v", s.Checks)
	}

	// Every port answered: the list is there, empty and whole.
	relayThatSays(t, 200, `{"ports":[]}`)
	if s := tracedRun(t, lines...); s.ChecksNotRun == nil || len(s.ChecksNotRun) != 0 || s.ChecksNotRunTotal != 0 {
		t.Errorf("every port answered: %v (total %d)", withoutAnswer(s), s.ChecksNotRunTotal)
	}

	// A relay that does not know all, or does not say: the list is short.
	for name, r := range map[string]struct {
		status int
		body   string
	}{"short": {200, `{"ports":[],"short":true}`}, "an older relay": {400, "malformed"}, "no list": {200, "{}"}} {
		relayThatSays(t, r.status, r.body)
		if s := tracedRun(t, lines...); s.ChecksNotRun == nil || s.ChecksNotRunTotal <= len(s.ChecksNotRun) {
			t.Errorf("%s: %v (total %d)", name, withoutAnswer(s), s.ChecksNotRunTotal)
		}
	}
	// A run that is not confined has no relay: nothing is asked.
	t.Setenv(egressenv.EnvProxy, "")
	if s := tracedRun(t, lines...); len(s.ChecksNotRun) != 0 || s.ChecksNotRunTotal != 0 {
		t.Errorf("not confined: %v (total %d)", withoutAnswer(s), s.ChecksNotRunTotal)
	}
}
