package nuclei

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func line(tpl, input, address, errText string) string {
	return fmt.Sprintf(`{"template":%q,"type":"http","input":%q,"address":%q,"error":%q,"kind":"x"}`+"\n", tpl, input, address, errText)
}

// unanswered is what the trace reports, "check@host".
func unanswered(t *testing.T, lines ...string) ([]string, int) {
	t.Helper()
	c := &checkTrace{templates: map[string]bool{}, answered: map[tracedPair]bool{}, lost: map[string]bool{}}
	c.read(strings.NewReader(strings.Join(lines, "")))
	ids := map[string]string{}
	for tpl := range c.templates {
		ids[tpl] = tpl
	}
	list, total := c.notRun(ids)
	var out []string
	for _, n := range list {
		out = append(out, n.Check+"@"+strings.Join(n.Hosts, ","))
	}
	slices.Sort(out)
	return out, total
}

const timeout = `cause="i/o timeout"`

func TestATemplateNoneOfWhoseRequestsWasAnsweredDidNotRun(t *testing.T) {
	got, total := unanswered(t,
		line("all-failed", "http://a.example.com/x", "192.0.2.1:80", timeout),
		line("all-failed", "http://a.example.com/y", "192.0.2.1:80", `cause="unexpected EOF"`),
		// Another host answered: that says nothing about the first.
		line("all-failed", "http://b.example.com/x", "192.0.2.1:80", "none"),
		line("one-answered", "http://a.example.com/x", "", timeout),
		line("one-answered", "http://a.example.com/y", "", "none"),
		line("port-closed", "a.example.com", "a.example.com:21", "port closed or filtered"),
		line("refused", "a.example.com", "a.example.com:22", "connection refused"),
		line("tool-error", "https://[2001:db8::1]:8443/x", "", `cause="invalid Host header"`),
	)
	want := []string{"all-failed@a.example.com", "tool-error@2001:db8::1"}
	if !slices.Equal(got, want) || total != len(want) {
		t.Fatalf("got %v (total %d), want %v", got, total, want)
	}
}

// What cannot be read is never taken for an answer.
func TestATraceLineThatWasCutIsNotAnAnswer(t *testing.T) {
	long := strings.Repeat("x", 2*traceLineBytes)
	got, total := unanswered(t,
		line("ok", "http://a.example.com/", "", "none"),
		line("cut", "http://a.example.com/"+long, "", "none"),
		line("no-host", "%%%", "", timeout),
		line("no-host-answered", "%%%", "", "none"),
	)
	want := []string{"cut@a.example.com", "no-host@a.example.com"}
	if !slices.Equal(got, want) || total != len(want) {
		t.Fatalf("got %v (total %d), want %v", got, total, want)
	}
}

func TestTraceHost(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"http://A.example.com:8080/x?y=http://z", "192.0.2.1:8080"}: "a.example.com",
		{"https://user@a.example.com?q", ""}:                         "a.example.com",
		{"192.0.2.1", "192.0.2.1:21"}:                                "192.0.2.1",
		{"192.0.2.1", "192.0.2.1:"}:                                  "192.0.2.1",
		{"a.example.com:21", ""}:                                     "a.example.com",
		{"", ""}:                                                     "",
	} {
		if got := traceHost(in[0], in[1]); got != want {
			t.Errorf("%v: %q, want %q", in, got, want)
		}
	}
}
