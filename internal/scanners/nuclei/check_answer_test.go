package nuclei

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func line(tpl, input, address, errText string) string {
	return typedLine("http", tpl, input, address, errText)
}

func typedLine(typ, tpl, input, address, errText string) string {
	return fmt.Sprintf(`{"template":%q,"type":%q,"input":%q,"address":%q,"error":%q,"kind":"x"}`+"\n", tpl, typ, input, address, errText)
}

// unanswered is what the trace reports, "check@host".
func unanswered(t *testing.T, lines ...string) ([]string, int) {
	t.Helper()
	return unansweredOf(&checkTrace{templates: map[string]bool{}, answered: map[tracedPort]bool{}, lost: map[string]bool{}}, lines...)
}

func unansweredOf(c *checkTrace, lines ...string) ([]string, int) {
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
		// Another port of the host answered: the finding may be of the first.
		line("one-port-silent", "https://a.example.com:8443/x", "", timeout),
		line("one-port-silent", "https://a.example.com/x", "", "none"),
		line("port-closed", "a.example.com", "a.example.com:21", "port closed or filtered"),
		line("refused", "a.example.com", "a.example.com:22", "connection refused"),
		line("tool-error", "https://[2001:db8::1]:8443/x", "", `cause="invalid Host header"`),
	)
	want := []string{"all-failed@a.example.com", "one-port-silent@a.example.com", "tool-error@2001:db8::1"}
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

func TestTraceDestHost(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"http://A.example.com:8080/x?y=http://z", "192.0.2.1:8080"}: "a.example.com",
		{"https://user@a.example.com?q", ""}:                         "a.example.com",
		{"192.0.2.1", "192.0.2.1:21"}:                                "192.0.2.1",
		{"192.0.2.1", "192.0.2.1:"}:                                  "192.0.2.1",
		{"a.example.com:21", ""}:                                     "a.example.com",
		{"", ""}:                                                     "",
	} {
		if got, _, _ := traceDest(in[0], in[1]); got != want {
			t.Errorf("%v: %q, want %q", in, got, want)
		}
	}
}

// A confined run sends only web checks. nuclei calls the others' ports
// closed, which is no answer: nothing was asked.
func TestACheckThatCannotLeaveTheSensorDidNotRun(t *testing.T) {
	lines := []string{
		typedLine("tcp", "ftp", "a.example.com", "a.example.com:21", "port closed or filtered"),
		typedLine("tcp", "ftp", "b.example.com", "b.example.com:21", "none"),
		typedLine("javascript", "redis", "a.example.com:6379", "a.example.com:6379", "connection refused"),
		typedLine("", "no-type", "http://a.example.com", "", "none"),
		typedLine("something-new", "new-type", "http://a.example.com", "", "none"),
		// One part of the check was answered, the other never left.
		typedLine("http", "two-parts", "http://a.example.com", "", "none"),
		typedLine("dns", "two-parts", "a.example.com", "", timeout),
		typedLine("dns", "cut", "a.example.com"+strings.Repeat("x", 2*traceLineBytes), "", "none"),
		typedLine("http", "web", "http://a.example.com", "", "none"),
		typedLine("headless", "browser", "http://a.example.com", "", "none"),
		typedLine("http", "web-silent", "http://a.example.com", "", timeout),
	}
	c := &checkTrace{templates: map[string]bool{}, answered: map[tracedPort]bool{}, lost: map[string]bool{}, confined: true, unsent: map[string]bool{}}
	got, total := unansweredOf(c, lines...)
	want := []string{"cut@", "ftp@", "new-type@", "no-type@", "redis@", "two-parts@", "web-silent@a.example.com"}
	if !slices.Equal(got, want) || total != len(want) {
		t.Fatalf("confined: got %v (total %d), want %v", got, total, want)
	}
	// The same lines of a run that is not confined are answers.
	if got, _ := unanswered(t, lines[:4]...); len(got) != 0 {
		t.Fatalf("not confined: %v", got)
	}
}
