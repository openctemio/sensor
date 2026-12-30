//go:build linux

package nuclei

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/runlog"
	"github.com/openctemio/sdk-go/pkg/tool"
	"github.com/openctemio/sensor/internal/egressenv"
	"github.com/openctemio/sensor/internal/toolrun"
)

func validateOutput(t *testing.T, out string) *ValidateResult {
	t.Helper()
	res, err := ValidateSingleTemplateResult(&core.ExecResult{Stdout: []byte(out)}, nil, ValidateOptions{Target: "http://a.example.com", TemplateID: "x"})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// nuclei writes a line per request, so no line is no request: nothing is
// known about the target.
func TestARecheckWithoutAResultLineIsNoVerdict(t *testing.T) {
	for _, proxy := range []string{"", "http://127.0.0.1:3128"} {
		t.Setenv(egressenv.EnvProxy, proxy)
		for _, out := range []string{"", "\n", "not a result\n"} {
			if res := validateOutput(t, out); res.Outcome != OutcomeInconclusive || res.Code != tool.CodeNoVerdict {
				t.Errorf("proxy %q, output %q: %+v", proxy, out, res)
			}
		}
	}
}

// A page the task's relay answered itself is not the target's answer, also
// when a template matches it.
func TestARecheckTheRelayAnsweredIsNoVerdict(t *testing.T) {
	line := func(status, header string, matched bool) string {
		m := "false"
		if matched {
			m = "true"
		}
		return `{"template-id":"x","info":{"name":"x","severity":"info"},"type":"http","host":"a.example.com","matched-at":"http://a.example.com/x","matcher-status":` + m +
			`,"request":"GET /x HTTP/1.1\r\nHost: a.example.com\r\n\r\n","response":"HTTP/1.1 ` + status + `\r\nContent-Type: text/plain\r\n` + header + `\r\nfrom the page: x-openctem-egress: failed"}` + "\n"
	}
	t.Setenv(egressenv.EnvProxy, "http://127.0.0.1:3128")
	for _, status := range []string{"502 Bad Gateway", "503 Service Unavailable", "403 Forbidden"} {
		for _, matched := range []bool{false, true} {
			res := validateOutput(t, line(status, `X-Openctem-Egress: failed\r\n`, matched))
			if res.Outcome != OutcomeInconclusive || len(res.EvidenceItems) != 0 || !strings.Contains(res.Summary, "no answer from the target") {
				t.Errorf("%s, matched %v: %+v", status, matched, res)
			}
			for _, r := range res.Requests {
				if r.Matched || r.Status != 0 || r.Error == "" {
					t.Errorf("%s: request %+v", status, r)
				}
			}
		}
		// The target's own page with that status is its answer.
		if res := validateOutput(t, line(status, "", false)); res.Outcome != OutcomeNotDetected {
			t.Errorf("the target's %s: %+v", status, res)
		}
	}
	// A task without a relay has no such page.
	t.Setenv(egressenv.EnvProxy, "")
	if res := validateOutput(t, line("200 OK", `X-Openctem-Egress: failed\r\n`, true)); res.Outcome != OutcomeDetected {
		t.Errorf("not confined: %+v", res)
	}
}

// The run log lists a re-check as run only when it came to a result.
func TestARecheckWithoutAResultIsNotListedAsRun(t *testing.T) {
	bin := fakeNucleiBin(t)
	t.Setenv(toolrun.EnvRuntime, "")
	check := func(o ValidateOptions) runlog.Summary {
		t.Helper()
		rec := runlog.NewRecorder()
		_, _ = ValidateSingleTemplate(runlog.WithRecorder(context.Background(), rec), o)
		return rec.Summary()
	}
	for id, ran := range map[string]bool{"clean-detect": true, "clean-nomatch": true, "exit-two": false, "req-error": false, "not-installed": false} {
		s := check(ValidateOptions{Target: "http://t.example.com:8080/a", TemplateID: id, Binary: bin})
		if got := slices.Contains(s.Checks, id); got != ran {
			t.Errorf("%s: listed as run %v, want %v", id, got, ran)
		}
		if got := len(s.ChecksNotRun) == 1 && slices.Equal(s.ChecksNotRun[0].Hosts, []string{"t.example.com"}); got == ran {
			t.Errorf("%s: without a result: %+v", id, s.ChecksNotRun)
		}
	}
	// A task that does not start ran nothing.
	toolrun.SetAdmission(denyPolicy{deny: "refused.example"}, tool.Daemon)
	t.Cleanup(func() { toolrun.SetAdmission(nil, "") })
	if s := check(ValidateOptions{Target: "http://refused.example", TemplateID: "clean-detect", Binary: bin}); len(s.Checks) != 0 {
		t.Errorf("a task that did not start lists %v", s.Checks)
	}
}

// nuclei names a group of joined templates, not its members: the group's
// name is no check that ran.
func TestAGroupOfTemplatesIsNotListedAsRun(t *testing.T) {
	rec := runlog.NewRecorder()
	ctx := runlog.WithRecorder(context.Background(), rec)
	tr := startCheckTrace(ctx)
	if tr == nil {
		t.Fatal("no trace")
	}
	group := "cluster-" + strings.Repeat("0a", 32)
	if err := os.WriteFile(tr.path, []byte(line(group, "http://a.example.com/", "", "none")+line("cluster-panel", "http://a.example.com/", "", "none")), 0o600); err != nil {
		t.Fatal(err)
	}
	tr.finish(ctx, annotation{})
	if got := rec.Summary().Checks; !slices.Equal(got, []string{"cluster-panel"}) {
		t.Fatalf("checks %v", got)
	}
}
