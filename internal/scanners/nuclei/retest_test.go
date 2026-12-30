package nuclei

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/runlog"
	"github.com/openctemio/sdk-go/pkg/tool"
	"github.com/openctemio/sensor/internal/toolrun"
)

// A retest of nuclei findings runs out of process: a finding whose template
// matches again is still present, one whose template ran on the reachable
// target and did not match is fixed, one whose template cannot run is
// unverifiable, and every finding on an unreachable target is unverifiable,
// never fixed.
func TestRetestNucleiFindings(t *testing.T) {
	t.Setenv(toolrun.EnvRuntime, "")
	bin := fakeNucleiBin(t)
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = up.Close() }()
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	down, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	downAddr := down.Addr().String()
	_ = down.Close()

	task := tool.Task{
		ID: "retest-1",
		Targets: []tool.Target{
			{Ref: "t1", Value: "http://" + up.Addr().String()},
			{Ref: "t2", Value: "http://" + downAddr},
		},
		Retest: []tool.RetestItem{
			{Ref: "f-detect", Target: "t1", Kind: tool.RetestFinding, RuleID: "clean-detect"},
			{Ref: "f-nomatch", Target: "t1", Kind: tool.RetestFinding, RuleID: "clean-nomatch"},
			{Ref: "f-notinstalled", Target: "t1", Kind: tool.RetestFinding, RuleID: "not-installed"},
			{Ref: "f-down", Target: "t2", Kind: tool.RetestFinding, RuleID: "clean-nomatch"},
			{Ref: "f-excluded", Target: "t1", Kind: tool.RetestFinding, RuleID: "activemq-upload"},
			{Ref: "f-class", Target: "t1", Kind: tool.RetestFinding, RuleID: "wp-brute-force-login"},
		},
	}
	rec := runlog.NewRecorder()
	out, err := Retest(runlog.WithRecorder(context.Background(), rec), ValidateOptions{Binary: bin, Target: "http://ignored.example", TemplateID: "ignored"}, task)
	if err != nil {
		t.Fatal(err)
	}
	// The job's run log lists the templates that were sent, no other.
	if checks := rec.Summary().Checks; !slices.Equal(checks, []string{"clean-detect", "clean-nomatch"}) {
		t.Errorf("checks in the run log: %v", checks)
	}
	// The others are listed as checks without a result, by host: clean-nomatch
	// ran on one target and could not on the one that is down.
	var none []string
	for _, n := range rec.Summary().ChecksNotRun {
		if len(n.Hosts) != 1 || n.Hosts[0] == "" {
			t.Errorf("%s: hosts %v", n.Check, n.Hosts)
		}
		none = append(none, n.Check)
	}
	slices.Sort(none)
	if !slices.Equal(none, []string{"activemq-upload", "clean-nomatch", "not-installed", "wp-brute-force-login"}) {
		t.Errorf("checks without a result: %v", none)
	}
	got := map[string]tool.Verdict{}
	for _, v := range out.Verdicts {
		got[v.Ref] = v.Verdict
	}
	want := map[string]tool.Verdict{
		"f-detect": tool.StillPresent, "f-nomatch": tool.Fixed, "f-notinstalled": tool.Unverifiable, "f-down": tool.Unverifiable,
		"f-excluded": tool.Unverifiable, "f-class": tool.Unverifiable,
	}
	for ref, v := range want {
		if got[ref] != v {
			t.Errorf("%s: %s, want %s (verdicts %+v, stderr %s)", ref, got[ref], v, out.Verdicts, out.Stderr)
		}
	}
	// An item that could not run says why in a code.
	wantCode := map[string]tool.VerdictCode{
		"f-notinstalled": tool.CodeTemplateNotFound, "f-down": tool.CodeTargetUnreachable,
		"f-excluded": tool.CodeExcludedByPolicy, "f-class": tool.CodeExcludedByPolicy,
	}
	for _, v := range out.Verdicts {
		if v.Verdict == tool.Unverifiable && v.Code != wantCode[v.Ref] {
			t.Errorf("%s: code %q, want %q (%s)", v.Ref, v.Code, wantCode[v.Ref], v.Detail)
		}
	}
	// An item on a target the sensor could not connect to says why; it is
	// never a bare "no verdict".
	for _, v := range out.Verdicts {
		if v.Ref == "f-down" && !strings.Contains(v.Detail, "could not connect") {
			t.Errorf("f-down detail = %q", v.Detail)
		}
	}
	if len(out.Report.Findings) != 0 {
		t.Fatalf("a retest delivered findings: %+v", out.Report.Findings)
	}
	// The verdict carries each request the run made, so the platform can
	// judge the finding's own endpoint.
	for _, v := range out.Verdicts {
		if (v.Ref == "f-nomatch" || v.Ref == "f-detect") && len(v.Requests) == 0 {
			t.Errorf("%s: no per-request results in the verdict", v.Ref)
		}
	}
	// "fixed" stands on the attempt's answered exchange (-ms), which the
	// verdict carries to the platform.
	for _, v := range out.Verdicts {
		if v.Ref == "f-nomatch" && (len(v.Evidence) == 0 || v.Evidence[0].HTTP == nil || v.Evidence[0].HTTP.Response == nil) {
			t.Fatalf("f-nomatch: fixed without the attempt's exchange: %+v", v)
		}
	}
}

func TestValidateToolDeclaresRetest(t *testing.T) {
	if !ValidateTool.Manifest().Retest {
		t.Fatal("nuclei-validate must declare retest")
	}
	if _, ok := ValidateTool.(tool.Retester); !ok {
		t.Fatal("nuclei-validate has no retest handler")
	}
}
