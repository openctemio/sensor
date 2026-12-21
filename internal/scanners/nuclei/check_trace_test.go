//go:build unix

package nuclei

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/runlog"
	"github.com/openctemio/sensor/internal/toolrun"
)

// traceNuclei stands in for nuclei: it writes one trace line per template
// file it is given (-t), then one for a protocol logged by id and one far
// longer than a line may be, and matches nothing.
func traceNuclei(t *testing.T, exit string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "nuclei")
	script := `#!/bin/sh
trace=""
dirs=""
while [ $# -gt 0 ]; do
  case "$1" in
    -trace-log) trace="$2";;
    -t) dirs="$dirs $2";;
  esac
  shift
done
[ -n "$trace" ] || exit 9
for d in $dirs; do
  for f in "$d"/*.yaml; do
    printf '{"template":"%s","type":"http","input":"http://203.0.113.10/a?token=s3cret","error":"none"}\n' "$f"
    printf '{"template":"%s","type":"http","input":"http://203.0.113.10/b","error":"none"}\n' "$f"
  done
done > "$trace"
long=$(head -c 200000 /dev/zero | tr '\0' x)
printf '{"template":"tls-version","type":"ssl","input":"%s"}\nnot json\n' "$long" >> "$trace"
exit ` + exit + `
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func customTemplates(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for file, id := range map[string]string{"login.yaml": "admin-login", "b.yaml": `"backup-file"`} {
		body := "id: " + id + "\ninfo:\n  name: x\n  author: x\n  severity: low\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}/a\"]\n    matchers:\n      - type: status\n        status: [200]\n"
		if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// The job's run log lists the templates nuclei sent requests for, under
// their ids, although nothing matched; the ids do not reach the result.
func TestRunLogListsTheTemplatesThatRan(t *testing.T) {
	want := []string{"tenant:admin-login", "tenant:backup-file", "tls-version"}
	for _, mode := range []string{"in-process", ""} {
		for _, targets := range [][]string{{"http://203.0.113.10"}, {"http://203.0.113.10", "http://203.0.113.11", "http://203.0.113.12"}} {
			t.Setenv(toolrun.EnvRuntime, mode)
			rec := runlog.NewRecorder()
			ctx := runlog.WithRecorder(context.Background(), rec)
			s := scanner(traceNuclei(t, "0"))
			res, err := s.ScanTargets(ctx, targets, &core.ScanOptions{CustomTemplateDir: customTemplates(t), RuleSources: core.RuleSourcesTenant})
			if err != nil {
				t.Fatalf("%q: %v", mode, err)
			}
			sum := rec.Summary()
			if !slices.Equal(sum.Checks, want) || sum.ChecksTotal != len(want) {
				t.Fatalf("%q, %d targets: checks %v (total %d), want %v", mode, len(targets), sum.Checks, sum.ChecksTotal, want)
			}
			if out := string(res.RawOutput); strings.Contains(out, "run_checks") || strings.Contains(out, "s3cret") {
				t.Fatalf("the check list is on the report: %.300s", out)
			}
		}
	}
}

// A run that failed still sent its requests: they are listed.
func TestRunLogListsTheTemplatesOfAFailedRun(t *testing.T) {
	t.Setenv(toolrun.EnvRuntime, "")
	rec := runlog.NewRecorder()
	_, err := scanner(traceNuclei(t, "3")).Scan(runlog.WithRecorder(context.Background(), rec), "http://203.0.113.10",
		&core.ScanOptions{CustomTemplateDir: customTemplates(t), RuleSources: core.RuleSourcesTenant})
	if err == nil {
		t.Fatal("the run did not fail")
	}
	if got := rec.Summary().Checks; !slices.Contains(got, "tenant:admin-login") {
		t.Fatalf("checks %v", got)
	}
}

// SECURITY: a path in the trace that lies outside the run's template
// directories is never read; only its file name is used.
func TestCheckIDReadsOnlyTemplates(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	secret := filepath.Join(outside, "other.yaml")
	if err := os.WriteFile(secret, []byte("id: stolen\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "link.yaml")); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{secret: "other", filepath.Join(root, "link.yaml"): "link", "tls-version": "tls-version"} {
		if got := checkID(in, []string{root}, nil); got != want {
			t.Errorf("checkID(%s) = %q, want %q", in, got, want)
		}
	}
}
