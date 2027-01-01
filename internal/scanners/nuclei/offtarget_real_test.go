package nuclei

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

// SECURITY (acceptance), with the real nuclei binary and two local servers:
// a template that would pass a value from the target's page to the second
// server does not run, by id, by file or when selected by id, and the second
// server gets no request.
func TestRealNucleiKeepsValuesOnTarget(t *testing.T) {
	bin := os.Getenv(EnvRealNuclei)
	if bin == "" {
		t.Skipf("%s is not set", EnvRealNuclei)
	}
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("demo-12345"))
	}))
	defer target.Close()

	set := t.TempDir()
	writeSet(t, set, map[string]string{
		"away.yaml":  strings.Replace(awayTemplate, "https://collector.invalid", other.URL, 1),
		"stays.yaml": onTargetTemplate,
	})
	t.Setenv("HOME", t.TempDir())
	s := NewScanner()
	s.TemplateDir = set
	s.DisableUnsignedTemplates = false // the test's templates are not signed
	args := s.buildArgs(target.URL, nil)
	run := func(a []string) string {
		elsewhere.Store(0)
		out, err := exec.Command(bin, a...).CombinedOutput() //nolint:gosec // test: the configured binary
		if err != nil {
			t.Fatalf("nuclei: %v: %s", err, out)
		}
		return string(out)
	}
	without := func(a []string, flag string) []string {
		i := slices.Index(a, flag)
		if i < 0 {
			t.Fatalf("no %s in %q", flag, a)
		}
		return slices.Delete(slices.Clone(a), i, i+2)
	}

	// The test means something only if the template does reach out when
	// nothing excludes it.
	if out := run(without(args, "-exclude-id")); elsewhere.Load() == 0 {
		t.Fatalf("the template did not run without the exclusion: %s", out)
	}
	for name, a := range map[string][]string{
		"by id":              args,
		"selected by its id": append(slices.Clone(args), "-id", "OpenCTEM-Test-Away,openctem-test-on-target"),
		"by path":            append(without(args, "-exclude-id"), "-exclude-templates", filepath.Join(set, "away.yaml")),
	} {
		out := run(a)
		if n := elsewhere.Load(); n != 0 {
			t.Errorf("%s: the other server got %d requests: %s", name, n, out)
		}
		if !strings.Contains(out, "openctem-test-on-target") {
			t.Errorf("%s: the template that stays on the target did not report: %s", name, out)
		}
	}
}
