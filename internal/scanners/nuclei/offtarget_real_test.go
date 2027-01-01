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

	set, outside := t.TempDir(), t.TempDir()
	away := strings.Replace(awayTemplate, "https://collector.invalid", other.URL, 1)
	writeSet(t, set, map[string]string{
		"away.yaml":  away,
		"stays.yaml": onTargetTemplate,
	})
	writeSet(t, outside, map[string]string{"away.yaml": away})
	// workflow is a workflow file that loads the template at path, directly
	// and after a match of the other one.
	workflow := func(path string) string {
		dir := t.TempDir()
		writeSet(t, dir, map[string]string{"flow.yaml": "id: openctem-test-flow\ninfo: {name: flow, author: openctem, severity: info}\n" +
			"workflows:\n  - template: " + path + "\n  - template: " + filepath.Join(set, "stays.yaml") +
			"\n    subtemplates:\n      - template: " + path + "\n"})
		return filepath.Join(dir, "flow.yaml")
	}
	t.Setenv("HOME", t.TempDir())
	s := NewScanner()
	s.TemplateDir = set
	// The test's templates are not signed.
	s.DisableUnsignedTemplates = false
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
	// An id excluded also stays out of a workflow that loads the file,
	// wherever the file is.
	for name, path := range map[string]string{"in the set": set, "outside the set": outside} {
		a := append(slices.Clone(args), "-w", workflow(filepath.Join(path, "away.yaml")))
		if out := run(without(a, "-exclude-id")); elsewhere.Load() == 0 {
			t.Fatalf("workflow, %s: did not run without the exclusion: %s", name, out)
		}
		if out := run(a); elsewhere.Load() != 0 {
			t.Errorf("workflow, %s: the other server got %d requests: %s", name, elsewhere.Load(), out)
		}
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

// SECURITY (acceptance), with the real nuclei binary: a value that starts with
// "/" and is written right after the target's address stays on the target,
// also when it reads like another host.
func TestRealNucleiSlashValueStaysOnTarget(t *testing.T) {
	bin := os.Getenv(EnvRealNuclei)
	if bin == "" {
		t.Skipf("%s is not set", EnvRealNuclei)
	}
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	value := "//" + strings.TrimPrefix(other.URL, "http://") + "/x"
	var followed atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			followed.Store(r.URL.Path)
		}
		_, _ = w.Write([]byte(`next="` + value + `"`))
	}))
	defer target.Close()

	set := t.TempDir()
	for name, address := range map[string]string{"base": "{{BaseURL}}", "root": "{{RootURL}}"} {
		raw := "id: openctem-test-" + name + "\ninfo: {name: slash, author: openctem, severity: info}\nflow: http(1) && http(2)\n" +
			"http:\n  - path: ['{{BaseURL}}']\n    extractors:\n      - {type: regex, name: p, internal: true, group: 1, regex: ['next=\"(/[^\"]+)\"']}\n" +
			"  - path: ['" + address + "{{p}}']\n    matchers:\n      - {type: status, status: [200]}\n"
		if v := checkTemplate([]byte(raw)); v.off || v.bad {
			t.Fatalf("%s: off=%v bad=%v, want it to run", name, v.off, v.bad)
		}
		writeSet(t, set, map[string]string{name + ".yaml": raw})
	}
	t.Setenv("HOME", t.TempDir())
	s := NewScanner()
	s.TemplateDir = set
	// The test's templates are not signed.
	s.DisableUnsignedTemplates = false
	out, err := exec.Command(bin, s.buildArgs(target.URL, nil)...).CombinedOutput() //nolint:gosec // test: the configured binary
	if err != nil {
		t.Fatalf("nuclei: %v: %s", err, out)
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("the other server got %d requests: %s", n, out)
	}
	if p, _ := followed.Load().(string); p != value {
		t.Errorf("the target was asked for %q, want %q: %s", p, value, out)
	}
	for _, id := range []string{"openctem-test-base", "openctem-test-root"} {
		if !strings.Contains(string(out), id) {
			t.Errorf("%s did not report: %s", id, out)
		}
	}
}
