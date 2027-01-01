package nuclei

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/openctemio/sdk-go/pkg/core"
	"gopkg.in/yaml.v3"
)

// keySamples are invented values in each kind's format (built at run time, so
// no source line looks like a key), and text that only resembles one.
func keySamples() map[string]struct{ page, value, not string } {
	a := func(n int) string { return strings.Repeat("a1", n)[:n] }
	digits := "1000000001"
	uuid := a(8) + "-" + a(4) + "-" + a(4) + "-" + a(4) + "-" + a(12)
	s := map[string]struct{ page, value, not string }{}
	add := func(kind, before, value, not string) {
		s["openctem-exposed-"+kind] = struct{ page, value, not string }{before + value + `"`, value, not}
	}
	add("github-token", `k="`, "ghp_"+a(36), "ghp_"+a(8))
	add("gitlab-token", `k="`, "glpat-"+a(20), "glpat-"+a(8))
	add("mapbox-token", `k="`, "sk."+"eyJ1Ijoi"+a(20)+"."+a(22), "pk."+"eyJ1Ijoi"+a(20)+"."+a(22))
	add("npm-token", `k="`, "npm_"+a(36), "npm_"+a(10))
	add("rubygems-key", `k="`, "rubygems_"+a(48), "rubygems_"+a(12))
	add("slack-bot-token", `k="`, "xoxb-"+digits+"-"+digits+"-"+a(24), "xoxb-your-token-here")
	add("slack-user-token", `k="`, "xoxp-"+digits+"-"+digits+"-"+digits+"-"+a(32), "xoxp-1-2-3")
	add("sonar-token", `sonar.token="`, a(40), `sha1="`+a(40)+`"`)
	add("square-token", `k="`, "EAAAl"+a(59), "EAAAl...")
	add("stackhawk-key", `k="`, "hawk."+a(20)+"."+a(20), "hawk."+a(4)+"."+a(4))
	add("telegram-bot-token", `k="`, "123456789:AA"+a(33), "12:AAbb")
	add("zenscrape-key", `zenscrape_key="`, uuid, `id="`+uuid+`"`)
	add("zenserp-key", `https://app.zenserp.com/api/v2/search?apikey=`, uuid, `id="`+uuid+`"`)
	return s
}

const sourceMapID = "openctem-exposed-sourcemap"

func TestWebKeyChecksMatchTheirFormat(t *testing.T) {
	samples := keySamples()
	ids := slices.DeleteFunc(webCheckIDs(), func(id string) bool {
		return id == sourceMapID || !strings.HasPrefix(id, "openctem-exposed-")
	})
	if len(ids) != len(samples) {
		t.Fatalf("web checks = %d, samples = %d", len(ids), len(samples))
	}
	for _, id := range ids {
		sample, ok := samples[id]
		if !ok {
			t.Fatalf("%s: no sample", id)
		}
		raw, _ := BuiltinTemplate(id)
		var doc struct {
			HTTP []struct {
				Method     string
				Path       []string
				Extractors []struct{ Regex []string }
			}
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		// One request, of the page itself.
		if len(doc.HTTP) != 1 || doc.HTTP[0].Method != "GET" || strings.Join(doc.HTTP[0].Path, " ") != "{{BaseURL}}" {
			t.Errorf("%s: requests %+v", id, doc.HTTP)
		}
		found := func(page string) string {
			for _, p := range doc.HTTP[0].Extractors[0].Regex {
				if m := regexp.MustCompile(p).FindStringSubmatch(page); m != nil {
					return m[1]
				}
			}
			return ""
		}
		if got := found(sample.page); got != sample.value {
			t.Errorf("%s: matched %q, want %q", id, got, sample.value)
		}
		if got := found(sample.not); got != "" {
			t.Errorf("%s: matched %q in a look-alike", id, got)
		}
		if v := checkTemplate(raw); v.off || v.bad {
			t.Errorf("%s: off=%v bad=%v", id, v.off, v.bad)
		}
	}
}

// The checks are added to a scan of the sensor's own set, and to nothing that
// selects its own templates.
func TestWebChecksJoinTheSensorsOwnRun(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*Scanner)
		want   bool
	}{
		"own set":   {func(*Scanner) {}, true},
		"templates": {func(s *Scanner) { s.Templates = []string{s.TemplateDir} }, false},
		"workflows": {func(s *Scanner) { s.Workflows = []string{s.TemplateDir} }, false},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, record, certs := ruleSourcesScanner(t)
			tc.change(s)
			if _, err := s.Scan(context.Background(), "https://example.com", &core.ScanOptions{}); err != nil {
				t.Fatal(err)
			}
			args, err := os.ReadFile(record)
			if err != nil {
				t.Fatal(err)
			}
			cert, _ := os.ReadFile(certs)
			if got := strings.Contains(string(args), "nuclei-signed"); got != tc.want {
				t.Errorf("checks loaded = %v, want %v: %s", got, tc.want, args)
			}
			if got := len(cert) > 0; got != tc.want {
				t.Errorf("certificate given = %v, want %v", got, tc.want)
			}
		})
	}
}

// With the real nuclei: each key on a page is reported, masked, as the
// platform's own rule, by a scan that asks the target for the page only.
func TestRealNucleiExposedKeyChecks(t *testing.T) {
	bin := os.Getenv("NUCLEI_REAL_BIN")
	if bin == "" {
		t.Skip("NUCLEI_REAL_BIN is not set")
	}
	samples := keySamples()
	var page strings.Builder
	for _, s := range samples {
		page.WriteString(s.page + "\n")
	}
	var mu sync.Mutex
	paths := map[string]bool{}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths[r.Method+" "+r.URL.RequestURI()] = true
		mu.Unlock()
		_, _ = w.Write([]byte(page.String()))
	}))
	defer target.Close()

	set := platformSet(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("OPENCTEM_EGRESS_PROXY", "")
	s := NewScanner()
	s.Binary = bin
	s.TemplateDir = set
	s.DisableUpdateCheck = true
	// The other web checks ask for more than the page; leave only the key
	// checks.
	s.ExcludeIDs = []string{sourceMapID}
	for _, public := range replacedChecks {
		s.ExcludeIDs = append(s.ExcludeIDs, public)
	}
	res, err := s.Scan(context.Background(), target.URL, &core.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.RawOutput)
	for id := range samples {
		if !strings.Contains(out, `"`+id+`"`) {
			t.Errorf("%s did not report", id)
		}
	}
	if strings.Contains(out, "tenant") {
		t.Errorf("reported as the organization's own: %s", out)
	}
	report := string(parse(t, res.RawOutput))
	for id, sample := range samples {
		if strings.Contains(report, sample.value) || strings.Contains(out, sample.value) {
			t.Errorf("%s: the value leaves the sensor", id)
		}
	}
	for p := range paths {
		if p != "GET /" {
			t.Errorf("the target was also asked %q", p)
		}
	}
}

// With the real nuclei: a source map next to a script of the target is
// reported, and a script on another host is never asked for.
func TestRealNucleiSourceMapStaysOnTarget(t *testing.T) {
	bin := os.Getenv("NUCLEI_REAL_BIN")
	if bin == "" {
		t.Skip("NUCLEI_REAL_BIN is not set")
	}
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	away := strings.TrimPrefix(other.URL, "http://")
	for name, tc := range map[string]struct {
		script string
		served bool
		want   bool
	}{
		"absolute path":     {"/static/app.js", true, true},
		"relative path":     {"static/app.js", true, true},
		"second script":     {`/static/vendor.js"></script><script src="/static/app.js`, true, true},
		"no map":            {"/static/app.js", false, false},
		"another host":      {"//" + away + "/static/app.js", true, false},
		"another host, url": {other.URL + "/static/app.js", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/":
					_, _ = w.Write([]byte(`<script src="` + tc.script + `"></script>`))
				case r.URL.Path == "/static/app.js.map" && tc.served:
					_, _ = w.Write([]byte(`{"version":3,"sources":["a.ts"],"mappings":"AAAA"}`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer target.Close()
			set := platformSet(t)
			t.Setenv("HOME", t.TempDir())
			t.Setenv("OPENCTEM_EGRESS_PROXY", "")
			s := NewScanner()
			s.Binary, s.TemplateDir, s.DisableUpdateCheck = bin, set, true
			res, err := s.Scan(context.Background(), target.URL, &core.ScanOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(string(res.RawOutput), `"`+sourceMapID+`"`); got != tc.want {
				t.Errorf("reported = %v, want %v: %s", got, tc.want, res.RawOutput)
			}
		})
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("the other server got %d requests", n)
	}
}
