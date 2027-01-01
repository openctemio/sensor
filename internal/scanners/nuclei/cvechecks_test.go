package nuclei

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/openctemio/sdk-go/pkg/core"
)

// The sensor's own versions of checks whose public templates do not run.
// Each is reported under the public id, so a finding stays the same finding.

// standIns are local servers that behave like a vulnerable and a fixed
// product, as far as a check can see. away is an address that is not the
// target; their pages name it where a check reads a path.
var standIns = map[string]struct {
	id, cve string
	app     func(fixed bool, away string) http.HandlerFunc
}{
	"next middleware, protected root": {"CVE-2025-29927", "cve-2025-29927", func(fixed bool, _ string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !fixed && strings.Contains(r.Header.Get("X-Middleware-Subrequest"), "middleware:middleware") {
				_, _ = w.Write([]byte("private page"))
				return
			}
			w.Header().Set("X-Nextjs-Redirect", "/login")
			w.Header().Set("Location", "/login")
			w.WriteHeader(http.StatusTemporaryRedirect)
		}
	}},
	"next middleware, protected link": {"CVE-2025-29927", "cve-2025-29927", func(fixed bool, away string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				_, _ = w.Write([]byte(`<a href="//` + away + `/x">a</a><a href="http://` + away + `/x">b</a>` +
					`<a href="/about">c</a><a href="/panel">d</a>`))
			case "/panel":
				if !fixed && strings.Contains(r.Header.Get("X-Middleware-Subrequest"), "middleware:middleware") {
					_, _ = w.Write([]byte("private page"))
					return
				}
				w.Header().Set("X-Middleware-Redirect", "/unauthorized")
				w.Header().Set("Location", "/unauthorized")
				w.WriteHeader(http.StatusTemporaryRedirect)
			default:
				_, _ = w.Write([]byte("public"))
			}
		}
	}},
	"mcp inspector version": {"CVE-2025-49596", "cve-2025-49596", mcpInspector},
	"mcp inspector present": {"mcp-inspector-detect", "", mcpInspector},
	"xwiki xml view": {"CVE-2025-54125", "cve-2025-54125", func(fixed bool, _ string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/xwiki/bin/view/XWiki/Admin" || r.URL.Query().Get("xpage") != "xml" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/xml")
			if fixed {
				_, _ = w.Write([]byte(`<error>not allowed</error>`))
				return
			}
			_, _ = w.Write([]byte(`<users><property><author>x</author><email>someone@example.com</email></property></users>`))
		}
	}},
	"supsystic prefill, page by id":   {"CVE-2026-4257", "cve-2026-4257", supsystic("/?page_id=41", "41")},
	"supsystic prefill, page by name": {"CVE-2026-4257", "cve-2026-4257", supsystic("/contact-us/", "")},
	"supsystic prefill, default page": {"CVE-2026-4257", "cve-2026-4257", supsystic("", "3")},
}

func mcpInspector(fixed bool, away string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<title>MCP Inspector</title><script src="//` + away + `/a.js"></script>` +
				`<script type="module" src="/assets/index-a1.js"></script>`))
		case "/assets/index-a1.js":
			version := "0.13.1"
			if fixed {
				version = "0.16.2"
			}
			_, _ = w.Write([]byte(`const version = "` + version + `";`))
		default:
			http.NotFound(w, r)
		}
	}
}

// supsystic is a site whose form, on the page the front page links (link) or
// on the page with pageID, evaluates the product it is prefilled with.
func supsystic(link, pageID string) func(bool, string) http.HandlerFunc {
	return func(fixed bool, away string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			onForm := pageID != "" && r.URL.Query().Get("page_id") == pageID || pageID == "" && r.URL.Path == link
			if !onForm {
				if r.URL.Path == "/" && link != "" {
					_, _ = w.Write([]byte(`<a href="http://` + away + link + `">form</a>`))
					return
				}
				http.NotFound(w, r)
				return
			}
			value := r.URL.Query().Get("first_name")
			if a, b, ok := product(value); ok && !fixed {
				value = strconv.Itoa(a * b)
			}
			_, _ = w.Write([]byte(`<div class="contact-form-by-supsystic"><input value="` + html.EscapeString(value) + `"></div>`))
		}
	}
}

func product(expr string) (int, int, bool) {
	var a, b int
	_, err := fmt.Sscanf(expr, "{{%d*%d}}", &a, &b)
	return a, b, err == nil
}

// With the real nuclei, each check reports the vulnerable stand-in under the
// public id, reports nothing on the fixed one, and asks only the target.
func TestRealNucleiReplacedChecks(t *testing.T) {
	bin := os.Getenv("NUCLEI_REAL_BIN")
	if bin == "" {
		t.Skip("NUCLEI_REAL_BIN is not set")
	}
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	away := strings.TrimPrefix(other.URL, "http://")
	for name, tc := range standIns {
		for _, fixed := range []bool{false, true} {
			label := name + ", vulnerable"
			if fixed {
				label = name + ", fixed"
			}
			t.Run(label, func(t *testing.T) {
				target := httptest.NewServer(tc.app(fixed, away))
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
				// A detection stays true on the fixed product.
				want := !fixed || tc.cve == ""
				line := reportedLine(res.RawOutput, tc.id)
				if (line != nil) != want {
					t.Fatalf("reported = %v, want %v: %s", line != nil, want, res.RawOutput)
				}
				if line == nil || tc.cve == "" {
					return
				}
				if !strings.Contains(strings.ToLower(string(line["info"])), tc.cve) {
					t.Errorf("no CVE id in the classification: %s", line["info"])
				}
			})
		}
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("the other server got %d requests", n)
	}
}

func reportedLine(output []byte, id string) map[string]json.RawMessage {
	for _, raw := range strings.Split(string(output), "\n") {
		var fields map[string]json.RawMessage
		if json.Unmarshal([]byte(raw), &fields) == nil && string(fields["template-id"]) == `"`+id+`"` {
			return fields
		}
	}
	return nil
}

// A re-check of one of those findings runs the sensor's own version.
func TestRealNucleiReplacedChecksRetest(t *testing.T) {
	bin := os.Getenv("NUCLEI_REAL_BIN")
	if bin == "" {
		t.Skip("NUCLEI_REAL_BIN is not set")
	}
	for name, tc := range standIns {
		for fixed, want := range map[bool]ValidateOutcome{false: OutcomeDetected, true: OutcomeNotDetected} {
			if fixed && tc.cve == "" {
				continue
			}
			t.Run(name, func(t *testing.T) {
				target := httptest.NewServer(tc.app(fixed, "192.0.2.1:9"))
				defer target.Close()
				t.Setenv("HOME", t.TempDir())
				t.Setenv("OPENCTEM_EGRESS_PROXY", "")
				res, err := ValidateSingleTemplate(context.Background(), ValidateOptions{
					Binary: bin, Target: target.URL, TemplateID: tc.id, TemplatesDir: platformSet(t),
				})
				if err != nil {
					t.Fatal(err)
				}
				if res.Outcome != want || res.TemplateID != tc.id {
					t.Errorf("fixed=%v: outcome %s for %q, want %s: %s", fixed, res.Outcome, res.TemplateID, want, res.Summary)
				}
			})
		}
	}
}

// Each is a check the sensor itself would run: it contacts only the target.
func TestReplacedChecksContactOnlyTheTarget(t *testing.T) {
	for own := range replacedChecks {
		raw, ok := BuiltinTemplate(own)
		if !ok {
			t.Fatalf("%s is not built in", own)
		}
		if v := checkTemplate(raw); v.off || v.bad {
			t.Errorf("%s: off=%v bad=%v", own, v.off, v.bad)
		}
		if !isWebCheck(own) {
			t.Errorf("%s is not run by a scan", own)
		}
	}
}

// An exclusion of the public id covers the sensor's own version of the check.
func TestExcludingAPublicIDExcludesItsReplacement(t *testing.T) {
	s := NewScanner()
	s.ExcludeIDs = []string{"CVE-2025-29927", "something-else"}
	if got := s.excludedIDs(); !slices.Contains(got, "openctem-cve-2025-29927") {
		t.Errorf("excluded ids lack the sensor's own check: %v", got)
	}
	if got := NewScanner().excludedIDs(); slices.Contains(got, "openctem-cve-2025-29927") {
		t.Error("the sensor's own check is excluded without anyone asking")
	}
}

// A scan that names one of those checks reports it the same way, not as one
// of the organization's templates.
func TestRealNucleiReplacedCheckNamedByAScan(t *testing.T) {
	bin := os.Getenv("NUCLEI_REAL_BIN")
	if bin == "" {
		t.Skip("NUCLEI_REAL_BIN is not set")
	}
	target := httptest.NewServer(standIns["xwiki xml view"].app(false, "192.0.2.1:9"))
	defer target.Close()
	set := platformSet(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("OPENCTEM_EGRESS_PROXY", "")
	s := NewScanner()
	s.Binary, s.TemplateDir, s.DisableUpdateCheck = bin, set, true
	s.BuiltinIDs = []string{"openctem-cve-2025-54125"}
	res, err := s.Scan(context.Background(), target.URL, &core.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if reportedLine(res.RawOutput, "CVE-2025-54125") == nil {
		t.Fatalf("not reported under the public id: %s", res.RawOutput)
	}
	if strings.Contains(string(res.RawOutput), "tenant:") {
		t.Errorf("labelled as an organization template: %s", res.RawOutput)
	}
}
