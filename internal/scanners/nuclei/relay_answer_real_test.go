//go:build linux

package nuclei

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/runlog"
	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
	"github.com/openctemio/sdk-go/pkg/sensorkit/toolhost"
	"github.com/openctemio/sdk-go/pkg/webscope"
	"github.com/openctemio/sensor/internal/toolrun"
)

// The real nuclei in a network-confined sandbox: a check with a request the
// relay refused, in every form a template may write it, or with one that timed
// out, is listed as without an answer; the others are not (one that was
// answered on its retry neither), and the list is whole.
func TestRealNucleiAChecksRequestThatWasNotDelivered(t *testing.T) {
	bin := os.Getenv(EnvRealNuclei)
	if bin == "" {
		t.Skipf("%s is not set", EnvRealNuclei)
	}
	be, err := executor.NewProcessBackend(executor.Config{Mode: executor.ModeRequired, ConfineNetwork: true, RequireNetwork: true,
		Limits: executor.Limits{Processes: 1024}})
	if err != nil {
		if os.Getenv("OPENCTEM_TEST_REQUIRE_NETNS") == "1" {
			t.Fatalf("network confinement required by the environment, not available: %v", err)
		}
		t.Skipf("network confinement not available here: %v", err)
	}
	enforced(t, true)
	t.Setenv(toolrun.EnvRuntime, "")
	toolrun.SetHost(&toolhost.Host{RuntimeName: "openctem-sensor", Backend: be})
	t.Cleanup(func() { toolrun.SetHost(&toolhost.Host{RuntimeName: "openctem-sensor"}) })

	var flaky atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/go":
			http.Redirect(w, r, "/hop", http.StatusFound)
		case "/hop":
			http.Redirect(w, r, "/admin/redirected", http.StatusFound)
		case "/flaky": // every first request is dropped, its retry is answered
			if flaky.Add(1)%2 == 1 {
				panic(http.ErrAbortHandler)
			}
			_, _ = fmt.Fprint(w, "page")
		case "/slow":
			select {
			case <-r.Context().Done():
			case <-time.After(40 * time.Second):
			}
		default:
			_, _ = fmt.Fprint(w, "page")
		}
	})
	plain, secure := httptest.NewServer(h), httptest.NewTLSServer(h)
	defer plain.Close()
	defer secure.Close()

	get := func(paths string) string {
		return "http:\n  - method: GET\n    path: [" + paths + "]\n    redirects: true\n    matchers:\n      - type: word\n        words: [\"reached\"]\n"
	}
	raw := func(head string) string {
		return "http:\n  - raw:\n      - |\n        " + head + " HTTP/1.1\n        Host: {{Hostname}}\n        X-Check: 1\n\n    matchers:\n      - type: word\n        words: [\"reached\"]\n"
	}
	refused := map[string]string{
		"direct":    get(`"{{BaseURL}}/admin/a?x=1"`),
		"encoded":   get(`"{{BaseURL}}/%61dmin/b"`),
		"dots":      get(`"{{BaseURL}}/public/../admin/c"`),
		"dots-enc":  get(`"{{BaseURL}}/public/%2e%2e/admin/d"`),
		"params":    get(`"{{BaseURL}}/public/..;/admin/e"`),
		"redirect":  get(`"{{BaseURL}}/go"`),
		"mixed":     get(`"{{BaseURL}}/public/1", "{{BaseURL}}/admin/f"`),
		"raw":       raw("GET /admin/g?y=2"),
		"raw-dots":  raw("GET /public/../admin/h"),
		"raw-upper": raw("GET /ADMIN/%69"),
	}
	// Not refused by a scope: the relay cannot read the first, and the others
	// ask it for another host than the target.
	lost := map[string]string{
		"space":     get(`"{{BaseURL}}/?q=1 or 2"`),
		"own-host":  strings.Replace(raw("GET /"), "{{Hostname}}", "{{randstr}}.tld", 1),
		"own-host2": strings.Replace(raw("GET /public/5"), "{{Hostname}}", "localhost", 1),
	}
	both := maps.Clone(refused)
	maps.Copy(both, lost)
	delivered := map[string]string{
		"ok": get(`"{{BaseURL}}/public/2", "{{BaseURL}}/public/%20x?z=1"`), "ok-raw": raw("GET /public/3"), "ok-root": raw("GET /"),
		"ok-retry": get(`"{{BaseURL}}/flaky"`),
	}
	slow := map[string]string{"slow": get(`"{{BaseURL}}/public/4", "{{BaseURL}}/slow"`)}

	for name, c := range map[string]struct {
		target    string
		scope     *webscope.Scope
		without   map[string]string
		templates []map[string]string
	}{
		"http":                   {plain.URL, denyAdmin, both, []map[string]string{both, delivered}},
		"https read by relay":    {secure.URL, denyAdmin, refused, []map[string]string{refused, delivered}},
		"https through a tunnel": {secure.URL, nil, slow, []map[string]string{slow, delivered}},
		"http without a scope":   {plain.URL, nil, lost, []map[string]string{lost, delivered}},
	} {
		dir := t.TempDir()
		for _, set := range c.templates {
			for id, body := range set {
				text := fmt.Sprintf("id: %s\ninfo:\n  name: %s\n  author: openctem\n  severity: medium\n%s", id, id, body)
				if err := os.WriteFile(filepath.Join(dir, id+".yaml"), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		var want []string
		for id := range c.without {
			want = append(want, id)
		}
		slices.Sort(want)
		for i, id := range want {
			want[i] = "tenant:" + id + "@localhost"
		}
		s := NewScanner()
		s.Binary = bin
		rec := runlog.NewRecorder()
		res, err := s.Scan(runlog.WithRecorder(context.Background(), rec), strings.Replace(c.target, "127.0.0.1", "localhost", 1),
			&core.ScanOptions{Capability: "vuln.templates@1", WebScope: c.scope, CustomTemplateDir: dir, RuleSources: core.RuleSourcesTenant})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		sum := rec.Summary()
		if got := withoutAnswer(sum); got != strings.Join(want, " ") || short(sum) || len(res.CoverageGaps) != 0 {
			t.Errorf("%s: without an answer\n%s\nwant\n%s\nshort %v, gaps %v", name, got, strings.Join(want, " "), short(sum), res.CoverageGaps)
		}
		if n := flaky.Swap(0); n != 2 {
			t.Errorf("%s: %d requests to the path that drops the first, want 2", name, n)
		}
		if n := len(sum.Checks); n != len(c.templates[0])+len(c.templates[1]) {
			t.Errorf("%s: checks that ran: %v", name, sum.Checks)
		}
	}
}
