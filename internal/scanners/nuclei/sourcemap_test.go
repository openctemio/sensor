package nuclei

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/openctemio/sdk-go/pkg/core"
)

// With the real nuclei: the source map of every script the page names is
// asked for, not only one of them.
func TestRealNucleiSourceMapAsksEveryScript(t *testing.T) {
	bin := os.Getenv("NUCLEI_REAL_BIN")
	if bin == "" {
		t.Skip("NUCLEI_REAL_BIN is not set")
	}
	var page strings.Builder
	var maps []string
	for i := range 6 {
		fmt.Fprintf(&page, `<script src="/static/s%d.js"></script>`, i)
		maps = append(maps, fmt.Sprintf("/static/s%d.js.map", i))
	}
	var mu sync.Mutex
	asked := map[string]bool{}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte(page.String()))
			return
		}
		mu.Lock()
		asked[r.URL.Path] = true
		mu.Unlock()
		http.NotFound(w, r)
	}))
	defer target.Close()
	set := platformSet(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("OPENCTEM_EGRESS_PROXY", "")
	s := NewScanner()
	s.Binary, s.TemplateDir, s.DisableUpdateCheck = bin, set, true
	if _, err := s.Scan(context.Background(), target.URL, &core.ScanOptions{}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, m := range maps {
		if !asked[m] {
			t.Errorf("%s was not asked for", m)
		}
	}
}
