//go:build linux

package nuclei

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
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
	"github.com/openctemio/sensor/internal/toolrun"
)

// The real nuclei binary in the required file sandbox (no network
// confinement needed) writes its trace log to the sensor's pipe: every
// template that sent a request is in the job's run log.
func TestRealNucleiRunLog(t *testing.T) {
	bin := os.Getenv(EnvRealNuclei)
	if bin == "" {
		t.Skipf("%s is not set", EnvRealNuclei)
	}
	be, err := executor.NewProcessBackend(executor.Config{Mode: executor.ModeRequired, Limits: executor.Limits{Processes: 1024}})
	if err != nil {
		t.Skipf("the file sandbox is not available here: %v", err)
	}
	t.Setenv(toolrun.EnvRuntime, "")
	toolrun.SetHost(&toolhost.Host{RuntimeName: "openctem-sensor", Backend: be})
	t.Cleanup(func() { toolrun.SetHost(&toolhost.Host{RuntimeName: "openctem-sensor"}) })
	site := &recordingSite{}
	hs := httptest.NewServer(site)
	defer hs.Close()

	s := NewScanner()
	s.Binary = bin
	rec := runlog.NewRecorder()
	res, err := s.Scan(runlog.WithRecorder(context.Background(), rec), hs.URL,
		&core.ScanOptions{CustomTemplateDir: writeWebScopeTemplates(t), RuleSources: core.RuleSourcesTenant})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	sum := rec.Summary()
	if !slices.Contains(sum.Checks, "tenant:ws-allowed") || sum.ChecksTotal != len(webScopeTemplates) {
		t.Fatalf("checks %v (total %d); served %v; %.500s", sum.Checks, sum.ChecksTotal, site.served(), res.Error)
	}
}

// The real nuclei finishes its scan when the reader of its trace log stops
// part-way (its reads are taken up again), and when every trace write fails:
// it ignores the error.
func TestRealNucleiSurvivesATraceFailure(t *testing.T) {
	bin := os.Getenv(EnvRealNuclei)
	if bin == "" {
		t.Skipf("%s is not set", EnvRealNuclei)
	}
	const requests = 2000 // several times what a pipe holds
	var paths strings.Builder
	for i := range requests {
		fmt.Fprintf(&paths, "      - \"{{BaseURL}}/%04d\"\n", i)
	}
	tpl := filepath.Join(t.TempDir(), "many.yaml")
	body := "id: many\ninfo:\n  name: x\n  author: x\n  severity: info\nhttp:\n  - method: GET\n    path:\n" + paths.String() +
		"    matchers:\n      - type: word\n        words: [\"no such text\"]\n"
	if err := os.WriteFile(tpl, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, trace string, onHit func(n int)) {
		t.Helper()
		var hits atomic.Int64
		hs := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { onHit(int(hits.Add(1))) }))
		defer hs.Close()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, "-u", hs.URL, "-t", tpl, "-duc", "-ni", "-silent", "-rl", "2000", "-trace-log", trace)
		home := t.TempDir()
		cmd.Env = append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+home)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nuclei: %v (%d requests served) %.500s", err, hits.Load(), out)
		}
		if hits.Load() < requests {
			t.Fatalf("%d requests served, want %d", hits.Load(), requests)
		}
	}
	t.Run("reader stops", func(t *testing.T) {
		rec := runlog.NewRecorder()
		ctx := runlog.WithRecorder(context.Background(), rec)
		tr := startCheckTrace(ctx)
		if tr == nil {
			t.Fatal("no trace")
		}
		run(t, tr.path, func(n int) {
			if n%500 == 1 {
				tr.mu.Lock()
				_ = tr.r.Close()
				tr.mu.Unlock()
			}
		})
		tr.finish(ctx, annotation{})
		if got := rec.Summary().Checks; !slices.Equal(got, []string{"many"}) {
			t.Fatalf("checks %v", got)
		}
	})
	t.Run("every write fails", func(t *testing.T) { run(t, "/dev/full", func(int) {}) })
}
