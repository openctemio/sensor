//go:build unix

package nuclei

import (
	"context"
	"net/http/httptest"
	"os"
	"slices"
	"testing"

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
