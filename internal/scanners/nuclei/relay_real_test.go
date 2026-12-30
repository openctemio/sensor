//go:build linux

package nuclei

import (
	"context"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/runlog"
	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
	"github.com/openctemio/sdk-go/pkg/sensorkit/toolhost"
	"github.com/openctemio/sensor/internal/toolrun"
)

// The real nuclei in a network-confined sandbox, one template of each type:
// what reaches the target is what relayTypes says, and the job reports the
// others as not sent. A web check of a port nobody listens on is answered by the
// relay only, and is reported as unanswered. A nuclei that starts to send another type through the
// relay, or stops sending one, fails here.
func TestRealNucleiSendsOnlyWebChecksThroughTheRelay(t *testing.T) {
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
	t.Setenv(toolrun.EnvRuntime, "")
	toolrun.SetHost(&toolhost.Host{RuntimeName: "openctem-sensor", Backend: be})
	t.Cleanup(func() { toolrun.SetHost(&toolhost.Host{RuntimeName: "openctem-sensor"}) })

	site := &recordingSite{}
	hs := httptest.NewServer(site)
	defer hs.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	var dials atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			_ = c.Close()
		}
	}()

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()

	dir := t.TempDir()
	port := ln.Addr().(*net.TCPAddr).Port
	for kind, body := range map[string]string{
		"http": "http:\n  - method: GET\n    path: [\"{{BaseURL}}/public/ok\"]\n    matchers:\n      - type: word\n        words: [\"reached\"]\n",
		"dead": fmt.Sprintf("http:\n  - method: GET\n    path: [\"http://{{Host}}:%d/public/dead\"]\n    matchers:\n      - type: word\n        words: [\"reached\"]\n", dead),
		"tcp":  fmt.Sprintf("tcp:\n  - host: [\"{{Host}}:%d\"]\n    inputs:\n      - data: \"x\"\n    matchers:\n      - type: word\n        words: [\"x\"]\n", port),
		"ssl":  fmt.Sprintf("ssl:\n  - address: \"{{Host}}:%d\"\n    matchers:\n      - type: dsl\n        dsl: [\"true\"]\n", port),
		"dns":  "dns:\n  - name: \"{{FQDN}}\"\n    type: TXT\n    matchers:\n      - type: word\n        words: [\"x\"]\n",
	} {
		text := fmt.Sprintf("id: kind-%s\ninfo:\n  name: %s\n  author: openctem\n  severity: medium\n%s", kind, kind, body)
		if err := os.WriteFile(filepath.Join(dir, kind+".yaml"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := NewScanner()
	s.Binary = bin
	rec := runlog.NewRecorder()
	res, err := s.Scan(runlog.WithRecorder(context.Background(), rec), strings.Replace(hs.URL, "127.0.0.1", "localhost", 1),
		&core.ScanOptions{CustomTemplateDir: dir, RuleSources: core.RuleSourcesTenant})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if !contains(site.served(), "/public/ok") {
		t.Fatalf("the web check did not reach the target: %.500s", res.Error)
	}
	if n := dials.Load(); n != 0 {
		t.Errorf("%d connections of a check that is not a web check", n)
	}
	sum := rec.Summary()
	if !slices.Equal(sum.Checks, []string{"tenant:kind-dead", "tenant:kind-http"}) {
		t.Errorf("checks that ran: %v", sum.Checks)
	}
	var unsent, unanswered []string
	for _, n := range sum.ChecksNotRun {
		if len(n.Hosts) == 0 {
			unsent = append(unsent, n.Check)
		} else {
			unanswered = append(unanswered, n.Check+"@"+strings.Join(n.Hosts, ","))
		}
	}
	if !slices.Equal(unanswered, []string{"tenant:kind-dead@localhost"}) {
		t.Errorf("without an answer: %v", unanswered)
	}
	// nuclei may leave dns out for a target without a public name.
	if !slices.Contains(unsent, "tenant:kind-tcp") || !slices.Contains(unsent, "tenant:kind-ssl") || slices.Contains(unsent, "tenant:kind-http") {
		t.Errorf("not sent: %+v", sum.ChecksNotRun)
	}
	t.Logf("ran %v, not sent %v, not answered %v", sum.Checks, unsent, unanswered)
}
