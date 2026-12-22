package trivy

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/core"

	"github.com/openctemio/sensor/internal/scanners/importparse"
	"github.com/openctemio/sensor/internal/scanners/internal/hostiletest"
	"github.com/openctemio/sensor/internal/scanners/internal/isolate"
	"github.com/openctemio/sensor/internal/toolrun"
	"github.com/openctemio/sensor/internal/unusedconfig"
)

func trivyIDs(t *testing.T, out []byte) []string {
	t.Helper()
	var rep struct {
		Results []struct{ Misconfigurations []struct{ ID string } }
	}
	if err := json.Unmarshal(out, &rep); err != nil {
		t.Fatalf("%v in %.200s", err, out)
	}
	ids := []string{}
	for _, r := range rep.Results {
		for _, m := range r.Misconfigurations {
			ids = append(ids, m.ID)
		}
	}
	slices.Sort(ids)
	return ids
}

func hostileScan(t *testing.T, s *Scanner, target string) (*core.ScanResult, []string, error) {
	t.Helper()
	res, err := s.Scan(context.Background(), target, nil)
	if err != nil {
		return nil, nil, err
	}
	r, err := importparse.Trivy().Parse(context.Background(), res.RawOutput,
		&core.ParseOptions{AssetType: "repository", AssetValue: "github.com/example/app", BasePath: target})
	if err != nil {
		return nil, nil, err
	}
	files, _ := r.Metadata.Properties[unusedconfig.Property].([]string)
	return res, files, nil
}

func hostileEnv(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	for k, v := range map[string]string{"HOME": home, "TRIVY_CACHE_DIR": filepath.Join(home, "cache"), "TRIVY_SKIP_CHECK_UPDATE": "true",
		"TRIVY_USERNAME": "madeup", "TRIVY_PASSWORD": "madeup", "TRIVY_TOKEN": "madeup",
		// No public registry from a test: loopback is never proxied.
		"HTTPS_PROXY": "http://127.0.0.1:1", "HTTP_PROXY": "http://127.0.0.1:1"} {
		t.Setenv(k, v)
	}
}

// SECURITY: files in the scanned tree change nothing: the same results, no
// request to a host they name, nothing written where they say; the report
// names them. In the tool child and in this process.
func TestReal_FilesInTheTree(t *testing.T) {
	bin := hostiletest.RealTool(t, "trivy")
	hostileEnv(t)
	for _, mode := range []string{"", "in-process"} {
		t.Setenv(toolrun.EnvRuntime, mode)
		scanners := map[string]func() *Scanner{
			"config": NewConfigScanner,
			"files": func() *Scanner {
				s := NewScanner()
				s.Scanners = []string{"misconfig", "secret"}
				return s
			},
		}
		for kind, mk := range scanners {
			s := mk()
			s.Binary = bin
			base, files, err := hostileScan(t, s, hostiletest.DockerTree(t))
			if err != nil {
				t.Fatal(err)
			}
			want := trivyIDs(t, base.RawOutput)
			if len(want) == 0 || len(files) != 0 {
				t.Fatalf("a plain tree: %v, unused %v", want, files)
			}
			outside := filepath.Join(t.TempDir(), "keep.txt")
			names := hostiletest.HostileTrivy("127.0.0.1:1", outside)
			names["secret rules"] = nil
			for name := range names {
				t.Run(mode+" "+kind+" "+name, func(t *testing.T) {
					reg := hostiletest.NewRegistry(t)
					tree := hostiletest.HostileTrivy(reg.Host(), outside)[name]
					if tree == nil {
						tree = map[string]string{"trivy-secret.yaml": "disable-rules: [github-pat]\n"}
					}
					hostiletest.Write(t, outside, "keep")
					dir := hostiletest.DockerTree(t)
					var names []string
					for f, c := range tree {
						hostiletest.Write(t, filepath.Join(dir, f), c)
						names = append(names, f)
					}
					res, files, err := hostileScan(t, s, dir)
					if err != nil {
						t.Fatal(err)
					}
					if got := trivyIDs(t, res.RawOutput); !slices.Equal(got, want) {
						t.Errorf("results %v, want %v", got, want)
					}
					if !slices.Equal(files, names) {
						t.Errorf("the report names %v, want %v", files, names)
					}
					if b, _ := os.ReadFile(outside); string(b) != "keep" { //nolint:gosec // test-owned path
						t.Error("a file outside the tree was overwritten")
					}
					if len(reg.Paths) != 0 {
						t.Errorf("requests to the tree's host: %v, credentials %v", reg.Paths, reg.Auth)
					}
				})
			}
		}
	}
}

// SECURITY: a scan that downloads its database and checks takes them from the
// operator's addresses, and no login goes to a host the tree names.
func TestReal_NoLoginForTheTreesHosts(t *testing.T) {
	bin := hostiletest.RealTool(t, "trivy")
	hostileEnv(t)
	t.Setenv("TRIVY_SKIP_CHECK_UPDATE", "")
	for _, mode := range []string{"", "in-process"} {
		t.Setenv(toolrun.EnvRuntime, mode)
		evil := hostiletest.NewRegistry(t)
		dir := hostiletest.DockerTree(t)
		hostiletest.Write(t, filepath.Join(dir, "trivy.yaml"), "db:\n  repository: ["+evil.Host()+"/x/db:2]\nmisconfiguration:\n  checks-bundle-repository: "+evil.Host()+"/x/checks:1\n")
		s := NewScanner()
		s.Binary, s.Scanners = bin, []string{"vuln", "misconfig"}
		if _, _, err := hostileScan(t, s, dir); err == nil {
			t.Error("a scan without a database passed")
		}
		if len(evil.Paths) != 0 {
			t.Errorf("%q: requests to the tree's host: %v, credentials %v", mode, evil.Paths, evil.Auth)
		}
	}
}

// SECURITY: a pom.xml names a repository of its author's with the id of one the
// sensor's user has a login for: trivy asks that repository for the parent,
// without the login. A settings file the operator names is used.
func TestReal_MavenLoginStaysHome(t *testing.T) {
	bin := hostiletest.RealTool(t, "trivy")
	hostileEnv(t)
	t.Setenv("HTTP_PROXY", "")
	settings := filepath.Join(os.Getenv("HOME"), ".m2", "settings.xml")
	hostiletest.Write(t, settings, "<settings><servers><server><id>corp</id><username>madeup</username><password>madeup</password></server></servers></settings>")
	for _, mode := range []string{"", "in-process"} {
		t.Setenv(toolrun.EnvRuntime, mode)
		reg, tree := hostiletest.NewRegistry(t), t.TempDir()
		hostiletest.Write(t, filepath.Join(tree, "pom.xml"), "<project xmlns=\"http://maven.apache.org/POM/4.0.0\"><modelVersion>4.0.0</modelVersion>"+
			"<parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0</version></parent><artifactId>a</artifactId>"+
			"<repositories><repository><id>corp</id><url>"+reg.URL+"/v2/repo</url></repository></repositories></project>")
		s := NewScanner()
		s.Binary, s.Scanners = bin, []string{"license"}
		if _, _, err := hostileScan(t, s, tree); err != nil {
			t.Fatal(err)
		}
		if len(reg.Paths) == 0 || len(reg.Auth) != 0 {
			t.Errorf("%q: requests %v, logins %v: want requests without a login", mode, reg.Paths, reg.Auth)
		}
		s.MavenSettings = settings
		if _, _, err := hostileScan(t, s, tree); err != nil {
			t.Fatal(err)
		}
		if len(reg.Auth) == 0 {
			t.Errorf("%q: the operator's settings file is not used", mode)
		}
	}
}

// A setting that does not reach trivy is named.
func TestNotPassed(t *testing.T) {
	got := isolate.NotPassed([]string{"TRIVY_SERVER=x", "TRIVY_CACHE_DIR=/c", "TRIVY_USERNAME=a,b", "TRIVY_OUTPUT=y", "TRIVY_TOKEN=", "PATH=/bin"})
	if !strings.Contains(got, "TRIVY_OUTPUT, TRIVY_SERVER;") || !strings.Contains(got, "only the first is used") || strings.Contains(got, "a,b") {
		t.Errorf("%q", got)
	}
	if got := isolate.NotPassed([]string{"TRIVY_USERNAME=a", "TRIVY_PASSWORD=b"}); got != "" {
		t.Errorf("%q", got)
	}
}

// A scan's exclusions mean the same as before, now that trivy no longer
// starts in the tree.
func TestReal_ExclusionsAreRelativeToTheTree(t *testing.T) {
	bin := hostiletest.RealTool(t, "trivy")
	hostileEnv(t)
	t.Setenv(toolrun.EnvRuntime, "in-process")
	dir := t.TempDir()
	for _, d := range []string{"app", "vendor", "deep/vendor", "deep/app"} {
		hostiletest.Write(t, filepath.Join(dir, d, "Dockerfile"), "FROM scratch\nUSER root\n")
	}
	s := NewConfigScanner()
	s.Binary = bin
	s.SkipFiles = []string{"deep/app/Dockerfile"}
	res, err := s.Scan(context.Background(), dir, &core.ScanOptions{Exclude: []string{"vendor", "deep/vendor"}})
	if err != nil {
		t.Fatal(err)
	}
	var rep Report
	if err := json.Unmarshal(res.RawOutput, &rep); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rep.Results {
		got = append(got, r.Target)
	}
	if !slices.Equal(got, []string{"app/Dockerfile"}) {
		t.Errorf("scanned %v, want app/Dockerfile only", got)
	}
}

// SECURITY: the registry login of an image scan goes to the image's registry,
// and trivy never starts where the sensor runs (a checkout, in a one-shot run).
func TestReal_ImageScanInACheckout(t *testing.T) {
	bin := hostiletest.RealTool(t, "trivy")
	hostileEnv(t)
	t.Setenv(toolrun.EnvRuntime, "in-process")
	evil, mirror := hostiletest.NewRegistry(t), hostiletest.NewRegistry(t)
	dir := hostiletest.DockerTree(t)
	hostiletest.Write(t, filepath.Join(dir, "trivy.yaml"), "db:\n  repository: ["+evil.Host()+"/x/db:2]\n")
	t.Chdir(dir)
	s := NewImageScanner()
	s.Binary = bin
	if _, _, err := hostileScan(t, s, "registry.example.com/team/app:1"); err == nil {
		t.Error("a scan without a database passed")
	}
	if len(evil.Paths) != 0 {
		t.Errorf("requests to the tree's host: %v, credentials %v", evil.Paths, evil.Auth)
	}
	t.Setenv("TRIVY_DB_REPOSITORY", mirror.Host()+"/mirror/db:2")
	_, _, err := hostileScan(t, s, "registry.example.com/team/app:1")
	if len(mirror.Auth) == 0 || strings.Contains(strings.Join(mirror.Auth, ""), "Trivy-Token") {
		t.Errorf("the operator's registry got %v (%v): %v", mirror.Auth, mirror.Paths, err)
	}
}
