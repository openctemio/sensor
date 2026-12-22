package scanners_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/core"

	"github.com/openctemio/sensor/internal/scanners/betterleaks"
	"github.com/openctemio/sensor/internal/scanners/codeql"
	"github.com/openctemio/sensor/internal/scanners/opengrep"
	"github.com/openctemio/sensor/internal/scanners/semgrep"
	"github.com/openctemio/sensor/internal/scanners/trivy"
	"github.com/openctemio/sensor/internal/toolrun"
	"github.com/openctemio/sensor/internal/unusedconfig"
)

// treeScanners run each scanner of a source tree with a stand-in binary.
var treeScanners = map[string]func(ctx context.Context, bin, tree string) error{
	"trivy": func(ctx context.Context, bin, tree string) error {
		s := trivy.NewFullScanner()
		s.Binary = bin
		_, err := s.Scan(ctx, tree, nil)
		return err
	},
	"betterleaks": func(ctx context.Context, bin, tree string) error {
		s := betterleaks.NewScanner()
		s.Binary = bin
		_, err := s.GenericScan(ctx, tree, nil)
		return err
	},
	"codeql": func(ctx context.Context, bin, tree string) error {
		s := codeql.NewScanner()
		s.Binary, s.Language = bin, codeql.LanguageGo
		_, err := s.Scan(ctx, tree, nil)
		return err
	},
	"semgrep": func(ctx context.Context, bin, tree string) error {
		s := semgrep.NewScanner()
		s.Binary, s.Configs = bin, []string{filepath.Dir(bin)}
		_, err := s.Scan(ctx, tree, &core.ScanOptions{})
		return err
	},
	"opengrep": func(ctx context.Context, bin, tree string) error {
		s := opengrep.NewScanner()
		s.Binary, s.Configs = bin, []string{filepath.Dir(bin)}
		_, err := s.Scan(ctx, tree, &core.ScanOptions{})
		return err
	},
}

// notTreeScanners start a tool but scan no source tree.
var notTreeScanners = map[string]string{"nuclei": "scans network targets"}

// startsInTree are the engines that must start in the tree (their file list
// and result paths come from there). They get explicit rules, and flags that
// turn off what the tree says.
var startsInTree = map[string][]string{
	"semgrep":  {"--config", "--disable-nosem", "--x-ignore-semgrepignore-files"},
	"opengrep": {"--config", "--disable-nosem", "--x-ignore-semgrepignore-files"},
}

// SECURITY: no scanner, also not one added later, is started so that the
// scanned tree configures it: it starts in an empty directory of the run, or
// it is listed above with the flags that make it ignore the tree's files. A
// credential for a registry is never in its environment.
func TestTheScannedTreeConfiguresNoScanner(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		sources, _ := filepath.Glob(filepath.Join(e.Name(), "*.go"))
		starts := false
		for _, f := range sources {
			b, _ := os.ReadFile(f) //nolint:gosec // this package's sources
			starts = starts || (!strings.HasSuffix(f, "_test.go") && (strings.Contains(string(b), "core.ExecuteScanner(") || strings.Contains(string(b), "core.StreamScanner(")))
		}
		if starts && treeScanners[e.Name()] == nil && notTreeScanners[e.Name()] == "" {
			t.Errorf("internal/scanners/%s starts a tool and is not in this test: add it to treeScanners, start it with isolate.New, and list the files it reads by default in internal/unusedconfig", e.Name())
		}
	}
	for name, run := range treeScanners {
		t.Run(name, func(t *testing.T) {
			if !unusedconfig.Known(name) {
				t.Errorf("internal/unusedconfig does not list the files %s reads by default", name)
			}
			dir, tree := t.TempDir(), t.TempDir()
			if err := os.WriteFile(filepath.Join(tree, "main.go"), []byte("package main\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			seen, bin := filepath.Join(dir, "seen"), filepath.Join(dir, "tool")
			script := "#!/bin/sh\n{ echo \"run\"; echo \"cwd=$(pwd)\"; ls -A | sed 's/^/entry=/'; echo \"argv=$*\"; env; } >> " + seen + `
[ "$1" = database ] && [ "$2" = create ] && { mkdir -p "$3"; exit 0; }
out=""; prev=""
for a in "$@"; do
  case "$a" in --output=*) out="${a#--output=}";; esac
  case "$prev" in --output|--report-path) out="$a";; esac
  prev="$a"
done
r='[{"RuleID":"github-pat","File":"sub/app.yaml"}]'
[ -n "$out" ] && echo "$r" > "$out" || echo "$r"
`
			if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { //nolint:gosec // a test tool
				t.Fatal(err)
			}
			for k, v := range map[string]string{toolrun.EnvRuntime: "in-process", "TRIVY_USERNAME": "canary-u", "TRIVY_PASSWORD": "canary-p",
				"TRIVY_TOKEN": "canary-t", "TRIVY_REGISTRY_TOKEN": "canary-r", "TRIVY_SERVER": "canary-s", "TRIVY_OUTPUT": "canary-o"} {
				t.Setenv(k, v)
			}
			if err := run(t.Context(), bin, tree); err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(seen) //nolint:gosec // test-owned path
			got := string(b)
			if got == "" {
				t.Fatal("the tool was not started")
			}
			if strings.Contains(got, "canary-") {
				t.Errorf("a credential or a destination reached the tool:\n%s", got)
			}
			if flags, ok := startsInTree[name]; ok {
				for _, f := range append(flags, "GIT_CONFIG_KEY_0=core.fsmonitor", "GIT_CONFIG_VALUE_0=false") {
					if !strings.Contains(got, f) {
						t.Errorf("%s is missing:\n%s", f, got)
					}
				}
				return
			}
			if strings.Contains(got, "cwd="+tree+"\n") || strings.Contains(got, "entry=") {
				t.Errorf("the tool does not start in an empty directory of the run:\n%s", got)
			}
		})
	}
}

// A scan compares with no baseline commit: the engine would check out files in
// the scanned directory, and git runs the filters its configuration names.
func TestNoBaselineInTheScannedTree(t *testing.T) {
	bin, tree := filepath.Join(t.TempDir(), "tool"), t.TempDir()
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil { //nolint:gosec // a test tool
		t.Fatal(err)
	}
	t.Setenv(toolrun.EnvRuntime, "in-process")
	sg, og := semgrep.NewScanner(), opengrep.NewScanner()
	sg.Binary, sg.Configs, og.Binary, og.Configs = bin, []string{filepath.Dir(bin)}, bin, []string{filepath.Dir(bin)}
	for _, arg := range []string{"--baseline-commit", "--baseline-commit=HEAD", "--base=HEAD", " --Baseline-Commit"} {
		opts := &core.ScanOptions{ExtraArgs: []string{arg}}
		for name, s := range map[string]core.Scanner{"semgrep": sg, "opengrep": og} {
			if _, err := s.Scan(t.Context(), tree, opts); err == nil || !strings.Contains(err.Error(), "baseline") {
				t.Errorf("%s accepted %s: %v", name, arg, err)
			}
		}
	}
}
