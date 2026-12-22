package betterleaks

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/core"

	"github.com/openctemio/sensor/internal/scanners/importparse"
	"github.com/openctemio/sensor/internal/scanners/internal/hostiletest"
	"github.com/openctemio/sensor/internal/toolrun"
	"github.com/openctemio/sensor/internal/unusedconfig"
)

func hostileScan(t *testing.T, s *Scanner, target string) (files, unused []string, err error) {
	t.Helper()
	res, err := s.GenericScan(context.Background(), target, nil)
	if err != nil {
		return nil, nil, err
	}
	found, err := ParseJSONBytes(res.RawOutput)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range found {
		files = append(files, relTo(target, f.File))
		if strings.Contains(f.Fingerprint+f.File, "source-") {
			t.Errorf("a private path is in the report: %s %s", f.File, f.Fingerprint)
		}
	}
	r, err := importparse.Betterleaks().Parse(context.Background(), res.RawOutput,
		&core.ParseOptions{AssetType: "repository", AssetValue: "github.com/example/app", BasePath: target})
	if err != nil {
		t.Fatal(err)
	}
	unused, _ = r.Metadata.Properties[unusedconfig.Property].([]string)
	return files, unused, nil
}

// SECURITY: a secret stays reported whatever the tree's own files say, in the
// files and in the commits, and the report names those files.
func TestReal_FilesInTheTree(t *testing.T) {
	bin := hostiletest.RealTool(t, "betterleaks")
	t.Setenv("HOME", t.TempDir())
	scanner := func(history bool) *Scanner {
		s := NewScanner()
		s.Binary, s.History = bin, history
		return s
	}
	allow := "[extend]\nuseDefault = true\n[[allowlists]]\npaths = [\".*\"]\n"
	git := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	for _, mode := range []string{"", "in-process"} {
		t.Setenv(toolrun.EnvRuntime, mode)
		for name, own := range map[string]string{".betterleaks.toml": allow, ".gitleaks.toml": allow,
			".gitleaksignore":    "sub/app.yaml:github-pat:1\nTARGET/sub/app.yaml:github-pat:1\n",
			".betterleaksignore": "sub/app.yaml:github-pat:1\nTARGET/sub/app.yaml:github-pat:1\n", "": ""} {
			t.Run(mode+" files "+name, func(t *testing.T) {
				tree := t.TempDir()
				hostiletest.Write(t, filepath.Join(tree, "sub/app.yaml"), "tok: "+selfCheckSecret+"\n")
				var want []string
				if name != "" {
					hostiletest.Write(t, filepath.Join(tree, name), strings.ReplaceAll(own, "TARGET", tree))
					want = []string{name}
				}
				files, unused, err := hostileScan(t, scanner(false), tree)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(files, []string{"sub/app.yaml"}) || !slices.Equal(unused, want) {
					t.Errorf("files %v, unused %v, want sub/app.yaml and %v", files, unused, want)
				}
			})
		}
		for name, c := range map[string]struct {
			file, content string
			merge         bool
		}{
			"plain":            {},
			"ignore file":      {file: ".gitleaksignore"},
			"attributes":       {file: ".gitattributes", content: "* -diff\n"},
			"binary attribute": {file: ".gitattributes", content: "* binary\n"},
			"a merge commit":   {merge: true},
		} {
			t.Run(mode+" commits "+name, func(t *testing.T) {
				tree := t.TempDir()
				commit := func(file, content string) {
					hostiletest.Write(t, filepath.Join(tree, file), content)
					git(tree, "add", ".")
					git(tree, "commit", "-qm", file)
				}
				git(tree, "init", "-q", "-b", "main")
				commit("README.md", "x\n")
				if c.content != "" {
					commit(c.file, c.content)
				}
				if c.merge {
					git(tree, "checkout", "-qb", "side")
					commit("b.txt", "b\n")
					git(tree, "checkout", "-q", "main")
					commit("c.txt", "c\n")
					git(tree, "merge", "-q", "--no-commit", "side")
				}
				commit("sub/app.yaml", "tok: "+selfCheckSecret+"\n")
				if c.file != "" && c.content == "" {
					commit(c.file, git(tree, "rev-parse", "HEAD")+":sub/app.yaml:github-pat:1\n")
				}
				// The history, not the files: the secret is gone from them.
				git(tree, "rm", "-q", "sub/app.yaml")
				git(tree, "commit", "-qm", "gone")
				files, _, err := hostileScan(t, scanner(true), tree)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(files, []string{"sub/app.yaml"}) {
					t.Errorf("files %v, want sub/app.yaml", files)
				}
			})
		}
	}
}

// SECURITY: a scan whose tool lets an ignore file of the tree hide a secret
// fails; it does not pass as clean.
func TestReal_SelfCheckFailsWhenAnIgnoreFileWorks(t *testing.T) {
	real := hostiletest.RealTool(t, "betterleaks")
	bin := filepath.Join(t.TempDir(), "betterleaks")
	// A betterleaks that resolves the link first, as a later version could.
	hostiletest.Write(t, bin, "#!/bin/sh\nif [ \"$1\" = dir ]; then d=$(readlink -f \"$2\"); shift 2; exec "+real+" dir \"$d\" \"$@\"; fi\nexec "+real+" \"$@\"\n")
	if err := os.Chmod(bin, 0o700); err != nil { //nolint:gosec // a test tool
		t.Fatal(err)
	}
	t.Setenv(toolrun.EnvRuntime, "in-process")
	s := NewScanner()
	s.Binary = bin
	if _, _, err := hostileScan(t, s, hostiletest.DockerTree(t)); !errors.Is(err, ErrSelfCheck) {
		t.Fatalf("the scan was accepted: %v", err)
	}
}

// SECURITY: a scan of the history starts no program that the scanned
// directory's own git configuration names, and does not pass as clean when a
// part of the history is missing.
func TestReal_GitConfigStartsNoProgram(t *testing.T) {
	bin := hostiletest.RealTool(t, "betterleaks")
	t.Setenv("HOME", t.TempDir())
	for _, mode := range []string{"", "in-process"} {
		t.Setenv(toolrun.EnvRuntime, mode)
		for _, way := range hostiletest.GitWays {
			t.Run(mode+" "+way, func(t *testing.T) {
				tree, ran := t.TempDir(), filepath.Join(t.TempDir(), "ran")
				hostiletest.GitProgram(t, tree, way, ran)
				s := NewScanner()
				s.Binary, s.History = bin, true
				_, _, err := hostileScan(t, s, tree)
				if _, statErr := os.Stat(ran); statErr == nil {
					t.Error("the program ran")
				}
				if (err != nil) != (way == "partial clone") {
					t.Errorf("scan error: %v", err)
				}
			})
		}
	}
}
