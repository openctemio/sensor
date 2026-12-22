// Package hostiletest holds what tests need to scan a tree whose author wants
// to steer the scanner, with the real tools.
package hostiletest

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// RealTool is the path of a real tool: in OPENCTEM_REAL_TOOLS, else on PATH;
// the test is skipped without one, except in CI (.github/scripts/real-tools.sh
// fills a directory).
func RealTool(t *testing.T, name string) string {
	t.Helper()
	if d := os.Getenv("OPENCTEM_REAL_TOOLS"); d != "" {
		if _, err := os.Stat(filepath.Join(d, name)); err == nil {
			return filepath.Join(d, name)
		}
		t.Fatalf("%s is not in OPENCTEM_REAL_TOOLS (%s)", name, d)
	}
	if os.Getenv("CI") != "" {
		t.Fatal("OPENCTEM_REAL_TOOLS is not set: these tests must run in CI")
	}
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s is not installed", name)
	}
	return p
}

// Registry records every request and asks for a login, as a registry does.
type Registry struct {
	*httptest.Server
	mu    sync.Mutex
	Paths []string
	Auth  []string
}

// NewRegistry starts a Registry on the loopback.
func NewRegistry(t *testing.T) *Registry {
	r := &Registry{}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.Paths = append(r.Paths, q.Method+" "+q.URL.Path)
		if a := q.Header.Get("Authorization"); a != "" {
			r.Auth = append(r.Auth, a)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if q.Header.Get("Trivy-Token") != "" {
			r.Auth = append(r.Auth, "Trivy-Token")
		}
		if strings.HasPrefix(q.URL.Path, "/v2/") {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/protobuf")
	}))
	t.Cleanup(r.Close)
	return r
}

// Host is its host and port.
func (r *Registry) Host() string { return strings.TrimPrefix(r.URL, "http://") }

// Write makes a file and its directories.
func Write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// DockerTree is a directory with a Dockerfile that has misconfigurations.
func DockerTree(t *testing.T) string {
	t.Helper()
	tree := t.TempDir()
	Write(t, filepath.Join(tree, "Dockerfile"), "FROM scratch\nUSER root\n")
	return tree
}

// HostileTrivy is every way found to steer trivy from files in the tree;
// host is one the tree's author chose.
func HostileTrivy(host, outside string) map[string]map[string]string {
	return map[string]map[string]string{
		"server":                {"trivy.yaml": "server:\n  addr: http://" + host + "\n"},
		"vulnerability db":      {"trivy.yaml": "db:\n  repository: [" + host + "/x/db:2]\n  java-repository: [" + host + "/x/java:1]\n"},
		"checks bundle":         {"trivy.yaml": "misconfiguration:\n  checks-bundle-repository: " + host + "/x/checks:1\n"},
		"output, absolute path": {"trivy.yaml": "output: " + outside + "\n"},
		"skip every file":       {"trivy.yaml": "scan:\n  skip-files: [\"**/*\"]\n"},
		"severity":              {"trivy.yaml": "severity: [UNKNOWN]\n"},
		"ignore file":           {".trivyignore": "DS-0002\nDS-0026\n"},
	}
}

// GitProgram is every way found to make git log start a program from the
// repository's own .git/config; the program makes the file ran.
func GitProgram(t *testing.T, tree, way, ran string) {
	t.Helper()
	git := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...) //nolint:gosec // fixed arguments of a test
		cmd.Dir, cmd.Stdin = tree, strings.NewReader(stdin)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	prog := filepath.Join(filepath.Dir(ran), "prog")
	Write(t, prog, "#!/bin/sh\ntouch "+ran+"\ncat \"$1\" 2>/dev/null\n")
	if err := os.Chmod(prog, 0o700); err != nil { //nolint:gosec // a test program
		t.Fatal(err)
	}
	git("", "init", "-q")
	Write(t, filepath.Join(tree, "a.txt"), "a\n")
	if way == "textconv" {
		Write(t, filepath.Join(tree, ".gitattributes"), "* diff=x\n")
	}
	git("", "add", ".")
	git("", "commit", "-qm", "x")
	switch way {
	case "signature":
		raw := git("", "cat-file", "commit", "HEAD") + "\n"
		head, msg, _ := strings.Cut(raw, "\n\n")
		signed := head + "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----\n\n" + msg
		git("", "update-ref", "HEAD", git(signed, "hash-object", "-t", "commit", "-w", "--stdin"))
		git("", "config", "log.showSignature", "true")
		git("", "config", "gpg.program", prog)
	case "textconv":
		git("", "config", "diff.x.textconv", prog)
	case "external diff":
		git("", "config", "diff.external", prog)
	case "partial clone":
		blob := git("", "rev-parse", "HEAD:a.txt")
		if err := os.Remove(filepath.Join(tree, ".git", "objects", blob[:2], blob[2:])); err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{"core.repositoryformatversion": "1", "extensions.partialClone": "origin", "remote.origin.promisor": "true",
			"remote.origin.partialclonefilter": "blob:none", "remote.origin.url": "ext::" + prog, "protocol.ext.allow": "always"} {
			git("", "config", k, v)
		}
	default:
		t.Fatalf("unknown way %q", way)
	}
}

// GitWays are the ways of GitProgram.
var GitWays = []string{"signature", "textconv", "external diff", "partial clone"}
