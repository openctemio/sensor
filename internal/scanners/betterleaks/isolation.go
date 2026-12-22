package betterleaks

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/openctemio/sdk-go/pkg/core"

	"github.com/openctemio/sensor/internal/scanners/internal/isolate"
	"github.com/openctemio/sensor/internal/unusedconfig"
)

// betterleaks reads .gitleaksignore and .betterleaksignore at the root of what
// it scans, whatever --gitleaks-ignore-path says, and no flag turns that off.
// An entry hides a result when it names the result's path. So the files are
// scanned through a link whose name nobody can know in advance, and the
// commits are read from the repository's .git directory, where the tree's file
// is not looked for. A copy of the tree without those files would not depend
// on how names are matched, but costs the size of the repository on every
// scan; selfCheck proves the matching on each scan instead.

// builtinConfig selects betterleaks' built-in rules when the operator and the
// job name no configuration: without one it takes the tree's own.
const builtinConfig = "[extend]\nuseDefault = true\n"

// configEnv are the variables that name a configuration.
var configEnv = []string{"BETTERLEAKS_CONFIG", "GITLEAKS_CONFIG", "BETTERLEAKS_CONFIG_TOML", "GITLEAKS_CONFIG_TOML"}

// source is what one run scans.
type source struct {
	// args are the mode, what is scanned and the options of the mode.
	args []string
	env  map[string]string
	// link is the private name of the tree in the report ("" none).
	link string
	// checked: selfCheck must prove that the tree's files hide nothing.
	checked bool
}

func (s *Scanner) source(ctx context.Context, sp *isolate.Space, target string) (*source, error) {
	if s.History {
		h := s.history(ctx, sp, gitDir(target))
		return &source{args: h.args("--full-history --all"), env: h.env, checked: true}, nil
	}
	link, err := privateLink(sp.Dir, target)
	if err != nil {
		// No link on this system (Windows without the right to make one). A
		// tree without an ignore file of its own needs none.
		if len(unusedconfig.Find(core.ScannerBetterleaks, target)) > 0 {
			return nil, fmt.Errorf("the scanned directory has its own betterleaks or gitleaks file, and this system "+
				"does not let the sensor scan around it: %w", err)
		}
		return &source{args: []string{"dir", target}}, nil
	}
	return &source{args: []string{"dir", link + string(filepath.Separator)}, link: link, checked: true}, nil
}

// env is the environment of a run with this source.
func (src *source) environ() map[string]string {
	env := isolate.Env(core.ScannerBetterleaks)
	for k, v := range src.env {
		env[k] = v
	}
	set := false
	for _, k := range configEnv {
		set = set || strings.TrimSpace(os.Getenv(k)) != ""
	}
	if !set {
		env["BETTERLEAKS_CONFIG_TOML"] = builtinConfig
	}
	return env
}

// restore puts the target back where the report names the private link.
func (src *source) restore(report []byte, target string) []byte {
	if src.link == "" {
		return report
	}
	from, err1 := json.Marshal(src.link)
	to, err2 := json.Marshal(target)
	if err1 != nil || err2 != nil {
		return report
	}
	return bytes.ReplaceAll(report, bytes.Trim(from, `"`), bytes.Trim(to, `"`))
}

// privateLink links to target under a name nobody can know in advance.
func privateLink(dir, target string) (string, error) {
	n := make([]byte, 16)
	if _, err := rand.Read(n); err != nil {
		return "", err
	}
	link := filepath.Join(dir, "source-"+hex.EncodeToString(n))
	return link, os.Symlink(target, link)
}

// gitDir is the .git directory of a checkout. A worktree or a submodule has a
// file there that names it. One that cannot be read is left for the tool to
// refuse.
func gitDir(target string) string {
	p := filepath.Join(target, ".git")
	if b, err := os.ReadFile(p); err == nil { //nolint:gosec // the checkout's own .git file
		if d, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir: "); ok {
			if !filepath.IsAbs(d) {
				d = filepath.Join(target, d)
			}
			return d
		}
	}
	if _, err := os.Lstat(p); err != nil {
		if _, err := os.Stat(filepath.Join(target, "objects")); err == nil {
			return target // a bare repository
		}
	}
	return p
}

// objectsDir is the object directory of a .git directory (a worktree keeps
// its objects in the main one).
func objectsDir(gitDir string) string {
	if b, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil { //nolint:gosec // git's own file
		c := strings.TrimSpace(string(b))
		if !filepath.IsAbs(c) {
			c = filepath.Join(gitDir, c)
		}
		gitDir = c
	}
	return filepath.Join(gitDir, "objects")
}

// history is how git reads the commits of one repository for betterleaks.
type history struct {
	dir     string
	logOpts []string
	env     map[string]string
}

// history keeps the tree from hiding a commit's content from the scan:
//
//   - a .gitattributes entry (-diff, binary) makes git log print "Binary files
//     differ" instead of the lines: --text prints them whatever it says;
//   - the repository's own .git/config can name programs git log starts (a
//     signature check, a text conversion, an external diff) and a remote it
//     fetches missing objects from, with a command: all of it is off. A
//     missing object then fails the scan;
//   - git log prints nothing for a merge commit, so what only the merge itself
//     adds is not seen: it is compared with the merge git makes on its own.
//     git writes that merge to an object directory of this run. A git older
//     than 2.35 cannot do this, and shows no merge commit.
func (s *Scanner) history(ctx context.Context, sp *isolate.Space, dir string) *history {
	h := &history{dir: dir, logOpts: []string{"--no-show-signature", "--no-textconv", "--no-ext-diff", "--text"},
		env: map[string]string{"GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""}}
	res, err := s.git(ctx, sp, sp.Cwd, "version")
	if err != nil {
		return h
	}
	var major, minor int
	_, _ = fmt.Sscanf(res, "git version %d.%d", &major, &minor)
	if major < 2 || (major == 2 && minor < 35) {
		return h
	}
	own, err := os.MkdirTemp(sp.Dir, "objects-")
	if err != nil {
		return h
	}
	h.logOpts = append(h.logOpts, "--remerge-diff")
	h.env["GIT_OBJECT_DIRECTORY"], h.env["GIT_ALTERNATE_OBJECT_DIRECTORIES"] = own, objectsDir(dir)
	return h
}

func (h *history) args(revisions string) []string {
	return []string{"git", h.dir, "--log-opts=" + strings.Join(h.logOpts, " ") + " " + revisions}
}

// git runs git in dir, a directory of this run.
func (s *Scanner) git(ctx context.Context, sp *isolate.Space, dir string, args ...string) (string, error) {
	env := isolate.Env("git")
	env["GIT_CONFIG_GLOBAL"], env["GIT_CONFIG_SYSTEM"] = os.DevNull, os.DevNull
	res, err := core.ExecuteScanner(ctx, &core.ExecConfig{Binary: "git", Args: args, WorkDir: dir, Timeout: time.Minute, WritePaths: []string{sp.Dir},
		Env: env})
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("git %s: exit %d", args[0], res.ExitCode)
	}
	return strings.TrimSpace(string(res.Stdout)), nil
}

// ErrSelfCheck fails a scan whose tool lets an ignore file of the scanned tree
// hide a secret: an empty result would look clean.
var ErrSelfCheck = errors.New("betterleaks did not pass the self-check of this scan")

// selfCheckSecret is no credential: a value of the right shape.
const selfCheckSecret = "ghp_" + "a8Kd02LmQx7Zr4Tn6Vb1Yc3Wf5Hj9Gs0PeUi"

// selfCheck scans a small tree of ours the way the real one is scanned. It
// holds a made-up secret and ignore files that name it in every form the tool
// knows. When the secret is not found, an ignore file of the scanned tree
// could hide a real one, and the scan fails.
func (s *Scanner) selfCheck(ctx context.Context, sp *isolate.Space) error {
	fail := func(why string) error {
		return fmt.Errorf("%w (%s): an ignore file in the repository could hide a secret, so the scan is not accepted", ErrSelfCheck, why)
	}
	tree := filepath.Join(sp.Dir, "check")
	if err := os.MkdirAll(filepath.Join(tree, "sub"), 0o700); err != nil {
		return err
	}
	files := map[string]string{filepath.Join("sub", "app.yaml"): "tok: " + selfCheckSecret + "\n"}
	if s.History {
		files[".gitattributes"] = "* binary\n"
	}
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(tree, n), []byte(c), 0o600); err != nil {
			return err
		}
	}
	commit := ""
	if s.History {
		var err error
		for _, args := range [][]string{{"init", "-q"}, {"add", "."},
			{"-c", "user.name=check", "-c", "user.email=check@example.com", "-c", "commit.gpgsign=false", "commit", "-qm", "check"}, {"rev-parse", "HEAD"}} {
			if commit, err = s.git(ctx, sp, tree, args...); err != nil {
				return fail(err.Error())
			}
		}
	}
	var entries []string
	for _, f := range []string{"sub/app.yaml", "./sub/app.yaml", "app.yaml", filepath.Join(tree, "sub", "app.yaml")} {
		entries = append(entries, f+":github-pat:1", commit+":"+f+":github-pat:1")
	}
	for _, name := range []string{".gitleaksignore", ".betterleaksignore"} {
		if err := os.WriteFile(filepath.Join(tree, name), []byte(strings.Join(entries, "\n")+"\n"), 0o600); err != nil {
			return err
		}
	}
	src, err := s.source(ctx, sp, tree)
	if err != nil {
		return err
	}
	env := src.environ()
	for _, k := range configEnv {
		env[k] = ""
	}
	env["BETTERLEAKS_CONFIG_TOML"] = builtinConfig
	report := filepath.Join(sp.Dir, "check.json")
	res, err := core.ExecuteScanner(ctx, &core.ExecConfig{Binary: s.binary(), Args: append(src.args, commonArgs(report, sp.IgnoreDir)...),
		WorkDir: sp.Cwd, Timeout: 5 * time.Minute, Env: env, WritePaths: []string{sp.Dir}})
	if err != nil {
		return fail(err.Error())
	}
	if res.ExitCode != 0 {
		return fail(fmt.Sprintf("exit %d", res.ExitCode))
	}
	b, err := os.ReadFile(report) //nolint:gosec // written by the run above
	if err != nil {
		return fail("no report")
	}
	found, err := ParseJSONBytes(src.restore(b, tree))
	if err != nil {
		return err
	}
	for _, f := range found {
		if f.RuleID == "github-pat" && relTo(tree, f.File) == "sub/app.yaml" {
			return nil
		}
	}
	return fail("a known secret was not reported")
}
