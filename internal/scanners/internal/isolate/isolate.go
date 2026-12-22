// Package isolate keeps the scanned tree from steering the scanner that reads
// it. The tree belongs to whoever can write to the repository; the sensor's
// configuration and the platform decide how it is scanned.
//
// A scanner of a tree starts in an empty private directory (Space.Cwd), never
// in the tree: a configuration file the tool looks for by default is then
// never one of the tree's, whatever name a later version adds. It also gets
// our own empty files where a flag exists, an environment without anything
// that sends the scan elsewhere, and registry logins only for the registries
// of that scan. The files the tree holds are named in the report
// (internal/unusedconfig); a result is suppressed in OpenCTEM.
package isolate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/openctemio/sdk-go/pkg/core"

	"github.com/openctemio/sensor/internal/jobfiles"
)

// Space is the private directory of one run.
type Space struct {
	// Dir holds everything below. Grant it to the tool for writing.
	Dir string
	// Cwd is the empty directory the tool starts in.
	Cwd string
	// Config is an empty configuration file, Ignore an empty ignore file,
	// IgnoreDir its directory.
	Config, Ignore, IgnoreDir string
}

// New makes the space of one run of tool. Run the tool with the returned
// context (jobfiles.Dir).
func New(ctx context.Context, tool string) (context.Context, *Space, func(), error) {
	jctx, dir, cleanup, err := jobfiles.Dir(ctx, "openctem-"+tool)
	if err != nil {
		return ctx, nil, nil, err
	}
	s := &Space{Dir: dir, Cwd: filepath.Join(dir, "cwd"), Config: filepath.Join(dir, "config.yaml"),
		IgnoreDir: filepath.Join(dir, "ignore")}
	s.Ignore = filepath.Join(s.IgnoreDir, "none")
	for _, d := range []string{s.Cwd, s.IgnoreDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			cleanup()
			return ctx, nil, nil, err
		}
	}
	// "{}": trivy refuses secret rules without any content.
	for f, content := range map[string]string{s.Config: "{}\n", s.Ignore: ""} {
		if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
			cleanup()
			return ctx, nil, nil, err
		}
	}
	return jctx, s, cleanup, nil
}

// ValidateTreeArgs refuses the options that compare with a baseline commit:
// the engine then checks out files in the scanned directory, and git runs the
// filter programs its own configuration names.
func ValidateTreeArgs(args []string) error {
	for _, a := range args {
		flag, _, _ := strings.Cut(strings.TrimSpace(strings.ToLower(a)), "=")
		name := strings.TrimLeft(flag, "-")
		// Also a shortened name, which opengrep takes.
		if name != "" && name != flag && (strings.HasPrefix(name, "baseline") || strings.HasPrefix("baseline-commit", name)) {
			return fmt.Errorf("extra arg %q is not allowed: a scan compares with no baseline commit", a)
		}
	}
	return nil
}

// TreeEnv is Env for an engine that must start in the scanned tree and asks
// git for its file list there: the tree's own git configuration (a mounted
// directory can hold any) must not name a program for git to run.
func TreeEnv(tool string) map[string]string {
	env := Env(tool)
	n := 0
	for _, kv := range core.ScannerEnvironFor(tool) {
		if v, ok := strings.CutPrefix(kv, "GIT_CONFIG_COUNT="); ok {
			n, _ = strconv.Atoi(v) // the operator's own entries stay
		}
	}
	env["GIT_CONFIG_COUNT"] = strconv.Itoa(n + 1)
	env[fmt.Sprintf("GIT_CONFIG_KEY_%d", n)], env[fmt.Sprintf("GIT_CONFIG_VALUE_%d", n)] = "core.fsmonitor", "false"
	return env
}

// trivyEnv are the TRIVY_ variables an operator may set for trivy. No
// credential is here (registryLogin), and nothing that sends the scan or its
// report elsewhere: no server, module, plugin, template or output.
var trivyEnv = []string{
	"TRIVY_CACHE_DIR", "TRIVY_DB_REPOSITORY", "TRIVY_JAVA_DB_REPOSITORY", "TRIVY_CHECKS_BUNDLE_REPOSITORY",
	"TRIVY_SKIP_DB_UPDATE", "TRIVY_SKIP_JAVA_DB_UPDATE", "TRIVY_SKIP_CHECK_UPDATE", "TRIVY_OFFLINE_SCAN",
	"TRIVY_INSECURE", "TRIVY_TIMEOUT", "TRIVY_PARALLEL", "TRIVY_SEVERITY", "TRIVY_IGNORE_UNFIXED", "TRIVY_PLATFORM",
	"TRIVY_SKIP_DIRS", "TRIVY_SKIP_FILES", "TRIVY_PKG_TYPES", "TRIVY_PKG_RELATIONSHIPS", "TRIVY_IGNORE_STATUS",
	"TRIVY_DETECTION_PRIORITY", "TRIVY_DISTRO", "TRIVY_IMAGE_SRC", "TRIVY_MAX_IMAGE_SIZE", "TRIVY_VEX", "TRIVY_SKIP_VEX_REPO_UPDATE",
	"TRIVY_MISCONFIG_SCANNERS", "TRIVY_DISABLE_TELEMETRY", "TRIVY_SKIP_VERSION_CHECK", "TRIVY_NO_PROGRESS", "TRIVY_QUIET", "TRIVY_DEBUG",
}

// Env empties the variables of every other tool (TRIVY_PASSWORD for a secret
// scan): a tool gets its own configuration and no other tool's credentials,
// also when the sensor starts it itself (SENSOR_TOOL_RUNTIME=in-process).
func Env(tool string) map[string]string {
	own := map[string]bool{}
	for _, kv := range core.ScannerEnvironFor(tool) {
		k, _, _ := strings.Cut(kv, "=")
		own[k] = true
	}
	env := map[string]string{}
	for _, kv := range os.Environ() {
		if k, _, ok := strings.Cut(kv, "="); ok && core.VendorEnvName(k) && !own[k] {
			env[k] = ""
		}
	}
	return env
}

// TrivyEnv is the environment of one trivy run, on top of the scanner
// allowlist: every other TRIVY_ variable is emptied (trivy reads an empty one
// as not set), and the registry login is written for image ("" for a scan of
// files) and the operator's own registries. maven is a settings.xml for a scan
// of files ("" none).
func (s *Space) TrivyEnv(environ []string, image, maven string) (map[string]string, error) {
	env := Env("trivy")
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if ok && strings.HasPrefix(k, "TRIVY_") && !slices.Contains(trivyEnv, k) {
			env[k] = ""
		}
	}
	cfg, err := registryLogin(environ, image, s.Dir)
	if err != nil {
		return nil, err
	}
	env["DOCKER_CONFIG"] = cfg
	if image == "" {
		if err := s.fileScanHome(environ, maven, env); err != nil {
			return nil, err
		}
	}
	return env, nil
}

// MavenSettings names a Maven settings.xml for trivy's scans of files.
const MavenSettings = "SENSOR_MAVEN_SETTINGS"

// fileScanHome is the home directory of a trivy run that scans files. The
// tree decides which hosts trivy asks for a parent or a module (a pom.xml, a
// Terraform source), and trivy sends a login of ~/.m2/settings.xml to any
// repository a pom.xml gives the same id. So the sensor's home, with its
// Maven, git and Terraform logins, is not used: only its local Maven
// repository is linked, and the database cache stays where it was. An
// operator who needs a login for private parents names a settings file
// (MavenSettings).
func (s *Space) fileScanHome(environ []string, maven string, env map[string]string) error {
	home := filepath.Join(s.Dir, "home")
	m2 := filepath.Join(home, ".m2")
	if err := os.MkdirAll(m2, 0o700); err != nil {
		return err
	}
	old := envValue(environ, "HOME")
	if old != "" {
		repo := filepath.Join(old, ".m2", "repository")
		if fi, err := os.Stat(repo); err == nil && fi.IsDir() {
			_ = os.Symlink(repo, filepath.Join(m2, "repository")) // without it trivy asks the repositories
		}
	}
	if maven != "" {
		b, err := os.ReadFile(maven) //nolint:gosec // the operator's own path
		if err != nil {
			return fmt.Errorf("%s: %w", MavenSettings, err)
		}
		if err := os.WriteFile(filepath.Join(m2, "settings.xml"), b, 0o600); err != nil {
			return err
		}
	}
	if envValue(environ, "TRIVY_CACHE_DIR") == "" {
		switch x := envValue(environ, "XDG_CACHE_HOME"); {
		case x != "":
			env["TRIVY_CACHE_DIR"] = filepath.Join(x, "trivy")
		case old != "":
			env["TRIVY_CACHE_DIR"] = filepath.Join(old, ".cache", "trivy")
		}
	}
	env["HOME"] = home
	return nil
}

// NotPassed says which TRIVY_ settings of the operator do not reach trivy
// ("" none), so that none loses its effect without a word.
func NotPassed(environ []string) string {
	var names []string
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if ok && v != "" && strings.HasPrefix(k, "TRIVY_") && !slices.Contains(trivyEnv, k) && !slices.Contains(names, k) &&
			!slices.Contains([]string{"TRIVY_USERNAME", "TRIVY_PASSWORD", "TRIVY_REGISTRY_TOKEN"}, k) {
			names = append(names, k)
		}
	}
	var out []string
	if len(names) > 0 {
		slices.Sort(names)
		out = append(out, "these variables are not passed to trivy: "+strings.Join(names, ", "))
	}
	if strings.Contains(envValue(environ, "TRIVY_USERNAME"), ",") {
		out = append(out, "TRIVY_USERNAME names several logins: only the first is used; use a docker login per registry instead")
	}
	return strings.Join(out, "; ")
}

func envValue(environ []string, name string) string {
	v := ""
	for _, kv := range environ {
		if k, val, ok := strings.Cut(kv, "="); ok && k == name {
			v = val // the last one wins, as in exec
		}
	}
	return strings.TrimSpace(v)
}

// dockerHub is the key of Docker Hub in a docker configuration.
const dockerHub = "https://index.docker.io/v1/"

// registryOf is the registry of an image or artifact reference, as a docker
// configuration names it.
func registryOf(ref string) string {
	first, _, ok := strings.Cut(ref, "/")
	if !ok || (!strings.ContainsAny(first, ".:") && first != "localhost") || first == "docker.io" || first == "index.docker.io" {
		return dockerHub
	}
	return first
}

// registryLogin writes the docker configuration of one trivy run into dir and
// returns its directory (DOCKER_CONFIG). trivy sends TRIVY_USERNAME and
// TRIVY_PASSWORD to every registry it talks to, so they are never passed on:
// the login is stored for the registry of the scanned image and for the
// registries the operator named for trivy's own data, and for no other. The
// same registries keep the login of the operator's docker configuration.
func registryLogin(environ []string, image, dir string) (string, error) {
	var hosts []string
	add := func(ref string) {
		if h := registryOf(ref); !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	if image != "" {
		add(image)
	}
	for _, k := range []string{"TRIVY_DB_REPOSITORY", "TRIVY_JAVA_DB_REPOSITORY", "TRIVY_CHECKS_BUNDLE_REPOSITORY"} {
		for _, ref := range strings.Split(envValue(environ, k), ",") {
			if ref = strings.TrimSpace(ref); ref != "" {
				add(ref)
			}
		}
	}
	type login struct {
		Auth          string `json:"auth,omitempty"`
		Username      string `json:"username,omitempty"`
		Password      string `json:"password,omitempty"`
		IdentityToken string `json:"identitytoken,omitempty"`
		RegistryToken string `json:"registrytoken,omitempty"`
	}
	type config struct {
		Auths       map[string]login  `json:"auths,omitempty"`
		CredsStore  string            `json:"credsStore,omitempty"`
		CredHelpers map[string]string `json:"credHelpers,omitempty"`
	}
	from := envValue(environ, "DOCKER_CONFIG")
	if from == "" {
		if home := envValue(environ, "HOME"); home != "" {
			from = filepath.Join(home, ".docker")
		}
	}
	var have config
	if from != "" {
		if b, err := os.ReadFile(filepath.Join(from, "config.json")); err == nil { // #nosec G304 -- the operator's docker configuration
			if err := json.Unmarshal(b, &have); err != nil {
				return "", fmt.Errorf("the docker configuration in %s is not readable JSON", from)
			}
		}
	}
	out := config{Auths: map[string]login{}, CredHelpers: map[string]string{}}
	user, _, _ := strings.Cut(envValue(environ, "TRIVY_USERNAME"), ",")
	pass, _, _ := strings.Cut(envValue(environ, "TRIVY_PASSWORD"), ",")
	token := envValue(environ, "TRIVY_REGISTRY_TOKEN")
	for _, h := range hosts {
		switch {
		case token != "":
			out.Auths[h] = login{RegistryToken: token}
		case user != "" && pass != "":
			out.Auths[h] = login{Auth: base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))}
		case have.CredHelpers[h] != "":
			out.CredHelpers[h] = have.CredHelpers[h]
		case have.CredsStore != "":
			out.CredHelpers[h] = have.CredsStore
		default:
			for _, k := range []string{h, "https://" + h, "http://" + h} {
				if l, ok := have.Auths[k]; ok {
					out.Auths[h] = l
					break
				}
			}
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	cfg := filepath.Join(dir, "docker")
	if err := os.Mkdir(cfg, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(cfg, "config.json"), b, 0o600); err != nil {
		return "", err
	}
	return cfg, nil
}
