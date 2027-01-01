package main

// `openctemio-sensor install URL [--join VALUE]`: prints the shell script
// that installs this very image on the host it runs on:
//
//	docker run --rm ghcr.io/openctemio/sensor:vX.Y.Z@sha256:… install \
//	  https://openctem.example.com --join acme.… | sh
//
// The checks that can fail (address, proxy, certificate, clock, a damaged
// join value) run here, in the short-lived container, before anything is
// printed: on a failure the sentence goes to standard error and the script
// is only `exit 1`, so the host is left as it was.
//
// Security: what this command prints runs on the host with the rights of
// the person who pipes it to a shell. The script is one reviewed template
// (install/docker.sh.tmpl) held by a golden file; every value from the
// command line is checked and shell-quoted. It never runs sudo or uses the
// Docker socket, and the container it starts gets neither.
//
// Whether the sensor may scan private networks is the host owner's answer,
// given on the host's terminal when the script asks. No flag of this command
// and nothing in a join value gives it. --allow-private and --revoke-private
// are how the script writes that answer into /etc/openctem.

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"text/template"
	"time"

	"github.com/openctemio/sdk-go/pkg/httpsec"
	"github.com/openctemio/sdk-go/pkg/sensorkit"
	"github.com/openctemio/sdk-go/pkg/sensorproto/pairing"
	"github.com/openctemio/sensor/internal/imageprofile"
)

//go:embed install/docker.sh.tmpl
var installScript string

var installTemplate = template.Must(template.New("docker.sh").Funcs(template.FuncMap{"quote": shellQuote}).Parse(installScript))

// installName is the container's name; its volume is <name>-data. One
// installed sensor per host: several go through deploy/multi.
const installName = "openctem-sensor"

// installImageRE is an image reference as a person may type it: safe in a
// shell even before it is quoted.
var installImageRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,511}$`)

// installSensorNameRE is a sensor name proposed on the command line.
var installSensorNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}$`)

// installDeps are what the command reaches outside the process.
type installDeps struct {
	check   func(context.Context, installPlan) error
	dataDir string
	// hostDir is the host's /etc/openctem as --allow-private sees it.
	hostDir string
}

var defaultInstallDeps = installDeps{check: checkPlatform, dataDir: "/var/lib/openctem", hostDir: "/etc/openctem"}

// installPlan is a parsed command line.
type installPlan struct {
	URL, JoinValue, Proxy, Name, Image string
	Join                               *pairing.Join
}

func runInstallCommand(args []string, stdout, stderr io.Writer, d installDeps) int {
	plan, onHost, code := parseInstallArgs(args, stderr)
	if code >= 0 {
		if code != 0 {
			_, _ = fmt.Fprintln(stdout, "exit 1")
		}
		return code
	}
	if onHost != "" {
		var err error
		switch onHost {
		case flagCheckData:
			err = checkDataVolume(d.dataDir)
		case flagAllowPrivate:
			err = writeConsent(d.hostDir)
		case flagRevokePrivate:
			err = removeConsent(d.hostDir)
		}
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, _ = fmt.Fprintf(stderr, "Checking %s ...\n", plan.URL)
	err := d.check(ctx, plan)
	var script string
	if err == nil {
		script, err = renderInstallScript(plan)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "\n%v\nNothing was installed.\n", err)
		_, _ = fmt.Fprintln(stdout, "exit 1")
		return 1
	}
	_, _ = fmt.Fprintln(stderr, "The platform answers.")
	if _, err := io.WriteString(stdout, script); err != nil {
		return 1
	}
	return 0
}

// The flags the script itself runs this command with, on the host.
const (
	flagCheckData     = "check-data"
	flagAllowPrivate  = "allow-private"
	flagRevokePrivate = "revoke-private"
)

// parseInstallArgs returns the plan or the step the script asks for, or an
// exit code of 0 or more.
func parseInstallArgs(args []string, stderr io.Writer) (plan installPlan, onHost string, code int) {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&plan.JoinValue, "join", "", "Join value of the console's install command: your organization and the platform's fingerprints")
	fs.StringVar(&plan.Proxy, "proxy", "", "Proxy to reach the platform through, such as http://proxy.example.com:3128 (without a password)")
	fs.StringVar(&plan.Name, "name", "", "Name to propose for the sensor (default: this host's name)")
	fs.StringVar(&plan.Image, "image", "", "Image to run (default: the image this command runs from)")
	var checkData, allow, revoke bool
	fs.BoolVar(&checkData, flagCheckData, false, "Check that the sensor's data volume can be written, and exit (the script runs it)")
	fs.BoolVar(&allow, flagAllowPrivate, false, "Record the host owner's yes to private networks, and exit (the script runs it after asking)")
	fs.BoolVar(&revoke, flagRevokePrivate, false, "Take that record back, and exit (the script runs it when the install fails)")
	fs.Usage = func() {
		_, _ = fmt.Fprintf(fs.Output(), "Usage: %s install URL [--join VALUE] [--proxy URL] [--name NAME]\n\n"+
			"Prints a script that installs this sensor on the host with Docker. Pipe it to sh to install.\n\nFlags:\n", binName)
		fs.PrintDefaults()
	}
	bad := func(format string, a ...any) (installPlan, string, int) {
		_, _ = fmt.Fprintf(stderr, format+"\n", a...)
		return installPlan{}, "", 2
	}
	// Flags may follow the address (flag stops at the first other word).
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return installPlan{}, "", 0
			}
			return installPlan{}, "", 2
		}
		if fs.NArg() == 0 {
			break
		}
		if plan.URL != "" {
			return bad("install takes one platform address; %q is one too many", fs.Arg(0))
		}
		plan.URL, rest = fs.Arg(0), fs.Args()[1:]
	}
	if allow || revoke {
		if fs.NFlag() != 1 || plan.URL != "" {
			return bad("--allow-private and --revoke-private are used alone: the install script runs them on the host.")
		}
		if allow {
			return plan, flagAllowPrivate, -1
		}
		return plan, flagRevokePrivate, -1
	}
	if checkData {
		return plan, flagCheckData, -1
	}
	if imageprofile.Name != "" {
		return bad("The short command installs the standard sensor only. Use \"Show every step\" in the console.")
	}
	if plan.URL == "" {
		fs.Usage()
		return installPlan{}, "", 2
	}
	if _, err := httpsec.CheckAPIBaseURL(plan.URL); err != nil {
		if strings.HasPrefix(strings.ToLower(plan.URL), "http://") {
			return bad("This address starts with http://. Use the platform's https address.")
		}
		return bad("%v", err)
	}
	plan.URL = strings.TrimRight(plan.URL, "/")
	join, err := sensorkit.ResolveJoin(plan.JoinValue, sensorkit.JoinAnchors{})
	if err != nil {
		return bad("%v", err)
	}
	plan.JoinValue, plan.Join = strings.TrimSpace(plan.JoinValue), join
	if plan.Proxy != "" {
		p, err := httpsec.ParseProxySetting(plan.Proxy, "")
		if err != nil {
			return bad("--proxy: %v", err)
		}
		if p.URL != nil && p.URL.User != nil {
			return bad("--proxy does not take a password: it would stay readable in the container's settings. Use \"Show every step\" in the console, with the proxy in a file only root can read.")
		}
	}
	if plan.Image != "" && !installImageRE.MatchString(plan.Image) {
		return bad("--image is not an image name")
	}
	if plan.Name != "" && !installSensorNameRE.MatchString(plan.Name) {
		return bad("--name takes letters, digits, spaces and . _ - (at most 100)")
	}
	return plan, "", -1
}

// Labels of the published image (Dockerfile, last stage): with them the
// script finds the image it was printed by.
const (
	installVersionLabel = "io.openctem.sensor.version"
	installProfileLabel = "io.openctem.sensor.profile"
)

func renderInstallScript(p installPlan) (string, error) {
	env := []string{"SENSOR_API_URL=" + p.URL}
	if p.JoinValue != "" {
		env = append(env, sensorkit.EnvJoin+"="+p.JoinValue)
	}
	if p.Proxy != "" {
		env = append(env, sensorkit.EnvControlProxy+"="+p.Proxy)
	}
	if p.Name != "" {
		env = append(env, sensorkit.EnvSensorName+"="+p.Name)
	}
	var b strings.Builder
	err := installTemplate.Execute(&b, map[string]any{
		"Version": Version, "Name": installName, "Image": p.Image, "Env": env,
		"VersionLabel": "label=" + installVersionLabel + "=" + Version,
		"ProfileLabel": "label=" + installProfileLabel + "=standard",
		"Seccomp":      strings.TrimRight(string(seccompProfile), "\n"),
	})
	return b.String(), err
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// consentFile is the host owner's permission to scan private networks. The
// sensor counts it only when root owns it and its directory.
const consentFile = "allow-private"

// writeConsent makes the file. Nothing that is already there is touched: a
// file or a link fails the exclusive create.
func writeConsent(dir string) error {
	f, err := os.OpenFile(filepath.Join(dir, consentFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) //nolint:gosec // G302: the sensor and the script read it
	if err != nil {
		return err
	}
	// The mode the sensor expects, whatever the umask.
	err = f.Chmod(0o644)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func removeConsent(dir string) error {
	err := os.Remove(filepath.Join(dir, consentFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// dataProbeBytes is what the data volume must take: enough to notice a disk
// that is about full, little enough to be quick.
const dataProbeBytes = 32 << 20

// checkDataVolume writes, syncs and removes a file on the sensor's data
// volume.
func checkDataVolume(dir string) error {
	f, err := os.CreateTemp(dir, ".install-check-*")
	if err == nil {
		defer func() { _ = os.Remove(f.Name()) }()
		_, err = io.CopyN(f, zeros{}, dataProbeBytes)
		if serr := f.Sync(); err == nil {
			err = serr
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return errors.New("The disk of this host is full: the sensor's data volume has no room.") //nolint:staticcheck // ST1005: shown to the operator as is
	default:
		return fmt.Errorf("The sensor cannot write its data volume (%s): %v.", filepath.Clean(dir), errors.Unwrap(err)) //nolint:staticcheck // ST1005: shown to the operator as is
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// installClient is the client the check uses; tests replace it.
var installClient = func() *http.Client { return httpsec.NewAPIClient(15 * time.Second) }

// installLoopback reports whether a URL names the machine itself, which in a
// container is the container.
func installLoopback(u *url.URL) bool {
	h := strings.ToLower(u.Hostname())
	return h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasPrefix(h, "127.") || h == "::1"
}
