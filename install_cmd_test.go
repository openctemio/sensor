package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/openctemio/sdk-go/pkg/sensorproto/pairing"
)

func testJoinValue(t *testing.T) string {
	t.Helper()
	s, err := pairing.Join{Organization: "acme", PlatformKey: pairing.Encode(bytes.Repeat([]byte{1}, 32)),
		JobSigningRoot: "SHA256:" + strings.Repeat("02", 32), CASHA256: []string{strings.Repeat("03", 32)}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func passes(context.Context, installPlan) error { return nil }

func runInstall(t *testing.T, d installDeps, args ...string) (int, string, string) {
	t.Helper()
	old := Version
	Version = "v0.45.0"
	t.Cleanup(func() { Version = old })
	var out, errw bytes.Buffer
	code := runInstallCommand(args, &out, &errw, d)
	return code, out.String(), errw.String()
}

const testURL = "https://ctem.example.com"

// The script is reviewed as text: a change shows here as a diff of the
// golden file (UPDATE_GOLDEN=1 rewrites it).
func TestInstall_GoldenScript(t *testing.T) {
	code, script, _ := runInstall(t, installDeps{check: passes}, testURL+"/", "--join", testJoinValue(t))
	if code != 0 {
		t.Fatal(code)
	}
	profile := strings.TrimRight(string(seccompProfile), "\n")
	if strings.Count(script, profile) != 1 {
		t.Fatal("the script does not carry this image's seccomp profile")
	}
	got := strings.Replace(script, profile, "<docker/seccomp/sensor.json>", 1)
	const file = "testdata/install/docker.sh.golden"
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(file, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("the install script changed; review it, then UPDATE_GOLDEN=1 go test . -run GoldenScript\n%s", got)
	}
	// sudo is named for the person to type, never run.
	for _, line := range strings.Split(got, "\n") {
		if strings.Contains(line, "sudo") && !strings.HasPrefix(strings.TrimSpace(line), "say ") {
			t.Errorf("the script may run sudo: %q", line)
		}
	}
	for _, never := range []string{"docker.sock", "--privileged", "--cap-add", "unconfined", "curl"} {
		if strings.Contains(got, never) {
			t.Errorf("the script says %q", never)
		}
	}
	for _, must := range []string{"--read-only", "--cap-drop ALL", "--security-opt no-new-privileges:true", "--security-opt seccomp=",
		"--tmpfs /tmp", "/etc/openctem:/etc/openctem:ro", "SENSOR_KILL_SWITCH_FILE=/etc/openctem/STOP", `--hostname "$(uname -n)"`,
		"consent_dir=/etc/openctem\n", "-user 0 ", "read -r answer </dev/tty"} {
		if !strings.Contains(got, must) {
			t.Errorf("the script lacks %q", must)
		}
	}
}

// A failed check prints its sentence for the person and `exit 1` for the
// shell, so nothing happens on the host.
func TestInstall_FailedCheckInstallsNothing(t *testing.T) {
	code, out, errw := runInstall(t, installDeps{check: func(context.Context, installPlan) error {
		return errors.New("Cannot reach the platform.") //nolint:staticcheck // ST1005: as shown
	}}, testURL)
	if code != 1 || out != "exit 1\n" || !strings.Contains(errw, "Cannot reach the platform.\nNothing was installed.") {
		t.Fatalf("code %d stdout %q stderr %q", code, out, errw)
	}
}

func TestInstall_RefusesBadArguments(t *testing.T) {
	join := testJoinValue(t)
	for name, c := range map[string]struct {
		args []string
		says string
	}{
		"no address":          {nil, "Usage"},
		"two addresses":       {[]string{testURL, "https://other.example.com"}, "one too many"},
		"plain http":          {[]string{"http://ctem.example.com"}, "https"},
		"cut join value":      {[]string{testURL, "--join", join[:50]}, "Copy the whole command again"},
		"proxy with password": {[]string{testURL, "--proxy", "http://u:secret@proxy:3128"}, "does not take a password"},
		"not a proxy":         {[]string{testURL, "--proxy", "ftp://proxy"}, "--proxy"},
		"image with a quote":  {[]string{testURL, "--image", "x'; id; '"}, "not an image name"},
		"image as a flag":     {[]string{testURL, "--image", "--privileged"}, "not an image name"},
		"name with a newline": {[]string{testURL, "--name", "a\nb"}, "--name"},
	} {
		called := false
		code, out, errw := runInstall(t, installDeps{check: func(context.Context, installPlan) error { called = true; return nil }}, c.args...)
		if code != 2 || out != "exit 1\n" || called || !strings.Contains(errw, c.says) || strings.Contains(errw, "secret") {
			t.Errorf("%s: code %d stdout %.60q called %t stderr %q", name, code, out, called, errw)
		}
	}
}

// A plain http address gets one next step, not a development setting.
func TestInstall_PlainHTTPNamesHTTPS(t *testing.T) {
	_, _, errw := runInstall(t, installDeps{}, "http://ctem.example.com")
	if !strings.Contains(errw, "Use the platform's https address") || strings.Contains(errw, "INSECURE") {
		t.Fatalf("stderr %q", errw)
	}
}

// host is a machine with a stand-in for docker.
type host struct {
	t   *testing.T
	dir string
}

func newHost(t *testing.T, log string, set ...string) *host {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	h := &host{t, t.TempDir()}
	for _, d := range []string{"set", "bin", "tmp"} {
		if err := os.Mkdir(filepath.Join(h.dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	fake, err := os.ReadFile("testdata/install/docker")
	if err != nil {
		t.Fatal(err)
	}
	h.write("bin/docker", string(fake))
	if err := os.Chmod(filepath.Join(h.dir, "bin/docker"), 0o700); err != nil { //nolint:gosec // G302: a program
		t.Fatal(err)
	}
	h.write("bin/sleep", "#!/bin/sh\n")
	if err := os.Chmod(filepath.Join(h.dir, "bin/sleep"), 0o700); err != nil { //nolint:gosec // G302: a program
		t.Fatal(err)
	}
	h.write("log", log)
	for _, s := range set {
		h.write("set/"+s, "")
	}
	return h
}

func (h *host) write(name, content string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.dir, name), []byte(content), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *host) has(name string) bool {
	_, err := os.Stat(filepath.Join(h.dir, name))
	return err == nil
}

func (h *host) calls() string {
	b, _ := os.ReadFile(filepath.Join(h.dir, "calls"))
	return string(b)
}

func (h *host) sh(script string) (int, string) {
	h.t.Helper()
	cmd := exec.Command("sh")
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = []string{"PATH=" + filepath.Join(h.dir, "bin") + ":" + os.Getenv("PATH"), "FAKE=" + h.dir, "TMPDIR=" + filepath.Join(h.dir, "tmp")}
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		h.t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), string(out)
}

const pairedLog = `Preflight noise
This sensor has no identity yet; pairing with https://ctem.example.com (identity in /x).

Pair this sensor: open https://ctem.example.com/activate?code=K7QM-4ZTD
  Code:        K7QM-4ZTD
  Fingerprint: 512 tiger violet anchor
Paired: sensor "web-gw-1" (id) in organization Acme. Identity saved in /x.
later noise
`

func installScriptFor(t *testing.T, args ...string) string {
	t.Helper()
	code, script, errw := runInstall(t, installDeps{check: passes}, append([]string{testURL, "--join", testJoinValue(t)}, args...)...)
	if code != 0 {
		t.Fatal(errw)
	}
	return script
}

func TestInstallScript_InstallsAndShowsTheCode(t *testing.T) {
	h := newHost(t, pairedLog)
	code, out := h.sh(installScriptFor(t))
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, s := range []string{"Started openctem-sensor.", "Code:        K7QM-4ZTD", "Fingerprint: 512", "Paired: sensor"} {
		if !strings.Contains(out, s) {
			t.Errorf("not shown: %q\n%s", s, out)
		}
	}
	if strings.Contains(out, "noise") {
		t.Errorf("shows lines that are not about the pairing:\n%s", out)
	}
	if !h.has("container-openctem-sensor") || !h.has("volume-openctem-sensor-data") {
		t.Error("the container or its volume is missing")
	}
	got, _ := os.ReadFile(filepath.Join(h.dir, "profile"))
	if strings.TrimSpace(string(got)) != strings.TrimSpace(string(seccompProfile)) {
		t.Error("the container did not get the image's seccomp profile")
	}
	calls := h.calls()
	if !strings.Contains(calls, "ghcr.io/openctemio/sensor@sha256:dd") || !strings.Contains(calls, "-e SENSOR_API_URL=https://ctem.example.com") ||
		!strings.Contains(calls, "-e SENSOR_JOIN=acme.") {
		t.Errorf("calls:\n%s", calls)
	}
	left, _ := os.ReadDir(filepath.Join(h.dir, "tmp"))
	if len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

// Whatever part of the script arrives, only the whole of it does anything.
func TestInstallScript_CutOffDoesNothing(t *testing.T) {
	script := installScriptFor(t)
	end := strings.LastIndex(script, "main \"$@\"")
	h := newHost(t, pairedLog)
	for i := 0; i <= end; i++ {
		// Every byte of the text people wrote; every 499th of the profile.
		if in := strings.Index(script, "{\n"); strings.Contains(script[i:end], "OPENCTEM_SECCOMP") && i > strings.Index(script, "'OPENCTEM_SECCOMP'")+200 && i%499 != 0 && in >= 0 {
			continue
		}
		if i < end-400 && i%23 != 0 {
			continue
		}
		h.sh(script[:i])
		if c := h.calls(); c != "" {
			t.Fatalf("cut at %d of %d, docker was called: %s", i, len(script), c)
		}
	}
}

// What stops the install leaves the host as it was, and says why.
func TestInstallScript_FailuresLeaveNothing(t *testing.T) {
	for _, c := range []struct{ set, says string }{
		{"stopped", "Docker is not running, or this user may not use it"},
		{"podman", "does not support Podman"},
		{"rootless", "does not support rootless Docker"},
		{"no-image", "no longer has the image"},
		{"two-images", "several builds of this sensor release:\n  ghcr.io/openctemio/sensor:v0.45.0  aa\n  local/sensor:dev  bb\n"},
		{"no-volume", "could not make the volume"},
		{"disk-full", "The disk of this host is full"},
		{"no-start", "Docker could not start the sensor: docker: Error response from daemon: no space left on device. Nothing was installed."},
	} {
		t.Run(c.set, func(t *testing.T) {
			h := newHost(t, pairedLog, c.set)
			code, out := h.sh(installScriptFor(t))
			if code == 0 || !strings.Contains(out, c.says) {
				t.Errorf("exit %d, want %q:\n%s", code, c.says, out)
			}
			if h.has("container-openctem-sensor") || h.has("volume-openctem-sensor-data") {
				t.Error("something was left behind")
			}
			if left, _ := os.ReadDir(filepath.Join(h.dir, "tmp")); len(left) != 0 {
				t.Errorf("temporary files left: %v", left)
			}
		})
	}
}

// Data that was here before is never removed, whatever fails.
func TestInstallScript_KeepsEarlierData(t *testing.T) {
	for _, set := range []string{"disk-full", "no-start"} {
		h := newHost(t, pairedLog, set)
		h.write("volume-openctem-sensor-data", "")
		if code, out := h.sh(installScriptFor(t)); code == 0 || !h.has("volume-openctem-sensor-data") || strings.Contains(h.calls(), "volume rm") {
			t.Errorf("%s: exit %d, earlier volume removed\n%s", set, code, out)
		}
	}
	h := newHost(t, "  Identity: key-bound sensor 1 (key x)\n")
	h.write("volume-openctem-sensor-data", "")
	if code, out := h.sh(installScriptFor(t)); code != 0 || !strings.Contains(out, "keeps its identity") || !strings.Contains(out, "already paired") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func TestInstallScript_ExistingSensorIsNotTouched(t *testing.T) {
	h := newHost(t, pairedLog)
	h.write("container-openctem-sensor", "")
	h.write("volume-openctem-sensor-data", "")
	code, out := h.sh(installScriptFor(t))
	if code == 0 || !h.has("container-openctem-sensor") || !h.has("volume-openctem-sensor-data") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, s := range []string{"Nothing was changed", "docker logs openctem-sensor", "docker rm -f openctem-sensor && docker volume rm openctem-sensor-data",
		"gives up the sensor's identity", "not"} {
		if !strings.Contains(out, s) {
			t.Errorf("does not say %q:\n%s", s, out)
		}
	}
	if strings.Contains(h.calls(), "run") {
		t.Errorf("calls:\n%s", h.calls())
	}
}

// A host that refuses the profile still gets a sensor, and is told.
func TestInstallScript_WithoutTheSystemCallFilter(t *testing.T) {
	h := newHost(t, pairedLog, "no-seccomp")
	code, out := h.sh(installScriptFor(t))
	if code != 0 || !h.has("container-openctem-sensor") || !strings.Contains(out, "does not accept the sensor's system call filter") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	runs := strings.Split(h.calls(), "\n")
	last := ""
	for _, c := range runs {
		if strings.HasPrefix(c, "run -d") {
			last = c
		}
	}
	if strings.Contains(last, "seccomp") || !strings.Contains(last, "--cap-drop ALL") || !strings.Contains(last, "--read-only") {
		t.Errorf("last start: %s", last)
	}
}

// A container that restarts while it waits (a host reboot, a crash) is
// followed on; one that keeps stopping is reported.
func TestInstallScript_FollowsARestart(t *testing.T) {
	waiting := strings.SplitAfter(pairedLog, "anchor\n")[0]
	h := newHost(t, waiting)
	h.write("log2", "Resuming the pairing request this sensor started earlier.\n  Code:        K7QM-4ZTD\nPaired: sensor \"a\"\n")
	if code, out := h.sh(installScriptFor(t)); code != 0 || !strings.Contains(out, "Resuming") || strings.Count(h.calls(), "run -d") != 1 {
		t.Errorf("exit %d\n%s", code, out)
	}
	h = newHost(t, "Error: something\n")
	if code, out := h.sh(installScriptFor(t)); code == 0 || !strings.Contains(out, "Error: something") || !strings.Contains(out, "stops before it is paired") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// The sensor's log may carry text the platform sent. It reaches the person's
// terminal without control or direction characters, so it cannot rewrite the
// code and fingerprint above it; other text stays as it is.
func TestInstallScript_LogTextCannotSteerTheTerminal(t *testing.T) {
	h := newHost(t, "Pairing failed: \x1b[2J\x1b]0;x\x07caf\u00e9 \u009b31m\u202e\u2066gone\x7f\r\t\\033 %s\n  Fingerprint: 435 \u00b7 fiddle\nPaired: sensor \"a\x1b[8m\"\n")
	code, out := h.sh(installScriptFor(t))
	if code != 0 || strings.ContainsFunc(out, func(r rune) bool { return r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)) }) {
		t.Errorf("exit %d\n%q", code, out)
	}
	for _, kept := range []string{"Pairing failed: [2J]0;xcaf\u00e9 31mgone\\033 %s\n", "  Fingerprint: 435 \u00b7 fiddle\n", "Paired: sensor \"a[8m\"\n"} {
		if !strings.Contains(out, kept) {
			t.Errorf("%q is not in %q", kept, out)
		}
	}
}

// The console's command names the image by digest, so the host has it without
// a tag; Docker 29 leaves such an image out of a plain list. The script finds
// it, and still asks when several builds of the release are there.
func TestInstallScript_FindsAnImageWithoutATag(t *testing.T) {
	h := newHost(t, pairedLog, "untagged")
	if code, out := h.sh(installScriptFor(t)); code != 0 || !h.has("container-openctem-sensor") {
		t.Errorf("exit %d\n%s", code, out)
	}
	h = newHost(t, pairedLog, "untagged", "two-images")
	code, out := h.sh(installScriptFor(t))
	if code == 0 || h.has("container-openctem-sensor") || !strings.Contains(out, "ghcr.io/openctemio/sensor:v0.45.0  aa\n  local/sensor:dev  bb\n") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// Nothing typed on the command line can become shell code.
func TestInstallScript_ValuesStayValues(t *testing.T) {
	h := newHost(t, pairedLog)
	code, out := h.sh(installScriptFor(t, "--name", "dmz 01", "--proxy", "http://proxy.example.com:3128", "--image", "registry.example.com/sensor:v1"))
	calls := h.calls()
	if code != 0 || !strings.Contains(calls, "-e SENSOR_NAME=dmz 01 ") || !strings.Contains(calls, "-e SENSOR_CONTROL_PROXY=http://proxy.example.com:3128") ||
		!strings.Contains(calls, " registry.example.com/sensor:v1") || strings.Contains(calls, "image ls") {
		t.Errorf("exit %d\n%s\n%s", code, out, calls)
	}
	if got := shellQuote(`a'b$(id)`); got != `'a'\''b$(id)'` {
		t.Errorf("shellQuote = %s", got)
	}
}

func TestCheckDataVolume(t *testing.T) {
	dir := t.TempDir()
	if err := checkDataVolume(dir); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("the check left %v", left)
	}
	if err := checkDataVolume(filepath.Join(dir, "missing")); err == nil || !strings.Contains(err.Error(), "cannot write its data volume") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat("/dev/full"); err == nil {
		if code, _, errw := runInstall(t, installDeps{dataDir: filepath.Join(dir, "missing")}, "--check-data"); code != 1 || strings.Count(strings.TrimSpace(errw), "\n") != 0 {
			t.Fatalf("--check-data: code %d %q", code, errw)
		}
	}
}
