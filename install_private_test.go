//go:build linux

package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const privateQuestion = "May this host scan private networks (10.x, 172.16-31.x, 192.168.x)? [Y/n] "

// consentHost is a host with the script pointed at its own /etc/openctem.
type consentHost struct {
	*host
	script, consent, line string
}

// newConsentHost: uid is what `id -u` answers on the host. The files a test
// makes belong to the test's user, who stands for root in the file check.
func newConsentHost(t *testing.T, uid int, set ...string) *consentHost {
	t.Helper()
	h := newHost(t, pairedLog, set...)
	h.write("bin/id", "#!/bin/sh\necho "+strconv.Itoa(uid)+"\n")
	if err := os.Chmod(filepath.Join(h.dir, "bin/id"), 0o700); err != nil { //nolint:gosec // G302: a program
		t.Fatal(err)
	}
	dir := filepath.Join(h.dir, "etc-openctem")
	script := installScriptFor(t)
	for _, r := range [][2]string{
		{"consent_dir=/etc/openctem\n", "consent_dir=" + dir + "\n"},
		{"-user 0 ", "-user " + strconv.Itoa(os.Getuid()) + " "},
	} {
		if !strings.Contains(script, r[0]) {
			t.Fatalf("the script lacks %q", r[0])
		}
		script = strings.ReplaceAll(script, r[0], r[1])
	}
	consent := filepath.Join(dir, "allow-private")
	return &consentHost{h, script, consent, "sudo touch " + consent}
}

func (h *consentHost) allowed() bool {
	_, err := os.Lstat(h.consent)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		h.t.Fatal(err)
	}
	return err == nil
}

func (h *consentHost) command() *exec.Cmd {
	cmd := exec.Command("sh")
	cmd.Stdin = strings.NewReader(h.script)
	cmd.Env = []string{"PATH=" + filepath.Join(h.dir, "bin") + ":" + os.Getenv("PATH"), "FAKE=" + h.dir, "TMPDIR=" + filepath.Join(h.dir, "tmp"),
		// None of these is an answer.
		"ALLOW_PRIVATE=y", "answer=y", "SENSOR_ALLOW_PRIVATE_TARGETS=1", "consent_dir=/nowhere"}
	return cmd
}

// withoutTerminal runs the script in a session that has no terminal.
func (h *consentHost) withoutTerminal() (int, string) {
	h.t.Helper()
	cmd := h.command()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		h.t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), string(out)
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip("no pseudo terminal: ", err)
	}
	t.Cleanup(func() { _ = master.Close() })
	conn, err := master.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	var ierr error
	if err := conn.Control(func(fd uintptr) {
		if ierr = unix.IoctlSetPointerInt(int(fd), unix.TIOCSPTLCK, 0); ierr == nil {
			n, ierr = unix.IoctlGetInt(int(fd), unix.TIOCGPTN)
		}
	}); err != nil || ierr != nil {
		t.Fatal(err, ierr)
	}
	slave, err = os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = slave.Close() })
	return master, slave
}

// onTerminal runs the script with a controlling terminal. early is typed
// before the script starts; answer once the question is on the screen.
func (h *consentHost) onTerminal(early, answer string) (int, string) {
	h.t.Helper()
	master, slave := openPTY(h.t)
	screen, out := &lockedBuffer{}, &lockedBuffer{}
	go func() {
		buf := make([]byte, 1024)
		for {
			n, err := master.Read(buf)
			_, _ = screen.Write(buf[:n])
			if err != nil {
				return
			}
		}
	}()
	if _, err := master.WriteString(early); err != nil {
		h.t.Fatal(err)
	}
	cmd := h.command()
	cmd.Stdout, cmd.Stderr = out, out
	cmd.ExtraFiles = []*os.File{slave}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
	if err := cmd.Start(); err != nil {
		h.t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	answered := false
	for deadline := time.After(20 * time.Second); ; {
		select {
		case err := <-done:
			var ee *exec.ExitError
			if err != nil && !errors.As(err, &ee) {
				h.t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond) // the terminal's last words
			return cmd.ProcessState.ExitCode(), screen.String() + out.String()
		case <-deadline:
			_ = cmd.Process.Kill()
			h.t.Fatalf("the script did not end\nterminal: %q\noutput: %q", screen.String(), out.String())
		case <-time.After(20 * time.Millisecond):
			if !answered && strings.Contains(screen.String(), privateQuestion) {
				answered = true
				if _, err := master.WriteString(answer); err != nil {
					h.t.Fatal(err)
				}
			}
		}
	}
}

// Only Enter, y or yes on the terminal of the host allows private networks.
func TestInstallScript_AsksOnceAboutPrivateNetworks(t *testing.T) {
	for name, c := range map[string]struct {
		typed string
		yes   bool
	}{
		"enter": {"\n", true}, "y": {"y\n", true}, "Y": {"Y\n", true}, "yes": {"yes\n", true}, "YeS": {"YeS\n", true},
		"n": {"n\n", false}, "no": {"no\n", false}, "other text": {"sure\n", false}, "end of input": {"\x04", false},
	} {
		t.Run(name, func(t *testing.T) {
			for _, uid := range []int{0, 1000} {
				h := newConsentHost(t, uid)
				code, screen := h.onTerminal("", c.typed)
				if code != 0 || !h.has("container-openctem-sensor") {
					t.Fatalf("uid %d: exit %d\n%s", uid, code, screen)
				}
				if n := strings.Count(screen, privateQuestion); n != 1 {
					t.Errorf("uid %d: asked %d times\n%s", uid, n, screen)
				}
				if h.allowed() != c.yes {
					t.Errorf("uid %d: allowed %t, want %t\n%s", uid, h.allowed(), c.yes, screen)
				}
				if said := strings.Contains(screen, h.line); said == c.yes {
					t.Errorf("uid %d: names the command: %t\n%s", uid, said, screen)
				}
				asked := strings.Contains(h.calls(), "--allow-private")
				if asked != (c.yes && uid != 0) {
					t.Errorf("uid %d: calls\n%s", uid, h.calls())
				}
			}
		})
	}
}

// The short-lived container that writes the file has no more than it needs.
func TestInstallScript_ConsentContainerIsLockedDown(t *testing.T) {
	h := newConsentHost(t, 1000)
	h.onTerminal("", "y\n")
	var run string
	for _, c := range strings.Split(h.calls(), "\n") {
		if strings.Contains(c, "--allow-private") {
			run = c
		}
	}
	want := "run --rm --user 0:0 --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true -v " +
		filepath.Dir(h.consent) + ":/etc/openctem ghcr.io/openctemio/sensor@sha256:dd install --allow-private"
	if run != want {
		t.Errorf("run:\n%s\nwant:\n%s", run, want)
	}
}

func TestInstallScript_InputBeforeTheQuestionIsNotAnAnswer(t *testing.T) {
	h := newConsentHost(t, 1000)
	if code, screen := h.onTerminal("\ny\n\n", "n\n"); code != 0 || h.allowed() {
		t.Errorf("exit %d, allowed %t\n%s", code, h.allowed(), screen)
	}
}

func TestInstallScript_NoTerminalNoConsent(t *testing.T) {
	for _, uid := range []int{0, 1000} {
		h := newConsentHost(t, uid)
		code, out := h.withoutTerminal()
		if code != 0 || h.allowed() || !h.has("container-openctem-sensor") {
			t.Errorf("uid %d: exit %d, allowed %t\n%s", uid, code, h.allowed(), out)
		}
		if !strings.Contains(out, h.line) || strings.Contains(out, "[Y/n]") || strings.Contains(h.calls(), "--allow-private") {
			t.Errorf("uid %d:\n%s\n%s", uid, out, h.calls())
		}
	}
}

// A file the owner made stays, is not asked about and is never removed.
func TestInstallScript_ConsentAlreadyThere(t *testing.T) {
	for _, set := range [][]string{nil, {"no-start"}} {
		h := newConsentHost(t, 1000, set...)
		if err := os.Mkdir(filepath.Dir(h.consent), 0o700); err != nil {
			t.Fatal(err)
		}
		h.write("etc-openctem/allow-private", "")
		_, screen := h.onTerminal("", "n\n")
		if strings.Contains(screen, privateQuestion) || !h.allowed() || strings.Contains(h.calls(), "private") {
			t.Errorf("%v: allowed %t\n%s\n%s", set, h.allowed(), screen, h.calls())
		}
	}
}

func TestInstallScript_FailureAfterYesRemovesConsent(t *testing.T) {
	for _, uid := range []int{0, 1000} {
		h := newConsentHost(t, uid, "no-start")
		code, screen := h.onTerminal("", "y\n")
		if code == 0 || h.allowed() {
			t.Errorf("uid %d: exit %d, allowed %t\n%s", uid, code, h.allowed(), screen)
		}
	}
}

// Docker with user remapping writes a file the sensor does not count; a
// directory the container cannot write gives none. Either way the host is
// told the command, and the install goes on.
func TestInstallScript_ConsentThatDoesNotCount(t *testing.T) {
	for _, set := range []string{"consent-remapped", "consent-denied"} {
		h := newConsentHost(t, 1000, set)
		code, screen := h.onTerminal("", "y\n")
		if code != 0 || h.allowed() || !h.has("container-openctem-sensor") || !strings.Contains(screen, h.line) {
			t.Errorf("%s: exit %d, allowed %t\n%s\n%s", set, code, h.allowed(), screen, h.calls())
		}
	}
}

// No install command makes the file: only the answer on the host does.
func TestInstall_NoCommandLineAnswersTheQuestion(t *testing.T) {
	join := testJoinValue(t)
	for name, args := range map[string][]string{
		"plain":  {testURL},
		"join":   {testURL, "--join", join},
		"proxy":  {testURL, "--proxy", "http://proxy.example.com:3128"},
		"name":   {testURL, "--name", "dmz 01"},
		"image":  {testURL, "--image", "registry.example.com/sensor:v1"},
		"all of": {testURL, "--join", join, "--proxy", "http://proxy.example.com:3128", "--name", "dmz 01"},
	} {
		dir := t.TempDir()
		code, script, errw := runInstall(t, installDeps{check: passes, hostDir: dir}, args...)
		if code != 0 {
			t.Fatal(name, errw)
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("%s: the command made %v", name, left)
		}
		// The one place that writes the file is behind the question.
		if strings.Count(script, "--allow-private") != 1 {
			t.Errorf("%s: --allow-private in the script %d times", name, strings.Count(script, "--allow-private"))
		}
	}
	for name, args := range map[string][]string{
		"with an address": {testURL, "--allow-private"},
		"with a join":     {"--join", join, "--allow-private"},
		"both":            {"--allow-private", "--revoke-private"},
		"with the check":  {"--allow-private", "--check-data"},
	} {
		dir := t.TempDir()
		code, out, _ := runInstall(t, installDeps{check: passes, hostDir: dir}, args...)
		if left, _ := os.ReadDir(dir); code != 2 || out != "exit 1\n" || len(left) != 0 {
			t.Errorf("%s: code %d stdout %.60q left %v", name, code, out, left)
		}
	}
}

func TestInstall_AllowAndRevokePrivate(t *testing.T) {
	dir := t.TempDir()
	d := installDeps{hostDir: dir}
	file := filepath.Join(dir, "allow-private")
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	if code, out, errw := runInstall(t, d, "--allow-private"); code != 0 || out != "" {
		t.Fatalf("code %d %q %q", code, out, errw)
	}
	fi, err := os.Lstat(file)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
		t.Fatalf("file %v %v", fi, err)
	}
	// Something that is there already is left alone.
	if code, _, _ := runInstall(t, d, "--allow-private"); code != 1 {
		t.Errorf("second time: code %d", code)
	}
	if code, _, errw := runInstall(t, d, "--revoke-private"); code != 0 {
		t.Fatalf("revoke: %q", errw)
	}
	if _, err := os.Lstat(file); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("still there: %v", err)
	}
	// A link is not followed.
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runInstall(t, d, "--allow-private"); code != 1 {
		t.Errorf("link: code %d", code)
	}
	if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("wrote through a link: %v", err)
	}
}
