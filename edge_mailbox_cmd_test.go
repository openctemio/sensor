package main

// `edge-relay add` writes the relay sensor's mailbox file.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/mailbox/outbox"
	"github.com/openctemio/sdk-go/pkg/sensorkit"
)

const (
	testAccessKey = "AKIAEXAMPLEACCESS"
	testSecretKey = "example-secret-value"
)

// relayDeps types the two bucket keys when asked; asked records the prompts.
func relayDeps(asked *[]string) edgeDeps {
	d := edgeEnv(map[string]string{}, true)
	d.readSecret = func(prompt string) (string, error) {
		*asked = append(*asked, prompt)
		if strings.Contains(strings.ToLower(prompt), "secret") {
			return testSecretKey, nil
		}
		return testAccessKey, nil
	}
	return d
}

func relayAdd(t *testing.T, d edgeDeps, args ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := runEdgeRelayCommand(append([]string{"add"}, args...), &out, &errb, d)
	return code, out.String() + errb.String()
}

func readEntries(t *testing.T, file string) map[string]sensorkit.EdgeMailboxConfig {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var f sensorkit.EdgeMailboxFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("%v:\n%s", err, raw)
	}
	return f.Mailboxes
}

func wantMode0600(t *testing.T, path string) {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("%s: mode %o, want 600", path, st.Mode().Perm())
	}
}

func TestEdgeRelayAddBucket(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "edge", "mailboxes.json")
	var asked []string
	args := []string{"--file", file, "--name", "sg-edge", "--type", "s3", "--endpoint", "https://s3.example.com", "--region", "eu-1", "--bucket", "drop", "--path-style"}
	code, out := relayAdd(t, relayDeps(&asked), args...)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if len(asked) != 2 {
		t.Fatalf("asked %q, want the two keys", asked)
	}
	if strings.Contains(out, testSecretKey) || strings.Contains(out, testAccessKey) {
		t.Fatalf("a key was printed:\n%s", out)
	}
	if !strings.Contains(out, "Restart the relay sensor") {
		t.Errorf("does not say to restart:\n%s", out)
	}
	wantMode0600(t, file)
	m := readEntries(t, file)["sg-edge"]
	if m.Type != "s3" || m.Bucket != "drop" || m.Prefix != "edge" || !m.PathStyle {
		t.Fatalf("entry %+v", m)
	}
	for path, want := range map[string]string{m.AccessKeyFile: testAccessKey, m.SecretKeyFile: testSecretKey} {
		wantMode0600(t, path)
		if got, _ := os.ReadFile(path); strings.TrimSpace(string(got)) != want {
			t.Errorf("%s holds the wrong value", path)
		}
	}
	// The sensor reads what the command wrote.
	boxes, err := edgeRelayMailboxes(func(string) string { return file })
	if err != nil || len(boxes) != 1 {
		t.Fatalf("load: %v %v", boxes, err)
	}
	// The same command again changes nothing and asks nothing.
	asked = nil
	code, out = relayAdd(t, relayDeps(&asked), args...)
	if code != 0 || len(asked) != 0 || !strings.Contains(out, "No restart is needed") {
		t.Fatalf("second run: exit %d asked %q:\n%s", code, asked, out)
	}
}

func TestEdgeRelayAddKeepsExistingEntries(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "mailboxes.json")
	old := `{"mailboxes":{"carried":{"type":"dir","path":"` + filepath.Join(dir, "old") + `"}}}`
	if err := os.WriteFile(file, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	var asked []string
	d := relayDeps(&asked)
	if code, out := relayAdd(t, d, "--file", file, "--name", "second", "--type", "dir", "--path", filepath.Join(dir, "new")); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	m := readEntries(t, file)
	if len(m) != 2 || m["carried"].Path != filepath.Join(dir, "old") {
		t.Fatalf("entries %+v", m)
	}
	// The same name with other settings is refused without --replace.
	before, _ := os.ReadFile(file)
	other := []string{"--file", file, "--name", "carried", "--type", "dir", "--path", filepath.Join(dir, "moved")}
	if code, out := relayAdd(t, d, other...); code == 0 || !strings.Contains(out, "--replace") {
		t.Fatalf("overwrote an entry: exit %d: %s", code, out)
	}
	if after, _ := os.ReadFile(file); !bytes.Equal(before, after) {
		t.Fatal("the file changed")
	}
	if code, out := relayAdd(t, d, append(other, "--replace")...); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if m := readEntries(t, file); len(m) != 2 || m["carried"].Path != filepath.Join(dir, "moved") {
		t.Fatalf("entries %+v", m)
	}
}

// No flag carries a secret: a command line is in the process list and the
// shell history.
func TestEdgeRelayAddRefusesSecretFlags(t *testing.T) {
	file := filepath.Join(t.TempDir(), "mailboxes.json")
	var asked []string
	for _, flagName := range []string{"--access-key", "--secret-key", "--access-key-id", "--secret-access-key"} {
		code, _ := relayAdd(t, relayDeps(&asked), "--file", file, "--name", "x", "--type", "s3", "--endpoint", "https://s3.example.com", "--bucket", "drop", flagName, testSecretKey)
		if code != 2 {
			t.Errorf("%s: exit %d, want 2", flagName, code)
		}
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Error("a file was written")
	}
	// Without a terminal nothing is read and nothing is written.
	d := edgeEnv(map[string]string{}, false)
	d.readSecret = func(string) (string, error) { t.Fatal("asked without a terminal"); return "", nil }
	code, out := relayAdd(t, d, "--file", file, "--name", "x", "--type", "s3", "--endpoint", "https://s3.example.com", "--bucket", "drop")
	if code == 0 || !strings.Contains(out, "terminal") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

// What the sensor would refuse at start is refused now, and nothing is kept.
func TestEdgeRelayAddRefusesWhatTheSensorWouldRefuse(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "mailboxes.json")
	var asked []string
	for name, args := range map[string][]string{
		"bad name":         {"--name", "SG edge", "--type", "dir", "--path", dir},
		"private endpoint": {"--name", "x", "--type", "s3", "--endpoint", "https://127.0.0.1:9000", "--bucket", "drop"},
		"no type":          {"--name", "x"},
	} {
		if code, out := relayAdd(t, relayDeps(&asked), append([]string{"--file", file}, args...)...); code == 0 {
			t.Errorf("%s accepted: %s", name, out)
		}
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	// A file others can read is not used.
	if err := os.WriteFile(file, []byte(`{"mailboxes":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := relayAdd(t, relayDeps(&asked), "--file", file, "--name", "x", "--type", "dir", "--path", dir); code == 0 {
		t.Fatalf("used a readable file: %s", out)
	}
}

func TestEdgeRelayAddOutbox(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "mailboxes.json")
	keyFile := filepath.Join(dir, "state", "edge-outbox.key")
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	tc, err := outbox.SelfSigned(priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := outbox.CertificateText(tc)
	var asked []string
	code, out := relayAdd(t, relayDeps(&asked), "--file", file, "--name", "sg", "--type", "outbox", "--url", "https://10.77.0.1:8443", "--server-cert", cert, "--key-file", keyFile)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if len(asked) != 0 {
		t.Errorf("asked %q", asked)
	}
	if !strings.Contains(out, "--client-pin ") {
		t.Errorf("no pin for the edge host:\n%s", out)
	}
	wantMode0600(t, keyFile)
	if m := readEntries(t, file)["sg"]; m.Type != "outbox" || m.KeyFile != keyFile || m.ServerCert != cert {
		t.Fatalf("entry %+v", m)
	}
}
