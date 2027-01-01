package main

// `openctemio-sensor edge-relay add`: on the host of the relay sensor (the
// one inside the network), write one mailbox into the mailbox file that
// SENSOR_EDGE_MAILBOXES names. Secrets are typed at the terminal: a flag
// would be in the process list and the shell history.

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/term"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/mailbox/outbox"
	"github.com/openctemio/sdk-go/pkg/sensorkit"
)

// defaultMailboxFile is where the relay's mailbox file is kept when neither
// --file nor SENSOR_EDGE_MAILBOXES says otherwise.
const defaultMailboxFile = "/etc/openctem/edge/mailboxes.json"

// relayMailboxName is the form the platform and the sensor accept.
var relayMailboxName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

const edgeRelayUsage = `Usage: openctemio-sensor edge-relay add --name <mailbox> --type s3|outbox|dir [flags]

Run on the host of the sensor inside your network: it writes one mailbox into
the mailbox file (SENSOR_EDGE_MAILBOXES, mode 0600) and keeps the others.
Bucket keys are asked at the terminal, never taken as flags.

  s3       --endpoint https://... --bucket <name> [--region] [--prefix]
           [--path-style] [--allow-private-endpoint]
  outbox   --url https://... --server-cert <text printed by openctem-outbox init>
  dir      --path <folder>
`

// readTerminalSecret reads one line from the terminal without showing it.
func readTerminalSecret(prompt string) (string, error) {
	_, _ = fmt.Fprintf(os.Stderr, "%s: ", prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd())) //nolint:gosec // a file descriptor fits an int
	_, _ = fmt.Fprintln(os.Stderr)
	return strings.TrimSpace(string(b)), err
}

// runEdgeRelayCommand runs `edge-relay …` and returns the exit code: 0 done,
// 1 failed, 2 usage.
func runEdgeRelayCommand(args []string, stdout, stderr io.Writer, d edgeDeps) int {
	if len(args) == 0 || args[0] != "add" {
		_, _ = fmt.Fprint(stderr, edgeRelayUsage)
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
			return 0
		}
		return 2
	}
	var e sensorkit.EdgeMailboxConfig
	fl := flag.NewFlagSet("edge-relay add", flag.ContinueOnError)
	fl.SetOutput(stderr)
	fl.Usage = func() { _, _ = fmt.Fprint(stderr, edgeRelayUsage) }
	file := fl.String("file", firstNonEmpty(d.getenv(sensorkit.EnvEdgeMailboxes), defaultMailboxFile), "Mailbox file (or "+sensorkit.EnvEdgeMailboxes+")")
	name := fl.String("name", "", "Mailbox name, as the link in the console names it")
	replace := fl.Bool("replace", false, "Change an entry that is already there, and ask for its keys again")
	fl.StringVar(&e.Type, "type", "", "s3, outbox or dir")
	fl.StringVar(&e.Endpoint, "endpoint", "", "s3: https URL of the object storage")
	fl.StringVar(&e.Region, "region", "", "s3: region")
	fl.StringVar(&e.Bucket, "bucket", "", "s3: bucket name")
	prefix := fl.String("prefix", "edge", "s3: folder in the bucket (the same on both sides)")
	fl.BoolVar(&e.PathStyle, "path-style", false, "s3: name the bucket in the path (most self-hosted servers)")
	fl.BoolVar(&e.AllowPrivateEndpoint, "allow-private-endpoint", false, "s3: the storage has a private address")
	fl.StringVar(&e.URL, "url", "", "outbox: https URL of openctem-outbox")
	fl.StringVar(&e.ServerCert, "server-cert", "", "outbox: certificate text printed by openctem-outbox init")
	keyFile := fl.String("key-file", defaultRelayKey, "outbox: the relay's key, created when missing")
	fl.StringVar(&e.Path, "path", "", "dir: the folder")
	if err := fl.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fl.NArg() > 0 || *name == "" || e.Type == "" {
		_, _ = fmt.Fprint(stderr, edgeRelayUsage)
		return 2
	}
	switch e.Type {
	case "s3":
		e.Prefix = *prefix
	case "outbox":
		e.KeyFile = *keyFile
	}
	if err := addRelayMailbox(*file, *name, e, *replace, stdout, d); err != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}

// relaySecret is one key file of a mailbox and the question that fills it.
type relaySecret struct{ path, prompt string }

// addRelayMailbox checks the entry the way the sensor will read it, asks for
// the keys it needs and writes the file.
func addRelayMailbox(file, name string, e sensorkit.EdgeMailboxConfig, replace bool, out io.Writer, d edgeDeps) error {
	if !relayMailboxName.MatchString(name) {
		return fmt.Errorf("mailbox name %q: lower-case letters, digits, - and _", name)
	}
	file, err := filepath.Abs(file)
	if err != nil {
		return err
	}
	dir := filepath.Dir(file)
	var secrets []relaySecret
	if e.Type == "s3" {
		if err := checkEndpointAddress(e); err != nil {
			return err
		}
		e.AccessKeyFile = filepath.Join(dir, name+"_access_key")
		e.SecretKeyFile = filepath.Join(dir, name+"_secret_key")
		secrets = []relaySecret{{e.AccessKeyFile, "Bucket access key"}, {e.SecretKeyFile, "Bucket secret key"}}
	}

	entries, newFile, err := readMailboxFile(file)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	old, exists := entries[name]
	var have sensorkit.EdgeMailboxConfig
	same := exists && json.Unmarshal(old, &have) == nil && have == e
	if exists && !same && !replace {
		return fmt.Errorf("%s already has a mailbox %q with other settings; use --replace to change it", file, name)
	}
	var ask []relaySecret
	var kept []string
	for _, s := range secrets {
		st, err := os.Stat(s.path)
		switch {
		case err == nil && st.Size() > 0 && !replace:
			kept = append(kept, s.path)
		case err == nil || errors.Is(err, fs.ErrNotExist):
			ask = append(ask, s)
		default:
			return err
		}
	}
	if same && !replace && len(ask) == 0 {
		_, _ = fmt.Fprintf(out, "%s already has this mailbox %q. No restart is needed.\n", file, name)
		return nil
	}
	if len(ask) > 0 && !d.stdinTTY() {
		return errors.New("the bucket keys are typed at a terminal: run this in one (docker run -it)")
	}

	pin := ""
	if e.Type == "outbox" {
		key, _, err := relayKey(e.KeyFile)
		if err != nil {
			return err
		}
		if pin, err = outbox.Pin(key.Public()); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// Refuse now what the sensor would refuse at start, before any key is
	// asked for.
	if err := checkRelayEntry(dir, name, e); err != nil {
		return err
	}
	values := make([]string, len(ask))
	for i, s := range ask {
		v, err := d.readSecret(s.prompt)
		if err != nil {
			return err
		}
		if v == "" {
			return fmt.Errorf("%s is empty; nothing was written", strings.ToLower(s.prompt))
		}
		values[i] = v
	}
	for i, s := range ask {
		if err := writePrivate(s.path, []byte(values[i])); err != nil {
			return err
		}
	}
	entries[name] = raw
	body, err := json.MarshalIndent(map[string]any{"mailboxes": entries}, "", "  ")
	if err != nil {
		return err
	}
	if err := writePrivate(file, append(body, '\n')); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(out, "Wrote mailbox %q to %s.\n", name, file)
	if len(kept) > 0 {
		_, _ = fmt.Fprintf(out, "Kept the bucket keys already in %s (--replace asks again).\n", strings.Join(kept, " and "))
	}
	if pin != "" {
		_, _ = fmt.Fprintf(out, "\nGive the edge host this pin:\n  openctem-outbox --client-pin %s\n", pin)
	}
	if newFile {
		_, _ = fmt.Fprintf(out, "\nRestart the relay sensor with %s=%s to use it.\n", sensorkit.EnvEdgeMailboxes, file)
	} else {
		_, _ = fmt.Fprintln(out, "\nRestart the relay sensor to use it: it reads this file when it starts.")
	}
	return nil
}

// checkEndpointAddress refuses an endpoint written as a private address
// without --allow-private-endpoint: the sensor would never connect to it.
// A name is not resolved here: a host behind a proxy may not resolve it.
func checkEndpointAddress(e sensorkit.EdgeMailboxConfig) error {
	u, err := url.Parse(e.Endpoint)
	if err != nil || e.AllowPrivateEndpoint {
		return nil //nolint:nilerr // an unreadable URL is refused by the mailbox itself
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if strings.EqualFold(host, "localhost") || (ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified())) {
		return fmt.Errorf("%s is a private address; add --allow-private-endpoint if the storage really is there", host)
	}
	return nil
}

// readMailboxFile reads the entries already there, each left as written.
func readMailboxFile(path string) (map[string]json.RawMessage, bool, error) {
	st, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]json.RawMessage{}, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, false, fmt.Errorf("%s must not be readable by others (chmod 600)", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	var f struct {
		Mailboxes map[string]json.RawMessage `json:"mailboxes"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	if f.Mailboxes == nil {
		f.Mailboxes = map[string]json.RawMessage{}
	}
	return f.Mailboxes, false, nil
}

// checkRelayEntry opens the entry as the sensor does, in a scratch folder
// with placeholder keys. Nothing connects anywhere.
func checkRelayEntry(dir, name string, e sensorkit.EdgeMailboxConfig) error {
	scratch, err := os.MkdirTemp(dir, ".check-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	switch e.Type {
	case "s3":
		placeholder := make([]byte, 16)
		if _, err := rand.Read(placeholder); err != nil {
			return err
		}
		e.AccessKeyFile, e.SecretKeyFile = filepath.Join(scratch, "a"), filepath.Join(scratch, "s")
		for _, p := range []string{e.AccessKeyFile, e.SecretKeyFile} {
			if err := os.WriteFile(p, fmt.Appendf(nil, "%x", placeholder), 0o600); err != nil {
				return err
			}
		}
	case "dir":
		e.Path = filepath.Join(scratch, "box")
		if err := os.Mkdir(e.Path, 0o700); err != nil {
			return err
		}
	}
	body, err := json.Marshal(sensorkit.EdgeMailboxFile{Mailboxes: map[string]sensorkit.EdgeMailboxConfig{name: e}})
	if err != nil {
		return err
	}
	probe := filepath.Join(scratch, "mailboxes.json")
	if err := os.WriteFile(probe, body, 0o600); err != nil {
		return err
	}
	_, err = sensorkit.LoadEdgeMailboxes(probe, syncfeed.WriterPlatform)
	return err
}

// writePrivate replaces path with a 0600 file, whole or not at all.
func writePrivate(path string, body []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".write-*") // created 0600
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.Write(body); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
