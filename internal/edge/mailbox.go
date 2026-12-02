// Package edge is the sensor's edge mode (`openctemio-sensor edge`): the
// sensor runs on a host outside a customer network, works only inside the
// public scope the platform signed, and hands sealed pages of results to a
// mailbox (a bucket, a folder an HTTPS outbox serves, or a folder carried
// across). It never listens and sends nothing anywhere but the mailbox.
//
// The protocol (keys, sealing, chaining, scope documents, pairing) is sdk-go
// pkg/edgesync; this package adds the mailbox choice, the built-in source
// adapter (the sensor's own recon tools) and the run loop.
package edge

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/mailbox"
	"github.com/openctemio/sdk-go/pkg/sensorkit"
)

// Environment variables of edge mode.
const (
	// EnvMailbox chooses the mailbox: "dir:<folder>" (one folder both sides
	// use, e.g. an air-gapped disk), "outbox:<folder>" (the folder the HTTPS
	// outbox serves; scope documents arrive in EnvInbox), or the path of a
	// mailbox file in the SENSOR_EDGE_MAILBOXES format with exactly one
	// mailbox (a bucket).
	EnvMailbox = "SENSOR_EDGE_MAILBOX"
	// EnvInbox is the folder the HTTPS outbox writes scope documents and
	// pairing offers into (outbox mode only).
	EnvInbox = "SENSOR_EDGE_INBOX"
	// EnvStateDir is the edge's state folder (keys, chain, cursor).
	EnvStateDir = "SENSOR_EDGE_STATE_DIR"
	// EnvPairCode is the pairing code (edge pair).
	EnvPairCode = "SENSOR_EDGE_PAIR_CODE"
	// EnvPair is "console" (default: a code from the console's install
	// command is accepted from the environment) or "deny" (only a code
	// typed on this host's terminal).
	EnvPair = "SENSOR_EDGE_PAIR"
)

// DefaultStateDir is the edge state folder in the sensor image.
const DefaultStateDir = "/var/lib/openctem/edge"

// Mailbox is an opened mailbox. Remover is set when the edge owns the
// folder its pages are in (it deletes pages the platform applied); a
// bucket deletes by its lifecycle rule instead.
type Mailbox struct {
	mailbox.Mailbox
	Remover interface{ Remove(name string) error }
	Kind    string // "dir", "outbox" or the file's mailbox type
	close   func() error
}

// Close releases the mailbox.
func (m *Mailbox) Close() error {
	if m.close == nil {
		return nil
	}
	return m.close()
}

// OpenMailbox opens the mailbox spec names (EnvMailbox) for the edge side.
// inbox is EnvInbox. stateDir is refused as, or inside, a mailbox folder:
// the folder another process serves never holds the edge's keys.
func OpenMailbox(spec, inbox, stateDir string) (*Mailbox, error) {
	spec = strings.TrimSpace(spec)
	switch {
	case spec == "":
		return nil, fmt.Errorf("%s is not set: dir:<folder>, outbox:<folder> or a mailbox file", EnvMailbox)
	case strings.HasPrefix(spec, "dir:"):
		dir := strings.TrimPrefix(spec, "dir:")
		if err := separate(dir, stateDir); err != nil {
			return nil, err
		}
		d, err := mailbox.OpenDir(dir, syncfeed.WriterEdge)
		if err != nil {
			return nil, err
		}
		return &Mailbox{Mailbox: d, Remover: d, Kind: "dir", close: d.Close}, nil
	case strings.HasPrefix(spec, "outbox:"):
		out := strings.TrimPrefix(spec, "outbox:")
		if strings.TrimSpace(inbox) == "" {
			return nil, fmt.Errorf("outbox mode needs %s: the folder the outbox writes scope documents into", EnvInbox)
		}
		if err := separate(out, stateDir); err != nil {
			return nil, err
		}
		if err := separate(inbox, stateDir); err != nil {
			return nil, err
		}
		if err := separate(out, inbox); err != nil {
			return nil, errors.New("the outbox folder and the inbox folder must be two different folders, neither inside the other")
		}
		o, err := mailbox.OpenDir(out, syncfeed.WriterEdge)
		if err != nil {
			return nil, err
		}
		in, err := mailbox.OpenDir(inbox, syncfeed.WriterNone)
		if err != nil {
			_ = o.Close()
			return nil, err
		}
		s := &split{out: o, in: in}
		return &Mailbox{Mailbox: s, Remover: o, Kind: "outbox", close: func() error { return errors.Join(o.Close(), in.Close()) }}, nil
	}
	boxes, err := sensorkit.LoadEdgeMailboxes(spec, syncfeed.WriterEdge)
	if err != nil {
		return nil, err
	}
	if len(boxes) != 1 {
		return nil, fmt.Errorf("%s: the mailbox file must name exactly one mailbox (it names %d)", EnvMailbox, len(boxes))
	}
	for _, mb := range boxes {
		m := &Mailbox{Mailbox: mb, Kind: "file"}
		if d, ok := mb.(*mailbox.Dir); ok {
			m.Remover, m.Kind, m.close = d, "dir", d.Close
		}
		return m, nil
	}
	return nil, errors.New("unreachable")
}

// separate refuses two folders that are the same or nested.
func separate(a, b string) error {
	if a == "" || b == "" {
		return errors.New("a mailbox folder path is empty")
	}
	ca, cb := canon(a), canon(b)
	if ca == cb || within(ca, cb) || within(cb, ca) {
		return fmt.Errorf("%s and %s must be separate folders: the edge's keys never sit in a folder another process serves", a, b)
	}
	return nil
}

func canon(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		return r
	}
	return abs
}

func within(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != "." && !strings.HasPrefix(rel, "..")
}

// split is the outbox mode's mailbox: the edge writes its own objects
// (pages, hello, index) into the folder the outbox serves and reads the
// platform's (scope documents, pairing offers) from the folder the outbox
// writes into. A name goes to the folder of its writer.
type split struct {
	out *mailbox.Dir
	in  *mailbox.Dir
}

func (s *split) Get(ctx context.Context, name string) ([]byte, error) {
	if syncfeed.WriterOf(name) == syncfeed.WriterPlatform {
		return s.in.Get(ctx, name)
	}
	return s.out.Get(ctx, name)
}

func (s *split) Create(ctx context.Context, name string, data []byte) error {
	return s.out.Create(ctx, name, data)
}

func (s *split) Replace(ctx context.Context, name string, data []byte) error {
	return s.out.Replace(ctx, name, data)
}

// EnsurePrivateDir creates dir 0700 or checks an existing one is not
// readable by others.
func EnsurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s must not be readable by others (chmod 700)", dir)
	}
	return nil
}
