package edge

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/openctemio/sdk-go/pkg/edgesync"
)

// Loop intervals.
const (
	// scopeEvery is how often the edge looks for a new scope document
	// while its tools are idle: the platform's acknowledgements, a resync
	// or a revoke arrive with it.
	scopeEvery = time.Hour
	// waitEvery is how often an edge with no scope document yet looks for
	// one (pairing is waiting for the approval).
	waitEvery = 5 * time.Minute
	// minSleep bounds a busy loop.
	minSleep = time.Minute
)

// Loop runs an edge until ctx ends or the platform revokes the link.
type Loop struct {
	Edge    *edgesync.Edge
	Mailbox *Mailbox
	Source  *Recon
	// Stopped reports the host's kill switch (nil: never).
	Stopped func() bool
	// Log receives progress (never key material).
	Log func(msg string, args ...any)
	// Sleep waits d or until ctx ends (nil: a timer).
	Sleep func(ctx context.Context, d time.Duration)
	// Now is the clock.
	Now func() time.Time
}

// ErrRevoked ends the loop: the platform revoked the link and the edge
// deleted its keys and state.
var ErrRevoked = edgesync.ErrRevoked

// Run loops. It returns ErrRevoked when the platform revoked the link, or
// ctx's error.
func (l *Loop) Run(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		d := l.once(ctx)
		if errors.Is(d.err, ErrRevoked) {
			return ErrRevoked
		}
		l.sleep(ctx, d.wait)
	}
}

type step struct {
	wait time.Duration
	err  error
}

// once runs one cycle: scope, pull and publish, prune; it returns how long
// to wait before the next one.
func (l *Loop) once(ctx context.Context) step {
	if l.Stopped != nil && l.Stopped() {
		l.log("edge: stopped by the host's kill switch; nothing runs")
		return step{wait: jitter(waitEvery)}
	}
	if err := l.Edge.SyncScope(ctx, l.Mailbox); err != nil {
		if errors.Is(err, edgesync.ErrRevoked) {
			l.log("edge: the platform revoked this edge; its keys and state are deleted")
			return step{err: ErrRevoked}
		}
		// The last good document stays in force (and its expiry).
		l.log("edge: scope document not read", "error", err.Error())
	}
	run, err := l.Edge.Run()
	if err != nil {
		switch {
		case errors.Is(err, edgesync.ErrScopeExpired):
			l.log("edge: the scope document has expired and no newer one arrived; all work is stopped until the platform sends one")
		case errors.Is(err, edgesync.ErrNoScope) && l.Edge.Scope() != nil:
			l.log("edge: the scope is idle (every root and range is excluded); nothing runs")
		default:
			l.log("edge: waiting for the first scope document (approve the edge in the console)")
		}
		return step{wait: jitter(waitEvery)}
	}
	n, err := l.Edge.Publish(ctx, l.Mailbox, l.Source)
	if err != nil {
		l.log("edge: pull or publish failed; retried next cycle", "error", err.Error())
	} else if n > 0 {
		l.log("edge: pages written", "pages", n)
	}
	if l.Mailbox.Remover != nil {
		if k, err := l.Edge.Prune(ctx, l.Mailbox, l.Mailbox.Remover); err != nil {
			l.log("edge: prune failed", "error", err.Error())
		} else if k > 0 {
			l.log("edge: applied pages deleted", "pages", k)
		}
	}
	wait := jitter(scopeEvery)
	if next := l.Source.NextDue(run); !next.IsZero() {
		if until := next.Sub(l.now()); until < wait {
			wait = until
		}
	}
	return step{wait: max(wait, minSleep)}
}

func (l *Loop) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *Loop) log(msg string, args ...any) {
	if l.Log != nil {
		l.Log(msg, args...)
	}
}

func (l *Loop) sleep(ctx context.Context, d time.Duration) {
	if l.Sleep != nil {
		l.Sleep(ctx, d)
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// jitter spreads d by ±20%.
func jitter(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.8 + 0.4*rand.Float64())) //nolint:gosec // schedule jitter, not a secret
}
