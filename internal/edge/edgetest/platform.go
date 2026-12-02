// Package edgetest plays the platform side of an edge link with the
// contract only, for the sensor's edge tests. It is imported by tests only.
package edgetest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/mailbox"
)

// Platform is the platform side of one link.
type Platform struct {
	Sign   *syncfeed.Signer
	Dec    *syncfeed.DecryptionKey
	Link   syncfeed.LinkID
	Code   string
	Now    time.Time
	edge   *syncfeed.Peer
	toEdge *syncfeed.EncryptionKey
	scope  syncfeed.Cursor
	pages  syncfeed.Cursor
}

// New makes a platform with fresh keys and a pairing code.
func New(now time.Time) (*Platform, error) {
	s, err := syncfeed.GenerateSigner()
	if err != nil {
		return nil, err
	}
	d, err := syncfeed.GenerateDecryptionKey()
	if err != nil {
		return nil, err
	}
	l, err := syncfeed.NewLinkID()
	if err != nil {
		return nil, err
	}
	code, err := syncfeed.NewPairingCode()
	if err != nil {
		return nil, err
	}
	return &Platform{Sign: s, Dec: d, Link: l, Code: code, Now: now}, nil
}

// PutOffer writes the pairing offer into mb (the platform's side).
func (p *Platform) PutOffer(ctx context.Context, mb mailbox.Mailbox) error {
	offer, err := syncfeed.SealOffer(p.Code, p.Sign, syncfeed.Offer{Link: p.Link.String(), SignKey: p.Sign.Public(), EncKey: p.Dec.Public().Bytes(), ExpiresAt: p.Now.Add(20 * time.Minute)})
	if err != nil {
		return err
	}
	name, err := syncfeed.OfferName(p.Code)
	if err != nil {
		return err
	}
	return mb.Create(ctx, name, offer)
}

// TakeHello reads the edge's hello from mb and pins the edge's keys. It
// returns the check the console would show.
func (p *Platform) TakeHello(ctx context.Context, mb mailbox.Mailbox) (string, error) {
	obj, err := mb.Get(ctx, syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindHello, Link: p.Link, Seq: 1}))
	if err != nil {
		return "", err
	}
	h, err := syncfeed.OpenHello(p.Sign, []*syncfeed.DecryptionKey{p.Dec}, p.Link, obj, p.Now)
	if err != nil {
		return "", err
	}
	if p.edge, err = syncfeed.NewPeer(h.SignKey); err != nil {
		return "", err
	}
	p.toEdge = h.EncKey
	return h.Check, nil
}

// PutScope seals the next scope document to the edge.
func (p *Platform) PutScope(ctx context.Context, mb mailbox.Mailbox, in syncfeed.ScopeInput) error {
	return p.putScope(ctx, mb, in, false)
}

// PutScopeRevoked seals a scope document that revokes the link.
func (p *Platform) PutScopeRevoked(ctx context.Context, mb mailbox.Mailbox, in syncfeed.ScopeInput) error {
	return p.putScope(ctx, mb, in, true)
}

func (p *Platform) putScope(ctx context.Context, mb mailbox.Mailbox, in syncfeed.ScopeInput, revoked bool) error {
	if p.toEdge == nil {
		return errors.New("edgetest: no hello taken")
	}
	s, _, err := syncfeed.BuildScope(in, p.Now)
	if err != nil {
		return err
	}
	s.Revoked = revoked
	body, err := syncfeed.EncodeScope(&s, p.Now)
	if err != nil {
		return err
	}
	addr := p.scope.Next(syncfeed.KindScope, p.Link)
	obj, d, err := syncfeed.SealChained(p.Sign, p.toEdge, syncfeed.SealInput{Addr: addr, IssuedAt: p.Now, Prev: p.scope.Digest, Body: body})
	if err != nil {
		return err
	}
	if err := mb.Create(ctx, syncfeed.ObjectName(addr), obj); err != nil {
		return err
	}
	p.scope = syncfeed.Cursor{Seq: addr.Seq, Digest: d, IssuedAt: p.Now}
	return nil
}

// Page is one opened page: its decoded body and the plaintext bytes.
type Page struct {
	Page *syncfeed.Page
	Raw  []byte
}

// TakePages opens every next page in mb, in order, as the platform does.
func (p *Platform) TakePages(ctx context.Context, mb mailbox.Mailbox) ([]Page, error) {
	var out []Page
	for range 1000 {
		addr := p.pages.Next(syncfeed.KindPage, p.Link)
		obj, err := mb.Get(ctx, syncfeed.ObjectName(addr))
		if errors.Is(err, mailbox.ErrNotFound) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		op, err := syncfeed.Open([]*syncfeed.DecryptionKey{p.Dec}, p.edge, addr, obj)
		if err != nil {
			return nil, fmt.Errorf("page %d: %w", addr.Seq, err)
		}
		if p.pages, err = p.pages.Advance(op, p.Now); err != nil {
			return nil, fmt.Errorf("page %d: %w", addr.Seq, err)
		}
		pg, err := syncfeed.DecodePage(op.Body)
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(pg)
		out = append(out, Page{Page: pg, Raw: raw})
	}
	return out, nil
}
