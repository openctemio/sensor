package edge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/openctemio/contract/addrscope"
	"github.com/openctemio/contract/syncfeed"
	ctis "github.com/openctemio/ctis/v2"
	"github.com/openctemio/sdk-go/pkg/edgesync"
)

// maxToolReport bounds a tool's CTIS report before it is read.
const maxToolReport = 64 << 20

// maxAssetsPerReport splits a large tool report into reports the page
// writer can pack (a page holds at most syncfeed.MaxDecoded/2 bytes).
const maxAssetsPerReport = 500

// decodeReport reads a tool's CTIS report, bounded.
func decodeReport(raw []byte) (*ctis.Report, error) {
	if len(raw) > maxToolReport {
		return nil, fmt.Errorf("tool report is %d bytes, over %d", len(raw), maxToolReport)
	}
	r, _, err := ctis.Decode(io.LimitReader(bytes.NewReader(raw), maxToolReport))
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// cleanReports turns a tool's report into the reports an edge hands over:
//
//   - a fresh report: nothing of the tool's metadata (targets, provenance,
//     the host it ran on) is copied, only the tool's name and version;
//   - every asset of an external type, in its canonical form, with the
//     edgesync reference of that form (the same host from any source gets
//     the same reference);
//   - an asset or finding any of whose details names an internal address
//     or an internal name loses those details (asset: only its identity
//     stays) or is left out (finding);
//   - then the scope filter (edgesync.FilterReport), so nothing outside the
//     signed scope and nothing internal remains;
//   - split into reports of at most maxAssetsPerReport assets.
//
// The Edge filters every report again before it seals a page.
func cleanReports(s *syncfeed.Scope, r *ctis.Report, now time.Time) ([]*ctis.Report, int) {
	scrubbed := 0
	ids := map[string]string{}
	var assets []ctis.Asset
	seen := map[string]bool{}
	for _, a := range r.Assets {
		v, err := ctis.CanonicalAssetValue(a.Type, a.Value)
		if err != nil {
			continue
		}
		id := edgesync.AssetRef(a.Type, v)
		if a.ID != "" {
			ids[a.ID] = id
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		c := a
		c.ID, c.Value = id, v
		c.SourceRefs = nil // the tool's own ids of the asset in its systems
		if mentionsInternal(c) {
			c = ctis.Asset{ID: id, Type: a.Type, Value: v, FirstSeenAt: a.FirstSeenAt, LastSeenAt: a.LastSeenAt}
			scrubbed++
		}
		assets = append(assets, c)
	}
	rules := map[string]ctis.Rule{}
	for _, ru := range r.Rules {
		if !mentionsInternal(ru) {
			rules[ru.ID] = ru
		}
	}
	var findings []ctis.Finding
	for _, f := range r.Findings {
		ref, ok := ids[f.AssetRef]
		if !ok {
			continue
		}
		if f.RuleRef != "" {
			if _, ok := rules[f.RuleRef]; !ok {
				scrubbed++
				continue
			}
		}
		f.AssetRef = ref
		if mentionsInternal(f) {
			scrubbed++
			continue
		}
		findings = append(findings, f)
	}
	var rels []ctis.Relationship
	for _, rel := range r.Relationships {
		from, ok1 := ids[rel.FromRef]
		to, ok2 := ids[rel.ToRef]
		if !ok1 || !ok2 {
			continue
		}
		rel.FromRef, rel.ToRef = from, to
		rels = append(rels, rel)
	}

	base := ctis.NewReport()
	base.Metadata.GeneratedAt = now.UTC()
	base.Metadata.Channel = ctis.ChannelCollector
	if r.Tool != nil {
		base.Tool = &ctis.Tool{Name: r.Tool.Name, Version: r.Tool.Version}
	}
	whole := *base
	whole.Assets, whole.Findings, whole.Relationships = assets, findings, rels
	for _, f := range findings {
		if ru, ok := rules[f.RuleRef]; ok && !hasRule(whole.Rules, ru.ID) {
			whole.Rules = append(whole.Rules, ru)
		}
	}
	filtered, _ := edgesync.FilterReport(s, &whole)
	return splitReport(filtered), scrubbed
}

func hasRule(rs []ctis.Rule, id string) bool {
	for _, r := range rs {
		if r.ID == id {
			return true
		}
	}
	return false
}

// splitReport splits r into reports of at most maxAssetsPerReport assets.
// A finding goes with its asset; a relationship goes with its first asset
// and brings a copy of its second one along, so each report stands alone.
func splitReport(r *ctis.Report) []*ctis.Report {
	if len(r.Assets) == 0 && len(r.Findings) == 0 {
		return nil
	}
	if len(r.Assets) <= maxAssetsPerReport {
		return []*ctis.Report{r}
	}
	byID := map[string]ctis.Asset{}
	for _, a := range r.Assets {
		byID[a.ID] = a
	}
	var out []*ctis.Report
	for start := 0; start < len(r.Assets); start += maxAssetsPerReport {
		end := min(start+maxAssetsPerReport, len(r.Assets))
		part := *r
		part.Assets = append([]ctis.Asset(nil), r.Assets[start:end]...)
		part.Findings, part.Relationships, part.Rules = nil, nil, nil
		in := map[string]bool{}
		for _, a := range part.Assets {
			in[a.ID] = true
		}
		for _, rel := range r.Relationships {
			if !in[rel.FromRef] {
				continue
			}
			if !in[rel.ToRef] {
				part.Assets = append(part.Assets, byID[rel.ToRef])
				in[rel.ToRef] = true
			}
			part.Relationships = append(part.Relationships, rel)
		}
		for _, f := range r.Findings {
			if in[f.AssetRef] {
				part.Findings = append(part.Findings, f)
				for _, ru := range r.Rules {
					if ru.ID == f.RuleRef && !hasRule(part.Rules, ru.ID) {
						part.Rules = append(part.Rules, ru)
					}
				}
			}
		}
		out = append(out, &part)
	}
	return out
}

// mentionsInternal reports whether any string in v (its JSON form) holds
// an internal address, an internal range or an internal host name, alone
// or inside text (a DNS record of a public name that points at a private
// address, a redirect to an intranet host, an address in a page title).
func mentionsInternal(v any) bool {
	raw, err := json.Marshal(v)
	if err != nil {
		return true
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return true
	}
	return walkInternal(doc, 0)
}

func walkInternal(v any, depth int) bool {
	if depth > 64 {
		return true
	}
	switch t := v.(type) {
	case string:
		return textInternal(t)
	case []any:
		for _, e := range t {
			if walkInternal(e, depth+1) {
				return true
			}
		}
	case map[string]any:
		for k, e := range t {
			if textInternal(k) || walkInternal(e, depth+1) {
				return true
			}
		}
	}
	return false
}

// textInternal checks each token of s: an address or range literal, a
// URL's host, a host:port, or a dotted host name.
func textInternal(s string) bool {
	if s == "" {
		return false
	}
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool { return !hostChar(r) && !strings.ContainsRune(":[]/%", r) }) {
		if tokenInternal(tok) {
			return true
		}
	}
	return false
}

// hostChar reports whether r may appear in a host name or a version.
func hostChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_'
}

func tokenInternal(tok string) bool {
	tok = strings.Trim(tok, ".:/")
	if tok == "" {
		return false
	}
	if strings.Contains(tok, "://") {
		if u, err := url.Parse(tok); err == nil {
			return hostInternal(u.Hostname())
		}
	}
	if p, err := netip.ParsePrefix(tok); err == nil {
		return addrscope.IsInternal(p.Addr()) || p.Bits() < 8
	}
	if strings.Contains(tok, "/") {
		// a path: check each segment
		for _, seg := range strings.Split(tok, "/") {
			if seg != tok && tokenInternal(seg) {
				return true
			}
		}
		return false
	}
	return hostInternal(tok)
}

// hostInternal reports whether h (an address, [v6]:port, host:port or a
// name) is internal. Only a name with a dot is judged as a name: a single
// word ("home", "local") in text is not a host.
func hostInternal(h string) bool {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" {
		return false
	}
	if a, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return addrscope.IsInternal(a)
	}
	if ap, err := netip.ParseAddrPort(h); err == nil {
		return addrscope.IsInternal(ap.Addr())
	}
	if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.Contains(h[:i], ":") {
		h = h[:i]
		if a, err := netip.ParseAddr(h); err == nil {
			return addrscope.IsInternal(a)
		}
	}
	if h == "localhost" {
		return true
	}
	if !strings.Contains(h, ".") {
		return false
	}
	return internalName(h)
}

// internalName uses the contract's rule (the one BuildScope applies to
// roots): special-use and commonly internal suffixes.
func internalName(h string) bool {
	_, dropped, _ := syncfeed.BuildScope(syncfeed.ScopeInput{Roots: []string{h}}, time.Time{})
	for _, d := range dropped {
		if d.Reason == syncfeed.DropInternalName {
			return true
		}
	}
	return false
}
