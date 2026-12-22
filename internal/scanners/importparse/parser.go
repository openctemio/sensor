// Package importparse reads the native output of the sensor's scanners
// (nuclei, semgrep, trivy, betterleaks) with ctis/importer: one parser
// library for every OpenCTEM component, fuzzed, size- and depth-limited,
// with a field-by-field mapping spec per format and secret values masked in
// every field. The sensor keeps no converter of its own.
//
// What the sensor adds is what only it knows: the asset the scan ran on
// (the repository it checked out, the target it was given, the CI job's
// repository) and the branch context. A report whose findings have no such
// asset is refused (ctis.ErrNoAssetForFindings) rather than filed on a
// made-up one.
package importparse

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/openctemio/ctis/v2/fingerprint"
	"github.com/openctemio/ctis/v2/importer"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/ctis"

	"github.com/openctemio/sensor/internal/assetctx"
	"github.com/openctemio/sensor/internal/unusedconfig"
)

// Parser is a core.Parser over one ctis/importer format.
type Parser struct {
	name   string
	format importer.Format
	// code: the findings belong to the scanned repository (semgrep,
	// betterleaks, a trivy file-system scan).
	code bool
}

// The sensor's scanner parsers.
var (
	_ core.Parser = (*Parser)(nil)
)

// Nuclei reads nuclei JSON Lines.
func Nuclei() *Parser { return &Parser{name: "nuclei", format: importer.FormatNuclei} }

// Semgrep reads semgrep JSON.
func Semgrep() *Parser {
	return &Parser{name: "semgrep", format: importer.FormatSemgrep, code: true}
}

// Opengrep reads opengrep JSON (the semgrep shape, under the opengrep tool
// name and with opengrep's match-based ids).
func Opengrep() *Parser {
	return &Parser{name: "opengrep", format: importer.FormatOpengrep, code: true}
}

// Trivy reads trivy JSON (file-system, repository and image scans).
func Trivy() *Parser { return &Parser{name: "trivy", format: importer.FormatTrivy} }

// Betterleaks reads betterleaks (and gitleaks) JSON, reported under the
// betterleaks name: the platform keeps one secret-scanner identity.
func Betterleaks() *Parser {
	return &Parser{name: core.ScannerBetterleaks, format: importer.FormatBetterleaks, code: true}
}

// Name is the scanner the parser reads.
func (p *Parser) Name() string { return p.name }

// SupportedFormats names the importer format.
func (p *Parser) SupportedFormats() []string { return []string{string(p.format)} }

// CanParse reports whether data starts like the parser's format. gitleaks
// output is accepted where betterleaks is (the same report shape).
func (p *Parser) CanParse(data []byte) bool {
	if p.format == importer.FormatBetterleaks && emptyList(data) {
		return true
	}
	f, ok := importer.Detect(data)
	if !ok {
		return false
	}
	if p.format == importer.FormatBetterleaks && f == importer.FormatGitleaks {
		return true
	}
	return f == p.format
}

// emptyList reports whether data is "[]", what betterleaks writes when it
// found nothing: no format can be told from it, so without this a clean scan
// failed as unreadable.
func emptyList(data []byte) bool {
	var list []json.RawMessage
	return json.Unmarshal(data, &list) == nil && list != nil && len(list) == 0
}

// Parse converts the scanner's output to CTIS.
func (p *Parser) Parse(ctx context.Context, data []byte, opts *core.ParseOptions) (*ctis.Report, error) {
	if IsToolReport(data, p.name) {
		return readToolReport(data, opts, p.name)
	}
	io := importer.Options{Format: p.format, ToolName: p.name, Channel: ctis.ChannelScanner}
	if opts != nil {
		// The sensor's secret fingerprint key: a secret enters a
		// fingerprint only as HMAC-SHA256(key, secret).
		io.SecretKey = opts.SecretKey
		// The tool ran on the checkout at BasePath: the paths of its
		// taint steps are under it.
		if filepath.IsAbs(opts.BasePath) {
			io.SourceRoot = opts.BasePath
		}
	}
	asset, haveAsset := p.asset(opts)
	if haveAsset {
		a := asset
		io.DefaultAsset = &a
		if a.Type == ctis.AssetTypeRepository && (p.code || p.format == importer.FormatTrivy) {
			io.Repository = a.Value
			io.Branch, io.CommitSHA = branchOf(opts, a)
		}
	}
	res, err := importer.Parse(ctx, bytes.NewReader(data), io)
	if err != nil {
		return nil, fmt.Errorf("%s output: %w", p.name, err)
	}
	r := res.Report
	if st := res.Stats; st.Records > 0 && st.Skipped == st.Records && len(r.Findings) == 0 {
		msg := "no record is usable"
		if len(res.Issues) > 0 {
			msg = res.Issues[0].Message
		}
		return nil, fmt.Errorf("%s output: %d record(s) and none usable (%s)", p.name, st.Records, msg)
	}
	if p.format == importer.FormatNuclei {
		nucleiPostProcess(r, data)
	}
	if opts != nil {
		// The tree's own scanner files had no effect on this scan: say so.
		if files := unusedconfig.For(opts.BasePath, data); len(files) > 0 {
			fmt.Printf("[%s] %s\n", p.name, unusedconfig.Sentence(files))
			if r.Metadata.Properties == nil {
				r.Metadata.Properties = ctis.Properties{}
			}
			r.Metadata.Properties[unusedconfig.Property] = files
		}
	}
	if !haveAsset && hasFallbackAsset(r) {
		return nil, assetctx.NoRepository(p.name, len(r.Findings))
	}
	if opts != nil {
		if opts.BranchInfo != nil {
			bi := *opts.BranchInfo
			r.Metadata.Branch = &bi
		} else if opts.Branch != "" || opts.CommitSHA != "" {
			r.Metadata.Branch = &ctis.BranchInfo{Name: opts.Branch, CommitSHA: opts.CommitSHA}
		}
		if opts.BasePath != "" {
			stripBase(r, opts.BasePath)
			// semgrep, opengrep and trivy: the code of each location from
			// the scanned tree (betterleaks: a secret finding is never read).
			if p.format != importer.FormatBetterleaks && (p.code || p.format == importer.FormatTrivy) {
				fillCode(r, opts.BasePath)
			}
		}
	}
	return r, nil
}

// asset is the asset the scan ran on, as only the sensor knows it: the one
// the caller names, else (for a code scan) the CI job's repository. A
// nuclei target is typed by its value (a URL, a host, an address).
func (p *Parser) asset(opts *core.ParseOptions) (ctis.Asset, bool) {
	a, ok := assetctx.Explicit(opts)
	if ok && p.format == importer.FormatNuclei && opts.AssetType == "" {
		a.Type, a.Value = assetctx.HostAsset(opts.AssetValue)
		a.Name = a.Value
	}
	if !ok && (p.code || p.format == importer.FormatTrivy) {
		id := ""
		if opts != nil {
			id = opts.AssetID
		}
		a, ok = assetctx.CI(id)
	}
	return a, ok
}

func branchOf(opts *core.ParseOptions, a ctis.Asset) (branch, commit string) {
	if opts != nil {
		if bi := opts.BranchInfo; bi != nil {
			return bi.Name, bi.CommitSHA
		}
		if opts.Branch != "" || opts.CommitSHA != "" {
			return opts.Branch, opts.CommitSHA
		}
	}
	return assetctx.CIBranch(a)
}

// hasFallbackAsset reports whether the importer had to file findings on its
// unclassified stand-in asset: the output named none and the sensor knew
// none.
func hasFallbackAsset(r *ctis.Report) bool {
	if r == nil || len(r.Findings) == 0 {
		return false
	}
	for _, a := range r.Assets {
		if a.Type == ctis.AssetTypeUnclassified {
			return true
		}
	}
	return false
}

// stripBase makes file paths relative to the scanned tree: a path under the
// scan root ("/scan/app/main.go") becomes "app/main.go", so the location
// (and the fingerprint the platform derives from it) does not depend on
// where the repository was checked out. A fingerprint the importer computed
// over the absolute path is computed again over the relative one (a code
// finding: CTIS recipe v2 sast), or left out when it cannot be (a secret,
// whose raw value is gone; a misconfiguration): the platform then computes
// its own.
func stripBase(r *ctis.Report, base string) {
	prefix := strings.TrimSuffix(base, "/") + "/"
	trim := func(p string) string { return strings.TrimPrefix(p, prefix) }
	for i := range r.Findings {
		f := &r.Findings[i]
		l := f.Location
		if l == nil || !strings.HasPrefix(l.Path, prefix) {
			continue
		}
		l.Path = trim(l.Path)
		for k, v := range f.PartialFingerprints {
			f.PartialFingerprints[k] = trim(v)
		}
		if f.Fingerprint == "" {
			continue
		}
		f.Fingerprint = ""
		if f.Secret == nil && f.Misconfiguration == nil && f.RuleID != "" && l.StartLine > 0 {
			f.Fingerprint = fingerprint.V2SAST(l.Path, f.RuleID, l.StartLine, l.EndLine)
		}
	}
	// Related locations and data flow steps name files of the same tree.
	for i := range r.Findings {
		f := &r.Findings[i]
		for _, l := range f.RelatedLocations {
			if l != nil {
				l.Path = trim(l.Path)
			}
		}
		if df := f.DataFlow; df != nil {
			for _, steps := range [][]ctis.DataFlowLocation{df.Sources, df.Intermediates, df.Sanitizers, df.Sinks} {
				for k := range steps {
					steps[k].Path = trim(steps[k].Path)
				}
			}
		}
	}
	for i := range r.Dependencies {
		d := &r.Dependencies[i]
		for j := range d.Locations {
			d.Locations[j].Path = trim(d.Locations[j].Path)
		}
	}
}
