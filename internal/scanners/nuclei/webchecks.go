package nuclei

// The sensor's own web checks that every scan of the sensor's own set runs:
// compiled in (builtin.go), signed for the run and loaded next to the set, so
// nuclei's tag, severity, author and id filters and the exclusions apply to
// them like to any other template. They contact the target only.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/openctemio/sensor/internal/jobfiles"
)

// webCheckPrefixes name the built-in checks a scan runs by itself; the other
// built-in checks run only when named (BuiltinIDs, a retest).
var webCheckPrefixes = []string{"openctem-exposed-", "openctem-cve-", "openctem-mcp-inspector-detect"}

// isWebCheck reports whether id is one of the checks a scan runs by itself.
func isWebCheck(id string) bool {
	for _, p := range webCheckPrefixes {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

// maskWebCheck masks, in a result line of a web check, what it matched: the
// value leaves the sensor masked, in the extracted values and in the
// request, response and command texts.
func maskWebCheck(fields map[string]json.RawMessage) bool {
	var id string
	if json.Unmarshal(fields["template-id"], &id) != nil || !isWebCheck(id) {
		return false
	}
	var extracted []string
	_ = json.Unmarshal(fields["extracted-results"], &extracted)
	set := func(key string, v any) {
		if _, ok := fields[key]; ok {
			b, _ := json.Marshal(v)
			fields[key] = b
		}
	}
	set("extracted-results", maskExtracted(extracted))
	for _, key := range []string{"request", "response", "curl-command"} {
		var text string
		if json.Unmarshal(fields[key], &text) != nil {
			continue
		}
		if key == "response" {
			set(key, redactResponse(text, []string{"exposure"}, extracted))
		} else {
			set(key, redactText(text, extracted))
		}
	}
	return true
}

// maskWebCheckResults is maskWebCheck for the parsed results of a re-check,
// which become its evidence: the attempts as well as the matches.
func maskWebCheckResults(results []statusResult) {
	for i := range results {
		r := &results[i].Result
		if !isWebCheck(r.TemplateID) {
			continue
		}
		r.Request = redactText(r.Request, r.ExtractedResults)
		r.CurlCommand = redactText(r.CurlCommand, r.ExtractedResults)
		r.Response = redactResponse(r.Response, []string{"exposure"}, r.ExtractedResults)
		r.ExtractedResults = maskExtracted(r.ExtractedResults)
	}
}

// webCheckIDs are the built-in checks a scan runs by itself.
func webCheckIDs() []string {
	return slices.DeleteFunc(BuiltinTemplateIDs(), func(id string) bool { return !isWebCheck(id) })
}

// webChecksArgs are the -t arguments that add the sensor's own web checks to
// a run, none when the scan selects templates or workflows of its own (it
// runs exactly those). It also returns the signed set (nil: none).
func (s *Scanner) webChecksArgs(ctx context.Context, signer *runSigner) (context.Context, []string, *signedTemplates, func(), error) {
	none := func() {}
	if len(s.Templates) > 0 || len(s.Workflows) > 0 || s.Mode == ScanModeResume {
		return ctx, nil, nil, none, nil
	}
	var args []string
	if s.TemplateDir == "" {
		// A -t replaces nuclei's default set: name it too, and add nothing
		// when it is not there yet.
		dir := nucleiTemplatesDir()
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			return ctx, nil, nil, none, nil
		}
		args = append(args, "-t", dir)
	}
	_, src, cleanupSrc, err := jobfiles.Dir(ctx, "nuclei-web-checks")
	if err != nil {
		return ctx, nil, nil, none, fmt.Errorf("web checks: %w", err)
	}
	defer cleanupSrc()
	for _, id := range webCheckIDs() {
		raw, ok := BuiltinTemplate(id)
		if !ok {
			return ctx, nil, nil, none, fmt.Errorf("web checks: %q is missing", id)
		}
		if err := os.WriteFile(filepath.Join(src, id+".yaml"), raw, 0o600); err != nil {
			return ctx, nil, nil, none, fmt.Errorf("web checks: %w", err)
		}
	}
	jctx, signed, cleanup, err := signTemplates(ctx, signer, src)
	if err != nil {
		return ctx, nil, nil, none, err
	}
	return jctx, append(args, "-t", signed.dir), signed, cleanup, nil
}
