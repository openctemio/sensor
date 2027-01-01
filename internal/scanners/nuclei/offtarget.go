package nuclei

// Web templates contact only the target: a template that puts a value found
// on a page into a request to another host does not run.
//
// OffTargetTemplateIDs is the list for the pinned template release. The
// sensor can also run a newer or another set (content updates, a mirror, a
// local directory, the organization's own templates), so every run checks
// the templates it loads with the same rule (excludedFrom).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// OffTargetTemplateIDs are the templates of the pinned release
// (NUCLEI_TEMPLATES_VERSION) that send a value taken from a page to a host
// other than the target. Every run excludes them (-exclude-id).
// TestPinnedTemplatesKeepValuesOnTarget fails when the release holds one
// that is not listed.
var OffTargetTemplateIDs = []string{
	// An access key found on a page is tried against the key's provider.
	"github-personal-access",
	"gitlab-personal-token",
	"google-gemini-key-exposure",
	"mapbox-token-disclosure",
	"npm-access-token",
	"rubygems-api-key",
	"slack-bot-token",
	"slack-user-token",
	"sonarqube-cloud-token",
	"square-access",
	"stackhawk-api",
	"stripe-secret-key",
	"telegram-bot-token",
	"zenscrape-api-key",
	"zenserp-api-key",
	// The application id found on a page is posted to its vendor.
	"intercom-identity-misconfiguration",
	// A URL taken from a page is requested, whatever host it names.
	"CVE-2017-8046",
	"webpack-sourcemap",
	// A value taken from a page is written right after the target's address,
	// where it is read as part of the host, and is not shown to start with
	// "/" (offtarget_slash.go).
	"CVE-2021-4073",
	"CVE-2025-29927",
	"CVE-2025-49596",
	"CVE-2025-54125",
	"CVE-2026-4257",
	"aem-custom-script",
	"directory-listing",
	"mcp-inspector-detect",
	// Self-contained and code templates, which the sensor's runs never
	// enable; listed so that no way of selecting one brings it in.
	"atechmedia-codebase-login-check",
	"azure-mfa-not-enabled-privileged-users",
	"codepen-login-check",
	"datadog-login-check",
	"github-login-check",
	"postman-login-check",
	"s3-auth-fullcontrol",
	"s3-public-read",
	"s3-public-read-acp",
	"s3-public-write",
	"s3-public-write-acp",
}

// maxCheckBytes bounds one template file the check reads (the largest of the
// official set is about 10 MB); a larger file is not run.
const maxCheckBytes = 32 << 20

// offTargetVerdict is what the check says about one template file.
type offTargetVerdict struct {
	id  string // the template's id
	off bool   // it sends a page value to another host
	bad bool   // it could not be read or parsed, so nothing is known
}

// checkTemplateFile reads one file and applies the rule.
func checkTemplateFile(path string) offTargetVerdict {
	info, err := os.Stat(path)
	if err != nil || info.Size() > maxCheckBytes {
		return offTargetVerdict{bad: true}
	}
	raw, err := os.ReadFile(path) //nolint:gosec // a template of the run's own sets
	if err != nil {
		return offTargetVerdict{bad: true}
	}
	if strings.EqualFold(filepath.Ext(path), ".json") {
		return checkJSONTemplate(raw)
	}
	return checkTemplate(raw)
}

// checkTemplate applies the rule to one YAML template: no request of it both
// goes to a host that is not provably the target and carries, or is addressed
// by, a name that is not provably independent of what the target answered.
// What the check cannot read the way nuclei does is bad, never safe.
func checkTemplate(raw []byte) offTargetVerdict {
	var parsed any
	// nuclei puts the named file in place of an include directive before it
	// parses, so this file alone does not say what runs.
	if bytes.Contains(raw, []byte("# !include:")) || yaml.Unmarshal(raw, &parsed) != nil {
		return offTargetVerdict{bad: true}
	}
	return judge(parsed)
}

// checkJSONTemplate is checkTemplate for a file nuclei reads as JSON.
func checkJSONTemplate(raw []byte) offTargetVerdict {
	var parsed any
	if !plainJSON(raw) || json.Unmarshal(raw, &parsed) != nil {
		return offTargetVerdict{bad: true}
	}
	return judge(parsed)
}

func judge(parsed any) offTargetVerdict {
	tree, ok := stringKeys(parsed)
	doc, isMap := tree.(map[string]any)
	if !ok || !isMap || !wellFormed(doc) {
		return offTargetVerdict{bad: true}
	}
	id, _ := doc["id"].(string)
	c := newTemplateCheck(doc)
	return offTargetVerdict{id: strings.TrimSpace(id), off: c.sendsValuesAway(doc)}
}

// stringKeys makes every mapping of a parsed tree a map[string]any: YAML
// gives one with a key that is not a string another type, which the check
// would pass over. Two keys with the same text are refused.
func stringKeys(v any) (any, bool) {
	switch x := v.(type) {
	case map[any]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			key := fmt.Sprint(k)
			if _, twice := m[key]; twice {
				return nil, false
			}
			m[key] = e
		}
		return stringKeys(m)
	case map[string]any:
		for k, e := range x {
			n, ok := stringKeys(e)
			if !ok {
				return nil, false
			}
			x[k] = n
		}
	case []any:
		for i, e := range x {
			n, ok := stringKeys(e)
			if !ok {
				return nil, false
			}
			x[i] = n
		}
	}
	return v, true
}

// protocolKeys are the top-level lists of requests a template can hold.
var protocolKeys = []string{
	"http", "requests", "dns", "file", "network", "tcp", "headless",
	"ssl", "websocket", "whois", "code", "javascript", "workflows",
}

// wellFormed reports whether every part the rule reads has the shape it
// reads; anything else would be passed over.
func wellFormed(doc map[string]any) bool {
	if _, ok := boolValue(doc["self-contained"]); !ok {
		return false
	}
	if _, ok := doc["flow"].(string); !ok && doc["flow"] != nil {
		return false
	}
	if !isMap(doc["variables"]) {
		return false
	}
	for _, key := range protocolKeys {
		if !isMapList(doc[key]) {
			return false
		}
		for _, b := range blocks(doc[key]) {
			if !isMapList(b["extractors"]) || !isMapList(b["steps"]) || !isMap(b["payloads"]) {
				return false
			}
			// A code template's args are its engine's, a list.
			if args, list := b["args"].([]any); !isMap(b["args"]) && (key != "code" || !list || args == nil) {
				return false
			}
			for _, step := range blocks(b["steps"]) {
				if !isMap(step["args"]) {
					return false
				}
			}
		}
	}
	return true
}

func isMap(v any) bool {
	_, ok := v.(map[string]any)
	return ok || v == nil
}

func isMapList(v any) bool {
	list, ok := v.([]any)
	if !ok {
		return v == nil
	}
	return !slices.ContainsFunc(list, func(e any) bool { _, ok := e.(map[string]any); return !ok })
}

// boolValue reads a value the way nuclei reads it into a bool field, which
// also takes YAML's older words.
func boolValue(v any) (value, ok bool) {
	switch x := v.(type) {
	case nil:
		return false, true
	case bool:
		return x, true
	case string:
		switch x {
		case "y", "Y", "yes", "Yes", "YES", "on", "On", "ON":
			return true, true
		case "n", "N", "no", "No", "NO", "off", "Off", "OFF":
			return false, true
		}
	}
	return false, false
}

// freeMaps hold names of the template's own choosing; nuclei keeps their keys
// as written.
var freeMaps = []string{"headers", "args", "variables", "payloads", "metadata"}

var errAmbiguousJSON = errors.New("ambiguous JSON")

// plainJSON reports whether nuclei's JSON reader sees what the check sees: it
// matches a field's name without regard to case and merges a key written
// twice. So the file must be one value, no key may repeat, and field names
// must be written in lower case.
func plainJSON(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var value func(free bool) error
	value = func(free bool) error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if tok != json.Delim('{') && tok != json.Delim('[') {
			return nil
		}
		seen := map[string]bool{}
		for dec.More() {
			inner := free
			if tok == json.Delim('{') {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := k.(string)
				if seen[key] || !free && !fieldNameRe.MatchString(key) {
					return errAmbiguousJSON
				}
				seen[key] = true
				inner = free || slices.Contains(freeMaps, key)
			}
			if err := value(inner); err != nil {
				return err
			}
		}
		_, err = dec.Token() // the closing delimiter
		return err
	}
	if value(false) != nil {
		return false
	}
	_, err := dec.Token()
	return errors.Is(err, io.EOF)
}

var (
	placeholderRe = regexp.MustCompile(`(?s)\{\{(.*?)\}\}|§([^§\n]*)§`)
	quotedRe      = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'`)
	identRe       = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*(\s*\()?`)
	setCallRe     = regexp.MustCompile(`\bset\(\s*["']([^"']+)["']`)
	hostNoteRe    = regexp.MustCompile(`(?m)^\s*@Host:\s*(.+?)\s*$`)
	urlLiteralRe  = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp)://`)
	// A script's URL that names a host, not only a scheme to put before one.
	hostURLRe   = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp)://[A-Za-z0-9\[{$]`)
	baseRe      = regexp.MustCompile(`^\{\{(?:BaseURL|RootURL)\}\}`)
	authorityRe = regexp.MustCompile(`^\{\{(?:Hostname|Host|FQDN|ip|input)\}\}(?::(?:\d+|\{\{Port\}\}))?$`)
	schemeRe    = regexp.MustCompile(`(?i)^(?:https?|wss?|tls|tcp|\{\{Scheme\}\})://`)
	generatorRe = regexp.MustCompile(`^(?:randstr(?:_\d+)?|rand_[a-z_]+|interactsh_url|true|false|nil)$`)
	fieldNameRe = regexp.MustCompile(`^[a-z0-9_-]+$`)
)

// targetNames are the variables nuclei derives from the target alone.
var targetNames = []string{
	"BaseURL", "RootURL", "Hostname", "Host", "Port", "Path", "File", "Scheme",
	"FQDN", "RDN", "DN", "TLD", "SD", "input", "ip",
}

// templateCheck holds what one template's names mean.
type templateCheck struct {
	page     map[string]bool // set from a response (extractors, flow's set)
	static   map[string]bool // variables and payload lists built from safe names
	payloads map[string]any  // payload lists by name
	slash    map[string]bool // page values that start with "/" (slashNames)
	// selfContained: the template names its own URLs, there is no target.
	selfContained bool
}

func newTemplateCheck(doc map[string]any) *templateCheck {
	selfContained, _ := boolValue(doc["self-contained"])
	c := &templateCheck{page: map[string]bool{}, static: map[string]bool{}, payloads: map[string]any{},
		slash: slashNames(doc), selfContained: selfContained}
	if flow, ok := doc["flow"].(string); ok {
		for _, m := range setCallRe.FindAllStringSubmatch(flow, -1) {
			c.page[m[1]] = true
		}
	}
	sources := map[string][]string{}
	walkMaps(doc, func(m map[string]any) {
		for _, e := range asList(m["extractors"]) {
			x, ok := e.(map[string]any)
			if !ok {
				continue
			}
			if name := str(x["name"]); name != "" {
				c.page[name] = true
			}
			for _, k := range asList(x["kval"]) {
				c.page[str(k)] = true
			}
		}
		if p, ok := m["payloads"].(map[string]any); ok {
			for k, v := range p {
				c.payloads[k] = v
				sources[k] = append(sources[k], leaves(v)...)
			}
		}
	})
	vars, _ := doc["variables"].(map[string]any)
	for k, v := range vars {
		sources[k] = append(sources[k], leaves(v)...)
	}
	// A variable or a payload list is safe once everything it is made of is.
	for changed := true; changed; {
		changed = false
		for k, v := range sources {
			if !c.static[k] && !c.unsafe(strings.Join(v, "\n")) {
				c.static[k], changed = true, true
			}
		}
	}
	return c
}

// safeName reports whether a name cannot hold something the target answered.
func (c *templateCheck) safeName(name string) bool {
	if c.page[name] {
		return false
	}
	// A self-contained template has no target page: what it names and does
	// not extract is the operator's own input.
	return c.selfContained || c.static[name] || generatorRe.MatchString(name) || slices.Contains(targetNames, name)
}

// unsafe reports whether s holds a placeholder that reads a name which is
// not safe.
func (c *templateCheck) unsafe(s string) bool {
	for _, m := range placeholderRe.FindAllStringSubmatch(s, -1) {
		expr := strings.ReplaceAll(m[1]+m[2], "interactsh-url", "interactsh_url")
		expr = quotedRe.ReplaceAllString(expr, "0")
		for _, id := range identRe.FindAllStringSubmatch(expr, -1) {
			if id[1] == "" && !c.safeName(id[0]) {
				return true
			}
		}
	}
	return false
}

// mentionsPage reports whether a script names a value set from a response.
func (c *templateCheck) mentionsPage(code string) bool {
	for name := range c.page {
		if name != "" && regexp.MustCompile(`\b`+regexp.QuoteMeta(name)+`\b`).MatchString(code) {
			return true
		}
	}
	return false
}

// urlElsewhere reports whether a script names a host of its own, or builds a
// URL from a value set from a response.
func (c *templateCheck) urlElsewhere(code string) bool {
	if hostURLRe.MatchString(code) {
		return true
	}
	for name := range c.page {
		joined := "://[\"'`]\\s*\\+\\s*" + regexp.QuoteMeta(name) + `\b`
		if name != "" && regexp.MustCompile(joined).MatchString(code) {
			return true
		}
	}
	return false
}

// onTarget reports whether the destination dest (a URL, a path or a
// host:port) is the target whatever the target answers.
func (c *templateCheck) onTarget(dest string) bool {
	dest = strings.TrimSpace(dest)
	if c.page["BaseURL"] || c.page["RootURL"] || c.page["Hostname"] || c.page["Host"] {
		return false
	}
	if loc := baseRe.FindStringIndex(dest); loc != nil {
		rest := dest[loc[1]:]
		// A value that is always a path ends the host where it starts.
		if m := leadingNameRe.FindStringSubmatch(rest); m != nil && c.slash[m[1]] {
			return true
		}
		// Only what cannot lengthen or replace the host may follow.
		if rest != "" && !strings.ContainsRune("/?#:{%&;", rune(rest[0])) {
			return false
		}
		// Up to the first / ? or # outside a placeholder, what follows is
		// still read as part of the host.
		masked := placeholderRe.ReplaceAllStringFunc(rest, func(p string) string { return strings.Repeat("_", len(p)) })
		if i := strings.IndexAny(masked, "/?#"); i >= 0 {
			rest, masked = rest[:i], masked[:i]
		}
		return !strings.Contains(masked, "@") && !c.unsafe(rest)
	}
	if strings.HasPrefix(dest, "/") {
		return !strings.HasPrefix(dest, "//")
	}
	rest := schemeRe.ReplaceAllString(dest, "")
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	return authorityRe.MatchString(rest) || c.relativePayload(dest)
}

// relativePayload reports whether dest starts with a payload from a list in
// the template that holds only relative paths.
func (c *templateCheck) relativePayload(dest string) bool {
	m := placeholderRe.FindStringIndex(dest)
	if m == nil || m[0] != 0 {
		return false
	}
	name := strings.Trim(dest[:m[1]], "{}§ ")
	values, ok := c.payloads[name].([]any)
	if !ok || c.page[name] {
		return false
	}
	for _, v := range values {
		s := str(v)
		if urlLiteralRe.MatchString(s) || strings.HasPrefix(s, "//") || c.unsafe(s) {
			return false
		}
	}
	return true
}

// away reports whether one request to dest, with the parts content, is
// addressed by or sends a value that may come from the target's answer, to a
// host that may not be the target.
func (c *templateCheck) away(dest string, content ...string) bool {
	if c.onTarget(dest) {
		return false
	}
	return c.unsafe(dest) || c.unsafe(strings.Join(content, "\n"))
}

func (c *templateCheck) sendsValuesAway(doc map[string]any) bool {
	for _, key := range []string{"http", "requests"} {
		for _, b := range blocks(doc[key]) {
			if c.httpAway(b) {
				return true
			}
		}
	}
	return c.socketAway(doc) || c.lookupAway(doc) || c.headlessAway(doc) || c.scriptAway(doc)
}

// httpAway applies the rule to one http block, request by request.
func (c *templateCheck) httpAway(b map[string]any) bool {
	shared := strings.Join(append(leaves(b["headers"]), leaves(b["body"])...), "\n")
	for _, p := range leaves(b["path"]) {
		if c.away(p, shared) {
			return true
		}
	}
	for _, raw := range leaves(b["raw"]) {
		// Without @Host a raw request goes to the target: nuclei keeps only
		// the path of an absolute URL in the request line.
		if m := hostNoteRe.FindStringSubmatch(raw); m != nil {
			if c.away(m[1], raw, shared) {
				return true
			}
			continue
		}
		if line := strings.Fields(raw); c.selfContained && len(line) > 1 && c.away(line[1], raw, shared) {
			return true
		}
	}
	return false
}

// socketAway: protocols with one destination field each.
func (c *templateCheck) socketAway(doc map[string]any) bool {
	for _, p := range []struct{ key, field string }{
		{"tcp", "host"}, {"network", "host"}, {"ssl", "address"}, {"websocket", "address"},
	} {
		for _, b := range blocks(doc[p.key]) {
			content := strings.Join(requestLeaves(b), "\n")
			for _, dest := range leaves(b[p.field]) {
				if c.away(dest, content) {
					return true
				}
			}
		}
	}
	return false
}

// lookupAway: a name looked up under the target's domain reaches the
// target's name servers, any other someone else's; a registration query
// always leaves the target.
func (c *templateCheck) lookupAway(doc map[string]any) bool {
	for _, b := range blocks(doc["dns"]) {
		name := str(b["name"])
		if !strings.HasSuffix(name, "{{FQDN}}") && c.unsafe(name) {
			return true
		}
	}
	for _, b := range blocks(doc["whois"]) {
		if c.unsafe(strings.Join(requestLeaves(b), "\n")) {
			return true
		}
	}
	return false
}

func (c *templateCheck) headlessAway(doc map[string]any) bool {
	for _, b := range blocks(doc["headless"]) {
		for _, s := range asList(b["steps"]) {
			step, _ := s.(map[string]any)
			args, _ := step["args"].(map[string]any)
			if u := str(args["url"]); u != "" && c.away(u) {
				return true
			}
			if code := str(args["code"]); c.urlElsewhere(code) && (c.unsafe(code) || c.mentionsPage(code)) {
				return true
			}
		}
	}
	return false
}

// scriptAway: javascript and code templates choose their own destinations.
func (c *templateCheck) scriptAway(doc map[string]any) bool {
	for _, key := range []string{"javascript", "code"} {
		for _, b := range blocks(doc[key]) {
			content := strings.Join(requestLeaves(b), "\n")
			elsewhere := c.urlElsewhere(str(b["code"]) + "\n" + str(b["source"]))
			if args, ok := b["args"].(map[string]any); ok {
				if h := str(args["Host"]); h != "" && !c.onTarget(h) {
					elsewhere = true
				}
			}
			if elsewhere && (c.unsafe(content) || c.mentionsPage(content)) {
				return true
			}
		}
	}
	return false
}

// blocks is a protocol's request list.
func blocks(v any) []map[string]any {
	var out []map[string]any
	for _, x := range asList(v) {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// requestLeaves are the strings of a request block that are sent or say
// where to send: everything but how the response is read.
func requestLeaves(b map[string]any) []string {
	var out []string
	for k, v := range b {
		switch k {
		case "matchers", "matchers-condition", "extractors", "id", "name":
		default:
			out = append(out, leaves(v)...)
		}
	}
	return out
}

// leaves are the scalar strings under v, the names in its mappings included.
func leaves(v any) []string {
	var out []string
	switch x := v.(type) {
	case string:
		out = append(out, x)
	case []any:
		for _, e := range x {
			out = append(out, leaves(e)...)
		}
	case map[string]any:
		for k, e := range x {
			out = append(append(out, k), leaves(e)...)
		}
	}
	return out
}

func walkMaps(v any, f func(map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		f(x)
		for _, e := range x {
			walkMaps(e, f)
		}
	case []any:
		for _, e := range x {
			walkMaps(e, f)
		}
	}
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func str(v any) string {
	s, _ := v.(string)
	return s
}
