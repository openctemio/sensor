package nuclei

// A value taken from a page and written right after the target's address
// stays on the target when it starts with "/": it is a path. That is allowed
// only when everything in the template that can set the name says so.

import (
	"regexp"
	"regexp/syntax"
)

var (
	// A placeholder that is a name and nothing else, at the start.
	leadingNameRe = regexp.MustCompile(`^\{\{([A-Za-z0-9_\-]+)\}\}`)
	setWordRe     = regexp.MustCompile(`\bset\b`)
)

// slashNames are the names every writer of which is a regex extractor whose
// value starts with "/". Any other writer, or one that cannot be told apart,
// leaves the name out.
func slashNames(doc map[string]any) map[string]bool {
	// These protocols set names by their own rules.
	for _, key := range []string{"javascript", "code", "headless"} {
		if doc[key] != nil {
			return nil
		}
	}
	pinned, other := map[string]bool{}, map[string]bool{}
	if flow, ok := doc["flow"].(string); ok {
		sets := setCallRe.FindAllStringSubmatch(flow, -1)
		// A set written any other way could set any name.
		if len(sets) != len(setWordRe.FindAllString(flow, -1)) {
			return nil
		}
		for _, m := range sets {
			other[m[1]] = true
		}
	}
	for _, key := range []string{"variables", "constants"} {
		m, _ := doc[key].(map[string]any)
		for k := range m {
			other[k] = true
		}
	}
	walkMaps(doc, func(m map[string]any) {
		p, _ := m["payloads"].(map[string]any)
		for k := range p {
			other[k] = true
		}
		for _, e := range asList(m["extractors"]) {
			x, ok := e.(map[string]any)
			if !ok {
				continue
			}
			for _, k := range asList(x["kval"]) {
				other[str(k)] = true
			}
			if name := str(x["name"]); str(x["type"]) == "regex" && valueStartsWithSlash(x) {
				pinned[name] = true
			} else {
				other[name] = true
			}
		}
	})
	for name := range other {
		delete(pinned, name)
	}
	return pinned
}

// valueStartsWithSlash reports whether every value a regex extractor can give
// starts with "/".
func valueStartsWithSlash(x map[string]any) bool {
	var group int
	switch g := x["group"].(type) {
	case nil:
	case int:
		group = g
	case float64: // a .json template
		group = int(g)
		if float64(group) != g {
			return false
		}
	default:
		return false
	}
	patterns := asList(x["regex"])
	for _, p := range patterns {
		re, err := syntax.Parse(str(p), syntax.Perl)
		if err != nil {
			return false
		}
		if group != 0 {
			re = requiredGroup(re, group)
		}
		if re == nil || !startsWithSlash(re) {
			return false
		}
	}
	return len(patterns) > 0
}

// requiredGroup is capture group n of re when every match of re takes part in
// it: it is not under an alternation or a repetition.
func requiredGroup(re *syntax.Regexp, n int) *syntax.Regexp {
	switch re.Op {
	case syntax.OpCapture:
		if re.Cap == n {
			return re
		}
		return requiredGroup(re.Sub[0], n)
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			if g := requiredGroup(sub, n); g != nil {
				return g
			}
		}
	}
	return nil
}

// startsWithSlash reports whether the first thing re matches is a literal "/".
func startsWithSlash(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpLiteral:
		return len(re.Rune) > 0 && re.Rune[0] == '/'
	case syntax.OpCapture, syntax.OpConcat:
		return len(re.Sub) > 0 && startsWithSlash(re.Sub[0])
	}
	return false
}
