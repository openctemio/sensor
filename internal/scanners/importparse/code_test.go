package importparse

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sgResult is one semgrep/opengrep result as both engines write it: the
// same JSON shape, the matched lines in extra.lines (semgrep without a login:
// the placeholder), a taint trace whose steps carry only their token.
func sgResult(path string, line int, lines string, trace [][3]any) map[string]any {
	pos := func(l, c int) map[string]any { return map[string]any{"line": l, "col": c, "offset": 0} }
	extra := map[string]any{"message": "m", "severity": "ERROR", "lines": lines, "metadata": map[string]any{}}
	if len(trace) == 3 {
		loc := func(t [3]any) map[string]any {
			p, l, tok := t[0].(string), t[1].(int), t[2].(string)
			return map[string]any{"path": p, "start": pos(l, 7), "end": pos(l, 7+len(tok))}
		}
		extra["dataflow_trace"] = map[string]any{
			"taint_source":      []any{"CliLoc", []any{loc(trace[0]), trace[0][2]}},
			"intermediate_vars": []any{map[string]any{"location": loc(trace[1]), "content": trace[1][2]}},
			"taint_sink":        []any{"CliLoc", []any{loc(trace[2]), trace[2][2]}},
		}
	}
	return map[string]any{"check_id": "example.sqli", "path": path, "start": pos(line, 1), "end": pos(line, 40), "extra": extra}
}

func numberedSource(n int, set map[int]string) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		if s, ok := set[i]; ok {
			b.WriteString(s)
		} else {
			fmt.Fprintf(&b, "// line %d", i)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// The same scenarios through semgrep (placeholder lines) and opengrep (the
// matched lines): the code and five lines around it, a taint trace across
// two files, a missing file, a path out of the tree, credentials masked.
func TestCodeFromTheScannedTree(t *testing.T) {
	const pw = "s3cret-literal-value-123"
	sinkLine := `  db.query(sql);`
	srcLine := `  const sql = "SELECT 1 WHERE id = " + req.query.id;`
	for _, eng := range []struct {
		name   string
		parser *Parser
		lines  func(string) string
	}{
		{"semgrep", Semgrep(), func(string) string { return "requires login" }},
		{"opengrep", Opengrep(), func(code string) string { return code }},
	} {
		t.Run(eng.name, func(t *testing.T) {
			root := t.TempDir()
			outside := t.TempDir()
			write := func(dir, name, body string) {
				p := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write(root, "routes/report.js", numberedSource(30, map[int]string{19: srcLine, 21: `  const password = "` + pw + `";`}))
			write(root, "db/run.js", numberedSource(30, map[int]string{20: sinkLine}))
			write(outside, "host.js", numberedSource(30, nil))
			if err := os.Symlink(filepath.Join(outside, "host.js"), filepath.Join(root, "link.js")); err != nil {
				t.Skip("no symlinks:", err)
			}
			doc, _ := json.Marshal(map[string]any{"version": "1.0.0", "errors": []any{}, "results": []any{
				sgResult(filepath.Join(root, "db/run.js"), 20, eng.lines(sinkLine), [][3]any{
					{filepath.Join(root, "routes/report.js"), 19, "req.query"},
					{filepath.Join(root, "routes/report.js"), 19, "sql"},
					{filepath.Join(root, "db/run.js"), 20, "sql"},
				}),
				sgResult(filepath.Join(root, "gone.js"), 3, eng.lines("x"), nil),
				sgResult("link.js", 3, eng.lines("// line 3"), nil),
				sgResult("../"+filepath.Base(outside)+"/host.js", 3, eng.lines("// line 3"), nil),
			}})
			opts := repo()
			opts.BasePath = root
			r, err := eng.parser.Parse(context.Background(), doc, opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Findings) != 4 {
				t.Fatalf("findings %d: nothing is dropped", len(r.Findings))
			}
			l := r.Findings[0].Location
			if l.Path != "db/run.js" || strings.TrimSpace(l.Snippet) != strings.TrimSpace(sinkLine) || l.ContextStartLine != 15 || !strings.Contains(l.ContextSnippet, "// line 25") {
				t.Fatalf("sink location %+v", l)
			}
			df := r.Findings[0].DataFlow
			if df == nil || len(df.Sources) != 1 || len(df.Intermediates) != 1 || len(df.Sinks) != 1 {
				t.Fatalf("data flow %+v", df)
			}
			src := df.Sources[0]
			if src.Path != "routes/report.js" || src.Content != "req.query" || src.ContextStartLine != 14 || !strings.Contains(src.ContextSnippet, srcLine) {
				t.Fatalf("source step %+v", src)
			}
			if src.Column != 7 || src.EndColumn != 7+len("req.query") {
				t.Fatalf("source span %d..%d", src.Column, src.EndColumn)
			}
			if strings.Contains(src.ContextSnippet, pw) {
				t.Fatal("credential in the context")
			}
			if s := df.Sinks[0]; s.Path != "db/run.js" || s.ContextStartLine != 15 {
				t.Fatalf("sink step %+v", s)
			}
			for _, f := range r.Findings[1:] {
				if f.Location.ContextSnippet != "" || f.Location.Snippet == "requires login" {
					t.Fatalf("%s: %+v", f.Location.Path, f.Location)
				}
			}
		})
	}
}

// A secret scan is never read back from the tree.
func TestSecretFindingsAreNotRead(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.env"), []byte("a\nAPI_KEY="+strings.Repeat("z", 24)+"\nb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := `[{"RuleID":"generic-api-key","Description":"key","StartLine":2,"EndLine":2,"Secret":"` + strings.Repeat("z", 24) +
		`","Match":"API_KEY=` + strings.Repeat("z", 24) + `","File":"` + filepath.Join(root, "app.env") + `"}]`
	opts := repo()
	opts.BasePath = root
	r, err := Betterleaks().Parse(context.Background(), []byte(raw), opts)
	if err != nil {
		t.Fatal(err)
	}
	if l := r.Findings[0].Location; l.ContextSnippet != "" || strings.Contains(l.Snippet, strings.Repeat("z", 24)) {
		t.Fatalf("secret location %+v", l)
	}
}
