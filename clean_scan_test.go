package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A one-shot secret scan ends as clean when betterleaks finds nothing (it
// writes "[]"), as failed when its output is not readable, and names the
// tree's own ignore file whatever it found.
func TestOneShotSecretScanEnds(t *testing.T) {
	if inChild() {
		return
	}
	const finding = `[{"RuleID":"generic-api-key","File":"a.txt","StartLine":1,"EndLine":1,"Secret":"made-up-value-1234567890","Match":"key=made-up-value-1234567890","Fingerprint":"a.txt:generic-api-key:1"}]`
	for name, c := range map[string]struct {
		output, file string
		code         int
		want         string
	}{
		"nothing found":              {output: "[]\n", code: 0, want: "Completed"},
		"nothing found, ignore file": {output: "[]\n", file: ".gitleaksignore", code: 0, want: "(.gitleaksignore); it was not used"},
		"a finding, ignore file":     {output: finding, file: ".gitleaksignore", code: 0, want: "(.gitleaksignore); it was not used"},
		"not JSON":                   {output: "panic: x\n", code: 1, want: "no parser recognizes"},
		"cut off":                    {output: "[\n", code: 1, want: "no parser recognizes"},
		"another shape":              {output: "[1]\n", code: 1, want: "no parser recognizes"},
		"an object":                  {output: "{}\n", code: 1, want: "no parser recognizes"},
	} {
		t.Run(name, func(t *testing.T) {
			bin, tree := t.TempDir(), t.TempDir()
			out := filepath.Join(bin, "out")
			script := "#!/bin/sh\n[ \"$1\" = version ] && { echo 1.9.0; exit 0; }\n" +
				"while [ $# -gt 0 ]; do [ \"$1\" = --report-path ] && r=\"$2\"; shift; done\n" +
				"case \"$r\" in */check.json) echo '[{\"RuleID\":\"github-pat\",\"File\":\"sub/app.yaml\"}]' > \"$r\";; *) cat " + out + " > \"$r\";; esac\n"
			for p, content := range map[string]string{filepath.Join(bin, "betterleaks"): script, out: c.output, filepath.Join(tree, "a.txt"): "x\n"} {
				if err := os.WriteFile(p, []byte(content), 0o700); err != nil { //nolint:gosec // a test tool
					t.Fatal(err)
				}
			}
			if c.file != "" {
				if err := os.WriteFile(filepath.Join(tree, c.file), []byte("a.txt:generic-api-key:1\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("CI_PROJECT_PATH", "example/app")
			got, code := runMainInChild(t, "TestOneShotSecretScanEnds", "-tool", "betterleaks", "-target", tree)
			if code != c.code || !strings.Contains(got, c.want) {
				t.Errorf("exit %d, want %d with %q:\n%s", code, c.code, c.want, got)
			}
		})
	}
}
