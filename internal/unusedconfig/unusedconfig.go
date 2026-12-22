// Package unusedconfig carries the names of the scanner configuration and
// ignore files a scanned tree holds from the scan to its report. They were
// not used (internal/scanners/internal/isolate): the report says so, so that
// nobody relies on a file that has no effect.
//
// core.ScanResult has no field for it, so the scan notes them under its
// target and output, and the parser of that output takes them back.
package unusedconfig

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// Property is the key of the file names in a report's metadata properties.
const Property = "unused_config"

// names are the files each tool reads by default from the tree it scans or
// the directory it starts in.
var names = map[string][]string{
	"trivy":       {"trivy.yaml", "trivy.yml", ".trivyignore", ".trivyignore.yaml", ".trivyignore.yml", "trivy-secret.yaml"},
	"betterleaks": {".betterleaks.toml", ".gitleaks.toml", ".betterleaksignore", ".gitleaksignore"},
	"semgrep":     {".semgrepignore"},
	"opengrep":    {".semgrepignore"},
	"codeql":      {"codeql-workspace.yml", "codeql-workspace.yaml", ".codeqlmanifest.json"},
}

// Known reports whether the tool's files are listed.
func Known(tool string) bool { return len(names[tool]) > 0 }

// Find lists the tool's files at the root of target. chosen are the files
// the operator configured: they are used, wherever they are.
func Find(tool, target string, chosen ...string) []string {
	var found []string
	for _, n := range names[tool] {
		p := filepath.Join(target, n)
		if _, err := os.Lstat(p); err == nil && !slices.Contains(chosen, p) {
			found = append(found, n)
		}
	}
	return found
}

// Valid keeps the names Find can return: a tool child read them from a tree
// it does not control.
func Valid(tool string, files []string) []string {
	var out []string
	for _, f := range files {
		if slices.Contains(names[tool], f) && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// Sentence is what a person reads.
func Sentence(files []string) string {
	return "the scanned directory contains its own scanner configuration or ignore file (" + strings.Join(files, ", ") +
		"); it was not used. Suppress a result in OpenCTEM instead"
}

type key struct {
	target string
	output [sha256.Size]byte
}

const maxNotes = 256

var (
	mu    sync.Mutex
	notes = map[key][]string{}
	order []key
)

func keyOf(target string, output []byte) key {
	if abs, err := filepath.Abs(target); err == nil {
		target = abs
	}
	return key{target: target, output: sha256.Sum256(output)}
}

// Note remembers files for the output of a scan of target.
func Note(target string, output []byte, files []string) {
	if len(files) == 0 {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	k := keyOf(target, output)
	if _, ok := notes[k]; !ok {
		order = append(order, k)
	}
	notes[k] = files
	for len(order) > maxNotes {
		delete(notes, order[0])
		order = order[1:]
	}
}

// For returns the files noted for the output of a scan of target.
func For(target string, output []byte) []string {
	mu.Lock()
	defer mu.Unlock()
	return notes[keyOf(target, output)]
}
