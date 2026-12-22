package main

import (
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/core"
)

// An older config or CI template that still says "gitleaks" runs betterleaks.
func TestGetScannerRunsBetterleaksForRetiredName(t *testing.T) {
	for _, name := range []string{"betterleaks", "gitleaks"} {
		s, err := getScanner(ScannerConfig{Name: name, Enabled: true}, false)
		if err != nil {
			t.Fatalf("getScanner(%q): %v", name, err)
		}
		if s.Name() != core.ScannerBetterleaks {
			t.Errorf("getScanner(%q).Name() = %q, want %q", name, s.Name(), core.ScannerBetterleaks)
		}
	}
}

// SECURITY: no scanner starts in the scanned directory with a command line the
// sensor brings: checkov runs the Python checks that directory names.
func TestNoReadyMadeScannerInTheScannedDirectory(t *testing.T) {
	for _, name := range removedPresets {
		if s, err := getScanner(ScannerConfig{Name: name, Enabled: true}, false); err == nil || !strings.Contains(err.Error(), "no longer built in") {
			t.Errorf("%s: %v, %v", name, s, err)
		}
		// The operator's own command line still runs.
		if _, err := getScanner(ScannerConfig{Name: name, Binary: "/opt/" + name, Enabled: true}, false); err != nil {
			t.Errorf("%s with a binary: %v", name, err)
		}
	}
}
