package nuclei

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/openctemio/sdk-go/pkg/core"
)

// A run says which templates it withheld, once, however many times it starts
// nuclei.
func TestRunLogsWithheldTemplatesOnce(t *testing.T) {
	s, set, _, _ := ruleSourcesScanner(t)
	if err := os.WriteFile(filepath.Join(set, "away.yaml"), []byte(awayTemplate), 0o600); err != nil {
		t.Fatal(err)
	}
	var said []string
	s.notice = func(m string) { said = append(said, m) }
	s.withheld = new(sync.Once)
	for range 2 {
		if _, err := s.Scan(context.Background(), "http://target.invalid", &core.ScanOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if len(said) != 1 || !strings.HasPrefix(said[0], "1 templates withheld") ||
		!strings.Contains(said[0], "OpenCTEM-Test-Away") {
		t.Errorf("said = %q, want the withheld template once", said)
	}
}
