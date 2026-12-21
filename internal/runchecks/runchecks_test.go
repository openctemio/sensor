package runchecks

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/ctis"
	"github.com/openctemio/sdk-go/pkg/runlog"
)

// merged is what the tool host assembles from the child's reports: their
// properties, decoded from JSON.
func merged(t *testing.T, reports []*ctis.Report) *ctis.Report {
	t.Helper()
	out := &ctis.Report{Properties: ctis.Properties{"other": "kept"}}
	for _, r := range reports {
		b, err := json.Marshal(r.Properties)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) > 60<<10 {
			t.Fatalf("a chunk of %d bytes: the runtime refuses report properties over 64 KiB", len(b))
		}
		var p ctis.Properties
		if err := json.Unmarshal(b, &p); err != nil {
			t.Fatal(err)
		}
		maps.Copy(out.Properties, p)
	}
	return out
}

func TestIDsTravelInChunks(t *testing.T) {
	s := New()
	for i := range runlog.MaxChecks + 500 {
		s.Add(fmt.Sprintf("CVE-2024-%05d-a-longer-template-name", i))
	}
	s.Add("CVE-2024-00000-a-longer-template-name", "", strings.Repeat("x", 500))
	reports := s.Reports()
	if len(reports) < 2 {
		t.Fatalf("%d reports for %d ids", len(reports), runlog.MaxChecks)
	}
	r := merged(t, reports)
	ids, total := Take(r)
	if len(ids) != runlog.MaxChecks || total != runlog.MaxChecks+500 {
		t.Fatalf("took %d ids, total %d", len(ids), total)
	}
	if len(r.Properties) != 1 || r.Properties["other"] != "kept" {
		t.Fatalf("properties left on the report: %v", r.Properties)
	}
}

func TestNoChecksNoReport(t *testing.T) {
	var none *Set
	none.Add("x")
	if r := New().Reports(); r != nil || none.Reports() != nil {
		t.Fatalf("reports %v", r)
	}
	if ids, total := Take(nil); ids != nil || total != 0 {
		t.Fatalf("%v %d", ids, total)
	}
}

// SECURITY: the child is not trusted: a wrong shape is dropped, a total out
// of range is not believed, and the property never stays on the report.
func TestTakeDropsWhatDoesNotDecode(t *testing.T) {
	r := &ctis.Report{Properties: ctis.Properties{Property + "0": map[string]any{"a": 1}, Property + "1": []any{"ok"},
		PropertyTotal: 1e9}}
	ids, total := Take(r)
	if len(ids) != 1 || ids[0] != "ok" || total != 1 || r.Properties != nil {
		t.Fatalf("ids %v total %d left %v", ids, total, r.Properties)
	}
}
