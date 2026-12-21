// Package runchecks carries the ids of the checks a tool ran (nuclei
// templates, httpx probes) from the tool child to the sensor, for the job's
// run log (sdk-go pkg/runlog): "was this request yours, and what was it?".
//
// The child collects ids in a Set and puts them on its report's properties
// in chunks; the sensor takes them off (Take) before anything is sent and
// records them. The child reads what targets answer, so what comes back is
// bounded here and checked again by the recorder (the characters of an id,
// how many are kept).
package runchecks

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/openctemio/sdk-go/pkg/ctis"
	"github.com/openctemio/sdk-go/pkg/runlog"
)

const (
	// Property prefixes the report properties that carry the ids:
	// "run_checks_0", "run_checks_1", ...
	Property = "run_checks_"
	// PropertyTotal counts every id of the run, also those not carried.
	PropertyTotal = "run_checks_total"

	// chunkBytes keeps one chunk under what the tool runtime takes in one
	// report's properties (64 KiB).
	chunkBytes = 40 << 10
	// maxChunks bounds the chunks read back.
	maxChunks = 64
	// maxSeen bounds the ids a Set remembers: the largest public template
	// set has under 15,000.
	maxSeen = 50_000
	// maxIDLen is the longest id kept (runlog refuses a longer one).
	maxIDLen = 128
)

// Set collects check ids, each once. A nil Set drops them.
type Set struct {
	mu  sync.Mutex
	ids map[string]bool
}

// New returns an empty Set.
func New() *Set { return &Set{ids: map[string]bool{}} }

// Add adds ids; an empty or overlong one is left out.
func (s *Set) Add(ids ...string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		if id = strings.TrimSpace(id); id == "" || len(id) > maxIDLen || len(s.ids) >= maxSeen {
			continue
		}
		s.ids[id] = true
	}
}

// IDs lists the ids, sorted.
func (s *Set) IDs() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.ids))
	for id := range s.ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Reports are reports that carry only the ids (at most runlog.MaxChecks)
// and their total, one per chunk: the child emits each. None when the run
// recorded no check.
func (s *Set) Reports() []*ctis.Report {
	ids := s.IDs()
	if len(ids) == 0 {
		return nil
	}
	total := len(ids)
	ids = ids[:min(len(ids), runlog.MaxChecks)]
	var out []*ctis.Report
	for len(ids) > 0 {
		n, size := 0, 0
		for n < len(ids) && size < chunkBytes {
			size += len(ids[n]) + 3
			n++
		}
		out = append(out, &ctis.Report{Properties: ctis.Properties{fmt.Sprintf("%s%d", Property, len(out)): ids[:n]}})
		ids = ids[n:]
	}
	out[0].Properties[PropertyTotal] = total
	return out
}

// Take removes the ids from r's properties and returns them with the
// run's total. A property that does not decode is dropped all the same.
func Take(r *ctis.Report) (ids []string, total int) {
	if r == nil {
		return nil, 0
	}
	chunks := 0
	for k, v := range r.Properties {
		if !strings.HasPrefix(k, Property) {
			continue
		}
		delete(r.Properties, k)
		raw, err := json.Marshal(v)
		if err != nil {
			continue
		}
		if k == PropertyTotal {
			_ = json.Unmarshal(raw, &total)
			continue
		}
		var part []string
		if chunks++; chunks > maxChunks || json.Unmarshal(raw, &part) != nil {
			continue
		}
		ids = append(ids, part...)
	}
	if len(r.Properties) == 0 {
		r.Properties = nil
	}
	sort.Strings(ids)
	ids = ids[:min(len(ids), runlog.MaxChecks)]
	if total < len(ids) || total > maxSeen {
		total = len(ids)
	}
	return ids, total
}
