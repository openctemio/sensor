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

	// PropertyNotRun prefixes the properties that carry the checks that got
	// no answer, by host (runlog.NotRun): "run_unanswered_0", ... Present,
	// though empty, when the run could tell.
	PropertyNotRun = "run_unanswered_"
	// PropertyNotRunTotal counts the pairs of check and host, also those not
	// carried.
	PropertyNotRunTotal = "run_unanswered_total"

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
	// notRun is set (perhaps empty) once a run said which checks got no
	// answer.
	told bool
	// untold: another run of the task could not say.
	untold      bool
	notRun      []runlog.NotRun
	notRunTotal int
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

// AddNotRun adds the checks that got no answer, one host each (none: it could
// not be sent), and the count of all of them (at most runlog.MaxNotRun are kept). Call it also with none.
func (s *Set) AddNotRun(list []runlog.NotRun, total int) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.told = true
	s.notRunTotal += max(total, len(list))
	s.notRun = append(s.notRun, list[:min(len(list), runlog.MaxNotRun-len(s.notRun))]...)
}

// Room is how many more entries AddNotRun keeps.
func (s *Set) Room() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return runlog.MaxNotRun - len(s.notRun)
}

// Untold records that one run of the task could not say which checks got no
// answer: when another could, the list is not the whole of it, and its total
// says so.
func (s *Set) Untold() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.untold = true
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
	return append(s.idReports(), s.notRunReports()...)
}

func (s *Set) notRunReports() []*ctis.Report {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.told {
		return nil
	}
	total := s.notRunTotal
	if s.untold {
		total++
	}
	first := ctis.Properties{PropertyNotRunTotal: total}
	out := []*ctis.Report{{Properties: first}}
	for i, list := 0, s.notRun; len(list) > 0; i++ {
		n, size := 0, 0
		for n < len(list) && size < chunkBytes {
			size += len(list[n].Check) + 30
			for _, h := range list[n].Hosts {
				size += len(h) + 3
			}
			n++
		}
		p := first
		if i > 0 {
			p = ctis.Properties{}
			out = append(out, &ctis.Report{Properties: p})
		}
		p[fmt.Sprintf("%s%d", PropertyNotRun, i)] = list[:n]
		list = list[n:]
	}
	return out
}

func (s *Set) idReports() []*ctis.Report {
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

// TakeNotRun removes the checks that got no answer from r's properties and
// returns them, their total and whether r carries that at all. A chunk that
// does not decode is dropped; the total still says that the list is short.
func TakeNotRun(r *ctis.Report) (list []runlog.NotRun, total int, told bool) {
	if r == nil {
		return nil, 0, false
	}
	chunks := 0
	for k, v := range r.Properties {
		if !strings.HasPrefix(k, PropertyNotRun) {
			continue
		}
		delete(r.Properties, k)
		told = true
		raw, err := json.Marshal(v)
		if err != nil {
			total++
			continue
		}
		if k == PropertyNotRunTotal {
			var n int
			if json.Unmarshal(raw, &n) != nil || n < 0 {
				n = 1
			}
			total += n
			continue
		}
		var part []runlog.NotRun
		if chunks++; chunks > maxChunks || json.Unmarshal(raw, &part) != nil {
			total++
			continue
		}
		list = append(list, part...)
	}
	if len(r.Properties) == 0 {
		r.Properties = nil
	}
	return list[:min(len(list), runlog.MaxNotRun)], total, told
}
