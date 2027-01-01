package nuclei

// Which templates a run really used (the job's run log). nuclei's results
// name only the templates that matched, and the selection (tags, severity,
// ids) only those it may load: neither says what was sent. Its trace log
// has one line per request with the template behind it, so the sensor reads
// that log as it is written, through a named pipe in the run's own
// directory: nothing is stored, however long the run is, and only the
// template's id and the host are kept (never the URL).
//
// A line also says whether the request got an answer. A template says something
// about a host only when every request it sent there was answered: which of
// them a finding is about is not known here. Any other is reported as such
// (runlog.NotRun), so the platform keeps what it found there before. On a
// confined task the relay itself answers a request it does not deliver, which
// the line shows as an answer: the relay is asked at the end which ones those
// were (relay_answer.go). A template that could not leave the sensor at all
// (relay.go) is reported without a host, and not as a check that ran.
//
// The pipe must be read for as long as nuclei runs. nuclei opens its trace
// file read-write, so it is a reader of the pipe itself: closing the
// sensor's end would not fail its writes, they would wait for ever once the
// pipe is full, and the scan with them. A reader that stops is therefore
// replaced (drain), never just closed.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/sdk-go/pkg/adapt"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/runlog"
	"github.com/openctemio/sdk-go/pkg/sensorkit/egress"
	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
	"github.com/openctemio/sensor/internal/egressenv"
	"github.com/openctemio/sensor/internal/runchecks"
)

const (
	// traceLineBytes is the longest trace line read whole; the rest of a
	// longer one is skipped (the template comes first in a line).
	traceLineBytes = 64 << 10
	// traceDrain bounds the wait for the last lines after nuclei ended.
	traceDrain = 5 * time.Second
	// traceRetry is the pause before a stopped read is taken up again.
	traceRetry = 10 * time.Millisecond
	// templateIDBytes is how much of a template file is read for its id
	// (the first key of a template).
	templateIDBytes = 8 << 10
	// maxTracedTemplates bounds the templates remembered of one run.
	maxTracedTemplates = 50_000
	// maxTracedRequests bounds the addresses remembered of one run, by
	// template; past it an undelivered request counts for its whole host.
	maxTracedRequests = 1_000_000
	// maxTracedPairs bounds the pairs of template and host remembered of one
	// run; past it the run does not say which got no answer.
	maxTracedPairs = 500_000
)

var templateIDRE = regexp.MustCompile(`(?m)^id:[ \t]*["']?([0-9A-Za-z][0-9A-Za-z._-]*)`)

// clusterIDRE is the id nuclei gives a group of templates it joined.
var clusterIDRE = regexp.MustCompile(`^cluster-[0-9a-f]{32,}$`)

type checkSetKey struct{}

// withCheckSet makes ctx's runs collect the checks they ran in s.
func withCheckSet(ctx context.Context, s *runchecks.Set) context.Context {
	return context.WithValue(ctx, checkSetKey{}, s)
}

// checkTrace reads one run's trace log.
type checkTrace struct {
	dir, path string
	w         *os.File
	done      chan struct{}
	templates map[string]bool
	// answered says, by template and host, whether every request was answered.
	answered map[tracedPair]bool
	// sent are the requests that may have been answered by the relay.
	sent sentRequests
	// lost are the templates with a request of which the host is not known:
	// it may have been any host of the run.
	lost map[string]bool
	cut  bool // something of the run is not known: the list is short
	// confined: the run's only way out is the task's relay (relay.go).
	confined bool
	// roots are the template directories of the run.
	roots []string
	// before is what the relay listed when the run started: a task may have
	// several runs. beforeErr: it did not say.
	before    egress.NoAnswer
	beforeErr error
	// unsent are the templates with a request the relay does not take.
	unsent map[string]bool

	mu sync.Mutex
	r  *os.File
	// ended: nuclei is gone, so a read that stops is the end.
	ended bool
}

type tracedPair struct{ template, host string }

// startCheckTrace opens the pipe nuclei writes its trace log to (nil when
// nobody asks for the checks, or this is not Linux: the run goes on without
// them).
func startCheckTrace(ctx context.Context) *checkTrace {
	if set, _ := ctx.Value(checkSetKey{}).(*runchecks.Set); set == nil && runlog.FromContext(ctx) == nil {
		return nil
	}
	dir, err := executor.NewTaskDir("nuclei-checks") // 0700
	if err != nil {
		noCheckTrace(ctx)
		return nil
	}
	t := &checkTrace{dir: dir, path: filepath.Join(dir, "requests"), done: make(chan struct{}), templates: map[string]bool{}, answered: map[tracedPair]bool{}, lost: map[string]bool{},
		confined: egressenv.Confined(), unsent: map[string]bool{}}
	if t.r, t.w, err = openPipe(t.path); err != nil {
		_ = os.RemoveAll(dir)
		noCheckTrace(ctx)
		return nil
	}
	if t.confined {
		t.before, t.beforeErr = egress.AskNoAnswer(ctx, egressenv.Proxy())
	}
	go t.drain()
	return t
}

// noCheckTrace says that a run of the task cannot tell which checks got an
// answer.
func noCheckTrace(ctx context.Context) {
	if set, _ := ctx.Value(checkSetKey{}).(*runchecks.Set); set != nil {
		set.Untold()
	}
}

// shortList says that the list of checks without an answer is not the whole.
func shortList(ctx context.Context) {
	if set, _ := ctx.Value(checkSetKey{}).(*runchecks.Set); set != nil {
		set.AddNotRun(nil, 1)
		return
	}
	runlog.FromContext(ctx).AddChecksNotRun(nil, 1)
}

// drain reads the pipe until nuclei has ended. A read that stops before
// that is taken up again, on a fresh read end when one opens.
func (t *checkTrace) drain() {
	defer close(t.done)
	for {
		t.mu.Lock()
		r := t.r
		t.mu.Unlock()
		t.read(r)
		if !t.reopen() {
			return
		}
		time.Sleep(traceRetry)
	}
}

// reopen replaces the read end after a read stopped; false when nuclei has
// ended and nothing is left to read. The new end is opened before the old
// one is closed; when none opens, the old one is tried again.
func (t *checkTrace) reopen() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ended {
		return false
	}
	if r, err := openReadEnd(t.path); err == nil {
		_ = t.r.Close()
		t.r = r
	}
	return true
}

// read collects the template of every line until the last writer is gone or
// a read fails.
func (t *checkTrace) read(r io.Reader) {
	br := bufio.NewReaderSize(r, traceLineBytes)
	for {
		line, err := br.ReadSlice('\n')
		if len(line) > 0 {
			switch tpl := traceTemplate(line); {
			case tpl != "" && (t.templates[tpl] || len(t.templates) < maxTracedTemplates):
				t.templates[tpl] = true
				t.note(tpl, line)
			case len(bytes.TrimSpace(line)) > 0:
				t.cut = true // whose request it was is not known
			}
		}
		// The rest of an overlong line: skipped, and always read, so nuclei
		// never waits for the pipe.
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = br.ReadSlice('\n')
		}
		if err != nil {
			return
		}
	}
}

// note records whether the request of one trace line was answered. A line
// that cannot be read whole (it was cut) counts as not answered.
func (t *checkTrace) note(tpl string, line []byte) {
	var l struct{ Type, Input, Address, Error string }
	l.Error = "unreadable"
	if json.Unmarshal(line, &l) != nil {
		l.Type, l.Input, l.Address, l.Error = traceMember(line, "type"), traceMember(line, "input"), "", "unreadable"
	}
	web := relayTakes(l.Type)
	if t.confined && !web {
		// It never left, whatever the error says ("port closed" too).
		t.unsent[tpl] = true
		return
	}
	host, ok := traceHost(l.Input, l.Address), answeredTrace(l.Error, web)
	if host == "" {
		t.lost[tpl] = true
		return
	}
	if t.confined {
		// The relay's page is compared by address: without one it is not
		// known who answered.
		if a, isURL := t.before.Key.AddressOf(l.Input); isURL {
			t.sent.add(tpl, a, strings.HasPrefix(strings.ToLower(l.Input), "http://"), ok)
		} else {
			ok = false
		}
	}
	p := tracedPair{tpl, host}
	was, known := t.answered[p]
	if !known && len(t.answered) >= maxTracedPairs {
		t.cut = true
		return
	}
	t.answered[p] = ok && (was || !known)
}

// answeredTrace reports whether a trace line's error leaves the request
// answered: none. A closed port is an answer to a check of what listens there,
// not to a web check.
func answeredTrace(e string, web bool) bool {
	e = strings.ToLower(e)
	return e == "none" || !web && (strings.Contains(e, "port closed") || strings.Contains(e, "connection refused"))
}

// traceMember is the start of a text member of a line that was cut.
func traceMember(line []byte, name string) string {
	_, rest, ok := bytes.Cut(line, []byte(`"`+name+`":"`))
	if !ok {
		return ""
	}
	if name == "type" {
		rest, _, _ = bytes.Cut(rest, []byte(`"`))
	}
	return string(rest[:min(len(rest), 512)])
}

// traceHost is the target host of a trace line: of the input when that is a
// URL (the address may be the resolved one), else of the address or the
// input itself.
func traceHost(input, address string) string {
	h := input
	if _, rest, ok := strings.Cut(input, "://"); ok {
		h = rest
	} else if address != "" {
		h = address
	}
	if i := strings.IndexAny(h, `/?#\"`); i >= 0 {
		h = h[:i]
	}
	h = h[strings.LastIndexByte(h, '@')+1:]
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return runlog.Key(strings.Trim(h, "[]"))
}

// notRun are the checks that got no answer, by host, and those that could not
// be sent (without a host), under the names of ids (template file to check
// id); total counts also what is not known.
func (t *checkTrace) notRun(ids map[string]string) (list []runlog.NotRun, total int) {
	unsent := map[string]bool{}
	for tpl := range t.unsent {
		if id := ids[tpl]; id != "" && !unsent[id] {
			unsent[id] = true
			list = append(list, runlog.NotRun{Check: id})
		}
	}
	// Two templates may share an id: both must have been answered.
	answered, hosts := map[tracedPair]bool{}, map[string]bool{}
	for p, ok := range t.answered {
		if id := ids[p.template]; id != "" {
			k := tracedPair{id, p.host}
			was, known := answered[k]
			answered[k] = ok && (was || !known)
			hosts[p.host] = true
		}
	}
	for tpl := range t.lost {
		id := ids[tpl]
		for host := range hosts {
			answered[tracedPair{id, host}] = id == ""
		}
		if len(hosts) == 0 {
			t.cut = true
		}
	}
	for k, ok := range answered {
		if !ok && !unsent[k.template] {
			list = append(list, runlog.NotRun{Check: k.template, Hosts: []string{k.host}})
		}
	}
	total = len(list)
	if t.cut {
		total++
	}
	return list, total
}

// traceTemplate is a trace line's template: its file, or its id for the
// protocols nuclei logs that way. A line cut short still yields it: the
// template is the line's first member.
func traceTemplate(line []byte) string {
	dec := json.NewDecoder(bytes.NewReader(line))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return ""
	}
	if tok, err := dec.Token(); err != nil || tok != "template" {
		return ""
	}
	var tpl string
	if dec.Decode(&tpl) != nil {
		return ""
	}
	return tpl
}

// finish waits for the last lines and records the checks: into the set the
// context carries (the tool child's), else the job's run log. It returns the
// hosts with too many unanswered checks to list, as coverage gaps.
func (t *checkTrace) finish(ctx context.Context, ann annotation) []adapt.Gap {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	t.ended = true
	_ = t.w.Close()
	_ = t.r.SetReadDeadline(time.Now().Add(traceDrain))
	t.mu.Unlock()
	<-t.done
	_ = t.r.Close()
	_ = os.RemoveAll(t.dir)

	tenant := tenantTemplateIDs(ann.tenantDir)
	for _, id := range ann.sensor {
		delete(tenant, id)
	}
	ids := make([]string, 0, len(t.templates))
	byFile := make(map[string]string, len(t.templates))
	unnamed := map[string]bool{}
	for tpl := range t.templates {
		id, known := checkID(tpl, ann.roots, tenant)
		if id != "" {
			ids = append(ids, id)
			byFile[tpl] = id
		}
		if id == "" || !known {
			unnamed[tpl] = true
		}
	}
	t.roots = ann.roots
	gaps := t.relayAnswered(ctx)
	t.cut = t.cut || t.anyWithoutAnswer(unnamed)
	notRun, notRunTotal := t.notRun(byFile)
	// nuclei joins templates with the same request and names the group, not
	// its members: that tells nobody which checks ran.
	ids = slices.DeleteFunc(ids, clusterIDRE.MatchString)
	ids = slices.DeleteFunc(ids, func(id string) bool {
		return slices.ContainsFunc(notRun, func(n runlog.NotRun) bool { return n.Check == id && len(n.Hosts) == 0 })
	})
	set, _ := ctx.Value(checkSetKey{}).(*runchecks.Set)
	room := runlog.MaxNotRun
	if set != nil {
		room = set.Room()
	}
	kept, gaps := fitNotRun(notRun, room, gaps)
	notRunTotal -= len(notRun) - len(kept)
	if set != nil {
		set.Add(ids...)
		set.AddNotRun(kept, notRunTotal)
		return gaps
	}
	rec := runlog.FromContext(ctx)
	rec.AddChecks(ids...)
	rec.AddChecksNotRun(kept, notRunTotal)
	return gaps
}

// anyWithoutAnswer reports whether a check of templates got no answer from a
// host or could not be sent. Their findings carry an id that is not known here,
// so the list cannot name them.
func (t *checkTrace) anyWithoutAnswer(templates map[string]bool) bool {
	for tpl := range templates {
		if t.unsent[tpl] || t.lost[tpl] {
			return true
		}
	}
	for p, ok := range t.answered {
		if !ok && templates[p.template] {
			return true
		}
	}
	return false
}

// checkID is the id of the template a trace line names: read from its file
// when that file is inside the run's template directories, else the file's
// name (the public templates are named after their id), which is a guess:
// known is false.
func checkID(tpl string, roots []string, tenant map[string]bool) (id string, known bool) {
	id, known = tpl, true
	if strings.ContainsAny(tpl, `/\`) || strings.HasSuffix(tpl, ".yaml") {
		if id = templateFileID(tpl, roots); id == "" {
			known = false
			id = strings.TrimSuffix(filepath.Base(tpl), filepath.Ext(tpl))
		}
	}
	if tenant[id] {
		return core.TenantRuleID(id), known
	}
	return publicCheckID(id), known
}

func templateFileID(path string, roots []string) string {
	if m := templateIDRE.FindSubmatch(templateText(path, roots, templateIDBytes)); m != nil {
		return string(m[1])
	}
	return ""
}

// templateText is the start of a template inside the run's template directories.
func templateText(path string, roots []string, limit int64) []byte {
	real, ok := insideRoots(path, roots)
	if !ok {
		return nil
	}
	fi, err := os.Lstat(real)
	if err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(real) //nolint:gosec // a regular file inside the run's own template directories
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	head, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil
	}
	return head
}

// tenantTemplateIDs are the ids of the organization's templates in dir.
func tenantTemplateIDs(dir string) map[string]bool {
	if dir == "" {
		return nil
	}
	out := map[string]bool{}
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if id := templateFileID(p, []string{dir}); id != "" {
				out[id] = true
			}
		}
		return nil
	})
	return out
}
