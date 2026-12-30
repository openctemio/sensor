package nuclei

// Which templates a run really used (the job's run log). nuclei's results
// name only the templates that matched, and the selection (tags, severity,
// ids) only those it may load: neither says what was sent. Its trace log
// has one line per request with the template behind it, so the sensor reads
// that log as it is written, through a named pipe in the run's own
// directory: nothing is stored, however long the run is, and only the
// template's id and the host are kept (never the URL).
//
// A line also says whether the request got an answer. A template that asked a
// port of a host and got no answer from it says nothing about that host: it is
// reported as such (runlog.NotRun), so the platform keeps what it found
// there before. On a confined task the relay itself answers an http:// request
// that reaches nobody, which the line shows as an answer: the relay is asked
// at the end which ports never answered (noAnswerPorts). A template that could not leave the sensor at all (relay.go)
// is reported without a host, and not as a check that ran.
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
	// answered says, by template, host and port, whether a request was
	// answered.
	answered map[tracedPort]bool
	// lost are the templates with an unanswered request of which the host
	// is not known: it may have been any host of the run.
	lost map[string]bool
	cut  bool // more pairs than maxTracedPairs, or a relay that did not say
	// confined: the run's only way out is the task's relay (relay.go).
	confined bool
	// unsent are the templates with a request the relay does not take.
	unsent map[string]bool

	mu sync.Mutex
	r  *os.File
	// ended: nuclei is gone, so a read that stops is the end.
	ended bool
}

type tracedPair struct{ template, host string }

// tracedPort is a template and a port of a host it asked. plain: with
// http:// requests, which the relay of a confined task may have answered.
type tracedPort struct {
	tracedPair
	port  string
	plain bool
}

// dest is the port as the relay names it.
func (p tracedPort) dest() string { return net.JoinHostPort(p.host, p.port) }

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
	t := &checkTrace{dir: dir, path: filepath.Join(dir, "requests"), done: make(chan struct{}), templates: map[string]bool{}, answered: map[tracedPort]bool{}, lost: map[string]bool{},
		confined: egressenv.Confined(), unsent: map[string]bool{}}
	if t.r, t.w, err = openPipe(t.path); err != nil {
		_ = os.RemoveAll(dir)
		noCheckTrace(ctx)
		return nil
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
			if tpl := traceTemplate(line); tpl != "" && (t.templates[tpl] || len(t.templates) < maxTracedTemplates) {
				t.templates[tpl] = true
				t.note(tpl, line)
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
		l.Type, l.Input, l.Address = traceMember(line, "type"), traceMember(line, "input"), ""
	}
	if t.confined && !relayTakes(l.Type) {
		// It never left, whatever the error says ("port closed" too).
		t.unsent[tpl] = true
		return
	}
	host, port, plain := traceDest(l.Input, l.Address)
	ok := answeredTrace(l.Error)
	if host == "" {
		if !ok {
			t.lost[tpl] = true
		}
		return
	}
	p := tracedPort{tracedPair{tpl, host}, port, plain}
	if _, known := t.answered[p]; !known && len(t.answered) >= maxTracedPairs {
		t.cut = true
		return
	}
	t.answered[p] = t.answered[p] || ok
}

// answeredTrace reports whether a trace line's error leaves the check
// answered: none, or a port that is closed, which is the answer of a check
// of what listens there.
func answeredTrace(e string) bool {
	e = strings.ToLower(e)
	return e == "none" || strings.Contains(e, "port closed") || strings.Contains(e, "connection refused")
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

// traceDest is the target of a trace line: of the input when that is a URL
// (the address may be the resolved one), else of the address or the input
// itself. plain: an http:// URL.
func traceDest(input, address string) (host, port string, plain bool) {
	h := input
	if scheme, rest, ok := strings.Cut(input, "://"); ok {
		h = rest
		switch strings.ToLower(scheme) {
		case "http":
			port, plain = "80", true
		case "https":
			port = "443"
		}
	} else if address != "" {
		h = address
	}
	if i := strings.IndexAny(h, `/?#\"`); i >= 0 {
		h = h[:i]
	}
	h = h[strings.LastIndexByte(h, '@')+1:]
	if host, p, err := net.SplitHostPort(h); err == nil {
		h = host
		if p != "" {
			port = p
		}
	}
	return runlog.Key(strings.Trim(h, "[]")), port, plain
}

// relayAnswered takes back the answers of http:// requests that came from the
// task's relay: those of ports that never answered it. When the relay does not
// say, the list of checks without an answer is short, and says so.
func (t *checkTrace) relayAnswered(ctx context.Context) {
	if !t.confined || !t.plainAnswers() {
		return
	}
	// The run may have ended because ctx did: the relay is still there.
	never, err := egress.AskNoAnswer(context.WithoutCancel(ctx), egressenv.Proxy())
	if err != nil {
		t.cut = true
		return
	}
	t.cut = t.cut || never.Short
	ports := make(map[string]bool, len(never.Ports))
	for _, p := range never.Ports {
		ports[p] = true
	}
	for p, ok := range t.answered {
		if ok && p.plain && ports[p.dest()] {
			t.answered[p] = false
		}
	}
}

func (t *checkTrace) plainAnswers() bool {
	for p, ok := range t.answered {
		if ok && p.plain {
			return true
		}
	}
	return false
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
	// Two templates may share an id: one answer of a port is enough. Every
	// port must have given one: which of them a finding is about is not known
	// here.
	ports, hosts := map[tracedPort]bool{}, map[string]bool{}
	for p, ok := range t.answered {
		if id := ids[p.template]; id != "" {
			p.template = id
			ports[p] = ports[p] || ok
			hosts[p.host] = true
		}
	}
	answered := map[tracedPair]bool{}
	for p, ok := range ports {
		was, known := answered[p.tracedPair]
		answered[p.tracedPair] = ok && (was || !known)
	}
	for tpl := range t.lost {
		for host := range hosts {
			if k := (tracedPair{ids[tpl], host}); k.template != "" && !answered[k] {
				answered[k] = false
			}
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
// context carries (the tool child's), else the job's run log.
func (t *checkTrace) finish(ctx context.Context, ann annotation) {
	if t == nil {
		return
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
	ids := make([]string, 0, len(t.templates))
	byFile := make(map[string]string, len(t.templates))
	for tpl := range t.templates {
		if id := checkID(tpl, ann.roots, tenant); id != "" {
			ids = append(ids, id)
			byFile[tpl] = id
		}
	}
	t.relayAnswered(ctx)
	notRun, notRunTotal := t.notRun(byFile)
	// nuclei joins templates with the same request and names the group, not
	// its members: that tells nobody which checks ran.
	ids = slices.DeleteFunc(ids, clusterIDRE.MatchString)
	ids = slices.DeleteFunc(ids, func(id string) bool {
		return slices.ContainsFunc(notRun, func(n runlog.NotRun) bool { return n.Check == id && len(n.Hosts) == 0 })
	})
	if set, _ := ctx.Value(checkSetKey{}).(*runchecks.Set); set != nil {
		set.Add(ids...)
		set.AddNotRun(notRun, notRunTotal)
		return
	}
	rec := runlog.FromContext(ctx)
	rec.AddChecks(ids...)
	rec.AddChecksNotRun(notRun, notRunTotal)
}

// checkID is the id of the template a trace line names: read from its file
// when that file is inside the run's template directories, else the file's
// name (the public templates are named after their id).
func checkID(tpl string, roots []string, tenant map[string]bool) string {
	id := tpl
	if strings.ContainsAny(tpl, `/\`) || strings.HasSuffix(tpl, ".yaml") {
		if id = templateFileID(tpl, roots); id == "" {
			id = strings.TrimSuffix(filepath.Base(tpl), filepath.Ext(tpl))
		}
	}
	if tenant[id] {
		return core.TenantRuleID(id)
	}
	return id
}

func templateFileID(path string, roots []string) string {
	real, ok := insideRoots(path, roots)
	if !ok {
		return ""
	}
	fi, err := os.Lstat(real)
	if err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	f, err := os.Open(real) //nolint:gosec // a regular file inside the run's own template directories
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	head, err := io.ReadAll(io.LimitReader(f, templateIDBytes))
	if err != nil {
		return ""
	}
	if m := templateIDRE.FindSubmatch(head); m != nil {
		return string(m[1])
	}
	return ""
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
