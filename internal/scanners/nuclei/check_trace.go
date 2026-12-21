package nuclei

// Which templates a run really used (the job's run log). nuclei's results
// name only the templates that matched, and the selection (tags, severity,
// ids) only those it may load: neither says what was sent. Its trace log
// has one line per request with the template behind it, so the sensor reads
// that log as it is written, through a named pipe in the run's own
// directory: nothing is stored, however long the run is, and only the
// template's id is kept (never the URL).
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
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/runlog"
	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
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
)

var templateIDRE = regexp.MustCompile(`(?m)^id:[ \t]*["']?([0-9A-Za-z][0-9A-Za-z._-]*)`)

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

	mu sync.Mutex
	r  *os.File
	// ended: nuclei is gone, so a read that stops is the end.
	ended bool
}

// startCheckTrace opens the pipe nuclei writes its trace log to (nil when
// nobody asks for the checks, or this is not Linux: the run goes on without
// them).
func startCheckTrace(ctx context.Context) *checkTrace {
	if set, _ := ctx.Value(checkSetKey{}).(*runchecks.Set); set == nil && runlog.FromContext(ctx) == nil {
		return nil
	}
	dir, err := executor.NewTaskDir("nuclei-checks") // 0700
	if err != nil {
		return nil
	}
	t := &checkTrace{dir: dir, path: filepath.Join(dir, "requests"), done: make(chan struct{}), templates: map[string]bool{}}
	if t.r, t.w, err = openPipe(t.path); err != nil {
		_ = os.RemoveAll(dir)
		return nil
	}
	go t.drain()
	return t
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
	for tpl := range t.templates {
		if id := checkID(tpl, ann.roots, tenant); id != "" {
			ids = append(ids, id)
		}
	}
	if set, _ := ctx.Value(checkSetKey{}).(*runchecks.Set); set != nil {
		set.Add(ids...)
		return
	}
	runlog.FromContext(ctx).AddChecks(ids...)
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
