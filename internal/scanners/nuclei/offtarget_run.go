package nuclei

// The rule of offtarget.go applied to what a run actually loads.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/sdk-go/pkg/core"
)

// plainTemplateID is nuclei's own form of a template id. Anything else is
// excluded by path: -exclude-id would split it, read it as a file or as a
// pattern.
var plainTemplateID = regexp.MustCompile(`^(?:[a-zA-Z0-9]+[-_])*[a-zA-Z0-9]+$`)

// checked remembers a file's verdict while it does not change: one task
// builds more than one run over the same set.
var checked sync.Map // path -> checkedFile

type checkedFile struct {
	size    int64
	mod     time.Time
	verdict offTargetVerdict
}

func checkedTemplate(path string) offTargetVerdict {
	info, err := os.Stat(path)
	if err != nil {
		return offTargetVerdict{bad: true}
	}
	if v, ok := checked.Load(path); ok {
		if c := v.(checkedFile); c.size == info.Size() && c.mod.Equal(info.ModTime()) {
			return c.verdict
		}
	}
	v := checkTemplateFile(path)
	checked.Store(path, checkedFile{size: info.Size(), mod: info.ModTime(), verdict: v})
	return v
}

// templateFiles are the files nuclei may load from root (a file or a
// directory), and the directories under it that cannot be read. A root that
// does not exist holds nothing.
func templateFiles(root string) (files, unreadable []string) {
	resolved, err := filepath.EvalSymlinks(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []string{root}
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return nil, []string{root}
	}
	if !info.IsDir() {
		return []string{root}, nil
	}
	_ = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, werr error) error {
		// The path as nuclei sees it, through root.
		rel, rerr := filepath.Rel(resolved, p)
		if rerr != nil {
			rel = p
		}
		seen := filepath.Join(root, rel)
		switch {
		case werr != nil:
			unreadable = append(unreadable, seen)
			return fs.SkipDir
		case !d.IsDir():
			switch strings.ToLower(filepath.Ext(p)) {
			case ".yaml", ".yml", ".json":
				files = append(files, seen)
			}
		}
		return nil
	})
	return files, unreadable
}

// withheldTemplates checks everything a run would load from roots: ids are
// the templates that send page values away from the target, paths are what
// has to be excluded by path because it could not be checked (or has no
// usable id).
func withheldTemplates(roots []string) (ids, paths []string) {
	var files []string
	for _, root := range roots {
		f, unreadable := templateFiles(root)
		files = append(files, f...)
		paths = append(paths, unreadable...)
	}
	verdicts := make([]offTargetVerdict, len(files))
	next := make(chan int)
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				verdicts[i] = checkedTemplate(files[i])
			}
		}()
	}
	for i := range files {
		next <- i
	}
	close(next)
	wg.Wait()
	for i, v := range verdicts {
		switch {
		case v.bad, v.off && !plainTemplateID.MatchString(v.id):
			paths = append(paths, files[i])
		case v.off:
			ids = append(ids, v.id)
		}
	}
	slices.Sort(ids)
	slices.Sort(paths)
	return slices.Compact(ids), slices.Compact(paths)
}

// nucleiTemplatesDir is the directory a run without a managed set loads its
// templates from: NUCLEI_TEMPLATES_DIR, else what nuclei's own
// configuration names, else ~/nuclei-templates.
func nucleiTemplatesDir() string {
	if d := os.Getenv("NUCLEI_TEMPLATES_DIR"); d != "" {
		return d
	}
	if cfg, err := os.UserConfigDir(); err == nil {
		if raw, err := os.ReadFile(filepath.Join(cfg, "nuclei", ".templates-config.json")); err == nil { //nolint:gosec // nuclei's own configuration
			var c struct {
				Dir string `json:"nuclei-templates-directory"`
			}
			if json.Unmarshal(raw, &c) == nil && c.Dir != "" {
				return c.Dir
			}
		}
	}
	return GetTemplateDir()
}

// runRoots are the files and directories one run (pass) loads templates
// from, as buildArgsFor passes them.
func (s *Scanner) runRoots(opts *core.ScanOptions, pass runPass) []string {
	custom := ""
	if opts != nil {
		custom = opts.CustomTemplateDir
	}
	if pass == passCustom {
		return []string{custom}
	}
	base := s.TemplateDir
	if base == "" {
		base = nucleiTemplatesDir()
	}
	var roots []string
	for _, t := range slices.Concat(s.Templates, s.Workflows) {
		// nuclei takes a relative -t from its templates directory.
		if _, err := os.Stat(t); err != nil && !filepath.IsAbs(t) {
			t = filepath.Join(base, t)
		}
		roots = append(roots, t)
	}
	if s.TemplateDir != "" || len(roots) == 0 {
		roots = append(roots, base)
	}
	if pass == passBoth && custom != "" {
		roots = append(roots, custom)
	}
	return roots
}

// unexcludable are the characters nuclei's list flags read as something other
// than part of a path.
const unexcludable = ",\"'`*\r\n"

// refuseUnexcludable fails a run that would have to exclude a file by a path
// nuclei cannot be told: the file would load.
func (s *Scanner) refuseUnexcludable(opts *core.ScanOptions) error {
	_, paths := withheldTemplates(s.runRoots(opts, passBoth))
	for _, p := range paths {
		if strings.ContainsAny(p, unexcludable) {
			return fmt.Errorf("template %q must not run and cannot be excluded by its path: rename the file or directory", p)
		}
	}
	return nil
}

// logWithheld says which templates of a run are withheld because they send
// page values away from the target; once per task when s.withheld is set.
func (s *Scanner) logWithheld(opts *core.ScanOptions, pass runPass) {
	say := func() {
		ids, paths := withheldTemplates(s.runRoots(opts, pass))
		if len(ids)+len(paths) == 0 {
			return
		}
		m := fmt.Sprintf("%d templates withheld (web templates contact only the target)", len(ids)+len(paths))
		if len(ids) > 0 {
			m += ": " + strings.Join(ids, ", ")
		}
		if len(paths) > 0 {
			// Not checkable or without a usable id: named by file.
			m += fmt.Sprintf("; files: %q", paths)
		}
		if s.notice == nil {
			fmt.Println("[nuclei] " + m)
			return
		}
		s.notice(m)
	}
	if s.withheld == nil {
		say()
		return
	}
	s.withheld.Do(say)
}

// exclusionArgs are the arguments that keep a run over roots away from every
// template it must not run: -exclude-id with the fixed lists, the scanner's
// own exclusions and what the check of roots found, and -exclude-templates
// for what could not be checked. No setting or extra argument removes them.
func (s *Scanner) exclusionArgs(roots []string) []string {
	ids, paths := withheldTemplates(roots)
	args := []string{"-exclude-id", strings.Join(mergeTags(s.excludedIDs(), ids), ",")}
	if len(paths) > 0 {
		args = append(args, "-exclude-templates", strings.Join(paths, ","))
	}
	return args
}
