package nuclei

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
	"github.com/openctemio/sensor/internal/jobfiles"
	"github.com/openctemio/sensor/internal/tlscheck"
	"github.com/openctemio/sensor/internal/toolrun"
)

const (
	// DefaultBinary is the default nuclei binary name.
	DefaultBinary = "nuclei"

	// DefaultTimeout is the process bound of one nuclei run: the tool
	// manifest's resources.timeout (tool.yaml). A run is bounded first by
	// the job (its budget and overrun, set by the platform); a fixed hour
	// here used to cut a long list run long before the job's own budget.
	DefaultTimeout = 24 * time.Hour

	// DefaultRateLimit is the default rate limit (requests per second).
	DefaultRateLimit = 150

	// DefaultConcurrency is the default concurrency level.
	DefaultConcurrency = 25

	// DefaultBulkSize is the default number of hosts scanned in parallel per
	// template (nuclei's own default).
	DefaultBulkSize = 25
)

// Scanner implements the Scanner interface for Nuclei.
type Scanner struct {
	// webScoped: the run keeps to the job's web scope (set in the tool
	// child from the task; see webscope.go).
	webScoped bool

	// Configuration
	Binary  string        // Path to nuclei binary (default: "nuclei")
	Timeout time.Duration // Scan timeout (default: 60 minutes)
	Verbose bool          // Enable verbose output

	// Scan options
	Mode        ScanMode // target, list
	TargetFile  string   // File containing list of targets
	Templates   []string // Specific templates to use
	TemplateDir string   // Directory containing templates
	Workflows   []string // Specific workflows to use
	Tags        []string // Filter templates by tags
	ExcludeTags []string // Exclude templates by tags
	Severity    []string // Filter by severity
	Author      []string // Filter by template author
	ExcludeIDs  []string // Template IDs to exclude
	// BuiltinIDs are the sensor's own compiled-in checks this scan runs and
	// nothing else (settings template_ids, builtin.go): the run loads the
	// run-signed copies of exactly these, selected with -id.
	BuiltinIDs []string

	// Rate limiting
	RateLimit           int // Requests per second
	BulkSize            int // Bulk size for parallel processing
	Concurrency         int // Number of concurrent templates
	HeadlessBulkSize    int // Headless bulk size
	HeadlessConcurrency int // Headless concurrency

	// Ceilings set by the sensor's operator (SENSOR_NUCLEI_MAX_*, see
	// LimitsFromEnv); 0 means the Default* value. Every scan runs at or
	// below them: a scan's RateLimit / BulkSize / Concurrency
	// (core.ScanOptions) can lower the scanner's values, never raise them
	// past a ceiling, and the flags are always passed, so nuclei's own
	// defaults never apply unchecked.
	Limits Limits

	// Output options
	OutputFile     string // Output file path (empty = stdout)
	MarkdownExport string // Export results as markdown
	SarifExport    string // Export results as SARIF

	// Out-of-band callbacks (interactsh, oob.go). Off by default: a scan
	// runs with -ni, so no target is made to call out and no scan data
	// leaves through a public interaction server. A scan uses them only
	// when its job asks (core.ScanOptions.AllowInteractsh) and the operator
	// configured OOB, its own server; never a public default, and never
	// when NoInteractsh is set. Templates that need a callback (tag "oast")
	// are skipped while they are off.
	OOB          OOBConfig
	NoInteractsh bool // Force interactsh off, whatever the job asks

	// Network options
	Proxy           string   // HTTP/SOCKS proxy
	Headers         []string // Custom headers
	FollowRedirects bool     // Follow redirects
	MaxRedirects    int      // Maximum redirects
	DisableCookie   bool     // Disable cookie reuse
	Timeout404      int      // Timeout for 404 detection

	// Headless options
	Headless    bool // Enable headless browser
	PageTimeout int  // Page load timeout
	ShowBrowser bool // Show browser (debug)

	// Misc options
	SystemResolvers     bool // Use system DNS resolvers
	Retries             int  // Number of retries
	LeaveDefaultPorts   bool // Leave default ports in URLs
	StopAtFirstMatch    bool // Stop at first match per host
	NoColor             bool // Disable colored output
	Silent              bool // Silent mode
	AutoUpdateTemplates bool // Update templates before scan

	// DisableUpdateCheck passes -disable-update-check: nuclei neither checks
	// for nor installs template (or engine) updates while it scans. Set it
	// when the templates are managed outside nuclei (TemplateDir), so a scan
	// uses exactly that template set and never downloads another.
	DisableUpdateCheck bool
	// TemplatesVersion is the release of the template set in TemplateDir
	// (the managed content's version). With TemplateDir and
	// DisableUpdateCheck set, each run gets a private nuclei configuration
	// naming that directory and release, with the release's .nuclei-ignore
	// (see NewConfigHome).
	TemplatesVersion string
	// DisableUnsignedTemplates passes -disable-unsigned-templates: nuclei
	// skips every template whose signature is missing or does not match
	// (the official templates are signed by ProjectDiscovery). On by
	// default. The platform's custom templates (ScanOptions.
	// CustomTemplateDir) are not signed by ProjectDiscovery: the SDK
	// verified the platform's own signature on each before writing them, and
	// they run in a separate nuclei run (see Scan), so this check stays on
	// for the sensor's own template set even in a scan with custom
	// templates.
	DisableUnsignedTemplates bool

	// Set from a scan's resolved settings (settings.go): the per-request
	// timeout (-timeout, 0: nuclei's own), the scan strategy (-ss, "":
	// nuclei's own), the host error budget (-mhe, 0: the bounds table's)
	// and whether retries, rate, concurrency and bulk size came from the
	// settings (which already hold the job's decision and every layer's
	// narrowing, so the command's raw limits no longer apply).
	RequestTimeout int
	ScanStrategy   string
	MaxHostErrors  int
	// The response size bounds in KiB (-response-size-read and
	// -response-size-save; 0: nuclei's own, 10 MiB and 1 MiB). The saved
	// size never exceeds the read size.
	ResponseReadKB     int
	ResponseSaveKB     int
	retriesSet         bool
	limitsFromSettings bool
	// chosen says which pacing flags a person chose; the others follow the
	// pacing level (pacing.go). jobHosts is the run's distinct host count.
	chosen   chosenLimits
	jobHosts int
	// budget is the scan's host budget and whether the task's forwarder
	// enforces it per host (pacing.go).
	budget runBudget
	// notice takes what a run has to say about itself (nil: printed);
	// withheld lets a task that starts nuclei several times say once which
	// templates it withheld.
	notice   func(string)
	withheld *sync.Once

	// Internal
	version string
}

// NewScanner creates a new Nuclei scanner with default settings.
func NewScanner() *Scanner {
	return &Scanner{
		Binary:      DefaultBinary,
		Timeout:     DefaultTimeout,
		Mode:        ScanModeTarget,
		RateLimit:   DefaultRateLimit,
		Concurrency: DefaultConcurrency,
		BulkSize:    DefaultBulkSize,
		// Every severity, info included: an info match (technology,
		// exposed panel, TLS or header posture) is context the platform
		// routes to the asset's exposures, not a finding; a scan without it
		// reports nothing for a well-kept host. A scan narrows it with the
		// severity setting.
		Severity: []string{"critical", "high", "medium", "low", "info"},
		Retries:  1,
		// Only signed templates from the sensor's own set run.
		DisableUnsignedTemplates: true,
		// No update checks or template downloads at scan time: a scan runs
		// the template set the image baked or the sensor's managed content
		// verified and installed, never one nuclei fetched by itself.
		DisableUpdateCheck: true,
	}
}

// NewDAST creates a scanner configured for DAST scanning with safe defaults.
func NewDAST() *Scanner {
	s := NewScanner()
	// No default-login: it is an intrusive tag (T1ExcludedTags).
	s.Tags = []string{"cve", "oast", "exposure", "misconfig", "takeover", "file"}
	s.ExcludeTags = []string{"dos", "fuzz"}
	return s
}

// NewVulnScanner creates a scanner focused on CVE/vulnerability detection.
func NewVulnScanner() *Scanner {
	s := NewScanner()
	s.Tags = []string{"cve"}
	s.Severity = []string{"critical", "high", "medium"}
	return s
}

// NewMisconfigScanner creates a scanner focused on misconfiguration detection.
func NewMisconfigScanner() *Scanner {
	s := NewScanner()
	s.Tags = []string{"misconfig", "exposure", "config"}
	return s
}

// NewTakeoverScanner creates a scanner focused on subdomain takeover detection.
func NewTakeoverScanner() *Scanner {
	s := NewScanner()
	s.Tags = []string{"takeover"}
	return s
}

// Name returns the scanner name.
func (s *Scanner) Name() string {
	return "nuclei"
}

// Type returns the scanner type.
func (s *Scanner) Type() core.ScannerType {
	return "dast" // DAST scanner type
}

// Version returns the scanner version.
func (s *Scanner) Version() string {
	return s.version
}

// Capabilities returns the scanner capabilities.
func (s *Scanner) Capabilities() []string {
	caps := []string{"dast", "vulnerability_scanning"}

	for _, tag := range s.Tags {
		switch tag {
		case "cve":
			caps = append(caps, "cve_detection")
		case "misconfig", "config":
			caps = append(caps, "misconfiguration")
		case "takeover":
			caps = append(caps, "subdomain_takeover")
		case "exposure":
			caps = append(caps, "exposure_detection")
		case "oast":
			caps = append(caps, "oob_testing")
		}
	}

	return caps
}

// IsInstalled checks if Nuclei is installed.
func (s *Scanner) IsInstalled(ctx context.Context) (bool, string, error) {
	binary := s.Binary
	if binary == "" {
		binary = DefaultBinary
	}

	installed, version, err := core.VersionOutput(ctx, binary, "-version")
	if err != nil {
		return false, "", err
	}

	if installed {
		s.version = parseVersion(version)
	}

	return installed, s.version, nil
}

// parseVersion extracts the engine version from `nuclei -version` output.
// nuclei prints a colored banner to stderr, e.g.
//
//	[INF] Nuclei Engine Version: v3.11.1
//	[INF] Nuclei Config Directory: /home/openctem/.config/nuclei
//
// (VersionOutput has already removed the colors).
func parseVersion(output string) string {
	if v := core.VersionAfterLabel(output, "Engine Version:"); v != "" {
		return v
	}
	// Older releases: "Current Version: v2.9.x".
	if v := core.VersionAfterLabel(output, "Version:"); v != "" {
		return v
	}
	return strings.TrimSpace(output)
}

// SetVerbose enables/disables verbose output.
func (s *Scanner) SetVerbose(v bool) {
	s.Verbose = v
}

// Scan implements core.Scanner interface - returns raw JSON Lines output.
func (s *Scanner) Scan(ctx context.Context, target string, opts *core.ScanOptions) (*core.ScanResult, error) {
	ctx, opts, jobErr := toolrun.ApplyJob(ctx, ToolManifest, settingsSchema, opts)
	if jobErr != nil {
		return nil, jobErr
	}
	if err := checkWebScope(opts); err != nil {
		return nil, err
	}
	if opts != nil {
		if err := validateRun(opts); err != nil {
			return nil, err
		}
	}
	sc, err := s.forScan(opts)
	if err != nil {
		return nil, err
	}
	plan := sc.planOOB(opts, webScopeEnforced())
	opts = withOOB(opts, plan)
	if toolrun.OutOfProcess() {
		res, err := sc.outOfProcess(ctx, []string{target}, opts, plan)
		finishOOB(res, plan)
		return res, err
	}
	res, err := sc.execute(ctx, target, "", opts, target)
	recordUnresponsive(ctx, []string{target}, res)
	finishOOB(res, plan)
	return res, err
}

// forScan is the scanner configured with a scan's settings (a copy; the
// scanner itself is not modified).
func (s *Scanner) forScan(opts *core.ScanOptions) (*Scanner, error) {
	if opts == nil {
		return s, nil
	}
	c, err := s.withSettings(opts.Settings)
	if err != nil {
		return nil, err
	}
	return c.withChosen(opts), nil
}

// MaxListTargets bounds how many targets one ScanTargets run takes (the
// platform's per-run limit).
const MaxListTargets = 10000

var _ core.MultiTargetScanner = (*Scanner)(nil)

// ScanTargets scans every target in one nuclei run: the list is written to a
// 0600 temporary file passed with -l and removed afterwards. Targets must
// already be validated by the caller (the command executor runs each through
// its scan-target policy); this rejects entries that would break the one-
// target-per-line file format (newlines, control characters) and bounds the
// count. It does not change the scanner's Mode or TargetFile, so it is safe
// to call concurrently.
func (s *Scanner) ScanTargets(ctx context.Context, targets []string, opts *core.ScanOptions) (*core.ScanResult, error) {
	ctx, opts, jobErr := toolrun.ApplyJob(ctx, ToolManifest, settingsSchema, opts)
	if jobErr != nil {
		return nil, jobErr
	}
	if err := checkWebScope(opts); err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("no scan targets")
	}
	sc, err := s.forScan(opts)
	if err != nil {
		return nil, err
	}
	if len(targets) > MaxListTargets {
		return nil, fmt.Errorf("too many scan targets: %d (max %d)", len(targets), MaxListTargets)
	}
	for _, t := range targets {
		if strings.TrimSpace(t) == "" {
			return nil, fmt.Errorf("empty scan target in list")
		}
		if strings.HasPrefix(t, "-") {
			return nil, fmt.Errorf("scan target %q looks like a command-line flag", t)
		}
		for _, r := range t {
			if r == '\n' || r == '\r' || unicode.IsControl(r) {
				return nil, fmt.Errorf("scan target %q contains a newline or control character", t)
			}
		}
	}

	if opts != nil {
		if err := validateRun(opts); err != nil {
			return nil, err
		}
	}
	plan := sc.planOOB(opts, webScopeEnforced())
	opts = withOOB(opts, plan)
	if toolrun.OutOfProcess() {
		res, err := sc.outOfProcess(ctx, targets, opts, plan)
		finishOOB(res, plan)
		return res, err
	}
	res, err := sc.scanTargetsDirect(ctx, targets, opts)
	if res != nil && res.TargetRate == nil && !toolrun.InChild() {
		// In the sensor's own process no tool host states the budget: the
		// result carries it, with what it lowered, and that only nuclei's
		// flags enforced it.
		cp := sc.forTargets(targets)
		clamps := cp.BudgetClamps(opts)
		toolrun.LogClamps(ToolManifest.Name, clamps)
		res.WithTargetRate(toolrun.InProcessRate(cp.hostBudget(), clamps))
	}
	recordUnresponsive(ctx, targets, res)
	finishOOB(res, plan)
	return res, err
}

// scanTargetsDirect runs nuclei on the (validated) target list as this
// process's child.
func (s *Scanner) scanTargetsDirect(ctx context.Context, targets []string, opts *core.ScanOptions) (*core.ScanResult, error) {
	sc := s.forTargets(targets)
	// The job's targets are its own: the list goes into a private job
	// directory that only this job's nuclei run is granted.
	ctx, listFile, cleanupList, err := jobfiles.File(ctx, "nuclei-targets", "targets.txt", []byte(strings.Join(targets, "\n")+"\n"))
	if err != nil {
		return nil, fmt.Errorf("write target list: %w", err)
	}
	defer cleanupList()

	if opts != nil {
		if err := validateRun(opts); err != nil {
			return nil, err
		}
	}
	return sc.execute(ctx, "", listFile, opts, fmt.Sprintf("%d targets", len(targets)))
}

// runPass is which templates one nuclei run loads.
type runPass int

const (
	// passOwn runs the sensor's own template set (Templates, TemplateDir,
	// Workflows, or nuclei's default directory), with signatures enforced.
	passOwn runPass = iota
	// passCustom runs only the platform's custom templates
	// (ScanOptions.CustomTemplateDir), signed by the platform and verified
	// by the SDK, with every protocol that runs code or reads local files
	// excluded.
	passCustom
	// passBoth runs the sensor's own set and the custom templates in one
	// run (rule sources "both"), signatures enforced for both: the custom
	// templates are the run's signed copies (run_signer.go).
	passBoth
)

// CustomExcludedTypes are the nuclei template types a custom template may
// never use, passed as -exclude-type on the custom-template run: the code
// protocol and javascript run code on the sensor, file reads the sensor's
// disk, headless drives a browser. The platform refuses them at upload and
// CheckCustomTemplates refuses them before the run; this is nuclei's own
// filter on top. (flow is not a template type nuclei can exclude, so only
// CheckCustomTemplates and the platform refuse it.)
var CustomExcludedTypes = []string{"code", "file", "headless", "javascript"}

// execute runs nuclei for target (or the list file) with the job's rule
// sources (api RFC-118):
//   - no custom templates: the sensor's own set;
//   - tenant: the custom templates alone, with every type that runs code,
//     reads files or drives a browser excluded;
//   - both: one run of the sensor's own set and the custom templates
//     (executeBoth), or the custom run alone when the sensor has no own set.
//
// Custom templates are checked on the sensor first (CheckCustomTemplates).
func (s *Scanner) execute(ctx context.Context, target, listFile string, opts *core.ScanOptions, label string) (*core.ScanResult, error) {
	customDir := ""
	rs := core.RuleSourcesBoth
	if opts != nil {
		customDir = opts.CustomTemplateDir
		if opts.RuleSources != "" {
			rs = opts.RuleSources
		}
	}
	switch {
	case customDir != "" && !rs.Tenant():
		return nil, errors.New("the scan runs only platform rules but carries custom templates")
	case customDir == "" && !rs.Platform():
		return nil, errors.New("the scan runs only the organization's templates but carries none")
	}
	if customDir != "" {
		if err := CheckCustomTemplates(customDir); err != nil {
			return nil, err
		}
	}
	// Updated before the arguments are built, never inside a run: the run
	// must load the set that was checked (offtarget.go).
	if s.AutoUpdateTemplates {
		if err := s.UpdateTemplates(ctx); err != nil && s.Verbose {
			fmt.Printf("[nuclei] Warning: template update failed: %v\n", err)
		}
	}
	if err := s.refuseUnexcludable(opts); err != nil {
		return nil, err
	}
	if len(s.BuiltinIDs) == 0 {
		pass := passBoth
		if customDir != "" && (rs == core.RuleSourcesTenant || !s.hasOwnTemplates()) {
			pass = passCustom
		}
		s.logWithheld(opts, pass)
	}
	env, cleanup, err := s.runEnv()
	if err != nil {
		return nil, err
	}
	defer cleanup()

	if len(s.BuiltinIDs) > 0 {
		if customDir != "" {
			return nil, errors.New("a scan of the sensor's own checks carries no custom templates")
		}
		return s.executeBuiltin(ctx, target, listFile, opts, env, label)
	}
	if customDir == "" {
		return s.runOwn(ctx, target, listFile, opts, env, label)
	}
	if rs == core.RuleSourcesTenant || !s.hasOwnTemplates() {
		args := append(s.buildArgsFor(target, listFile, opts, passCustom), s.customLocalNetworkArgs(ctx, target, listFile)...)
		return s.runAnnotated(ctx, args, env, annotation{roots: s.templateRoots(customDir), tenantDir: customDir},
			label+" (custom templates)", s.customLimits())
	}
	return s.executeBoth(ctx, target, listFile, opts, env, label)
}

// executeBoth runs a "both" scan: the sensor's own set and the custom
// templates. With signatures enforced it is one run: nuclei gets the
// run's signed copies of the custom templates and the run's certificate
// (run_signer.go). The run takes the custom templates' limits: the CPU-time
// cap and, unconfined, no connections to local networks.
func (s *Scanner) executeBoth(ctx context.Context, target, listFile string, opts *core.ScanOptions, env map[string]string, label string) (*core.ScanResult, error) {
	if !s.DisableUnsignedTemplates {
		// Without signature enforcement nuclei would load the custom
		// templates next to the sensor's own set with nothing to tell them
		// apart, and the dangerous-type exclusions would apply to the
		// platform's templates too. Two passes keep them apart: the own set,
		// then the custom templates with the exclusions.
		own, err := s.runOwn(ctx, target, listFile, opts, env, label)
		if err != nil {
			return nil, err
		}
		args := append(s.buildArgsFor(target, listFile, opts, passCustom), s.customLocalNetworkArgs(ctx, target, listFile)...)
		custom, err := s.runAnnotated(ctx, args, env, annotation{roots: s.templateRoots(opts.CustomTemplateDir), tenantDir: opts.CustomTemplateDir},
			label+" (custom templates)", s.customLimits())
		if err != nil {
			return nil, err
		}
		return mergeResults([]*core.ScanResult{own, custom}), nil
	}
	runOpts := *opts
	ann := annotation{tenantDir: opts.CustomTemplateDir}
	signer, err := newRunSigner()
	if err != nil {
		return nil, err
	}
	ctx, signed, cleanup, err := signTemplates(ctx, signer, opts.CustomTemplateDir)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	runOpts.CustomTemplateDir = signed.dir
	ann.tenantDir = signed.dir
	ann.digests = signed.digests
	runEnv := make(map[string]string, len(env)+1)
	maps.Copy(runEnv, env)
	runEnv[nucleiUserCertEnv] = string(signed.certPEM)
	ann.roots = s.templateRoots(runOpts.CustomTemplateDir)
	args := append(s.buildArgsFor(target, listFile, &runOpts, passBoth), s.customLocalNetworkArgs(ctx, target, listFile)...)
	ctx, checkArgs, checks, cleanupChecks, err := s.webChecksArgs(ctx, signer)
	if err != nil {
		return nil, err
	}
	defer cleanupChecks()
	args = append(args, checkArgs...)
	if checks != nil {
		ann.roots = append(ann.roots, checks.dir)
		maps.Copy(ann.digests, checks.digests)
	}
	return s.runAnnotated(ctx, args, runEnv, ann, label+" (platform and custom templates)", s.customLimits())
}

// runOwn runs the sensor's own set with its web checks (webchecks.go).
func (s *Scanner) runOwn(ctx context.Context, target, listFile string, opts *core.ScanOptions, env map[string]string, label string) (*core.ScanResult, error) {
	args := s.buildArgsFor(target, listFile, opts, passOwn)
	ann := annotation{roots: s.templateRoots("")}
	signer, err := newRunSigner()
	if err != nil {
		return nil, err
	}
	ctx, checkArgs, checks, cleanup, err := s.webChecksArgs(ctx, signer)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	if checks != nil {
		args = append(args, checkArgs...)
		ann.roots = append(ann.roots, checks.dir)
		ann.digests = checks.digests
		runEnv := map[string]string{nucleiUserCertEnv: string(signer.certPEM)}
		maps.Copy(runEnv, env)
		env = runEnv
	}
	return s.runAnnotated(ctx, args, env, ann, label, executor.Limits{})
}

// executeBuiltin runs only the sensor's own compiled-in checks named by the
// scan (BuiltinIDs): their run-signed copies (builtin.go, run_signer.go) are
// the only templates nuclei loads, selected with -id, with signatures
// enforced and the tier's exclusions on. The tag and severity filters of the
// sensor's own set do not apply: the ids are the selection.
func (s *Scanner) executeBuiltin(ctx context.Context, target, listFile string, opts *core.ScanOptions, env map[string]string, label string) (*core.ScanResult, error) {
	// The unsigned source is read by the sensor only; the signed copies
	// below are granted to this job's run alone.
	_, src, cleanupSrc, err := jobfiles.Dir(ctx, "nuclei-builtin-set")
	if err != nil {
		return nil, fmt.Errorf("builtin checks: %w", err)
	}
	defer cleanupSrc()
	for _, id := range s.BuiltinIDs {
		raw, ok := BuiltinTemplate(id)
		if !ok {
			return nil, fmt.Errorf("template %q is not one of the sensor's own checks", id)
		}
		if !TagAllowedForValidation(id) {
			return nil, fmt.Errorf("template %q maps to an excluded (destructive) class: %w", id, errExcludedClass)
		}
		if err := os.WriteFile(filepath.Join(src, id+".yaml"), raw, 0o600); err != nil {
			return nil, fmt.Errorf("builtin checks: %w", err)
		}
	}
	ctx, signed, cleanupSigned, err := signCustomTemplates(ctx, src)
	if err != nil {
		return nil, err
	}
	defer cleanupSigned()
	run := *s
	run.Tags, run.Severity = nil, nil
	runOpts := core.ScanOptions{}
	if opts != nil {
		runOpts = *opts
	}
	runOpts.CustomTemplateDir = signed.dir
	runEnv := make(map[string]string, len(env)+1)
	maps.Copy(runEnv, env)
	runEnv[nucleiUserCertEnv] = string(signed.certPEM)
	args := run.buildArgsFor(target, listFile, &runOpts, passCustom)
	for _, id := range s.BuiltinIDs {
		args = append(args, "-id", id)
	}
	if s.DisableUnsignedTemplates {
		// The copies are signed for this run alone: nuclei keeps requiring
		// signatures and loads nothing else.
		args = append(args, "-disable-unsigned-templates")
	}
	args = append(args, run.customLocalNetworkArgs(ctx, target, listFile)...)
	return run.runAnnotated(ctx, args, runEnv, annotation{roots: run.templateRoots(signed.dir), tenantDir: signed.dir, digests: signed.digests,
		// A check a scan also runs by itself is reported the same way when
		// it is named.
		sensor: slices.DeleteFunc(slices.Clone(s.BuiltinIDs), func(id string) bool { return !isWebCheck(id) })},
		label+" (sensor checks)", run.customLimits())
}

// managedTemplates reports whether runs use a template set managed outside
// nuclei: a TemplateDir that nuclei neither updates nor replaces.
func (s *Scanner) managedTemplates() bool {
	return s.TemplateDir != "" && s.DisableUpdateCheck && !s.AutoUpdateTemplates
}

// runEnv is the environment of a scan's nuclei runs: for a managed template
// set, a private configuration directory (NewConfigHome) that cleanup
// removes; otherwise nuclei's own configuration (nil).
func (s *Scanner) runEnv() (env map[string]string, cleanup func(), err error) {
	if !s.managedTemplates() {
		return nil, func() {}, nil
	}
	home, err := NewConfigHome(s.TemplateDir, s.TemplatesVersion)
	if err != nil {
		return nil, nil, err
	}
	if s.Verbose {
		fmt.Printf("[nuclei] Templates: %s (release %s, ignore list: %s)\n",
			s.TemplateDir, firstNonEmptyString(s.TemplatesVersion, "unknown"), home.Ignore)
	}
	return home.Env(), func() { _ = home.Close() }, nil
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// hasOwnTemplates reports whether the scanner names its own template set
// (a scan with custom templates then runs both).
func (s *Scanner) hasOwnTemplates() bool {
	return len(s.Templates) > 0 || s.TemplateDir != "" || len(s.Workflows) > 0
}

// mergeResults joins the results of consecutive runs of one scan.
func mergeResults(rs []*core.ScanResult) *core.ScanResult {
	if len(rs) == 1 {
		return rs[0]
	}
	out := *rs[0]
	out.CoverageGaps = slices.Clone(out.CoverageGaps)
	var raw bytes.Buffer
	var stderr strings.Builder
	for _, r := range rs {
		if len(r.RawOutput) > 0 {
			raw.Write(r.RawOutput)
			if r.RawOutput[len(r.RawOutput)-1] != '\n' {
				raw.WriteByte('\n')
			}
		}
		stderr.WriteString(r.Stderr)
		if r.ExitCode > out.ExitCode {
			out.ExitCode = r.ExitCode
		}
		if r != rs[0] {
			out.AddCoverageGaps(r.CoverageGaps, r.CoverageGapsTotal)
		}
		if r.OOB != nil {
			out.OOB = r.OOB
		}
		if r.Error != "" && r != rs[0] {
			if out.Error != "" {
				out.Error += "; "
			}
			out.Error += r.Error
		}
		out.FinishedAt = r.FinishedAt
	}
	out.RawOutput = raw.Bytes()
	out.Stderr = stderr.String()
	out.DurationMs = 0
	for _, r := range rs {
		out.DurationMs += r.DurationMs
	}
	return &out
}

// run executes nuclei with args and env; label describes the target for
// logs. Each result line gets the digest of its template file when that file
// is inside roots (annotateTemplateDigests).
func (s *Scanner) run(ctx context.Context, args []string, env map[string]string, roots []string, label string) (*core.ScanResult, error) {
	return s.runWith(ctx, args, env, roots, label, executor.Limits{})
}

// runWith is run with the task's resource limits (zero: the sandbox's
// defaults).
func (s *Scanner) runWith(ctx context.Context, args []string, env map[string]string, roots []string, label string, limits executor.Limits) (*core.ScanResult, error) {
	return s.runAnnotated(ctx, args, env, annotation{roots: roots}, label, limits)
}

// runAnnotated is runWith with the run's result annotation (annotation).
func (s *Scanner) runAnnotated(ctx context.Context, args []string, env map[string]string, ann annotation, label string, limits executor.Limits) (*core.ScanResult, error) {
	start := time.Now()

	if s.Verbose {
		fmt.Printf("[nuclei] Target: %s\n", label)
		fmt.Printf("[nuclei] Tags: %v\n", s.Tags)
		fmt.Printf("[nuclei] Severity: %v\n", s.Severity)
	}

	// Execute nuclei
	binary := s.Binary
	if binary == "" {
		binary = DefaultBinary
	}

	timeout := s.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}

	writePaths := sandboxWritePaths(env, s.OutputFile)
	// The checks the run really sent, for the job's run log.
	trace := startCheckTrace(ctx)
	if trace != nil {
		args = append(slices.Clone(args), "-trace-log", trace.path)
		writePaths = append(writePaths, trace.dir)
	}
	execResult, err := core.ExecuteScanner(ctx, &core.ExecConfig{
		Binary:     binary,
		Args:       args,
		Env:        env,
		Timeout:    timeout,
		Verbose:    s.Verbose,
		WritePaths: writePaths,
		Limits:     limits,
	})
	// Also after a run that failed or was stopped: its requests were sent.
	unanswered := trace.finish(ctx, ann)
	stated := len(unanswered) == 0
	defer func() {
		if !stated { // the run's result, and these gaps with it, is lost
			shortList(ctx)
		}
	}()

	if err != nil {
		return nil, fmt.Errorf("failed to execute nuclei: %w", err)
	}

	// Get output
	var outputData []byte
	if s.OutputFile != "" {
		outputData, err = os.ReadFile(s.OutputFile)
		if err != nil && execResult.ExitCode == 0 {
			return nil, fmt.Errorf("failed to read nuclei output: %w", err)
		}
		// Clean up output file
		_ = os.Remove(s.OutputFile)
	} else {
		outputData = execResult.Stdout
	}

	runErr, err := runVerdict(execResult.ExitCode, outputData, string(execResult.Stderr))
	if err != nil {
		return nil, err
	}
	// Hashed now, while the scan still holds its template version.
	outputData = ann.apply(outputData)

	result := &core.ScanResult{
		ScannerName:    s.Name(),
		ScannerVersion: s.version,
		StartedAt:      start.Unix(),
		FinishedAt:     time.Now().Unix(),
		DurationMs:     time.Since(start).Milliseconds(),
		ExitCode:       execResult.ExitCode,
		RawOutput:      outputData,
		Stderr:         string(execResult.Stderr),
		Error:          runErr,
	}
	// Hosts nuclei's host breaker skipped: covered partly, not "nothing
	// found". Each is rechecked once (tlscheck), so the gap says what the
	// host did: a host that completes the TLS handshake and resets every
	// request is up, not "unresponsive".
	gaps, total := coverageGaps(result.Stderr)
	result.AddCoverageGaps(tlscheck.RecheckGaps(ctx, gaps, isNucleiGap), total)
	result.AddCoverageGaps(unanswered, 0)
	stated = true
	// Callbacks that did not register: the run went on without them.
	if slices.Contains(args, "-iserver") && registrationFailed(result.Stderr) {
		result.OOB = core.OOBOffState(core.OOBReasonRegistration)
	}

	if s.Verbose {
		fmt.Printf("[nuclei] Scan completed in %dms\n", result.DurationMs)
	}

	return result, nil
}

// ScanDAST performs a DAST scan and returns structured results.
func (s *Scanner) ScanDAST(ctx context.Context, targets []string, opts *core.ScanOptions) (*ScanReport, error) {
	start := time.Now()

	// If multiple targets, write to temp file
	var target string
	if len(targets) == 1 {
		target = targets[0]
	} else {
		jctx, tempFile, cleanupList, err := s.writeTargetsFile(ctx, targets)
		if err != nil {
			return nil, fmt.Errorf("failed to write targets file: %w", err)
		}
		defer cleanupList()
		ctx = jctx
		s.Mode = ScanModeList
		s.TargetFile = tempFile
		target = ""
	}

	// Run scan
	scanResult, err := s.Scan(ctx, target, opts)
	if err != nil {
		return nil, err
	}

	// Parse JSON Lines output
	results, err := s.parseJSONLines(scanResult.RawOutput)
	if err != nil {
		return nil, fmt.Errorf("failed to parse nuclei output: %w", err)
	}

	report := &ScanReport{
		Results: results,
		Statistics: Statistics{
			StartTime:    time.Unix(scanResult.StartedAt, 0),
			EndTime:      time.Unix(scanResult.FinishedAt, 0),
			Duration:     time.Since(start),
			HostsScanned: len(targets),
			ResultsFound: len(results),
		},
	}

	if s.Verbose {
		fmt.Printf("[nuclei] Found %d results in %dms\n", len(results), scanResult.DurationMs)
	}

	return report, nil
}

// validateExtraArgs is the SDK's extra-args check plus the flags that
// would re-admit intrusive templates.
func validateExtraArgs(args []string) error {
	if err := core.ValidateExtraArgs(args); err != nil {
		return err
	}
	return checkTierExtraArgs(args)
}

// InteractshEnabled reports whether a run with opts uses out-of-band
// callbacks: only when the job asks for them and the operator configured an
// interaction server, never with NoInteractsh. Without a server nuclei
// would use public ones, so there is no such run.
func (s *Scanner) InteractshEnabled(opts *core.ScanOptions) bool {
	return !s.NoInteractsh && s.OOB.Configured() && opts != nil && opts.AllowInteractsh
}

// buildArgs builds the nuclei command arguments of a run of the sensor's
// own templates (or, with custom templates and no own set, the custom run).
func (s *Scanner) buildArgs(target string, opts *core.ScanOptions) []string {
	pass := passOwn
	if opts != nil && opts.CustomTemplateDir != "" && !s.hasOwnTemplates() {
		pass = passCustom
	}
	return s.buildArgsFor(target, "", opts, pass)
}

// buildArgsFor builds the arguments of one run (pass) for one target, or for
// the target list file listFile when it is set (overriding the scanner's
// Mode).
func (s *Scanner) buildArgsFor(target, listFile string, opts *core.ScanOptions, pass runPass) []string {
	args := []string{}

	// Target specification
	switch {
	case listFile != "":
		args = append(args, "-l", listFile)
	case s.Mode == ScanModeList:
		if s.TargetFile != "" {
			args = append(args, "-l", s.TargetFile)
		}
	case s.Mode == ScanModeResume:
		args = append(args, "-resume")
	default:
		if target != "" {
			args = append(args, "-u", target)
		}
	}

	// Output format - JSON Lines, without the base64 copy of each
	// template (nothing reads it; the sensor records its own template
	// digest, template_digest.go).
	args = append(args, "-jsonl", "-omit-template")

	// Output file
	if s.OutputFile != "" {
		args = append(args, "-o", s.OutputFile)
	}

	if pass == passCustom {
		// Only the platform's custom templates, never a type that runs
		// code, reads local files or drives a browser.
		args = append(args, "-t", opts.CustomTemplateDir,
			"-exclude-type", strings.Join(CustomExcludedTypes, ","))
	} else {
		// The sensor's own template set.
		for _, t := range s.Templates {
			args = append(args, "-t", t)
		}
		if s.TemplateDir != "" {
			args = append(args, "-t", s.TemplateDir)
		}
		for _, w := range s.Workflows {
			args = append(args, "-w", w)
		}
		// And, in one run, the custom templates: checked on the sensor, so
		// no type filter (it would also drop the own set's templates).
		if pass == passBoth && opts != nil && opts.CustomTemplateDir != "" {
			args = append(args, "-t", opts.CustomTemplateDir)
		}
	}

	// Tag filtering
	if len(s.Tags) > 0 {
		args = append(args, "-tags", strings.Join(s.Tags, ","))
	}
	// Always: the non-intrusive tier's exclusions plus the scanner's own
	// (tier.go). No setting or extra arg removes them.
	args = append(args, "-etags", strings.Join(s.excludedTags(), ","))

	// Severity filtering
	if len(s.Severity) > 0 {
		args = append(args, "-severity", strings.Join(s.Severity, ","))
	}

	// Author filtering
	if len(s.Author) > 0 {
		args = append(args, "-author", strings.Join(s.Author, ","))
	}

	// Exclude templates: always the personal-data harvesters (pii.go) and
	// those that send page values away from the target (offtarget.go), then
	// the scanner's own exclusions.
	args = append(args, s.exclusionArgs(s.runRoots(opts, pass))...)

	// Rate limiting: always passed, at the pacing level for the run's host
	// count unless a person chose a value, and at or below the sensor's
	// ceilings (pacing.go). A confined run's forwarder paces each host
	// below the rate, and nuclei's own host breaker gets the level's
	// budget (adaptive.go).
	rate, concurrency, bulk := s.EffectiveLimits(opts)
	args = append(args,
		"-rate-limit", strconv.Itoa(rate),
		"-c", strconv.Itoa(concurrency),
		"-bs", strconv.Itoa(bulk),
		"-mhe", strconv.Itoa(s.hostErrors()),
		"-timeout", strconv.Itoa(s.requestTimeout()),
		"-retries", strconv.Itoa(s.retries()))
	if ss := s.scanStrategy(); ss != "" {
		args = append(args, "-ss", ss)
	}

	// Out-of-band callbacks: -ni unless the job asks and the operator
	// configured a server (oob.go). Never a token on the command line.
	args = append(args, s.oobArgs(opts)...)

	// Network options
	// A confined task's only way out is its forwarder's relay.
	if p := s.proxyArg(); p != "" {
		args = append(args, "-proxy", p)
	}
	args = append(args, s.webScopeArgs()...)
	for _, h := range s.Headers {
		args = append(args, "-header", h)
	}
	if s.FollowRedirects {
		args = append(args, "-follow-redirects")
		if s.MaxRedirects > 0 {
			args = append(args, "-max-redirects", fmt.Sprintf("%d", s.MaxRedirects))
		}
	}

	// Headless options (never for custom templates)
	if s.Headless && !s.webScoped && pass != passCustom {
		args = append(args, "-headless")
		if s.PageTimeout > 0 {
			args = append(args, "-page-timeout", fmt.Sprintf("%d", s.PageTimeout))
		}
		if s.ShowBrowser {
			args = append(args, "-show-browser")
		}
		if s.HeadlessConcurrency > 0 {
			args = append(args, "-headc", fmt.Sprintf("%d", s.HeadlessConcurrency))
		}
	}

	// Misc options
	if s.SystemResolvers {
		args = append(args, "-system-resolvers")
	}
	if s.StopAtFirstMatch {
		args = append(args, "-stop-at-first-match")
	}
	if s.NoColor {
		args = append(args, "-nc")
	}
	if s.Silent {
		args = append(args, "-silent")
	}
	if s.DisableUpdateCheck {
		args = append(args, "-disable-update-check")
	}
	if s.DisableUnsignedTemplates && pass != passCustom {
		args = append(args, "-disable-unsigned-templates")
	}

	// Response size bounds (settings): how much of each response nuclei
	// reads (memory per request) and how much it keeps as evidence.
	if s.ResponseReadKB > 0 {
		args = append(args, "-response-size-read", strconv.Itoa(s.ResponseReadKB*1024))
	}
	if s.ResponseSaveKB > 0 {
		save := s.ResponseSaveKB
		if s.ResponseReadKB > 0 && save > s.ResponseReadKB {
			save = s.ResponseReadKB
		}
		args = append(args, "-response-size-save", strconv.Itoa(save*1024))
	}

	// Apply options from opts
	if opts != nil {
		// The job's exclusions (validated before the run: validateRun).
		ex, _ := excludeHostArgs(opts.Exclude)
		args = append(args, ex...)
		args = append(args, opts.ExtraArgs...)
	}

	return args
}

// writeTargetsFile writes targets to a file in a new private job directory
// (jobfiles.File) and returns the context that grants it (run nuclei with
// it), the file's path and the cleanup.
func (s *Scanner) writeTargetsFile(ctx context.Context, targets []string) (context.Context, string, func(), error) {
	var b strings.Builder
	for _, target := range targets {
		b.WriteString(target + "\n")
	}
	return jobfiles.File(ctx, "nuclei-targets", "targets.txt", []byte(b.String()))
}

// parseJSONLines parses Nuclei's JSON Lines output.
func (s *Scanner) parseJSONLines(data []byte) ([]Result, error) {
	var results []Result

	scanner := bufio.NewScanner(bytes.NewReader(data))
	// Increase buffer size for large responses
	const maxCapacity = 10 * 1024 * 1024 // 10MB
	buf := make([]byte, maxCapacity)
	scanner.Buffer(buf, maxCapacity)

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var result Result
		if err := json.Unmarshal(line, &result); err != nil {
			if s.Verbose {
				fmt.Printf("[nuclei] Warning: Failed to parse line %d: %v\n", lineNum, err)
			}
			continue
		}

		results = append(results, result)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading output: %w", err)
	}

	return results, nil
}

// UpdateTemplates updates Nuclei templates to the latest version.
func (s *Scanner) UpdateTemplates(ctx context.Context) error {
	binary := s.Binary
	if binary == "" {
		binary = DefaultBinary
	}

	_, err := core.ExecuteScanner(ctx, &core.ExecConfig{
		Binary:  binary,
		Args:    []string{"-ut"},
		Timeout: 5 * time.Minute,
		Verbose: s.Verbose,
	})

	return err
}

// ListTemplates lists available templates matching the given criteria.
func (s *Scanner) ListTemplates(ctx context.Context) ([]string, error) {
	binary := s.Binary
	if binary == "" {
		binary = DefaultBinary
	}

	args := []string{"-tl"}

	if len(s.Tags) > 0 {
		args = append(args, "-tags", strings.Join(s.Tags, ","))
	}
	if len(s.Severity) > 0 {
		args = append(args, "-severity", strings.Join(s.Severity, ","))
	}

	result, err := core.ExecuteScanner(ctx, &core.ExecConfig{
		Binary:  binary,
		Args:    args,
		Timeout: 30 * time.Second,
		Verbose: s.Verbose,
	})

	if err != nil {
		return nil, err
	}

	var templates []string
	scanner := bufio.NewScanner(bytes.NewReader(result.Stdout))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "[") {
			templates = append(templates, line)
		}
	}

	return templates, scanner.Err()
}

// GetTemplateDir returns the default template directory.
func GetTemplateDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, "nuclei-templates")
}

// runVerdict decides what a nuclei run's exit status and output mean. The
// sensor never passes -es, so nuclei exits 0 when it ran (with or without
// findings) and non-zero only when it failed.
//
//   - Exit 0 without a fatal log line: a completed run (errMsg empty).
//   - Non-zero exit, or a fatal log line ("[FTL]", e.g. "no templates
//     provided for scan"), with no results: the run did not happen. It is an
//     error, so the command fails instead of reporting a clean scan with 0
//     findings, which a receiver could take as proof that earlier findings
//     are gone.
//   - The same with results: the run stopped part-way. The results are kept
//     and errMsg says why, so the report is marked partial (never full
//     coverage, CTIS spec 4.5) and nothing is auto-resolved from it.
func runVerdict(exitCode int, output []byte, stderr string) (errMsg string, err error) {
	fatal := fatalLine(stderr)
	if exitCode == 0 && fatal == "" {
		return "", nil
	}
	why := fmt.Sprintf("nuclei exited with code %d", exitCode)
	if fatal != "" {
		why += ": " + fatal
	} else if t := lastLine(stderr); t != "" {
		why += ": " + t
	}
	if len(bytes.TrimSpace(output)) == 0 {
		return "", errors.New(why)
	}
	return why + " (results are partial)", nil
}

// fatalLine returns nuclei's first fatal log line ("[FTL] ..."), if any.
func fatalLine(stderr string) string {
	for _, l := range strings.Split(stderr, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "[FTL]") {
			return capLine(l)
		}
	}
	return ""
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return capLine(strings.TrimSpace(lines[len(lines)-1]))
}

// capLine bounds a log line quoted in an error.
func capLine(l string) string {
	const maxLen = 300
	if len(l) > maxLen {
		return l[:maxLen] + "..."
	}
	return l
}
