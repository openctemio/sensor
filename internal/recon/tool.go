package recon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/openctemio/sdk-go/pkg/adapt"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/ctis"
	"github.com/openctemio/sdk-go/pkg/runlog"
	"github.com/openctemio/sdk-go/pkg/sensorkit/toolhost"
	"github.com/openctemio/sdk-go/pkg/tool"
	"github.com/openctemio/sensor/internal/reachobs"
	"github.com/openctemio/sensor/internal/toolrun"
)

// The recon tools as tools of the tool contract (sdk-go pkg/tool). The
// scanner (Scanner, dispatched as before) runs each scan of a ported tool
// out of process: the sensor re-executes itself as
// "<sensor> __openctem-tool <name>" in the task sandbox and the tool runs
// the same direct path there. Its output is the same CTIS report, checked
// and stamped by the runtime. Each ported tool has its manifest in
// tool_<name>.go.

// versionedRecon is a recon tool whose version the parent hands its child
// (found by IsInstalled in the parent, never re-probed in the child).
type versionedRecon interface {
	core.ReconScanner
	SetVersion(v string)
}

// reconPort is one recon tool ported to the tool contract.
type reconPort struct {
	manifest tool.Manifest
	tool     tool.Tool
	// matches reports whether a recon scanner is this tool's own type (a
	// test double that only borrows the name is not ported).
	matches func(core.ReconScanner) bool
	// decode rebuilds the configured scanner in the tool child.
	decode func(raw json.RawMessage, version string) (core.ReconScanner, error)
}

// ports are the ported recon tools, by name.
var ports = map[string]*reconPort{}

// portRecon registers the recon tool of type P under its manifest: the tool
// child serves it and the scanner of that type runs out of process.
func portRecon[T any, P interface {
	*T
	versionedRecon
}](m tool.Manifest) tool.Tool {
	p := &reconPort{
		manifest: m,
		matches:  func(rs core.ReconScanner) bool { _, ok := rs.(P); return ok },
		decode: func(raw json.RawMessage, version string) (core.ReconScanner, error) {
			s := P(new(T))
			if err := json.Unmarshal(raw, s); err != nil {
				return nil, err
			}
			s.SetVersion(version)
			return s, nil
		},
	}
	// A tool with a configuration schema (the one scans are validated
	// against) gets its settings applied by the sensor before the child
	// starts: the child ignores the task's configuration either way.
	if len(m.Config) > 0 {
		p.tool = tool.New(m, func(ctx tool.Context, task tool.Task, _ json.RawMessage) error {
			return runReconTool(ctx, task, p)
		})
	} else {
		p.tool = tool.New(m, func(ctx tool.Context, task tool.Task, _ tool.NoConfig) error {
			return runReconTool(ctx, task, p)
		})
	}
	toolrun.Register(p.tool)
	ports[m.Name] = p
	return p.tool
}

// reconLocal is what the sensor hands its recon child: the configured tool
// (settings of the scan already applied), the scanner's options with the
// sensor's resolvers, and the scan's lowered limits; never platform input
// beyond the admitted targets.
type reconLocal struct {
	Scanner json.RawMessage   `json:"scanner"`
	Version string            `json:"version,omitempty"`
	Options core.ReconOptions `json:"options"`
	Scan    scanLocal         `json:"scan"`
}

// scanLocal is the part of core.ScanOptions a recon run uses.
type scanLocal struct {
	ExtraArgs   []string          `json:"extra_args,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	RateLimit   int               `json:"rate_limit,omitempty"`
	Concurrency int               `json:"concurrency,omitempty"`
	Verbose     bool              `json:"verbose,omitempty"`
	// TargetTimeoutMs is the platform's per-target budget (0: none).
	TargetTimeoutMs int64 `json:"target_timeout_ms,omitempty"`
	// Chosen are the settings keys a person set (toolrun.ChosenKeys): the
	// child paces every other limit at the pacing level.
	Chosen []string `json:"chosen,omitempty"`
	// Budget is the scan's host budget (toolrun.Budget).
	Budget adapt.HostBudget `json:"budget,omitzero"`
}

func scanLocalOf(opts *core.ScanOptions) scanLocal {
	if opts == nil {
		return scanLocal{}
	}
	return scanLocal{ExtraArgs: opts.ExtraArgs, Env: opts.Env, RateLimit: opts.RateLimit, Concurrency: opts.Concurrency, Verbose: opts.Verbose,
		TargetTimeoutMs: opts.TargetTimeout.Milliseconds(), Chosen: toolrun.ChosenKeys(opts), Budget: toolrun.Budget(opts)}
}

func (l scanLocal) options() *core.ScanOptions {
	return &core.ScanOptions{ExtraArgs: l.ExtraArgs, Env: l.Env, RateLimit: l.RateLimit, Concurrency: l.Concurrency, Verbose: l.Verbose,
		TargetTimeout: time.Duration(l.TargetTimeoutMs) * time.Millisecond, ChosenSettings: l.Chosen, HostBudget: l.Budget}
}

// port returns the scanner's tool when it is ported (nil otherwise).
func (s *Scanner) port() *reconPort {
	p := ports[s.recon.Name()]
	if p == nil || !p.matches(s.recon) {
		return nil
	}
	return p
}

// outOfProcess runs a ported tool's scan in the tool child (ran false when
// the tool is not ported or the out-of-process path is off).
func (s *Scanner) outOfProcess(ctx context.Context, targets []string, opts *core.ScanOptions) (*core.ScanResult, bool, error) {
	p := s.port()
	if p == nil || !toolrun.OutOfProcess() {
		if opts != nil && opts.Egress != nil {
			return nil, true, core.EgressNotRouted(s.recon.Name())
		}
		return nil, false, nil
	}
	// The scan's settings are applied here, to a copy of the tool: the
	// child receives the configured tool, never the raw settings.
	rs, err := s.forScan(opts)
	if err != nil {
		return nil, true, err
	}
	// The sandbox grants no capabilities: a scan that needs raw sockets (a
	// naabu SYN scan, which the sensor never configures by default) stays
	// on the direct path.
	if r, ok := rs.(interface{ RawSockets() bool }); ok && r.RawSockets() {
		if opts != nil && opts.Egress != nil {
			// Raw packets never pass the task forwarder, so the job's proxy
			// pool cannot carry them: refused, never sent direct.
			return nil, true, core.EgressNotRouted(rs.Name() + " (raw-socket scan)")
		}
		if opts != nil && len(opts.Limits) > 0 {
			return nil, true, fmt.Errorf("%s: a raw-socket scan bypasses the task forwarder; the job's targets are limited to some ports or paths", rs.Name())
		}
		return nil, false, nil
	}
	if err := checkHostBoundArgs(s.Options.ExtraArgs); err != nil {
		return nil, true, err
	}
	if opts != nil {
		if err := checkHostBoundArgs(opts.ExtraArgs); err != nil {
			return nil, true, err
		}
	}
	ro := s.Options
	// The sensor's resolvers are read here (SENSOR_DNS_RESOLVERS does not
	// reach the child's environment), as the direct path reads them.
	if len(ro.Resolvers) == 0 && slices.Contains(resolvingTools, rs.Name()) {
		r, err := sensorResolvers(nil)
		if err != nil {
			return nil, true, err
		}
		ro.Resolvers = r
	}
	raw, err := json.Marshal(rs)
	if err != nil {
		return nil, true, fmt.Errorf("%s: encode the tool: %w", rs.Name(), err)
	}
	local := reconLocal{Scanner: raw, Version: rs.Version(), Options: ro, Scan: scanLocalOf(opts)}
	var run toolhost.RunOptions
	switch kind, _ := toolrun.TrafficOf(rs.Name()); kind {
	case toolrun.TargetRequests:
		// The task's forwarder holds each host to the scan's budget; what
		// the budget lowered of the scan's own rate and concurrency goes
		// with it, so the run's result and log state it.
		_, _, clamps := s.runLimits(rs, targets, opts)
		run.HostBudget = toolrun.BudgetFor(toolrun.Budget(opts), clamps)
	case toolrun.TargetPackets:
		// A port scan is paced in packets per second by the level of the
		// scan's budget, through the tool's own rate (PacedLimits): the
		// tool host is given the budget and told that the task probes
		// ports, so its forwarder does not hold the probes to the
		// budget's requests per second.
		run.HostBudget = toolrun.BudgetFor(toolrun.Budget(opts), nil)
		run.PortProbes = true
	}
	// The probes a tool runs on every target (httpx) go to the job's run log.
	if c, ok := rs.(interface{ Checks() []string }); ok {
		runlog.FromContext(ctx).AddChecks(c.Checks()...)
	}
	res, _, err := toolrun.Run(ctx, p.tool, targets, local, run)
	if err != nil {
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return nil, true, ctx.Err()
		}
		return nil, true, fmt.Errorf("%w: %w", ErrToolFailed, err)
	}
	return res, true, nil
}

// runReconTool is a ported recon tool's Run in the tool child: the
// scanner's direct path, its report emitted record by record, and each
// target's outcome.
func runReconTool(ctx tool.Context, task tool.Task, p *reconPort) error {
	name := p.manifest.Name
	var local reconLocal
	if err := json.Unmarshal(task.Local, &local); err != nil || len(local.Scanner) == 0 {
		return tool.Invalid("%s: the sensor's task configuration is missing or unreadable", name)
	}
	rs, err := p.decode(local.Scanner, local.Version)
	if err != nil {
		return tool.Invalid("%s: the sensor's tool configuration is unreadable", name)
	}
	if !task.Identity.Empty() && p.manifest.SendsHTTPToTargets(task.Capability) {
		// The tool host hands the identification only to a task that
		// sends HTTP to its targets, and refuses it for a tool that does
		// not declare features.http_identity; a declared tool that cannot
		// is refused here, never run without the identification. DNS, a
		// port scan and passive sources need none.
		it, ok := rs.(identityTool)
		if !ok {
			return tool.Refused(name + " sends HTTP to its targets but cannot send the job's identification (User-Agent and headers); refused rather than probing without it")
		}
		if rs, err = it.WithIdentity(task.Identity); err != nil {
			return tool.Invalid("%s: %v", name, err)
		}
	}
	// A tool that reads a list from the job gets the composed file of its
	// content slot (the runtime wrote it in the task directory); a tool of
	// that kind never runs on a list of its own.
	if wt, ok := rs.(wordlistTool); ok {
		paths := task.ContentPaths(wt.WordlistSlot())
		if len(paths) != 1 {
			return tool.Invalid("%s: the job carries %d label lists (content slot %q); it needs exactly one", name, len(paths), wt.WordlistSlot())
		}
		if rs, err = wt.WithWordlist(paths[0]); err != nil {
			return tool.Invalid("%s: %v", name, err)
		}
	}
	// A tool that takes source keys gets the ones the task carries (the
	// manifest's declared credentials, delivered in the run message), in a
	// file of the task's own directory; it never reads keys of its own.
	if ct, ok := rs.(credentialTool); ok {
		keys := map[string]string{}
		for _, c := range p.manifest.Permissions.Credentials {
			if sec, err := ctx.Secret(c.Name); err == nil && !sec.IsZero() {
				keys[c.Name] = sec.Reveal()
			}
		}
		log := ctx.Log()
		if rs, err = ct.WithCredentials(ctx.Workdir(), keys, func(msg string, args ...any) { log.Info(msg, args...) }); err != nil {
			return tool.Invalid("%s: %v", name, err)
		}
		if len(keys) > 0 {
			log.Info(name+": source keys of the task", "count", len(keys))
		}
	}
	s := NewScanner(rs)
	s.Options = local.Options
	values := make([]string, len(task.Targets))
	for i, t := range task.Targets {
		values[i] = t.Value
	}
	// Each target is settled the moment it ends, so the task's progress
	// moves target by target (the platform reads a task whose progress
	// does not move as stalled).
	settle := func(i int, err error) {
		t := task.Targets[i]
		if err == nil {
			ctx.TargetDone(t)
			return
		}
		ctx.TargetError(t, targetOutcome(err))
	}
	res, obs, err := s.scanTargets(ctx, values, local.Scan.options(), settle)
	if err != nil {
		if ctx.Err() != nil {
			// Stopped part-way: the finished targets' records go back
			// (the runtime delivers them when the job's own budget, not a
			// cancel, stopped the task).
			if res != nil {
				_ = emitReport(ctx, name, res, obs)
			}
			return ctx.Err()
		}
		// The reach outcomes of a failed run still go back: a target with
		// no route fails the run and is what the job's result must say.
		if len(obs) > 0 {
			var info ctis.Report
			reachobs.Attach(&info, obs)
			_ = ctx.Emit().Report(&info)
		}
		return runFailureError(err)
	}
	return emitReport(ctx, name, res, obs)
}

// emitReport emits a recon run's CTIS report, with what the tool saw
// toward its targets for the sensor's reach recorder (toolrun takes it off
// the report).
func emitReport(ctx tool.Context, name string, res *core.ScanResult, obs []reachobs.Obs) error {
	var report ctis.Report
	if err := json.Unmarshal(res.RawOutput, &report); err != nil {
		return tool.Failed(fmt.Errorf("%s report: %w", name, err))
	}
	reachobs.Attach(&report, obs)
	// The run's coverage gaps (throttled targets) go to the sensor with the
	// report; toolrun takes them off before anything is sent.
	if len(res.CoverageGaps) > 0 {
		toolrun.SetReportGaps(&report, res.CoverageGaps, res.CoverageGapsTotal)
	}
	if err := ctx.Emit().Report(&report); err != nil {
		if errors.Is(err, tool.ErrOutputLimit) {
			return err
		}
		ctx.Log().Warn(name+": a record was refused", "error", err.Error())
	}
	return nil
}

// targetOutcome is the tool error a target that did not complete settles
// with: a timeout over its budget, unreachable for a reach outcome, else the
// tool's failure on that target.
func targetOutcome(err error) error {
	var te *targetError
	if errors.As(err, &te) {
		switch {
		case te.timedOut:
			return &tool.Error{Class: tool.Timeout, Detail: te.Error()}
		case te.reach:
			return tool.Unreachable(te)
		}
	}
	return tool.Failed(err)
}

// ToolContract names the tool manifest of a ported recon tool in the
// sensor manifest (nil for the others).
func (s *Scanner) ToolContract() *core.ToolContract {
	if p := s.port(); p != nil {
		return toolrun.Contract(p.manifest)
	}
	return nil
}
