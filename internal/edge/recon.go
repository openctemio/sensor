package edge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/contract/addrscope"
	"github.com/openctemio/contract/syncfeed"
	ctis "github.com/openctemio/ctis/v2"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/edgesync"
)

// SourceID is the built-in adapter's id.
const SourceID = "openctem.sensor"

// maxNames bounds the names one pull resolves or probes.
const maxNames = 10000

// RunTool runs one registered tool on targets and returns its result,
// whose raw output is the tool's CTIS report (recon.Scanner.ScanTargets).
type RunTool func(ctx context.Context, tool string, targets []string, opts *core.ScanOptions) (*core.ScanResult, error)

// Gate decides whether an active check may touch a name, outside the scope
// document: the host's local policy (narrow only) and the built-in deny
// list. It also resolves the name; an error refuses it.
type Gate func(ctx context.Context, name string) error

// Recon is the built-in source adapter: the sensor's own recon tools.
//
//   - Passive, every Plan.PassiveEveryS: subfinder on the scope's roots,
//     then dnsx on the names it found that the scope accepts.
//   - Active, every Plan.ActiveEveryS and only when the run allows active
//     checks: httpx (and naabu's top ports when the image has naabu) on
//     the names the scope allows active checks on, each one also passing
//     the host's local policy and resolving to public addresses only.
//
// What the tools return goes through cleanReports (canonical, scrubbed,
// filtered by the scope). Nothing about the edge host leaves.
type Recon struct {
	Version string
	// Run runs a tool (tests inject a fake).
	Run RunTool
	// Gate checks an active target (nil: refuse every active target).
	Gate Gate
	// ActiveOff, when set, is why this host may not run active checks
	// (the tool sandbox or its network confinement is off or not enforced,
	// see SandboxActiveOK). The passive stage still runs. Without the
	// confinement a tool could re-resolve a name to an address the gate did
	// not see (DNS rebinding) and reach the edge's own network.
	ActiveOff string
	// HTTP runs httpx in the active stage (the image has httpx).
	HTTP bool
	// Ports runs naabu's top ports in the active stage (the image has
	// naabu).
	Ports bool
	// Now is the clock.
	Now func() time.Time
	// Jitter returns a factor in [0.8, 1.2] (nil: random).
	Jitter func() float64
	// Log receives what was skipped and why (nil: discarded).
	Log func(msg string, args ...any)

	last cursor
}

// cursor is the adapter's cursor: when each stage last ran and when it is
// next due (its interval with ±20% jitter).
type cursor struct {
	LastPassive time.Time `json:"last_passive"`
	LastActive  time.Time `json:"last_active"`
	NextPassive time.Time `json:"next_passive"`
	NextActive  time.Time `json:"next_active"`
}

// Describe implements edgesync.Source.
func (r *Recon) Describe() edgesync.Manifest {
	caps := []string{"discover.subdomains@1", "resolve.dns@1"}
	if r.HTTP {
		caps = append(caps, "probe.http@1")
	}
	if r.Ports {
		caps = append(caps, "scan.ports@1")
	}
	v := r.Version
	if v == "" || !versionOK(v) {
		v = "0.0.0-dev"
	}
	return edgesync.Manifest{
		ID: SourceID, Name: "OpenCTEM sensor", Version: v,
		Emits:        []string{"domain_name", "ip_address", "service", "web_origin", "certificate", "finding"},
		Capabilities: caps,
		RateLimit:    edgesync.RateLimit{PerSecond: 10, Burst: 10},
		Label:        "Edge sensor",
	}
}

func versionOK(v string) bool {
	if len(v) > 64 {
		return false
	}
	for _, c := range v {
		if !hostChar(c) && !strings.ContainsRune("+", c) {
			return false
		}
	}
	return true
}

func (r *Recon) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Recon) jitter(d time.Duration) time.Duration {
	f := 0.8 + 0.4*rand.Float64() //nolint:gosec // schedule jitter, not a secret
	if r.Jitter != nil {
		f = min(max(r.Jitter(), 0.8), 1.2)
	}
	return time.Duration(float64(d) * f)
}

func (r *Recon) log(msg string, args ...any) {
	if r.Log != nil {
		r.Log(msg, args...)
	}
}

// NextDue is when the next stage is due after the last pull (zero: now).
// The run loop sleeps until then.
func (r *Recon) NextDue(run edgesync.Run) time.Time {
	next := r.last.NextPassive
	if run.Active && run.Scope != nil && run.Scope.Plan.ActiveEveryS > 0 {
		if r.last.NextActive.IsZero() {
			return time.Time{}
		}
		if r.last.NextActive.Before(next) {
			next = r.last.NextActive
		}
	}
	return next
}

// Pull implements edgesync.Source.
func (r *Recon) Pull(ctx context.Context, run edgesync.Run, cur []byte) (edgesync.Batch, []byte, error) {
	if run.Scope == nil {
		return edgesync.Batch{}, nil, errors.New("no scope")
	}
	var c cursor
	if len(cur) > 0 && len(cur) <= 4096 {
		_ = json.Unmarshal(cur, &c)
	}
	now := r.now()
	plan := run.Scope.Plan
	activeDue := run.Active && plan.ActiveEveryS > 0 && (run.Snapshot || c.NextActive.IsZero() || !now.Before(c.NextActive))
	passiveDue := run.Snapshot || activeDue || c.NextPassive.IsZero() || !now.Before(c.NextPassive)
	batch := edgesync.Batch{Complete: true}
	if !passiveDue {
		r.last = c
		return batch, mustJSON(c), nil
	}

	// Passive: names from public sources, resolved through DNS. Neither
	// tool sends anything to the organization's hosts.
	roots := r.roots(run.Scope)
	var names []string
	if len(roots) > 0 {
		res, err := r.Run(ctx, "subfinder", roots, &core.ScanOptions{RateLimit: plan.MaxRate})
		if err != nil {
			return edgesync.Batch{}, nil, fmt.Errorf("subfinder: %w", err)
		}
		reps, err := r.reports(run.Scope, res, now)
		if err != nil {
			return edgesync.Batch{}, nil, fmt.Errorf("subfinder: %w", err)
		}
		batch.Reports = append(batch.Reports, reps...)
		names = namesIn(run.Scope, reps, roots)
	}
	if len(names) > 0 {
		res, err := r.Run(ctx, "dnsx", names, &core.ScanOptions{RateLimit: plan.MaxRate})
		if err != nil {
			return edgesync.Batch{}, nil, fmt.Errorf("dnsx: %w", err)
		}
		reps, err := r.reports(run.Scope, res, now)
		if err != nil {
			return edgesync.Batch{}, nil, fmt.Errorf("dnsx: %w", err)
		}
		batch.Reports = append(batch.Reports, reps...)
	}
	c.LastPassive = now
	c.NextPassive = now.Add(r.jitter(time.Duration(plan.PassiveEveryS) * time.Second))

	if activeDue {
		var targets []string
		if r.ActiveOff != "" {
			r.log("edge: active checks are off on this host, passive discovery continues", "why", r.ActiveOff)
		} else if r.HTTP || r.Ports {
			targets = r.activeTargets(ctx, run.Scope, names)
		}
		if len(targets) > 0 {
			var tools []string
			if r.Ports {
				tools = append(tools, "naabu")
			}
			if r.HTTP {
				tools = append(tools, "httpx")
			}
			failed := false
			for _, t := range tools {
				reps, err := r.runActive(ctx, run.Scope, t, targets, plan.MaxRate, now)
				if err != nil {
					// The passive results still go out; the active stage
					// is tried again within the hour.
					r.log("edge: active check failed", "tool", t, "error", err.Error())
					failed = true
					continue
				}
				batch.Reports = append(batch.Reports, reps...)
			}
			if failed {
				c.NextActive = now.Add(r.jitter(min(time.Hour, time.Duration(plan.ActiveEveryS)*time.Second)))
				r.last = c
				return batch, mustJSON(c), nil
			}
		}
		c.LastActive = now
		c.NextActive = now.Add(r.jitter(time.Duration(plan.ActiveEveryS) * time.Second))
	}
	r.last = c
	return batch, mustJSON(c), nil
}

func (r *Recon) runActive(ctx context.Context, s *syncfeed.Scope, tool string, targets []string, rate int, now time.Time) ([]*ctis.Report, error) {
	res, err := r.Run(ctx, tool, targets, &core.ScanOptions{RateLimit: rate})
	if err != nil {
		return nil, err
	}
	return r.reports(s, res, now)
}

// roots are the scope's root names the passive stage starts from.
func (r *Recon) roots(s *syncfeed.Scope) []string {
	var out []string
	for _, root := range s.Roots {
		if s.InScope(root) {
			out = append(out, root)
		}
	}
	return out
}

// activeTargets are the names an active tool may touch: allowed active by
// the scope document (under an active root, not excluded), passing the
// host's gate (local policy, built-in deny list, resolves), and resolving
// only to public addresses outside the exclusions.
func (r *Recon) activeTargets(ctx context.Context, s *syncfeed.Scope, names []string) []string {
	var out []string
	for _, n := range names {
		if !s.ActiveAllowed(n, netip.Addr{}) {
			continue
		}
		if r.Gate == nil {
			r.log("edge: active check skipped (no gate)", "name", n)
			continue
		}
		if err := r.Gate(ctx, n); err != nil {
			r.log("edge: active check skipped", "name", n, "why", err.Error())
			continue
		}
		out = append(out, n)
		if len(out) >= maxNames {
			break
		}
	}
	return out
}

// reports reads a tool result's CTIS report and cleans it.
func (r *Recon) reports(s *syncfeed.Scope, res *core.ScanResult, now time.Time) ([]*ctis.Report, error) {
	if res == nil || len(res.RawOutput) == 0 {
		return nil, nil
	}
	rep, err := decodeReport(res.RawOutput)
	if err != nil {
		return nil, fmt.Errorf("tool report: %w", err)
	}
	out, scrubbed := cleanReports(s, rep, now)
	if scrubbed > 0 {
		r.log("edge: details naming internal hosts left out", "count", scrubbed)
	}
	return out, nil
}

// namesIn lists the domain names in reps that the scope accepts, roots
// first, bounded.
func namesIn(s *syncfeed.Scope, reps []*ctis.Report, roots []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		if len(out) >= maxNames || seen[n] || !s.InScope(n) {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	for _, root := range roots {
		add(root)
	}
	for _, rep := range reps {
		for _, a := range rep.Assets {
			if a.Type == ctis.AssetTypeDomainName && !strings.HasPrefix(a.Value, "*.") {
				add(a.Value)
			}
		}
	}
	slices.Sort(out[min(len(roots), len(out)):])
	return out
}

func mustJSON(c cursor) []byte {
	b, _ := json.Marshal(c)
	return b
}

// NewGate is the production gate: the name must resolve, every address must
// be public and outside the scope's exclusions, and the host's local policy
// must admit the name (policy.CheckTarget applies the built-in deny list
// without a policy file). An internal address is refused even where the
// host allows private targets: an edge checks the internet only.
func NewGate(s func() *syncfeed.Scope, policy *core.LocalPolicy, lookup func(ctx context.Context, host string) ([]net.IP, error)) Gate {
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", host+".")
		}
	}
	return func(ctx context.Context, name string) error {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		ips, err := lookup(ctx, name)
		if err != nil || len(ips) == 0 {
			return fmt.Errorf("does not resolve: %v", err)
		}
		scope := s()
		for _, ip := range ips {
			a, ok := netip.AddrFromSlice(ip)
			if !ok {
				return errors.New("unreadable address")
			}
			a = a.Unmap()
			if addrscope.IsInternal(a) {
				return fmt.Errorf("resolves to the internal address %s", a)
			}
			if scope != nil && excluded(scope, a) {
				return fmt.Errorf("resolves to the excluded address %s", a)
			}
		}
		if policy.KillSwitchEngaged() {
			return errors.New("the host's kill switch is engaged")
		}
		return policy.CheckTarget(ctx, name)
	}
}

func excluded(s *syncfeed.Scope, a netip.Addr) bool {
	for _, e := range s.Exclusions {
		if p, err := netip.ParsePrefix(e); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}
