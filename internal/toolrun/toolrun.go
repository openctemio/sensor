// Package toolrun runs the sensor's tools that are ported to the tool
// contract (sdk-go pkg/tool) out of process: each scan re-executes the
// sensor as "<sensor> __openctem-tool <name>" inside the task sandbox, and
// the runtime checks and stamps what comes back (sdk-go
// pkg/sensorkit/toolhost). The design is sdk-go docs/rfcs/sensor-sdk-v2.md.
//
// A tool's scanner (core.Scanner, dispatched as before) calls Run; the
// child process runs the same scanner's direct path through the tool's
// Run function. SENSOR_TOOL_RUNTIME=in-process turns the out-of-process
// path off (a rollback switch; the default runs every ported tool out of
// process).
package toolrun

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/openctemio/sensor/internal/imageprofile"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/sensorkit/toolhost"
	"github.com/openctemio/sdk-go/pkg/tool"
	"github.com/openctemio/sdk-go/pkg/tool/adapter"
)

// EnvRuntime selects how ported tools run: "out-of-process" (default) or
// "in-process" (rollback).
const EnvRuntime = "SENSOR_TOOL_RUNTIME"

var (
	mu   sync.RWMutex
	host = &toolhost.Host{RuntimeName: "openctem-sensor"}
)

// Configure names the sensor in the provenance and sets the logger that
// receives the tools' (redacted) log lines.
func Configure(sensor, version string, logger *slog.Logger) {
	mu.Lock()
	defer mu.Unlock()
	host = &toolhost.Host{RuntimeName: "openctem-sensor", RuntimeVersion: version, Sensor: sensor, Logger: logger}
}

// SetLogSink makes every tool run ship its log lines (and the runtime's
// "tool started / finished" lines) to the command it runs for, through the
// SDK's command log (sensorkit Kit.ToolLogSink). Without it tool lines go
// to the sensor's standard error only.
func SetLogSink(sink func(ctx context.Context, tool string, l toolhost.LogLine)) {
	mu.Lock()
	defer mu.Unlock()
	h := *host
	h.LogSink = sink
	host = &h
}

// SetGovernor makes every tool launch wait while the sensor's host is
// overloaded, scales the start handshake to the measured stall and counts
// transient start failures for the heartbeat (research/318; sensorkit
// Kit.ToolGovernor). Without it a launch starts at once and a starved start
// is still retried once.
func SetGovernor(g toolhost.Governor) {
	mu.Lock()
	defer mu.Unlock()
	h := *host
	h.Governor = g
	host = &h
}

// SetHost replaces the host (tests).
func SetHost(h *toolhost.Host) {
	mu.Lock()
	host = h
	mu.Unlock()
}

// InChild reports whether this process is a tool child (serving a tool),
// where scanners run their direct path.
func InChild() bool { return len(os.Args) > 1 && os.Args[1] == adapter.ToolArg }

// OutOfProcess reports whether ported tools run out of process.
func OutOfProcess() bool {
	if InChild() {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvRuntime))) {
	case "in-process", "inprocess", "legacy", "off":
		return false
	}
	return true
}

// Targets turns scan targets into task targets (refs t0, t1, ...).
func Targets(values []string, assetType string) []tool.Target {
	out := make([]tool.Target, len(values))
	for i, v := range values {
		out[i] = tool.Target{Ref: fmt.Sprintf("t%d", i), Type: assetType, Value: v}
	}
	return out
}

// Run runs one task of t out of process with local (the scanner's own
// configuration, never from the platform) and returns the result as a
// core.ScanResult whose raw output is the checked CTIS report. A task that
// failed returns its categorized error.
func Run(ctx context.Context, t tool.Tool, targets []string, local any, o toolhost.RunOptions) (*core.ScanResult, *toolhost.Outcome, error) {
	return RunContent(ctx, t, targets, local, nil, o)
}

// RunContent is Run with the job's content: the slots of the tool's
// manifest the job filled (TaskContent). The tool host checks them against
// the manifest and composes a wordlist slot into one file in the task's
// directory.
func RunContent(ctx context.Context, t tool.Tool, targets []string, local any, content []tool.TaskContent, o toolhost.RunOptions) (*core.ScanResult, *toolhost.Outcome, error) {
	raw, err := json.Marshal(local)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: encode the task: %w", t.Manifest().Name, err)
	}
	task := withJob(ctx, tool.Task{Targets: Targets(targets, ""), Local: raw, Content: content})
	h, ro := current(o)
	if err := requireBudget(t.Manifest(), ro); err != nil {
		return nil, nil, err
	}
	out, err := h.RunBuiltin(ctx, t, task, ro)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", t.Manifest().Name, err)
	}
	// What the task saw toward its targets goes to the job's reach
	// recorder, also when the task failed (a target with no route fails
	// the run, and is the outcome the result must carry).
	recordReach(ctx, t.Manifest(), targets, out)
	// The checks it ran go to the job's run log, also when it failed: its
	// requests were sent.
	recordChecks(ctx, out.Report)
	if out.Err != nil && out.Status != tool.StatusPartial {
		return nil, out, fmt.Errorf("%s: %w", t.Manifest().Name, out.Err)
	}
	// Targets the local policy refused were never scanned: the tool host
	// lists them in the report's metadata.targets (skipped, refused).
	// Hosts the run could not fully cover (the forwarder's per-host rate
	// controller, and the tool's own host breaker): the command completes
	// partial, its result lists them (RFC-074), and the report states them
	// in metadata.targets. The child's hand-over leaves the report here.
	gaps, gapsTotal := TakeReportGaps(out.Report)
	// A child's report of callbacks that did not register (core.MetaOOB).
	oob := TakeReportOOB(out.Report)
	var cover core.ScanResult
	cover.WithTargetRate(out.TargetRate)
	cover.AddCoverageGaps(gaps, gapsTotal)
	ApplyGapTargets(out.Report, cover.CoverageGaps)
	rep, err := out.ReportJSON()
	if err != nil {
		return nil, out, err
	}
	version := ""
	if out.Report != nil && out.Report.Tool != nil {
		version = out.Report.Tool.Version
	}
	res := &core.ScanResult{
		ScannerName:    t.Manifest().Name,
		ScannerVersion: version,
		DurationMs:     out.Duration.Milliseconds(),
		RawOutput:      rep,
		Stderr:         out.Stderr,
	}
	res.WithTargetRate(out.TargetRate)
	res.AddCoverageGaps(gaps, gapsTotal)
	res.OOB = oob
	return res, out, nil
}

var (
	regMu      sync.Mutex
	registered = map[string]tool.Tool{}
)

// Register adds a ported tool to the sensor's compiled-in tools: the
// tool child serves it ("<sensor> __openctem-tool <name>") and
// `tools manifests` lists it. Each tool's package registers its tool when
// it is initialized, so adding a tool touches only its own package. A
// second tool with the same name is a programming error.
//
// A binary of the relay profile (internal/imageprofile) registers no tool
// at all: it only relays feeds. The tool is returned either way, so the
// package variable that holds it stays valid.
func Register(t tool.Tool) tool.Tool {
	if !imageprofile.AllowsTools() {
		return t
	}
	name := t.Manifest().Name
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := registered[name]; dup {
		panic("toolrun: tool " + name + " registered twice")
	}
	registered[name] = t
	return t
}

// RegisterCompiledIn registers a tool whose whole program is compiled into the
// sensor (no engine binary beside it). A binary of the passive profile
// (internal/imageprofile) does not register one above T0, and one of the
// relay profile registers none: it is not in
// `tools manifests`, not detected and not runnable. The tool is returned
// either way, so the package variable that holds it stays valid.
func RegisterCompiledIn(t tool.Tool) tool.Tool {
	if !imageprofile.AllowsCompiledIn(string(t.Manifest().Tier)) {
		return t
	}
	return Register(t)
}

// Registered returns the registered tools, sorted by name.
func Registered() []tool.Tool {
	regMu.Lock()
	defer regMu.Unlock()
	out := make([]tool.Tool, 0, len(registered))
	for _, t := range registered {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Manifest().Name < out[j].Manifest().Name })
	return out
}

// RunTask runs one task of t out of process as it is (a retest task, whose
// targets and items the caller built) through the host with the admission
// in force, and returns the outcome as the host reports it.
func RunTask(ctx context.Context, t tool.Tool, task tool.Task, o toolhost.RunOptions) (*toolhost.Outcome, error) {
	h, ro := current(o)
	if err := requireBudget(t.Manifest(), ro); err != nil {
		return nil, err
	}
	out, err := h.RunBuiltin(ctx, t, task, ro)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", t.Manifest().Name, err)
	}
	return out, nil
}

// TaskContent turns a job's resolved content into a task's content per
// slot. Paths come from the sensor's content cache, never from the job;
// inline lists are the ones the signed job carried.
func TaskContent(rc *core.ResolvedContent) []tool.TaskContent {
	if rc == nil {
		return nil
	}
	out := make([]tool.TaskContent, 0, len(rc.Slots))
	for _, sl := range rc.Slots {
		tc := tool.TaskContent{Slot: sl.Slot, Mode: tool.ContentCustom, MaxLines: sl.MaxLines}
		for _, p := range sl.Packs {
			tc.Packs = append(tc.Packs, tool.ContentPack{Digest: p.Digest, Source: p.Source, Path: p.Path})
			if len(p.Files) > 0 {
				if tc.Files == nil {
					tc.Files = map[string][]string{}
				}
				tc.Files[p.Digest] = p.Files
			}
		}
		for _, l := range sl.Inline {
			tc.Inline = append(tc.Inline, tool.InlineList{Purpose: l.Purpose, SHA256: l.SHA256, Data: l.Data})
		}
		out = append(out, tc)
	}
	return out
}
