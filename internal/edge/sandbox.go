package edge

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/openctemio/sdk-go/pkg/sensorkit"
	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
)

// InstallSandbox confines every tool the edge runs as the daemon confines
// its tools (SENSOR_SANDBOX, SENSOR_SANDBOX_NETWORK; auto by default):
// a private task directory, rlimits, no_new_privs, Landlock, seccomp, and
// the task's network through its forwarder where the host allows it. Where
// a control is missing, tools that contact their targets are refused and
// passive lookups still run (SENSOR_SANDBOX=off acknowledges running them
// unconfined). protect lists paths no tool may read: the edge's state
// folder (its keys) and the mailbox's credentials.
//
// The returned string is empty when active checks may run; otherwise it says
// why they may not (SENSOR_SANDBOX=off, SENSOR_SANDBOX_NETWORK=off, or a
// confinement the host could not enforce). Set it on Recon.ActiveOff.
func InstallSandbox(protect []string, logf func(msg string, args ...any)) (string, error) {
	mode, ok := executor.ParseMode(strings.TrimSpace(os.Getenv(sensorkit.EnvSandbox)))
	if !ok {
		return "", fmt.Errorf("%s must be off, auto or required", sensorkit.EnvSandbox)
	}
	netMode, ok := executor.ParseMode(strings.TrimSpace(os.Getenv(sensorkit.EnvSandboxNetwork)))
	if !ok {
		return "", fmt.Errorf("%s must be off, auto or required", sensorkit.EnvSandboxNetwork)
	}
	var deny []string
	for _, p := range protect {
		if p = strings.TrimSpace(p); p != "" {
			if _, err := os.Lstat(p); err == nil {
				deny = append(deny, p)
			}
		}
	}
	b, err := executor.NewProcessBackend(executor.Config{
		Mode: mode, ReadDeny: deny,
		ConfineNetwork: netMode != executor.ModeOff, RequireNetwork: netMode == executor.ModeRequired,
		RefuseActiveWhenUnmet: true,
	})
	if err != nil {
		return "", err
	}
	executor.SetCurrent(b)
	st := b.Status()
	off := SandboxActiveOff(mode, netMode, st)
	if off != "" {
		logf("edge: active checks are refused: " + off + "; passive discovery runs")
	}
	switch {
	case mode == executor.ModeOff:
		logf("edge: tool sandbox off (SENSOR_SANDBOX=off): tools run unconfined")
	case st.Unconfined() == executor.UnconfinedRefused || st.RequiredUnmet != "":
		logf("edge: a tool sandbox control is missing on this host; active checks are refused, passive discovery runs", "missing", strings.Join(st.FailedControls(), ", "))
	default:
		logf("edge: tool sandbox on", "landlock", st.Landlock, "seccomp", st.Seccomp, "network_confined", st.NetworkEnforced)
	}
	return off, nil
}

// SandboxActiveOff says why active checks must not run, or "" when they may:
// the sandbox and the network confinement must both be on and enforced. The
// gate resolves a name once; a tool resolves it again, so only the
// confinement keeps a rebound name (WireGuard address, cloud metadata) out
// of reach.
func SandboxActiveOff(mode, netMode executor.Mode, st executor.Status) string {
	switch {
	case mode == executor.ModeOff:
		return "SENSOR_SANDBOX=off"
	case netMode == executor.ModeOff:
		return "SENSOR_SANDBOX_NETWORK=off"
	case st.Unconfined() != "" || st.RequiredUnmet != "":
		return "a tool sandbox control is missing on this host"
	case !st.NetworkEnforced:
		return "the tools' network confinement is not enforced on this host"
	}
	return ""
}

// SecretPaths lists the credential files a mailbox file names, for
// InstallSandbox. A spec that is not a file names none.
func SecretPaths(spec string) []string {
	if spec == "" || strings.HasPrefix(spec, "dir:") || strings.HasPrefix(spec, "outbox:") {
		return nil
	}
	raw, err := os.ReadFile(spec) //nolint:gosec // the host's own mailbox file, already checked private by OpenMailbox
	if err != nil {
		return []string{spec}
	}
	var f sensorkit.EdgeMailboxFile
	if json.Unmarshal(raw, &f) != nil {
		return []string{spec}
	}
	out := []string{spec}
	for _, m := range f.Mailboxes {
		out = append(out, m.AccessKeyFile, m.SecretKeyFile, m.KeyFile)
	}
	return out
}
