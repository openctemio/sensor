// OpenCTEM Sensor - Universal Security Scanner/Collector Sensor
//
// This sensor supports multiple deployment modes:
//
//  1. ONE-SHOT MODE (CI/CD):
//     openctemio-sensor -tool semgrep -target ./src -push
//
//  2. DAEMON MODE (the default; takes platform commands unless
//     -enable-commands=false, sensor.enable_commands: false or -standalone):
//     SENSOR_API_URL=https://... openctemio-sensor
//     openctemio-sensor -config sensor.yaml
//
// Settings from before the agent -> sensor rename (AGENT_* environment
// variables, -agent-id, the agent: config block) keep working: the SDK
// (pkg/sensorkit) migrates the environment and flags, settings_migration.go
// the config file.
//
// The daemon is the SDK's sensor runtime (sdk-go pkg/sensorkit): this binary
// adds its tools, content and executors; the SDK connects, heartbeats, polls,
// delivers results, renews the key and drains.
//
// For more details, see: docs/architecture/deployment-modes.md
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/sdk-go/pkg/client"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/ctis"
	"github.com/openctemio/sdk-go/pkg/reach"
	"github.com/openctemio/sdk-go/pkg/scopelimit"
	"github.com/openctemio/sdk-go/pkg/sensorkit"
	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
	"github.com/openctemio/sdk-go/pkg/sensorkit/toolhost"
	"github.com/openctemio/sdk-go/pkg/tool"
	"github.com/openctemio/sdk-go/pkg/tool/adapter"
	"github.com/openctemio/sdk-go/pkg/useragent"
	"github.com/openctemio/sensor/internal/content"
	sensorexec "github.com/openctemio/sensor/internal/executor"
	"github.com/openctemio/sensor/internal/git"
	"github.com/openctemio/sensor/internal/lookup"
	"github.com/openctemio/sensor/internal/reachprobe"
	"github.com/openctemio/sensor/internal/scanners"
	"github.com/openctemio/sensor/internal/scanners/importparse"
	"github.com/openctemio/sensor/internal/scanners/nuclei"
	"github.com/openctemio/sensor/internal/toolrun"
	"github.com/openctemio/sensor/internal/tools"
)

const appName = "OpenCTEM Sensor"

// Version is set via ldflags at build time: -ldflags="-X main.Version=..."
// Example: go build -ldflags="-X main.Version=v1.0.0" .
// A release build gets its tag (GoReleaser, docker-publish.yml), `make` a dev
// version "<highest tag>-dev+<sha>" (openctemio/openctem RFC-037). A plain
// `go build` says "dev", never a release number it is not.
var Version = "dev"

// SensorSettings is the sensor: block of the configuration file (agent:
// before the rename; still read, see migrateConfigFile).
type SensorSettings struct {
	Name              string        `yaml:"name"`
	Region            string        `yaml:"region"` // Deployment region (e.g., "us-east-1", "ap-southeast-1")
	ScanInterval      time.Duration `yaml:"scan_interval"`
	CollectInterval   time.Duration `yaml:"collect_interval"`
	HeartbeatInterval time.Duration `yaml:"heartbeat_interval"`
	Verbose           bool          `yaml:"verbose"`

	// Server control. EnableCommands unset: a daemon takes platform
	// commands; false opts out (scheduled scans only).
	EnableCommands      *bool         `yaml:"enable_commands"`
	CommandPollInterval time.Duration `yaml:"command_poll_interval"`
	// DisableDoorbell turns off the heartbeat doorbell: the daemon then polls
	// for commands every command_poll_interval whatever the platform says.
	DisableDoorbell bool `yaml:"disable_doorbell"`
	// MaxJobs caps the commands the daemon runs at once (1-100; 0 or unset:
	// no cap, the slots follow the resources; -max-concurrent and
	// SENSOR_MAX_JOBS override it, see sensorkit.ResolveMaxJobs).
	MaxJobs int `yaml:"max_jobs"`
}

// CommandsEnabled reports whether the daemon takes platform commands (main
// resolves EnableCommands before the daemon starts; unset reads as off).
func (s SensorSettings) CommandsEnabled() bool { return s.EnableCommands != nil && *s.EnableCommands }

// daemonOptions are daemon settings that only exist as flags.
type daemonOptions struct {
	protocol   string
	standalone bool
	outbox     sensorkit.OutboxOverrides
	// keyAutoRenew / noKeyAutoRenew force API-key renewal on / off
	// (-key-autorenew, -key-autorenew=false); with neither, sensorkit
	// decides (SENSOR_KEY_AUTORENEW, else on when the state directory
	// persists). credentialsFile overrides where the renewed key is kept.
	keyAutoRenew    bool
	noKeyAutoRenew  bool
	credentialsFile string
	// toolsNarrowed: the deprecated -tools / SENSOR_TOOLS list narrowed the
	// detected tools; toolsIgnored are its entries that are not installed
	// (or not native tools) and were dropped.
	toolsNarrowed bool
	toolsIgnored  []string
	// shared runs the daemon in shared mode (-shared, else
	// SENSOR_SHARED_MODE=1): the SDK's per-job isolation profile for a
	// sensor that runs jobs of many tenants.
	shared bool
	// localPolicy is the -local-policy file (else SENSOR_LOCAL_POLICY, else
	// /etc/openctem/sensor-policy.yaml when it exists).
	localPolicy string
	// configFindings is what loading the -config file noticed (unknown
	// keys, unset ${VAR}s), reported as config report checks.
	configFindings configFindings
	// tenableSCConfig is the -tenable-sc-config file (else
	// SENSOR_TENABLE_SC_CONFIG, else the TENABLE_SC_* environment, else
	// /etc/openctem/connectors/tenable-sc.yaml when it exists).
	tenableSCConfig string
	// configPath is the -config file (it may hold the API key).
	configPath string
	// jobID makes the daemon run that one command and exit (-job,
	// SENSOR_JOB_ID).
	jobID string
}

// Config represents the sensor configuration.
type Config struct {
	// Sensor settings
	Sensor SensorSettings `yaml:"sensor"`

	// API configuration (uses 'server' in yaml for backward compatibility)
	API struct {
		BaseURL  string        `yaml:"base_url"`
		APIKey   string        `yaml:"api_key"`
		SensorID string        `yaml:"sensor_id"` // For tenant tracking (agent_id before the rename; still read)
		Timeout  time.Duration `yaml:"timeout"`
		// Sensor protocol: auto (default) or v2, which are the same
		// (SENSOR_PROTOCOL). v1 is retired and refused.
		Protocol string `yaml:"protocol"`
	} `yaml:"server"`

	// Outbox: undelivered results kept on disk (sdk-go pkg/sensorkit).
	Outbox sensorkit.OutboxSettings `yaml:"outbox"`

	// RetryQueue is the pre-outbox setting. enabled: true turns the outbox on
	// (also for one-shot runs) and dir is imported from once.
	RetryQueue struct {
		Enabled     bool          `yaml:"enabled"`
		Dir         string        `yaml:"dir"`
		Interval    time.Duration `yaml:"interval"`     // ignored
		MaxAttempts int           `yaml:"max_attempts"` // ignored
		TTL         time.Duration `yaml:"ttl"`          // used as the outbox max age when outbox.max_age is unset
	} `yaml:"retry_queue"`

	// Scanners to run
	Scanners []ScannerConfig `yaml:"scanners"`

	// Collectors to run
	Collectors []CollectorConfig `yaml:"collectors"`

	// Targets
	Targets []string `yaml:"targets"`
}

// ScannerConfig configures a scanner.
type ScannerConfig struct {
	Name    string   `yaml:"name"`   // Preset name or "custom"
	Binary  string   `yaml:"binary"` // Binary path (for custom)
	Args    []string `yaml:"args"`   // Command args (for custom)
	Enabled bool     `yaml:"enabled"`
}

// CollectorConfig configures a collector.
type CollectorConfig struct {
	Name         string        `yaml:"name"`  // e.g., "github", "gitlab"
	Token        string        `yaml:"token"` // API token
	Owner        string        `yaml:"owner"` // Org/user
	Repo         string        `yaml:"repo"`  // Repository (optional - all if empty)
	Enabled      bool          `yaml:"enabled"`
	PollInterval time.Duration `yaml:"poll_interval"` // For daemon mode
}

func main() {
	// A tool run in the sandbox starts as this binary in launcher mode
	// (sdk-go pkg/sensorkit/executor); it confines itself and becomes the tool. This
	// must come before anything else.
	executor.RunLauncherIfRequested()

	// A ported tool's task starts as this binary serving that tool (sdk-go
	// pkg/tool/adapter): "<sensor> __openctem-tool <name>", inside the task
	// sandbox. It never returns then. Also before anything else.
	adapter.Dispatch(builtinTools()...)
	toolrun.Configure("", Version, nil)

	// Every request names this binary and its version next to the SDK's
	// (User-Agent "openctemio-sensor/<version> openctem-sdk-go/<version>"),
	// which the platform records per sensor (api RFC-029 §5.3).
	useragent.SetProduct("openctemio-sensor", Version)

	// `openctemio-sensor tools manifests`: the tool-contract manifests this
	// sensor enforces (tools_cmd.go).
	if len(os.Args) > 1 && os.Args[1] == "tools" {
		os.Exit(runToolsCommand(os.Args[2:], os.Stdout, os.Stderr))
	}

	// `openctemio-sensor health`: how the sensor on this host is doing, from
	// its own report; the images' health check (sdk-go pkg/sensorkit/health).
	if len(os.Args) > 1 && os.Args[1] == "health" {
		os.Exit(sensorkit.HealthCommand(os.Args[2:], os.Stdout, os.Stderr, binName))
	}

	// `openctemio-sensor pair [CODE]`: interactive pairing; the sensor
	// makes its own key and an administrator approves it (pair_cmd.go).
	if len(os.Args) > 1 && os.Args[1] == "pair" {
		os.Exit(runPairCommand(os.Args[2:], os.Stdout, os.Stderr, defaultPairDeps))
	}

	// `openctemio-sensor install URL`: the script that installs this image
	// on its host (install_cmd.go).
	if len(os.Args) > 1 && os.Args[1] == "install" {
		os.Exit(runInstallCommand(os.Args[2:], os.Stdout, os.Stderr, defaultInstallDeps))
	}

	// `openctemio-sensor seccomp-profile`: the container seccomp profile of
	// this release, for the install commands (seccomp_cmd.go).
	if len(os.Args) > 1 && os.Args[1] == "seccomp-profile" {
		os.Exit(runSeccompProfileCommand(os.Args[2:], os.Stdout, os.Stderr))
	}

	// `openctemio-sensor edge …`: edge mode, outside the network, results
	// through a mailbox (edge_cmd.go).
	if len(os.Args) > 1 && os.Args[1] == "edge" {
		os.Exit(runEdgeCommand(os.Args[2:], os.Stdout, os.Stderr, defaultEdgeDeps))
	}

	// `openctemio-sensor edge-relay …`: the relay host's mailbox file
	// (edge_relay_cmd.go).
	if len(os.Args) > 1 && os.Args[1] == "edge-relay" {
		os.Exit(runEdgeRelayCommand(os.Args[2:], os.Stdout, os.Stderr, defaultEdgeDeps))
	}

	// `openctemio-sensor policy …`: the local policy tools (policy_cmd.go).
	if len(os.Args) > 1 && os.Args[1] == "policy" {
		os.Exit(runPolicyCommand(os.Args[2:], os.Stdout, os.Stderr))
	}

	// CLI flags
	configPath := flag.String("config", "", "Path to config file")
	tool := flag.String("tool", "", "Tool to run (semgrep, trivy-fs, betterleaks, etc.)")
	toolsFlag := flag.String("tools", "", "One-shot: comma-separated list of tools to run. Daemon: deprecated, only narrows the detected tools (or SENSOR_TOOLS env); use the local policy's tools.allow")
	target := flag.String("target", ".", "Target directory to scan")
	apiURL := flag.String("api-url", "", "API base URL (or SENSOR_API_URL env)")
	apiKey := flag.String("api-key", "", "API key for authentication (or SENSOR_API_KEY env)")
	sensorID := flag.String("sensor-id", "", "Sensor ID for tracking (or SENSOR_ID env)")
	_ = flag.String("agent-id", "", "Deprecated: use -sensor-id (still applied, with a warning)")
	push := flag.Bool("push", false, "Push results to API")
	daemon := flag.Bool("daemon", false, "Deprecated: the daemon is the default mode (one-shot when -tool, -target, -push, -json or -output is given); -daemon=false forces one run")
	enableCommands := flag.Bool("enable-commands", false, "Deprecated: a daemon takes platform commands by default; -enable-commands=false (or sensor.enable_commands: false, or -standalone) opts out")
	standalone := flag.Bool("standalone", false, "Standalone mode - no server communication")
	verbose := flag.Bool("verbose", false, "Verbose output")
	listTools := flag.Bool("list-tools", false, "List available tools")
	showVersion := flag.Bool("version", false, "Show version")
	outputJSON := flag.Bool("json", false, "Output results as JSON")
	outputFile := flag.String("output", "", "Output file path (instead of stdout)")
	checkTools := flag.Bool("check-tools", false, "Check if required tools are installed and show installation instructions")
	installTools := flag.Bool("install-tools", false, "Interactively install missing tools (requires sudo for some tools)")

	// Results delivery
	protocolFlag := flag.String("protocol", "", "Sensor protocol: auto (default) or v2, which are the same; v1 is retired and refused (or SENSOR_PROTOCOL env)")
	outboxDir := flag.String("outbox-dir", "", "Outbox directory for undelivered results (default "+sensorkit.DefaultOutboxDir+", or SENSOR_OUTBOX_DIR env)")
	outboxStatus := flag.Bool("outbox-status", false, "Print the outbox state (pending results, dead letters) and exit")
	outboxRequeue := flag.Bool("outbox-requeue-dead", false, "Move the outbox's dead letters back to pending (after fixing the cause) and exit")
	enableRetryQueue := flag.Bool("retry-queue", false, "Deprecated: turns the outbox on for a one-shot run (or RETRY_QUEUE=true)")
	retryQueueDir := flag.String("retry-dir", "", "Deprecated: an old retry-queue directory to import results from once (or RETRY_DIR env)")

	// Region flag
	region := flag.String("region", "", "Deployment region (or SENSOR_REGION, AWS_REGION env)")

	// Removed platform mode (/api/v1/platform/register|lease|poll, which the
	// API no longer serves). The flags stay defined so an old command line
	// gets an explanation instead of "flag provided but not defined".
	platformMode := flag.Bool("platform", false, "Removed: platform mode is gone; run the daemon (the default mode)")
	for _, name := range removedPlatformFlags {
		flag.String(name, "", "Removed with platform mode; ignored")
	}
	sensorName := flag.String("name", "", "Sensor name, or SENSOR_NAME env (auto-generated if not specified)")
	maxConcurrent := flag.Int("max-concurrent", 0, "Cap on concurrent jobs, 1-100 (or "+sensorkit.EnvMaxJobs+" env, sensor.max_jobs in the config file). Default: no cap (slots follow the CPU, memory and tool costs)")
	credentialsFile := flag.String("credentials", "", "Path to the credentials file the renewed API key is kept in (daemon default: sensor-credentials.json in SENSOR_STATE_DIR, /var/lib/openctem/state, where a ~/.openctem one is moved)")

	for _, name := range removedPlatformBoolFlags {
		flag.Bool(name, false, "Removed with platform mode; ignored")
	}
	keyAutoRenew := flag.Bool("key-autorenew", false, "Renew the sensor API key before expiry and when the platform asks; -key-autorenew=false turns it off (or SENSOR_KEY_AUTORENEW=true|false). Daemon default: on when the state directory (SENSOR_STATE_DIR, /var/lib/openctem/state) is on a persistent volume, else off. The renewed key is kept in the -credentials file")
	shared := flag.Bool("shared", false, "Daemon: shared mode, for a sensor that runs jobs of many tenants (or SENSOR_SHARED_MODE=1): the tool sandbox, network confinement and a local policy are required, no writable state is shared between jobs, and private targets stay refused unless the operator allows them and the job's zone contains them")
	disableDoorbell := flag.Bool("disable-doorbell", false, "Daemon: ignore the heartbeat doorbell and poll for commands on a fixed interval")
	jobFlag := flag.String("job", "", "Run the one platform command with this id and exit (a Kubernetes Job; or "+sensorkit.EnvJobID+" env). Always the daemon with platform commands; mount the outbox on a persistent volume")
	localPolicy := flag.String("local-policy", "", "Daemon: the sensor-local policy file the network owner wrote, read-only (or "+core.EnvLocalPolicy+" env; default "+core.DefaultLocalPolicyPath+" when it exists). Jobs outside it are refused whatever the platform sends; a policy that cannot be loaded stops the sensor")
	tenableSCConfig := flag.String("tenable-sc-config", "", "Removed: the Tenable.sc connector moved to ghcr.io/openctemio/connector-tenable (kept so an old command line still starts; prints a notice)")
	contentStatus := flag.Bool("content-status", false, "Print the managed scanner content (trivy DB, nuclei templates, semgrep rules) and exit")
	contentRefresh := flag.Bool("content-refresh", false, "Refresh the managed scanner content now, print it and exit (-content-force downloads even unchanged content)")
	contentForce := flag.Bool("content-force", false, "With -content-refresh: download even when the source offers the installed version")

	flag.Usage = func() {
		mainUsage(flag.CommandLine.Output())
		flag.PrintDefaults()
	}
	flag.Parse()
	// AGENT_* environment variables and -agent-id: applied to their new
	// names with a warning; both names set to different values exits 2.
	if err := sensorkit.MigrateSettings(flag.CommandLine); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(2)
	}

	if *showVersion {
		fmt.Printf("%s version %s\n", appName, Version)
		os.Exit(0)
	}

	if *listTools {
		fmt.Println("Available scanners:")
		fmt.Println()
		fmt.Println("  Native scanners (recommended), with the state of their binary here:")
		for _, n := range nativeTools {
			state := "built in"
			if !n.builtin {
				state = probeTool(n.name).Describe()
			}
			fmt.Printf("    %-15s - %-45s [%s]\n", n.name, n.description, state)
		}
		fmt.Println()
		fmt.Println("Usage examples:")
		fmt.Println("  openctemio-sensor -tool semgrep -target ./src -push")
		fmt.Println("  openctemio-sensor -tools semgrep,betterleaks,trivy -target . -push")
		fmt.Println("  openctemio-sensor -config sensor.yaml   (daemon: the default mode)")
		fmt.Println()
		fmt.Println("Check tool installation:")
		fmt.Println("  openctemio-sensor -check-tools")
		fmt.Println("  openctemio-sensor -install-tools")
		os.Exit(0)
	}

	if *contentStatus || *contentRefresh {
		os.Exit(runContentCommand(getEnvOrFlag(*toolsFlag, "SENSOR_TOOLS"), *contentRefresh, *contentForce, *verbose))
	}

	if *checkTools || *installTools {
		tools.CheckAndReport(context.Background(), os.Stdout, *installTools)
		os.Exit(0)
	}

	// The first SIGINT/SIGTERM cancels ctx: a daemon drains (running scans
	// get a grace period, then go back to the platform); a second one exits
	// at once (130).
	ctx, cancel := sensorkit.SignalContext(context.Background(), os.Stdout)
	defer cancel()

	maxJobsFlag := sensorkit.MaxJobsSetting{Source: "-max-concurrent", Value: *maxConcurrent, Set: flagWasSet(flag.CommandLine, "max-concurrent")}

	if *platformMode {
		fmt.Fprint(os.Stderr, platformModeRemovedMessage)
		os.Exit(2)
	}

	// Load config or use CLI flags
	var cfg Config
	var findings configFindings
	if *configPath != "" {
		var err error
		if findings, err = loadConfigChecked(*configPath, &cfg); err != nil {
			fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
			os.Exit(1)
		}
		findings.warn(os.Stderr)
	} else {
		// Build config from CLI flags
		cfg.Sensor.Verbose = *verbose
		cfg.Sensor.ScanInterval = 1 * time.Hour
		cfg.Sensor.HeartbeatInterval = 1 * time.Minute
		cfg.Sensor.CommandPollInterval = 30 * time.Second

		// API config from flags or env
		cfg.API.BaseURL = getEnvOrFlag(*apiURL, sensorkit.EnvAPIURL)
		cfg.API.APIKey = getEnvOrFlag(*apiKey, sensorkit.EnvAPIKey)
		cfg.API.SensorID = getEnvOrFlag(*sensorID, "SENSOR_ID")

	}

	// Override config file values with CLI flags and env vars (if specified)
	// Priority: CLI flag > env var > config file
	if url := getEnvOrFlag(*apiURL, sensorkit.EnvAPIURL); url != "" {
		cfg.API.BaseURL = url
	}
	if key := getEnvOrFlag(*apiKey, sensorkit.EnvAPIKey); key != "" {
		cfg.API.APIKey = key
	}
	if aid := getEnvOrFlag(*sensorID, "SENSOR_ID"); aid != "" {
		cfg.API.SensorID = aid
	}
	if r := getEnvOrFlag(*region, sensorkit.EnvRegion); r != "" {
		cfg.Sensor.Region = r
	}
	// -name / SENSOR_NAME: only platform mode read it before, so the
	// daemon silently ignored it and named itself sensor-<hostname>.
	if n := getEnvOrFlag(*sensorName, "SENSOR_NAME"); n != "" {
		cfg.Sensor.Name = n
	}
	if *verbose {
		cfg.Sensor.Verbose = true
	}
	if *disableDoorbell {
		cfg.Sensor.DisableDoorbell = true
	}
	// One job, then exit: a daemon that takes no other work.
	jobID := resolveJobID(*jobFlag)
	if jobID != "" {
		if *standalone {
			fmt.Fprintf(os.Stderr, "Error: -job runs a platform command; it cannot run -standalone\n")
			os.Exit(2)
		}
	}
	// The mode: the daemon with platform commands unless the command line
	// asks for one run (or opts out of commands).
	daemonMode, warns := resolveDaemonMode(flag.CommandLine, *daemon, jobID, os.Getenv)
	commandsOn, cmdWarns := resolveCommands(flag.CommandLine, *enableCommands, cfg.Sensor.EnableCommands, *standalone, daemonMode)
	if jobID != "" {
		commandsOn = true
	}
	cfg.Sensor.EnableCommands = &commandsOn
	warns = append(append(warns, cmdWarns...), ignoredFlagWarnings(flag.CommandLine)...)
	for _, w := range warns {
		fmt.Fprintf(os.Stderr, "Warning: %s\n", w)
	}
	maxJobs, err := sensorkit.ResolveMaxJobs(maxJobsFlag,
		sensorkit.MaxJobsSetting{Source: "sensor.max_jobs", Value: cfg.Sensor.MaxJobs, Set: cfg.Sensor.MaxJobs != 0})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(2)
	}
	cfg.Sensor.MaxJobs = maxJobs
	// Outbox inspection needs no platform, scanner or credentials.
	if *outboxStatus || *outboxRequeue {
		plan, err := sensorkit.ResolveOutbox(cfg.Outbox, sensorkit.OutboxOverrides{Dir: *outboxDir}, true)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(sensorkit.OutboxCommand(plan, *outboxRequeue, os.Stdout, os.Stderr))
	}
	cfg.Targets = resolveTargets(cfg.Targets, *target, flagWasSet(flag.CommandLine, "target"),
		daemonMode && commandsOn)

	// A server-controlled daemon is useless without the platform: say so
	// instead of starting a daemon that never polls. Without SENSOR_API_KEY it uses
	// its paired identity, or pairs on first start (api RFC-052).
	if daemonMode && !*standalone && commandsOn {
		if err := sensorkit.CheckDaemonCredentials(cfg.API.BaseURL, daemonCredentialsHelp); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(2)
		}
	}

	// The scanners: the config file's, -tool, or (the daemon) every native
	// scanner installed here, narrowed by the deprecated SENSOR_TOOLS /
	// -tools list. The platform learns them from the heartbeat; nobody
	// declares them there.
	toolList := getEnvOrFlag(*toolsFlag, "SENSOR_TOOLS")
	scannerList, toolSource, toolsIgnored := selectScanners(ctx, toolSelection{
		configured: cfg.Scanners,
		tool:       *tool,
		toolList:   toolList,
		daemon:     daemonMode,
	}, scannerInstalled)
	cfg.Scanners = scannerList
	reportToolSelection(os.Stdout, os.Stderr, toolSource, scannerNames(cfg.Scanners), toolsIgnored)

	// Validate required fields
	if len(cfg.Scanners) == 0 && len(cfg.Collectors) == 0 && !commandsOn {
		fmt.Fprintf(os.Stderr, "Error: No scanners or collectors configured.\n")
		fmt.Fprintf(os.Stderr, "Use -tool, -tools, or -config to specify what to run.\n")
		fmt.Fprintf(os.Stderr, "Use -list-tools to see available scanners.\n")
		os.Exit(1)
	}

	// Scan-target switches the SDK would otherwise misread silently: a value
	// it does not recognize (SENSOR_ALLOW_PRIVATE_TARGETS=true) or the sensor
	// and pre-rename names set to different values. Refuse to start rather
	// than refuse every private target later.
	if err := core.CheckEnv(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Results delivery: protocol and outbox (sdk-go pkg/sensorkit).
	protocol, err := sensorkit.ResolveProtocol(*protocolFlag, cfg.API.Protocol)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	if cfg.Outbox.MaxAge == 0 {
		cfg.Outbox.MaxAge = cfg.RetryQueue.TTL
	}
	outboxOverrides := sensorkit.OutboxOverrides{
		Dir:              *outboxDir,
		LegacyRetryQueue: *enableRetryQueue || cfg.RetryQueue.Enabled,
		LegacyRetryDir:   firstNonEmpty(*retryQueueDir, cfg.RetryQueue.Dir),
	}

	// Determine mode and run
	if daemonMode {
		if *push && !*standalone && (cfg.API.BaseURL == "" || cfg.API.APIKey == "") {
			warnPushWithoutCredentials()
		}
		runDaemon(ctx, &cfg, daemonOptions{
			protocol:        protocol,
			standalone:      *standalone,
			outbox:          outboxOverrides,
			keyAutoRenew:    *keyAutoRenew,
			noKeyAutoRenew:  flagWasSet(flag.CommandLine, "key-autorenew") && !*keyAutoRenew,
			credentialsFile: *credentialsFile,
			toolsNarrowed:   toolSource == toolSourceNarrowed,
			toolsIgnored:    toolsIgnored,
			shared:          *shared,
			localPolicy:     *localPolicy,
			configPath:      *configPath,
			tenableSCConfig: *tenableSCConfig,
			configFindings:  findings,
			jobID:           jobID,
		})
		return
	}

	obPlan, err := sensorkit.ResolveOutbox(cfg.Outbox, outboxOverrides, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	// One-shot runs (CI) sandbox their tools only when asked
	// (SENSOR_SANDBOX=auto|required); a daemon does by default.
	if err := oneShotSandbox(*configPath, obPlan.Config.Dir); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(2)
	}

	// CI scanning lives in openctemio/ci (openctem-ci, per-tool images, the
	// GitHub Action and GitLab templates); a one-shot run in a CI job says so.
	if inCI(os.Getenv) {
		fmt.Fprintln(os.Stderr, ciMovedNotice)
	}

	// Create API client (unless standalone).
	var apiClient *client.Client
	var pusher core.Pusher
	if !*standalone && cfg.API.BaseURL != "" && cfg.API.APIKey != "" {
		apiClient = client.New(&client.Config{
			BaseURL:  cfg.API.BaseURL,
			APIKey:   cfg.API.APIKey,
			SensorID: cfg.API.SensorID,
			Timeout:  cfg.API.Timeout,
			Verbose:  cfg.Sensor.Verbose,
			Protocol: protocol,
		})
		pusher = apiClient

		// The outbox is off for a one-shot run unless asked for
		// (SENSOR_OUTBOX=on, -retry-queue).
		if err := sensorkit.EnableOutbox(apiClient, obPlan, cfg.Sensor.Verbose, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintf(os.Stderr, "Error: outbox: %v\n", err)
			os.Exit(1)
		}
		if cfg.Sensor.Verbose {
			fmt.Printf("  Sensor protocol: %s\n", protocol)
		}

		if err := pusher.TestConnection(ctx); err != nil {
			// Use SDK error helpers for better error messages
			if core.AuthFailureStatus(err) != 0 {
				// A one-shot (CI) run fails fast with a distinct code.
				fmt.Fprintf(os.Stderr, "Error: %s (exit code %d)\n", core.AuthFailureAdvice(err, apiClient.APIKeyHint()), sensorkit.ExitAuthRejected)
				os.Exit(sensorkit.ExitAuthRejected)
			} else if client.IsRateLimitError(err) {
				fmt.Printf("Warning: Rate limited - will retry with backoff\n")
			} else {
				fmt.Printf("Warning: Could not connect to OpenCTEM API: %v\n", err)
			}
		} else if cfg.Sensor.Verbose {
			fmt.Println("✓ Connected to API")
			if cfg.API.SensorID != "" {
				fmt.Printf("  Sensor ID: %s\n", cfg.API.SensorID)
			}
		}
	} else if *push && !*standalone {
		warnPushWithoutCredentials()
	}

	runOnce(ctx, &cfg, apiClient, pusher, *push, *outputJSON, *outputFile)
}

// warnPushWithoutCredentials says that -push has nowhere to push to.
func warnPushWithoutCredentials() {
	fmt.Fprintf(os.Stderr, "Warning: -push specified but no API credentials provided.\n")
	fmt.Fprintf(os.Stderr, "Use -api-url and -api-key, or set SENSOR_API_URL and SENSOR_API_KEY env vars.\n")
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// resolveTargets decides what the sensor scans on its own (one-shot run, or a
// daemon's scheduled scans). An explicit -target wins, then the config file's
// targets. Otherwise a one-shot run or a standalone daemon scans the current
// directory, but a daemon that takes platform commands scans
// nothing by itself: it runs only what the server dispatches. Defaulting it to
// "." made every such daemon scan its working directory with every configured
// scanner at start and hourly — nuclei included, which registers with an
// external interaction server.
func resolveTargets(configured []string, flagTarget string, flagSet, serverControlled bool) []string {
	switch {
	case flagSet:
		return []string{flagTarget}
	case len(configured) > 0:
		return configured
	case serverControlled:
		return nil
	default:
		return []string{flagTarget}
	}
}

// flagWasSet reports whether the named flag was given on the command line.
func flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// resolveJobID is the -job flag, else SENSOR_JOB_ID ("" none).
func resolveJobID(flagVal string) string {
	return strings.TrimSpace(getEnvOrFlag(flagVal, sensorkit.EnvJobID))
}

func getEnvOrFlag(flagVal, envName string) string {
	if flagVal != "" {
		return flagVal
	}
	return os.Getenv(envName)
}

// loadConfig reads the -config file: environment variables are expanded,
// then it is decoded (see loadConfigChecked for what it notices).
func loadConfig(path string, cfg *Config) error {
	_, err := loadConfigChecked(path, cfg)
	return err
}

func runOnce(ctx context.Context, cfg *Config, apiClient *client.Client, pusher core.Pusher, push, outputJSON bool, outputFile string) {
	// Ported tools run in runner mode (a one-shot run has no local policy:
	// its tasks are admitted by their manifests).
	toolrun.SetAdmission(nil, tool.Runner)
	// Content a daemon on this host installed (internal/content) is used
	// as is; a one-shot run never downloads content itself. Reports carry
	// the content their scan used (CTIS tool.content).
	contentMgr, err := newContentManager(cfg.Scanners, cfg.Sensor.Verbose, true)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	parsers := newParserRegistryWith(contentMgr)
	var allReports []*ctis.Report
	// scanFailures counts scanners that failed to run or whose output could
	// not be parsed: any makes the run exit 1.
	scanFailures := 0

	for _, scannerCfg := range cfg.Scanners {
		if !scannerCfg.Enabled {
			continue
		}
		scanner, err := getScanner(scannerCfg, cfg.Sensor.Verbose)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error creating scanner %s: %v\n", scannerCfg.Name, err)
			continue
		}
		scanner = contentMgr.WrapScanner(scanner)
		installed, version, err := scanner.IsInstalled(ctx)
		if err != nil || !installed {
			fmt.Fprintf(os.Stderr, "Scanner %s skipped: %s\n", scanner.Name(), unavailableReason(ctx, scannerCfg, err))
			continue
		}
		if cfg.Sensor.Verbose {
			fmt.Printf("[%s] Version: %s\n", scanner.Name(), version)
		}

		for _, target := range cfg.Targets {
			fmt.Printf("[%s] Scanning %s...\n", scanner.Name(), target)
			result, err := scanner.Scan(ctx, target, &core.ScanOptions{TargetDir: target, Verbose: cfg.Sensor.Verbose})
			if err != nil {
				fmt.Fprintf(os.Stderr, "[%s] Scan failed: %v\n", scanner.Name(), err)
				scanFailures++
				continue
			}
			fmt.Printf("[%s] Completed in %dms\n", scanner.Name(), result.DurationMs)

			// No output means the scanner found nothing; output no parser
			// recognizes is a failure, never "0 findings".
			if len(bytes.TrimSpace(result.RawOutput)) == 0 {
				fmt.Printf("[%s] No output: nothing found\n", scanner.Name())
				continue
			}
			parser, err := parsers.ForScanner(scanner.Name(), result.RawOutput)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[%s] %v\n", scanner.Name(), err)
				scanFailures++
				continue
			}

			assetType, assetValue := detectAsset(target)
			branch := git.DetectBranch(target)
			// Branch context lets the platform keep a branch-aware finding
			// lifecycle. IsDefaultBranch fails safe: true only when the
			// repository's default branch was positively matched.
			var branchInfo *ctis.BranchInfo
			if branch != "" {
				def := git.DetectDefaultBranch(target)
				branchInfo = &ctis.BranchInfo{Name: branch, IsDefaultBranch: def != "" && branch == def}
			}
			if cfg.Sensor.Verbose && assetValue != "" {
				fmt.Printf("[%s] Asset: %s (%s)\n", scanner.Name(), assetValue, assetType)
			}

			report, err := parser.Parse(ctx, result.RawOutput, &core.ParseOptions{
				ToolName:   scanner.Name(),
				AssetType:  assetType,
				AssetValue: assetValue,
				Branch:     branch,
				BranchInfo: branchInfo,
				BasePath:   target, // For reading snippets from source files
			})
			if err != nil {
				fmt.Fprintf(os.Stderr, "[%s] Parse error: %v\n", scanner.Name(), err)
				scanFailures++
				continue
			}
			// Every report states its coverage (CTIS spec 4.5): full only
			// for a completed scan of the repository root on its default
			// branch, which lets the platform resolve findings no longer
			// reported; anything else is partial (fail safe).
			report.Metadata.CoverageType = coverageType(branchInfo, git.IsRepoRoot(target), result.Error)
			allReports = append(allReports, report)
			if !outputJSON {
				printSummary(scanner.Name(), report)
			}
			if push && pusher != nil && len(report.Findings) > 0 {
				if _, err := pusher.PushFindings(ctx, report); err != nil {
					fmt.Fprintf(os.Stderr, "[%s] Push failed: %v\n", scanner.Name(), err)
					scanFailures++
				}
			}
		}
	}

	// With an outbox (SENSOR_OUTBOX=on), deliver what is queued before
	// exiting; what cannot be delivered stays on disk for the next run.
	if apiClient != nil {
		sensorkit.FlushOutbox(apiClient, time.Minute, os.Stderr)
		_ = apiClient.Close()
	}

	if outputJSON && len(allReports) > 0 {
		data, err := json.MarshalIndent(allReports, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error formatting output: %v\n", err)
			os.Exit(1)
		}
		if outputFile != "" {
			if err := os.WriteFile(outputFile, data, 0600); err != nil {
				fmt.Fprintf(os.Stderr, "Error writing output file: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("Results written to %s\n", outputFile)
		} else {
			fmt.Println(string(data))
		}
	}
	if scanFailures > 0 {
		os.Exit(1)
	}
}

// runDaemon runs the daemon on the SDK's sensor runtime (pkg/sensorkit):
// this function only adds what is this sensor's own (its scanners, parsers,
// scanner content, scan workspace and validation executor).
func runDaemon(ctx context.Context, cfg *Config, opts daemonOptions) {
	// Before anything touches the data directory: one clear message when its
	// user cannot write it (a bind mount owned by another uid).
	preflightDataDirs()

	sensorName := cfg.Sensor.Name
	if sensorName == "" {
		hostname, _ := os.Hostname()
		sensorName = fmt.Sprintf("sensor-%s", hostname)
	}

	// The sensor-local policy (api RFC-040 §5.7): read once, read-only; the
	// platform cannot change it. One that cannot be loaded stops the sensor.
	localPolicy, err := core.LoadLocalPolicy(core.LocalPolicyOptions{Path: opts.localPolicy})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(2)
	}

	if found := legacyTenableSettings(opts.tenableSCConfig, os.Environ(), fileExists); len(found) > 0 {
		fmt.Fprintf(os.Stderr, "Notice: %s (found: %s)\n", connectorMovedMessage, strings.Join(found, ", "))
	}

	// Scanner content: refreshed, verified and swapped by the sensor; scans
	// run on the version current when they start.
	contentMgr, err := newContentManager(cfg.Scanners, cfg.Sensor.Verbose, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	kitOpts := sensorkit.Options{
		Name:                sensorName,
		Version:             Version,
		Region:              cfg.Sensor.Region,
		APIURL:              cfg.API.BaseURL,
		APIKey:              cfg.API.APIKey,
		SensorID:            cfg.API.SensorID,
		Protocol:            opts.protocol,
		Timeout:             cfg.API.Timeout,
		Standalone:          opts.standalone,
		CredentialsHelp:     daemonCredentialsHelp,
		DisableCommands:     !cfg.Sensor.CommandsEnabled(),
		CommandPollInterval: cfg.Sensor.CommandPollInterval,
		DisableDoorbell:     cfg.Sensor.DisableDoorbell,
		MaxJobs:             cfg.Sensor.MaxJobs,
		// No SDK allowlist: the scanners are already selected (config,
		// -tool, detection narrowed by SENSOR_TOOLS), and an allowlist
		// would drop the built-ins (reach-probe, rdap, asn). Narrowing is
		// the local policy's tools.allow.
		Tools:             []string{},
		Targets:           cfg.Targets,
		ScanInterval:      cfg.Sensor.ScanInterval,
		CollectInterval:   cfg.Sensor.CollectInterval,
		HeartbeatInterval: cfg.Sensor.HeartbeatInterval,
		Outbox:            cfg.Outbox,
		OutboxOverrides:   opts.outbox,
		LocalPolicy:       localPolicy,
		// Tools never read the sensor's configuration (its API key) or a
		// Tenable.sc connector config left from older releases (its keys);
		// the kit adds its own
		// credentials file, outbox and policy.
		ProtectedPaths:  protectedConfigPaths(opts),
		KeyAutoRenew:    opts.keyAutoRenew,
		NoKeyAutoRenew:  opts.noKeyAutoRenew,
		CredentialsFile: opts.credentialsFile,
		Verbose:         cfg.Sensor.Verbose,
		// Scheduled scans file their findings on the scanned repository, as
		// one-shot runs do: protocol v2 rejects findings without an asset.
		AssetResolver: func(_, target string) (ctis.AssetType, string) {
			return detectAsset(target)
		},
		// Dispatched scans name the repository of a filesystem target;
		// network scanners' parsers name their assets from the output.
		CommandAssetResolver: func(_, target string) (ctis.AssetType, string) {
			if !filepath.IsAbs(target) {
				return "", ""
			}
			return detectAsset(target)
		},
		UnavailableReason: func(ctx context.Context, name string, checkErr error) string {
			return unavailableReason(ctx, configuredScanner(cfg.Scanners, name), checkErr)
		},
		// Every setting this sensor reads is declared: the config report
		// lists their presence (never a value) and names unknown SENSOR_*
		// variables, with a "did you mean".
		Settings:         sensorSettings(),
		ReportUnknownEnv: true,
	}
	if contentMgr != nil {
		kitOpts.Content = daemonContent{contentMgr}
	}

	// The scan workspace: filesystem targets of dispatched code scans
	// (betterleaks, semgrep, trivy fs) must resolve inside it.
	var workspace *sensorexec.Workspace
	runsCommands := cfg.Sensor.CommandsEnabled() && !opts.standalone && cfg.API.BaseURL != ""
	if runsCommands {
		cwd, _ := os.Getwd()
		ws, wsErr := sensorexec.WorkspaceFromEnv(lookupScanRoots, cwd)
		if wsErr != nil {
			fmt.Fprintf(os.Stderr, "Warning: filesystem scan targets are disabled: %v\n", wsErr)
		}
		workspace = ws
		// Code-scanner targets are confined to the scan workspace; the SDK
		// executor re-checks every target against the same roots (and logs
		// them as the scan workspace).
		kitOpts.ScanTargetPolicy = sensorexec.ScanTargetPolicy(workspace)
		if roots := workspace.Roots(); len(roots) > 0 {
			kitOpts.WorkDir = roots[0]
		}
	}

	shared, err := sharedMode(opts.shared)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(2)
	}
	kitOpts.Shared = shared
	if relayProfile() {
		// The relay image serves the feed relay only (relay_profile.go).
		kitOpts.CommandTypes = relayCommandTypes
	}
	kit, err := sensorkit.New(kitOpts)
	sensorkit.Exit(err)
	if err := inProcessUnconfined(executor.Current().Status()); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(2)
	}
	opts.configFindings.report(kit)
	reportDaemonChecks(kit, cfg, opts, os.Stderr)
	if relayProfile() {
		runRelay(ctx, kit, opts)
		return
	}
	reportLookupChecks(kit, lookup.DefaultCacheRoot())
	// The validating executor, when commands run: a policy reload updates it.
	var validating *sensorexec.ValidatingCommandExecutor

	// A daemon that runs commands always serves validation (the validating
	// executor wraps every command).
	if cfg.Sensor.CommandsEnabled() {
		kit.Tools().AddCapabilities("validate")
		// Every template-driven scanner here (nuclei, betterleaks,
		// opengrep, semgrep) honors the job's rule sources: platform only,
		// the organization's rules only, or both in one run.
		kit.Tools().AddCapabilities(core.CapabilityRuleSources)
		// The budget of a job's signed statement is read (the platform may
		// send one; it can only lower the sensor's level), and the tools
		// that send requests to a job's targets run under the resulting
		// per-host budget: nuclei, its re-verification and retests, httpx,
		// katana, webguess, webshot and svcdetect (internal/toolrun/
		// traffic.go; the port scan is paced in packets per second, and
		// DNS, passive lookups and code scans send nothing to the targets).
		// What holds the budget on each path is in docs/REFERENCE.md,
		// "Per-host budget".
		advertiseHostBudget(kit.Tools(), kit.VerifiesJobs())
	}
	if scopeLimitsEnforced() {
		kit.Tools().AddCapabilities(scopelimit.Capability)
	}
	if netConfined() {
		kit.Tools().AddCapabilities(executor.CapabilityNetConfined)
	}
	// The isolation backends this sensor really has, proven by a confined
	// task each (a start-up probe, never a setting): isolation.strong@1 is
	// advertised only when a strong backend passed. None ships yet, so the
	// probe proves the process sandbox and no sensor reports it today.
	kit.ProbeIsolation(context.Background(), strongIsolationBackends()...)
	// Proxy pools: egress.upstream@1 and egress.validate@1 when pools are
	// accepted, egress.host-direct@1 for SENSOR_SCAN_EGRESS=direct-only;
	// the platform's Test button (proxy.test@1) is served where pools are.
	kit.Tools().AddCapabilities(egressCapabilities(kit, cfg.Sensor.CommandsEnabled())...)
	if cfg.Sensor.CommandsEnabled() {
		kit.ServeProxyTest()
	}
	// Feed relay (api RFC-142): on by default on a shared (platform) sensor
	// with a pinned job-signing key, so a platform with no outbound access
	// still gets the signed feeds. SENSOR_FEED_RELAY=0 turns it off, 1
	// requires it (a usage error on a sensor that cannot relay).
	_, err = kit.ServeFeedRelay()
	sensorkit.Exit(err)
	// Edge relay (research/544): with SENSOR_EDGE_MAILBOXES set, the sensor
	// carries sealed edge objects between those mailboxes and the platform
	// in signed connector_sync commands. It holds no link key.
	if boxes, err := edgeRelayMailboxes(os.Getenv); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(2)
	} else if boxes != nil && !kit.ServeEdgeRelay(boxes) {
		fmt.Fprintf(os.Stderr, "Error: %s is set but this sensor has no platform connection to carry edge objects over\n", sensorkit.EnvEdgeMailboxes)
		os.Exit(2)
	}
	// CT lookups (lookup.ct@1): on by default on the same sensors as the
	// feed relay, so a platform with no outbound access still monitors
	// Certificate Transparency. SENSOR_CT_LOOKUP=0 turns them off, 1
	// requires them (a usage error on a sensor that cannot serve them).
	_, err = kit.ServeCTLookup()
	sensorkit.Exit(err)
	// DNS posture lookups (check.dns_posture@1): on by default on the same
	// sensors, so the platform needs no DNS access of its own for them.
	// SENSOR_DNS_POSTURE=0 turns them off, 1 requires them.
	sensorkit.Exit(serveDNSPosture(kit, postureResolver))
	if httpIdentityApplied() {
		// One capability for the whole feature: the job's identification on
		// every request, its locked names, the owner's local http.headers,
		// the query parameter where a tool carries it, and the report of
		// what was sent. The second adds the required identification
		// (refused where it cannot be carried) and User-Agent rotation.
		kit.Tools().AddCapabilities(toolhost.CapabilityHTTPIdentity, toolhost.CapabilityHTTPIdentityRequired)
	}
	// Native-format parsers: betterleaks, semgrep, trivy and nuclei emit
	// their own formats; a scanner whose output no parser reads fails its
	// command rather than reporting 0 findings.
	for _, p := range scannerParsers() {
		kit.AddParser(contentMgr.WrapParser(p))
	}
	// The scanners, in the configured order: every heartbeat reports them
	// (missing ones as not installed), dispatched scans run them under their
	// configured name too ("trivy-fs" runs the "trivy" scanner).
	aliases := map[string][]string{}
	nucleiEnabled := false
	for _, scannerCfg := range cfg.Scanners {
		if !scannerCfg.Enabled {
			continue
		}
		scanner, err := getScanner(scannerCfg, cfg.Sensor.Verbose)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error creating scanner %s: %v\n", scannerCfg.Name, err)
			continue
		}
		if scannerCfg.Name != scanner.Name() {
			aliases[scanner.Name()] = append(aliases[scanner.Name()], scannerCfg.Name)
		}
		var caps []string
		if core.CanonicalScannerName(scannerCfg.Name) == "trivy-image" {
			// A trivy image scan is a container scan whatever its scanner
			// list says.
			caps = append(caps, "container")
		}
		if cfg.Sensor.CommandsEnabled() && scanner.Name() == "nuclei" {
			caps = append(caps, "validate:nuclei")
			nucleiEnabled = true
		}
		kit.AddScanner(contentMgr.WrapScanner(scanner), sensorkit.As(scannerCfg.Name), sensorkit.WithCapabilities(caps...))
	}
	if runsCommands {
		addReachProbe(kit, nil)
	}
	for _, collectorCfg := range cfg.Collectors {
		if !collectorCfg.Enabled {
			continue
		}
		collector, err := getCollector(collectorCfg, cfg.Sensor.Verbose)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error creating collector %s: %v\n", collectorCfg.Name, err)
			continue
		}
		kit.AddCollector(collector)
	}

	if runsCommands {
		// CTEM Stage-4 `validate` jobs run a non-intrusive safe-check
		// (reachability re-check) here; scan targets are guarded; everything
		// else goes on to the SDK's scanner/collector executor.
		kit.UseCommandMiddleware(func(next core.CommandExecutor) core.CommandExecutor {
			v := sensorexec.NewValidatingCommandExecutor(next, cfg.Sensor.Verbose)
			v.SetLocalPolicy(localPolicy)
			v.SetCommandLogger(kit.CommandLogger)
			v.SetEgress(kit)
			validating = v
			if contentMgr != nil {
				v.SetNucleiTemplates(contentMgr.NucleiTemplates)
			}
			return v
		}, "validate")
		// Retests of nuclei findings (the platform's retest command, sdk-go
		// tool contract retest): the finding's own template re-runs in the
		// nuclei-validate tool after a reachability check, and each finding
		// gets a verdict (still present, fixed, unverifiable). An item may
		// carry the organization's own check, delivered with the command:
		// sdk-go verifies it like a scan's custom templates and hands the
		// file to the tool (capability retest-templates:nuclei).
		if nucleiEnabled {
			kit.HandleRetestTemplates("nuclei", func(ctx context.Context, task tool.Task) (*toolhost.Outcome, error) {
				if validating == nil {
					return nil, errors.New("retest: the validating executor is not set up")
				}
				return validating.RetestNuclei(ctx, task)
			})
		}
		// refresh_content commands (the platform's "Refresh content") are
		// served when the sensor manages content.
		if contentMgr != nil {
			kit.HandleCommand(core.CommandTypeRefreshContent, &content.CommandExecutor{Manager: contentMgr})
		}
	}

	// Every tool run ships its lines (and the runtime's "tool started /
	// finished" lines) to the command's log on the platform (research/62
	// P0-2): the sensor's scanners run on this host, not the kit's.
	toolrun.SetLogSink(kit.ToolLogSink())
	// Tool launches wait while the host is overloaded and a starved start
	// is retried once instead of reported as a crash (research/318).
	toolrun.SetGovernor(kit.ToolGovernor())
	// Shared mode: every tool task runs under the SDK's shared profile.
	toolrun.SetShared(kit.Shared())

	// Every task of a ported tool is admitted against the local policy in
	// force at that moment (a SIGHUP reload applies to the next task): its
	// refused targets never reach the tool.
	toolrun.SetAdmission(kitPolicy{current: kit.LocalPolicy, aliases: withReverifyAliases(aliases)}, tool.Daemon)

	// SIGHUP reloads the local policy (owner decision D10): a file that does
	// not load engages the kill switch until a later reload loads one.
	stopReload := kit.ReloadLocalPolicyOnSIGHUP(ctx, core.LocalPolicyOptions{Path: opts.localPolicy}, func(lp *core.LocalPolicy) {
		if validating != nil {
			validating.SetLocalPolicy(lp)
		}
	})
	defer stopReload()
	if opts.jobID != "" {
		sensorkit.Exit(kit.RunJob(ctx, opts.jobID))
		return
	}
	sensorkit.Exit(kit.Run(ctx))
}

// configuredScanner is the configured scanner named name (the name it was
// added under), or one with just that name.
func configuredScanner(scanners []ScannerConfig, name string) ScannerConfig {
	for _, s := range scanners {
		if s.Enabled && s.Name == name {
			return s
		}
	}
	return ScannerConfig{Name: name, Enabled: true}
}

// lookupScanRoots reads the scan workspace setting: SENSOR_SCAN_ROOTS, or the
// SDK's OPENCTEM_SDK_SCAN_ROOTS when only that is set.
func lookupScanRoots(name string) (string, bool) {
	if v, ok := os.LookupEnv(name); ok && strings.TrimSpace(v) != "" {
		return v, true
	}
	return os.LookupEnv(core.EnvScanRoots)
}

// removedPresets are the scanners the sensor ran with a ready-made command
// line in the scanned directory.
var removedPresets = []string{"slither", "checkov", "bandit", "gosec", "snyk"}

func getScanner(cfg ScannerConfig, verbose bool) (core.Scanner, error) {
	// A retired name ("gitleaks" in an older config or CI template) runs its
	// replacement.
	if name := core.CanonicalScannerName(cfg.Name); name != cfg.Name {
		fmt.Fprintf(os.Stderr, "Note: scanner %q was replaced by %q; running %s\n", cfg.Name, name, name)
	}

	// Native scanners first (better support for dataflow, native JSON,
	// etc.): the nativeTools table, which detection and -list-tools share.
	if nt, ok := lookupNativeTool(cfg.Name); ok {
		return nt.build(cfg, verbose)
	}

	// A scanner of the operator's own: it starts in the scanned directory, so
	// its arguments must keep that directory from configuring it. The sensor
	// brings no ready-made command line of this kind.
	if cfg.Binary != "" {
		return core.NewBaseScanner(&core.BaseScannerConfig{
			Name:        cfg.Name,
			Binary:      cfg.Binary,
			DefaultArgs: cfg.Args,
			Timeout:     30 * time.Minute,
			OKExitCodes: []int{0, 1},
			Verbose:     verbose,
		}), nil
	}

	if slices.Contains(removedPresets, cfg.Name) {
		return nil, fmt.Errorf("scanner %s is no longer built in: it reads its configuration, and some run code, from the scanned directory. "+
			"To run it on repositories you trust, configure it with binary and args", cfg.Name)
	}
	return nil, fmt.Errorf("unknown scanner: %s (use -list-tools to see available)", cfg.Name)
}

// betterleaksAdapter wraps betterleaks.Scanner to implement core.Scanner interface.
type betterleaksAdapter struct {
	*scanners.BetterleaksScanner
}

func (a *betterleaksAdapter) Scan(ctx context.Context, target string, opts *core.ScanOptions) (*core.ScanResult, error) {
	return a.GenericScan(ctx, target, opts)
}

func getCollector(cfg CollectorConfig, verbose bool) (core.Collector, error) {
	switch cfg.Name {
	case "github":
		return core.NewGitHubCollector(&core.GitHubCollectorConfig{
			Token:   cfg.Token,
			Owner:   cfg.Owner,
			Repo:    cfg.Repo,
			Verbose: verbose,
		}), nil
	case "webhook":
		// The webhook collector listened for inbound requests. Sensors accept
		// no inbound connections (api RFC-040 §11.1); results reach the
		// platform only over the connection the sensor opens.
		return nil, fmt.Errorf("collector %q was removed: sensors accept no inbound connections", cfg.Name)
	default:
		return nil, fmt.Errorf("unknown collector: %s", cfg.Name)
	}
}

func printSummary(scanner string, report *ctis.Report) {
	fmt.Printf("[%s] Found %d findings\n", scanner, len(report.Findings))

	// Count by severity
	severityCounts := make(map[ctis.Severity]int)
	for _, f := range report.Findings {
		severityCounts[f.Severity]++
	}

	if len(severityCounts) > 0 {
		fmt.Printf("  Severity breakdown:\n")
		for _, sev := range ctis.AllSeverities() {
			if count, ok := severityCounts[sev]; ok {
				fmt.Printf("    %-10s: %d\n", sev, count)
			}
		}
	}
}

// detectAsset detects the asset type and value from a target directory.
// It walks up the directory tree to find the git root and reads the remote URL.
func detectAsset(target string) (ctis.AssetType, string) {
	// Resolve to absolute path
	absPath, err := filepath.Abs(target)
	if err != nil {
		absPath = target
	}

	// Walk up directory tree to find git root
	gitRoot := git.FindRoot(absPath)
	if gitRoot != "" {
		gitConfigPath := filepath.Join(gitRoot, ".git", "config")
		if remoteURL := git.ReadRemoteURL(gitConfigPath); remoteURL != "" {
			return ctis.AssetTypeRepository, git.NormalizeURL(remoteURL)
		}
		// Git repo found but no remote - use git root directory name
		return ctis.AssetTypeRepository, filepath.Base(gitRoot)
	}

	// No git repo found - use target directory name
	dirName := filepath.Base(absPath)
	return ctis.AssetTypeRepository, dirName
}

// scannerParsers returns the parsers for every native scanner output format
// the sensor runs. Without nuclei's, a dispatched nuclei scan's JSON Lines
// fell through to the SARIF parser and its findings were lost.
func scannerParsers() []core.Parser {
	return []core.Parser{importparse.Betterleaks(), importparse.Semgrep(), importparse.Opengrep(), importparse.Trivy(), importparse.Nuclei()}
}

// newParserRegistryWith returns a registry with the built-in SARIF/CTIS
// parsers and scannerParsers, which stamp the content each report's scan
// used (CTIS tool.content) when m manages content (nil: plain).
func newParserRegistryWith(m *content.Manager) *core.ParserRegistry {
	r := core.NewParserRegistry()
	for _, p := range scannerParsers() {
		r.Register(m.WrapParser(p))
	}
	return r
}

// ciMovedNotice points a one-shot run in a CI job to openctemio/ci.
const ciMovedNotice = `Notice: CI scanning moved to openctemio/ci (openctem-ci, the ghcr.io/openctemio/ci-<tool>
images, the GitHub Action and the GitLab templates), which reports with the job's OIDC
identity and asks the OpenCTEM gate: https://github.com/openctemio/ci`

// inCI reports whether the process runs in a CI job.
func inCI(getenv func(string) string) bool {
	return getenv("CI") == "true" || getenv("GITHUB_ACTIONS") == "true" || getenv("GITLAB_CI") == "true"
}

// Flags of the removed platform mode, still accepted so that a command line
// carrying them reaches the explanation below (or, without -platform, runs
// as before: they never did anything outside platform mode).
var (
	removedPlatformFlags     = []string{"bootstrap-token"}
	removedPlatformBoolFlags = []string{"enable-recon", "enable-vulnscan", "enable-secrets", "enable-assets", "enable-pipeline"}
)

const platformModeRemovedMessage = `Error: -platform mode has been removed.

It spoke /api/v1/platform/register, lease and poll, which the API no longer
serves, so a -platform sensor could never connect. Run the server-controlled
daemon instead (the default mode):

  SENSOR_API_URL=https://... SENSOR_PAIRING_CODE=XXXX-XXXX openctemio-sensor

(or SENSOR_API_KEY=... instead of the pairing code). -bootstrap-token and -enable-recon,
-enable-vulnscan, -enable-secrets, -enable-assets and -enable-pipeline
belonged to platform mode and are ignored.
`

// coverageType is the coverage a one-shot report declares: "full" only for
// a completed scan of the repository root on its default branch, else
// "partial".
func coverageType(branch *ctis.BranchInfo, repoRoot bool, scanErr string) ctis.CoverageType {
	if branch != nil && branch.IsDefaultBranch && repoRoot && scanErr == "" {
		return ctis.CoverageFull
	}
	return ctis.CoveragePartial
}

// kitPolicy is the kit's local policy in force now (a SIGHUP reload
// replaces it), asked at each check: every task of a ported tool is
// admitted against it
// (toolhost.Policy).
type kitPolicy struct {
	current func() *core.LocalPolicy
	// aliases are the names a tool is configured under ("trivy-fs" for
	// trivy): tools.allow may list either, as the kit's inventory accepts.
	aliases map[string][]string
}

// withReverifyAliases adds the names the nuclei re-verification
// (nuclei-validate, the validate command) is admitted under: it runs
// nuclei, so tools.allow admits it exactly when it admits nuclei, under
// its own name or any name nuclei is configured under.
func withReverifyAliases(aliases map[string][]string) map[string][]string {
	out := make(map[string][]string, len(aliases)+1)
	for k, v := range aliases {
		out[k] = v
	}
	out[nuclei.ValidateToolManifest.Name] = append([]string{"nuclei"}, aliases["nuclei"]...)
	return out
}

func (p kitPolicy) CheckTarget(ctx context.Context, target string) error {
	return p.current().CheckTarget(ctx, target)
}

// AllowsTool reports whether tools.allow lists the tool or a name it is
// configured under.
func (p kitPolicy) AllowsTool(name string) bool {
	lp := p.current()
	if lp.AllowsTool(name) {
		return true
	}
	for _, a := range p.aliases[name] {
		if lp.AllowsTool(a) {
			return true
		}
	}
	return false
}

func (p kitPolicy) CapTimeout(d time.Duration) time.Duration { return p.current().CapTimeout(d) }

func (p kitPolicy) KillSwitchEngaged() bool { return p.current().KillSwitchEngaged() }

// AdmittedAddrs are the addresses the local policy admits for a host, from
// the lookup it checked: a confined task's forwarder dials only these (DNS
// rebinding between admission and the dial is refused).
func (p kitPolicy) AdmittedAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	return p.current().AdmittedAddrs(ctx, host)
}

// CapRate lowers a tool's rate to the local policy's rate.max_rps (the
// tool's rate param, and the confined task's forwarder ceiling). A rate the
// job asked for is only ever lowered; a task that set none runs at the
// maximum, so no scan exceeds it. Without rate.max_rps the rate is kept.
func (p kitPolicy) CapRate(requested int) int { return p.current().CapRate(requested) }

// HTTPPolicy is the local policy's http section: the owner's User-Agent
// ("" none) and whether a tool may skip TLS verification. The tool host
// only refuses on it (allow_insecure_tls: false); true is the same as unset
// and never lifts the organization's own refusal, which is checked apart.
func (p kitPolicy) HTTPPolicy() (string, bool) { return p.current().HTTPPolicy() }

// HTTPHeaders are the owner's identification headers (http.headers),
// validated when the policy loads: no credential, cookie, host, proxy or
// connection header, and never a name the job locks.
func (p kitPolicy) HTTPHeaders() []core.LocalHTTPHeader { return p.current().HTTPHeaders() }

// AllowedPorts are the destination ports ports.allow allows (nil: every
// port). The tool host fills the confined task's egress scope with them, so
// the forwarder refuses a connection to any other port at connect time,
// whatever the tool's settings or a redirect say. Without this method the
// connect-time check is silently off and only admission holds the ports.
func (p kitPolicy) AllowedPorts() []int { return p.current().AllowedPorts() }

// The tool host reads optional policies by type assertion: a missing method
// would silently switch the feature off, so each is asserted here.
var (
	_ toolhost.HostResolver     = kitPolicy{}
	_ toolhost.RatePolicy       = kitPolicy{}
	_ toolhost.HTTPPolicy       = kitPolicy{}
	_ toolhost.HTTPHeaderPolicy = kitPolicy{}
	_ toolhost.PortsPolicy      = kitPolicy{}
)

// protectedConfigPaths are the sensor's own configuration files: no tool may
// read them.
func protectedConfigPaths(opts daemonOptions) []string {
	var out []string
	for _, p := range []string{opts.configPath, opts.tenableSCConfig, os.Getenv(legacyTenableConfigEnv), legacyTenableConfigPath} {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// oneShotSandbox installs the tool sandbox for a one-shot run when
// SENSOR_SANDBOX asks for it (default off for one-shot runs).
func oneShotSandbox(configPath, outboxDir string) error {
	v := strings.TrimSpace(os.Getenv(sensorkit.EnvSandbox))
	if v == "" || v == string(executor.ModeOff) {
		return nil
	}
	mode, ok := executor.ParseMode(v)
	if !ok {
		return fmt.Errorf("%s must be off, auto or required", sensorkit.EnvSandbox)
	}
	var deny []string
	for _, p := range []string{configPath, outboxDir} {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			deny = append(deny, p)
		}
	}
	// Network confinement (api RFC-060): each task in its own network
	// namespace whose only way out is its forwarder; auto by default, where
	// user namespaces are available.
	netMode, ok := executor.ParseMode(strings.TrimSpace(os.Getenv(envSandboxNetwork)))
	if !ok {
		return fmt.Errorf("%s must be off, auto or required", envSandboxNetwork)
	}
	b, err := executor.NewProcessBackend(executor.Config{Mode: mode, ReadDeny: deny,
		ConfineNetwork: netMode != executor.ModeOff, RequireNetwork: netMode == executor.ModeRequired})
	if err != nil {
		return err
	}
	executor.SetCurrent(b)
	st := b.Status()
	for _, m := range st.Missing {
		fmt.Fprintf(os.Stderr, "Warning: tool sandbox: %s\n", m)
	}
	if st.NetworkMissing != "" {
		fmt.Fprintf(os.Stderr, "Warning: tool network not confined: %s\n", st.NetworkMissing)
	}
	return nil
}

// envSandboxNetwork is sdk-go sensorkit.EnvSandboxNetwork, the setting a
// daemon reads for the same choice.
const envSandboxNetwork = "SENSOR_SANDBOX_NETWORK"

// addReachProbe serves the platform's reach probes (api RFC-089, scanner
// "reach-probe", capability reach.probe@1): one TCP connect per admitted
// address, dialed through the local policy in force when the probe starts.
// Without a policy object the probe refuses to run. dial nil is a plain
// dialer (tests pass their own).
func addReachProbe(kit *sensorkit.Kit, dial reach.DialFunc) {
	kit.AddScanner(reachprobe.New(func() reach.Guard {
		if lp := kit.LocalPolicy(); lp != nil {
			return lp
		}
		return nil
	}).WithDial(dial), sensorkit.WithCapabilities(reachprobe.Capability))
}

// advertiseHostBudget reports the capability pacing.budget@1 when the
// sensor verifies job signatures (verifies: a job-signing key or root is
// pinned). A job's budget is read only from a verified statement, so a
// sensor that verifies nothing runs every job at its own level; were it to
// report the capability, the platform would sign a lower budget for a
// fragile host and believe it honoured. Such a sensor stays without the
// capability and gets statements without the member.
func advertiseHostBudget(reg *core.ToolRegistry, verifies bool) {
	if verifies {
		reg.AddCapabilities(core.CapabilityHostBudget)
		return
	}
	reg.RemoveCapabilities(core.CapabilityHostBudget)
}
