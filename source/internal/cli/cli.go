package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

type Command string

const (
	CommandHelp     Command = "help"
	CommandVersion  Command = "version"
	CommandSelfTest Command = "self-test"
	CommandHunt     Command = "hunt"
	CommandTimeline Command = "timeline"
)

type HuntOptions struct {
	Profile         string
	ProcessRegex    string
	IncludeBrowsers bool
	ScanAll         bool
	ETWDurationSec  int
	BurstScans      int
	DumpRegion      bool
	Format          string
	RunID           string
	ScanPaths       []string
	ScanPathOnly      bool
	CollectTimeline   bool
	// TimelineProcessRegex filters processes for timeline memory extraction (--collect-timeline).
	// Empty means use the built-in generic regex in internal/timeline.
	TimelineProcessRegex string
	// TimelineStagingPaths, when non-empty, replaces default Cerberos-style staging file paths.
	TimelineStagingPaths []string
	// TimelineMemoryOnly skips reading local staging files; only process memory is scanned.
	TimelineMemoryOnly bool
	// TimelinePlatform is the platform label on command_timeline records (e.g. discord, telegram, unknown).
	TimelinePlatform string
	MaxRuntime        time.Duration
}

type TimelineOptions struct {
	// Provider selects server-side API: discord (default) or github.
	Provider string

	// Discord
	GuildID     string
	TokenFile   string
	MaxMessages int

	// GitHub (full forensic bundle: API + git mirror; timeline derived from saved JSON)
	GitHubRepo            string // OWNER/REPO
	GitHubOutputDir       string // bundle root (required for provider=github)
	GitHubIssues          string // optional comma-separated issue numbers; limits per-issue API detail only
	GitHubMaxIssues       int    // cap issues listed (0 = unlimited)
	GitHubMaxComments     int    // cap comments per issue when listing (0 = unlimited)
	GitHubMaxCommitPages  int    // commit history pages to save
	GitHubSkipClone       bool   // API-only (no git mirror)
	GitHubOperatorLogin   string // optional; if set, classifies comment author as operator vs implant
	GitHubFindingsFile    string // optional NDJSON from endpoint hunt (related_context)

	Format string
	RunID  string
}

func DefaultHuntOptions() HuntOptions {
	return HuntOptions{
		Profile:         "standard",
		ProcessRegex:    ".*",
		IncludeBrowsers: true,
		ScanAll:         false,
		ETWDurationSec:  600,
		BurstScans:      5,
		DumpRegion:      false,
		Format:          "ndjson",
		RunID:           "",
		CollectTimeline: true,
		TimelinePlatform: "unknown",
		MaxRuntime:      30 * time.Minute,
	}
}

func DefaultTimelineOptions() TimelineOptions {
	return TimelineOptions{
		Provider:          "discord",
		MaxMessages:       50,
		GitHubMaxIssues:      0,
		GitHubMaxComments:    0,
		GitHubMaxCommitPages: 50,
		Format:               "ndjson",
	}
}

func Parse(args []string) (Command, HuntOptions, TimelineOptions, error) {
	opts := DefaultHuntOptions()
	timelineOpts := DefaultTimelineOptions()
	if len(args) == 0 {
		return "", opts, timelineOpts, errors.New("no command specified; use help")
	}

	switch strings.ToLower(args[0]) {
	case "help", "-h", "--help":
		return CommandHelp, opts, timelineOpts, nil
	case "version", "-v", "--version":
		return CommandVersion, opts, timelineOpts, nil
	case "self-test":
		return CommandSelfTest, opts, timelineOpts, nil
	case "hunt":
		fs := flag.NewFlagSet("hunt", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.StringVar(&opts.Profile, "profile", opts.Profile, "quick | standard | deep")
		fs.StringVar(&opts.ProcessRegex, "process-regex", opts.ProcessRegex, "process name/path filter (regex)")
		includeBrowsers := opts.IncludeBrowsers
		fs.BoolVar(&includeBrowsers, "include-browsers", includeBrowsers, "include browser processes")
		scanAll := opts.ScanAll
		fs.BoolVar(&scanAll, "scan-all", scanAll, "scan all eligible processes")
		fs.IntVar(&opts.ETWDurationSec, "etw-duration", opts.ETWDurationSec, "ETW observation window (seconds)")
		fs.IntVar(&opts.BurstScans, "burst-scans", opts.BurstScans, "burst memory scans after trigger")
		dumpRegion := opts.DumpRegion
		fs.BoolVar(&dumpRegion, "dump-region", dumpRegion, "save matched memory regions (lab only)")
		fs.StringVar(&opts.Format, "format", opts.Format, "output format (ndjson)")
		fs.StringVar(&opts.RunID, "run-id", opts.RunID, "Velociraptor collection run id")
		var scanPaths string
		fs.StringVar(&scanPaths, "scan-path", "", "additional file or directory to static-scan (comma-separated)")
		fs.BoolVar(&opts.ScanPathOnly, "scan-path-only", false, "skip process enumeration; only --scan-path targets")
		collectTimeline := opts.CollectTimeline
		fs.BoolVar(&collectTimeline, "collect-timeline", collectTimeline, "local stealth command-history (artifacts + implant memory; no APIs)")
		fs.StringVar(&opts.TimelineProcessRegex, "timeline-process-regex", opts.TimelineProcessRegex, "regex for processes to scan for timeline memory (empty: built-in generic)")
		var timelineStaging string
		fs.StringVar(&timelineStaging, "timeline-staging", "", "comma-separated staging file paths (non-empty replaces built-in default list)")
		timelineMemoryOnly := opts.TimelineMemoryOnly
		fs.BoolVar(&timelineMemoryOnly, "timeline-memory-only", timelineMemoryOnly, "timeline: skip local staging files; memory only")
		fs.StringVar(&opts.TimelinePlatform, "timeline-platform", opts.TimelinePlatform, "platform label on command_timeline rows (e.g. discord, telegram)")
		if err := fs.Parse(args[1:]); err != nil {
			return "", opts, timelineOpts, err
		}
		opts.CollectTimeline = collectTimeline
		opts.TimelineMemoryOnly = timelineMemoryOnly
		if timelineStaging != "" {
			for _, p := range strings.Split(timelineStaging, ",") {
				p = strings.TrimSpace(p)
				if p != "" {
					opts.TimelineStagingPaths = append(opts.TimelineStagingPaths, p)
				}
			}
		}
		opts.IncludeBrowsers = includeBrowsers
		opts.ScanAll = scanAll
		opts.DumpRegion = dumpRegion
		if scanPaths != "" {
			for _, p := range strings.Split(scanPaths, ",") {
				p = strings.TrimSpace(p)
				if p != "" {
					opts.ScanPaths = append(opts.ScanPaths, p)
				}
			}
		}
		if err := validateHunt(opts); err != nil {
			return "", opts, timelineOpts, err
		}
		return CommandHunt, opts, timelineOpts, nil
	case "timeline":
		fs := flag.NewFlagSet("timeline", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.StringVar(&timelineOpts.Provider, "provider", timelineOpts.Provider, "discord | github (server-side API)")
		fs.StringVar(&timelineOpts.GuildID, "guild-id", "", "Discord guild (server) ID (provider=discord)")
		fs.StringVar(&timelineOpts.TokenFile, "token-file", "", "Path to token file: Discord bot or GitHub PAT (analyst/server only)")
		fs.IntVar(&timelineOpts.MaxMessages, "max-messages", timelineOpts.MaxMessages, "Discord: max messages per channel")
		fs.StringVar(&timelineOpts.GitHubRepo, "github-repo", "", "GitHub OWNER/REPO (provider=github)")
		fs.StringVar(&timelineOpts.GitHubOutputDir, "github-output-dir", "", "Forensic bundle directory: API JSON + git mirror (required for github)")
		fs.StringVar(&timelineOpts.GitHubIssues, "github-issues", "", "Comma-separated issue numbers; limits per-issue API detail only")
		fs.IntVar(&timelineOpts.GitHubMaxIssues, "github-max-issues", timelineOpts.GitHubMaxIssues, "Max issues listed (0 = unlimited)")
		fs.IntVar(&timelineOpts.GitHubMaxComments, "github-max-comments", timelineOpts.GitHubMaxComments, "Max comments per issue (0 = unlimited)")
		fs.IntVar(&timelineOpts.GitHubMaxCommitPages, "github-max-commit-pages", timelineOpts.GitHubMaxCommitPages, "Commit history pages to save (100 commits/page)")
		githubSkipClone := timelineOpts.GitHubSkipClone
		fs.BoolVar(&githubSkipClone, "github-skip-clone", githubSkipClone, "Skip git mirror clone (API-only bundle)")
		fs.StringVar(&timelineOpts.GitHubOperatorLogin, "github-operator-login", "", "GitHub username treated as operator (optional)")
		fs.StringVar(&timelineOpts.GitHubFindingsFile, "findings-file", "", "Endpoint hunt NDJSON (auto repo hints from related_context)")
		fs.StringVar(&timelineOpts.Format, "format", timelineOpts.Format, "ndjson")
		fs.StringVar(&timelineOpts.RunID, "run-id", "", "Correlation id")
		if err := fs.Parse(args[1:]); err != nil {
			return "", opts, timelineOpts, err
		}
		timelineOpts.GitHubSkipClone = githubSkipClone
		if err := validateTimeline(timelineOpts); err != nil {
			return "", opts, timelineOpts, err
		}
		return CommandTimeline, opts, timelineOpts, nil
	default:
		return "", opts, timelineOpts, fmt.Errorf("unknown command %q", args[0])
	}
}

func validateHunt(o HuntOptions) error {
	switch o.Profile {
	case "quick", "standard", "deep":
	default:
		return fmt.Errorf("invalid --profile %q", o.Profile)
	}
	if o.Format != "ndjson" {
		return fmt.Errorf("unsupported --format %q (only ndjson)", o.Format)
	}
	if o.ETWDurationSec < 0 {
		return fmt.Errorf("--etw-duration must be >= 0")
	}
	if o.BurstScans < 0 {
		return fmt.Errorf("--burst-scans must be >= 0")
	}
	if _, err := compileRegex(o.ProcessRegex); err != nil {
		return fmt.Errorf("invalid --process-regex: %w", err)
	}
	if o.TimelineProcessRegex != "" {
		if _, err := regexp.Compile(o.TimelineProcessRegex); err != nil {
			return fmt.Errorf("invalid --timeline-process-regex: %w", err)
		}
	}
	return nil
}

func validateTimeline(t TimelineOptions) error {
	if strings.TrimSpace(t.TokenFile) == "" {
		return errors.New("timeline requires --token-file")
	}
	p := strings.ToLower(strings.TrimSpace(t.Provider))
	if p == "" {
		p = "discord"
	}
	switch p {
	case "discord":
		if strings.TrimSpace(t.GuildID) == "" {
			return errors.New("timeline provider discord requires --guild-id")
		}
	case "github":
		if repo := strings.TrimSpace(t.GitHubRepo); repo != "" && strings.Count(repo, "/") != 1 {
			return errors.New("--github-repo must be OWNER/REPO when set")
		}
	default:
		return fmt.Errorf("unknown --provider %q (discord or github)", t.Provider)
	}
	return nil
}

func PrintUsage(w io.Writer) {
	fmt.Fprintln(w, "lolc2-hunt — LOLC2 endpoint scanner for Velociraptor")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  lolc2-hunt.exe hunt [options]")
	fmt.Fprintln(w, "  lolc2-hunt.exe timeline --provider discord --guild-id ID --token-file PATH")
	fmt.Fprintln(w, "  lolc2-hunt.exe timeline --provider github --github-repo O/R --token-file PATH [--run-id ID]")
	fmt.Fprintln(w, "  lolc2-hunt.exe version")
	fmt.Fprintln(w, "  lolc2-hunt.exe self-test")
	fmt.Fprintln(w, "  lolc2-hunt.exe help")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Hunt options:")
	fmt.Fprintln(w, "  --profile quick|standard|deep   (default: standard)")
	fmt.Fprintln(w, "  --process-regex REGEX           (default: .*)")
	fmt.Fprintln(w, "  --include-browsers true|false   (default: true)")
	fmt.Fprintln(w, "  --scan-all true|false           (default: false)")
	fmt.Fprintln(w, "  --etw-duration SECONDS          (default: 600)")
	fmt.Fprintln(w, "  --burst-scans N                 (default: 5)")
	fmt.Fprintln(w, "  --dump-region true|false        (default: false)")
	fmt.Fprintln(w, "  --format ndjson                 (default: ndjson)")
	fmt.Fprintln(w, "  --run-id ID                     Velociraptor run correlation")
	fmt.Fprintln(w, "  --scan-path PATH                Extra file/dir static scan (comma-separated)")
	fmt.Fprintln(w, "  --collect-timeline true|false   Local command timeline (default: true; no APIs)")
	fmt.Fprintln(w, "  --timeline-process-regex R      Processes for timeline memory scan (empty: generic default)")
	fmt.Fprintln(w, "  --timeline-staging PATHS        Comma-separated staging files (replaces built-in defaults)")
	fmt.Fprintln(w, "  --timeline-memory-only          Timeline from process memory only (no staging files)")
	fmt.Fprintln(w, "  --timeline-platform NAME        Label for command_timeline.platform (default: unknown)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Velociraptor artifacts pass a small parameter set; other flags are lab-only defaults.")
	fmt.Fprintln(w, "stdout: NDJSON findings only. stderr: diagnostics.")
}

func compileRegex(pattern string) (interface{}, error) {
	// validated in hunt package; avoid importing regexp here twice
	if pattern == "" {
		return nil, errors.New("empty pattern")
	}
	return pattern, nil
}

func Hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return h
}
