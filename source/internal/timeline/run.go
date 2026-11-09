package timeline

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"lolc2-hunt/internal/cli"
	"lolc2-hunt/internal/output"
)

// RunServer fetches platform timelines via read-only APIs (analyst/Velociraptor server; not victim).
func RunServer(opts cli.TimelineOptions) int {
	start := time.Now()
	host := cli.Hostname()
	provider := strings.ToLower(strings.TrimSpace(opts.Provider))
	if provider == "" {
		provider = "discord"
	}

	tokenBytes, err := os.ReadFile(opts.TokenFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "timeline: read token file: %v\n", err)
		return 1
	}
	token := strings.TrimSpace(string(tokenBytes))

	w := output.NewWriter(os.Stdout)
	var candidates []Candidate
	var profile string
	var apiErr error

	switch provider {
	case "discord":
		fmt.Fprintf(os.Stderr, "timeline: discord api guild=%s (server-side)\n", opts.GuildID)
		profile = "timeline-discord-api"
		candidates, apiErr = FetchDiscordGuildTimeline(token, opts.GuildID, opts.MaxMessages)
	case "github":
		profile = "timeline-github-archive"
		repos, resolveErr := ResolveGitHubRepos(token, opts.GitHubRepo, opts.GitHubFindingsFile)
		if resolveErr != nil {
			fmt.Fprintf(os.Stderr, "timeline: %v\n", resolveErr)
			_ = w.WriteSummary(output.RunSummary{
				RunID:          opts.RunID,
				Host:           host,
				Profile:        profile,
				PartialFailure: true,
				Errors:         []string{resolveErr.Error()},
				DurationMs:     time.Since(start).Milliseconds(),
			})
			return 1
		}
		fmt.Fprintf(os.Stderr, "timeline: github auto resolved %d repo(s): %s\n", len(repos), strings.Join(repos, ", "))
		outRoot := strings.TrimSpace(opts.GitHubOutputDir)
		if outRoot == "" {
			outRoot = DefaultGitHubBundleDir(opts.RunID)
		}
		issueNums, perr := ParseGitHubIssueNumbers(opts.GitHubIssues)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "timeline: %v\n", perr)
			return 1
		}
		var archives []GitHubArchiveManifest
		for _, full := range repos {
			owner, repo, splitErr := SplitGitHubRepo(full)
			if splitErr != nil {
				apiErr = splitErr
				continue
			}
			outDir := outRoot
			if len(repos) > 1 {
				outDir = filepath.Join(outRoot, strings.ReplaceAll(full, "/", "_"))
			}
			fmt.Fprintf(os.Stderr, "timeline: archiving %s -> %s\n", full, outDir)
			manifest, archErr := ArchiveGitHubRepository(token, owner, repo, GitHubArchiveOptions{
				OutputRoot:          outDir,
				IssueNumbers:        issueNums,
				MaxIssues:           opts.GitHubMaxIssues,
				MaxCommentsPerIssue: opts.GitHubMaxComments,
				MaxCommitPages:      opts.GitHubMaxCommitPages,
				SkipClone:           opts.GitHubSkipClone,
			})
			archives = append(archives, manifest)
			part, err := CandidatesFromGitHubArchive(manifest, opts.GitHubOperatorLogin)
			if err != nil && apiErr == nil {
				apiErr = err
			}
			candidates = append(candidates, part...)
			if archErr != nil && apiErr == nil {
				apiErr = archErr
			}
			if len(manifest.Errors) > 0 {
				fmt.Fprintf(os.Stderr, "timeline: %s warnings: %s\n", full, strings.Join(manifest.Errors, "; "))
			}
		}
		if len(archives) > 0 {
			last := archives[len(archives)-1]
			fmt.Fprintf(os.Stderr, "timeline: github bundle root %s (last clone=%q)\n", outRoot, last.ClonePath)
		}
	default:
		fmt.Fprintf(os.Stderr, "timeline: unknown provider %q\n", opts.Provider)
		return 2
	}

	bundlePath := ""
	partial := apiErr != nil
	var summaryErrs []string
	if apiErr != nil {
		fmt.Fprintf(os.Stderr, "timeline: api error: %v\n", apiErr)
		summaryErrs = append(summaryErrs, apiErr.Error())
	}
	if provider == "github" {
		bundlePath = strings.TrimSpace(opts.GitHubOutputDir)
		if bundlePath == "" {
			bundlePath = DefaultGitHubBundleDir(opts.RunID)
		}
	}
	count, err := WriteCandidates(w, host, opts.RunID, candidates)
	if err != nil {
		fmt.Fprintf(os.Stderr, "timeline: write: %v\n", err)
		return 1
	}
	if apiErr != nil && count == 0 {
		bundleOK := bundlePath != ""
		if bundleOK {
			if _, statErr := os.Stat(bundlePath); statErr != nil {
				bundleOK = false
			}
		}
		if !bundleOK {
			_ = w.WriteSummary(output.RunSummary{
				RunID:              opts.RunID,
				Host:               host,
				Profile:            profile,
				PartialFailure:     true,
				Errors:             summaryErrs,
				ArtifactBundlePath: bundlePath,
				DurationMs:         time.Since(start).Milliseconds(),
			})
			return 1
		}
		partial = true
	}
	_ = w.WriteSummary(output.RunSummary{
		RunID:              opts.RunID,
		Host:               host,
		Profile:            profile,
		TimelineCount:      count,
		FindingsCount:      count,
		PartialFailure:     partial,
		Errors:             summaryErrs,
		ArtifactBundlePath: bundlePath,
		DurationMs:         time.Since(start).Milliseconds(),
	})
	fmt.Fprintf(os.Stderr, "timeline: wrote %d command_timeline records\n", count)
	return 0
}

// LocalCollectOptions configures local stealth timeline extraction (no network I/O).
type LocalCollectOptions struct {
	// Platform is stored on command_timeline rows (e.g. discord, telegram, unknown).
	Platform string
	// ProcessRegex selects processes for memory extraction; empty uses timeline.DefaultTimelineProcessRegex (Windows).
	ProcessRegex string
	// StagingPaths, when non-empty, replaces the built-in default staging file list (Windows).
	StagingPaths []string
	// MemoryOnly skips reading staging files and only scans process memory.
	MemoryOnly bool
}

// CollectLocalStealth gathers operator commands without network I/O.
func CollectLocalStealth(o LocalCollectOptions) ([]Candidate, error) {
	platform := strings.TrimSpace(o.Platform)
	if platform == "" {
		platform = "unknown"
	}
	var all []Candidate
	if !o.MemoryOnly {
		all = append(all, CollectLocalFiles(platform, o.StagingPaths)...)
	}
	mem, err := CollectFromProcessMemory(platform, o.ProcessRegex)
	if err != nil {
		return all, err
	}
	all = append(all, mem...)
	return all, nil
}
