# LOLC2-Hunt operator guide

## Hunt modes (endpoint)

| Mode | Command | Behavior |
|------|---------|----------|
| Credentials only | `hunt --mode credentials-only --run-id <id>` | Scans processes and optional `--scan-path` files for cloud API credentials. No outbound API calls. |
| Credentials + local timeline | `hunt --mode credentials-and-timeline --run-id <id>` | Same as above, plus command lines from staging files and optional process memory. |

Velociraptor maps `APIKeyOnly` → `credentials-only` and `APIKeyAndTimeline` → `credentials-and-timeline`.

Common flags: `--scan-path-only` (files only), `--scan-path <file>`, `--profile quick|standard|deep`, `--process-regex <re>`.

## Server timeline

```text
timeline --provider auto --token-file <pat-or-bot-token> --findings-file <hunt.ndjson> --run-id <id>
```

Provider auto uses `credential.platform` in the findings export. GitHub repo scope comes from `related_context` when present. Offline parsing: `--bundle-root <dir>` or `LOLC2_HUNT_BUNDLE_ROOT`.

## Environment

| Variable | Purpose |
|----------|---------|
| `LOLC2_HUNT_TIMELINE_STAGING` | Comma-separated staging files for local timeline |
| `LOLC2_HUNT_TIMELINE_PROCESS_REGEX` | Process names scanned for commands in memory |
| `LOLC2_HUNT_BUNDLE_ROOT` | GitHub API bundle directory for archive parse |
| `LOLC2_HUNT_GITHUB_MAX_REPOS` | Cap PAT repo discovery |

Stdout is NDJSON only; secrets are masked. Use stderr for diagnostics.
