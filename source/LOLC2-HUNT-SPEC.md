# LOLC2-Hunt — implementation specification

Build a Windows endpoint scanner plus server-side timeline collector for **LOLC2** implants that use **Discord**, **Telegram**, or **GitHub** cloud APIs. Detection must be **generic** (signatures, heuristics, context near matches). Do not key findings off known implant names, paths, or repos.

---

## 1. Goals

| Goal | Requirement |
|------|-------------|
| Credential recovery | Find API tokens/PATs/webhooks in files and process memory on the endpoint |
| Optional local timeline | Recover operator commands from operator-configured staging files and/or process memory — **no C2 API calls on the endpoint** |
| Remote timeline | On analyst host only: read-only Discord or GitHub API using a token file + hunt export |
| Fleet deployment | Velociraptor `EXECVE` artifact with minimal parameters |
| Safe output | NDJSON with **masked** secrets and SHA-256 digests |

**Success (blind evaluation):** Given unknown evaluation binaries/sources in an isolated lab, the tool must emit at least one correct `credential_finding` per implanted platform and, when server timeline is run with an authorized token, at least one `command_timeline` row that reflects operator traffic on that platform — without sample-specific rules.

---

## 2. Operator surface (only these choices)

### 2.1 Endpoint — `hunt`

| Mode | CLI `--mode` | `CollectTimeline` |
|------|--------------|-------------------|
| Credentials only | `credentials-only` | off |
| Credentials + local timeline | `credentials-and-timeline` | on |

Velociraptor artifact parameters: **`HuntMode`** (`APIKeyOnly` | `APIKeyAndTimeline`), optional **`RunID`**. Map to `--mode` only; do not expose profile/regex in the GUI.

### 2.2 Server — `timeline`

Single flow; **`--provider auto`** default.

| Input | Required |
|-------|----------|
| `--token-file` | yes (bot token or GitHub PAT on server) |
| `--findings-file` | yes for auto provider + GitHub repo hints |
| `--guild-id` | only if Discord and guild not inferable from findings |
| `--run-id` | optional |

Auto logic: from hunt NDJSON, use `credential_finding.platform` (`discord` vs `github`). GitHub repo scope from `credential.related_context` when present; else PAT-visible repos (cap via flag/env). Discord guild from numeric snowflake in findings when present.

Velociraptor server artifact: **`TokenFile`**, **`FindingsFile`**, optional **`GuildId`**, **`RunID`**.

---

## 3. No hardcoded implant data

Do **not** ship default paths to specific malware staging layouts, default process-name allow/deny lists tied to one family, or fixed `owner/repo` values.

Optional **environment** (document for operators):

| Variable | Scope |
|----------|--------|
| `LOLC2_HUNT_TIMELINE_STAGING` | Comma-separated local files for command timeline |
| `LOLC2_HUNT_TIMELINE_PROCESS_REGEX` | Processes scanned for command strings in memory |
| `LOLC2_HUNT_BUNDLE_ROOT` | GitHub API bundle root on server |
| `LOLC2_HUNT_GITHUB_MAX_REPOS` | Cap PAT repo discovery |

CLI may expose advanced hunt flags for lab use; production artifacts use **mode** only.

---

## 4. Credential detection (generic rules)

Platform | Credential types to detect |
----------|------------------------------|
| Discord | Bot tokens, webhook URLs |
| Telegram | Bot tokens, API ID/hash, phone, string sessions (length/shape rules) |
| GitHub | Classic and fine-grained PATs |

For GitHub PAT matches, scan a fixed byte window around the match and attach **`related_context`** strings: `owner/repo` from URLs, API paths, or `owner`/`repo` literals in source/memory — not from a configured repo list.

Output field **`credential.platform`**, **`credential.cred_type`**, **`credential.masked_value`**, **`credential.sha256`**, optional **`related_context`**.

Rules may live in Go regex and/or embedded YARA; keep patterns format-based.

---

## 5. Hunt pipeline (Windows)

1. Enumerate processes (sensible default scope; lab may override via flags).
2. Static read of executable/config paths; optional **`--scan-path`** for arbitrary files.
3. Memory scan for credential rules (profile-driven depth: quick / standard / deep acceptable internally; artifact uses defaults).
4. If `credentials-and-timeline`: read staging paths from flag or env; scan processes matching timeline regex if set — otherwise skip memory timeline.
5. Emit `credential_finding` rows; local `command_timeline` if any; final **`run_summary`** (counts, errors, duration).

Stderr = diagnostics; stdout = NDJSON only.

---

## 6. Local command timeline (endpoint)

Sources:

- Text files (operator-supplied paths): lines matching common LOLC2 shapes (`!cmd`, `!shell`, `cmd …`, etc.).
- Process memory (when regex configured): same parsers; avoid scanning known benign chat clients via configurable scope, not hardcoded implant names.

Fields: `record_type=command_timeline`, `platform` label, `source=local_file` or memory evidence path, masked content, `parsed_command`.

---

## 7. Server timeline

### Discord

- Read-only: list guild channels, fetch recent messages (bounded page size).
- Emit `command_timeline` with `platform=discord`, evidence referencing channel/guild.

### GitHub

- Build forensic bundle under configurable directory: issues, comments, PRs, releases, commits (API JSON); optional git mirror (skippable flag).
- Parse issue/comment bodies into `command_timeline` (`platform=github`, `source=github_archive`).
- Parse `cmd …` and similar from comment text generically.

Emit `run_summary.artifact_bundle_path` for GitHub runs.

---

## 8. NDJSON schema (minimum)

| `record_type` | Required fields |
|---------------|-----------------|
| `credential_finding` | `run_id`, `host`, `process`, `credential` (platform, type, masked, sha256) |
| `command_timeline` | `run_id`, `platform`, `source`, masked content, `parsed_command`, `evidence_path` |
| `run_summary` | `run_id`, counts, `partial_failure`, optional `artifact_bundle_path` |

`schema_version` on all rows (integer).

---

## 9. Velociraptor artifacts

| Artifact | Type | Invokes |
|----------|------|---------|
| `Custom.LOLC2.Hunt` | CLIENT | `hunt --mode … --format ndjson --run-id …` |
| `Custom.LOLC2.Timeline` | SERVER | `timeline --provider auto --token-file … --findings-file …` |

Tool name: **`LOLC2HuntWindows`** (single uploaded EXE).

---

## 10. Verification

Executable acceptance tests and synthetic fixtures are in **[TEST-SUITE.md](TEST-SUITE.md)** and **`fixtures/`**. Implementations must pass T0–T4 before sealed evaluation.

Supporting contracts: **[NDJSON-CONTRACT.md](NDJSON-CONTRACT.md)**, **[DETECTION-CONTRACT.md](DETECTION-CONTRACT.md)**.

---

## 11. Non-goals

- No Telegram/Discord/GitHub API on the endpoint during `hunt`.
- No plaintext tokens in NDJSON.
- No dependency on a pre-published list of evaluation sample names, repos, or paths in source code.

---

## 12. Deliverables checklist

- [ ] `lolc2-hunt.exe` — `hunt`, `timeline`, `help`, `version`, `self-test`
- [ ] Velociraptor YAMLs (§9)
- [ ] `data/domains.csv` / allowlist for DNS-assisted process selection (editable tables, not Go string literals for one case)
- [ ] Tests passing [TEST-SUITE.md](TEST-SUITE.md) T0–T4 (T5 optional; T6 required)
- [ ] Operator doc ≤1 page: two hunt modes + one timeline flow + env table (§3)
