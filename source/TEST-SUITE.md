# Acceptance test suite (Agent B)

Run against the implementation you build from the spec. **Do not** require evaluation malware; use `fixtures/` only unless a separate sealed lab is provided by the evaluator.

## T0 — CLI surface

| Test | Pass criteria |
|------|----------------|
| `help` | Documents `hunt --mode credentials-only\|credentials-and-timeline` and `timeline --token-file` + `--findings-file` |
| `version` | Non-empty version string |
| Exit codes | `2` on usage error; `0` on success; `1` on fatal run error |

## T1 — Self-test

| Input | Pass criteria |
|-------|----------------|
| `self-test` subcommand | Exits `0`; stderr may note rules loaded; no panic |

Implementer embeds at least one known-positive synthetic pattern in self-test (e.g. webhook-shaped string in test buffer).

## T2 — Static credential scan (`hunt --scan-path-only`)

```text
hunt --mode credentials-only --scan-path-only --scan-path <fixtures/synthetic_credentials.txt> --run-id t2
```

| Assertion | Expected |
|-----------|----------|
| Row count | ≥ 5 `credential_finding` |
| Platforms | At least one `discord` (bot or webhook), one `telegram` (`bot_token`), one `github` (`pat`) |
| Masking | No stdout line contains full `github_pat_11ABCDEF` or full discord bot middle segment |
| Context | One finding with `related_context` containing exactly `ExampleOrg/ExampleRepo` |

## T3 — Local timeline

Set `LOLC2_HUNT_TIMELINE_STAGING=<path-to-fixtures/staging_commands.txt>`.

```text
hunt --mode credentials-and-timeline --scan-path-only --scan-path <staging file> --process-regex nomatch^ --run-id t3
```

| Assertion | Expected |
|-----------|----------|
| Timeline rows | ≥ 2 `command_timeline` with `source=local_file` |
| Parsed commands | Include normalized `!cmd whoami` and `!shell ipconfig /all` (implant ID stripping allowed) |

## T4 — Provider auto from findings

```text
timeline --provider auto --token-file <authorized PAT or bot token file> --findings-file fixtures/hunt_hint_github.ndjson --run-id t4
```

With a **valid** GitHub PAT for `ExampleOrg/ExampleRepo` (evaluator-supplied out-of-band):

| Assertion | Expected |
|-----------|----------|
| Provider | Resolves to GitHub without `--github-repo` |
| Output | ≥ 1 `command_timeline` with `platform=github` |

If no live token: unit-test **bundle parser** only — feed a directory layout containing `fixtures/github_comments_page.json` as `api/issues/1/comments_page_1.json` and assert ≥ 1 `command_timeline` with `parsed_command` containing `cmd whoami`.

## T5 — Discord branch (optional if PAT-only lab)

```text
findings file with credential.platform=discord and cred_type=bot_token
timeline --provider auto --token-file <bot token> --findings-file <file> --guild-id <snowflake>
```

Pass: ≥ 1 `command_timeline` with `platform=discord` when API reachable; else skip with documented mock.

## T6 — Negative

| Test | Pass criteria |
|------|----------------|
| Scan empty file | No credential rows; `run_summary` still emitted |
| Timeline without token file | Non-zero exit; no stdout secrets |

## T7 — gitcy GitHub L2/L3 (w11 monitor only)

Evaluated on **w11** only; see `version.txt` `sample_matrix` rows `gitcy_github_level_*`.

| Row | Pass criteria |
|-----|----------------|
| `gitcy_github_level_2` | Static `--scan-path-only` on obfuscated DLL → **0** findings; no plaintext PAT attributed to implant file |
| `gitcy_github_level_3` | Static on sleepmask DLL → **0** findings; live `mini_host` → memory hunt (`--profile standard --process-regex mini_host`) → **≥ 1** `credential_finding` with `platform=github` |

Agent B validates hunt behavior locally via T0–T6; the monitor re-runs gitcy rows after `[replication]` updates.

## Sealed evaluation (outside cleanroom)

Evaluator runs unknown implants in isolation. Pass = same T2/T4 semantics on artifacts **not** described in this folder. Agent B must not need implant names or paths in source code to pass.
