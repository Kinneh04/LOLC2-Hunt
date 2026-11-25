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

| Mode | CLI `--mode` | Behavior |
|------|--------------|----------|
| API key only | `api-key-only` | Automatic credential hunt (Discord, Telegram, GitHub) across browsers and C2 carriers |
| API key + history | `api-key-and-history` | Same, then pull command history with recovered keys (guilds/repos auto-discovered) |

Velociraptor artifact parameter: **`HuntMode`** (`APIKeyOnly` | `PullDataWithAPIKey`). Map to `--mode` only. No other CLI flags.

---

## 3. No hardcoded implant data

Do **not** ship default paths to specific malware staging layouts, default process-name allow/deny lists tied to one family, or fixed `owner/repo` values.

Detection of browsers (Chrome, Edge, Firefox, Brave), Discord, Telegram, Python, GitHub Desktop, and common LOLBIN hosts is automatic. Production artifacts expose **mode** only.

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

1. Enumerate processes; scan loaded modules on browsers, Git hosts, C2 carriers, and non-OS hosts.
2. Emit `module_finding` rows and static `credential_finding` rows from suspicious modules.
3. Flag suspicious outbound ESTABLISHED sockets (`connection_finding`).
4. Memory-scan module-hit PIDs first (uncapped), then C2 carriers and connection-hit PIDs, with bounded multi-pass sampling for sleep-masked tokens.
5. If `api-key-and-history`: pull Discord/GitHub/Telegram command history using recovered keys in-process (no temp token files).
6. Emit final **`run_summary`**.

Stderr = diagnostics; stdout = NDJSON only.

---

## 6. Command history pull (`api-key-and-history`)

### Discord

- Auto-discover guilds via `/users/@me/guilds`.
- Read-only: list guild channels, fetch recent messages (bounded page size).
- Emit `command_timeline` with `platform=discord`.

### GitHub

- Repo from `related_context` or PAT-visible repos; newest issue comments.
- Emit `command_timeline` with `platform=github`.

### Telegram

- Read-only `getUpdates`; emit matching command-shaped messages.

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
| `Custom.LOLC2.Hunt` | CLIENT | `lolc2-hunt.exe --mode api-key-only\|api-key-and-history` |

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

- [ ] `lolc2-hunt.exe` — `--mode api-key-only|api-key-and-history`, `--help`
- [ ] Velociraptor YAMLs (§9)
- [ ] `data/domains.csv` / allowlist for DNS-assisted process selection (editable tables, not Go string literals for one case)
- [ ] Tests passing [TEST-SUITE.md](TEST-SUITE.md) T0–T4 (T5 optional; T6 required)
- [ ] Operator doc ≤1 page: two hunt modes + one timeline flow + env table (§3)
