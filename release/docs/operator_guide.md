# Operator guide

## Administrator (one time)

1. Import `artifacts/Custom.LOLC2.Hunt.yaml` (and optional server artifacts under `artifacts/server/`) into the Velociraptor artifact repository.
2. Open **Tool Setup** for each artifact and upload `release/lolc2-hunt.exe` as tool `LOLC2HuntWindows`.
3. Confirm client policy allows `EXECVE` on endpoint collections.
4. On the **server**, set `LOLC2_HUNT_BUNDLE_ROOT` to a case-evidence directory if you do not want GitHub bundles under the system temp folder.
5. Run `velociraptor artifacts verify Custom.LOLC2.Hunt` on your server version and adjust VQL if needed.

**Operator surface:** Velociraptor parameters are intentionally small (profile, regex, repo, token file, run id). The EXE still accepts extra CLI flags for lab use; do not duplicate them in the GUI unless you have a documented need.

## Analyst (each hunt)

1. Select Windows endpoints or create a hunt.
2. Choose **Custom.LOLC2.Hunt**.
3. Set **Profile** (`quick`, `standard`, `deep`) and optional filters.
4. Start collection and review NDJSON rows parsed from stdout plus stderr logs.

## CLI (manual / lab)

```text
lolc2-hunt.exe hunt --profile standard --format ndjson --run-id manual-001
```

Never double-click the EXE: running without a subcommand prints usage and exits.

## Output

- Findings use `record_type=credential_finding` with masked credentials only.
- Command history uses `record_type=command_timeline` (masked content, SHA-256, parsed operator command).
- A final `record_type=run_summary` row reports counts and partial failures.

## Command timeline (stealth model)

**On endpoints (default):** `hunt` enables `--collect-timeline` (default true). Collection reads heuristic local staging paths (Cerberos-style defaults under `C:\.config\` and `%TEMP%`) and scans **implant process memory** for common operator command shapes and JSON `content` fields — **no Telegram or Discord API calls on the victim**. Staging paths and process scope are not fixed to one implant: use `--timeline-staging` (comma-separated) to replace the default file list, `--timeline-memory-only` to skip files and use memory only, `--timeline-process-regex` to choose which processes are memory-scanned (empty uses a generic interpreter/packer regex), and `--timeline-platform` to set the `platform` field on `command_timeline` rows (default `unknown`). Credential scanning still uses `--process-regex` / `--scan-all` as before.

**On the server / analyst host:** After credentials identify a **Discord** guild, import `artifacts/server/Custom.LOLC2.Timeline.Discord.yaml` and run with a bot token file stored only on the server:

```text
lolc2-hunt.exe timeline --provider discord --guild-id GUILD_ID --token-file C:\secure\bot.token --max-messages 50 --run-id case-001
```

**GitHub:** After **`Custom.LOLC2.Hunt`** finds a PAT, run **`Custom.LOLC2.Timeline.GitHub`** with `TokenFile` (same PAT on the server), optional `FindingsFile` pointing at the hunt NDJSON export, and `RunID`. The EXE resolves `OWNER/REPO` from `credential.related_context` near the token in memory (URLs or `owner`/`repo` literals) or, if absent, archives up to 25 repos visible to the PAT. Set `GitHubRepo` only to force one repo. Bundle path: `run_summary.artifact_bundle_path`.

Endpoint hunt records `related_context` on GitHub PAT findings automatically; no extra hunt parameters.

Disable local timeline on endpoints with `hunt --collect-timeline=false` if you need a credentials-only pass.

## Lab variant (no tool inventory)

`artifacts/Custom.LOLC2.Hunt.Local.yaml` runs the exe from a path on the endpoint (`ToolPath`, default `C:\Tools\lolc2-hunt.exe`) instead of Velociraptor's tool inventory. Same output rows. Use it when tool delivery fails or for single-VM lab runs. The error row `lolc2-hunt.exe not found at ToolPath` means the path is wrong.

## Detection notes

- The scanner skips its own process and `velociraptor*` processes (their memory holds this tool's rule text and the exe's built-in self-test sample).
- Telegram `session_ref` keyword hits and phone numbers are reported only when a strong Telegram credential (api_id, api_hash, session string, bot token) is found in the same memory region/file. Repeated-digit numbers are rejected.
