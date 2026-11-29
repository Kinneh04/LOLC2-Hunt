# LOLC2-Hunt User Manual (Operator Guide)

**Team Pan Pan** · Singapore Institute of Technology  
Applies to **LOLC2-Hunt `v0.2.2+`** (Windows x64)

---

## 1. Prerequisites

- **Operating System:** 64-bit Windows 10 or Windows 11.
- **Privileges:** Administrator privileges (`SeDebugPrivilege`) are required to inspect loaded modules and read private memory of other processes. Windows Protected Processes (PPL) cannot be read by user-mode scanners.
- **Velociraptor (optional):** Velociraptor client with `EXECVE` permission enabled for fleet deployment.

---

## 2. Command-Line Usage

The CLI intentionally exposes only two operational modes to prevent misconfiguration and enforce clear legal/authorization boundaries:

```powershell
.\lolc2-hunt.exe --help
.\lolc2-hunt.exe --mode api-key-only
.\lolc2-hunt.exe --mode api-key-and-history
```

### Modes

| Mode | Flag | What It Does | External Cloud Calls |
| --- | --- | --- | --- |
| **Key Extraction Only** *(default)* | `--mode api-key-only` | Performs process ranking, loaded DLL survey (Authenticode + hijack names + static scan), unsigned standalone EXE & script-host checks, unbacked RWX sweep, outbound TCP/DNS triage, and multi-pass memory scanning (plaintext + 1-byte XOR + wake-window polling). | **None.** Recovered credentials are verified locally via structural/entropy validators and never used against external accounts. |
| **Key + History Pull** *(opt-in)* | `--mode api-key-and-history` | Runs the complete endpoint hunt above, live-validates recovered tokens against platform APIs (`@me`, `/user`, `getMe`), pulls read-only operator command timelines and exchanged files/images, and writes collected files + `manifest.json` to `%TEMP%\lolc2-hunt-artifacts-<run_id>\`. | **Yes (read-only).** Only run with explicit investigation authorization or in an isolated lab. |

### Streams & Exit Codes

- **`stdout`:** Strictly newline-delimited JSON (**NDJSON**), one JSON object per line.
- **`stderr`:** Human-readable diagnostic messages and errors.
- **Exit codes:**
  - `0`: Scan completed cleanly (or produced findings with partial errors recorded in `run_summary.errors`).
  - `1`: Fatal execution error (no findings and errors encountered).
  - `2`: Invalid CLI arguments or mode value.

---

## 3. Understanding NDJSON Output

Every run emits zero or more finding rows followed by one final `run_summary` row:

| `record_type` | Description | Key Fields |
| --- | --- | --- |
| `module_finding` | Suspicious, unsigned, or search-order hijacked DLL (`WINSTA.dll`, `VERSION.dll`, `CRYPTBASE.dll`, `WINMM.dll`, `UXTHEME.dll`, `chrome_elf.dll`). | `process`, `module` (`name`, `path`, `signed`, `signer_status`, `size_bytes`, `static_cred_count`), `signals` |
| `connection_finding` | Active `ESTABLISHED` outbound TCP connection on ports `80/443/8443` correlated via DNS cache / reverse DNS. | `process`, `remote`, `remote_host`, `platform_hint`, `signals` |
| `credential_finding` | Recovered Discord, Telegram, or GitHub credential passing structural/entropy validation. | `process`, `credential` (`platform`, `cred_type`, `state`, `masked_value` [recovered value], `sha256`, `related_context`), `signals` |
| `command_timeline` | Reconstructed operator command, paired implant reply, and attachment metadata (`api-key-and-history` only). | `platform`, `source`, `timestamp_utc`, `direction`, `parsed_command`, `shell_reply`, `shell_reply_sha256`, `attachments[]`, `evidence_path` |
| `run_summary` | Per-run telemetry, phase timings, error list, and artifact upload index. | `run_id`, `profile`, `processes_scanned`, `module_processes_scanned`, `memory_process_scans`, `duration_ms`, `module_phase_ms`, `memory_phase_ms`, `timeline_phase_ms`, `artifact_bundle_path`, `artifact_files[]`, `partial_failure`, `errors` |

### Quick Analysis in PowerShell

```powershell
# Run and save output
.\lolc2-hunt.exe --mode api-key-and-history > hunt.ndjson

# Parse NDJSON rows
$rows = Get-Content hunt.ndjson | ConvertFrom-Json

# Inspect recovered credentials
$rows | Where-Object record_type -eq 'credential_finding' |
  Select-Object @{n='PID';e={$_.process.pid}}, @{n='Proc';e={$_.process.name}},
                @{n='Platform';e={$_.credential.platform}}, @{n='Type';e={$_.credential.cred_type}},
                @{n='State';e={$_.credential.state}}, @{n='SHA256';e={$_.credential.sha256}}

# Inspect operator command timeline
$rows | Where-Object record_type -eq 'command_timeline' |
  Select-Object timestamp_utc, platform, parsed_command, shell_reply

# Inspect run summary and collected artifact directory
$rows | Where-Object record_type -eq 'run_summary' | Format-List
```

---

## 4. Collected Evidence Directory (`api-key-and-history`)

When files or API snapshots are pulled, LOLC2-Hunt writes them into `%TEMP%\lolc2-hunt-artifacts-<run_id>\` with SHA-256 digests recorded in `manifest.json` and `run_summary.artifact_files`:

```text
%TEMP%\lolc2-hunt-artifacts-<run_id>\
├── manifest.json
├── discord\<guild_id>\<channel>\
│   ├── messages.json
│   └── <msg_id>_<filename>
├── github\<owner>__<repo>\
│   ├── repo.json, branches.json, issues.json, pulls.json, releases.json
│   ├── issues\<n>\comments.json
│   ├── issues\<n>\attachments\<filename>
│   ├── commits\<branch>_page_<n>.json
│   ├── releases\<id>_<filename>
│   └── tree\<branch>\...              (unpacked branch files, no duplicate zipball)
└── telegram\
    ├── bot\attachments\<chat>_<msg>_<filename>
    └── session_<sha8>\
        ├── me.json, dialogs.json
        ├── chats\*.jsonl
        └── media\*
```

### Collection Bounds

- **Discord:** All bot guilds, text channels, and active threads (up to `8` concurrent requests, up to `200` messages/channel).
- **GitHub:** Up to `5` repositories (prioritizing `owner/repo` context near the recovered PAT), issue comments, commits, releases, and unpacked default-branch files.
- **Telegram Bot API:** Pending updates via `getUpdates?offset=-100&limit=100` (server retention ≤ 24 h) and `getFile` for documents/photos.
- **Telegram User Session (Telethon MTProto):** Saved Messages (up to `1,000`), dialog chats (up to `500` each), chunked `512 KiB` media downloads.
- **File / Attachment Cap:** `10 MiB` per file, `50` files per platform (path-sanitized and SHA-256 hashed).

---

## 5. Velociraptor Fleet Deployment

Two Windows client artifacts are included in [`source/artifacts/`](../artifacts/):

1. **`Custom.LOLC2.Hunt.yaml`** *(recommended)*: Distributes `lolc2-hunt.exe` from Velociraptor's tool inventory via `Generic.Utils.FetchBinary` with SHA-256 verification (`expected_hash`).
2. **`Custom.LOLC2.Hunt.Local.yaml`** *(air-gapped / pre-staged lab)*: Executes a pre-staged binary at `ToolPath` (default `C:\Tools\lolc2-hunt.exe`).

### Setup Steps

1. Download `lolc2-hunt.exe` and `Custom.LOLC2.Hunt.yaml` from the **same** GitHub Release (so `expected_hash` matches `SHA256SUMS.txt`).
2. In Velociraptor GUI: **View Artifacts → Add an artifact**, paste/import `Custom.LOLC2.Hunt.yaml`.
3. Open **Server Tools / Tool Setup**, locate `LOLC2HuntWindows`, and upload `lolc2-hunt.exe`.
4. Launch a **Client Collection** or **Hunt** targeting Windows endpoints:
   - Choose `HuntMode = APIKeyOnly` (key extraction only) or `HuntMode = PullDataWithAPIKey` (key + history & file upload).
   - Ensure the target client config allows `EXECVE`.
5. Review results:
   - **Results tab:** Filter by `record_type` (`credential_finding`, `module_finding`, `connection_finding`, `command_timeline`, `run_summary`).
   - **Uploaded Files tab:** Collected screenshots, attachments, and JSON snapshots appear individually under their relative paths (`discord/...`, `github/...`, `telegram/...`) for direct preview and download.

---

## 6. Operational Bounds & Known Caveats

| Stage | Bound | Notes |
| --- | --- | --- |
| Loaded DLL static scan | `≤ 16 MiB` per DLL (4 worker threads) | Larger DLLs still emit `module_finding` and promote their PID to memory scanning. |
| Unsigned standalone user EXEs | `≤ 4` unique images | Unsigned EXEs rank first and auto-promote to memory/sleep-mask polling even with 0 static hits. |
| Unbacked RWX sweep | `≤ 40` eligible processes, `≤ 512` regions | Metadata-only `VirtualQueryEx` (stops on first hit). |
| Memory-scan shortlist | `≤ 10` PIDs (`≤ 4` `Discord.exe`) | Bounds initial scan to `≤ 640 MiB` using a reused `2 MiB` read buffer. |
| Memory read & polling | `64 MiB` initial / `16 MiB` follow-up (`1024 B` overlap) | `40 × 250 ms` (~10 s) on hijack DLLs; `1 + 6 × 1 s` (~6 s) on other suspicious PIDs. |

- **Long-sleep AES implants:** 1-byte XOR sleep masks are decoded immediately while asleep. Strongly encrypted (e.g., AES) sleep masks are caught when a wake window overlaps the default 6–10 s polling window; longer beacon intervals are a direct wait-time trade-off (increasing the polling window in `internal/hunt/hunt_windows.go` extends coverage).
- **Telegram Bot API caveats:** Telegram removes updates once consumed by a running implant and retains unconsumed updates for at most 24 hours. Calling `getUpdates` with `offset=-100` can drop older queued updates, collide with an active implant's long poll (`HTTP 409 Conflict`), or fail if the bot uses a webhook.
- **Sensitive output:** Recovered credentials appear in `credential_finding` rows so investigators can verify or pivot immediately. Store and transmit NDJSON exports under appropriate incident-response access controls.

---

## 7. Troubleshooting

- **Zero memory findings on a known implant:** Confirm the terminal/service is running as **Administrator** (elevated) and that the host process is not a Windows Protected Process (PPL).
- **Velociraptor `expected_hash` mismatch:** Ensure `Custom.LOLC2.Hunt.yaml` and `lolc2-hunt.exe` were downloaded from the same GitHub Release, or recompute `(Get-FileHash lolc2-hunt.exe -Algorithm SHA256).Hash.ToLower()` and update `expected_hash`.
- **Velociraptor `EXECVE` denied:** Verify the client configuration permits `EXECVE` for custom client artifacts.
