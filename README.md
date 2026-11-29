# LOLC2-Hunt

**Team Pan Pan** · Singapore Institute of Technology

**LOLC2-Hunt** is a self-contained Windows x64 endpoint scanner and C2 timeline collector for living-off-the-land command-and-control (**LOLC2**) implants abusing **Discord**, **Telegram**, and **GitHub**. Because LOLC2 traffic blends into legitimate HTTPS endpoints (`discord.com`, `api.telegram.org`, `api.github.com`), LOLC2-Hunt hunts the **authentication credentials** implants must carry in loaded DLLs, scripts, standalone binaries, or process memory (including **1-byte XOR** and **AES wake-window sleep-masked** tokens), and optionally uses recovered keys to reconstruct operator command history and exfiltrated files.

---

## Download Prebuilt Binaries

Prebuilt Windows x64 binaries (`lolc2-hunt.exe`), `SHA256SUMS.txt`, and hash-pinned Velociraptor artifacts (`Custom.LOLC2.Hunt.yaml`, `Custom.LOLC2.Hunt.Local.yaml`) are published under **[GitHub Releases](https://github.com/Kinneh04/LOLC2-Hunt/releases)** (not committed to Git).

---

## Quick Start

> **Requirements:** 64-bit Windows 10/11 running from an **elevated (Administrator)** shell (`SeDebugPrivilege` is required for cross-process memory inspection).

### 1. Direct CLI Execution

```powershell
# Default: endpoint credential & artifact extraction only (no external C2 API access)
.\lolc2-hunt.exe --mode api-key-only

# Opt-in (authorized investigations): extract keys + pull C2 command history & files
.\lolc2-hunt.exe --mode api-key-and-history

# Save structured NDJSON output to a file while viewing diagnostics on stderr
.\lolc2-hunt.exe --mode api-key-and-history > hunt_out.ndjson
```

| Mode | CLI Flag | Behavior & Authorization Scope |
| --- | --- | --- |
| **Key extraction only** *(default)* | `--mode api-key-only` | Runs process/DLL/RWX/network triage and multi-pass memory credential recovery locally. **Never authenticates to or pulls data from external attacker-controlled accounts** (safe when third-party cloud access is outside legal scope). |
| **Key + history pull** *(opt-in)* | `--mode api-key-and-history` | Runs the full endpoint hunt, live-validates recovered credentials, pulls read-only operator command timelines and exchanged files/images from Discord, GitHub, and Telegram, and saves artifacts under `%TEMP%\lolc2-hunt-artifacts-<run_id>\` with `manifest.json`. |

Exit codes: `0` success, `1` fatal error, `2` invalid CLI usage.

### 2. Velociraptor Fleet Deployment

1. Download `lolc2-hunt.exe`, `SHA256SUMS.txt`, and `Custom.LOLC2.Hunt.yaml` from the latest **[GitHub Release](https://github.com/Kinneh04/LOLC2-Hunt/releases)**.
2. In Velociraptor, import `Custom.LOLC2.Hunt.yaml` (or [`source/artifacts/Custom.LOLC2.Hunt.Local.yaml`](source/artifacts/Custom.LOLC2.Hunt.Local.yaml) for pre-staged/air-gapped endpoints).
3. In **Tool Setup**, upload `lolc2-hunt.exe` as tool `LOLC2HuntWindows` (its SHA-256 is verified against `expected_hash` before execution).
4. Start a Client Collection or Fleet Hunt with `HuntMode`:
   - `APIKeyOnly` → `--mode api-key-only`
   - `PullDataWithAPIKey` → `--mode api-key-and-history`
5. Review typed NDJSON rows (`module_finding`, `connection_finding`, `credential_finding`, `command_timeline`, `run_summary`) and inspect collected screenshots/files directly under **Uploaded Files** (uploaded per file with clean relative paths, no nested ZIPs).

---

## How It Works (Pipeline Overview)

1. **Process Ranking & Triage:** Ranks active processes (LOLBINs → C2 carriers → browsers → general), runs a 4-worker loaded-DLL survey (Authenticode + hijack names such as `WINSTA.dll` / `VERSION.dll` + static scan `≤ 16 MiB`), scans unsigned standalone user EXEs (`≤ 4`) and script hosts, performs an unbacked RWX sweep (`≤ 40` eligible processes, `≤ 512` regions), and maps `ESTABLISHED` TCP `80/443/8443` sockets via DNS/RDNS.
2. **Shortlisting (`≤ 10` PIDs, `≤ 4` `Discord.exe`):** Only processes with verified triage indicators enter deep memory scanning.
3. **Structural Credential Validation:** Scans ASCII, printable runs, and UTF-16LE across Discord bot tokens/webhooks, Telegram bot tokens/`api_id`/`api_hash`/Telethon `StringSession`s (263/275-byte binary layout + DC + 256-byte key entropy), and GitHub classic/fine-grained PATs (+ nearby `owner/repo` context).
4. **Sleep-Mask Recovery:**
   - **Strategy 1 (1-Byte XOR):** Single-pass anchor deduction (`'.'`, `':'`, `'_'`, `"1A"`/`"1B"`) with 24-byte zero-run lookahead recovers XOR-masked credentials while the implant sleeps.
   - **Strategy 2 (AES / Multi-Byte Wake Windows):** Repeated size-capped `2 MiB` chunked reads (`64 MiB` initial / `16 MiB` follow-up with a `1024`-byte cross-chunk overlap carry), up to `40 × 250 ms` on hijack DLLs and `1 + 6 × 1 s` on other suspicious processes, stopping early on valid recovery.
5. **Read-Only Timeline & Attachment Collection (`api-key-and-history`):** Queries Discord (guilds/channels/threads/attachments), GitHub (up to 5 repos, issue comments, commits, releases, unpacked branch files), and Telegram (Bot API `getUpdates`/`getFile` and MTProto `gotd/td` user sessions), bounded at `10 MiB`/file and `50` files/platform.

---

## Build & Test from Source

Requires **Go 1.26+** on 64-bit Windows:

```powershell
cd source
go test -count=1 ./internal/cli ./internal/detect ./internal/hunt ./internal/timeline
go build -trimpath -ldflags="-s -w" -o lolc2-hunt.exe ./cmd/lolc2-hunt
```

---

## Documentation & User Manual

- **[User Manual / Operator Guide](source/docs/operator_guide.md):** Detailed CLI usage, NDJSON output reference, PowerShell analysis examples, Velociraptor setup, operational bounds, and troubleshooting.
- **[Build & Release Guide](source/docs/build.md):** Building from source, running automated tests, verifying SHA-256 hashes, and publishing releases.
- **[OPSEC & Legal Guidelines](source/docs/opsec_legal.md):** Authorization boundaries, sensitive output handling, and Telegram API caveats.

## Repository Layout

- `source/cmd/`, `source/internal/`: Go source code and automated test suites
- `source/artifacts/`: Velociraptor client artifacts (`Custom.LOLC2.Hunt.yaml`, `Custom.LOLC2.Hunt.Local.yaml`)
- `source/docs/`: User manual, build guide, and legal/OPSEC notes
- `source/data/`, `source/fixtures/`: Embedded domain lists and synthetic test fixtures
- `.github/workflows/release.yml`: Automated Windows CI test, build, hash patching, and GitHub Release publishing
- `results/`: Sample Velociraptor collection exports
