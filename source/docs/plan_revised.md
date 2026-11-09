# LOLC2-Hunt — Single-Executable Velociraptor Integration Plan

**Team Pan Pan** · Singapore Institute of Technology  
**Project:** *LOLC2-Hunt: Hunting for Living-off-the-Trusted-Service C2 Malware*  
**Scope:** Telegram, Discord and GitHub · Windows 10/11 endpoints · Velociraptor

---

## 1. Project Goal

Build **one self-contained Windows executable, `lolc2-hunt.exe`,** that Velociraptor can distribute to endpoints and run with command-line arguments.

The intended operator experience is:

1. Import one Velociraptor artifact YAML file: `Custom.LOLC2.Hunt.yaml`.
2. Upload `lolc2-hunt.exe` once in the artifact's **Tool Setup** screen (or configure a pinned release URL).
3. Select one or more Windows clients in Velociraptor, choose **Collect Artifact → Custom.LOLC2.Hunt**, and configure the hunt options in the GUI.
4. Velociraptor distributes/caches the executable, starts it with the selected arguments, and returns structured findings as collection results.
5. Analysts review the collection and, when enabled, run the server-side analysis artifacts for credential classification, timeline reconstruction and reporting.

**The EXE is the endpoint scanner. Velociraptor remains the deployment, execution, collection and fleet-management layer.** The project will not fork or rebuild the Velociraptor client.

### Deliverables

| Deliverable | Purpose |
|---|---|
| `lolc2-hunt.exe` | Single self-contained Windows x64 scanner; contains the YARA rules, domain lists and default allowlist data it needs at runtime |
| `Custom.LOLC2.Hunt.yaml` | Thin Velociraptor client artifact; exposes GUI parameters, fetches the managed tool and invokes it with arguments |
| Server-side artifacts | Optional follow-on processing for the restricted credential vault, approved API probes and timeline/report generation |
| Test corpus and documentation | Controlled samples, benign baseline, evaluation matrix and operator guide |

The release experience is therefore **one EXE plus one small YAML artifact**. The YAML is required because Velociraptor uses artifacts to define and audit endpoint collections; it is not another endpoint program that users must install.

---

## 2. Integration Design: Velociraptor Tools + `execve`

Use Velociraptor's built-in **external Tools** mechanism. A tool is registered in the server's inventory, declared as a dependency by an artifact, delivered to an endpoint when required, and cached for subsequent collections. The artifact then invokes it through VQL's `execve` plugin.

```text
                 ANALYST / VELOCIRAPTOR GUI
                              |
                   Collect Custom.LOLC2.Hunt
                              |
                              v
                 Custom.LOLC2.Hunt.yaml
                 (GUI parameters + VQL)
                              |
                   FetchBinary(ToolName=...)
                              |
                 Velociraptor Tool Inventory
                              |
              distribute / verify / cache EXE
                              |
                              v
                    lolc2-hunt.exe hunt
                       --arg value ...
                              |
                 JSONL findings on stdout
                 diagnostics on stderr
                              |
                              v
                  Velociraptor collection
                              |
             +----------------+----------------+
             |                                 |
             v                                 v
       Endpoint findings              Server-side analysis
       and process context             (opt-in / authorized)
                                               |
                                  vault → probes → timeline
                                               |
                                         report / export
```

### Why this is the preferred UX

- **No manual endpoint installation:** Velociraptor delivers the executable when the artifact runs.
- **One managed binary:** the server inventory tracks the tool version and hash; endpoints cache it and reuse it.
- **GUI-driven operation:** analysts select the artifact and set parameters instead of typing commands on every endpoint.
- **Auditable execution:** the artifact collection records which client was targeted and what collection was run.
- **No shell quoting problems:** the artifact passes an argument array to `execve`; it must not build a single command string or invoke `cmd.exe`/PowerShell as a wrapper.
- **Supports restricted networks:** the administrator can upload the EXE through Tool Setup and serve it from the Velociraptor server; the endpoints do not need GitHub or PyPI access.

### What this design is not

- It is **not** a new Velociraptor client executable.
- It is **not** an EXE that contains the Velociraptor server or its GUI.
- It does **not** remove the need for the Velociraptor agent/server or the importable artifact YAML.
- It does **not** make server-side API analysis run on the endpoint. Third-party API requests remain a separate, controlled server-side stage.

Velociraptor's Autoexec/repack feature can embed tools and a predefined command into a custom Velociraptor binary. That is useful for a standalone/offline collector, but it is not the primary design because this project is intended to be launched and managed by an existing Velociraptor deployment.

---

## 3. Executable Contract

The executable should have a small, stable CLI. Velociraptor passes each argument separately.

### Commands

```text
lolc2-hunt.exe hunt [options]
lolc2-hunt.exe version
lolc2-hunt.exe self-test
lolc2-hunt.exe help
```

`hunt` is explicit: launching the EXE without a command must print usage and exit, not silently start scanning. This avoids accidental execution when an analyst double-clicks the file.

### Initial hunt arguments

| Argument | Purpose | Default |
|---|---|---|
| `--profile` | Select scan depth: `quick`, `standard` or `deep` | `standard` |
| `--process-regex` | Narrow scanning to process names/paths matching a pattern | `.*` |
| `--include-browsers` | Include browser processes in target selection | `true` |
| `--scan-all` | Scan all eligible processes instead of the narrowed target list | `false` |
| `--etw-duration` | Time-boxed ETW observation window in seconds | `600` |
| `--burst-scans` | Number of short-interval memory scans after a trigger | `5` |
| `--dump-region` | Save a memory region around a match for approved lab analysis | `false` |
| `--format` | Machine output format; initially only `ndjson` | `ndjson` |
| `--run-id` | Velociraptor collection/run identifier for correlation | supplied by artifact |

The exact names can change during implementation, but the interface must remain versioned and documented. Avoid exposing dozens of low-level flags in the GUI. Most users should only need `Profile`, `ProcessRegex`, `IncludeBrowsers`, `ScanAll` and `ETWDuration`.

### Output contract

- **stdout:** newline-delimited JSON (NDJSON), one event/finding per line. No human-readable banners or progress messages on stdout.
- **stderr:** diagnostic and progress messages, safe to include in collection logs.
- **exit code:** `0` for completed scan, non-zero for a fatal or partial failure. The summary record must indicate partial collection and skipped capabilities.
- **schema version:** every record includes `schema_version` and `record_type` so later releases can evolve without silently breaking the artifact parser.
- **bounded output:** cap record size and total output. Large evidence should be written to a separate file and uploaded by the artifact only when the relevant option is enabled.

Example finding shape (illustrative):

```json
{
  "schema_version": 1,
  "record_type": "credential_finding",
  "host": "HOST01",
  "process": {
    "pid": 4321,
    "ppid": 1200,
    "name": "sample.exe",
    "path": "C:\\Users\\Public\\sample.exe",
    "signer_status": "unsigned"
  },
  "credential": {
    "platform": "discord",
    "type": "webhook",
    "state": "dynamic_memory",
    "masked_value": "123456789012345678...",
    "sha256": "<digest>"
  },
  "memory": {
    "region_type": "private",
    "protection": "RWX",
    "unbacked": true
  },
  "network": {
    "remote_domain": "discord.com"
  },
  "signals": ["unbacked_private_memory", "platform_network_context"]
}
```

**Never print raw credentials to stdout, stderr or normal collection rows.** If a later server-side stage needs the actual credential for an approved lab-owned account, it must receive it through a separately designed encrypted handoff (see §8). Masking a token in a table is not sufficient protection if the raw token is still present elsewhere in the collection.

---

## 4. Velociraptor Operator Workflow

### One-time administrator setup

1. Import `Custom.LOLC2.Hunt.yaml` into the Velociraptor artifact repository.
2. Open the artifact's **Tool Setup** screen.
3. Register/upload the Windows x64 `lolc2-hunt.exe` as the tool named `LOLC2HuntWindows`.
4. Prefer serving the tool locally from the Velociraptor server. Pin the release SHA-256 in the release manifest and verify the uploaded tool before use.
5. Confirm the client policy permits `EXECVE` and that the artifact's required permissions are declared.

The artifact should declare the tool as a dependency and call `Artifact.Generic.Utils.FetchBinary(ToolName="LOLC2HuntWindows")`. It must handle a failed/empty fetch result safely and must not attempt to execute a null path.

### Every hunt

1. Select endpoint(s) or create a Velociraptor hunt.
2. Select `Custom.LOLC2.Hunt`.
3. Set the scan profile and any approved options.
4. Start the collection/hunt.
5. Review structured rows, stderr and the run summary in the collection.

The EXE should not need to be copied manually to endpoints, run through a remote shell, or configured separately on each host.

### Artifact implementation notes

- `tools:` declares `LOLC2HuntWindows` as an executable dependency.
- `FetchBinary` obtains the managed tool path.
- `execve(argv=[...])` launches the tool with one array element per argument.
- Do not concatenate parameters into a shell command string.
- Capture `Stdout`, `Stderr` and `ReturnCode`; parse NDJSON records into collection rows.
- Handle missing tool, non-zero exit status, malformed JSON and partial scans explicitly.
- Set `required_permissions: [EXECVE]` and document the effect of client-side `prevent_execve` policy.
- Validate the final YAML with `velociraptor artifacts verify` against the project's target Velociraptor version.

Illustrative VQL structure (not a final, version-validated artifact):

```yaml
name: Custom.LOLC2.Hunt
# The final artifact will also define GUI parameters and required permissions.
tools:
  - name: LOLC2HuntWindows
    serve_locally: true

sources:
  - query: |
      LET tool <= SELECT OSPath
        FROM Artifact.Generic.Utils.FetchBinary(
          ToolName="LOLC2HuntWindows")

      SELECT * FROM foreach(row=tool, query={
        SELECT Stdout, Stderr, ReturnCode
        FROM execve(argv=[
          OSPath,
          "hunt",
          "--profile", Profile,
          "--format", "ndjson",
          "--run-id", RunID
        ], sep="\\n", length=1000000)
      })
```

The exact parameter declarations, JSON parsing and file-upload logic are implementation tasks. Do not copy the illustrative snippet as a finished artifact without validating it against the installed Velociraptor version.

---

## 5. Endpoint Scan Pipeline

The EXE implements the endpoint stages internally. It does not call Velociraptor VQL plugins such as `pslist()`, `vad()` or `proc_yara()`; those are VQL capabilities, not functions exported to an external executable. Reimplement the required collection using Windows APIs and an embedded YARA-compatible scanning library, or revise the boundary if a capability proves impractical.

### Stage 0 — Scope and target selection

Collect process metadata, network context and signer information before expensive scans.

- Enumerate PID, PPID, process name/path, command line, user and creation time.
- Collect process sockets and DNS cache context where accessible.
- Verify Authenticode signer information.
- Candidate target if it has platform network/DNS context, is a browser process, or is unsigned/running from a user-writable path.
- Respect `ProcessRegex`, `IncludeBrowsers` and `ScanAll` settings.

Platform domains to begin with:

- Telegram: `api.telegram.org`
- Discord: `discord.com`, `discordapp.com`, `*.discord.gg`, `cdn.discordapp.com`
- GitHub: `api.github.com`, `raw.githubusercontent.com`, `gist.githubusercontent.com`, `objects.githubusercontent.com`

### Stage 1a — Static extraction

- Scan target executables, loaded module files and selected adjacent configuration/script files.
- Embed the YARA rules in the EXE at build time.
- Record path, SHA-256, rule name, platform, credential type, match offset and masked value.
- Limit user-writable directory scanning to configured globs and the selected scan profile.

### Stage 1b — Dynamic extraction

- Open target processes with the minimum permissions required.
- Enumerate memory regions and scan readable regions with the embedded YARA rules.
- Record PID, region base/size, protection, type and backing file if available.
- Flag credentials found in private/unbacked memory, especially executable or RWX regions.
- Memory-region dumping is disabled by default and must be an explicit lab/IR option.

### Stage 1c — Ephemeral extraction (ETW + burst scan)

Targets credentials that are decrypted only briefly around an API request.

**Strategy A — ETW URL capture:**

- Observe WinINet, WinHTTP and DNS-Client activity during the configured time window.
- Match URL/host events to Telegram, Discord and GitHub domains.
- Telegram bot tokens and Discord webhook tokens can appear in URL paths when those API forms are used.
- Verify provider GUIDs and event fields on the Windows versions used in the lab; do not assume every provider emits the same fields on every build.

**Strategy B — Triggered burst scan:**

- Trigger short-interval process-memory scans when a platform DNS resolution or connection is observed.
- Rate-limit bursts per PID to avoid excessive CPU use.
- Record whether a credential was found during a triggered scan or an ordinary scan.

**Known gaps:**

- Custom HTTP stacks such as .NET `SocketsHttpHandler`, Go `net/http` and Rust `reqwest` may not produce the expected WinINet/WinHTTP events.
- A token sent in an HTTP authorization header will not necessarily appear in a URL.
- Burst scanning is timing-dependent and may miss short decryption windows.
- Report measured coverage honestly; do not claim complete ephemeral credential visibility.

**Strategy C — API hooking:** defer as a stretch goal. It is intrusive, increases complexity and requires a separate safety review.

### Stage 2 — Context and correlation

For each credential hit, correlate:

| Indicator | Collection method | Why it matters |
|---|---|---|
| Process tree and command line | Windows process APIs | Identifies suspicious parent/launch patterns |
| Loaded DLLs | Module enumeration | Detects unexpected or unsigned modules and possible sideloading |
| Private RWX/unbacked regions | Virtual memory enumeration | Supports shellcode/injection hypotheses |
| Thread start addresses | Thread/process inspection | Finds execution outside expected image-backed ranges |
| Sockets and remote hosts | Network table + DNS cache | Correlates the process with a platform |
| User-Agent / request URL | ETW, when available | Adds protocol context; not guaranteed for every stack |
| Nearby files and persistence | Filesystem/registry/task enumeration | Finds dropped payloads and persistence links |

Produce one correlated record per `(Host, PID, CredentialHash)`.

---

## 6. Credential Rules and False-Positive Controls

Start from the following YARA patterns, embed the rule set in the executable, then refine it against test samples and the benign baseline.

```yara
rule LOLC2_Telegram_BotToken {
  meta: platform = "telegram" cred = "bot_token"
  strings:
    $tok = /[0-9]{8,10}:[A-Za-z0-9_-]{35}/ ascii wide
    $api = "api.telegram.org/bot" ascii wide nocase
  condition: $tok
}

rule LOLC2_Discord_Webhook {
  meta: platform = "discord" cred = "webhook"
  strings:
    $wh = /discord(app)?\.com\/api\/(v\d+\/)?webhooks\/[0-9]{17,20}\/[A-Za-z0-9_-]{60,70}/ ascii wide nocase
  condition: $wh
}

rule LOLC2_Discord_BotToken {
  meta: platform = "discord" cred = "bot_token"
  strings:
    $bt = /[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}/ ascii wide
  condition: $bt
}

rule LOLC2_GitHub_Token {
  meta: platform = "github" cred = "pat"
  strings:
    $classic = /gh[pousr]_[A-Za-z0-9]{36}/ ascii wide
    $fine    = /github_pat_[A-Za-z0-9_]{82}/ ascii wide
  condition: any of them
}
```

False-positive controls:

- Validate token structure before classifying a match.
- Require platform context in the same process or nearby evidence before raising severity.
- Baseline official/signed clients and expected session/config locations.
- Do not classify a token as malicious solely because it exists on disk or in memory.
- Keep the raw credential out of normal output; use a masked representation and stable digest for correlation.

---

## 7. Server-Side Analysis (Separate from the Endpoint EXE)

The endpoint EXE should **not** call Telegram, Discord or GitHub APIs directly. Keep any credential validation and platform-side timeline collection on the Velociraptor server, under explicit operator control and a documented authorization scope.

### Stage 3 — Restricted credential vault

- Ingest only findings from the approved collection.
- Deduplicate by credential digest.
- Mask values in normal analyst views.
- Store usable credentials only in a restricted server-side vault.
- Log every access and processing action.

**Required design before implementation:** normal Velociraptor collection output must never contain plaintext tokens. If a server-side stage genuinely requires the token value, implement a reviewed encrypted handoff: the endpoint encrypts the sensitive payload to a server-controlled public key; only the server-side component can decrypt it. Keep the private key out of the EXE and artifact YAML. Use a vetted cryptographic library/protocol rather than inventing an encryption scheme. Until this handoff and access controls are tested, disable credential-based live probes and timeline collection.

### Stage 4 — Passive permission enumeration

Only run against team-owned test credentials or explicitly authorized accounts. Use read-only methods and retain a global kill switch, `AllowLiveProbe=N`, by default.

| Platform | Credential | Candidate read-only checks | Notes / restrictions |
|---|---|---|---|
| Telegram | Bot token | `getMe`, `getWebhookInfo` | Do not call `getUpdates`; avoid methods that change webhook state or bot state |
| Discord | Webhook URL | `GET /api/webhooks/{id}/{token}` | Do not create, modify, send or delete webhook content |
| Discord | Bot token | `GET /users/@me`; authorized read-only guild/channel lookups | No Gateway session and no send/delete operations |
| GitHub | PAT | `GET /user`, inspect `X-OAuth-Scopes`, limited read-only repository/rate-limit queries | Record that token use may be visible in account audit/activity information |

Stop on the first authentication failure or rate-limit response. Log method, endpoint, masked token identifier, timestamp, analyst and result. Do not automate Discord user-account/self-bot tokens.

### Stage 5 — Command timeline reconstruction

| Platform | Source | Feasibility / constraint |
|---|---|---|
| Discord bot | Channel messages | Requires appropriate read permissions and channel identifiers; use read-only pagination |
| Discord webhook | Known message IDs | No general webhook message-history listing; do not assume full history can be recovered |
| GitHub | Issues, comments, commits and gists | Read-only API endpoints can provide useful revision/activity timelines |
| Telegram bot | Bot API | No general bot chat-history endpoint; endpoint-side artefacts are the primary route. Any message-forwarding workaround sends messages and is out of scope by default |

Normalize any recovered activity into:

`{Platform, ChannelOrRepo, MessageID, TimestampUTC, Author, Direction, ContentOrReference, ParsedCommand, Attachments}`

### Stage 6 — Scoring and report

Initial score (tune with lab data):

| Signal | Weight |
|---|---:|
| Credential in unbacked private/RWX memory | +30 |
| Browser process loads unsigned/out-of-place DLL | +25 |
| Bot-style User-Agent from a browser process | +20 |
| Unsigned binary in a user-writable path | +15 |
| Credential classified as read-write | +15 |
| Write-only webhook credential | +10 |
| Persistence entry points to the process | +10 |
| Official signed client in expected path | −40 |

Bands: **High ≥60**, **Medium 30–59**, **Low <30**. Scores are triage indicators, not proof of maliciousness. Provide a per-host view, cross-host view and CSV/JSON export. Keep a clear explanation of which signals contributed to every score.

---

## 8. Sensitive Data, Permissions and Safety Controls

- Never print raw tokens or authorization headers to stdout/stderr.
- Default to masked values and SHA-256 digests for correlation.
- Keep memory dumps disabled by default; require an explicit parameter and document their sensitivity.
- Keep all live API probes disabled by default and limited to owned/authorized lab accounts.
- Avoid state-changing API calls. Telegram `getUpdates` is excluded; Telegram message-forwarding recovery is excluded by default.
- Declare `EXECVE` in artifact permissions; do not bypass client policy that disables external execution.
- Pass arguments as an array to `execve`; never build a shell command from user-provided parameters.
- Add a maximum runtime, per-process limits, memory/CPU limits and cancellation handling.
- Test on isolated Windows VMs with snapshots and controlled egress.
- Document the scope and authorization for every test account, token, webhook and repository.

---

## 9. Repository Layout

```text
lolc2-hunt/
├── src/                         # EXE source code
│   ├── cli/                     # CLI and argument validation
│   ├── collect/                 # Process, module, memory, network and ETW collectors
│   ├── detect/                  # Embedded YARA/rule integration
│   ├── correlate/               # Endpoint context and finding correlation
│   └── output/                  # NDJSON writer and schema definitions
├── artifacts/
│   ├── Custom.LOLC2.Hunt.yaml   # Main client artifact / GUI entry point
│   └── server/                  # Optional restricted server-side artifacts
├── rules/LOLC2_Rules.yar        # Source rules; embedded into release EXE
├── data/
│   ├── domains.csv
│   └── allowlist.csv
├── lab/
│   ├── samples/                 # Keep samples private/off public repositories
│   ├── build-scripts/
│   └── scenarios.md
├── tests/
│   ├── expected_results/
│   ├── schema/                  # NDJSON schema/golden files
│   └── run_matrix.md
└── docs/
    ├── build.md
    ├── operator_guide.md
    ├── design.md
    ├── evaluation.md
    └── opsec_legal.md
```

The release package should contain at minimum:

```text
release/
├── lolc2-hunt.exe
├── Custom.LOLC2.Hunt.yaml
├── SHA256SUMS.txt
└── README.md
```

---

## 10. Test Lab and Evaluation

**Environment:** Windows 10/11 VMs, Velociraptor server and at least two enrolled clients, isolated network, team-owned Telegram/Discord/GitHub test accounts and benign baseline machines.

| Level | Scenario | Expected coverage |
|---|---|---|
| 1 | Direct C2 with plaintext, encrypted-at-rest/decrypted-at-start and per-request decryption variants | Static, dynamic and ephemeral stages |
| 2 | DLL sideloading into a signed browser/updater process | Memory scan and process/module correlation |
| 3 | Shellcode loader and sleep obfuscation | ETW trigger, burst scan and memory/thread context |

Matrix: **3 platforms × 3 levels × 3 credential states = 27 test cases**, plus benign baseline cases.

Metrics:

- Detection recall by stage, level, platform and credential state.
- False positives per host/hunt against the benign baseline.
- Credential-state coverage and credential classification accuracy.
- Timeline completeness for supported platforms, reported separately from endpoint detection.
- Operator tip-off/residual-effect tests for every server-side API method.
- Endpoint CPU, memory, runtime and ETW overhead.
- Tool delivery time, cache reuse, failed-download handling and behavior when `EXECVE` is disabled.
- Output correctness: valid NDJSON, stable schema, no plaintext credentials in normal collection output.

---

## 11. Milestones

| Week | Deliverable |
|---|---|
| 1 | Confirm CLI/output contract; import a test artifact; register and execute a trivial test EXE through Velociraptor Tools + `execve` |
| 2 | Build EXE skeleton (`hunt`, `version`, `self-test`), argument parser, NDJSON schema and build pipeline |
| 3 | Stage 0 target selection and Stage 1a static scanning; unit tests and Level 1 plaintext cases |
| 4 | Stage 1b memory scanning and VAD-style context; encrypted-at-rest/decrypted-at-start tests |
| 5 | Stage 1c ETW and burst scan; per-request credential test cases |
| 6 | Stage 2 correlation, allowlist baseline, performance controls and Velociraptor artifact parsing |
| 7 | Secure handoff design review; implement restricted server vault only if approved; otherwise keep live probes disabled |
| 8 | Server-side read-only enumeration and supported timeline sources; audit and kill-switch tests |
| 9 | Scoring/reporting, full 27-case evaluation, false-positive and operator tip-off tests |
| 10 | Tuning, documentation, reproducible release package and final demo |

The first milestone is deliberately an integration proof: **make Velociraptor distribute and execute a trivial EXE successfully before implementing the scanner.** This validates the core UX and catches tool-inventory, permissions and artifact-version issues early.

---

## 12. Acceptance Criteria

The project is ready for demonstration when:

1. An administrator can import one artifact YAML and register one EXE in Tool Setup.
2. An analyst can launch a hunt from the Velociraptor GUI without manually logging into or copying files to endpoints.
3. Velociraptor downloads/verifies/caches the EXE and invokes it using a separate argument array.
4. The artifact displays parsed findings and a run summary, including partial failures.
5. Re-running the artifact reuses the cached tool unless the registered version changes.
6. The EXE contains the required rules/default data and runs without Python, .NET runtime installation (if published self-contained), or other sidecar files; final runtime dependencies must be documented.
7. Normal endpoint output contains no plaintext credentials.
8. The scan honors runtime, resource and evidence-dump limits.
9. The artifact passes `velociraptor artifacts verify` on the target server version.
10. The lab evaluation reports recall, false positives, coverage and limitations for every tested level.

---

## 13. Open Decisions

1. Confirm whether Cloudflare Workers/Tunnels are in scope or whether the initial release is limited to Telegram, Discord and GitHub.
2. Choose the EXE implementation language after a short Windows API + ETW + memory scanning proof of concept.
3. Confirm target architecture: Windows x64 only for the first release, or additional builds later.
4. Decide whether memory-region dumps are needed for the assessed deliverable; default remains off.
5. Approve or remove the encrypted credential handoff. Until it is completed and reviewed, credential probing and platform timeline stages remain disabled.
6. Confirm which implant languages are represented in the Level 1 test corpus.
7. Keep API hooking and Telegram message-forwarding recovery out of the initial release unless separately justified and authorized.

---

## 14. Implementation References

- [Velociraptor — Managing external Tools](https://docs.velociraptor.app/docs/artifacts/tools/): tool inventory, artifact dependencies, automatic delivery/caching and Tool Setup.
- [Velociraptor — `execve`](https://docs.velociraptor.app/vql_reference/popular/execve/): external process execution, argument arrays and `EXECVE` permission.
- [Velociraptor — Autoexec mode](https://docs.velociraptor.app/docs/cli/autoexec/): alternative for repacking a custom Velociraptor binary with embedded tools and a predefined command; not the primary fleet workflow in this plan.

