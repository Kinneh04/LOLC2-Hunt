# NDJSON output contract

Stdout: one JSON object per line. Stderr: human diagnostics only.

## Common

- `schema_version`: positive integer (implementer chooses; must be consistent per build).
- `record_type`: discriminator string (see below).
- `run_id`: correlates rows from one invocation (from `--run-id` or artifact).

## `credential_finding`

| Field | Requirement |
|-------|-------------|
| `host` | Machine hostname |
| `process` | `pid`, `ppid`, `name`, `path`; optional `command_line`, `signer_status`, `user` |
| `credential.platform` | `discord` \| `telegram` \| `github` |
| `credential.cred_type` | e.g. `bot_token`, `webhook`, `pat`, `api_id`, `api_hash`, `phone`, `string_session`, `session_ref` |
| `credential.state` | `static_file` or `dynamic_memory` |
| `credential.masked_value` | First 4 + `...` + last 4 chars of secret (shorter values → `****`) |
| `credential.sha256` | Hex SHA-256 of **full** raw secret |
| `credential.related_context` | Optional string array (e.g. `owner/repo` near GitHub PAT) |
| `signals` | Optional string tags for how finding was produced |

**Must not** emit full raw tokens on stdout.

## `command_timeline`

| Field | Requirement |
|-------|-------------|
| `platform` | Channel label (`discord`, `github`, `unknown`, etc.) |
| `source` | `discord_api`, `github_api`, `telegram_session`, `local_file`, or `github_archive` |
| `content_masked` | Masked operator text |
| `content_sha256` | Hex hash of full command text |
| `parsed_command` | Normalized operator command (e.g. strip implant-internal message IDs) |
| `evidence_path` | File path, bundle-relative path, or API locator string |
| `timestamp_utc` | RFC3339 when known (server timeline) |
| `direction` | Optional: `inbound_operator` when the row is an operator-issued command |
| `shell_reply` | Optional implant stdout for the paired operator command (Discord bot messages immediately after the command) |
| `shell_reply_sha256` | Hex SHA-256 of full `shell_reply` when present |

## `run_summary`

| Field | Requirement |
|-------|-------------|
| `profile` | Hunt or timeline profile name |
| `processes_scanned` | Count (hunt) |
| `findings_count` | Credential rows written |
| `timeline_count` | Timeline rows written (if applicable) |
| `partial_failure` | Boolean |
| `errors` | Optional string array |
| `duration_ms` | Wall time |
| `artifact_bundle_path` | Absolute path to `%TEMP%\\lolc2-hunt-artifacts-<run_id>\\` directory when a pull archive was written |
| `artifact_files` | Optional array of `{rel_path, abs_path, size_bytes, sha256}` for every file under that directory (Velociraptor uploads via `artifact_files`) |

`command_timeline.attachments` (optional): recovered C2 media with `filename`, `content_type`, `size_bytes`, `sha256`, `bundle_path` (relative to artifact root).

### Artifact directory layout (when present)

| Prefix | Contents |
|--------|----------|
| `manifest.json` | Run id and file index |
| `github/<owner>__<repo>/repo.json` | Repository metadata |
| `github/<owner>__<repo>/branches.json` | Branch list |
| `github/<owner>__<repo>/issues.json` | All issues |
| `github/<owner>__<repo>/issues/<n>/comments.json` | Issue comments |
| `github/<owner>__<repo>/issues/<n>/attachments/...` | Comment-linked downloads |
| `github/<owner>__<repo>/commits/<branch>_page_<n>.json` | Commit pages |
| `github/<owner>__<repo>/tree/<branch>/...` | Extracted zipball files (e.g. repo-root PNG exfil) |
| `github/<owner>__<repo>/pulls.json`, `releases.json` | PRs and releases |
| `discord/<guild_id>/<channel>/messages.json` | Channel history snapshot |
| `discord/<guild_id>/<channel>/*` | Message attachments and embed media |
| `telegram/session_<sha8>/me.json`, `dialogs.json` | MTProto account + dialogs |
| `telegram/session_<sha8>/chats/*.jsonl` | Per-chat message history |
| `telegram/session_<sha8>/media/*` | Downloaded photos/documents from session pull |

## `diagnostic`

Optional: `level`, `message` for non-fatal issues.
