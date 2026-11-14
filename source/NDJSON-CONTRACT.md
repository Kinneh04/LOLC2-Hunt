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
| `source` | `local_file`, `github_archive`, or API-derived label |
| `content_masked` | Masked operator text |
| `content_sha256` | Hex hash of full command text |
| `parsed_command` | Normalized operator command (e.g. strip implant-internal message IDs) |
| `evidence_path` | File path, bundle-relative path, or API locator string |
| `timestamp_utc` | RFC3339 when known (server timeline) |
| `direction` | Optional: `inbound_operator` vs `outbound_implant` when inferable |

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
| `artifact_bundle_path` | Server GitHub timeline bundle root when applicable |

## `diagnostic`

Optional: `level`, `message` for non-fatal issues.
