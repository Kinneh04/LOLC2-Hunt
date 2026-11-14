# Credential detection contract

Implement **format-based** matchers (regex or equivalent). Rule names are implementer-defined; tests key off `platform` + `cred_type`, not rule names.

## Discord

| cred_type | Pattern (informative) |
|-----------|------------------------|
| `bot_token` | Three dot-separated base64-ish segments; first segment often starts with `M`, `N`, or `O`; segment lengths roughly 24–27 / 6 / 27–40 |
| `webhook` | URL matching `discord(.com/app)?.com/api(/vN/)?webhooks/<snowflake>/<token>` |

## Telegram

| cred_type | Pattern (informative) |
|-----------|------------------------|
| `bot_token` | `<digits>:<base64url 25–48 chars>` |
| `api_id` | Assignment or JSON key `api_id` / `app_id` with 5–10 digit value |
| `api_hash` | 32 hex chars near `api_hash` label |
| `phone` | E.164 `+<country><digits>` length ≥ 8 |
| `session_ref` | Keywords: `string_session`, `.session`, `telethon`, `pyrogram`, `mtproto`, etc. |
| `string_session` | Base64-like Telethon session blob (length ≥ 40) when keyword context present |

## GitHub

| cred_type | Pattern (informative) |
|-----------|------------------------|
| `pat` (classic) | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` + 36 alphanumeric chars |
| `pat` (fine-grained) | `github_pat_` + alphanumeric/underscore payload (typically ≥ 80 chars) |

## GitHub `related_context`

When a GitHub `pat` matches at byte offset `O`, scan bytes `[O - 4096, O + 4096]` for:

- `github.com/<owner>/<repo>` or `api.github.com/repos/<owner>/<repo>`
- Rust/Go/Python-style `owner = "…"` and `repo = "…"` literals

Emit deduplicated `owner/repo` strings in `related_context`.

## Deduplication

Same `sha256` + same process/path should not produce duplicate `credential_finding` rows in one run.
