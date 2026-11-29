# OPSEC & Legal Considerations

## Authorization Boundaries

- **Endpoint authorization:** Run `lolc2-hunt.exe` only on Windows hosts you own or have explicit written authorization to assess.
- **Two-mode legal separation:**
  - **`--mode api-key-only` (default):** Performs local endpoint credential extraction only and makes **zero** authenticated calls to external cloud platforms. Use this mode whenever accessing third-party or attacker-controlled cloud accounts is outside legal or incident-response scope.
  - **`--mode api-key-and-history` (opt-in):** Uses recovered credentials to perform read-only API/MTProto queries against Discord, GitHub, and Telegram. Only enable this mode in isolated lab environments or under documented legal/incident-response authorization.

## Sensitive Artifact Handling

- **Credential output:** `credential_finding` NDJSON rows include the recovered credential value alongside its SHA-256 digest to support immediate triage and authorized timeline pivoting. Treat NDJSON logs, Velociraptor collection exports, and `%TEMP%\lolc2-hunt-artifacts-<run_id>\` directories as sensitive forensic evidence under restricted access controls.
- **Never commit live secrets:** Do not commit real bot tokens, PATs, webhooks, session strings, or live malware samples to public repositories.

## Platform Collection Caveats (Non-Covertness)

- **Discord & GitHub:** Read-only REST API queries leave normal server-side API access records on the platform.
- **Telegram Bot API:** Calling `getUpdates?offset=-100&limit=100` is **not covert**: it can discard queued updates older than the newest 100, collide with an active implant's long-poll (`HTTP 409 Conflict`), or fail if the bot is configured with a webhook.
- **Telegram User Sessions (Telethon MTProto):** Querying chats via a recovered `StringSession` logs in as the operator's Telegram account and should only be used with explicit authorization.
