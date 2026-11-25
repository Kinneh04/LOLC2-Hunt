# Acceptance test suite

## T0 — CLI surface

| Test | Pass criteria |
|------|----------------|
| `--help` | Documents `--mode api-key-only\|api-key-and-history` only |
| Unknown flag | Exit `2` |
| Exit codes | `2` usage; `0` success; `1` fatal |

## T1 — Unit tests

```text
go test ./...
```

Must pass (CLI, hunt mode validation, timeline helpers, detect masking).

## T2 — Live smoke (optional lab host)

```text
lolc2-hunt.exe --mode api-key-only
lolc2-hunt.exe --mode api-key-and-history
```

| Assertion | Expected |
|-----------|----------|
| Output | NDJSON lines with `run_summary` |
| Masking | No plaintext bot tokens / PATs on stdout |
| Pull mode | When a Discord/GitHub/Telegram key is recovered, may emit `command_timeline` |

## T3 — Negative

| Test | Pass criteria |
|------|----------------|
| `--mode bogon` | Exit `2` |
| `--profile deep` | Exit `2` (removed) |

## T4 — Implant contract (pre-live-sample gate)

Materialize fixtures from DF repos, then run detector + recovery tests **without** a live C2 session:

```powershell
cd cleanroom
python scripts/generate_implant_fixtures.py
go test ./... -count=1
go test ./internal/detect ./internal/hunt -run Implant -count=1 -v
```

| Area | Fixture source | Pass criteria |
|------|----------------|---------------|
| Discord sleep-mask | `discord-l3-sleepmask/src/secret.c` → `fixtures/implants/*` | `ScanSleepMaskXOR` → valid Discord bot shape; `maybeRecoverSecret` accepts |
| Telegram sleep-mask | `telegram-l3-sleepmask/src/secret.c` | Same for Telegram `bot_token` |
| Plaintext LOLC2 | `fixtures/synthetic_credentials.txt` | `ScanAll` finds discord/telegram/github credentials |
| GitCy PAT | `fixtures/gitcy_config/token.env` | Static PAT shape recovered |
| Dysorrow Telethon | embedded sample in `implant_contract_test.go` | `ScanSessionRefs` → `string_session` |
| Cerberos-shaped Python | stub `BOT_TOKEN = "..."` in test | `ScanAll` finds `discord` `bot_token` |
| Built DLLs (optional) | copied `winsta.dll` / `cryptbase.dll` | Windows: `TestBuiltImplantDLLs*` finds XOR token or logs rebuild skip |

See `fixtures/implants/README.md` and `scripts/run-implant-detection-tests.ps1`.
