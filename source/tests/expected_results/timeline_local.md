# Expected local command timeline

Stealth collection (`hunt --collect-timeline=true`, default) reads Cerberos-style staging under `C:\.config\` and `%TEMP%` without calling Discord.

Lab simulation (`lab/build-scripts/test-timeline-local.ps1`) writes:

- `!cmd 1234 whoami`
- `!shell 1234 ipconfig /all`

Expected NDJSON:

- At least two `record_type=command_timeline` rows with `source=local_file`
- `parsed_command` values include `!cmd whoami` and `!shell ipconfig /all`
- `run_summary.timeline_count` >= 2

Server-side guild history uses `lolc2-hunt.exe timeline --guild-id ... --token-file ...` (analyst host only).
