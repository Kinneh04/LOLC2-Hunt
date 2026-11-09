# Server-side artifacts (optional)

Stage 3–6 from the LOLC2-Hunt plan (restricted credential vault, read-only API probes,
timeline reconstruction, scoring) are **not** implemented in this milestone.

Do not enable live platform API probes until encrypted handoff and access controls are reviewed.

Planned artifacts (future):

- `Custom.LOLC2.Vault.Ingest.yaml`
- `Custom.LOLC2.Probe.yaml` (global kill switch `AllowLiveProbe=N` by default)
- `Custom.LOLC2.Timeline.yaml`
- `Custom.LOLC2.Report.yaml`

Implemented (server-side timeline, opt-in):

- `Custom.LOLC2.Timeline.Discord.yaml`
- `Custom.LOLC2.Timeline.GitHub.yaml`
