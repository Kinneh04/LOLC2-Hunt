# Design summary

See `plan_revised.md` (project root reference) for the full Velociraptor integration plan.

This repository implements:

- Self-contained Windows scanner EXE with embedded domain/allowlist CSV data
- Regex-equivalent credential rules aligned with `rules/LOLC2_Rules.yar`
- Stage 0 target selection, Stage 1a static file scan, Stage 1b memory scan
- Stage 1c ETW/burst scan stubs (explicit partial failure in summary)
- NDJSON stdout contract and Velociraptor `Custom.LOLC2.Hunt.yaml` tool wrapper

Not yet implemented: libyara embedding, Authenticode verification, burst scanning,
server-side vault/probes/timeline, encrypted credential handoff.
