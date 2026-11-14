# Cleanroom (Agent A → Agent B)

Agent B has **no** access to the original implementation or disassembly. Agent B may read **only** files in this folder.

| Document | Role |
|----------|------|
| [LOLC2-HUNT-SPEC.md](LOLC2-HUNT-SPEC.md) | Behavioral requirements |
| [NDJSON-CONTRACT.md](NDJSON-CONTRACT.md) | Output shape and masking |
| [DETECTION-CONTRACT.md](DETECTION-CONTRACT.md) | Platform token formats to implement |
| [TEST-SUITE.md](TEST-SUITE.md) | Acceptance tests and how to run them |
| `fixtures/` | Synthetic inputs (no live secrets, no evaluation malware) |
| `version.txt` | **Two-track status** — see below |

### `version.txt`

| Section | Owner | Meaning |
|---------|--------|---------|
| `[replication]` | Agent B (cleanroom implementer) | Blind rebuild from this folder only. Set `status=complete` only when `lolc2-hunt.exe` is delivered here and passes TEST-SUITE T0–T6 locally. |
| `[verification]` | Monitor (evaluation) | Independent sample checks on lab host (**w11 only** — do not run implant/hunt labs on the operator desktop). `status=checking` while a pass is running; `checked` when a pass finished. Does **not** mean replication is complete. |

Goal for the evaluation: `[replication].status=complete` **and** `[verification]` shows all matrix rows `pass` against workspace samples.
