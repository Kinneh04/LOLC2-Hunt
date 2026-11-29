# Build & Release Guide

## Prerequisites

- **Go:** `1.26.0` or newer (matching [`source/go.mod`](../go.mod))
- **OS:** 64-bit Windows 10/11 for running live Windows memory/endpoint tests and `lolc2-hunt.exe`

---

## Build from Source

```powershell
cd source
go build -trimpath -ldflags="-s -w" -o lolc2-hunt.exe ./cmd/lolc2-hunt
```

Generate the SHA-256 digest (used for `SHA256SUMS.txt` and `expected_hash` in `Custom.LOLC2.Hunt.yaml`):

```powershell
(Get-FileHash .\lolc2-hunt.exe -Algorithm SHA256).Hash.ToLower()
```

Verify the binary:

```powershell
.\lolc2-hunt.exe --help
# Run an elevated endpoint key-only scan
.\lolc2-hunt.exe --mode api-key-only
```

---

## Running Automated Tests

Run the Go unit, detector, sleep-mask, and timeline test suites from `source/`:

```powershell
cd source
go test -count=1 ./internal/cli ./internal/detect ./internal/hunt ./internal/timeline
```

Key test coverage includes:
- `internal/cli`: CLI flag parsing, mode normalization, exit codes
- `internal/detect`: Structural/entropy validators and exhaustive 255-key 1-byte XOR recovery (`sleepmask_extensive_test.go`, `winsta_xor_test.go`, `precision_test.go`)
- `internal/hunt`: Live Windows process memory XOR and wake-window polling (`sleepmask_extensive_windows_test.go`), PowerShell `.NET` heap recovery (`powershell_memory_windows_test.go`), triage prioritization, and signal merging
- `internal/timeline`: Command parsing, reply pairing, attachment sanitization/caps, and mocked Discord/GitHub/Telegram pulls

---

## Automated GitHub Releases

Pushing a version tag matching `v*` (e.g., `v0.2.2`) triggers [`.github/workflows/release.yml`](../../.github/workflows/release.yml), which:

1. Runs unit tests on `windows-latest`.
2. Builds `lolc2-hunt.exe` (`-trimpath -ldflags="-s -w"`).
3. Computes `SHA256SUMS.txt` and patches `expected_hash` in `Custom.LOLC2.Hunt.yaml`.
4. Publishes `lolc2-hunt.exe`, `SHA256SUMS.txt`, `Custom.LOLC2.Hunt.yaml`, and `Custom.LOLC2.Hunt.Local.yaml` to GitHub Releases.
