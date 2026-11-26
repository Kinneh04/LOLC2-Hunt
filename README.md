# LOLC2-Hunt

**Team Pan Pan** · Singapore Institute of Technology

Windows endpoint tool for hunting living-off-the-land C2 (Discord, Telegram, GitHub) implants, recovering credentials (including sleep-masked in-memory tokens), and optionally pulling operator command history and attachments.

## Download Prebuilt Binaries

Prebuilt `lolc2-hunt.exe`, `SHA256SUMS.txt`, and ready-to-import Velociraptor artifacts are published under **[GitHub Releases](https://github.com/Kinneh04/LOLC2-Hunt/releases)** (not committed to Git).

## Quick Start

### Standalone (Windows)

```powershell
.\lolc2-hunt.exe --mode api-key-only
.\lolc2-hunt.exe --mode api-key-and-history
```

- `api-key-only` (default): Process/module survey, static + multi-pass memory credential hunt, network hints; offline (no API calls).
- `api-key-and-history`: Hunt + read-only API pull of command history and attachments/files/images across Discord, GitHub, and Telegram. Collected files are saved to `%TEMP%\lolc2-hunt-artifacts-<run_id>\` (with `manifest.json`) and reported in `run_summary.artifact_bundle_path`.

### Velociraptor

1. Import [`source/artifacts/Custom.LOLC2.Hunt.yaml`](source/artifacts/Custom.LOLC2.Hunt.yaml) (or [`Custom.LOLC2.Hunt.Local.yaml`](source/artifacts/Custom.LOLC2.Hunt.Local.yaml)).
2. Upload `lolc2-hunt.exe` from the latest GitHub Release as tool `LOLC2HuntWindows`.
3. Collect with `HuntMode = APIKeyOnly` or `PullDataWithAPIKey`. Collected files and images upload directly per file under clean relative paths.

## Build from Source

```powershell
cd source
go test ./internal/cli ./internal/detect ./internal/hunt ./internal/timeline
go build -trimpath -ldflags="-s -w" -o lolc2-hunt.exe ./cmd/lolc2-hunt
```

## Repository Layout

- `source/` — Go source code, unit tests, Velociraptor artifacts (`source/artifacts/`), and documentation (`source/docs/`)
- `.github/workflows/release.yml` — Automated Windows build, test, and GitHub Release publishing on `v*` tags
- `results/` — Sample Velociraptor collection outputs
