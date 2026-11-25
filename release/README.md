# LOLC2-Hunt Release

**Team Pan Pan** · Singapore Institute of Technology

Windows endpoint tool for hunting living-off-the-land C2 (Discord, Telegram, GitHub) implants, recovering credentials (including sleep-masked in-memory tokens), and optionally pulling C2 command history and attachments.

## Usage (Standalone)

```powershell
.\lolc2-hunt.exe --mode api-key-only
.\lolc2-hunt.exe --mode api-key-and-history
```

- `api-key-only` (default): Process/module survey, static + multi-pass memory credential hunt, network hints; offline (no API calls).
- `api-key-and-history`: Hunt + read-only API pull of operator command history and attachments/files/images across Discord, GitHub, and Telegram. Collected files are written to `%TEMP%\lolc2-hunt-artifacts-<run_id>\` (with `manifest.json`), reported in `run_summary.artifact_bundle_path`.

## Usage (Velociraptor)

1. Import `artifacts/Custom.LOLC2.Hunt.yaml` (or `artifacts/Custom.LOLC2.Hunt.Local.yaml` for a pre-staged binary).
2. Upload `lolc2-hunt.exe` as tool `LOLC2HuntWindows` (SHA-256 in `SHA256SUMS.txt`).
3. Collect with `HuntMode = APIKeyOnly` or `PullDataWithAPIKey`. Collected files and images are uploaded directly per file under clean relative paths (no nested ZIPs).
