# Build

Requirements: Go 1.22+, Windows 10/11 x64 for the endpoint scanner.

```powershell
cd lolc2-hunt
go mod tidy
go build -ldflags "-s -w" -o release/lolc2-hunt.exe ./cmd/lolc2-hunt
```

Or use `lab/build-scripts/build-windows.ps1`.

Verify:

```powershell
.\release\lolc2-hunt.exe version
.\release\lolc2-hunt.exe self-test
.\release\lolc2-hunt.exe hunt --profile quick --run-id test
```

Stdout must be NDJSON only; diagnostics appear on stderr.

### POC validation (three Discord C2 samples in `../`)

```powershell
$env:DF_ROOT = "c:\Users\user\Downloads\DF"
go test ./tests/ -run TestDiscordPOC -v
.\lab\build-scripts\test-poc-extraction.ps1
```

Static scan of source configs finds bot tokens and webhooks; live `--profile standard` memory scans detect credentials while each built POC is running.

Generate checksums:

```powershell
Get-FileHash release\lolc2-hunt.exe -Algorithm SHA256
```
