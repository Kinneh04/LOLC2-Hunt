# Simulates Cerberos-style local command staging and runs stealth timeline collection.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Exe = Join-Path $Root "release\lolc2-hunt.exe"
if (-not (Test-Path $Exe)) {
    $Exe = Join-Path $Root "lolc2-hunt.exe"
    go build -o $Exe ./cmd/lolc2-hunt
}

$cfg = Join-Path $env:SystemDrive ".config"
New-Item -ItemType Directory -Force -Path $cfg | Out-Null
$staging = Join-Path $cfg "FileCmd.txt"
@(
    "!cmd 1234 whoami"
    "!shell 1234 ipconfig /all"
) | Set-Content -Encoding UTF8 $staging

$cmd = "`"$Exe`" hunt --profile quick --scan-path-only --scan-path `"$staging`" --process-regex nomatch --collect-timeline=true"
$stdout = cmd /c "$cmd 2>nul"
$lines = @($stdout | Where-Object { $_ -match 'command_timeline' })
if ($lines.Count -lt 1) {
    Write-Error "expected command_timeline NDJSON rows, got: $($out -join "`n")"
}
Write-Host "OK: $($lines.Count) timeline row(s) from local staging file"
