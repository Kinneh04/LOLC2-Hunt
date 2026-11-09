$ErrorActionPreference = "Stop"
# Native EXE writes progress to stderr; do not treat stderr lines as terminating errors.
$PrevNative = $ErrorActionPreference
$Root = Split-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) -Parent
$Lol = Join-Path $Root "lolc2-hunt"
$Exe = Join-Path $Lol "release/lolc2-hunt.exe"
if (-not (Test-Path $Exe)) {
  & (Join-Path $Lol "lab/build-scripts/build-windows.ps1")
}

Write-Host "=== Source artifact scan (expect Discord bot_token / webhooks) ==="
$paths = @(
  (Join-Path $Root "Python-Trojan/main.py"),
  (Join-Path $Root "Cerberos-C2/main/main.py"),
  (Join-Path $Root "DiscordGo/pkg/util/variables.go")
) -join ","
$outFile = Join-Path $env:TEMP "lolc2-hunt-poc-out.ndjson"
$errLog = Join-Path $env:TEMP "lolc2-hunt-stderr.txt"
$ErrorActionPreference = "Continue"
& $Exe hunt --profile quick --scan-path-only --scan-path $paths --run-id poc-sources 1> $outFile 2> $errLog
$ErrorActionPreference = $PrevNative
$out = Get-Content $outFile
$out | ForEach-Object { Write-Host $_ }
$findings = ($out | Where-Object { $_ -match '"record_type":"credential_finding"' }).Count
Write-Host "credential_finding rows: $findings"
if ($findings -lt 2) { throw "expected at least 2 findings from POC sources" }

Write-Host "=== Live process memory (optional) ==="
$procs = @(
  @{Name="Python-Trojan"; Exe=(Join-Path $Root "Python-Trojan/dist/Python-Trojan.exe")},
  @{Name="Cerberos"; Exe=(Join-Path $Root "Cerberos-C2/dist/Cerberos-C2.exe")},
  @{Name="DiscordGo"; Exe=(Join-Path $Root "DiscordGo/bin/windows-agent.exe")}
)
foreach ($p in $procs) {
  if (-not (Test-Path $p.Exe)) { continue }
  Write-Host "Starting $($p.Name) for 15s memory scan..."
  $job = Start-Process -FilePath $p.Exe -PassThru
  Start-Sleep -Seconds 12
  $regex = [regex]::Escape([System.IO.Path]::GetFileNameWithoutExtension($p.Exe))
  $liveFile = Join-Path $env:TEMP "lolc2-live-$($p.Name).ndjson"
  $ErrorActionPreference = "Continue"
  & $Exe hunt --profile standard --scan-all --process-regex $regex --run-id "poc-$($p.Name)" 1> $liveFile 2>$null
  $ErrorActionPreference = $PrevNative
  $liveOut = Get-Content $liveFile -ErrorAction SilentlyContinue
  $liveFindings = @($liveOut | Where-Object { $_ -match '"record_type":"credential_finding"' }).Count
  Write-Host "$($p.Name) live findings: $liveFindings"
  Stop-Process -Id $job.Id -Force -ErrorAction SilentlyContinue
}

Write-Host "POC extraction test finished."
