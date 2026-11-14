# Run TEST-SUITE.md T0–T6 inside cleanroom only.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "lolc2-hunt.exe"
if (-not (Test-Path $exe)) { throw "Build lolc2-hunt.exe first" }

& $exe help | Out-Null
if ($LASTEXITCODE -ne 0) { throw "T0 help failed" }
$ver = & $exe version
if (-not $ver) { throw "T0 version empty" }
& $exe self-test | Out-Null
if ($LASTEXITCODE -ne 0) { throw "T1 self-test failed" }

$t2 = & $exe hunt --mode credentials-only --scan-path-only --scan-path (Join-Path $root "fixtures\synthetic_credentials.txt") --run-id t2 2>$null
$cred = ($t2 | Select-String 'credential_finding').Count
if ($cred -lt 5) { throw "T2 expected >=5 findings got $cred" }
if ($t2 -match 'github_pat_11ABCDEF') { throw "T2 masking leak" }

$env:LOLC2_HUNT_TIMELINE_STAGING = Join-Path $root "fixtures\staging_commands.txt"
$t3 = & $exe hunt --mode credentials-and-timeline --scan-path-only --scan-path $env:LOLC2_HUNT_TIMELINE_STAGING --process-regex "nomatch^" --run-id t3 2>$null
$tl = ($t3 | Select-String 'command_timeline').Count
if ($tl -lt 2) { throw "T3 expected >=2 timeline rows" }

$bundle = Join-Path $root "bundle-t4"
$token = Join-Path $bundle "token.txt"
if (-not (Test-Path $token)) { Set-Content -Path $token -Value "offline" }
$t4 = & $exe timeline --provider auto --token-file $token --findings-file (Join-Path $root "fixtures\hunt_hint_github.ndjson") --bundle-root $bundle --run-id t4 2>$null
if ($LASTEXITCODE -ne 0) { throw "T4 failed" }

$empty = Join-Path $root "fixtures\empty.txt"
& $exe hunt --mode credentials-only --scan-path-only --scan-path $empty --run-id t6 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { throw "T6 empty scan failed" }
$oldEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& $exe timeline --provider auto --findings-file (Join-Path $root "fixtures\hunt_hint_github.ndjson") 2>&1 | Out-Null
$timelineExit = $LASTEXITCODE
$ErrorActionPreference = $oldEap
if ($timelineExit -eq 0) { throw "T6 expected non-zero without token" }

Write-Host "T0-T6 acceptance passed"
