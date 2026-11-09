$ErrorActionPreference = "Stop"
$Root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
Set-Location $Root
New-Item -ItemType Directory -Force -Path release | Out-Null
go mod tidy
go build -ldflags "-s -w" -o release/lolc2-hunt.exe ./cmd/lolc2-hunt
$hash = (Get-FileHash release/lolc2-hunt.exe -Algorithm SHA256).Hash
"$hash  lolc2-hunt.exe" | Set-Content release/SHA256SUMS.txt
Write-Host "Built release/lolc2-hunt.exe SHA256=$hash"
