# Expected POC extraction results

| Artifact | Static (source) | Static (PyInstaller EXE) | Live memory |
|----------|-----------------|--------------------------|-------------|
| Python-Trojan | Discord bot_token in `main.py` | Often compressed in EXE | Detect when process running |
| Cerberos-C2 | Bot token + 6 webhook URLs in `main/main.py` | Often compressed in EXE | Detect when process running |
| DiscordGo | Bot token in `variables.go` / `windows-agent.exe` | Plaintext in Go binary | Detect when process running |

Run verification:

```powershell
$env:DF_ROOT = "c:\Users\user\Downloads\DF"
cd lolc2-hunt
go test ./tests/ -run TestDiscordPOC -v
.\lab\build-scripts\test-poc-extraction.ps1
```
