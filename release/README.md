# LOLC2-Hunt

**Team Pan Pan** · Singapore Institute of Technology

Hunt for living-off-the-trusted-service C2 malware (Telegram, Discord, GitHub) on
Windows endpoints. Designed for deployment through **Velociraptor Tools + execve**.

## Quick start

```powershell
cd lolc2-hunt
.\lab\build-scripts\build-windows.ps1
.\release\lolc2-hunt.exe help
.\release\lolc2-hunt.exe self-test
```

Import `artifacts/Custom.LOLC2.Hunt.yaml`, upload the EXE as tool `LOLC2HuntWindows`,
then collect from the Velociraptor GUI.

## Repository layout

Matches the integration plan: `src` logic under `cmd/` and `internal/`, `artifacts/`,
`rules/`, `data/`, `lab/`, `tests/`, `docs/`, `release/`.

## Status

MVP endpoint scanner with static + memory stages and NDJSON output. ETW/burst and
server-side analysis artifacts are documented but not fully implemented.

See `docs/design.md` and `docs/operator_guide.md`.
