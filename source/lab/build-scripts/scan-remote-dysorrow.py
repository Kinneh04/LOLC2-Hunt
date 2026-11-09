#!/usr/bin/env python3
"""Upload lolc2-hunt + optional DysorrowV2.py to w11 and static-scan (env LOLC2_W11_PASSWORD)."""
import json
import os
import sys

import paramiko

HOST = os.environ.get("LOLC2_W11_HOST", "w11")
USER = "user"
PASSWORD = os.environ.get("LOLC2_W11_PASSWORD")
LOCAL_EXE = r"c:\Users\user\Downloads\DF\lolc2-hunt\release\lolc2-hunt.exe"
LOCAL_PY = os.environ.get(
    "LOLC2_DYSORROW_PY", r"c:\Users\user\Downloads\Dysorrow\DysorrowV2.py"
)
REMOTE_EXE = r"C:\Users\user\Documents\lolc2-hunt.exe"
REMOTE_PY = r"C:\Users\user\Documents\DysorrowV2_for_scan.py"


def main():
    if not PASSWORD:
        print("set LOLC2_W11_PASSWORD", file=sys.stderr)
        return 1
    if not os.path.isfile(LOCAL_EXE):
        print("build lolc2-hunt first", file=sys.stderr)
        return 1

    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, username=USER, password=PASSWORD, timeout=30)
    sftp = c.open_sftp()
    sftp.put(LOCAL_EXE, REMOTE_EXE)
    paths = []

    find = r'cmd /c "where /R C:\Users\user DysorrowV2.exe 2>nul"'
    _, out, _ = c.exec_command(find, timeout=120)
    for p in out.read().decode().splitlines():
        p = p.strip()
        if p.endswith("DysorrowV2.exe"):
            paths.append(p)

    if os.path.isfile(LOCAL_PY):
        sftp.put(LOCAL_PY, REMOTE_PY)
        paths.append(REMOTE_PY)
        print("uploaded source for scan:", REMOTE_PY)
    sftp.close()

    if not paths:
        print("No DysorrowV2.exe under C:\\Users\\user and no local .py to upload", file=sys.stderr)
        c.close()
        return 2

    scan_paths = ",".join(paths[:12])
    print("host:", HOST)
    print("scan_paths:", scan_paths[:240] + ("..." if len(scan_paths) > 240 else ""))

    scan = (
        f'cmd /c ""{REMOTE_EXE}" hunt --profile quick --scan-path-only '
        f'--scan-path "{scan_paths}" --run-id dysorrow-w11-static --collect-timeline=false 2>&1"'
    )
    _, stdout, _ = c.exec_command(scan, timeout=300)
    text = stdout.read().decode(errors="replace")
    creds = tl = 0
    by_type = {}
    for line in text.splitlines():
        if not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("record_type") == "credential_finding":
            creds += 1
            cr = rec.get("credential", {})
            ct = cr.get("cred_type", "?")
            by_type[ct] = by_type.get(ct, 0) + 1
            print(
                "CRED",
                ct,
                cr.get("rule_name"),
                "masked=" + str(cr.get("masked_value", "")),
                "sha256=" + str(cr.get("sha256", ""))[:16] + "...",
            )
        elif rec.get("record_type") == "command_timeline":
            tl += 1
        elif rec.get("record_type") == "run_summary":
            print("SUMMARY findings", rec.get("findings_count"), "timeline", rec.get("timeline_count"))
    print("by_cred_type:", by_type)
    print(f"totals credential_finding={creds} command_timeline={tl}")
    c.close()

    need = {"api_id", "api_hash", "phone", "session_ref", "string_session"}
    missing = need - set(by_type.keys())
    if missing and os.path.isfile(LOCAL_PY):
        print("NOTE: If string_session or api_* missing, rebuild release/lolc2-hunt.exe on analyst host.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
