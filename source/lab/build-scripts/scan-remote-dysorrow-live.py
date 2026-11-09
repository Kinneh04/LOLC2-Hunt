#!/usr/bin/env python3
import json
import os
import sys

import paramiko

HOST, USER = "w11", "user"
PASSWORD = os.environ.get("LOLC2_W11_PASSWORD")
REMOTE_HUNT = r"C:\Users\user\Documents\lolc2-hunt.exe"


def main():
    if not PASSWORD:
        print("set LOLC2_W11_PASSWORD", file=sys.stderr)
        return 1
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, username=USER, password=PASSWORD, timeout=30)
    _, o, _ = c.exec_command('tasklist /FI "IMAGENAME eq DysorrowV2.exe"', timeout=30)
    print("tasklist:", o.read().decode())

    # Double quotes inside cmd are painful; use a regex without parens
    scan = (
        rf'cmd /c ""{REMOTE_HUNT}" hunt --profile standard --scan-all '
        r'--process-regex "dysorrow" --run-id dysorrow-live --collect-timeline=true 2>&1"'
    )
    _, stdout, _ = c.exec_command(scan, timeout=300)
    text = stdout.read().decode(errors="replace")
    for line in text.splitlines():
        if line.startswith("{") and (
            "credential_finding" in line or "command_timeline" in line or "run_summary" in line
        ):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            rt = rec.get("record_type")
            if rt == "credential_finding":
                cr = rec.get("credential", {})
                print(
                    "CRED",
                    rec.get("process", {}).get("name"),
                    cr.get("platform"),
                    cr.get("rule_name"),
                )
            elif rt == "command_timeline":
                print("TL", rec.get("source"), rec.get("parsed_command"))
            elif rt == "run_summary":
                print("SUMMARY", rec.get("findings_count"), rec.get("timeline_count"), rec.get("processes_scanned"))
    c.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
