#!/usr/bin/env python3
"""Hex+ASCII context around UTF-8 needles in DysorrowV2.exe on w11."""
import os
import sys

import paramiko

HOST, USER = "w11", "user"
NEEDLES = [
    b"api_id",
    b"api_hash",
    b"app_id",
    b"appid",
    b"phone",
    b"session",
    b"string_session",
    b"telethon",
    b"pyrogram",
    b"mtproto",
]


def main():
    pw = os.environ.get("LOLC2_W11_PASSWORD")
    if not pw:
        print("set LOLC2_W11_PASSWORD", file=sys.stderr)
        return 1
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, username=USER, password=pw, timeout=30)
    sftp = c.open_sftp()
    _, o, _ = c.exec_command(r'cmd /c "where /R C:\Users\user DysorrowV2.exe 2>nul"', timeout=120)
    lines = [x.strip() for x in o.read().decode().splitlines() if x.strip().endswith("DysorrowV2.exe")]
    if not lines:
        print("DysorrowV2.exe not found", file=sys.stderr)
        return 2
    path = lines[0]
    sftp.get(path.replace("\\", "/"), os.environ["TEMP"] + "\\dysorrow_ctx.bin")
    sftp.close()
    c.close()

    data = open(os.environ["TEMP"] + "\\dysorrow_ctx.bin", "rb").read()
    print("path:", path, "size:", len(data))
    for n in NEEDLES:
        pos = 0
        count = 0
        while True:
            i = data.find(n, pos)
            if i < 0:
                break
            count += 1
            start = max(0, i - 48)
            end = min(len(data), i + len(n) + 80)
            chunk = data[start:end]
            hexl = chunk.hex()
            asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            print(f"\n--- {n.decode()} @{i} ---")
            print(hexl[:120], "...")
            print(asc)
            pos = i + 1
            if count >= 3:
                break
        if count == 0:
            print(f"(no hits for {n.decode()})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
