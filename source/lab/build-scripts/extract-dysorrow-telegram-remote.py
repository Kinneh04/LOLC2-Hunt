#!/usr/bin/env python3
"""Pull DysorrowV2.exe from w11, extract Telegram bot token candidates, validate via getMe."""
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.request

import paramiko

HOST, USER = "w11", "user"
PASSWORD = os.environ.get("LOLC2_W11_PASSWORD")
REMOTE_PATHS = [
    r"C:\Users\user\Downloads\DysorrowV2.exe",
    r"C:\Users\user\Documents\DysorrowV2.exe",
]
PAT_BOT = re.compile(rb"[0-9]{6,12}:[A-Za-z0-9_-]{25,48}")
PAT_API_HASH = re.compile(rb"(?i)(api_hash|apihash)\s*[=:]\s*\"?[0-9a-fA-F]{32}\"?")
PAT_API_ID = re.compile(rb"(?i)(api_id|app_id|appid)\s*[=:]\s*\"?[0-9]{5,10}\"?")
PAT_PHONE = re.compile(rb"\+[1-9][0-9]{7,14}")
PAT_SESSION = re.compile(
    rb"(?i)(string_session|\.session|session\.dat|telethon|pyrogram|mtproto)"
)


def get_me(tok: str) -> dict:
    url = "https://api.telegram.org/bot" + tok + "/getMe"
    try:
        with urllib.request.urlopen(url, timeout=20) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return {"ok": False, "error": e.code}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def utf16le_ascii_project(blob: bytes) -> bytes:
    """Match Go utf16LEASCII: pairs (lo,0) -> ASCII; 0 -> newline."""
    out = bytearray()
    i = 0
    while i + 1 < len(blob):
        lo, hi = blob[i], blob[i + 1]
        i += 2
        if hi != 0:
            continue
        if 32 <= lo <= 126:
            out.append(lo)
        elif lo == 0:
            out.append(10)
    return bytes(out)


def main():
    if not PASSWORD:
        print("set LOLC2_W11_PASSWORD", file=sys.stderr)
        return 1
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, username=USER, password=PASSWORD, timeout=30)
    sftp = c.open_sftp()

    remote = None
    for p in REMOTE_PATHS:
        try:
            sftp.stat(p.replace("\\", "/"))
            remote = p
            break
        except FileNotFoundError:
            continue
    if not remote:
        _, o, _ = c.exec_command(r'cmd /c "where /R C:\Users\user DysorrowV2.exe 2>nul"', timeout=120)
        lines = [x.strip() for x in o.read().decode().splitlines() if x.strip().endswith("DysorrowV2.exe")]
        if not lines:
            print("DysorrowV2.exe not found on w11", file=sys.stderr)
            return 2
        remote = lines[0]

    with tempfile.NamedTemporaryFile(delete=False, suffix=".exe") as tmp:
        local = tmp.name
    sftp.get(remote.replace("\\", "/"), local)
    sftp.close()
    c.close()

    data = open(local, "rb").read()
    os.unlink(local)

    def uniq(pat, blob, decode="ascii"):
        s = set()
        out = []
        for m in pat.finditer(blob):
            t = m.group(0).decode(decode, errors="ignore")
            if t not in s:
                s.add(t)
                out.append(t)
        return out

    def scan_blob(blob, label):
        b = uniq(PAT_BOT, blob)
        i = uniq(PAT_API_ID, blob)
        h = uniq(PAT_API_HASH, blob)
        p = uniq(PAT_PHONE, blob)
        s = uniq(PAT_SESSION, blob)
        print(f"--- {label} (bytes {len(blob)}) ---")
        print("bot id:secret candidates:", len(b))
        print("api_id/app_id lines:", len(i))
        for x in i[:8]:
            print("  ", x[:120])
        print("api_hash lines:", len(h))
        for x in h[:8]:
            print("  ", x[:120])
        print("E.164 phones:", len(p))
        for x in p[:12]:
            print("  ", x)
        print("session/client keywords:", len(s))
        for x in s[:20]:
            print("  ", x)
        return b

    print("file:", remote, "bytes:", len(data))
    bots = scan_blob(data, "ASCII/raw")
    wide = utf16le_ascii_project(data)
    if len(wide) > 200:
        bots_w = scan_blob(wide, "UTF-16-LE projected")
        bots = list(dict.fromkeys(bots + bots_w))
    else:
        scan_blob(wide, "UTF-16-LE projected (short)")

    for tok in bots:
        masked = tok[:6] + "..." + tok[-4:] if len(tok) > 14 else "***"
        resp = get_me(tok)
        status = "OK" if resp.get("ok") else f"fail {resp.get('error', resp)}"
        if resp.get("ok") and resp.get("result"):
            r = resp["result"]
            print("BOT VALID", masked, "->", r.get("username"), r.get("first_name"), status)
        else:
            print("BOT TRY", masked, status)

    return 0


if __name__ == "__main__":
    sys.exit(main())
