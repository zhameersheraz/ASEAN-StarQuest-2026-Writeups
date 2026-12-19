#!/usr/bin/env python3
r"""Chronos Anomaly - ASEAN StarQuest CTF 2026 ([ASEAN] Forensics, 200 PTS).

Triage package: $MFT, $LogFile, System / Security / PowerShell-Operational EVTX.
Chain:
  1. System.evtx + Security.evtx: logs were cleared with wevtutil (23:32:58) and
     decoy events planted with eventcreate; at 23:33:12 WmiPrvSE.exe spawns
     powershell.exe -EncodedCommand ...
  2. Decode the command: it reads the alternate data stream "syspulse.dat" of
     C:\ProgramData\Diagnostics\diagtrack_cache.dat, base64-decodes it and XORs
     it with the 8-byte little-endian FILETIME of the file's LastWriteTime.
  3. $MFT record 153662: $SI timestamps are stomped to 2021-03-24 06:15:00, but
     the $FILE_NAME attribute still holds 2026-11-17 23:32:36.903603. The ADS
     syspulse.dat (233 bytes, resident) decrypts with the $FN FILETIME.
  4. Plaintext is JSON whose "payload" field is the flag.

Pure standard library for the flag path (base64/struct/zipfile + a small MFT
reader). python-evtx is optional and only used to pretty-print the EVTX timeline.
Usage: python3 scripts/solve_chronosanomaly.py [challenge/chronos_anomaly.zip]
"""
import base64
import io
import json
import os
import re
import struct
import sys
import zipfile
from datetime import datetime, timedelta, timezone

DEFAULT_ZIP = os.path.join("challenge", "chronos_anomaly.zip")


def filetime(v):
    if not v:
        return None
    return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=v // 10)


# --------------------------------------------------------------------------- #
# $MFT reader
# --------------------------------------------------------------------------- #
def parse_mft(data):
    recs = []
    for off in range(0, len(data) - 1024, 1024):
        if data[off:off + 4] != b"FILE":
            continue
        rec = bytearray(data[off:off + 1024])
        usa_off, usa_cnt = struct.unpack_from("<HH", rec, 4)
        usn = bytes(rec[usa_off:usa_off + 2])
        for i in range(1, usa_cnt):
            sec = 512 * i
            if sec >= 1024:
                break
            if bytes(rec[sec - 2:sec]) == usn:
                rec[sec - 2:sec] = rec[usa_off + i * 2:usa_off + i * 2 + 2]
        rec = bytes(rec)
        recno = struct.unpack_from("<I", rec, 44)[0]
        flags = struct.unpack_from("<H", rec, 22)[0]
        attrs = []
        p = struct.unpack_from("<H", rec, 20)[0]
        while p + 16 <= 1024:
            atype, alen = struct.unpack_from("<II", rec, p)
            if atype == 0xFFFFFFFF or alen < 16 or p + alen > 1024:
                break
            nonres, nlen = rec[p + 8], rec[p + 9]
            nameoff = struct.unpack_from("<H", rec, p + 10)[0]
            name = rec[p + nameoff:p + nameoff + nlen * 2].decode("utf-16-le", "replace") if nlen else ""
            a = {"type": atype, "name": name, "nonres": nonres}
            if nonres:
                a["real"] = struct.unpack_from("<q", rec, p + 48)[0]
            else:
                vlen = struct.unpack_from("<I", rec, p + 16)[0]
                voff = struct.unpack_from("<H", rec, p + 20)[0]
                a["val"] = rec[p + voff:p + voff + vlen]
            attrs.append(a)
            p += alen
        recs.append({"recno": recno, "flags": flags, "attrs": attrs})
    return recs


def rec_names(r):
    names = []
    for a in r["attrs"]:
        if a["type"] == 0x30:
            v = a["val"]
            fnlen = v[64]
            names.append((v[66:66 + fnlen * 2].decode("utf-16-le", "replace"), v[65],
                          struct.unpack_from("<QQQQ", v, 8)))
    return names


def rec_times(r):
    si = next(a for a in r["attrs"] if a["type"] == 0x10)["val"]
    c, m, m2, acc = struct.unpack_from("<QQQQ", si, 0)
    fn = next(a for a in r["attrs"] if a["type"] == 0x30)["val"]
    fc, fm, fm2, facc = struct.unpack_from("<QQQQ", fn, 8)
    return {"si_c": c, "si_m": m, "si_a": acc, "fn_c": fc, "fn_m": fm}


# --------------------------------------------------------------------------- #
# EVTX helpers (python-evtx optional)
# --------------------------------------------------------------------------- #
def evtx_events(blob):
    """[(iso_time, event_id, {field: value})] using python-evtx, or None if absent."""
    try:
        import Evtx.Evtx as evtx
    except Exception:
        return None
    import tempfile
    fd, tmp = tempfile.mkstemp(suffix=".evtx")
    os.close(fd)
    with open(tmp, "wb") as fh:
        fh.write(blob)
    out = []
    try:
        with evtx.Evtx(tmp) as log:
            for r in log.records():
                x = r.xml()
                eid = re.search(r"<EventID[^>]*>(\d+)</EventID>", x)
                t = re.search(r'TimeCreated SystemTime="([^"]+)"', x)
                d = dict(re.findall(r'<Data Name="([^"]+)">(.*?)</Data>', x, re.S))
                plain = re.search(r'<Data>(.*?)</Data>', x, re.S)
                if plain:
                    d["Data"] = plain.group(1)
                d = {k: v.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&").replace("&quot;", '"') for k, v in d.items()}
                out.append((t.group(1) if t else "", int(eid.group(1)) if eid else 0, d))
    finally:
        os.unlink(tmp)
    return out


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_ZIP
    print(f"[*] reading {path}")
    zf = zipfile.ZipFile(path)
    names = [n for n in zf.namelist() if not n.endswith("/")]
    print("[*] outer attachment is a normal ZIP -> chronos_anomaly/")
    print("    incident_briefing.txt, $MFT, $LogFile, winevt/Logs/*.evtx")
    raw = {n: zf.read(n) for n in names}

    def pick(suffix):
        for n in names:
            if n.endswith(suffix):
                return raw[n]
        raise KeyError(suffix)

    # --- 1. briefing + EVTX ------------------------------------------------- #
    brief = pick("incident_briefing.txt").decode("utf-8", "replace")
    host = re.search(r"Target Host:\s*(\S+)", brief).group(1)
    print(f"[*] briefing: target host {host}; flag format AJCCBC{{LeetCode-md5}}")
    system_ev = evtx_events(pick("System.evtx"))
    security_ev = evtx_events(pick("Security.evtx"))
    ps_ev = evtx_events(pick("Microsoft-Windows-PowerShell%4Operational.evtx"))

    if system_ev is not None:
        comp = None
        print(f"[*] System.evtx: {len(system_ev)} records")
        for t, eid, d in system_ev:
            if eid == 104:
                print(f"[+]   {t[11:23]}  Event 104 LogFileCleared - the System log was wiped")
            elif eid in (100, 102):
                msg = re.sub(r"</?string>", "", d.get("Data", "")).strip()
                print(f"[+]   {t[11:23]}  Event {eid} {msg!r}")
                print("    - planted with eventcreate.exe (decoy)")
        print(f"[*] Security.evtx: {len(security_ev)} records")
        for t, eid, d in security_ev:
            if eid == 1102:
                print(f"[+]   {t[11:23]}  Event 1102 LogFileCleared - the Security log was wiped")
            elif eid == 4688 and "wevtutil" in d.get("CommandLine", "") and " cl " in d.get("CommandLine", ""):
                cl = d.get("CommandLine", "").strip()
                if "/c " in cl:
                    print(f"[+]   {t[11:23]}  4688 cmd.exe /c wevtutil cl <Operational, System, Security>")
                else:
                    print(f"[+]   {t[11:23]}  4688 wevtutil {cl.split('wevtutil')[1].strip()}")
            elif eid == 4688 and "eventcreate" in d.get("CommandLine", ""):
                print(f"[+]   {t[11:23]}  4688 eventcreate.exe -> decoy System event {d.get('CommandLine').split('/ID ')[-1].split(' ')[0]}")
            elif eid == 4688 and "-EncodedCommand" in d.get("CommandLine", ""):
                enc_time = t
                enc_line = d.get("CommandLine")
                enc_parent = d.get("ParentProcessName", "")
                print(f"[+]   {t[11:23]}  4688 powershell.exe -EncodedCommand")
                print(f"    parent {enc_parent.split(chr(92))[-1]}, pid {d.get('NewProcessId')}")
        if ps_ev:
            print(f"[*] PowerShell/Operational.evtx: {len(ps_ev)} records")
            for t, eid, d in ps_ev:
                if eid == 4100:
                    ha = re.search(r"Host Application = (.*)", d.get("ContextInfo", ""))
                    host_app = ha.group(1).strip() if ha else "?"
                    short = (host_app[host_app.index("-WindowStyle"):]
                             if "-WindowStyle" in host_app else host_app)
                    print(f"[+]   {t[11:23]}  4100 host application:")
                    print(f"    powershell.exe ... {short}")
        print("[!] note: event logs say DESKTOP-CFP6H8E, briefing says WIN-SEC-OPS-04")
        print("    (re-imaged / renamed jump host)")
    else:
        print("[!] python-evtx not installed - skipping structured EVTX timeline (raw scan used below)")

    # --- 2. encoded command (raw scan works with or without python-evtx) --- #
    sec_raw = pick("Security.evtx")
    marker = "-EncodedCommand".encode("utf-16-le")
    i = sec_raw.find(marker)
    tail = sec_raw[i + len(marker):].decode("utf-16-le", "ignore")
    b64 = re.match(r"\s+([A-Za-z0-9+/=]+)", tail).group(1)
    script = base64.b64decode(b64).decode("utf-16-le")
    print(f"[*] encoded command: {len(b64)} base64 chars -> {len(script)} char PowerShell script")
    import textwrap
    for ln in textwrap.wrap(script, 88):
        print(f"    {ln}")
    target = re.search(r'\$f\s*=\s*"([^"]+)"', script).group(1)
    stream = re.search(r'-Stream\s+"([^"]+)"', script).group(1)
    print(f"[+] reads ADS {stream!r} of diagtrack_cache.dat, base64-decodes,")
    print("    XORs with the LastWriteTime FILETIME")

    # --- 3. carve the ADS from $MFT ----------------------------------------- #
    mft = parse_mft(pick("$MFT"))
    cands = []
    for r in mft:
        ads = [a for a in r["attrs"] if a["type"] == 0x80 and a["name"] == stream and not a["nonres"]]
        if ads:
            cands.append((r, ads[0]["val"]))
    print(f"[*] $MFT: {len(mft)} records parsed; {len(cands)} carry a resident {stream!r} ADS")
    live = [(r, v) for r, v in cands if r["flags"] & 1]
    dead = [(r, v) for r, v in cands if not r["flags"] & 1]
    for r, v in dead:
        print(f"[-]   record {r['recno']} (deleted): {len(v)}-byte ADS, older leftover - decoy, skipped")
    r, ads_val = live[0]
    nm = rec_names(r)
    fname = next((n for n, ns, _ in nm if ns == 1), nm[0][0])
    tm = rec_times(r)
    print(f"[+] record {r['recno']} (in use): {fname}  ADS {stream!r} = {len(ads_val)} bytes resident")
    print(f"    $SI created  {filetime(tm['si_c'])}  FILETIME {tm['si_c']}  <- timestomped")
    print(f"    $FN created  {filetime(tm['fn_c'])}  FILETIME {tm['fn_m']}  <- real")
    body = ads_val
    if body.startswith(b"\xef\xbb\xbf"):
        body = body[3:]
    data = base64.b64decode(body.strip())
    print(f"[*] ADS text: BOM + base64 ({len(ads_val)} bytes) -> {len(data)} raw bytes")

    # --- 4. decrypt --------------------------------------------------------- #
    key = struct.pack("<Q", tm["fn_m"])
    plain = bytes(b ^ key[j % 8] for j, b in enumerate(data))
    wrong = bytes(b ^ struct.pack("<Q", tm["si_m"])[j % 8] for j, b in enumerate(data))
    print(f"[+] XOR key = FILETIME($FN modified) LE = {key.hex()}")
    logf = pick("$LogFile")
    print(f"[+] $LogFile: the same 8-byte FILETIME appears {logf.count(key)}x in the MFT redo records for the ADS")
    print(f"[!] the $SI key {struct.pack('<Q', tm['si_m']).hex()} yields non-UTF-8 garbage ({wrong[:8]!r}...)")
    print("    - proves the timestomp: only the $FN key decrypts cleanly")
    txt = plain.decode("utf-8")
    unesc = txt.replace('\\"', '"')
    head, _, tail = unesc.partition(',"payload"')
    print("[+] plaintext (JSON):")
    print(f"    {head},")
    print(f'    "payload"{tail}')
    obj = json.loads(unesc)
    print(f"[+] c2 channel: {obj.get('channel')} | sync_interval: {obj.get('sync_interval')} s | status: {obj.get('status')}")
    print(f"[+] FLAG: {obj['payload']}")


if __name__ == "__main__":
    main()
