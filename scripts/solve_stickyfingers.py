#!/usr/bin/env python3
r"""Sticky Fingers - ASEAN StarQuest CTF 2026 ([ASEAN] Forensics, 100 PTS).

The triage archive holds five registry/INF artifacts from user jdoe's workstation.
There is no flag text anywhere in the hives - only pointers:

  * setupapi.dev.log  -> a SanDisk Ultra Fit USB stick was installed
  * SYSTEM            -> the USBSTOR device key + MountedDevices maps it to drive E:
  * NTUSER.DAT        -> RecentDocs shows Q3_Executive_Compensation_Plan.docx opened
                         right after the stick was mounted; MountPoints2 has the volume
  * UsrClass.dat      -> Shell\\BagMRU remembers the folders browsed on E:\, ending in
                         E:\\Confidential_Payroll\\Executive_Comp\\TOKEN-<hex>
  * the TOKEN-<hex> folder name is hex-encoded ASCII -> the flag body.

Pure standard library: a small regf (registry hive) reader is embedded below.
Usage: python3 scripts/solve_stickyfingers.py [challenge/sticky-fingers.zip]
"""
import io
import os
import re
import struct
import sys
import zipfile
from datetime import datetime, timedelta, timezone

DEFAULT_ZIP = os.path.join("challenge", "sticky-fingers.zip")


# --------------------------------------------------------------------------- #
# minimal registry hive (regf) reader
# --------------------------------------------------------------------------- #
class Registry:
    def __init__(self, raw):
        if raw[:4] != b"regf":
            raise ValueError("not a regf hive")
        self.raw = raw
        self.hbin = 0x1000
        self.root = struct.unpack_from("<I", raw, 0x24)[0]

    def cell(self, off):
        pos = self.hbin + off
        size = struct.unpack_from("<i", self.raw, pos)[0]
        return self.raw[pos + 4: pos + abs(size)]

    def _nk(self, off):
        c = self.cell(off)
        flags = struct.unpack_from("<H", c, 2)[0]
        ts = struct.unpack_from("<Q", c, 4)[0]
        nsub = struct.unpack_from("<I", c, 20)[0]
        sublist = struct.unpack_from("<I", c, 28)[0]
        nval = struct.unpack_from("<I", c, 36)[0]
        vallist = struct.unpack_from("<I", c, 40)[0]
        namelen = struct.unpack_from("<H", c, 72)[0]
        name = c[76:76 + namelen]
        name = name.decode("latin-1") if flags & 0x20 else name.decode("utf-16-le", "replace")
        return name, ts, nsub, sublist, nval, vallist, flags

    @staticmethod
    def filetime(ts):
        if not ts:
            return None
        return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ts // 10)

    def _subkeys(self, sublist):
        if not sublist:
            return []
        c = self.cell(sublist)
        sig = c[:2]
        if sig in (b"lf", b"lh"):
            n = struct.unpack_from("<H", c, 2)[0]
            return [struct.unpack_from("<I", c, 4 + 8 * i)[0] for i in range(n)]
        if sig == b"li":
            n = struct.unpack_from("<H", c, 2)[0]
            return [struct.unpack_from("<I", c, 4 + 4 * i)[0] for i in range(n)]
        if sig == b"ri":
            n = struct.unpack_from("<H", c, 2)[0]
            out = []
            for i in range(n):
                out.extend(self._subkeys(struct.unpack_from("<I", c, 4 + 4 * i)[0]))
            return out
        return []

    def _values(self, nval, vallist):
        if not nval or not vallist:
            return []
        c = self.cell(vallist)
        out = []
        for i in range(nval):
            v = self.cell(struct.unpack_from("<I", c, 4 * i)[0])
            namelen = struct.unpack_from("<H", v, 2)[0]
            datalen = struct.unpack_from("<I", v, 4)[0]
            dataoff = struct.unpack_from("<I", v, 8)[0]
            dtype = struct.unpack_from("<I", v, 12)[0]
            vflags = struct.unpack_from("<H", v, 16)[0]
            name = v[20:20 + namelen]
            name = name.decode("latin-1") if vflags & 1 else name.decode("utf-16-le", "replace")
            inline = bool(datalen & 0x80000000)
            datalen &= 0x7FFFFFFF
            if inline:
                data = struct.pack("<I", dataoff)[:datalen]
            else:
                dc = self.cell(dataoff)
                if dc[:2] == b"db":
                    nseg = struct.unpack_from("<H", dc, 2)[0]
                    sc = self.cell(struct.unpack_from("<I", dc, 4)[0])
                    data = b"".join(self.cell(struct.unpack_from("<I", sc, 4 * s)[0]) for s in range(nseg))
                    data = data[:datalen]
                else:
                    data = dc[:datalen]
            out.append((name, dtype, data))
        return out

    def walk(self, off=None, path=""):
        if off is None:
            off = self.root
        name, ts, nsub, sublist, nval, vallist, flags = self._nk(off)
        p = path + "\\" + name if path else "\\" + name
        yield p, ts, self._values(nval, vallist)
        if nsub and sublist:
            for s in self._subkeys(sublist):
                yield from self.walk(s, p)

    def get(self, wanted):
        """Return (timestamp, values) for the key whose path ends with `wanted`."""
        for p, ts, vals in self.walk():
            if p.endswith(wanted):
                return ts, vals
        return None, None


def reg_text(data, dtype):
    if dtype in (1, 2, 7):
        return data.decode("utf-16-le", "replace").rstrip("\x00")
    return None


def as_str(data, dtype):
    t = reg_text(data, dtype)
    if t is not None:
        return t
    return data.decode("utf-16-le", "replace")   # RecentDocs blobs are REG_BINARY UTF-16


# --------------------------------------------------------------------------- #
# shell item (BagMRU value) decoding
# --------------------------------------------------------------------------- #
def shell_item_name(item):
    """Name of one shell item (a BagMRU value is a single item)."""
    itype = item[2]
    if itype == 0x2F:                       # volume / drive root, e.g. "E:\"
        return item[3:7].decode("latin-1", "replace").rstrip("\x00")
    if itype in (0x31, 0x32, 0x35, 0x36, 0x3A, 0x3B, 0x3D):   # file / dir entry
        k = item.find(b"\x04\x00\xef\xbe")      # BEEF0004 extension block
        if k >= 0:
            long_name = item[k + 16:].decode("utf-16-le", "replace").split("\x00")[0]
            if long_name:
                return long_name
        return item[14:22].decode("latin-1", "replace").split("\x00")[0]
    return ""


def bagmru_chain(hive):
    """Follow the first (most recent) item from the BagMRU root down the tree."""
    names = []
    base = "\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU"
    cur = base
    while True:
        ts, vals = hive.get(cur)
        if vals is None:
            break
        vmap = {n: d for n, t, d in vals}
        if "MRUListEx" not in vmap:
            break
        order = struct.unpack_from("<I", vmap["MRUListEx"], 0)[0]
        if order == 0xFFFFFFFF:
            break
        item = vmap.get(str(order))
        if not item:
            break
        names.append((shell_item_name(item), hive.filetime(ts)))
        cur = cur + "\\" + str(order)
    return names


# --------------------------------------------------------------------------- #
def main():
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_ZIP
    print(f"[*] reading {path}")
    zf = zipfile.ZipFile(path)
    files = {n.split("/")[-1]: n for n in zf.namelist() if not n.endswith("/")}
    top = sorted({n.split("/")[1] for n in zf.namelist() if n.count("/") >= 2})
    print("[*] outer attachment is a normal ZIP -> sticky-fingers/")
    print(f"    {', '.join(sorted(files))}")
    raw = {k: zf.read(v) for k, v in files.items()}

    # --- 1. setupapi.dev.log: USB install ---------------------------------- #
    log = raw["setupapi.dev.log"].decode("utf-8", "replace")
    m = re.search(r"\[Device Install \(Hardware initiated\) - (USBSTOR\\[^\]]+)\]\s*\n>>>\s+Section start ([0-9/: .]+).*?<<<\s+Section end ([0-9/: .]+) - (\w+)", log, re.S)
    usbstor_id, started, ended, status = m.group(1), m.group(2).strip(), m.group(3).strip(), m.group(4)
    serial = usbstor_id.split("\\")[-1].split("&")[0]
    print("[*] setupapi.dev.log: device install")
    print(f"    {usbstor_id}")
    print(f"[+] SanDisk Ultra Fit USB stick, serial {serial}")
    print(f"    installed {started} ({status})")

    # --- 2. SYSTEM: USBSTOR key + MountedDevices --------------------------- #
    system = Registry(raw["SYSTEM"])
    ts, vals = system.get("\\Enum\\USBSTOR\\Disk&Ven_SanDisk&Prod_Ultra_Fit&Rev_1.00\\" + usbstor_id.split("\\")[-1])
    vmap = {n: reg_text(d, t) for n, t, d in vals}
    usb_ts = Registry.filetime(ts)
    print(f"[*] SYSTEM\\Enum\\USBSTOR key last written {str(usb_ts)[:19]}")
    print(f"    FriendlyName = {vmap.get('FriendlyName')!r}")
    ts, vals = system.get("\\MountedDevices")
    drives = {}
    for n, t, d in vals:
        if n.startswith("\\DosDevices\\"):
            drives[n.split("\\")[-1]] = d.decode("utf-16-le", "replace")
    e_target = drives.get("E:", "")
    print("[+] MountedDevices: E: ->")
    print(f"    {e_target.split('#{')[0]}")
    if serial not in e_target:
        print("[!] E: does not point at the SanDisk device")

    # --- 3. NTUSER.DAT: RecentDocs + MountPoints2 -------------------------- #
    ntuser = Registry(raw["NTUSER.DAT"])
    ts, vals = ntuser.get("\\Explorer\\RecentDocs\\.docx")
    recent = as_str(vals[0][2], vals[0][1]).split("\x00")[0] if vals else "?"
    print(f"[*] NTUSER.DAT\\...\\RecentDocs\\.docx last written {str(Registry.filetime(ts))[:19]}")
    print(f"    {recent}")
    for p, ts2, v2 in ntuser.walk():
        if "\\Explorer\\MountPoints2\\{" in p and "\\Shell" not in p:
            when = Registry.filetime(ts2)
            if when and usb_ts and abs((when - usb_ts).total_seconds()) < 5:
                base = {n: as_str(d, t) for n, t, d in v2}
                print(f"[+] MountPoints2 {p.split(chr(92))[-1]} written {str(when)[:19]}")
                print(f"    BaseClass={base.get('BaseClass')!r} - the USB volume")
    # UserAssist (ROT13) shows the attacker tooling run from E:
    for p, ts2, v2 in ntuser.walk():
        if p.endswith("UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count"):
            for n, t, d in v2:
                if ":" in n and ".exe" in n.lower():
                    rot = n.translate(str.maketrans(
                        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                        "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"))
                    if rot.upper().startswith("E:\\") or "\\E\\" in rot:
                        print(f"[+] UserAssist (ROT13): {rot}")

    # --- 4. UsrClass.dat: shell bags --------------------------------------- #
    usrclass = Registry(raw["UsrClass.dat"])
    chain = bagmru_chain(usrclass)
    print("[*] UsrClass.dat BagMRU chain (most recent folder per level):")
    full = ""
    for name, when in chain:
        full += name if full.endswith("\\") or not full else "\\" + name
        shown = name if len(name) <= 60 else f"{name[:36]}...{name[-12:]} ({len(name)} chars)"
        print(f"    {str(when)[:19]}  {shown}")
    print(f"[+] shell bag path: {full[:full.index('TOKEN-')]}TOKEN-<{len(re.search(r'TOKEN-([0-9a-fA-F]+)', full).group(1))} hex chars>")
    m = re.search(r"TOKEN-([0-9a-fA-F]+)", full)
    if not m:
        raise SystemExit("[!] no TOKEN-<hex> folder in the shell bags")
    hexs = m.group(1)
    body = bytes.fromhex(hexs).decode("ascii")
    print(f"[*] TOKEN- payload: {len(hexs)} hex chars -> {len(hexs)//2} bytes of ASCII")
    print(f"[+] decoded: {body}")
    print(f"[+] FLAG: AJCCBC{{{body}}}")


if __name__ == "__main__":
    main()
