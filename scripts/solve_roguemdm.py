#!/usr/bin/env python3
"""ROGUE MDM CORE - ASEAN StarQuest CTF 2026 (mobile security / JNI S-box cipher)

rogue_mdm_core.zip ships RogueMDM.apk ("Enterprise MDM Agent", package
com.ajccbc.mdm).  MainActivity loads libmdmcore.so and declares the native
method verifyEnrollment(String); JNI_OnLoad registers it on the activity.
Both ABI builds (x86_64 and arm64-v8a) implement the same routine:

  1. anti-analysis: scan /proc/self/status for TracerPid > 0, and access()
     eight su binaries; any hit returns NULL;
  2. require a 16-byte UTF-8 enrollment code;
  3. state = SBOX[code] (256-byte permutation), then 8 rounds of
         new[0..7]  = old[0..7]  ^ old[1..8]  ^ K[0..7]
         new[8..14] = old[8..14] ^ old[9..15] ^ K[8..14]
         new[15]    = old[15]    ^ new[0]    ^ K[15]
     with 128 bytes of round keys;
  4. accept only if the result equals the 16-byte target
     fb0083a003367295d709eabe36da1dbb;
  5. build the 58-byte containment token from the enrollment code with the
     S-box, a 58-byte mask and two byte counters.

Each round is invertible: guessing old[0] determines old[1..15], and the
last byte is a consistency check.  Reversing 8 rounds and applying the
inverse S-box recovers the enrollment code; step 5 then rebuilds the flag.

Usage:
    python3 solve_roguemdm.py [challenge/rogue_mdm_core.zip | RogueMDM.apk]

Needs: Python 3.8+ standard library only.
"""
import io
import os
import re
import struct
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FLAG_RE = re.compile(r"AJCCBC\{[A-Za-z0-9_\-]+\}")


def line(tag, msg):
    print(f"{tag} {msg}", flush=True)


def load_apk(path):
    data = open(path, "rb").read()
    if data[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = z.namelist()
            apks = [n for n in names if n.lower().endswith(".apk")]
            if len(apks) == 1:
                return apks[0], z.read(apks[0]), names
            if not apks and "AndroidManifest.xml" in names:
                return os.path.basename(path), data, None      # the argument is the APK itself
            raise SystemExit(f"expected one APK in the outer zip, found {apks}")
    return os.path.basename(path), data, None


def elf64_section(data, wanted):
    """Return the bytes of a named ELF64 section (little-endian)."""
    if data[:4] != b"\x7fELF" or data[4] != 2:
        raise SystemExit("not an ELF64 file")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 0x18)[0]
    shstr_size = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 0x20)[0]
    shstr = data[shstr_off:shstr_off + shstr_size]
    for i in range(e_shnum):
        hdr = e_shoff + i * e_shentsize
        name_off = struct.unpack_from("<I", data, hdr)[0]
        end = shstr.index(0, name_off)
        name = shstr[name_off:end].decode("ascii", "replace")
        if name == wanted:
            off, size = struct.unpack_from("<QQ", data, hdr + 0x18)
            return data[off:off + size]
    raise SystemExit(f"ELF section {wanted} not found")


def find_tables(rodata):
    """Locate the 256-byte permutation; keys, target and mask follow it."""
    need = 256 + 128 + 16 + 58
    for off in range(0, len(rodata) - need + 1):
        window = rodata[off:off + 256]
        if len(set(window)) == 256:
            return {
                "off": off,
                "sbox": bytes(window),
                "keys": [rodata[off + 256 + 16 * r:off + 256 + 16 * (r + 1)] for r in range(8)],
                "target": rodata[off + 256 + 128:off + 256 + 144],
                "mask": rodata[off + 256 + 144:off + 256 + 144 + 58],
            }
    raise SystemExit("S-box / round-key table not found in .rodata")


def enc_round(old, key):
    new = bytearray(16)
    for i in range(8):
        new[i] = old[i] ^ old[i + 1] ^ key[i]
    for i in range(7):
        new[8 + i] = old[8 + i] ^ old[9 + i] ^ key[8 + i]
    new[15] = old[15] ^ new[0] ^ key[15]
    return bytes(new)


def inv_round(new, key):
    """Invert one round by guessing old[0]; the last byte confirms the guess."""
    a, b = new[:8], new[8:]
    for old0 in range(256):
        old = bytearray(16)
        old[0] = old0
        for i in range(7):
            old[i + 1] = old[i] ^ a[i] ^ key[i]
        old[8] = old[7] ^ a[7] ^ key[7]
        for i in range(7):
            old[9 + i] = old[8 + i] ^ b[i] ^ key[8 + i]
        if (old[15] ^ a[0] ^ key[15]) == b[7]:
            return bytes(old)
    raise SystemExit("round has no preimage")


def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else "challenge/rogue_mdm_core.zip"
    path = arg if os.path.exists(arg) else os.path.join(ROOT, arg)
    label, apk, outer = load_apk(path)
    line("[*]", f"reading {arg}")
    if outer is not None:
        line("[*]", f"outer attachment is a normal ZIP -> {label}")
    line("[*]", f"{os.path.basename(label)}: {len(apk):,} bytes")

    with zipfile.ZipFile(io.BytesIO(apk)) as z:
        names = z.namelist()
        manifest = z.read("AndroidManifest.xml")
        dex = z.read("classes.dex")
        lib64 = z.read("lib/x86_64/libmdmcore.so")
        arm64 = z.read("lib/arm64-v8a/libmdmcore.so")
        short = [n for n in names if not n.startswith("META-INF/")]
        line("[*]", "APK entries: " + ", ".join(short))

    mstrings = [m.group(0).decode("utf-16le", "replace")
                for m in re.finditer(rb"(?:[\x20-\x7e]\x00){3,}", manifest)]
    package = next((s for s in mstrings if s.startswith("com.ajccbc.")), "?")
    label_txt = next((s for s in mstrings if "MDM" in s), "?")
    line("[+]", f"package {package}  label {label_txt!r}  v1.0.0")
    dex_ascii = dex.decode("latin1")
    if "verifyEnrollment" not in dex_ascii or "mdmcore" not in dex_ascii:
        raise SystemExit("unexpected classes.dex")
    line("[+]", "MainActivity: System.loadLibrary('mdmcore') -> native verifyEnrollment(String)")

    ro_x86 = elf64_section(lib64, ".rodata")
    ro_arm = elf64_section(arm64, ".rodata")
    line("[+]", f"lib/x86_64/libmdmcore.so: {len(lib64):,} bytes, .rodata {len(ro_x86)} bytes")
    line("[+]", f"lib/arm64-v8a/libmdmcore.so: {len(arm64):,} bytes, .rodata {len(ro_arm)} bytes")

    su_paths = [s.decode() for s in re.findall(rb"/(?:system|sbin|data)/[A-Za-z0-9_/]*su\x00", ro_x86)]
    line("[*]", "anti-analysis in JNI_OnLoad target:")
    line("   ", "fopen('/proc/self/status') -> 'TracerPid:' > 0 rejects")
    line("   ", f"access() checks {len(su_paths)} su paths: {', '.join(p.rstrip(chr(0)) for p in su_paths[:3])} ...")
    line("[*]", "enrollment gate: strlen(input) == 16, then state = SBOX[input]")

    tab_x86 = find_tables(ro_x86)
    tab_arm = find_tables(ro_arm)
    if any(tab_x86[k] != tab_arm[k] for k in ("sbox", "keys", "target", "mask")):
        raise SystemExit("x86_64 and arm64 tables differ")
    sbox, keys, target, mask = tab_x86["sbox"], tab_x86["keys"], tab_x86["target"], tab_x86["mask"]
    line("[+]", f"SBOX @ .rodata+0x{tab_x86['off']:x}: {sbox[:8].hex(' ')} ... (256 B, permutation)")
    line("[+]", f"8 round keys (128 B), target = {target.hex()}")
    line("[+]", "arm64-v8a tables identical (SBOX, 8 keys, target, 58-byte mask)")

    line("[*]", "inverting 8 rounds (guess old[0], derive old[1..15], check byte 15) ...")
    state = target
    for r in range(7, -1, -1):
        state = inv_round(state, keys[r])
    inv_sbox = [0] * 256
    for i, v in enumerate(sbox):
        inv_sbox[v] = i
    passcode = bytes(inv_sbox[b] for b in state)
    line("[+]", f"pre-SBOX state = {state.hex()}")
    line("[+]", f"inverse SBOX    = {passcode.hex()}")
    line("[+]", f"passcode        = {passcode.decode('ascii')!r}")

    check = bytes(sbox[b] for b in passcode)
    for key in keys:
        check = enc_round(check, key)
    if check != target:
        raise SystemExit("re-encryption does not match target")
    line("[+]", "re-encrypt(passcode) == target: True")

    line("[*]", "building 58-byte token: out[i] = MASK[i] ^ (0x5a+7i) ^ SBOX[(code[i%16]+13i+0x37)&0xff]")
    out = bytearray()
    r9, esi = 0x5A, 0
    for i in range(58):
        idx = (esi + passcode[i % 16] + 0x37) & 0xFF
        out.append(mask[i] ^ (r9 & 0xFF) ^ sbox[idx])
        r9 = (r9 + 7) & 0xFF
        esi += 13
    flag = out.decode("ascii")
    if not FLAG_RE.fullmatch(flag):
        raise SystemExit(f"unexpected token: {flag!r}")
    line("[+]", f"FLAG: {flag}")
    line("#", "JNI verifyEnrollment -> TracerPid + su checks -> SBOX -> 8 rounds -> invert -> rebuild token")
    return 0


if __name__ == "__main__":
    sys.exit(main())
