#!/usr/bin/env python3
"""STEALTH DRM GUARD - ASEAN StarQuest CTF 2026 (mobile security / native loader + packed DEX)

stealth_drm_guard.zip ships StealthDRM.apk (package com.ajccbc.drm, "StealthDRM
Guard").  Its tiny classes.dex only loads libdrmguard.so and declares two native
methods, loadSecureCore()Z and verifyLicense(String)String.

libdrmguard.so (x86_64) first scans /proc/self/maps for frida / gum-js / gadget /
linjector, then:
  * derive_drm_key() builds a 32-byte ChaCha20 key from a 32-bit LCG seeded with
    0x6a09e667 and two 32-byte .rodata tables;
  * reads assets/stage2.bin (1,952 bytes) and decrypts it with ChaCha20 using
    the 12-byte nonce "AJCCBC_DRM26" and counter 0;
  * checks the "dex\\n035" magic and loads the plaintext as an in-memory DEX;
  * resolve com.ajccbc.drm.core.LicenseManager and calls activate(String).

The unpacked LicenseManager:
  * checkToken() requires SEC-<a>-<b>-<c>-<d> (four base-16 integers) and four
    arithmetic checks:
        (0xCAFE ^ a) == 0x9350      -> a = 0x59AE
        (0x1337 + b) == 0x864C      -> b = 0x7315
        (c ^ a)      == 0xDF81      -> c = 0x862F
        ((d + b) ^ 0x55AA) == 0x902D -> d = 0x5272
  * activate() derives AES-128 key = SHA-256(token)[:16] and decrypts the
    64-byte CIPHERTEXT array (AES/ECB/PKCS5Padding) into the flag.

Usage:
    python3 solve_stealthdrm.py [challenge/stealth_drm_guard.zip | StealthDRM.apk]

Needs: Python 3.8+ standard library only.
"""
import hashlib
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


# --------------------------------------------------------------------------- #
# ChaCha20 (RFC 8439: 32-byte key, 32-bit counter, 96-bit nonce)
# --------------------------------------------------------------------------- #
def _rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _qr(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 7)


def chacha20_block(key, counter, nonce):
    const = b"expand 32-byte k"
    st = list(struct.unpack("<4I", const)) + list(struct.unpack("<8I", key))
    st += [counter] + list(struct.unpack("<3I", nonce))
    w = st[:]
    for _ in range(10):
        _qr(w, 0, 4, 8, 12)
        _qr(w, 1, 5, 9, 13)
        _qr(w, 2, 6, 10, 14)
        _qr(w, 3, 7, 11, 15)
        _qr(w, 0, 5, 10, 15)
        _qr(w, 1, 6, 11, 12)
        _qr(w, 2, 7, 8, 13)
        _qr(w, 3, 4, 9, 14)
    return struct.pack("<16I", *[(w[i] + st[i]) & 0xFFFFFFFF for i in range(16)])


def chacha20_crypt(key, nonce, data, counter=0):
    out = bytearray()
    for off in range(0, len(data), 64):
        ks = chacha20_block(key, counter + off // 64, nonce)
        out.extend(a ^ b for a, b in zip(data[off:off + 64], ks))
    return bytes(out)


# --------------------------------------------------------------------------- #
# Pure-Python AES-128 decrypt (ECB block)
# --------------------------------------------------------------------------- #
def _gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _gpow(a, n):
    r = 1
    while n:
        if n & 1:
            r = _gmul(r, a)
        a = _gmul(a, a)
        n >>= 1
    return r


def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _make_sbox():
    box = []
    for x in range(256):
        inv = 0 if x == 0 else _gpow(x, 254)
        box.append(inv ^ _rotl8(inv, 1) ^ _rotl8(inv, 2) ^ _rotl8(inv, 3) ^ _rotl8(inv, 4) ^ 0x63)
    return box


SBOX = _make_sbox()
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i


def aes128_expand_key(key):
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = w[i - 1][:]
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= rcon
            rcon = _gmul(rcon, 2)
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(11)]


def aes128_decrypt_block(block, round_keys):
    s = list(block)

    def add(r):
        rk = round_keys[r]
        for i in range(16):
            s[i] ^= rk[i]

    def inv_shift():
        s[1], s[5], s[9], s[13] = s[13], s[1], s[5], s[9]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[3], s[7], s[11], s[15] = s[7], s[11], s[15], s[3]

    def inv_sub():
        for i in range(16):
            s[i] = INV_SBOX[s[i]]

    def inv_mix():
        for c in range(4):
            a = s[4 * c:4 * c + 4]
            s[4 * c + 0] = _gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9)
            s[4 * c + 1] = _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13)
            s[4 * c + 2] = _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11)
            s[4 * c + 3] = _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)

    add(10)
    for r in range(9, 0, -1):
        inv_shift()
        inv_sub()
        add(r)
        inv_mix()
    inv_shift()
    inv_sub()
    add(0)
    return bytes(s)


def aes128_ecb_decrypt(key, ciphertext):
    if len(ciphertext) % 16:
        raise ValueError("ciphertext is not a multiple of 16 bytes")
    rk = aes128_expand_key(key)
    return b"".join(aes128_decrypt_block(ciphertext[i:i + 16], rk)
                    for i in range(0, len(ciphertext), 16))


def pkcs5_unpad(data):
    pad = data[-1]
    if pad < 1 or pad > 16 or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad PKCS#5 padding")
    return data[:-pad]


# --------------------------------------------------------------------------- #
# Minimal DEX parser: string table, class_data, fill-array-data in <clinit>
# --------------------------------------------------------------------------- #
def uleb(data, off):
    result = shift = 0
    while True:
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, off
        shift += 7


def dex_info(data):
    if data[:4] != b"dex\n":
        raise SystemExit("not a DEX file")
    str_count, str_off = struct.unpack_from("<II", data, 0x38)
    strings = []
    for i in range(str_count):
        so = struct.unpack_from("<I", data, str_off + 4 * i)[0]
        _, p = uleb(data, so)
        end = data.index(0, p)
        strings.append(data[p:end].decode("utf-8", "replace"))
    type_count, type_off = struct.unpack_from("<II", data, 0x40)
    types = [strings[struct.unpack_from("<I", data, type_off + 4 * i)[0]] for i in range(type_count)]
    cls_count, cls_off = struct.unpack_from("<II", data, 0x60)
    classes = []
    for i in range(cls_count):
        cls_idx, _, _, _, _, _, class_data_off, _ = struct.unpack_from("<8I", data, cls_off + 32 * i)
        classes.append((types[cls_idx], class_data_off))
    return strings, types, classes


def first_method_code(data, class_data_off):
    p = class_data_off
    sf, p = uleb(data, p)
    inf, p = uleb(data, p)
    dm, p = uleb(data, p)
    vm, p = uleb(data, p)
    for _ in range(sf + inf):
        _, p = uleb(data, p)
        _, p = uleb(data, p)
    methods = []
    for _ in range(dm + vm):
        _, p = uleb(data, p)          # method_idx_diff
        access, p = uleb(data, p)
        code_off, p = uleb(data, p)
        methods.append((access, code_off))
    return next(code_off for access, code_off in methods if code_off)


def fill_array_payload(data, code_off):
    insns_size = struct.unpack_from("<I", data, code_off + 12)[0]
    insns = code_off + 16
    for i in range(insns_size):
        unit = struct.unpack_from("<H", data, insns + 2 * i)[0]
        if unit & 0xFF == 0x26:  # fill-array-data
            lo = struct.unpack_from("<H", data, insns + 2 * i + 2)[0]
            hi = struct.unpack_from("<H", data, insns + 2 * i + 4)[0]
            rel = (hi << 16) | lo
            if rel & 0x80000000:
                rel -= 0x100000000
            pay = insns + 2 * (i + rel)
            ident, width = struct.unpack_from("<HH", data, pay)
            count = struct.unpack_from("<I", data, pay + 4)[0]
            if ident != 0x0300:
                raise SystemExit("bad fill-array-data payload")
            return data[pay + 8:pay + 8 + width * count]
    raise SystemExit("no fill-array-data in <clinit>")


def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else "challenge/stealth_drm_guard.zip"
    path = arg if os.path.exists(arg) else os.path.join(ROOT, arg)
    label, apk, outer = load_apk(path)
    line("[*]", f"reading {arg}")
    if outer is not None:
        line("[*]", f"outer attachment is a normal ZIP -> {label}")
    line("[*]", f"{os.path.basename(label)}: {len(apk):,} bytes")

    with zipfile.ZipFile(io.BytesIO(apk)) as z:
        names = z.namelist()
        manifest = z.read("AndroidManifest.xml")
        dex0 = z.read("classes.dex")
        lib = z.read("lib/x86_64/libdrmguard.so")
        stage2 = z.read("assets/stage2.bin")
        short = [n for n in names if not n.startswith("META-INF/")]
        line("[*]", "APK entries: " + ", ".join(short))

    mstrings = [m.group(0).decode("utf-16le", "replace")
                for m in re.finditer(rb"(?:[\x20-\x7e]\x00){3,}", manifest)]
    package = next((s for s in mstrings if s.startswith("com.ajccbc.")), "?")
    line("[+]", f"package {package}  v1.0.0  launcher .GuardActivity")
    line("[+]", "classes.dex: System.loadLibrary('drmguard') -> native loadSecureCore()Z, verifyLicense(String)")

    ro = elf64_section(lib, ".rodata")
    line("[+]", f"lib/x86_64/libdrmguard.so: {len(lib):,} bytes, .rodata {len(ro)} bytes")
    guards = [g for g in (b"/proc/self/maps", b"frida", b"gum-js", b"gadget", b"linjector") if g in ro]
    line("[*]", "anti-instrumentation strings: " + ", ".join(g.decode() for g in guards))

    t1 = b"DRM_STEALTH_CORE_V2_2026_SECURE!"
    pos = ro.find(t1)
    if pos < 0:
        raise SystemExit("derive_drm_key table1 not found")
    t1 = ro[pos:pos + 32]
    t2 = ro[pos + 32:pos + 64]
    nonce = b"AJCCBC_DRM26"
    if nonce not in ro:
        raise SystemExit("ChaCha20 nonce not found")
    key = bytearray()
    eax, esi = 0x6A09E667, 0
    for i in range(32):
        eax = (eax * 0x19660D) & 0xFFFFFFFF
        ecx = (eax + 0x3C6EF35F) & 0xFFFFFFFF
        eax = t2[i] ^ ecx
        ecx = (t1[i] ^ esi) ^ eax
        ecx = (ecx + 0x3B) & 0xFFFFFFFF
        key.append(ecx & 0xFF)
        esi = (esi + 0x1F) & 0xFFFFFFFF
    key = bytes(key)
    line("[*]", "derive_drm_key(): LCG seed 0x6a09e667, mul 0x19660d, add 0x3c6ef35f")
    line("   ", f"table1 = {t1.decode()!r} (32 B)")
    line("   ", f"table2 = {t2.hex()}")
    line("[+]", f"ChaCha20 key = {key.hex()}")
    line("[+]", f"nonce = {nonce.decode()!r} (12 B), counter = 0")
    line("[*]", f"decrypting assets/stage2.bin ({len(stage2):,} bytes) with ChaCha20 ...")
    dex = chacha20_crypt(key, nonce, stage2, 0)
    if dex[:8] != b"dex\n035\x00":
        raise SystemExit(f"bad stage2 magic: {dex[:8]!r}")
    line("[+]", f"magic = dex\\n035\\x00 -> {len(dex):,}-byte DEX")

    strings, types, classes = dex_info(dex)
    cls_name, class_data_off = next((c for c in classes if c[0].endswith("/LicenseManager;")), (None, 0))
    if not cls_name:
        raise SystemExit("LicenseManager class not found")
    for needed in ("AES/ECB/PKCS5Padding", "CIPHERTEXT", "SHA-256", "SEC", "activate", "checkToken"):
        if needed not in strings:
            raise SystemExit(f"missing DEX string {needed!r}")
    line("[+]", f"class {cls_name.replace('/', '.')[1:-1]}  methods: activate, checkToken, <clinit>")
    ct = fill_array_payload(dex, first_method_code(dex, class_data_off))
    if len(ct) != 64:
        raise SystemExit(f"unexpected CIPHERTEXT length {len(ct)}")
    line("[+]", f"LicenseManager.CIPHERTEXT = {len(ct)} bytes (fill-array-data in <clinit>)")

    a = 0xCAFE ^ 0x9350
    b = 0x864C - 0x1337
    c = 0xDF81 ^ a
    d = (0x902D ^ 0x55AA) - b
    token = f"SEC-{a:04X}-{b:04X}-{c:04X}-{d:04X}"
    line("[*]", "checkToken(): SEC-<a>-<b>-<c>-<d>, four base-16 integers:")
    line("   ", f"(0xCAFE ^ a) == 0x9350       -> a = 0x{a:04X}")
    line("   ", f"(0x1337 + b) == 0x864C       -> b = 0x{b:04X}")
    line("   ", f"(c ^ a)      == 0xDF81       -> c = 0x{c:04X}")
    line("   ", f"((d + b) ^ 0x55AA) == 0x902D -> d = 0x{d:04X}")
    line("[+]", f"license key = {token!r}")

    aes_key = hashlib.sha256(token.encode("utf-8")).digest()[:16]
    line("[*]", "activate(): AES-128 key = SHA-256(license key)[:16], AES-128-ECB/PKCS#5")
    line("[+]", f"AES-128 key = {aes_key.hex()}")
    plain = pkcs5_unpad(aes128_ecb_decrypt(aes_key, ct))
    flag = plain.decode("utf-8")
    if not FLAG_RE.fullmatch(flag):
        raise SystemExit(f"unexpected plaintext: {flag!r}")
    line("[+]", f"plaintext ({len(plain)} B) = {flag}")
    line("[+]", f"FLAG: {flag}")
    line("#", "maps guard -> derive_drm_key -> ChaCha20(stage2.bin) -> LicenseManager -> checkToken -> AES-ECB -> flag")
    return 0


if __name__ == "__main__":
    sys.exit(main())
