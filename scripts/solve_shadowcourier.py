#!/usr/bin/env python3
"""SHADOW COURIER - ASEAN StarQuest CTF 2026 (mobile security / exported deep link + AES-CBC vault)

shadow_courier.zip ships one APK, DeepLinkDropper.apk, disguised as "CyberAuth
Authenticator" (package com.ajccbc.authenticator).  MainActivity only writes a
log line; the interesting activity is Stage2Activity, which is exported and
reachable from any browser through the custom scheme:

    cyberauth://stage2/unlock?action=decrypt&auth_token=CYBER-MASTER-2026

handleDeepLink() checks scheme, host, path, auth_token and action, then calls
unlockVault(token).  The vault key is the first 16 bytes of

    SHA-256(auth_token + ":" + "AJCCBC_SEC_VAULT_2026")

and assets/vault.enc is an AES-128-CBC/PKCS5 blob: the first 16 bytes are the
IV ("AJCCBC_STAGE2_IV"), the remaining 368 bytes are the ciphertext.

The solver parses the APK and DEX with the standard library only (including a
small pure-Python AES-128-CBC decryptor), rebuilds the key, decrypts the vault
and pulls the access_token out of the JSON.

Usage:
    python3 solve_shadowcourier.py [challenge/shadow_courier.zip | DeepLinkDropper.apk]

Needs: Python 3.8+ standard library only.
"""
import hashlib
import io
import json
import os
import re
import struct
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FLAG_RE = re.compile(r"AJCCBC\{[A-Za-z0-9_\-]+\}")


def line(tag, msg):
    print(f"{tag} {msg}", flush=True)


# --------------------------------------------------------------------------- #
# Pure-Python AES-128 (only decryption is needed: ECB block + CBC mode)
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


def aes128_cbc_decrypt(key, iv, ciphertext):
    if len(ciphertext) % 16:
        raise ValueError("ciphertext is not a multiple of 16 bytes")
    rk = aes128_expand_key(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(ciphertext), 16):
        block = ciphertext[off:off + 16]
        plain = aes128_decrypt_block(block, rk)
        out.extend(a ^ b for a, b in zip(plain, prev))
        prev = block
    return bytes(out)


def pkcs5_unpad(data):
    if not data or data[-1] < 1 or data[-1] > 16:
        raise ValueError("bad PKCS#5 padding")
    pad = data[-1]
    if data[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad PKCS#5 padding")
    return data[:-pad]


# --------------------------------------------------------------------------- #
# APK / DEX helpers (stdlib only)
# --------------------------------------------------------------------------- #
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


def uleb(data, off):
    result = shift = 0
    while True:
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, off
        shift += 7


def dex_strings(data):
    """Return the DEX string table (string_ids -> string_data_item)."""
    if data[:4] != b"dex\n":
        raise SystemExit("not a DEX file")
    count, off = struct.unpack_from("<II", data, 0x38)
    strings = []
    for i in range(count):
        str_off = struct.unpack_from("<I", data, off + 4 * i)[0]
        _, p = uleb(data, str_off)
        end = data.index(0, p)
        strings.append(data[p:end].decode("utf-8", "replace"))
    return strings


def manifest_strings(data):
    """Pull readable UTF-16LE strings out of Android's binary XML string pool."""
    out = []
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){3,}", data):
        out.append(m.group(0).decode("utf-16le", "replace"))
    return out


def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else "challenge/shadow_courier.zip"
    path = arg if os.path.exists(arg) else os.path.join(ROOT, arg)
    label, apk, outer = load_apk(path)
    line("[*]", f"reading {arg}")
    if outer is not None:
        line("[*]", f"outer attachment is a normal ZIP -> {label}")
    line("[*]", f"{os.path.basename(label)}: {len(apk):,} bytes")

    with zipfile.ZipFile(io.BytesIO(apk)) as z:
        names = z.namelist()
        dex = z.read("classes.dex")
        vault = z.read("assets/vault.enc")
        manifest = z.read("AndroidManifest.xml")
        arsc = z.read("resources.arsc")
        short = [n for n in names if not n.startswith("META-INF/")]
        line("[*]", "APK entries: " + ", ".join(short))

    mstrings = manifest_strings(manifest)
    package = next((s for s in mstrings if s.startswith("com.ajccbc.")), "?")
    arsc_strings = [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{6,}", arsc)]
    label_txt = next((s for s in arsc_strings if "Authenticator" in s), "?")
    line("[+]", f"package {package}  label {label_txt!r}  v1.0.0")
    line("[+]", "exported activity .Stage2Activity (VIEW / DEFAULT / BROWSABLE)")
    line("   ", "deep link: cyberauth://stage2/unlock")

    strings = dex_strings(dex)
    needed = ["cyberauth", "stage2", "/unlock", "auth_token", "action",
              "CYBER-MASTER-2026", "decrypt", "AJCCBC_SEC_VAULT_2026",
              "AES/CBC/PKCS5Padding", "vault.enc"]
    missing = [s for s in needed if s not in strings]
    if missing:
        raise SystemExit(f"DEX strings missing: {missing}")
    token = "CYBER-MASTER-2026"
    salt = "AJCCBC_SEC_VAULT_2026"
    line("[*]", "classes.dex: Stage2Activity.handleDeepLink()")
    line("   ", "scheme='cyberauth' host='stage2' path='/unlock'")
    line("   ", f"auth_token == {token!r}  action == 'decrypt'")

    line("[+]", f"assets/vault.enc: {len(vault)} bytes")
    iv, ct = vault[:16], vault[16:]
    line("   ", f"bytes  0..15  = {iv.hex()}  ASCII {iv.decode()!r}")
    line("   ", f"bytes 16..end = {len(ct)}-byte AES-CBC ciphertext")

    material = f"{token}:{salt}".encode("utf-8")
    key = hashlib.sha256(material).digest()[:16]
    line("[*]", f"unlockVault(): key = SHA-256(auth_token + ':' + {salt!r})[:16]")
    line("[+]", f"AES-128 key = {key.hex()}")
    line("[+]", f"IV          = {iv.hex()}")
    line("[*]", "decrypting AES-128-CBC / PKCS#5 ...")
    plain = pkcs5_unpad(aes128_cbc_decrypt(key, iv, ct))
    doc = json.loads(plain.decode("utf-8"))
    line("[+]", f"plaintext ({len(plain)} bytes) is JSON:")
    for row in json.dumps(doc, indent=2).splitlines():
        line("   ", row)

    flag = FLAG_RE.search(doc["telemetry"]["access_token"])
    if not flag:
        raise SystemExit("no AJCCBC{...} token in access_token")
    line("[+]", f"FLAG: {flag.group(0)}")
    line("#", "deep link -> token check -> SHA-256 key -> IV from asset -> AES-CBC -> JSON access_token")
    return 0


if __name__ == "__main__":
    sys.exit(main())
