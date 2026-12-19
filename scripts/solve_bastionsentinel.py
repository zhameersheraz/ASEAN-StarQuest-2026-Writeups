#!/usr/bin/env python3
r"""Bastion Sentinel - ASEAN StarQuest CTF 2026 ([ASEAN] Reverse Engineering, 100 PTS).

bastion_agent is an 18,632-byte x86-64 PIE ELF that validates one argument:
  * anti-debug: reads /proc/self/status, parses "TracerPid:" and bails out when
    it is non-zero; also calls ptrace(PTRACE_TRACEME, 0, 1, 0) and folds the
    result into the initial DFA state (0 when untraced);
  * DFA: .rodata+0x260 holds 8 states x 256 byte transitions (0xff = reject).
    The argument must be exactly 19 characters and end in state 7. The triage
    note gives the shape AUTH-XXXX-XXXX-XXXX.
  * payload: SHA-256(key)[:16] is an AES-128 key; the 62-byte ciphertext at
    .rodata+0x220 is XORed with AES-ECB(counter) blocks, counter starting at
    int("SENTINEL_IV_2026", 16) big-endian and incremented by one per block.
    The plaintext is the operational payload (the flag).

The DFA accepts 11,056,521 strings of length 19. The solver enumerates all of
them (DP-pruned DFS, multiprocessing), derives the AES key from SHA-256, keeps
candidates whose first decrypted block is printable text and fully decrypts
the rest. One key survives: AUTH-7731-9842-8819.

Standard library only (pure-Python AES-128); if pycryptodome is installed it is
used to accelerate the 11M block encryptions (~8x faster on 8 cores).
Usage: python3 scripts/solve_bastionsentinel.py [challenge/bastion_sentinel.zip]
"""
import hashlib
import multiprocessing as mp
import os
import struct
import sys
import time
import zipfile

DEFAULT_ZIP = os.path.join("challenge", "bastion_sentinel.zip")

N = 19
IV = b"SENTINEL_IV_2026"
IV_INT = int.from_bytes(IV, "big")
CT_OFF = 0x220          # ciphertext inside .rodata
DFA_OFF = 0x260         # 8 x 256 transition table inside .rodata
CT_LEN = 62
ACCEPT = 7

try:                                        # optional C-speed AES
    from Crypto.Cipher import AES as _CryptoAES
except Exception:                           # pragma: no cover
    _CryptoAES = None


# --------------------------------------------------------------------------- #
# pure-Python AES-128 (encrypt one 16-byte block)
# --------------------------------------------------------------------------- #
_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


_M2 = tuple(_xtime(x) for x in range(256))
_M3 = tuple(_xtime(x) ^ x for x in range(256))


def aes_expand_key(key):
    """AES-128 key schedule -> 11 round keys of 16 bytes each."""
    w = list(key)
    for i in range(4, 44):
        t = w[(i - 1) * 4:i * 4]
        if i % 4 == 0:
            t = [_SBOX[t[1]] ^ _RCON[i // 4], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
        w += [w[(i - 4) * 4 + j] ^ t[j] for j in range(4)]
    return [w[r * 16:(r + 1) * 16] for r in range(11)]


def aes_encrypt_block(rk, block):
    """Encrypt one 16-byte block with the round keys from aes_expand_key()."""
    s = [block[i] ^ rk[0][i] for i in range(16)]
    sb = _SBOX
    m2, m3 = _M2, _M3
    for r in range(1, 10):
        k = rk[r]
        # SubBytes + ShiftRows (column-major state)
        t = [
            sb[s[0]], sb[s[5]], sb[s[10]], sb[s[15]],
            sb[s[4]], sb[s[9]], sb[s[14]], sb[s[3]],
            sb[s[8]], sb[s[13]], sb[s[2]], sb[s[7]],
            sb[s[12]], sb[s[1]], sb[s[6]], sb[s[11]],
        ]
        # MixColumns + AddRoundKey
        s = [0] * 16
        for c in range(4):
            a0, a1, a2, a3 = t[c * 4:c * 4 + 4]
            s[c * 4] = m2[a0] ^ m3[a1] ^ a2 ^ a3 ^ k[c * 4]
            s[c * 4 + 1] = a0 ^ m2[a1] ^ m3[a2] ^ a3 ^ k[c * 4 + 1]
            s[c * 4 + 2] = a0 ^ a1 ^ m2[a2] ^ m3[a3] ^ k[c * 4 + 2]
            s[c * 4 + 3] = m3[a0] ^ a1 ^ a2 ^ m2[a3] ^ k[c * 4 + 3]
    k = rk[10]
    return bytes((
        sb[s[0]] ^ k[0], sb[s[5]] ^ k[1], sb[s[10]] ^ k[2], sb[s[15]] ^ k[3],
        sb[s[4]] ^ k[4], sb[s[9]] ^ k[5], sb[s[14]] ^ k[6], sb[s[3]] ^ k[7],
        sb[s[8]] ^ k[8], sb[s[13]] ^ k[9], sb[s[2]] ^ k[10], sb[s[7]] ^ k[11],
        sb[s[12]] ^ k[12], sb[s[1]] ^ k[13], sb[s[6]] ^ k[14], sb[s[11]] ^ k[15],
    ))


# --------------------------------------------------------------------------- #
# challenge files
# --------------------------------------------------------------------------- #
def load_files(path):
    if os.path.isdir(path):
        with open(os.path.join(path, "bastion_agent"), "rb") as fh:
            elf = fh.read()
        with open(os.path.join(path, "incident_triage.txt"), encoding="utf-8", errors="replace") as fh:
            note = fh.read()
        return elf, note
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        elf_name = next(n for n in names if n.endswith("bastion_agent"))
        note_name = next(n for n in names if n.endswith("incident_triage.txt"))
        return z.read(elf_name), z.read(note_name).decode("utf-8", "replace")


def read_rodata(elf):
    """Return .rodata bytes + virtual address using only struct (ELF64 LE)."""
    if elf[:4] != b"\x7fELF" or elf[4] != 2:
        raise SystemExit("not a 64-bit ELF")
    shoff = struct.unpack_from("<Q", elf, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", elf, 0x3A)
    secs = []
    for i in range(shnum):
        off = shoff + i * shentsize
        name, typ, flags, addr, offset, size = struct.unpack_from("<IIQQQQ", elf, off)
        secs.append((name, addr, offset, size))
    stroff = secs[shstrndx][2]
    for name, addr, offset, size in secs:
        end = elf.index(b"\0", stroff + name)
        if elf[stroff + name:end] == b".rodata":
            return elf[offset:offset + size], addr
    raise SystemExit(".rodata not found")


# --------------------------------------------------------------------------- #
# DFA enumeration (module-level so multiprocessing can pickle it)
# --------------------------------------------------------------------------- #
TRANS = None
WAYS = None
CT = None
PRINTABLE = frozenset(list(range(0x20, 0x7F)) + [9, 10, 13])


def _init_worker(trans, ways, ct):
    global TRANS, WAYS, CT
    TRANS, WAYS, CT = trans, ways, ct


def _worker(task):
    prefix, state, rem = task
    trans, ways = TRANS, WAYS
    ct, ct0 = CT, CT[:16]
    iv = IV
    iv_int = IV_INT
    pr = PRINTABLE
    sha = hashlib.sha256
    crypto = _CryptoAES
    n = 0
    hits = []
    stack = [(prefix, state, rem)]
    while stack:
        pref, s, r = stack.pop()
        if r == 0:
            if s != ACCEPT:
                continue
            n += 1
            h = sha(pref).digest()
            if crypto is not None:
                ecb = crypto.new(h[:16], crypto.MODE_ECB)
                ks0 = ecb.encrypt(iv)
                if any((ct0[i] ^ ks0[i]) not in pr for i in range(16)):
                    continue
                out = bytearray()
                for blk in range(4):
                    ks = ecb.encrypt((iv_int + blk).to_bytes(16, "big"))
                    chunk = ct[blk * 16:blk * 16 + 16]
                    out += bytes(a ^ b for a, b in zip(chunk, ks))
            else:
                rk = aes_expand_key(h[:16])
                ks0 = aes_encrypt_block(rk, iv)
                if any((ct0[i] ^ ks0[i]) not in pr for i in range(16)):
                    continue
                out = bytearray()
                for blk in range(4):
                    ks = aes_encrypt_block(rk, (iv_int + blk).to_bytes(16, "big"))
                    chunk = ct[blk * 16:blk * 16 + 16]
                    out += bytes(a ^ b for a, b in zip(chunk, ks))
            hits.append((pref.decode("ascii", "replace"), bytes(out)))
            continue
        for c, v in trans[s]:
            if ways[v][r - 1]:
                stack.append((pref + bytes((c,)), v, r - 1))
    return n, hits


def build_tasks(trans, ways, depth=5):
    tasks = []

    def dfs(pref, s, r):
        if r == 0 or r == N - depth:
            tasks.append((pref, s, r))
            return
        for c, v in trans[s]:
            if ways[v][r - 1]:
                dfs(pref + bytes((c,)), v, r - 1)

    dfs(b"", 0, N)
    return tasks


def main():
    global TRANS, WAYS, CT
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_ZIP
    print(f"[*] reading {path}")
    elf, note = load_files(path)
    print(f"[*] bastion_agent: {len(elf)} bytes, x86-64 PIE ELF (entry 0x{struct.unpack_from('<Q', elf, 0x18)[0]:x})")
    m = next((ln.strip() for ln in note.splitlines() if "Key Format" in ln), "")
    if m:
        print(f"[*] triage: {m.split(':', 1)[1].strip()} - 19 chars, prefix AUTH-, digits only")

    rodata, ro_base = read_rodata(elf)
    table = rodata[DFA_OFF:DFA_OFF + 8 * 256]
    CT = rodata[CT_OFF:CT_OFF + CT_LEN]
    TRANS = {s: [(c, table[s * 256 + c]) for c in range(256) if table[s * 256 + c] != 0xFF]
             for s in range(8)}
    print(f"[*] DFA: 8 states x 256 transitions at .rodata+0x{DFA_OFF:x} (0xff = reject)")
    for s in range(8):
        tr = ", ".join(f"'{chr(c)}'->{v}" for c, v in TRANS[s])
        print(f"    state {s}: {tr or '(none)'}")
    print(f"[*] ciphertext: {CT_LEN} bytes at .rodata+0x{CT_OFF:x}")
    print(f"    CTR counter starts at int({IV!r}, 16), big-endian, +1 per block")

    ways = [[0] * (N + 1) for _ in range(8)]
    ways[ACCEPT][0] = 1
    for rem in range(1, N + 1):
        for s in range(8):
            ways[s][rem] = sum(ways[v][rem - 1] for _, v in TRANS[s])
    total = ways[0][N]
    WAYS = ways
    print(f"[*] accepted language: {total:,} keys of length {N} (DP over the DFA)")

    tasks = build_tasks(TRANS, ways)
    workers = min(8, mp.cpu_count() or 1)
    aes = "pycryptodome" if _CryptoAES is not None else "pure-python AES"
    print(f"[*] enumerating with {workers} workers ({aes})")
    print("    per key: SHA-256(key)[:16] -> AES-128; block 0 must decrypt to printable text")
    t0 = time.time()
    seen = 0
    hits = []
    ctx = mp.get_context("fork") if hasattr(os, "fork") else mp
    with ctx.Pool(workers, initializer=_init_worker, initargs=(TRANS, WAYS, CT)) as pool:
        for done, (n, h) in enumerate(pool.imap_unordered(_worker, tasks, chunksize=1), 1):
            seen += n
            hits += h
    dt = time.time() - t0
    hits.sort()
    print(f"[+] enumerated {seen:,} accepted keys in {dt:.1f}s; {len(hits)} candidates have a printable block 0")
    flag = flag_key = None
    for key, pt in hits:
        txt = pt.decode("utf-8", "replace")
        if txt.startswith("AJCCBC{") and txt.endswith("}"):
            flag, flag_key = txt, key
            print(f"[+]   {key} -> flag payload:")
            print(f"      {txt}")
        else:
            print(f"[+]   {key} -> {pt[:14]!r}... (binary, not a payload)")
    if flag is None:
        raise SystemExit("no flag found")
    print(f"[+] activation key: {flag_key}")
    print(f"[+] FLAG: {flag}")


if __name__ == "__main__":
    main()
