#!/usr/bin/env python3
r"""Hyperion Aegis - ASEAN StarQuest CTF 2026 ([ASEAN] Reverse Engineering, 300 PTS).

hyperion_sentinel is an 18,672-byte x86-64 PIE ELF that takes one 32-character
activation key and stages a payload only when the key passes its checks:

  1. anti-debug: /proc/self/status "TracerPid:" must be 0 and ptrace(0,0,1,0)
     must not fail.
  2. JIT: 0x690 bytes at .rodata+0x4a0 are XOR-decoded with a rolling key
     (k0 = 0x5a, k' = 37*k + 13 + i), hashed with FNV-1a (final eax must be
     0xd57ff0d0), then mmap'd RW -> mprotect'd RX and called with the key.
  3. The JIT code is 8 blocks of mixed boolean-arithmetic (MBA) arithmetic on
     the 8 little-endian dwords of the key. Every block is linear over Z/2^32
     (identities like (a|b)+(a&b) = a+b and (a^b)+2*(a&b) = a+b) and compares
     the result with a constant. 8 equations, 8 unknowns, one solution.
  4. On success the binary prints the flag decrypted as:
        key32  = SHA-256(activation key)
        stream = ChaCha20 (RFC 7539) with key32, counter=1, nonce "HYP3R10N_AEG"
        plain  = .rodata[0x440:0x481] XOR stream
     and checks (plain[i] ^ 0x7f) == .rodata[0x300+i] (i.e. the "AJCCBC{" prefix).

The solver decodes the JIT blob, interprets its 583 instructions with a small
built-in decoder, extracts the 8 linear equations, solves them mod 2^32 by
Gaussian elimination (the matrix is invertible mod 2), verifies the key on the
interpreter and re-implements the SHA-256 + ChaCha20 payload decryption.
Pure standard library.
Usage: python3 scripts/solve_hyperionaegis.py [challenge/hyperion_aegis.zip]
"""
import hashlib
import os
import struct
import sys
import zipfile

DEFAULT_ZIP = os.path.join("challenge", "hyperion_aegis.zip")
MASK = 0xFFFFFFFF
JIT_OFF, JIT_LEN = 0x4A0, 0x690
FNV_FINAL = 0xD57FF0D0
CT_OFF, CT_LEN = 0x440, 65
NONCE_OFF = 0x420
CHECK_OFF = 0x300
REGS = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"]


# --------------------------------------------------------------------------- #
# challenge files
# --------------------------------------------------------------------------- #
def load_files(path):
    if os.path.isdir(path):
        with open(os.path.join(path, "hyperion_sentinel"), "rb") as fh:
            return fh.read()
    with zipfile.ZipFile(path) as z:
        name = next(n for n in z.namelist() if n.endswith("hyperion_sentinel"))
        return z.read(name)


def read_rodata(elf):
    if elf[:4] != b"\x7fELF" or elf[4] != 2:
        raise SystemExit("not a 64-bit ELF")
    shoff = struct.unpack_from("<Q", elf, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", elf, 0x3A)
    secs = []
    for i in range(shnum):
        name, typ, flags, addr, offset, size = struct.unpack_from("<IIQQQQ", elf, shoff + i * shentsize)
        secs.append((name, addr, offset, size))
    stroff = secs[shstrndx][2]
    for name, addr, offset, size in secs:
        if elf[stroff + name:elf.index(b"\0", stroff + name)] == b".rodata":
            return elf[offset:offset + size], addr
    raise SystemExit(".rodata not found")


def decode_jit(blob):
    """Rolling XOR: k0 = 0x5a, k' = 37*k + 13 + i (mod 2^32)."""
    out = bytearray()
    k = 0x5A
    for i, b in enumerate(blob):
        out.append(b ^ (k & 0xFF))
        k = (37 * k + 13 + i) & MASK
    return bytes(out)


def fnv_final(jit):
    """FNV-1a as compiled in main: eax = byte ^ h; h = eax * 0x1000193."""
    h = 0x811C9DC5
    eax = 0
    for b in jit:
        eax = (b ^ h) & MASK
        h = (eax * 0x1000193) & MASK
    return eax


# --------------------------------------------------------------------------- #
# tiny x86-64 decoder for the JIT's instruction subset
# --------------------------------------------------------------------------- #
def decode(jit):
    ops = []
    i, n = 0, len(jit)
    while i < n:
        b = jit[i]
        rex = 0
        if 0x40 <= b <= 0x4F:
            rex = b
            i += 1
            b = jit[i]
        rb = 8 if rex & 1 else 0
        rr = 8 if rex & 4 else 0
        if rex and b in (0x54, 0x55, 0x56, 0x57, 0x5C, 0x5D, 0x5E, 0x5F):   # push/pop r12-r15
            i += 1
            continue
        if b in (0x55, 0x53, 0x5B, 0x5D):                                    # push/pop rbp, rbx
            i += 1
            continue
        if b == 0xC3:                                                        # ret
            ops.append(("ret",))
            i += 1
            continue
        if b == 0x89 and rex & 8:                                            # mov r64, r64
            i += 2
            continue
        if b == 0x8B:                                                        # mov r32, [rdi+disp]
            modrm = jit[i + 1]
            i += 2
            if modrm & 0xC7 == 0x07:
                off = 0
            elif modrm & 0xC7 == 0x47:
                off = jit[i]
                i += 1
            elif modrm & 0xC7 == 0x87:
                off = struct.unpack_from("<i", jit, i)[0]
                i += 4
            else:
                raise SystemExit(f"unhandled 8b {modrm:#x}")
            ops.append(("movmem", ((modrm >> 3) & 7) + rr, off))
            continue
        if b in (0x89, 0x01, 0x09, 0x21, 0x31):                              # mov/add/or/and/xor r/m32, r32
            modrm = jit[i + 1]
            i += 2
            name = {0x89: "movrr", 0x01: "add", 0x09: "or", 0x21: "and", 0x31: "xor"}[b]
            ops.append((name, (modrm & 7) + rb, ((modrm >> 3) & 7) + rr))
            continue
        if b in (0x83, 0x81):                                                # group 1, imm8 / imm32
            modrm = jit[i + 1]
            i += 2
            if b == 0x83:
                imm = jit[i]
                i += 1
            else:
                imm = struct.unpack_from("<i", jit, i)[0]
                i += 4
            name = {0: "addi", 1: "ori", 4: "andi", 5: "subi", 6: "xori", 7: "cmpi"}[modrm >> 3 & 7]
            ops.append((name, (modrm & 7) + rb, imm & MASK))
            continue
        if b == 0x6B:                                                        # imul r32, r/m32, imm8
            modrm = jit[i + 1]
            imm = jit[i + 2]
            i += 3
            ops.append(("imul", ((modrm >> 3) & 7) + rr, (modrm & 7) + rb, imm & MASK))
            continue
        if b == 0xD1:                                                        # shift r/m32, 1
            modrm = jit[i + 1]
            i += 2
            name = {4: "shl1", 5: "shr1", 7: "sar1"}[modrm >> 3 & 7]
            ops.append((name, (modrm & 7) + rb))
            continue
        if b == 0xB8:                                                        # mov eax, imm32
            ops.append(("movimm", 0, struct.unpack_from("<I", jit, i + 1)[0]))
            i += 5
            continue
        if b == 0x0F and jit[i + 1] == 0x85:                                 # jne rel32
            ops.append(("jne",))
            i += 6
            continue
        if b == 0x75:                                                        # jne rel8
            ops.append(("jne",))
            i += 2
            continue
        raise SystemExit(f"unhandled opcode {b:#04x} at JIT+{i:#x}")
    return ops


def run_jit(ops, words):
    """Interpret the JIT on 8 u32 input words; return the 8 compared values."""
    regs = [0] * 16
    rows = []
    for op in ops:
        k = op[0]
        if k == "movmem":
            regs[op[1]] = words[op[2] // 4]
        elif k == "movrr":
            regs[op[1]] = regs[op[2]]
        elif k == "movimm":
            regs[op[1]] = op[2]
        elif k == "add":
            regs[op[1]] = (regs[op[1]] + regs[op[2]]) & MASK
        elif k == "sub":
            regs[op[1]] = (regs[op[1]] - regs[op[2]]) & MASK
        elif k == "or":
            regs[op[1]] |= regs[op[2]]
        elif k == "and":
            regs[op[1]] &= regs[op[2]]
        elif k == "xor":
            regs[op[1]] ^= regs[op[2]]
        elif k == "addi":
            regs[op[1]] = (regs[op[1]] + op[2]) & MASK
        elif k == "subi":
            regs[op[1]] = (regs[op[1]] - op[2]) & MASK
        elif k == "ori":
            regs[op[1]] |= op[2]
        elif k == "andi":
            regs[op[1]] &= op[2]
        elif k == "xori":
            regs[op[1]] ^= op[2]
        elif k == "imul":
            regs[op[1]] = (regs[op[2]] * op[3]) & MASK
        elif k == "shl1":
            regs[op[1]] = (regs[op[1]] << 1) & MASK
        elif k == "shr1":
            regs[op[1]] >>= 1
        elif k == "cmpi":
            rows.append(regs[op[1]])
        elif k == "jne":
            pass
        elif k == "ret":
            break
    return rows


# --------------------------------------------------------------------------- #
# ChaCha20 (RFC 7539) block function
# --------------------------------------------------------------------------- #
def _rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK
    s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK
    s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK
    s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK
    s[b] = _rotl(s[b] ^ s[c], 7)


def chacha_block(key32, counter, nonce12):
    st = (list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key32))
          + [counter & MASK] + list(struct.unpack("<3I", nonce12)))
    w = st[:]
    for _ in range(10):
        _qr(w, 0, 4, 8, 12); _qr(w, 1, 5, 9, 13); _qr(w, 2, 6, 10, 14); _qr(w, 3, 7, 11, 15)
        _qr(w, 0, 5, 10, 15); _qr(w, 1, 6, 11, 12); _qr(w, 2, 7, 8, 13); _qr(w, 3, 4, 9, 14)
    return struct.pack("<16I", *[(w[i] + st[i]) & MASK for i in range(16)])


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_ZIP
    print(f"[*] reading {path}")
    elf = load_files(path)
    print(f"[*] hyperion_sentinel: {len(elf)} bytes, x86-64 PIE ELF (entry 0x{struct.unpack_from('<Q', elf, 0x18)[0]:x})")
    print("[*] checks: TracerPid == 0 in /proc/self/status, ptrace(PTRACE_TRACEME) == 0,")
    print("    FNV-1a over the JIT buffer, 8 MBA constraint equations")
    rodata, _ = read_rodata(elf)

    jit = decode_jit(rodata[JIT_OFF:JIT_OFF + JIT_LEN])
    print(f"[*] JIT blob: {JIT_LEN:#x} bytes at .rodata+{JIT_OFF:#x}, rolling XOR k0=0x5a, k'=37*k+13+i")
    fnv = fnv_final(jit)
    print(f"[+] FNV-1a over the decoded buffer: {fnv:#010x} (binary expects {FNV_FINAL:#010x}) -> "
          f"{'OK' if fnv == FNV_FINAL else 'MISMATCH'}")
    if fnv != FNV_FINAL:
        raise SystemExit("JIT checksum mismatch")

    ops = decode(jit)
    targets = [op[2] for op in ops if op[0] == "cmpi"]
    print(f"[*] JIT code: {len(ops)} instructions, {len(targets)} constraint blocks on the 8 key dwords")

    base = run_jit(ops, [0] * 8)
    cols = []
    for j in range(8):
        w = [0] * 8
        w[j] = 1
        v = run_jit(ops, w)
        cols.append([(v[i] - base[i]) & MASK for i in range(8)])
    A = [[cols[j][i] for j in range(8)] for i in range(8)]
    print("[*] decoded MBA constraints (linear over Z/2^32, coefficients after simplification):")
    for i in range(8):
        terms = " + ".join(f"{A[i][j]}w{j}" for j in range(8) if A[i][j])
        print(f"    eq{i}: {terms} = {targets[i]:#010x}")

    m = [A[i][:] + [(targets[i] - base[i]) & MASK] for i in range(8)]
    for i in range(8):
        p = next((r for r in range(i, 8) if m[r][i] & 1), None)
        if p is None:
            raise SystemExit("matrix is singular mod 2")
        m[i], m[p] = m[p], m[i]
        inv = pow(m[i][i], -1, 1 << 32)
        m[i] = [(x * inv) & MASK for x in m[i]]
        for r in range(8):
            if r != i and m[r][i]:
                f = m[r][i]
                m[r] = [(a - f * b) & MASK for a, b in zip(m[r], m[i])]
    words = [m[i][8] for i in range(8)]
    key = struct.pack("<8I", *words)
    print("[*] Gaussian elimination mod 2^32 (matrix is invertible mod 2):")
    print("[+] key words:", " ".join(f"{w:08x}" for w in words))
    print(f"[+] activation key: {key.decode('ascii', 'replace')}")

    check = run_jit(ops, words)
    sat = sum(1 for a, b in zip(check, targets) if a == b)
    print(f"[*] re-evaluating the 8 MBA blocks on the key: {sat}/8 satisfied")
    if sat != 8:
        raise SystemExit("key does not satisfy the JIT constraints")

    # payload: SHA-256(key) -> ChaCha20(counter=1, nonce="HYP3R10N_AEG") XOR .rodata+0x440
    digest = hashlib.sha256(key).digest()
    nonce = rodata[NONCE_OFF:NONCE_OFF + 12]
    ct = rodata[CT_OFF:CT_OFF + CT_LEN]
    ks = chacha_block(digest, 1, nonce) + chacha_block(digest, 2, nonce)
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    print(f"[*] SHA-256(key) = {digest.hex()}")
    print(f"[*] ChaCha20 key=digest, counter=1, nonce={nonce!r} -> {CT_LEN} bytes XOR .rodata+{CT_OFF:#x}")
    prefix = rodata[CHECK_OFF:CHECK_OFF + 7]
    ok = all((pt[i] ^ 0x7F) == prefix[i] for i in range(7))
    print(f"[+] payload integrity check (pt[i]^0x7f == .rodata+{CHECK_OFF:#x}): {'OK' if ok else 'FAIL'}")
    flag = pt.split(b"\0", 1)[0].decode("utf-8", "replace")
    print(f"[+] plaintext: {flag}")
    print(f"[+] FLAG: {flag}")


if __name__ == "__main__":
    main()
