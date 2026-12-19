#!/usr/bin/env python3
r"""Spectre Core - ASEAN StarQuest CTF 2026 ([ASEAN] Reverse Engineering, 200 PTS).

spectre_runner is a 14,584-byte x86-64 PIE ELF: a tiny VM ("SpectreVM v2.4")
that loads firmware.spc, validates its header and executes its instructions.

firmware.spc (4,528 bytes):
  header  : "SPC\x01" | u16 version=1 | u16 count=564 | u32 entry=0 | u32 0
  code    : count x 8 bytes  ->  opcode u8, regA u8, regB u8, regC u8, imm32
  state   : 8 x u32 registers + 1 equality flag + PC
  opcodes : 07 halt, 13 nop, 2e mul, 37 movimm, 4b xor, 5a mov, 6d rol, 7e add,
            81 ror, 92 sub, a4 jmp, b9 jnz, cc jz, d8 cmp, e5 getc, f2 putc

The firmware prints "[?] Enter activation token: ", reads 8 raw bytes and packs
them as two little-endian u32 words (r0, r1). It then runs 8 Feistel rounds

    r0, r1  =  r1,  ((r1 ^ K_i) * 0x9e3779b9) ^ rol(r1, 13) ^ r0

and accepts only if the result is r0 = 0xbd387d27, r1 = 0xd6b6d3c9. Each round
is invertible, so the solver runs the rounds backwards and gets the unique
8-byte token: b"SP3CTR3!". With that token the VM decrypts its payload:

    r3 = 0x5a5a5a5a ^ r0 ^ r1
    repeat 16x: r3 = ((r3 ^ C_i) * 0x9e3779b9) ^ rol(r3, 13); emit LE32(r3 ^ D_i)

The solver decodes the firmware, inverts the rounds, then emulates the VM to
print the real output, including the flag. Pure standard library.
Usage: python3 scripts/solve_spectrecore.py [challenge/spectre_core.zip]
"""
import os
import struct
import sys
import zipfile

DEFAULT_ZIP = os.path.join("challenge", "spectre_core.zip")
M = 0x9E3779B9
MASK = 0xFFFFFFFF

# round keys K1..K8 and payload constants, straight from the firmware immediates
K = [v & MASK for v in (0x1337C0DE, 0x5F3759DF, -0x21524111, -0x35014542,
                        -0x74520FF3, -0x1120532, 0x0D15EA5E, -0x45520FF3)]
C = [v & MASK for v in (0x1337C0DE, 0x5F3759DF, -0x21524111, -0x35014542,
                        -0x74520FF3, -0x1120532, 0x0D15EA5E, -0x45520FF3)] * 2
D = [v & MASK for v in (-0x3AD9331F, 0x5D60DA49, 0x513BC177, -0x2A8D698,
                         0x525B0793, -0x73BCE35C, 0x46D3C4D4, 0x4F53037F,
                         0x30C1E21E, -0x37D26BB1, 0x5DA74716, 0x12435F72,
                         -0x513B60BA, 0x4491B30B, -0x618ED674, -0x68434EC)]
TARGET_R0 = (-0x42C782D9) & MASK
TARGET_R1 = (-0x29492C37) & MASK

OPS = {0x07: "halt", 0x13: "nop", 0x2E: "mul", 0x37: "movimm", 0x4B: "xor",
       0x5A: "mov", 0x6D: "rol", 0x7E: "add", 0x81: "ror", 0x92: "sub",
       0xA4: "jmp", 0xB9: "jnz", 0xCC: "jz", 0xD8: "cmp", 0xE5: "getc", 0xF2: "putc"}


def F(x, k):
    return ((((x ^ k) * M) & MASK) ^ (((x << 13) | (x >> 19)) & MASK)) & MASK


def load_files(path):
    if os.path.isdir(path):
        with open(os.path.join(path, "spectre_runner"), "rb") as fh:
            runner = fh.read()
        with open(os.path.join(path, "firmware.spc"), "rb") as fh:
            fw = fh.read()
        return runner, fw
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        runner = z.read(next(n for n in names if n.endswith("spectre_runner")))
        fw = z.read(next(n for n in names if n.endswith("firmware.spc")))
        return runner, fw


def parse_firmware(fw):
    magic, ver, count, entry, _ = struct.unpack_from("<IHHII", fw, 0)
    if magic != 0x1435053:
        raise SystemExit(f"bad firmware magic {magic:#x}")
    insns = [struct.unpack_from("<BBBBi", fw, 16 + i * 8) for i in range(count)]
    return ver, count, entry, insns


def run_vm(insns, entry, stdin):
    reg = [0] * 8
    flag = 0
    pc = entry
    ipos = 0
    out = bytearray()
    while 0 <= pc < len(insns):
        op, a, b, c, imm = insns[pc]
        nxt = pc + 1
        if op == 0x07:
            break
        elif op == 0x13:
            pass
        elif op == 0x37:
            if a <= 7:
                reg[a] = imm & MASK
        elif op == 0x5A:
            if a <= 7 and b <= 7:
                reg[a] = reg[b]
        elif op == 0x7E:
            if a <= 7:
                reg[a] = (reg[a] + (reg[b] if b <= 7 else imm & MASK)) & MASK
        elif op == 0x92:
            if a <= 7:
                reg[a] = (reg[a] - (reg[b] if b <= 7 else imm & MASK)) & MASK
        elif op == 0x2E:
            if a <= 7:
                reg[a] = (reg[a] * (reg[b] if b <= 7 else imm & MASK)) & MASK
        elif op == 0x4B:
            if a <= 7:
                reg[a] ^= (reg[b] if b <= 7 else imm & MASK)
        elif op == 0x6D:
            if a <= 7:
                n = (c & 31) if c else (imm & 31)
                reg[a] = ((reg[a] << n) | (reg[a] >> ((32 - n) % 32))) & MASK
        elif op == 0x81:
            if a <= 7:
                n = (c & 31) if c else (imm & 31)
                reg[a] = ((reg[a] >> n) | (reg[a] << ((32 - n) % 32))) & MASK
        elif op == 0xD8:
            if a <= 7:
                flag = 1 if reg[a] == (reg[b] if b <= 7 else imm & MASK) else 0
        elif op == 0xA4:
            nxt = imm
        elif op == 0xB9:
            if flag != 0:
                nxt = imm
        elif op == 0xCC:
            if flag == 0:
                nxt = imm
        elif op == 0xE5:
            if a <= 7:
                if ipos < len(stdin):
                    reg[a] = stdin[ipos]
                    ipos += 1
                else:
                    reg[a] = MASK
        elif op == 0xF2:
            out.append((reg[a] & 0xFF) if a <= 7 else (imm & 0xFF))
        else:
            raise SystemExit(f"unknown opcode {op:#04x} at IP {pc}")
        pc = nxt
    return bytes(out), reg


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_ZIP
    print(f"[*] reading {path}")
    runner, fw = load_files(path)
    print(f"[*] spectre_runner: {len(runner)} bytes, x86-64 PIE ELF (SpectreVM Execution Engine v2.4)")
    ver, count, entry, insns = parse_firmware(fw)
    print(f"[*] firmware.spc: {len(fw)} bytes = 16-byte header + {count} x 8-byte instructions")
    print(f"    magic SPC\\x01, version {ver}, entry IP {entry}")
    print("[*] instruction: opcode u8 | regA u8 | regB u8 | regC u8 | imm32")
    op_list = [f"{k:#04x} {v}" for k, v in sorted(OPS.items())]
    print("[*] opcodes:", ", ".join(op_list[:5]) + ",")
    print("   ", ", ".join(op_list[5:10]) + ",")
    print("   ", ", ".join(op_list[10:]))

    # prompt string is emitted one putc at a time by the first instructions
    prompt = "".join(chr(i[4] & 0xFF) for i in insns[:28] if i[0] == 0xF2)
    print(f"[*] firmware prints {prompt!r}")
    print("    then 8 x getc -> r0 = LE32(b0..b3), r1 = LE32(b4..b7)")
    print("[*] 8 Feistel rounds:  r0, r1 = r1, ((r1 ^ K) * 0x9e3779b9) ^ rol(r1, 13) ^ r0")
    print("    K =", " ".join(f"{k:08x}" for k in K))
    print(f"[*] accept check after round 8: r0 = {TARGET_R0:#010x}, r1 = {TARGET_R1:#010x}")

    r0, r1 = TARGET_R0, TARGET_R1
    for k in reversed(K):
        r0, r1 = r1 ^ F(r0, k), r0
    token = struct.pack("<II", r0, r1)
    print(f"[*] inverting the rounds: old_r1 = new_r0, old_r0 = new_r1 ^ F(new_r0, K)")
    print(f"[+] input words: r0 = {r0:#010x}, r1 = {r1:#010x}")
    print(f"[+] activation token: {token.decode('ascii', 'replace')}  ({token.hex()})")

    # forward check
    a, b = r0, r1
    for k in K:
        a, b = b, a ^ F(b, k)
    assert (a, b) == (TARGET_R0, TARGET_R1)

    out, reg = run_vm(insns, entry, token)
    text = out.decode("utf-8", "replace")
    print("[*] emulating the 564-instruction firmware with that token:")
    for ln in text.splitlines():
        print("    " + ln)
    flag = next((w for w in text.replace("[+] Flag:", " ").split() if w.startswith("AJCCBC{")), None)
    if flag is None:
        raise SystemExit("flag not found in VM output")
    print(f"[+] FLAG: {flag}")


if __name__ == "__main__":
    main()
