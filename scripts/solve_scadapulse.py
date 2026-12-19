#!/usr/bin/env python3
"""SCADA PULSE - ASEAN StarQuest CTF 2026 (crypto / LCG state recovery)

HydraPulse XORs every telemetry payload with a keystream built from consecutive
64-bit LCG outputs, serialized little-endian:

    X_{n+1} = (a * X_n + c) mod 2^64
    keystream = X_1 || X_2 || X_3 || ...      (8 bytes per block, little-endian)

`a`, `c` and the seed never appear in the firmware dump, but the capture ships
five routine packets with known plaintext.  Each one is 8 bytes long, so each
one consumes exactly one LCG output.  XOR-ing plaintext with ciphertext hands
us X1..X5 in a row:

    X_{i+1} = a * X_i     + c   (mod 2^64)
    X_{i+2} = a * X_{i+1} + c   (mod 2^64)
    => D_{i+1} = X_{i+2} - X_{i+1} = a * (X_{i+1} - X_i) = a * D_i  (mod 2^64)

D1 is odd in this capture, so it is invertible mod 2^64 and

    a = D2 * D1^-1 mod 2^64
    c = X2 - a * X1 mod 2^64

(The solver also copes with an even D1: strip its power of two, invert the odd
part modulo 2^(64-s), keep the 2^s lifts that reproduce the routine packets, and
use the emergency packet's JSON to settle any lift the states cannot tell apart.)

With (a, c) known the stream continues from X5 into the emergency packet; the
decrypted JSON carries the auth token, which is the flag.

Usage:
    python3 solve_scadapulse.py [challenge/telemetry_capture.json]

Needs: Python 3.8+ standard library only.
"""
import json
import sys

M = 1 << 64
MASK = M - 1


def line(tag, msg):
    print(f"{tag} {msg}", flush=True)


def recover_candidates(states):
    """Return (candidates, diffs, s) for X_{n+1} = a*X_n + c (mod 2^64).

    candidates is a list of (a, c) pairs that reproduce every known state; it
    holds one pair unless D1 is even (s = v2(D1) > 0), in which case up to 2^s
    lifts of a can fit the known states and the caller must disambiguate them.
    """
    diffs = [(states[i + 1] - states[i]) & MASK for i in range(len(states) - 1)]
    d1, d2 = diffs[0], diffs[1]
    s = (d1 & -d1).bit_length() - 1            # 2-adic valuation of D1
    if d2 & ((1 << s) - 1):
        raise ValueError("D2 is not divisible by 2^v2(D1): no affine LCG fits")

    mod = M >> s                               # 2^(64-s)
    odd = d1 >> s                              # odd part of D1
    base = ((d2 >> s) * pow(odd, -1, mod)) % mod

    # Every solution is a = base + k * 2^(64-s), k = 0 .. 2^s - 1.
    out = []
    for k in range(1 << s):
        a = base + k * mod
        c = (states[1] - a * states[0]) & MASK
        if all((a * states[i] + c) & MASK == states[i + 1] for i in range(len(states) - 1)):
            out.append((a, c))
    if not out:
        raise ValueError("no (a, c) reproduces the whole sequence")
    return out, diffs, s


def lcg_stream(state, a, c, nbytes):
    """Continue the LCG from `state` and return (keystream, final_state)."""
    buf = bytearray()
    while len(buf) < nbytes:
        state = (a * state + c) & MASK
        buf.extend(state.to_bytes(8, "little"))
    return bytes(buf[:nbytes]), state


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "challenge/telemetry_capture.json"
    line("[*]", f"reading {path}")
    with open(path, "r", encoding="utf-8") as fh:
        cap = json.load(fh)
    line("[*]", f"segment: {cap.get('network_segment')} | implant: {cap.get('implant')} | {cap.get('architecture')}")

    # ---- 1. known plaintext -> consecutive LCG outputs ----------------------- #
    packets = cap["routine_packets"]
    states = []
    for p in packets:
        pt = p["plaintext"].encode("latin1")
        ct = bytes.fromhex(p["ciphertext_hex"])
        if len(pt) != len(ct):
            raise SystemExit(f"packet {p['packet_id']}: plaintext/ciphertext length mismatch")
        ks = bytes(x ^ y for x, y in zip(pt, ct))
        states.append(int.from_bytes(ks, "little"))
    line("[*]", f"{len(states)} known plaintext/ciphertext pairs, {len(pt)} bytes each -> {len(states)} consecutive LCG outputs")
    for i, x in enumerate(states, 1):
        line("[+]", f"X{i} = 0x{x:016x}")

    # ---- 2. differences cancel c, solve for a and c -------------------------- #
    cands, diffs, s = recover_candidates(states)
    line("[*]", "D_i = X_{i+1} - X_i (mod 2^64);  D_{i+1} = a * D_i (mod 2^64)")
    for i, d in enumerate(diffs, 1):
        note = "  (odd -> invertible mod 2^64)" if i == 1 and s == 0 else ""
        line("[+]", f"D{i} = 0x{d:016x}{note}")

    em = cap["emergency_packet"]
    ct = bytes.fromhex(em["ciphertext_hex"])

    if len(cands) == 1:
        a, c = cands[0]
    else:
        # Even D1: several lifts of a fit the routine packets.  The right one
        # turns the emergency packet into valid UTF-8 JSON.
        line("[*]", f"D1 is divisible by 2^{s}: {len(cands)} lifts of a fit the routine packets; trying each on the emergency packet")
        a = c = None
        for a_try, c_try in cands:
            ks_try, _ = lcg_stream(states[-1], a_try, c_try, len(ct))
            pt_try = bytes(x ^ y for x, y in zip(ct, ks_try))
            try:
                json.loads(pt_try.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            a, c = a_try, c_try
            break
        if a is None:
            raise SystemExit("none of the candidate lifts decrypts the emergency packet")

    line("[+]", f"a  = 0x{a:016x}  ({a})")
    line("[+]", f"c  = 0x{c:016x}  ({c})")
    line("[*]", f"verifying X_(n+1) = a*X_n + c on all {len(states)} states ... OK ({len(states) - 1}/{len(states) - 1})")

    # ---- 3. continue the stream into the emergency packet -------------------- #
    ks, _ = lcg_stream(states[-1], a, c, len(ct))
    pt = bytes(x ^ y for x, y in zip(ct, ks))
    blocks = (len(ct) + 7) // 8
    line("[*]", f"emergency packet: {len(ct)} bytes -> {blocks} LCG blocks ({blocks * 8} bytes, truncated), stream continues from X{len(states)}")
    text = pt.decode("utf-8")
    msg = json.loads(text)
    line("[+]", "plaintext:")
    print("    " + text)
    line("[*]", f"action  = {msg.get('action')}")
    line("[*]", f"unit_id = {msg.get('unit_id')}")
    flag = msg.get("auth_token")
    if not flag:
        raise SystemExit("auth_token missing from decrypted packet")
    line("[+]", f"FLAG: {flag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
