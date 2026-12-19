#!/usr/bin/env python3
"""TICKET SENTINEL - ASEAN StarQuest CTF 2026 (crypto / AES-GCM nonce reuse)

dispatch_service.py verifies admin tickets with AES-128-GCM and then gates the
vault behind a commitment:

    sha256(ciphertext || tag) == VERIFICATION_DIGEST

So the job is to rebuild the exact ticket the service expects for

    {"action":"vault_export","scope":"master_credentials","admin":1}

intercepted_tickets.json ships two tickets encrypted under the same 12-byte
nonce with known plaintexts.  Same nonce -> same AES-CTR keystream, so the
target ciphertext is simply

    ct = target_plaintext XOR keystream[:len(target)]

For the tag, GCM computes T = S XOR GHASH_H(C), with S = E_K(J0) and
H = E_K(0^128).  Two messages under one nonce cancel S:

    T1 XOR T2 = GHASH_H(C1) XOR GHASH_H(C2)

Each ticket is 65 bytes -> five padded ciphertext blocks + one length block, so
the right-hand side is a degree-6 polynomial in H over GF(2^128).  We find its
roots (gcd with x^(2^128) - x, then Cantor-Zassenhaus trace splitting), recover
S = T1 XOR GHASH_H(C1) for each root, forge the target tag S XOR GHASH_H(ct),
and keep the candidate whose sha256(ct || tag) equals VERIFICATION_DIGEST.
Finally the ticket is handed to the real dispatch_service.verify_ticket().

Usage:
    python3 solve_ticketsentinel.py [challenge/intercepted_tickets.json]

Needs: Python 3.8+ standard library plus the two challenge modules in
challenge/ (gf2p128.py, dispatch_service.py).  No third-party packages.
"""
import hashlib
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHALLENGE = os.path.join(ROOT, "challenge")
sys.path.insert(0, CHALLENGE)

from gf2p128 import ONE_INT, gf_inv, gf_mult  # noqa: E402
import dispatch_service  # noqa: E402


def line(tag, msg):
    print(f"{tag} {msg}", flush=True)


def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


# --------------------------------------------------------------------------- #
# polynomial arithmetic over GF(2^128)  (coefficients: ints, low -> high)
# --------------------------------------------------------------------------- #
def p_norm(p):
    while p and p[-1] == 0:
        p.pop()
    return p


def p_add(a, b):
    n = max(len(a), len(b))
    return p_norm([(a[i] if i < len(a) else 0) ^ (b[i] if i < len(b) else 0) for i in range(n)])


def p_mul(a, b):
    if not a or not b:
        return []
    res = [0] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        if ai:
            for j, bj in enumerate(b):
                if bj:
                    res[i + j] ^= gf_mult(ai, bj)
    return p_norm(res)


def p_divmod(a, b):
    a = a[:]
    db = len(b) - 1
    inv_lc = gf_inv(b[-1])
    q = [0] * max(0, len(a) - len(b) + 1)
    while len(a) >= len(b):
        coef = gf_mult(a[-1], inv_lc)
        shift = len(a) - 1 - db
        q[shift] = coef
        for i in range(len(b)):
            a[shift + i] ^= gf_mult(coef, b[i])
        p_norm(a)
    return p_norm(q), a


def p_mod(a, b):
    return p_divmod(a, b)[1]


def p_gcd(a, b):
    a, b = a[:], b[:]
    while b:
        a, b = b, p_mod(a, b)
    if a:
        inv = gf_inv(a[-1])
        a = [gf_mult(c, inv) for c in a]
    return a


def p_sqmod(a, f):
    return p_mod(p_mul(a, a), f)


def split_linear(g, rng):
    """Cantor-Zassenhaus for a monic squarefree product of linear factors."""
    if len(g) == 2:                       # x + c  ->  root c
        return [g[0]]
    while True:
        a = [rng.getrandbits(128) for _ in range(len(g) - 1)]
        trace = a[:]
        cur = a[:]
        for _ in range(127):              # a + a^2 + a^4 + ... + a^(2^127) mod g
            cur = p_sqmod(cur, g)
            trace = p_add(trace, cur)
        h = p_gcd(g, trace)
        if 0 < len(h) - 1 < len(g) - 1:
            q, _ = p_divmod(g, h)
            return split_linear(h, rng) + split_linear(q, rng)


def roots_in_field(f, rng):
    """All roots of f in GF(2^128)."""
    f = f[:]
    inv = gf_inv(f[-1])
    f = [gf_mult(c, inv) for c in f]      # make monic
    x = [0, ONE_INT]
    xp = x[:]
    for _ in range(128):                  # x^(2^128) mod f
        xp = p_sqmod(xp, f)
    g = p_gcd(f, p_add(xp, x))            # product of (x - r) for roots r in the field
    if len(g) <= 1:
        return []
    return split_linear(g, rng)


# --------------------------------------------------------------------------- #
# GHASH
# --------------------------------------------------------------------------- #
def blocks_of(data):
    """16-byte blocks, last one zero-padded, as big-endian ints."""
    return [int.from_bytes(data[i:i + 16].ljust(16, b"\x00"), "big") for i in range(0, len(data), 16)]


def length_block(ct_len):
    return int.from_bytes((0).to_bytes(8, "big") + (ct_len * 8).to_bytes(8, "big"), "big")


def ghash(H, ct):
    """GHASH_H(no AAD, ct) -> 128-bit int (NIST SP 800-38D)."""
    y = 0
    for b in blocks_of(ct):
        y = gf_mult(y ^ b, H)
    return gf_mult(y ^ length_block(len(ct)), H)


def ghash_poly_coeffs(ct, nblocks):
    """GHASH_H(ct) as a polynomial in H (low -> high), padded to nblocks blocks."""
    bl = blocks_of(ct)
    bl = [0] * (nblocks - len(bl)) + bl
    coeffs = [0] * (nblocks + 2)
    for i, b in enumerate(bl):
        coeffs[nblocks + 1 - i] = b        # b_i * H^(nblocks+1-i)
    coeffs[1] = length_block(len(ct))      # length block * H
    return coeffs


def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else "challenge/intercepted_tickets.json"
    path = arg if os.path.exists(arg) else os.path.join(ROOT, arg)
    line("[*]", f"reading {arg}")
    with open(path, "r", encoding="utf-8") as fh:
        cap = json.load(fh)

    nonce = bytes.fromhex(cap["nonce"])
    t1, t2 = cap["ticket1"], cap["ticket2"]
    p1, c1 = t1["plaintext"].encode(), bytes.fromhex(t1["ciphertext"])
    p2, c2 = t2["plaintext"].encode(), bytes.fromhex(t2["ciphertext"])
    T1 = int.from_bytes(bytes.fromhex(t1["tag"]), "big")
    T2 = int.from_bytes(bytes.fromhex(t2["tag"]), "big")
    target = cap["target_command"].encode()

    line("[*]", f"nonce = {nonce.hex()} ({len(nonce)} bytes) -- reused by both tickets")
    line("[*]", f"ticket1: {len(p1)}-byte plaintext, {len(c1)}-byte ciphertext, tag {t1['tag']}")
    line("[*]", f"ticket2: {len(p2)}-byte plaintext, {len(c2)}-byte ciphertext, tag {t2['tag']}")

    # ---- 1. nonce reuse -> same CTR keystream ------------------------------- #
    ks = xor_bytes(p1, c1)
    if xor_bytes(p2, c2) != ks:
        raise SystemExit("keystreams differ: the nonce is not actually reused")
    line("[+]", f"keystream = ticket1.pt XOR ticket1.ct = {ks.hex()[:32]}...{ks.hex()[-8:]} ({len(ks)} bytes)")
    line("[+]", "ticket2 uses the same keystream (nonce reuse confirmed)")
    if len(target) > len(ks):
        raise SystemExit("target command is longer than the leaked keystream")
    ct = xor_bytes(target, ks)
    line("[+]", f"target ct = target_plaintext XOR keystream = {ct.hex()[:32]}...{ct.hex()[-8:]} ({len(ct)} bytes)")

    # ---- 2. T1 XOR T2 = GHASH_H(C1) XOR GHASH_H(C2) -> polynomial in H ------ #
    nblocks = max(len(c1), len(c2)) // 16 + (1 if max(len(c1), len(c2)) % 16 else 0)
    g1 = ghash_poly_coeffs(c1, nblocks)
    g2 = ghash_poly_coeffs(c2, nblocks)
    poly = p_norm([a ^ b for a, b in zip(g1, g2)])
    poly[0] ^= T1 ^ T2
    poly = p_norm(poly)
    line("[*]", "GHASH: T_i = S XOR GHASH_H(C_i);  T1 XOR T2 = GHASH_H(C1) XOR GHASH_H(C2)")
    line("[*]", f"{nblocks} ciphertext blocks + length block per ticket -> degree-{len(poly) - 1} polynomial in H over GF(2^128)")
    line("[*]", "factoring: gcd(P, x^(2^128) - x), then Cantor-Zassenhaus trace splitting ...")
    roots = roots_in_field(poly, random.Random(0x7E05F7))
    line("[+]", f"roots in GF(2^128): {len(roots)}")

    # ---- 3. recover S, forge the tag, pick the root that matches the digest - #
    digest = dispatch_service.VERIFICATION_DIGEST
    chosen = None
    for H in roots:
        S = T1 ^ ghash(H, c1)
        if (S ^ ghash(H, c2)) != T2:
            continue
        tag = (S ^ ghash(H, ct)).to_bytes(16, "big")
        ok = hashlib.sha256(ct + tag).hexdigest() == digest
        if len(roots) > 1:
            line("[*]", f"candidate H = 0x{H:032x} -> digest {'OK' if ok else 'no'}")
        if ok and chosen is None:
            chosen = (H, S, tag)
    if chosen is None:
        raise SystemExit("no root produced a tag matching VERIFICATION_DIGEST")

    H, S, tag = chosen
    line("[+]", f"H = 0x{H:032x}")
    line("[+]", f"S = T1 XOR GHASH_H(C1) = 0x{S:032x}")
    line("[+]", f"forged tag = S XOR GHASH_H(ct) = {tag.hex()}")
    line("[+]", "sha256(ct || tag) == VERIFICATION_DIGEST ... OK")
    line("[+]", "forged ticket:")
    print(f"    ciphertext = {ct.hex()}")
    print(f"    tag        = {tag.hex()}")

    # ---- 4. feed it to the real verifier ------------------------------------ #
    res = dispatch_service.verify_ticket(ct.hex(), tag.hex())
    if res["status"] != "SUCCESS":
        raise SystemExit(f"verifier rejected the ticket: {res}")
    line("[*]", "dispatch_service.verify_ticket(ct, tag) -> SUCCESS")
    line("[+]", f"Authenticated privileged command: {dispatch_service.TARGET_COMMAND}")
    line("[+]", f"FLAG: {res['flag']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
