#!/usr/bin/env python3
"""ECHO KEM - ASEAN StarQuest CTF 2026 (crypto / LWE + LLL)

echo_kem.py is an LWE key encapsulation mechanism with one fatal design choice:

    s = BIAS + rng.choice([-1, 0, 1], size=N)      # BIAS = 40, N = 32
    b = (A * s + e) mod Q                          # e in {-2..2}^40

The "hardware sensor DC bias" makes every secret coefficient 39, 40 or 41, so
after subtracting the bias the public key becomes a tiny-secret LWE instance

    b' = b - BIAS * (A * 1) = A * s' + e  (mod Q),   s' in {-1,0,1}^32

which an LLL embedding lattice solves instantly.  Build the 73-dim lattice
(columns 0..31 scaled by 2 to balance the +/-1 secret against the +/-2 error):

    rows 0..31 : [ 2*e_i | A[:,i] | 0 ]
    rows 32..71: [   0   |  Q*e_j | 0 ]
    last row   : [   0   |   b'   | 1 ]

The vector [2*s' | -e | -1] (equivalently its negative) has norm ~13 while every
other lattice vector is > 2000, so LLL hands us s' and e directly.  With
s = BIAS + s' the module's own decaps() recovers the 16-byte shared secret,
sha256() derives the AES key and decrypt_flag() returns the flag.

Usage:
    python3 solve_echokem.py [challenge/public_data.json]

Needs: Python 3.8+ and numpy (echo_kem.py itself imports numpy); no other
third-party packages, LLL is implemented below in pure Python.
"""
import json
import os
import sys
import time

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHALLENGE = os.path.join(ROOT, "challenge")
sys.path.insert(0, CHALLENGE)

import echo_kem  # noqa: E402


def line(tag, msg):
    print(f"{tag} {msg}", flush=True)


def lll_reduce(basis, delta=0.99):
    """LLL-reduce integer row vectors (float Gram-Schmidt, incremental updates)."""
    B = [list(map(int, row)) for row in basis]
    n, dim = len(B), len(B[0])

    def dot(u, v):
        return sum(a * b for a, b in zip(u, v))

    Bs = [[float(x) for x in B[i]] for i in range(n)]
    mu = [[0.0] * n for _ in range(n)]
    Bn = [0.0] * n
    for i in range(n):
        v = [float(x) for x in B[i]]
        for j in range(i):
            mu[i][j] = dot(B[i], Bs[j]) / Bn[j]
            v = [v[k] - mu[i][j] * Bs[j][k] for k in range(dim)]
        Bs[i] = v
        Bn[i] = dot(v, v)

    k = 1
    while k < n:
        for j in range(k - 1, -1, -1):          # size-reduce b_k
            if abs(mu[k][j]) > 0.5:
                q = int(round(mu[k][j]))
                B[k] = [B[k][t] - q * B[j][t] for t in range(dim)]
                for l in range(j):
                    mu[k][l] -= q * mu[j][l]
                mu[k][j] -= q
        if Bn[k] >= (delta - mu[k][k - 1] ** 2) * Bn[k - 1]:
            k += 1
        else:                                   # Lovasz fails -> swap b_k, b_{k-1}
            B[k], B[k - 1] = B[k - 1], B[k]
            for j in range(k - 1):
                mu[k][j], mu[k - 1][j] = mu[k - 1][j], mu[k][j]
            m0 = mu[k][k - 1]
            bt = Bn[k] + m0 * m0 * Bn[k - 1]
            mu[k][k - 1] = m0 * Bn[k - 1] / bt
            Bn[k] = Bn[k - 1] * Bn[k] / bt
            Bn[k - 1] = bt
            for i in range(k + 1, n):
                t = mu[i][k]
                mu[i][k] = mu[i][k - 1] - m0 * t
                mu[i][k - 1] = t + mu[k][k - 1] * mu[i][k]
            k = max(k - 1, 1)
    return B


def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else "challenge/public_data.json"
    path = arg if os.path.exists(arg) else os.path.join(ROOT, arg)
    line("[*]", f"reading {arg}")
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    p = data["params"]
    Q, N, M, L, BIAS = p["q"], p["n"], p["m"], p["l"], p["bias"]
    A = np.array(data["public_key"]["A"], dtype=np.int64)       # M x N
    b = np.array(data["public_key"]["b"], dtype=np.int64)       # M
    C1 = np.array(data["ciphertext"]["C1"], dtype=np.int64)     # L x N
    c2 = np.array(data["ciphertext"]["c2"], dtype=np.int64)     # L
    line("[*]", f"params: q={Q} n={N} m={M} l={L} bias={BIAS}  (s = {BIAS} + {{-1,0,1}}^{N}, e in [-2,2]^{M})")
    line("[*]", f"public key A {A.shape[0]}x{A.shape[1]}, b = A*s + e mod q | ciphertext C1 {C1.shape[0]}x{C1.shape[1]}, c2 {c2.shape[0]}")

    # ---- 1. strip the bias: b' = A*s' + e mod Q ----------------------------- #
    bp = (b - BIAS * A.sum(axis=1)) % Q
    line("[*]", f"subtract the bias: b' = b - {BIAS}*(A*1) = A*s' + e (mod {Q}),  s' in {{-1,0,1}}^{N}")

    # ---- 2. Kannan embedding lattice --------------------------------------- #
    dim = N + M + 1
    B = [[0] * dim for _ in range(dim)]
    for i in range(N):
        B[i][i] = 2
        for j in range(M):
            B[i][N + j] = int(A[j, i])
    for j in range(M):
        B[N + j][N + j] = Q
    for j in range(M):
        B[N + M][N + j] = int(bp[j])
    B[N + M][N + M] = 1
    line("[*]", f"embedding lattice: dim {dim} = {N} (s', x2) + {M} (e) + 1 (target)")
    line("[*]", "rows: [2e_i|A[:,i]|0] (i<32), [0|q e_j|0] (j<40), [0|b'|1] (target)")
    t0 = time.time()
    R = lll_reduce(B)
    line("[*]", f"LLL(delta=0.99) finished in {time.time() - t0:.1f}s")

    # ---- 3. pull out [2*s' | -e | -1] --------------------------------------- #
    norms = sorted((sum(x * x for x in row), row) for row in R)
    n1 = norms[0][0] ** 0.5
    n2 = norms[1][0] ** 0.5
    sp = err = None
    for _, row in norms:
        if abs(row[-1]) != 1 or any(x % 2 for x in row[:N]):
            continue
        cand = [(-x // 2) * row[-1] for x in row[:N]]         # s' = -last * first/2
        if not all(x in (-1, 0, 1) for x in cand):
            continue
        res = [(int(bp[j]) - sum(int(A[j, i]) * cand[i] for i in range(N))) % Q for j in range(M)]
        res = [x if x <= Q // 2 else x - Q for x in res]
        if max(abs(x) for x in res) <= 2:
            sp, err = cand, res
            break
    if sp is None:
        raise SystemExit("LLL did not surface the planted short vector; try a larger delta")
    line("[+]", f"shortest vector [2*s' | -e | -1]: norm {n1:.1f}  (next shortest {n2:.1f})")
    line("[+]", "s' = [" + ",".join(str(x) for x in sp) + "]")
    print("    e  = [" + ",".join(str(x) for x in err[:32]) + ",")
    print("          " + ",".join(str(x) for x in err[32:]) + "]")
    s = [BIAS + x for x in sp]
    line("[+]", "s  = [" + ",".join(str(x) for x in s) + "]")

    # ---- 4. decapsulate with the recovered s and decrypt the flag ----------- #
    s_arr = np.array(s, dtype=np.int64)
    v = (c2 - C1.dot(s_arr)) % Q
    margin = min(abs(abs(int(val) - Q // 2) - Q // 4) for val in v)
    shared = echo_kem.decaps(s_arr, C1, c2)
    key = echo_kem.derive_aes_key(shared)
    flag = echo_kem.decrypt_flag(key, data["encrypted_flag"])
    line("[*]", f"decaps: v = c2 - C1*s mod q, 128 bits decoded (min margin {margin} of {Q // 4})")
    line("[+]", f"shared secret = {shared.hex()}")
    line("[+]", f"AES-256 key   = sha256(shared) = {key.hex()}")
    line("[+]", f"FLAG: {flag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
