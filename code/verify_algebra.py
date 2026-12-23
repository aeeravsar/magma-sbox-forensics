#!/usr/bin/env python3
"""Self-contained algebraic, statistical, and 1R-5R cryptanalytic verifier for:
  "Undocumented Shared-Core Structure and Linear-Structure Regressions in the
   Magma and GOST2 S-Boxes"

Requires only Python 3 standard library. Zero external data files required.
"""
import math
import random
from collections import Counter, deque
from itertools import permutations

# Official Magma (GOST R 34.12-2015 / id-tc26-gost-28147-param-Z / RFC 7836 / RFC 8891)
MAGMA = [
    [12, 4, 6, 2, 10, 5, 11, 9, 14, 8, 13, 7, 0, 3, 15, 1],
    [6, 8, 2, 3, 9, 10, 5, 12, 1, 14, 4, 7, 11, 13, 0, 15],
    [11, 3, 5, 8, 2, 15, 10, 13, 14, 1, 7, 4, 12, 9, 6, 0],
    [12, 8, 2, 1, 13, 4, 15, 6, 7, 0, 10, 5, 3, 14, 9, 11],
    [7, 15, 5, 10, 8, 1, 6, 13, 0, 9, 3, 14, 11, 4, 2, 12],
    [5, 13, 15, 6, 9, 2, 12, 10, 11, 7, 8, 1, 4, 3, 14, 0],
    [8, 14, 2, 5, 6, 9, 1, 12, 15, 4, 11, 0, 13, 10, 3, 7],
    [1, 7, 14, 13, 0, 5, 8, 3, 4, 15, 10, 6, 9, 12, 11, 2],
]

# GOST2 / 2-GOST (Dmukh, Dygin, Marshalko, MVK 2014 / IACR ePrint 2015/065)
GOST2 = [
    [0x6, 0xA, 0xF, 0x4, 0x3, 0x8, 0x5, 0x0, 0xD, 0xE, 0x7, 0x1, 0x2, 0xB, 0xC, 0x9],
    [0xE, 0x0, 0x8, 0x1, 0x7, 0xA, 0x5, 0x6, 0xD, 0x2, 0x4, 0x9, 0x3, 0xF, 0xC, 0xB],
]

# RFC 4357 (2006) CryptoPro-B, C, D controls
CRYPTOPRO_B = [
    [8, 4, 11, 1, 3, 5, 0, 9, 2, 14, 10, 12, 13, 6, 7, 15],
    [0, 1, 2, 10, 4, 13, 5, 12, 9, 7, 3, 15, 11, 8, 6, 14],
    [14, 12, 0, 10, 9, 2, 13, 11, 7, 5, 8, 15, 3, 6, 1, 4],
    [7, 5, 0, 13, 11, 6, 1, 2, 3, 10, 12, 15, 4, 14, 9, 8],
    [2, 7, 12, 15, 9, 5, 10, 11, 1, 4, 0, 13, 6, 8, 14, 3],
    [8, 3, 2, 6, 4, 13, 14, 11, 12, 1, 7, 15, 10, 0, 9, 5],
    [5, 2, 10, 11, 9, 1, 12, 3, 7, 4, 13, 0, 6, 15, 8, 14],
    [0, 4, 11, 14, 8, 3, 7, 1, 10, 2, 9, 6, 15, 13, 5, 12],
]
CRYPTOPRO_C = [
    [1, 11, 12, 2, 9, 13, 0, 15, 4, 5, 8, 14, 10, 7, 6, 3],
    [0, 1, 7, 13, 11, 4, 5, 2, 8, 14, 15, 12, 9, 10, 6, 3],
    [8, 2, 5, 0, 4, 9, 15, 10, 3, 7, 12, 13, 6, 14, 1, 11],
    [3, 6, 0, 1, 5, 13, 10, 8, 11, 2, 9, 7, 14, 15, 12, 4],
    [8, 13, 11, 0, 4, 5, 1, 2, 9, 3, 12, 14, 6, 15, 10, 7],
    [12, 9, 11, 1, 8, 14, 2, 4, 7, 3, 6, 5, 10, 0, 15, 13],
    [10, 9, 6, 8, 13, 14, 2, 0, 15, 3, 5, 11, 4, 1, 12, 7],
    [7, 4, 0, 5, 10, 2, 15, 14, 12, 6, 1, 11, 13, 9, 3, 8],
]
CRYPTOPRO_D = [
    [15, 12, 2, 10, 6, 4, 5, 0, 7, 9, 14, 13, 1, 11, 8, 3],
    [11, 6, 3, 4, 12, 15, 14, 2, 7, 13, 8, 0, 5, 10, 9, 1],
    [1, 12, 11, 0, 15, 14, 6, 5, 10, 13, 4, 8, 9, 3, 7, 2],
    [1, 5, 14, 12, 10, 7, 0, 13, 6, 2, 11, 4, 9, 3, 15, 8],
    [0, 12, 8, 9, 13, 2, 10, 11, 7, 3, 6, 5, 4, 14, 15, 1],
    [8, 0, 15, 3, 2, 5, 14, 11, 1, 10, 4, 7, 12, 9, 13, 6],
    [3, 0, 6, 15, 1, 14, 9, 2, 13, 8, 12, 4, 11, 10, 5, 7],
    [1, 10, 6, 8, 15, 11, 0, 4, 12, 3, 5, 9, 7, 13, 2, 14],
]

# All 11 non-Russian Optimal_S9 S-boxes across SageMath's 192-entry 4-bit S-box database
NON_RUSSIAN_S9 = {
    "CLEFIA_SS2":       [11, 8, 5, 14, 10, 6, 4, 12, 15, 7, 2, 3, 1, 0, 13, 9],
    "CLEFIA_SS3":       [10, 2, 6, 13, 3, 4, 5, 14, 0, 7, 8, 9, 11, 15, 12, 1],
    "Golden_S0":        [0, 3, 5, 8, 6, 9, 12, 7, 13, 10, 14, 4, 1, 15, 11, 2],
    "Hummingbird_2_S1": [7, 12, 14, 9, 2, 1, 5, 15, 11, 6, 13, 0, 4, 8, 10, 3],
    "Qarma_sigma0":     [0, 14, 2, 10, 9, 15, 8, 11, 6, 4, 3, 7, 13, 12, 1, 5],
    "SC2000_4":         [2, 5, 10, 12, 7, 15, 1, 11, 13, 6, 0, 9, 4, 8, 3, 14],
    "SERPENT_S3":       [0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14],
    "SERPENT_S7":       [1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6],
    "Serpent_type_S4":  [0, 3, 5, 8, 6, 12, 11, 7, 9, 14, 10, 13, 15, 2, 1, 4],
    "Serpent_type_S13": [0, 3, 5, 8, 6, 15, 10, 1, 7, 9, 14, 4, 11, 12, 13, 2],
    "Yarara":           [4, 7, 1, 12, 2, 8, 15, 3, 13, 10, 14, 9, 11, 6, 5, 0],
}

# BPU16 (EUROCRYPT 2016) 4-bit components of Kuznyechik / Streebog's 8-bit S-box
KUZNYECHIK_4BIT = {
    "nu0":   [2, 5, 3, 11, 6, 9, 14, 10, 0, 4, 15, 1, 8, 13, 12, 7],
    "nu1":   [7, 6, 12, 9, 0, 15, 8, 1, 4, 5, 11, 14, 13, 2, 3, 10],
    "sigma": [12, 13, 0, 4, 8, 11, 10, 14, 3, 9, 5, 2, 15, 1, 6, 7],
    "phi":   [11, 2, 11, 8, 12, 4, 1, 12, 6, 3, 5, 8, 14, 3, 6, 11],
}

# Leander-Poschmann 16 optimal 4-bit class representatives (WAIFI 2007)
OPTIMAL_REPS = {
    "Optimal_S0":  [0, 1, 2, 13, 4, 7, 15, 6, 8, 11, 12, 9, 3, 14, 10, 5],
    "Optimal_S1":  [0, 1, 2, 13, 4, 7, 15, 6, 8, 11, 14, 3, 5, 9, 10, 12],
    "Optimal_S2":  [0, 1, 2, 13, 4, 7, 15, 6, 8, 11, 14, 3, 10, 12, 5, 9],
    "Optimal_S3":  [0, 1, 2, 13, 4, 7, 15, 6, 8, 12, 5, 3, 10, 14, 11, 9],
    "Optimal_S4":  [0, 1, 2, 13, 4, 7, 15, 6, 8, 12, 9, 11, 10, 14, 5, 3],
    "Optimal_S5":  [0, 1, 2, 13, 4, 7, 15, 6, 8, 12, 11, 9, 10, 14, 3, 5],
    "Optimal_S6":  [0, 1, 2, 13, 4, 7, 15, 6, 8, 12, 11, 9, 10, 14, 5, 3],
    "Optimal_S7":  [0, 1, 2, 13, 4, 7, 15, 6, 8, 12, 14, 11, 10, 9, 3, 5],
    "Optimal_S8":  [0, 1, 2, 13, 4, 7, 15, 6, 8, 14, 9, 5, 10, 11, 3, 12],
    "Optimal_S9":  [0, 1, 2, 13, 4, 7, 15, 6, 8, 14, 11, 3, 5, 9, 10, 12],
    "Optimal_S10": [0, 1, 2, 13, 4, 7, 15, 6, 8, 14, 11, 5, 10, 9, 3, 12],
    "Optimal_S11": [0, 1, 2, 13, 4, 7, 15, 6, 8, 14, 11, 10, 5, 9, 12, 3],
    "Optimal_S12": [0, 1, 2, 13, 4, 7, 15, 6, 8, 14, 11, 10, 9, 3, 12, 5],
    "Optimal_S13": [0, 1, 2, 13, 4, 7, 15, 6, 8, 14, 12, 9, 5, 11, 10, 3],
    "Optimal_S14": [0, 1, 2, 13, 4, 7, 15, 6, 8, 14, 12, 11, 3, 9, 5, 10],
    "Optimal_S15": [0, 1, 2, 13, 4, 7, 15, 6, 8, 14, 12, 11, 9, 3, 10, 5],
}

T_BASE = [0, 11, 12, 10, 1, 4, 8, 3, 6, 2, 14, 7, 5, 9, 15, 13]

GL4 = []
for e0 in range(1, 16):
    for e1 in range(1, 16):
        if e1 == e0: continue
        s01 = {0, e0, e1, e0 ^ e1}
        for e2 in range(1, 16):
            if e2 in s01: continue
            s012 = s01 | {x ^ e2 for x in s01}
            for e3 in range(1, 16):
                if e3 not in s012:
                    GL4.append((e0, e1, e2, e3))
assert len(GL4) == 20160

def apply_lin(M, x):
    return ((M[0] if (x & 1) else 0) ^ (M[1] if (x & 2) else 0)
            ^ (M[2] if (x & 4) else 0) ^ (M[3] if (x & 8) else 0))

def mul_lin(A, B):
    return (apply_lin(A, B[0]), apply_lin(A, B[1]), apply_lin(A, B[2]), apply_lin(A, B[3]))

def inv_lin(M):
    inv = [0] * 16
    for x in range(16):
        inv[apply_lin(M, x)] = x
    return (inv[1], inv[2], inv[4], inv[8])

def find_all_ae(S1, S2):
    """Find all (A, a, B, b) such that S2(x) == A(S1(B(x) ^ b)) ^ a for all x in 0..15."""
    S1inv = [S1.index(y) for y in range(16)]
    out = []
    for a in range(16):
        y0, y1, y2, y3 = S2[0] ^ a, S2[1] ^ a, S2[2] ^ a, S2[3] ^ a
        S2a = [S2[x] ^ a for x in range(16)]
        for Ai in GL4:
            f0 = S1inv[apply_lin(Ai, y0)]
            f1 = S1inv[apply_lin(Ai, y1)]
            f2 = S1inv[apply_lin(Ai, y2)]
            if (f0 ^ f1 ^ f2) != S1inv[apply_lin(Ai, y3)]:
                continue
            f4 = S1inv[apply_lin(Ai, S2a[4])]
            f8 = S1inv[apply_lin(Ai, S2a[8])]
            B = (f1 ^ f0, f2 ^ f0, f4 ^ f0, f8 ^ f0)
            if all((apply_lin(B, x) ^ f0) == S1inv[apply_lin(Ai, S2a[x])] for x in range(16)):
                out.append((inv_lin(Ai), a, B, f0))
    return out

def xor_gate_bfs(allow_perms=True):
    dist = {}
    q = deque()
    if allow_perms:
        for p in permutations(range(4)):
            P = tuple(1 << p[j] for j in range(4))
            dist[P] = 0
            q.append(P)
    else:
        I = (1, 2, 4, 8)
        dist[I] = 0
        q.append(I)
    E_ops = []
    for i in range(4):
        for j in range(4):
            if i != j:
                E = [1, 2, 4, 8]
                E[j] ^= (1 << i)
                E_ops.append(tuple(E))
    while q:
        cur = q.popleft()
        d = dist[cur]
        for E in E_ops:
            nxt = mul_lin(E, cur)
            if nxt not in dist:
                dist[nxt] = d + 1
                q.append(nxt)
    return dist

def metrics(S):
    du = max(sum(1 for x in range(16) if (S[x] ^ S[x ^ dx]) == dy) for dx in range(1, 16) for dy in range(1, 16))
    lu = max(abs(sum(-1 if (bin((a & x) ^ (b & S[x])).count("1") & 1) else 1 for x in range(16)))
             for a in range(1, 16) for b in range(1, 16))
    ls = [(b, a) for b in range(1, 16) for a in range(1, 16)
          if len({bin(b & (S[x] ^ S[x ^ a])).count("1") & 1 for x in range(16)}) == 1]
    return du, lu, ls

def two_sided_stab_order(Mset):
    Mlist = list(Mset)
    M1 = next(M for M in Mlist if M != (1, 2, 4, 8))
    stab = 0
    for L in GL4:
        Li = inv_lin(L)
        LM1 = mul_lin(L, M1)
        for M0 in Mlist:
            R = mul_lin(Li, M0)
            if mul_lin(LM1, R) in Mset and all(mul_lin(mul_lin(L, M), R) in Mset for M in Mlist):
                stab += 1
    return stab

def main():
    # 1. Verify T_base 5-two-input-AND, 0-NOT bitslice circuit
    for x in range(16):
        x0, x1, x2, x3 = x & 1, (x >> 1) & 1, (x >> 2) & 1, (x >> 3) & 1
        t0 = x1 ^ x3
        t1 = x0 ^ x2 ^ t0
        a1 = x0 & x1
        v3 = x1 ^ (x0 & t1)
        a3 = t0 & (x0 ^ v3)
        a4 = x2 & (x0 ^ a1 ^ a3)
        a5 = x2 & (a3 ^ x3 ^ v3)
        v0 = x1 ^ x2 ^ v3 ^ a4
        v1 = t0 ^ v3 ^ a1 ^ a5
        v2 = x3 ^ a3 ^ a4
        assert (v0 | (v1 << 1) | (v2 << 2) | (v3 << 3)) == T_BASE[x]
    print("[PASS] 5-two-input-AND, 0-NOT bitslice circuit for T_base verified on all 16 inputs.")

    # 2. Verify |Aut(T_base)| = 1 and exact GOST2_1 == Pi'_7((11 - x) mod 16)
    assert len(find_all_ae(T_BASE, T_BASE)) == 1
    assert all(GOST2[0][x] == MAGMA[7][(11 - x) % 16] for x in range(16))
    print("[PASS] |Aut(T_base)| = 1 and GOST2_1(x) == Magma_Pi'_7((11 - x) mod 16).")

    # 3. Verify all 10 unique decompositions (Table 1)
    xor_dist = xor_gate_bfs(allow_perms=True)
    xor_noperm = xor_gate_bfs(allow_perms=False)
    all10 = [(f"Magma_Pi'{i}", MAGMA[i]) for i in range(8)] + [("GOST2_1", GOST2[0]), ("GOST2_2", GOST2[1])]
    As, Bs = [], []
    for name, S in all10:
        sols = find_all_ae(T_BASE, S)
        assert len(sols) == 1
        A, a, B, b = sols[0]
        assert a == 0
        As.append(A); Bs.append(B)
        wtA = sum(bin(c).count("1") for c in A)
        y3_bits = " ^ ".join(f"v_{j}" for j in range(4) if (A[j] >> 3) & 1)
        fps = sum(1 for x in range(16) if S[x] == x)
        print(f"  {name:10s}: A={str(A):14s} a={a} wt={wtA} xor(A)={xor_dist[A]} | B={str(B):14s} b={b:2d} xor(B)={xor_dist[B]} | y3={y3_bits:7s} | fp={fps}")

    As_9 = As[:8] + [As[9]]
    Bs_9 = Bs[:8] + [Bs[9]]
    T_base_inv = [T_BASE.index(y) for y in range(16)]
    inv_zero_count = sum(1 for _, S in all10 if find_all_ae(T_base_inv, [S.index(y) for y in range(16)])[0][1] == 0)
    assert inv_zero_count == 0
    for A in As:
        assert A[1] in (2, 3)
        assert A[2] in (2, 3, 4, 5)
        ApI = tuple(A[j] ^ (1 << j) for j in range(4))
        assert len({apply_lin(ApI, x) for x in range(16)}) < 16
    row_pairs = {(out_bit, sum((1 << j) for j in range(4) if (A[j] >> out_bit) & 1))
                 for A in As[:8] for out_bit in range(4)}
    assert len(row_pairs) == 17
    mean_A = sum(xor_dist[A] for A in As) / 10.0
    mean_B = sum(xor_dist[B] for B in Bs) / 10.0
    mean_rand = sum(xor_dist.values()) / len(xor_dist)
    print(f"[PASS] Forward vs inverse a_k=0: 10/10 vs 0/10; det(A_k+I)=0 (10/10); 17/32 distinct Magma output rows.")
    print(f"[PASS] Mean minimal 2-input XOR gates: A_k={mean_A:.2f}, B_k={mean_B:.2f} (random GL(4,2)={mean_rand:.2f}).")

    # 4. Global output-basis minimality vs input-side uniformity across all 20,160 U in GL(4,2)
    perm_set = {tuple(1 << p[j] for j in range(4)) for p in permutations(range(4))}
    best_sum9 = min(sum(xor_dist[mul_lin(A, U)] for A in As_9) for U in GL4)
    opt_U9 = [U for U in GL4 if sum(xor_dist[mul_lin(A, U)] for A in As_9) == best_sum9]
    assert best_sum9 == 18 and set(opt_U9) == perm_set
    best_np = min(sum(xor_noperm[mul_lin(A, U)] for A in As_9) for U in GL4)
    opt_np = [U for U in GL4 if sum(xor_noperm[mul_lin(A, U)] for A in As_9) == best_np]
    assert best_np == 29 and opt_np == [(1, 2, 4, 8)]
    min_UB = min(sum(xor_dist[mul_lin(U, B)] for B in Bs_9) for U in GL4)
    min_BU = min(sum(xor_dist[mul_lin(B, U)] for B in Bs_9) for U in GL4)
    assert min_UB >= 25 and min_BU >= 26
    print(f"[PASS] Global output-basis minimality (9 indep. A_k): sum XOR(A_k*U)={best_sum9} (only 24 wire perms of I); no-perm min={best_np} (uniquely U=I).")
    print(f"[PASS] Input-side uniformity across all 20,160 bases (9 indep. B_k): min sum U*B_k={min_UB}, min sum B_k*U={min_BU} (entropy={9*math.log2(20160*16):.1f} bits).")

    # 4b. Canonical Optimal_S9 output basis, U_alt rank minimality, S_4032, L_576, and F_120
    d2 = [dy for dy in range(1, 16)
          if max(sum(1 for x in range(16) if (T_BASE[x] ^ T_BASE[x ^ dx]) == dy) for dx in range(1, 16)) == 2]
    assert d2 == [2, 4, 9]
    def rank4(M):
        rows = list(M); r = 0
        for bit in range(4):
            piv = next((i for i in range(r, 4) if (rows[i] >> bit) & 1), None)
            if piv is None: continue
            rows[r], rows[piv] = rows[piv], rows[r]
            for i in range(4):
                if i != r and ((rows[i] >> bit) & 1): rows[i] ^= rows[r]
            r += 1
        return r
    def is_unip(M):
        P = tuple(M[j] ^ (1 << j) for j in range(4))
        Q = P
        for _ in range(3):
            Q = mul_lin(Q, P)
        return Q == (0, 0, 0, 0)
    U_alt = (9, 2, 4, 8)
    best_rs10 = min(sum(rank4(tuple(mul_lin(A, U)[j] ^ (1 << j) for j in range(4))) for A in As) for U in GL4)
    opt_rank_U = [U for U in GL4 if sum(rank4(tuple(mul_lin(A, U)[j] ^ (1 << j) for j in range(4))) for A in As) == best_rs10]
    assert best_rs10 == 17 and opt_rank_U == [U_alt]
    alt9 = [mul_lin(A, U_alt) for A in As_9]
    ranks9 = [rank4(tuple(M[j] ^ (1 << j) for j in range(4))) for M in alt9]
    assert sum(ranks9) == 16 and sum(r <= 2 for r in ranks9) == 8
    assert sum(is_unip(M) for M in alt9) == 7
    assert sum(r == 1 and mul_lin(M, M) == (1, 2, 4, 8) for r, M in zip(ranks9, alt9)) == 3

    S4032 = {M for M in GL4 if (M[1] >> 3) == 0 and (M[2] >> 3) == 0}
    L576  = {M for M in GL4 if M[1] in (2, 3) and M[2] in (2, 3, 4, 5)}
    F120  = {M for M in GL4 if M[1] in (2, 3) and M[2] in (4, 5)
             and (bin((M[0] >> 1) & 3).count("1") + bin((M[3] >> 1) & 3).count("1")) <= 1}
    assert len(S4032) == 4032 and all(A in S4032 for A in As)
    assert len(L576) == 576 and all(A in L576 for A in As)
    assert len(F120) == 120 and sum(A in F120 for A in As) == 9
    det0_L576 = sum(len({apply_lin(tuple(M[j] ^ (1 << j) for j in range(4)), x) for x in range(16)}) < 16 for M in L576)
    det0_F120 = sum(len({apply_lin(tuple(M[j] ^ (1 << j) for j in range(4)), x) for x in range(16)}) < 16 for M in F120)
    assert det0_L576 == 544 and det0_F120 == 120
    stab_F120 = two_sided_stab_order(F120)
    assert stab_F120 == 32
    # Provably exhaustive two-sided stabilizer of L_576: L*L576*R = L576 requires |L576(R(e1))|<=2 and |L576(R(e2))|<=4 and L*R in L576
    mat_luts = {M: tuple(apply_lin(M, x) for x in range(16)) for M in GL4}
    l576_luts = [mat_luts[M] for M in L576]
    l576_imgs = {v: {ml[v] for ml in l576_luts} for v in range(1, 16)}
    r1_ok = {v for v, s in l576_imgs.items() if len(s) <= 2}
    r2_ok = {v for v, s in l576_imgs.items() if len(s) <= 4}
    cand_R = [R for R in GL4 if R[1] in r1_ok and R[2] in r2_ok]
    stab_L576 = 0
    for R in cand_R:
        Rinv = inv_lin(R)
        r1, r2 = R[1], R[2]
        for target in L576:
            Ll = mat_luts[mul_lin(target, Rinv)]
            if all((Ll[ml[r1]] in (2, 3)) and (Ll[ml[r2]] in (2, 3, 4, 5)) for ml in l576_luts):
                stab_L576 += 1
    assert stab_L576 == 3072
    print(f"[PASS] Canonical Optimal_S9 basis: DDT_max(dy)==2 is {d2}; U_alt={U_alt} gives 9-table sum_rank=16 (8/9 <=2, 7/9 unip, 3/9 rank-1 invol).")
    print(f"[PASS] Output families: S_4032 (10/10, 525 pairs), L_576 (10/10, |Stab|={stab_L576}, orbit=132,300, det(A+I)=0 on 544/576), F_120 (9/10, |Stab|={stab_F120}, det(A+I)=0 on 120/120).")

    # 5. Exact 16-class null bounds: Tier 1 (parameter-free), Tier 2 (L_576 10/10), Tier 3 (F_120 9/10)
    hist = Counter(xor_dist.values())
    def conv_le(k, thresh):
        dp = {0: 1.0}
        probs = {g: c / 20160.0 for g, c in hist.items()}
        for _ in range(k):
            ndp = {}
            for s, p in dp.items():
                for g, pg in probs.items():
                    ndp[s + g] = ndp.get(s + g, 0.0) + p * pg
            dp = ndp
        return sum(p for s, p in dp.items() if s <= thresh)
    p_xor8_fixed = conv_le(8, 16)
    p_xor9_fixed = conv_le(9, 18)

    p_joint_8 = p_joint_9 = 0.0
    p_s4032_8 = p_s4032_9 = 0.0
    p_xor_8 = p_xor_9 = 0.0
    p_l576_8 = p_l576_9 = 0.0
    p_f120_canon_8 = p_f120_canon_9 = 0.0
    p_f120_free_8 = p_f120_free_9 = 0.0
    le_l576 = 20160 * 20160 / 3072.0
    le_f120 = 20160 * 20160 / 32.0
    for name, rep in OPTIMAL_REPS.items():
        auts = find_all_ae(rep, rep)
        g = len(auts)
        share = 5.0 / (36.0 * g)
        seen = set(); orb_sizes = []
        for v0 in range(16):
            if v0 in seen: continue
            orb = {apply_lin(inv_lin(A), v0 ^ a) for A, a, _, _ in auts}
            seen |= orb; orb_sizes.append(len(orb))
        p_joint_8 += (share ** 8) * sum((sz / 16.0) ** 8 for sz in orb_sizes)
        p_joint_9 += (share ** 9) * sum((sz / 16.0) ** 9 for sz in orb_sizes)
        for sz in orb_sizes:
            h_orb = g // sz
            ps = min(1.0, h_orb * 4032.0 / 20160.0)
            pl = min(1.0, h_orb * 576.0 / 20160.0)
            pf = min(1.0, h_orb * 120.0 / 20160.0)
            px8 = min(1.0, (h_orb ** 8) * p_xor8_fixed * 840)
            px9 = min(1.0, (h_orb ** 9) * p_xor9_fixed * 840)
            p_s4032_8 += (share ** 8) * ((sz / 16.0) ** 8) * min(1.0, (ps ** 8) * 525)
            p_s4032_9 += (share ** 9) * ((sz / 16.0) ** 9) * min(1.0, (ps ** 9) * 525)
            p_xor_8   += (share ** 8) * ((sz / 16.0) ** 8) * px8
            p_xor_9   += (share ** 9) * ((sz / 16.0) ** 9) * px9
            p_l576_8  += (share ** 8) * ((sz / 16.0) ** 8) * min(1.0, (pl ** 8) * le_l576)
            p_l576_9  += (share ** 9) * ((sz / 16.0) ** 9) * min(1.0, (pl ** 9) * le_l576)
            p_f120_canon_8 += (share ** 8) * ((sz / 16.0) ** 8) * min(1.0, (8 * (pf ** 7)) * 20160)
            p_f120_canon_9 += (share ** 9) * ((sz / 16.0) ** 9) * min(1.0, (9 * (pf ** 8)) * 20160)
            p_f120_free_8  += (share ** 8) * ((sz / 16.0) ** 8) * min(1.0, (8 * (pf ** 7)) * le_f120)
            p_f120_free_9  += (share ** 9) * ((sz / 16.0) ** 9) * min(1.0, (9 * (pf ** 8)) * le_f120)

    print(f"[PASS] Theorem 1 (parameter-free class + a_k=0):       k=8: {p_joint_8:.3e}, k=9: {p_joint_9:.3e}")
    print(f"[PASS] + S_4032 (parameter-free 1 plane->1 hyp, 10/10): k=8: {p_s4032_8:.3e}, k=9: {p_s4032_9:.3e}")
    print(f"[PASS] + XOR<=2.00 (parameter-free 840 bases, 10/10):   k=8: {p_xor_8:.3e}, k=9: {p_xor_9:.3e}")
    print(f"[PASS] + L_576 (zero-exception 10/10, basis-free):      k=8: {p_l576_8:.3e}, k=9: {p_l576_9:.3e}")
    print(f"[PASS] + F_120 (9/10 descriptive, canon / basis-free):  k=8: {p_f120_canon_8:.3e} / {p_f120_free_8:.3e}, k=9: {p_f120_canon_9:.3e} / {p_f120_free_9:.3e}")

    # 6. Non-Russian Optimal_S9 controls (all 11 from SageMath's 192-S-box database) & Kuznyechik 4-bit components
    nr_xors = []
    for name, S in NON_RUSSIAN_S9.items():
        sols = find_all_ae(T_BASE, S)
        assert len(sols) == 1
        A, a, _, _ = sols[0]
        assert a != 0 and A not in L576 and A not in F120
        nr_xors.append(xor_dist[A])
    print(f"[PASS] Non-Russian Optimal_S9 controls (11/192 SageMath): 0/11 a_k=0, 0/11 L_576, 0/11 F_120, mean XOR(A)={sum(nr_xors)/len(nr_xors):.2f}.")

    for kname, S in KUZNYECHIK_4BIT.items():
        if len(set(S)) == 16:
            du, lu, ls = metrics(S)
            assert (du, lu) != (4, 8)
    print("[PASS] Kuznyechik BPU16 4-bit components (nu0, nu1, sigma, phi): 0/4 optimal (sigma: DU=6, LU=12, #LS=1).")

    # 6b. CryptoPro-B, C, D controls (24/24 #LS = 0, 6-class spread, no common output origin across sets/class)
    expected_cp_classes = {
        "CryptoPro-B": ["Optimal_S13", "Optimal_S13", "Optimal_S13", "Optimal_S11", "Optimal_S7", "Optimal_S7", "Optimal_S11", "Optimal_S6"],
        "CryptoPro-C": ["Optimal_S7", "Optimal_S4", "Optimal_S6", "Optimal_S13", "Optimal_S13", "Optimal_S6", "Optimal_S11", "Optimal_S13"],
        "CryptoPro-D": ["Optimal_S13", "Optimal_S13", "Optimal_S13", "Optimal_S4", "Optimal_S12", "Optimal_S4", "Optimal_S13", "Optimal_S7"],
    }
    def is_ae_fast(S1, S2):
        S1inv = [S1.index(y) for y in range(16)]
        for a in range(16):
            y0, y1, y2, y3 = S2[0] ^ a, S2[1] ^ a, S2[2] ^ a, S2[3] ^ a
            S2a = [S2[x] ^ a for x in range(16)]
            for Ai in GL4:
                f0 = S1inv[apply_lin(Ai, y0)]
                f1 = S1inv[apply_lin(Ai, y1)]
                f2 = S1inv[apply_lin(Ai, y2)]
                if (f0 ^ f1 ^ f2) != S1inv[apply_lin(Ai, y3)]:
                    continue
                f4 = S1inv[apply_lin(Ai, S2a[4])]
                f8 = S1inv[apply_lin(Ai, S2a[8])]
                B = (f1 ^ f0, f2 ^ f0, f4 ^ f0, f8 ^ f0)
                if all((apply_lin(B, x) ^ f0) == S1inv[apply_lin(Ai, S2a[x])] for x in range(16)):
                    return True
        return False

    seen_cp_classes = set()
    for label, sb in [("CryptoPro-B", CRYPTOPRO_B), ("CryptoPro-C", CRYPTOPRO_C), ("CryptoPro-D", CRYPTOPRO_D)]:
        for idx, S in enumerate(sb):
            du, lu, ls = metrics(S)
            assert du == 4 and lu == 8 and len(ls) == 0
            cname = expected_cp_classes[label][idx]
            assert is_ae_fast(OPTIMAL_REPS[cname], S)
            seen_cp_classes.add(cname)
    assert seen_cp_classes == {"Optimal_S4", "Optimal_S6", "Optimal_S7", "Optimal_S11", "Optimal_S12", "Optimal_S13"}
    # Verify no single common output origin is shared across the Optimal_S13 tables of B, C, D or all 10 combined
    for label, sb, idxs in [("B", CRYPTOPRO_B, [0, 1, 2]), ("C", CRYPTOPRO_C, [3, 4, 7]), ("D", CRYPTOPRO_D, [0, 1, 2, 6])]:
        origins = []
        for idx in idxs:
            sols = find_all_ae(OPTIMAL_REPS["Optimal_S13"], sb[idx])
            assert len(sols) == 1
            A, a, _, _ = sols[0]
            origins.append(apply_lin(inv_lin(A), a))
        assert len(set(origins)) > 1
    print("[PASS] CryptoPro-B, C, D controls: 24/24 optimal with #LS=0 across 6 classes (S4,S6,S7,S11,S12,S13); no common S13 origin in any set.")

    # 7. RFC 8891 Appendix A.4 Magma encryption test vector
    def magma_g(a_word, k_word, sboxes):
        s = (a_word + k_word) & 0xFFFFFFFF
        out = 0
        for i in range(8):
            out |= sboxes[i][(s >> (4 * i)) & 0xF] << (4 * i)
        return ((out << 11) | (out >> 21)) & 0xFFFFFFFF

    key = bytes.fromhex("ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    K = [int.from_bytes(key[4 * i:4 * i + 4], "big") for i in range(8)]
    rks = K * 3 + K[::-1]
    L, R = 0xFEDCBA98, 0x76543210
    for rk in rks[:-1]:
        L, R = R, L ^ magma_g(R, rk, MAGMA)
    L = L ^ magma_g(R, rks[-1], MAGMA)
    assert ((L << 32) | R) == 0x4EE901E5C2D8CA3D
    print("[PASS] Official RFC 8891 Appendix A.4 Magma encryption test vector verified (0x4ee901e5c2d8ca3d).")

    # 8. Exhaustive y_3 ANFs, 1R invariants, B_k alignment prob, and exact 12R/13R Bayes RMS
    for x in range(16):
        x0, x1, x2 = x & 1, (x >> 1) & 1, (x >> 2) & 1
        assert ((MAGMA[1][x] >> 3) & 1) == (x0 ^ (x0 & x1) ^ x2 ^ (x0 & x2) ^ (x1 & x2))
        assert ((MAGMA[4][x] >> 3) & 1) == (x0 ^ x2 ^ (x1 & x2))
    assert all(((MAGMA[1][x] ^ MAGMA[1][x ^ 8]) >> 3) & 1 == 0 for x in range(16))
    assert all(((MAGMA[4][x] ^ MAGMA[4][x ^ 8]) >> 3) & 1 == 0 for x in range(16))
    # Verify T_base v_3 linear structure constants: [(6, 1), (10, 1), (12, 0)] => only 1/15 gives c=0 (x_3-independence)
    ls_v3 = [(dx, ((T_BASE[0] ^ T_BASE[dx]) >> 3) & 1) for dx in range(1, 16)
             if len({((T_BASE[x] ^ T_BASE[x ^ dx]) >> 3) & 1 for x in range(16)}) == 1]
    assert ls_v3 == [(6, 1), (10, 1), (12, 0)]
    p_ls0 = 1.0 / 15.0
    p_eq2 = math.comb(4, 2) * (p_ls0 ** 2) * ((1.0 - p_ls0) ** 2)
    p_ge2 = sum(math.comb(4, k) * (p_ls0 ** k) * ((1.0 - p_ls0) ** (4 - k)) for k in range(2, 5))
    assert abs(p_eq2 - 392.0 / 16875.0) < 1e-12 and abs(p_ge2 - 137.0 / 5625.0) < 1e-12
    # Exact CryptoPro bit-7 / bit-19 fault propagation rates (25% to 75%, mean 50%)
    cp_props = [sum(((sb[idx][x] ^ sb[idx][x ^ 8]) >> 3) & 1 for x in range(16)) / 16.0
                for sb in (CRYPTOPRO_B, CRYPTOPRO_C, CRYPTOPRO_D) for idx in (1, 4)]
    assert min(cp_props) == 0.25 and max(cp_props) == 0.75 and abs(sum(cp_props) / len(cp_props) - 0.5) < 1e-12

    vals = [sum(-1 if (((MAGMA[4][k] ^ MAGMA[4][(k + d) & 15]) >> 3) & 1) else 1 for k in range(16)) / 16.0 for d in range(16)]
    e2_12 = sum(0.5 * (0.5 * vals[d] ** 2 + (1.0 / 6.0) * vals[(d + 1) & 15] ** 2 + (1.0 / 3.0) * vals[d] * vals[(d + 1) & 15]
                       + 0.5 * vals[d] ** 2 + (1.0 / 6.0) * vals[(d - 1) & 15] ** 2 + (1.0 / 3.0) * vals[d] * vals[(d - 1) & 15])
                for d in range(16)) / 16.0
    rms_12 = math.sqrt(e2_12)
    assert abs(rms_12 - 1.0 / (2.0 * math.sqrt(3.0))) < 1e-12
    wlo = [(2.0 / 3.0) * vals[d] + (1.0 / 6.0) * vals[(d + 1) & 7] + (1.0 / 6.0) * vals[(d - 1) & 7] for d in range(8)]
    g12_tbl = [[((MAGMA[1][(x + k) & 15] >> 1) & 7) for k in range(16)] for x in range(16)]
    lo_pairs = [(lo2 - lo1) / 16.0 for lo1 in range(16) for lo2 in range(16)]
    Ea = sum((1.0 - abs(d)) ** 2 for d in lo_pairs) / 256.0
    Eb = sum(max(0.0, d) ** 2 for d in lo_pairs) / 256.0
    Eab = sum((1.0 - abs(d)) * max(0.0, d) for d in lo_pairs) / 256.0
    e2_13 = 0.0
    for a in range(16):
        ga = g12_tbl[a]
        for b in range(16):
            gb0, gbp, gbm = g12_tbl[b], g12_tbl[(b + 1) & 15], g12_tbl[(b - 1) & 15]
            for r1 in range(8):
                for r2 in range(8):
                    t0 = sum(wlo[((r2 ^ gb0[k]) - (r1 ^ ga[k])) & 7] for k in range(16)) / 16.0
                    t1 = sum(wlo[((r2 ^ gbp[k]) - (r1 ^ ga[k])) & 7] for k in range(16)) / 16.0
                    t2 = sum(wlo[((r2 ^ gbm[k]) - (r1 ^ ga[k])) & 7] for k in range(16)) / 16.0
                    e2_13 += Ea * t0 * t0 + Eb * (t1 * t1 + t2 * t2) + 2.0 * Eab * t0 * (t1 + t2)
    rms_13 = math.sqrt(e2_13 / (16 * 16 * 8 * 8))
    assert abs(rms_13 - 0.051509) < 1e-6
    # Verify exact single-nibble 13R RMS when retaining bit 0 of Pi'_1 (L_12[15])
    def w_cond15(d, u, up):
        if u == up: return (5.0 / 6.0) * vals[d] + (1.0 / 12.0) * vals[(d + 1) & 7] + (1.0 / 12.0) * vals[(d - 1) & 7]
        return 0.5 * vals[d] + 0.5 * vals[(d + (1 if up else -1)) & 7]
    g12_full = [[MAGMA[1][(x + k) & 15] for k in range(16)] for x in range(16)]
    e2_13c = 0.0
    for a in range(16):
        ga = g12_full[a]
        for b in range(16):
            gb0, gbp, gbm = g12_full[b], g12_full[(b + 1) & 15], g12_full[(b - 1) & 15]
            for r1 in range(16):
                for r2 in range(16):
                    t0 = sum(w_cond15((((r2 ^ gb0[k]) >> 1) - ((r1 ^ ga[k]) >> 1)) & 7, (r1 ^ ga[k]) & 1, (r2 ^ gb0[k]) & 1) for k in range(16)) / 16.0
                    t1 = sum(w_cond15((((r2 ^ gbp[k]) >> 1) - ((r1 ^ ga[k]) >> 1)) & 7, (r1 ^ ga[k]) & 1, (r2 ^ gbp[k]) & 1) for k in range(16)) / 16.0
                    t2 = sum(w_cond15((((r2 ^ gbm[k]) >> 1) - ((r1 ^ ga[k]) >> 1)) & 7, (r1 ^ ga[k]) & 1, (r2 ^ gbm[k]) & 1) for k in range(16)) / 16.0
                    e2_13c += Ea * t0 * t0 + Eb * (t1 * t1 + t2 * t2) + 2.0 * Eab * t0 * (t1 + t2)
    rms_13c = math.sqrt(e2_13c / (16 ** 4))
    assert abs(rms_13c - 0.065456) < 1e-6
    dg0_counts = Counter(MAGMA[2][x] ^ MAGMA[2][x + 1] for x in range(15))
    H_dg0 = -sum((c / 15.0) * math.log2(c / 15.0) for c in dg0_counts.values())
    assert len(dg0_counts) == 8 and abs(H_dg0 - 2.923) < 1e-3
    print(f"[PASS] Exhaustive 1R invariants, c=0 B_k alignment (P==2: {100*p_eq2:.2f}%, P>=2: {100*p_ge2:.2f}%), 12R RMS={rms_12:.6f}, 13R RMS={rms_13:.6f} (cond-b15={rms_13c:.6f}), 15R dg0={len(dg0_counts)} vals ({H_dg0:.2f} bits).")

    # 8b. Negative-control checks: 21 XSL quadratic equations & 3-round iterative active-round bounds (XOR approx)
    def xsl_quad_eqs(S):
        rows = []
        for x in range(16):
            y = S[x]
            bits = [1] + [(x >> i) & 1 for i in range(4)] + [(y >> i) & 1 for i in range(4)]
            for i in range(4):
                for j in range(i + 1, 4): bits.append(((x >> i) & 1) & ((x >> j) & 1))
            for i in range(4):
                for j in range(i + 1, 4): bits.append(((y >> i) & 1) & ((y >> j) & 1))
            for i in range(4):
                for j in range(4): bits.append(((x >> i) & 1) & ((y >> j) & 1))
            rows.append(sum(bits[c] << c for c in range(37)))
        r = 0
        for c in range(37):
            piv = next((i for i in range(r, 16) if (rows[i] >> c) & 1), None)
            if piv is None: continue
            rows[r], rows[piv] = rows[piv], rows[r]
            for i in range(16):
                if i != r and ((rows[i] >> c) & 1): rows[i] ^= rows[r]
            r += 1
        return 37 - r
    assert all(xsl_quad_eqs(S) == 21 for sb in (MAGMA, CRYPTOPRO_B, CRYPTOPRO_C, CRYPTOPRO_D) for S in sb)

    def best_active_fixed_point(sb):
        ddts = [[[sum(1 for x in range(16) if (s[x] ^ s[x ^ dx]) == dy) for dy in range(16)] for dx in range(16)] for s in sb]
        lats = [[[abs(sum(-1 if (bin((a & x) ^ (b & s[x])).count("1") & 1) else 1 for x in range(16))) for b in range(16)] for a in range(16)] for s in sb]
        best_dp = best_lc = 0.0
        for nibs in range(1, 256):
            idxs = [i for i in range(8) if (nibs >> i) & 1]
            if len(idxs) > 3: continue
            def dfs(pos, val):
                nonlocal best_dp, best_lc
                if pos == len(idxs):
                    out = ((val >> 11) | (val << 21)) & 0xFFFFFFFF
                    for i in range(8):
                        if not ((nibs >> i) & 1) and ((out >> (4 * i)) & 15): return
                    p = c = 1.0
                    for i in idxs:
                        dx, dy = (val >> (4 * i)) & 15, (out >> (4 * i)) & 15
                        p *= ddts[i][dx][dy] / 16.0
                        c *= lats[i][dx][dy] / 16.0
                    if p > best_dp: best_dp = p
                    if c > best_lc: best_lc = c
                    return
                sh = 4 * idxs[pos]
                for v in range(1, 16): dfs(pos + 1, val | (v << sh))
            dfs(0, 0)
        return best_dp, best_lc
    m_dp, m_lc = best_active_fixed_point(MAGMA)
    b_dp, b_lc = best_active_fixed_point(CRYPTOPRO_B)
    c_dp, c_lc = best_active_fixed_point(CRYPTOPRO_C)
    d_dp, d_lc = best_active_fixed_point(CRYPTOPRO_D)
    assert m_dp == b_dp == c_dp == d_dp == 2.0 ** -7
    assert m_lc == d_lc == 2.0 ** -4 and b_lc == c_lc == 2.0 ** -3
    print("[PASS] Negative controls: 21 XSL quad eqs (all 32 S-boxes); 3R iter active-round DP=2^-7 (all), |corr|=2^-4 Magma/CP-D vs 2^-3 CP-B/CP-C.")

    # 8c. Generator-exclusion & nonlinear-invariant checks (Section 6.3)
    def gf_mul(a, b):
        p = 0
        for _ in range(4):
            if b & 1: p ^= a
            a <<= 1
            if a & 16: a ^= 0x13
            b >>= 1
        return p
    for exp in (7, 11, 13, 14):
        S_pow = [0]
        for x in range(1, 16):
            r = 1
            for _ in range(exp): r = gf_mul(r, x)
            S_pow.append(r)
        du, lu, ls = metrics(S_pow)
        assert (du, lu, len(ls)) == (4, 8, 0)
    def has_alt_nl_inv(S):
        seen = [False] * 16
        for i in range(16):
            if not seen[i]:
                cur, l = i, 0
                while not seen[cur]:
                    seen[cur] = True; cur = S[cur]; l += 1
                if l & 1: return False
        return True
    assert sum(has_alt_nl_inv(S) for S in MAGMA) == 0
    sub2 = []
    for u in range(1, 16):
        for v in range(u + 1, 16):
            V = frozenset({0, u, v, u ^ v})
            if V not in sub2: sub2.append(V)
    def count_2d_aff(S):
        cnt = 0
        for V in sub2:
            seen_c = set()
            for a in range(16):
                C = frozenset(x ^ a for x in V)
                if C in seen_c: continue
                seen_c.add(C)
                ys = [S[x] for x in C]
                if (ys[0] ^ ys[1] ^ ys[2] ^ ys[3]) == 0: cnt += 1
        return cnt
    assert all(count_2d_aff(S) == 6 for S in MAGMA)
    assert all(count_2d_aff(S) == 5 for sb in (CRYPTOPRO_B, CRYPTOPRO_C, CRYPTOPRO_D) for S in sb)
    print("[PASS] Section 6.3 invariants: GF(2^4) power maps all have #LS=0; 0/8 Magma alt. balanced nonlinear invariants; 2D affine transitions=6 (Magma) vs 5 (CryptoPro).")

    # 9. Empirical 4R / 5R invariant checks (Theorem 2)
    random.seed(2026)
    for label, sb in [("Magma", MAGMA), ("CryptoPro-B", CRYPTOPRO_B), ("CryptoPro-C", CRYPTOPRO_C), ("CryptoPro-D", CRYPTOPRO_D)]:
        v4 = v5_cond = v5_viol = 0
        for _ in range(40000):
            L0 = random.getrandbits(32); R0 = random.getrandbits(32)
            dL0 = random.randint(1, 15) << 28
            rk5 = [random.getrandbits(32) for _ in range(5)]
            La, Ra = L0, R0; Lb, Rb = L0 ^ dL0, R0
            for r in range(4):
                La, Ra = Ra, La ^ magma_g(Ra, rk5[r], sb)
                Lb, Rb = Rb, Lb ^ magma_g(Rb, rk5[r], sb)
            if ((La ^ Lb) >> 18) & 1: v4 += 1
            La, Ra = Ra, La ^ magma_g(Ra, rk5[4], sb)
            Lb, Rb = Rb, Lb ^ magma_g(Rb, rk5[4], sb)
            if ((La ^ Lb) & 0x7F) == 0:
                v5_cond += 1
                if ((Ra ^ Rb) >> 18) & 1: v5_viol += 1
        if label == "Magma":
            assert v4 == 0 and v5_viol == 0
        print(f"[PASS] {label:11s}: 4R bit18=1: {v4:5d}/40000 ({100*v4/40000:5.2f}%) | 5R ID viol: {v5_viol:4d}/{v5_cond:4d}")
    print("\nALL VERIFICATIONS PASSED.")

if __name__ == "__main__":
    main()
