/*
 * 15-round (r = 0..14) single-key differential-linear key-recovery experiment
 * on RFC 8891 Magma (20.9 bits of key information: 15 direct subkey bits in
 * K_5[18:12], K_6[7:0] plus 5.9 bits of key relations in K_0, K_1, over 2^27
 * CPs and 2^21.0 valid candidates; 45.4% key class satisfying K_0[11:8] != 0xF,
 * constant bit-28 carry, and bit-1 parity alignment for Pi'_7(12) ^ Pi'_7(14) = 2).
 *
 * Dynamically restricts Delta g_0 to the exact reachable image of
 * Pi'_2(x) ^ Pi'_2(x + 1) for x in 0..14 (8 values for Magma) and uses each
 * cipher's own Pi'_7(x) ^ Pi'_7(x ^ 2) = 2 transition for fair top-round pairing
 * on CryptoPro-B ({5, 7}) and CryptoPro-D ({1, 3}).
 */
#include <math.h>
#include <omp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "magma_common.h"

static inline void enc_15r(uint32_t *L, uint32_t *R, const uint32_t K[8], const uint8_t sb[8][16]) {
    uint32_t l = *L, r = *R;
    for (int i = 0; i < 15; i++) {
        uint32_t nl = r;
        r = l ^ magma_g(r, K[i & 7], sb);
        l = nl;
    }
    *L = l;
    *R = r;
}

static void run_15r(const char *label, const uint8_t sb[8][16], int nkeys, int nstructs) {
    /* Locate this cipher's own Pi'_7(x) ^ Pi'_7(x ^ 2) = 2 input pair. */
    int pair_x = -1;
    for (int x = 0; x < 16; x++) {
        if ((sb[7][x] ^ sb[7][x ^ 2]) == 2 && !(x & 2)) {
            pair_x = x;
            break;
        }
    }
    if (pair_x < 0) {
        printf("\n=== 15R Single-Key DL [%s]: skipped (no Pi'_7 Delta_x=2 -> Delta_y=2 pair) ===\n", label);
        return;
    }

    uint8_t f6_lut[256][256];
    for (int k6 = 0; k6 < 256; k6++) {
        for (int x = 0; x < 256; x++) {
            int s = (x + k6) & 255;
            f6_lut[k6][x] = (uint8_t)(((sb[0][s & 15] >> 1) & 7) | (sb[1][(s >> 4) & 15] << 3));
        }
    }

    uint8_t k5_valid[128][128], k5_ybit[128][128];
    for (int k5 = 0; k5 < 128; k5++) {
        int kg = k5 & 15;
        int k3 = (k5 >> 4) & 7;
        for (int a = 0; a < 128; a++) {
            int sa = (a & 15) + kg;
            if (sa == 15) {
                k5_valid[k5][a] = 0;
                k5_ybit[k5][a] = 0;
            } else {
                k5_valid[k5][a] = 1;
                k5_ybit[k5][a] = (uint8_t)((sb[4][((a >> 4) + k3 + (sa >> 4)) & 7] >> 3) & 1);
            }
        }
    }

    const uint8_t lhi_a_tbl[8] = {0, 1, 4, 5, 8, 9, 12, 13};
    uint8_t lhi_b_tbl[8];
    for (int c = 0; c < 8; c++) lhi_b_tbl[c] = (uint8_t)(lhi_a_tbl[c] ^ 2);

    /* Collect exact reachable Delta g_0 = Pi'_2(x) ^ Pi'_2(x + 1) for x in 0..14. */
    int dg0_seen[16] = {0};
    int dg0_list[15];
    int n_dg0 = 0;
    for (int x = 0; x < 15; x++) {
        int d = sb[2][x] ^ sb[2][x + 1];
        if (d > 0 && !dg0_seen[d]) {
            dg0_seen[d] = 1;
            dg0_list[n_dg0++] = d;
        }
    }

    uint16_t *cts = malloc((size_t)nstructs * 512 * sizeof(uint16_t));
    if (!cts) {
        fprintf(stderr, "Allocation failed\n");
        exit(1);
    }
    double inv_sqrt_tot = 1.0 / sqrt((double)nstructs * 16.0 * (15.0 * 15.0 / 256.0));

    printf("\n=== 15R Single-Key DL [%s] (pair {%d,%d}, %d valid dg0, 2^%.1f cand, 2^%.1f CPs, %d keys) ===\n",
           label, pair_x, pair_x ^ 2, n_dg0, log2((double)n_dg0 * 8.0 * 128.0 * 256.0),
           log2((double)nstructs * 512.0), nkeys);
    fflush(stdout);

    int ok_all = 0, ok_exact = 0, done_keys = 0;
    uint64_t kseed = 0x15151500ULL;
    while (done_keys < nkeys) {
        uint32_t K[8];
        for (int j = 0; j < 8; j++) K[j] = (uint32_t)splitmix64(&kseed);
        if (((K[0] >> 8) & 15) == 15) continue;

        uint32_t g0_0 = magma_g(0u, K[0], sb);
        uint32_t g0_1 = magma_g(0x100u, K[0], sb);
        int true_dg0 = (int)(((g0_0 ^ g0_1) >> 19) & 15);

        uint32_t r1_lo_hi = g0_0 & 0x0FFFFFFFu;
        uint32_t c28_0 = (uint32_t)(((uint64_t)(r1_lo_hi & 0x0F800000u) + (K[1] & 0x0FFFFFFFu)) >> 28);
        uint32_t c28_1 = (uint32_t)(((uint64_t)((r1_lo_hi & 0x0F800000u) | 0x007FFFFFu) + (K[1] & 0x0FFFFFFFu)) >> 28);
        if (c28_0 != c28_1) continue;

        uint32_t A = g0_0 >> 28;
        uint32_t B = ((K[1] >> 28) + c28_0) & 15;
        uint32_t y = ((uint32_t)pair_x - B) & 15;
        if (y & 2) continue;

        int true_lhi = (int)((y ^ A) & ~2u);
        int true_c = 0;
        for (int c = 0; c < 8; c++) if (lhi_a_tbl[c] == true_lhi) true_c = c;
        int true_k5 = (int)((K[5] >> 12) & 0x7F);
        int true_k6 = (int)(K[6] & 0xFF);

        double t0 = omp_get_wtime();
        #pragma omp parallel for schedule(static)
        for (int s = 0; s < nstructs; s++) {
            uint32_t base_lo = (uint32_t)s & 0x7FFFFu;
            uint16_t *dst = cts + (size_t)s * 512;
            for (int rbit = 0; rbit < 2; rbit++) {
                uint32_t r0 = rbit ? 0x100u : 0u;
                for (int lhi = 0; lhi < 16; lhi++) {
                    for (int lm = 0; lm < 16; lm++) {
                        uint32_t l = ((uint32_t)lhi << 28) | ((uint32_t)lm << 19) | base_lo;
                        uint32_t r = r0;
                        enc_15r(&l, &r, K, sb);
                        dst[(rbit << 8) | (lhi << 4) | lm] = (uint16_t)((l & 0xFFu)
                                                                        | (((r >> 12) & 0x7Fu) << 8)
                                                                        | (((l >> 30) & 1u) << 15));
                    }
                }
            }
        }
        double t1 = omp_get_wtime();

        double best_z = -1e9, true_z = 0.0;
        int best_dg0 = 0, best_c = 0, best_k5 = 0, best_k6 = 0;

        #pragma omp parallel
        {
            int16_t *bal_h = malloc((size_t)n_dg0 * 16384 * sizeof(int16_t));
            double lbz = -1e9;
            int lbd = 0, lbc = 0, lbk5 = 0, lbk6 = 0;

            #pragma omp for schedule(dynamic, 4)
            for (int task = 0; task < 2048; task++) {
                int k6 = task >> 3;
                int c = task & 7;
                int la = lhi_a_tbl[c], lb = lhi_b_tbl[c];
                const uint8_t *fl6 = f6_lut[k6];
                memset(bal_h, 0, (size_t)n_dg0 * 16384 * sizeof(int16_t));

                for (int s = 0; s < nstructs; s++) {
                    const uint16_t *p1 = cts + (size_t)s * 512 + (la << 4);
                    const uint16_t *p2 = cts + (size_t)s * 512 + 256 + (lb << 4);
                    uint8_t a1[16], b1[16], a2[16], b2[16];
                    for (int m = 0; m < 16; m++) {
                        uint16_t u1 = p1[m], u2 = p2[m];
                        a1[m] = (uint8_t)(((u1 >> 8) & 0x7Fu) ^ fl6[u1 & 0xFFu]);
                        b1[m] = (uint8_t)(u1 >> 15);
                        a2[m] = (uint8_t)(((u2 >> 8) & 0x7Fu) ^ fl6[u2 & 0xFFu]);
                        b2[m] = (uint8_t)(u2 >> 15);
                    }
                    for (int di = 0; di < n_dg0; di++) {
                        int d = dg0_list[di];
                        int16_t *bh = bal_h + (di << 14);
                        for (int m = 0; m < 16; m++) {
                            int w = m ^ d;
                            bh[((int)a1[m] << 7) | a2[w]] += (b1[m] ^ b2[w]) ? -1 : +1;
                        }
                    }
                }

                for (int di = 0; di < n_dg0; di++) {
                    int d = dg0_list[di];
                    const int16_t *bh = bal_h + (di << 14);
                    for (int k5 = 0; k5 < 128; k5++) {
                        const uint8_t *val = k5_valid[k5];
                        const uint8_t *yb = k5_ybit[k5];
                        int64_t bal = 0;
                        for (int a = 0; a < 128; a++) {
                            if (!val[a]) continue;
                            uint8_t ya = yb[a];
                            const int16_t *br = bh + (a << 7);
                            for (int b = 0; b < 128; b++) {
                                if (!val[b]) continue;
                                bal += (ya ^ yb[b]) ? -br[b] : br[b];
                            }
                        }
                        double z = (double)bal * inv_sqrt_tot;
                        if (d == true_dg0 && c == true_c && k5 == true_k5 && k6 == true_k6) {
                            #pragma omp critical
                            { true_z = z; }
                        }
                        if (z > lbz) {
                            lbz = z;
                            lbd = d;
                            lbc = c;
                            lbk5 = k5;
                            lbk6 = k6;
                        }
                    }
                }
            }
            free(bal_h);
            #pragma omp critical
            {
                if (lbz > best_z) {
                    best_z = lbz;
                    best_dg0 = lbd;
                    best_c = lbc;
                    best_k5 = lbk5;
                    best_k6 = lbk6;
                }
            }
        }
        double t2 = omp_get_wtime();

        int d5 = abs(best_k5 - true_k5);
        if (d5 > 64) d5 = 128 - d5;
        int ok = (best_dg0 == true_dg0 && best_c == true_c && best_k6 == true_k6 && d5 <= 1);
        int ex = (best_dg0 == true_dg0 && best_c == true_c && best_k6 == true_k6 && d5 == 0);
        ok_all += ok;
        ok_exact += ex;
        printf("  key %d: true=(d%x,c%d,k5=%02x,k6=%02x) z=%+5.1f | best=(d%x,c%d,k5=%02x,k6=%02x) z=%+5.1f | %s (gen=%.1fs sc=%.1fs)\n",
               done_keys, true_dg0, true_c, true_k5, true_k6, true_z,
               best_dg0, best_c, best_k5, best_k6, best_z,
               ex ? "EXACT" : (ok ? "NEAR" : "MISS"), t1 - t0, t2 - t1);
        fflush(stdout);
        done_keys++;
    }

    free(cts);
    printf("  Summary [%s]: exact=%d/%d, within +-1=%d/%d\n", label, ok_exact, nkeys, ok_all, nkeys);
}

int main(void) {
    /* 262,144 structures x 512 CPs = 2^27 chosen plaintexts (2^22 exact pairs) */
    run_15r("Magma (TC26-Z)", MAGMA, 8, 262144);
    run_15r("CryptoPro-B",    CP_B,  2, 262144);
    run_15r("CryptoPro-D",    CP_D,  2, 262144);
    return 0;
}
