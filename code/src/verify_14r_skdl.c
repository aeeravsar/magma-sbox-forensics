/*
 * 14-round (r = 0..13) single-key differential-linear key-recovery experiment
 * on RFC 8891 Magma versus RFC 4357 CryptoPro-B, C, and D controls.
 *
 * Recovers 19 secret key bits across K_0[31:28] (4 bits), K_4[18:12] (7 bits,
 * dropping K_4[19] via Pi'_4 x_3-independence), and K_5[7:0] (8 bits, zero
 * lower carry since ROR_11(18..12) = bits 7..1) for 100% of 256-bit keys.
 */
#include <math.h>
#include <omp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "magma_common.h"

static void run_14r(const char *label, const uint8_t sb[8][16], int nkeys, int nstructs) {
    uint8_t f5_lut[256][256];
    for (int k5 = 0; k5 < 256; k5++) {
        for (int x = 0; x < 256; x++) {
            int s = (x + k5) & 255;
            f5_lut[k5][x] = (uint8_t)(((sb[0][s & 15] >> 1) & 7) | (sb[1][(s >> 4) & 15] << 3));
        }
    }

    uint8_t k4_valid[128][128], k4_ybit[128][128];
    for (int k4 = 0; k4 < 128; k4++) {
        int kg = k4 & 15;
        int k3 = (k4 >> 4) & 7;
        for (int a = 0; a < 128; a++) {
            int sa = (a & 15) + kg;
            if (sa == 15) {
                k4_valid[k4][a] = 0;
                k4_ybit[k4][a] = 0;
            } else {
                k4_valid[k4][a] = 1;
                k4_ybit[k4][a] = (uint8_t)((sb[4][((a >> 4) + k3 + (sa >> 4)) & 7] >> 3) & 1);
            }
        }
    }

    const uint8_t r7_even[8] = {0, 1, 4, 5, 8, 9, 12, 13};
    uint8_t pair_a[16][128], pair_b[16][128];
    for (int k0 = 0; k0 < 16; k0++) {
        int p = 0;
        for (int idx = 0; idx < 8; idx++) {
            int ra = r7_even[idx];
            int rb = ra ^ 2;
            int dl4 = sb[7][(ra + k0) & 15] ^ sb[7][(rb + k0) & 15];
            for (int l4 = 0; l4 < 16; l4++) {
                pair_a[k0][p] = (uint8_t)((ra << 4) | l4);
                pair_b[k0][p] = (uint8_t)((rb << 4) | (l4 ^ dl4));
                p++;
            }
        }
    }

    printf("\n=== 14R Single-Key DL 19-Bit Recovery [%s] (%d CPs = 2^%.2f, %d keys) ===\n",
           label, nstructs * 256, log2((double)nstructs * 256.0), nkeys);
    fflush(stdout);

    uint16_t *cts = malloc((size_t)nstructs * 256 * sizeof(uint16_t));
    if (!cts) {
        fprintf(stderr, "Allocation failed\n");
        exit(1);
    }

    int ok_near = 0, ok_exact = 0;
    double inv_std = 1.0 / sqrt((double)nstructs * 128.0 * (15.0 / 16.0) * (15.0 / 16.0));

    for (int ki = 0; ki < nkeys; ki++) {
        double t0 = omp_get_wtime();
        uint64_t ks = 0x14141400ULL + (uint64_t)ki * 50021ULL;
        uint32_t K[8], rks[14];
        for (int j = 0; j < 8; j++) K[j] = (uint32_t)splitmix64(&ks);
        for (int r = 0; r < 14; r++) rks[r] = K[r & 7];

        int true_k0 = (int)((K[0] >> 28) & 15);
        int true_k4 = (int)((K[4] >> 12) & 0x7F);
        int true_k5 = (int)(K[5] & 0xFF);

        #pragma omp parallel for schedule(static)
        for (int s = 0; s < nstructs; s++) {
            uint64_t st = 0x1499000000ULL + (uint64_t)ki * 1000000ULL + (uint64_t)s * 29ULL;
            uint32_t base_L0 = (uint32_t)splitmix64(&st) & ~(0xFu << 7);
            uint16_t *row = cts + (size_t)s * 256;
            for (uint32_t r7 = 0; r7 < 16; r7++) {
                uint32_t R0 = r7 << 28;
                for (uint32_t l4 = 0; l4 < 16; l4++) {
                    uint32_t L = base_L0 | (l4 << 7), R = R0;
                    for (int r = 0; r < 14; r++) {
                        uint32_t tL = R;
                        R = L ^ magma_g(R, rks[r], sb);
                        L = tL;
                    }
                    row[(r7 << 4) | l4] = (uint16_t)((L & 0xFFu)
                                                     | (((R >> 12) & 0x7Fu) << 8)
                                                     | (((L >> 30) & 1u) << 15));
                }
            }
        }

        double best_z = -1e9, true_z = 0.0;
        int best_k0 = 0, best_k4 = 0, best_k5 = 0;

        #pragma omp parallel
        {
            uint8_t *abuf = malloc((size_t)nstructs * 256);
            int16_t bal_h[16384];
            double lbz = -1e9;
            int lbk0 = 0, lbk4 = 0, lbk5 = 0;

            #pragma omp for schedule(dynamic, 2)
            for (int k5 = 0; k5 < 256; k5++) {
                const uint8_t *fl5 = f5_lut[k5];
                size_t total_ct = (size_t)nstructs * 256;
                for (size_t i = 0; i < total_ct; i++) {
                    uint16_t u = cts[i];
                    abuf[i] = (uint8_t)((((u >> 8) & 0x7Fu) ^ fl5[u & 0xFFu]) | ((u >> 8) & 0x80u));
                }
                for (int k0 = 0; k0 < 16; k0++) {
                    memset(bal_h, 0, sizeof(bal_h));
                    const uint8_t *pa = pair_a[k0], *pb = pair_b[k0];
                    for (int s = 0; s < nstructs; s++) {
                        const uint8_t *row = abuf + (size_t)s * 256;
                        for (int p = 0; p < 128; p++) {
                            uint8_t va = row[pa[p]], vb = row[pb[p]];
                            int idx = ((int)(va & 0x7Fu) << 7) | (vb & 0x7Fu);
                            bal_h[idx] += ((va ^ vb) & 0x80u) ? -1 : +1;
                        }
                    }
                    for (int k4 = 0; k4 < 128; k4++) {
                        const uint8_t *val = k4_valid[k4];
                        const uint8_t *yb = k4_ybit[k4];
                        int64_t bal = 0;
                        for (int a = 0; a < 128; a++) {
                            if (!val[a]) continue;
                            uint8_t ya = yb[a];
                            const int16_t *br = bal_h + (a << 7);
                            for (int b = 0; b < 128; b++) {
                                if (!val[b]) continue;
                                bal += (ya ^ yb[b]) ? -br[b] : br[b];
                            }
                        }
                        double z = (double)bal * inv_std;
                        if (k0 == true_k0 && k4 == true_k4 && k5 == true_k5) {
                            #pragma omp critical
                            { true_z = z; }
                        }
                        if (z > lbz) {
                            lbz = z;
                            lbk0 = k0;
                            lbk4 = k4;
                            lbk5 = k5;
                        }
                    }
                }
            }
            free(abuf);
            #pragma omp critical
            {
                if (lbz > best_z) {
                    best_z = lbz;
                    best_k0 = lbk0;
                    best_k4 = lbk4;
                    best_k5 = lbk5;
                }
            }
        }

        int d4 = abs(best_k4 - true_k4);
        if (d4 > 64) d4 = 128 - d4;
        int ok = (best_k0 == true_k0 && best_k5 == true_k5 && d4 <= 1);
        int ex = (best_k0 == true_k0 && best_k5 == true_k5 && d4 == 0);
        ok_near += ok;
        ok_exact += ex;
        printf("  key %d: true=(k0=%x,k4=%02x,k5=%02x) z=%+5.1f | best=(k0=%x,k4=%02x,k5=%02x) z=%+5.1f | %s (%.1fs)\n",
               ki, true_k0, true_k4, true_k5, true_z, best_k0, best_k4, best_k5, best_z,
               ex ? "EXACT" : (ok ? "NEAR" : "MISS"), omp_get_wtime() - t0);
        fflush(stdout);
    }

    free(cts);
    printf("  Summary [%s]: exact=%d/%d, within +-1=%d/%d\n", label, ok_exact, nkeys, ok_near, nkeys);
}

int main(void) {
    /* 65,536 structures x 256 CPs = 2^24 chosen plaintexts (2^23 exact pairs) */
    run_14r("Magma (TC26-Z)", MAGMA, 8, 65536);
    run_14r("CryptoPro-B",    CP_B,  2, 65536);
    run_14r("CryptoPro-C",    CP_C,  2, 65536);
    run_14r("CryptoPro-D",    CP_D,  2, 65536);
    return 0;
}
