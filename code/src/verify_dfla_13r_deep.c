/*
 * 13-round-deep (r_f = 19) single-bit statistical fault-linear experiment
 * on unmodified full 32-round RFC 8891 Magma versus RFC 4357 CryptoPro-B, C, D.
 *
 * Injects Delta L_19 = 2^29 at round 19 (13 rounds before the ciphertext) and
 * peels RFC 8891 round 31 (K_0[7:0], zero lower carry) and round 30
 * (K_1[18:12], dropping K_1[19] via Pi'_4 x_3-independence) to recover 15
 * secret key bits in 2^21 faults (2^15 key-guess space).
 */
#include <math.h>
#include <omp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "magma_common.h"

static inline uint32_t rk_sched(const uint32_t K[8], int r) {
    return (r < 24) ? K[r & 7] : K[7 - (r & 7)];
}

static inline void magma_enc32_fault(uint32_t *L, uint32_t *R, const uint32_t K[8],
                                     const uint8_t sb[8][16], int r_f, uint32_t fault_L) {
    uint32_t l = *L, r = *R;
    for (int i = 0; i < 31; i++) {
        if (i == r_f) l ^= fault_L;
        uint32_t nl = r;
        r = l ^ magma_g(r, rk_sched(K, i), sb);
        l = nl;
    }
    if (31 == r_f) l ^= fault_L;
    l ^= magma_g(r, K[0], sb);
    *L = l;
    *R = r;
}

static void run_dfla_13r_deep(const char *label, const uint8_t sb[8][16], int r_f, int nfaults, int nkeys) {
    uint8_t f0_lut[256][256];
    for (int k0 = 0; k0 < 256; k0++) {
        for (int x = 0; x < 256; x++) {
            int s = (x + k0) & 255;
            f0_lut[k0][x] = (uint8_t)(((sb[0][s & 15] >> 1) & 7) | (sb[1][(s >> 4) & 15] << 3));
        }
    }

    int8_t k1_sign[128][128];
    for (int k1 = 0; k1 < 128; k1++) {
        int kg = k1 & 15;
        int k3 = (k1 >> 4) & 7;
        for (int a = 0; a < 128; a++) {
            int sa = (a & 15) + kg;
            if (sa == 15) {
                k1_sign[k1][a] = 0;
            } else {
                int y = (sb[4][((a >> 4) + k3 + (sa >> 4)) & 7] >> 3) & 1;
                k1_sign[k1][a] = y ? -1 : +1;
            }
        }
    }

    uint16_t *c1_pack = malloc((size_t)nfaults * sizeof(uint16_t));
    uint16_t *c2_pack = malloc((size_t)nfaults * sizeof(uint16_t));
    if (!c1_pack || !c2_pack) {
        fprintf(stderr, "Allocation failed\n");
        exit(1);
    }

    int hit_exact = 0, hit_near = 0;
    printf("\n=== 13R-Deep DFLA on 32-Round RFC 8891 [%s] (r_f=%d, 2^%.0f faults, %d keys) ===\n",
           label, r_f, log2((double)nfaults), nkeys);
    fflush(stdout);

    for (int ki = 0; ki < nkeys; ki++) {
        double t0 = omp_get_wtime();
        uint64_t ks = 0x32190000ULL + (uint64_t)ki * 100003ULL;
        uint32_t K[8];
        for (int j = 0; j < 8; j++) K[j] = (uint32_t)splitmix64(&ks);
        int true_k0 = (int)(K[0] & 0xFFu);
        int true_k1 = (int)((K[1] >> 12) & 0x7Fu);

        #pragma omp parallel for schedule(static)
        for (int i = 0; i < nfaults; i++) {
            uint64_t st = 0x9932190000ULL + (uint64_t)ki * 10000000ULL + (uint64_t)i * 17ULL;
            uint64_t pt = splitmix64(&st);
            uint32_t l1 = (uint32_t)(pt >> 32), r1 = (uint32_t)pt;
            uint32_t l2 = l1, r2 = r1;
            magma_enc32_fault(&l1, &r1, K, sb, -1, 0);
            magma_enc32_fault(&l2, &r2, K, sb, r_f, 1u << 29);
            c1_pack[i] = (uint16_t)((r1 & 0xFFu) | (((l1 >> 12) & 0x7Fu) << 8) | (((r1 >> 30) & 1u) << 15));
            c2_pack[i] = (uint16_t)((r2 & 0xFFu) | (((l2 >> 12) & 0x7Fu) << 8) | (((r2 >> 30) & 1u) << 15));
        }

        double best_z = -1e9, true_z = 0.0;
        int best_k0 = 0, best_k1 = 0;

        #pragma omp parallel
        {
            double lb = -1e9;
            int bk0 = 0, bk1 = 0;
            int H[128][128], cnt[128][128];

            #pragma omp for schedule(static)
            for (int k0 = 0; k0 < 256; k0++) {
                memset(H, 0, sizeof(H));
                memset(cnt, 0, sizeof(cnt));
                const uint8_t *lut = f0_lut[k0];
                for (int i = 0; i < nfaults; i++) {
                    uint16_t p1 = c1_pack[i], p2 = c2_pack[i];
                    int a1 = ((p1 >> 8) & 127) ^ lut[p1 & 255];
                    int a2 = ((p2 >> 8) & 127) ^ lut[p2 & 255];
                    int sgn = ((p1 ^ p2) >> 15) ? -1 : +1;
                    H[a1][a2] += sgn;
                    cnt[a1][a2] += 1;
                }
                for (int k1 = 0; k1 < 128; k1++) {
                    int score = 0, used = 0;
                    const int8_t *sk = k1_sign[k1];
                    for (int a1 = 0; a1 < 128; a1++) {
                        int s1 = sk[a1];
                        if (!s1) continue;
                        int row_s = 0, row_u = 0;
                        const int *Hr = H[a1], *Cr = cnt[a1];
                        for (int a2 = 0; a2 < 128; a2++) {
                            int s2 = sk[a2];
                            if (!s2) continue;
                            row_s += Hr[a2] * s2;
                            row_u += Cr[a2];
                        }
                        score += s1 * row_s;
                        used += row_u;
                    }
                    double z = (used > 0) ? ((double)score / sqrt((double)used)) : 0.0;
                    if (k0 == true_k0 && k1 == true_k1) {
                        #pragma omp critical
                        { true_z = z; }
                    }
                    if (z > lb) {
                        lb = z;
                        bk0 = k0;
                        bk1 = k1;
                    }
                }
            }
            #pragma omp critical
            {
                if (lb > best_z) {
                    best_z = lb;
                    best_k0 = bk0;
                    best_k1 = bk1;
                }
            }
        }

        double dt = omp_get_wtime() - t0;
        int ex = (best_k0 == true_k0 && best_k1 == true_k1);
        int nr = (best_k0 == true_k0 && (best_k1 >> 4) == (true_k1 >> 4)
                  && abs((best_k1 & 15) - (true_k1 & 15)) <= 1);
        hit_exact += ex;
        hit_near += nr;
        printf("  key %d: true=(k0=%02x,k1=%02x) z=%+5.1f | best=(k0=%02x,k1=%02x) z=%+5.1f | %s (%.2fs)\n",
               ki, true_k0, true_k1, true_z, best_k0, best_k1, best_z,
               ex ? "EXACT" : (nr ? "NEAR" : "MISS"), dt);
        fflush(stdout);
    }

    free(c1_pack);
    free(c2_pack);
    printf("  Summary [%s]: exact=%d/%d, within +-1=%d/%d\n", label, hit_exact, nkeys, hit_near, nkeys);
}

int main(void) {
    const uint32_t tv_K[8] = {
        0xffeeddccu, 0xbbaa9988u, 0x77665544u, 0x33221100u,
        0xf0f1f2f3u, 0xf4f5f6f7u, 0xf8f9fafbu, 0xfcfdfeffu
    };
    uint32_t tv_L = 0xfedcba98u, tv_R = 0x76543210u;
    magma_enc32_fault(&tv_L, &tv_R, tv_K, MAGMA, -1, 0);
    uint64_t tv_out = ((uint64_t)tv_L << 32) | tv_R;
    if (tv_out != 0x4ee901e5c2d8ca3dULL) {
        fprintf(stderr, "RFC 8891 Appendix A.4 vector mismatch: got %016llx\n",
                (unsigned long long)tv_out);
        return 1;
    }
    printf("[PASS] RFC 8891 Appendix A.4 full 32-round vector: 0x%016llx\n",
           (unsigned long long)tv_out);

    const int NFAULTS = 1 << 21;
    run_dfla_13r_deep("Magma (TC26-Z)", MAGMA, 19, NFAULTS, 8);
    run_dfla_13r_deep("CryptoPro-B",    CP_B,  19, NFAULTS, 4);
    run_dfla_13r_deep("CryptoPro-C",    CP_C,  19, NFAULTS, 4);
    run_dfla_13r_deep("CryptoPro-D",    CP_D,  19, NFAULTS, 4);
    return 0;
}
