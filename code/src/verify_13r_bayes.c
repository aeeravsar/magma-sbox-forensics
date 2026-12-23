/*
 * Section 5.2 (Table 3): 13-Round Single-Key 2-Round Bayes Distinguisher (W_13R).
 * Uses Pi'_4 x_3-independence so all three input bits L_12[18:16] originate inside
 * a single S-box (Pi'_1) one round later, collapsing two rounds into an L2-resident table.
 * Zero key guesses; 2^30 = 1,073,741,824 pairs across 64 random 256-bit keys.
 */
#include <math.h>
#include <omp.h>
#include <stdio.h>
#include <stdlib.h>

#include "magma_common.h"

static float T13[16][16][8][8][3];

static void build_T13_b30(const uint8_t sb[8][16]) {
    double vals[16], w_lo[8];
    for (int d = 0; d < 16; d++) {
        int s = 0;
        for (int k = 0; k < 16; k++) {
            s += ((((sb[4][k] ^ sb[4][(k + d) & 15]) >> 3) & 1)) ? -1 : 1;
        }
        vals[d] = (double)s / 16.0;
    }
    for (int d = 0; d < 8; d++) {
        w_lo[d] = (2.0 / 3.0) * vals[d]
                + (1.0 / 6.0) * vals[(d + 1) & 15]
                + (1.0 / 6.0) * vals[(d + 15) & 15];
    }

    for (int la = 0; la < 16; la++) {
        for (int lb = 0; lb < 16; lb++) {
            for (int ra = 0; ra < 8; ra++) {
                for (int rb = 0; rb < 8; rb++) {
                    for (int dc = 0; dc < 3; dc++) {
                        int ca = (dc == 2) ? 1 : 0;
                        int cb = (dc == 1) ? 1 : 0;
                        double acc = 0.0;
                        for (int k1 = 0; k1 < 16; k1++) {
                            int ga = (sb[1][(la + k1 + ca) & 15] >> 1) & 7;
                            int gb = (sb[1][(lb + k1 + cb) & 15] >> 1) & 7;
                            int d = ((rb ^ gb) - (ra ^ ga)) & 7;
                            acc += w_lo[d];
                        }
                        T13[la][lb][ra][rb][dc] = (float)(acc / 16.0);
                    }
                }
            }
        }
    }
}

static void run_13r_sk(const char *label, const uint8_t sb[8][16], int nkeys, int64_t per_key) {
    build_T13_b30(sb);
    double sum_W = 0.0, sum_W2 = 0.0;
    #pragma omp parallel for reduction(+:sum_W,sum_W2) schedule(static)
    for (int ki = 0; ki < nkeys; ki++) {
        uint64_t ks = 0x13131300ULL + (uint64_t)ki * 1000003ULL;
        uint32_t K[8];
        for (int j = 0; j < 8; j++) K[j] = (uint32_t)splitmix64(&ks);
        uint64_t rng = 0x77130000ULL ^ ((uint64_t)ki * 0x9e3779b97f4a7c15ULL);
        for (int64_t t = 0; t < per_key; t++) {
            uint64_t pt = splitmix64(&rng);
            uint32_t La = (uint32_t)(pt >> 32), Ra = (uint32_t)pt;
            uint32_t Lb = La ^ (1u << 29), Rb = Ra;
            for (int r = 0; r < 13; r++) {
                uint32_t rk = K[r & 7];
                uint32_t nLa = Ra; Ra = La ^ magma_g(Ra, rk, sb); La = nLa;
                uint32_t nLb = Rb; Rb = Lb ^ magma_g(Rb, rk, sb); Lb = nLb;
            }
            int y = (((La ^ Lb) >> 30) & 1) ? -1 : 1;
            int la_hi = (La >> 4) & 15, lb_hi = (Lb >> 4) & 15;
            int ra3 = (Ra >> 16) & 7, rb3 = (Rb >> 16) & 7;
            double delta = (double)((int)(Lb & 15) - (int)(La & 15)) * 0.0625;
            double W = (delta >= 0.0)
                ? ((1.0 - delta) * T13[la_hi][lb_hi][ra3][rb3][0] + delta * T13[la_hi][lb_hi][ra3][rb3][1])
                : ((1.0 + delta) * T13[la_hi][lb_hi][ra3][rb3][0] - delta * T13[la_hi][lb_hi][ra3][rb3][2]);
            sum_W += W * y;
            sum_W2 += W * W;
        }
    }
    printf("  13R SK %-16s (2^29->L13[30], 2^%.0f pairs): W_13R = %+6.2fsig (cor=%+.6f)\n",
           label, log2((double)nkeys * (double)per_key), sum_W / sqrt(sum_W2), sum_W / sum_W2);
    fflush(stdout);
}

int main(void) {
    printf("=== 13R SINGLE-KEY 2-ROUND BAYES DISTINGUISHER W_13R (2^30 pairs, 64 keys) ===\n");
    run_13r_sk("Magma (TC26-Z)", MAGMA, 64, 1LL << 24);
    run_13r_sk("CryptoPro-B",    CP_B,  64, 1LL << 24);
    run_13r_sk("CryptoPro-C",    CP_C,  64, 1LL << 24);
    run_13r_sk("CryptoPro-D",    CP_D,  64, 1LL << 24);
    return 0;
}
