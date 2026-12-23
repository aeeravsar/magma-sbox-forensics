/*
 * Section 5.2 (Table 3): 12-Round Single-Key Bayes-Optimal Distinguisher (W_opt).
 * Compares Magma (b29 -> R12[30]) against RFC 4357 CryptoPro-B, C, and D evaluated
 * on each control's own global 32x32 optimal bit (plus CryptoPro-B on Magma's trail).
 * Zero key guesses; 2^28 = 268,435,456 pairs across 64 random 256-bit keys.
 */
#include <math.h>
#include <omp.h>
#include <stdio.h>
#include <stdlib.h>

#include "magma_common.h"

static void build_vals(double vals[16], const uint8_t sb[8][16], int out_bit, int *out_shift) {
    int rpos = (out_bit - 11 + 32) & 31;
    int sidx = rpos / 4, obit = rpos % 4;
    *out_shift = 4 * sidx;
    for (int d = 0; d < 16; d++) {
        int s = 0;
        for (int k = 0; k < 16; k++) {
            s += ((((sb[sidx][k] ^ sb[sidx][(k + d) & 15]) >> obit) & 1)) ? -1 : 1;
        }
        vals[d] = (double)s / 16.0;
    }
}

static void run_12r_sk_wopt(const char *label, const uint8_t sb[8][16],
                            int in_bit, int out_bit, int nkeys, int64_t per_key) {
    double vals[16];
    int shift;
    build_vals(vals, sb, out_bit, &shift);
    uint32_t mask_lo = shift ? ((1u << shift) - 1u) : 0u;
    double inv_lo = shift ? (1.0 / (double)(1ULL << shift)) : 0.0;
    uint32_t dL = 1u << in_bit;

    double sum_W = 0.0, sum_W2 = 0.0, sum_L = 0.0, sum_L2 = 0.0;
    #pragma omp parallel for reduction(+:sum_W,sum_W2,sum_L,sum_L2) schedule(static)
    for (int ki = 0; ki < nkeys; ki++) {
        uint64_t ks = 0x12121200ULL + (uint64_t)ki * 1000003ULL;
        uint32_t K[8];
        for (int j = 0; j < 8; j++) K[j] = (uint32_t)splitmix64(&ks);
        uint64_t rng = 0xabcdef00ULL ^ ((uint64_t)ki * 0x9e3779b97f4a7c15ULL);
        for (int64_t t = 0; t < per_key; t++) {
            uint64_t pt = splitmix64(&rng);
            uint32_t La = (uint32_t)(pt >> 32), Ra = (uint32_t)pt;
            uint32_t Lb = La ^ dL, Rb = Ra;
            for (int r = 0; r < 12; r++) {
                uint32_t rk = K[r & 7];
                uint32_t nLa = Ra; Ra = La ^ magma_g(Ra, rk, sb); La = nLa;
                uint32_t nLb = Rb; Rb = Lb ^ magma_g(Rb, rk, sb); Lb = nLb;
            }
            int y = (((Ra ^ Rb) >> out_bit) & 1) ? -1 : 1;
            int a = (La >> shift) & 15, b = (Lb >> shift) & 15;
            int d = (b - a) & 15;
            double delta = shift ? ((double)(int64_t)(Lb & mask_lo) - (double)(int64_t)(La & mask_lo)) * inv_lo : 0.0;
            double W = (delta >= 0.0) ? ((1.0 - delta) * vals[d] + delta * vals[(d + 1) & 15])
                                      : ((1.0 + delta) * vals[d] - delta * vals[(d - 1) & 15]);
            sum_W += W * y;
            sum_W2 += W * W;
            double L = (1.0 - 2.0 * fabs(delta)) * (((a ^ b) & 1) ? -1.0 : 1.0);
            sum_L += L * y;
            sum_L2 += L * L;
        }
    }
    double zW = sum_W / sqrt(sum_W2);
    double zL = sum_L / sqrt(sum_L2);
    printf("  12R SK %-24s (2^%2d->R12[%2d], 2^%.0f): W_opt=%+6.2fsig (cor=%+.6f) | lin_w=%+6.2fsig\n",
           label, in_bit, out_bit, log2((double)nkeys * (double)per_key), zW, sum_W / sum_W2, zL);
    fflush(stdout);
}

int main(void) {
    printf("=== 12R SINGLE-KEY BAYES-OPTIMAL W_opt (2^28 pairs, 64 keys, zero key guesses) ===\n");
    run_12r_sk_wopt("Magma (Pi'_4 b30)", MAGMA, 29, 30, 64, 1LL << 22);
    run_12r_sk_wopt("CP-B  (same b30)",  CP_B,  29, 30, 64, 1LL << 22);
    run_12r_sk_wopt("CP-B  (opt 18->18)",CP_B,  18, 18, 64, 1LL << 22);
    run_12r_sk_wopt("CP-C  (opt 18->17)",CP_C,  18, 17, 64, 1LL << 22);
    run_12r_sk_wopt("CP-D  (opt 16->11)",CP_D,  16, 11, 64, 1LL << 22);
    return 0;
}
