/*
 * Section 5.1 (Figure 2): Resonance-Bit Bias Decay (Rounds 4 to 11) and
 * Exhaustive 32 x 32 Global-Optimum Single-Bit Scan at 11 Rounds.
 *
 * Compares RFC 8891 Magma against RFC 4357 CryptoPro-B, C, and D using random
 * 256-bit keys under the RFC 8891 round key schedule (k_r = K_{r mod 8}).
 */
#include <math.h>
#include <omp.h>
#include <stdio.h>
#include <stdlib.h>

#include "magma_common.h"

static void run_decay_4r_to_11r(const char *label, const uint8_t sb[8][16], int64_t n_pairs) {
    uint64_t c18[12] = {0}, c30[12] = {0};

    #pragma omp parallel
    {
        int tid = omp_get_thread_num();
        uint64_t st = 0x2026abcd0000ULL + (uint64_t)tid * 0x9e3779b97f4a7c15ULL;
        uint64_t l18[12] = {0}, l30[12] = {0};

        #pragma omp for schedule(static)
        for (int64_t t = 0; t < n_pairs; t++) {
            uint32_t K[8];
            for (int j = 0; j < 8; j++) K[j] = (uint32_t)splitmix64(&st);
            uint64_t pt = splitmix64(&st);
            uint32_t La = (uint32_t)(pt >> 32), Ra = (uint32_t)pt;
            uint32_t Lb = La ^ (1u << 29), Rb = Ra;
            for (int r = 0; r < 11; r++) {
                uint32_t rk = K[r & 7];
                uint32_t nLa = Ra; Ra = La ^ magma_g(Ra, rk, sb); La = nLa;
                uint32_t nLb = Rb; Rb = Lb ^ magma_g(Rb, rk, sb); Lb = nLb;
                uint32_t dL = La ^ Lb;
                l18[r + 1] += (dL >> 18) & 1u;
                l30[r + 1] += (dL >> 30) & 1u;
            }
        }

        #pragma omp critical
        {
            for (int r = 1; r <= 11; r++) {
                c18[r] += l18[r];
                c30[r] += l30[r];
            }
        }
    }

    printf("  %-11s:", label);
    for (int r = 4; r <= 11; r++) {
        double b18 = fabs((double)c18[r] / (double)n_pairs - 0.5);
        double b30 = fabs((double)c30[r] / (double)n_pairs - 0.5);
        printf(" R%d=(%.5f,%.5f)", r, b18, b30);
    }
    printf("\n");
    fflush(stdout);
}

static void run_global_32x32_11r(const char *label, const uint8_t sb[8][16], int64_t per_inbit, int64_t confirm_pairs) {
    typedef struct { double score; int in_b; int out_b; } Cand;
    Cand top_mean[4] = {{-1.0, 0, 0}, {-1.0, 0, 0}, {-1.0, 0, 0}, {-1.0, 0, 0}};
    Cand top_rms[4]  = {{-1.0, 0, 0}, {-1.0, 0, 0}, {-1.0, 0, 0}, {-1.0, 0, 0}};
    int above_55sig = 0;
    const int scan_keys = 64;
    int64_t scan_per_key = per_inbit / scan_keys;
    int64_t scan_total = (int64_t)scan_keys * scan_per_key;
    double thresh = 5.5 / (2.0 * sqrt((double)scan_total));

    for (int in_bit = 0; in_bit < 32; in_bit++) {
        uint64_t cnt[32] = {0};
        double sum_b2[32] = {0.0};
        uint32_t dL0 = 1u << in_bit;

        #pragma omp parallel
        {
            uint64_t lcnt[32] = {0};
            double lb2[32] = {0.0};

            #pragma omp for schedule(static)
            for (int ki = 0; ki < scan_keys; ki++) {
                uint64_t ks = 0x32320000ULL + (uint64_t)in_bit * 1000003ULL + (uint64_t)ki * 99991ULL;
                uint32_t K[8];
                for (int j = 0; j < 8; j++) K[j] = (uint32_t)splitmix64(&ks);
                uint64_t st = 0x517cc1b727220a95ULL ^ ((uint64_t)in_bit * 1315423911ULL) ^ ((uint64_t)ki * 0x9e3779b97f4a7c15ULL);
                uint64_t kcnt[32] = {0};
                for (int64_t t = 0; t < scan_per_key; t++) {
                    uint64_t pt = splitmix64(&st);
                    uint32_t La = (uint32_t)(pt >> 32), Ra = (uint32_t)pt;
                    uint32_t Lb = La ^ dL0, Rb = Ra;
                    for (int r = 0; r < 11; r++) {
                        uint32_t rk = K[r & 7];
                        uint32_t nLa = Ra; Ra = La ^ magma_g(Ra, rk, sb); La = nLa;
                        uint32_t nLb = Rb; Rb = Lb ^ magma_g(Rb, rk, sb); Lb = nLb;
                    }
                    uint32_t dL = La ^ Lb;
                    for (int ob = 0; ob < 32; ob++) kcnt[ob] += (dL >> ob) & 1u;
                }
                for (int ob = 0; ob < 32; ob++) {
                    lcnt[ob] += kcnt[ob];
                    double bk = 0.5 - (double)kcnt[ob] / (double)scan_per_key;
                    lb2[ob] += bk * bk;
                }
            }

            #pragma omp critical
            {
                for (int ob = 0; ob < 32; ob++) {
                    cnt[ob] += lcnt[ob];
                    sum_b2[ob] += lb2[ob];
                }
            }
        }

        for (int ob = 0; ob < 32; ob++) {
            double bias = fabs((double)cnt[ob] / (double)scan_total - 0.5);
            double vdeb = (sum_b2[ob] / (double)scan_keys) - (0.25 / (double)scan_per_key);
            double rms = (vdeb > 0.0) ? sqrt(vdeb) : 0.0;
            if (bias > thresh) above_55sig++;
            for (int k = 0; k < 4; k++) {
                if (bias > top_mean[k].score) {
                    for (int m = 3; m > k; m--) top_mean[m] = top_mean[m - 1];
                    top_mean[k] = (Cand){bias, in_bit, ob};
                    break;
                }
            }
            for (int k = 0; k < 4; k++) {
                if (rms > top_rms[k].score) {
                    for (int m = 3; m > k; m--) top_rms[m] = top_rms[m - 1];
                    top_rms[k] = (Cand){rms, in_bit, ob};
                    break;
                }
            }
        }
    }

    /* Deduplicate top signed-mean and top fixed-key RMS candidates, then confirm on 64 fresh keys x 500k pairs. */
    Cand cands[8];
    int nc = 0;
    for (int src = 0; src < 2; src++) {
        const Cand *arr = src ? top_rms : top_mean;
        for (int k = 0; k < 4; k++) {
            int dup = 0;
            for (int j = 0; j < nc; j++) {
                if (cands[j].in_b == arr[k].in_b && cands[j].out_b == arr[k].out_b) { dup = 1; break; }
            }
            if (!dup) cands[nc++] = arr[k];
        }
    }

    double best_bias = -1.0, best_rms = -1.0;
    int best_in = 0, best_out = 0, best_pos = 0, rms_in = 0, rms_out = 0;
    int64_t per_key = confirm_pairs / 64;
    for (int k = 0; k < nc; k++) {
        uint64_t cnt = 0;
        double sum_b2 = 0.0;
        int pos_keys = 0;
        uint32_t dL0 = 1u << cands[k].in_b;
        int ob = cands[k].out_b;
        #pragma omp parallel for reduction(+:cnt,sum_b2,pos_keys) schedule(static)
        for (int ki = 0; ki < 64; ki++) {
            uint64_t ks = 0x99990000ULL + (uint64_t)ki * 1000003ULL + (uint64_t)k * 97ULL;
            uint32_t K[8];
            for (int j = 0; j < 8; j++) K[j] = (uint32_t)splitmix64(&ks);
            uint64_t rng = 0x11223344ULL ^ ((uint64_t)ki * 0x9e3779b97f4a7c15ULL);
            uint64_t loc = 0;
            for (int64_t t = 0; t < per_key; t++) {
                uint64_t pt = splitmix64(&rng);
                uint32_t La = (uint32_t)(pt >> 32), Ra = (uint32_t)pt;
                uint32_t Lb = La ^ dL0, Rb = Ra;
                for (int r = 0; r < 11; r++) {
                    uint32_t rk = K[r & 7];
                    uint32_t nLa = Ra; Ra = La ^ magma_g(Ra, rk, sb); La = nLa;
                    uint32_t nLb = Rb; Rb = Lb ^ magma_g(Rb, rk, sb); Lb = nLb;
                }
                loc += ((La ^ Lb) >> ob) & 1u;
            }
            cnt += loc;
            double bk = 0.5 - (double)loc / (double)per_key;
            sum_b2 += bk * bk;
            if (bk > 0.0) pos_keys++;
        }
        double c_bias = fabs((double)cnt / (double)confirm_pairs - 0.5);
        double var_debiased = (sum_b2 / 64.0) - (0.25 / (double)per_key);
        double rms = (var_debiased > 0.0) ? sqrt(var_debiased) : 0.0;
        if (c_bias > best_bias) {
            best_bias = c_bias;
            best_in = cands[k].in_b;
            best_out = cands[k].out_b;
            best_pos = pos_keys;
        }
        if (rms > best_rms) {
            best_rms = rms;
            rms_in = cands[k].in_b;
            rms_out = cands[k].out_b;
        }
    }

    double z = best_bias * 2.0 * sqrt((double)confirm_pairs);
    printf("  %-11s: peak mean b%2d->b%2d = %.6f (%.1fsig, pos=%d/64) | peak RMS b%2d->b%2d = %.6f | scan>5.5sig: %d\n",
           label, best_in, best_out, best_bias, z, best_pos, rms_in, rms_out, best_rms, above_55sig);
    fflush(stdout);
}

int main(void) {
    printf("=== FIGURE 2(a): 4R-11R RESONANCE BIAS FOR dL_0 = 2^29 (N = 8,000,000 pairs; b18, b30) ===\n");
    run_decay_4r_to_11r("Magma",       MAGMA, 8000000);
    run_decay_4r_to_11r("CryptoPro-B", CP_B,  8000000);
    run_decay_4r_to_11r("CryptoPro-C", CP_C,  8000000);
    run_decay_4r_to_11r("CryptoPro-D", CP_D,  8000000);

    printf("\n=== FIGURE 2(b): 32 x 32 11R SCAN (4M/bit) + 32M FRESH CONFIRMATION ===\n");
    run_global_32x32_11r("Magma",       MAGMA, 4000000, 32000000);
    run_global_32x32_11r("CryptoPro-B", CP_B,  4000000, 32000000);
    run_global_32x32_11r("CryptoPro-C", CP_C,  4000000, 32000000);
    run_global_32x32_11r("CryptoPro-D", CP_D,  4000000, 32000000);
    return 0;
}
