#!/usr/bin/env python3
"""Regenerates paper/figures/fig2_dl_decay.pdf from scan_11r_resonance.c measurements."""
import math
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

# Panel (a): 4R-11R bias |Pr - 1/2| for dL_0 = 2^29 on the stronger active resonance bit
# (N = 8,000,000 RFC 8891 random-key pairs per cipher; reproduced by bin/scan_11r_resonance).
ROUNDS = ["R4\n(b18)", "R5\n(b30)", "R6\n(b18)", "R7\n(b18)", "R8\n(b30)", "R9\n(b30)", "R10\n(b18)", "R11\n(b30)"]
DECAY = {
    "Magma (TC26-Z, 2015)": [0.50000, 0.35718, 0.24841, 0.28857, 0.13170, 0.03877, 0.02192, 0.00323],
    "CryptoPro-B (2006)":   [0.34374, 0.10855, 0.14436, 0.12799, 0.06243, 0.00201, 0.00670, 0.00032],
    "CryptoPro-C (2006)":   [0.24967, 0.10170, 0.07649, 0.13890, 0.06639, 0.00188, 0.00279, 0.00026],
    "CryptoPro-D (2006)":   [0.18761, 0.02152, 0.04051, 0.08608, 0.02423, 0.00022, 0.00073, 0.00033],
}

# Panel (b): Confirmed 11-round global-optimum single-bit bias (N = 32,000,000 fresh pairs).
BAR_LABELS = ["Magma\n(b29->b30)", "CryptoPro-B\n(b18->b18)", "CryptoPro-C\n(b15->b11)", "CryptoPro-D\n(b16->b11)"]
BAR_VALUES = [3.056, 1.273, 1.191, 0.607]  # x 10^-3

def main():
    plt.rcParams.update({
        "font.family": "serif",
        "font.size": 8.5,
        "axes.labelsize": 8.5,
        "axes.titlesize": 8.8,
        "xtick.labelsize": 7.3,
        "ytick.labelsize": 7.8,
        "legend.fontsize": 7.1,
    })

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.15, 2.75), gridspec_kw={"width_ratios": [1.22, 1.05]})

    x = list(range(len(ROUNDS)))
    styles = [
        ("Magma (TC26-Z, 2015)", "#1f3b5c", "-",  "o", 1.9, 4.6),
        ("CryptoPro-B (2006)",   "#4d4d4d", "--", "s", 1.2, 3.8),
        ("CryptoPro-C (2006)",   "#7a7a7a", "-.", "^", 1.2, 4.0),
        ("CryptoPro-D (2006)",   "#a6a6a6", ":",  "d", 1.2, 3.8),
    ]
    for name, color, ls, mk, lw, ms in styles:
        ax1.plot(x, DECAY[name], color=color, linestyle=ls, marker=mk, linewidth=lw, markersize=ms, label=name)

    noise_3sig = 3.0 / (2.0 * math.sqrt(8e6))
    ax1.axhline(noise_3sig, color="#666666", linestyle=":", linewidth=1.0, zorder=1,
                label=r"$3\sigma$ noise floor ($N = 8\times 10^6$)")

    ax1.set_yscale("log")
    ax1.set_ylim(5e-5, 1.15)
    ax1.set_xlim(-0.35, 7.35)
    ax1.set_xticks(x)
    ax1.set_xticklabels(ROUNDS)
    ax1.set_ylabel(r"Differential-linear bias $|\Pr - \frac{1}{2}|$")
    ax1.set_title(r"(a) Resonance-bit bias for $\Delta L_0 = 2^{29}$ (Rounds 4 to 11)")
    ax1.grid(axis="y", color="#e0e0e0", linewidth=0.5)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.legend(loc="lower left", frameon=True, facecolor="white", edgecolor="#cccccc", framealpha=0.95, handlelength=2.0, labelspacing=0.32)

    bx = list(range(len(BAR_LABELS)))
    colors = ["#1f3b5c", "#737373", "#969696", "#bdbdbd"]
    bars = ax2.bar(bx, BAR_VALUES, width=0.58, color=colors, edgecolor="#222222", linewidth=0.7)
    for bar, val in zip(bars, BAR_VALUES):
        ax2.text(bar.get_x() + bar.get_width() / 2.0, val + 0.08, f"{val:.2f}",
                 ha="center", va="bottom", fontsize=8.0,
                 fontweight="bold" if val > 3.0 else "normal", color="#111111")

    ax2.set_ylim(0, 3.65)
    ax2.set_xticks(bx)
    ax2.set_xticklabels([lbl.replace("->", "\u2192") for lbl in BAR_LABELS])
    ax2.set_ylabel(r"Confirmed 11R peak bias ($\times 10^{-3}$)")
    ax2.set_title(r"(b) Confirmed 11R global optima ($N = 32\times 10^6$)")
    ax2.grid(axis="y", color="#e0e0e0", linewidth=0.5)
    ax2.set_axisbelow(True)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    plt.tight_layout(w_pad=1.6)
    out_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "paper", "figures", "fig2_dl_decay.pdf")
    fig.savefig(out_path, bbox_inches="tight")
    print(f"Wrote {out_path}")

if __name__ == "__main__":
    main()
