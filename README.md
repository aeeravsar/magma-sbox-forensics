# Magma S-Box Forensics

Paper and reproducible verification code for:

> **Reverse-Engineering the Magma and GOST2 S-Boxes: Shared-Core Construction and Linear-Structure Regressions**
> Ahmet Eren Eravşar (`er@eravsar.org`), December 2026

## Contents

- `paper/magma_sbox_forensics.pdf`: Compiled 12-page paper (`paper/magma_sbox_forensics.tex` source, `paper/figures/fig2_dl_decay.pdf` vector figure).
- `code/verify_algebra.py`: Standard-library Python 3 verifier for all algebraic decompositions, statistical bounds, RFC 8891 test vectors, negative controls, exact 12R/13R Bayes RMS and 15R $\Delta g_0$ checks, and 1R to 5R invariants (Sections 2 to 6 and Appendix B).
- `code/plot_fig2.py`: Matplotlib script generating `paper/figures/fig2_dl_decay.pdf`.
- `code/src/`: Shared header (`magma_common.h`) and six C/OpenMP programs reproducing Figure 2, Tables 3 and 4, and Section 6.2 against RFC 4357 CryptoPro-B, C, and D controls.

## Quick Start

Requires Python 3 (plus `matplotlib` for `make figure`), GCC with OpenMP (`-O3 -Wall -Wextra -fopenmp`), and TeX Live (`pdflatex`) if rebuilding the PDF:

```bash
make verify   # runs code/verify_algebra.py (~2 min)
make all      # builds all six C/OpenMP binaries into bin/
make figure   # regenerates paper/figures/fig2_dl_decay.pdf
make paper    # rebuilds paper/magma_sbox_forensics.pdf
make clean    # removes compiled binaries
```

Run the C/OpenMP experiments selectively depending on available CPU cores:

```bash
make scan     # Figure 2: 4R-11R bias decay and exhaustive 32x32 11R scan
make bayes    # Table 3: 12R W_opt (2^28 pairs) and 13R W_13R (2^30 pairs)
make keyrec   # Table 4: 14R (2^24 CPs) and 15R (2^27 CPs) single-key recovery
make dfla     # Section 6.2: 13R-deep statistical fault experiment at r_f = 19 (2^21 faults)
```

## License

Code is released under the [MIT License](LICENSE).
