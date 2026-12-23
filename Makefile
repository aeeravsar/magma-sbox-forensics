CC      = gcc
CFLAGS  = -O3 -Wall -Wextra -fopenmp
LDFLAGS = -lm

ALL_BINS = bin/scan_11r_resonance \
           bin/verify_12r_bayes \
           bin/verify_13r_bayes \
           bin/verify_14r_skdl \
           bin/verify_15r_skdl \
           bin/verify_dfla_13r_deep

.PHONY: all verify scan bayes keyrec dfla figure paper clean

all: $(ALL_BINS)

bin:
	mkdir -p bin

bin/%: code/src/%.c code/src/magma_common.h | bin
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

verify:
	python3 code/verify_algebra.py

figure:
	python3 code/plot_fig2.py

scan: bin/scan_11r_resonance
	./bin/scan_11r_resonance

bayes: bin/verify_12r_bayes bin/verify_13r_bayes
	./bin/verify_12r_bayes
	./bin/verify_13r_bayes

keyrec: bin/verify_14r_skdl bin/verify_15r_skdl
	./bin/verify_14r_skdl
	./bin/verify_15r_skdl

dfla: bin/verify_dfla_13r_deep
	./bin/verify_dfla_13r_deep

paper:
	cd paper && pdflatex -interaction=nonstopmode -halt-on-error magma_sbox_forensics.tex >/dev/null \
	         && pdflatex -interaction=nonstopmode -halt-on-error magma_sbox_forensics.tex >/dev/null \
	         && rm -f magma_sbox_forensics.aux magma_sbox_forensics.log magma_sbox_forensics.out

clean:
	rm -rf bin code/__pycache__
