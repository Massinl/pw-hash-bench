# Makefile -- Parallel Password-Hash Benchmarking
#
#   make          build normal (Linux / Google Colab: gcc o clang con OpenMP)
#   make mac      build en macOS con Apple clang + libomp (brew install libomp)
#   make seq      build SIN OpenMP (solo para comparar/depurar el baseline)
#   make test     corre el self-test de correctitud
#   make clean    borra el binario

CC      ?= cc
CFLAGS  ?= -O3 -std=c11 -Wall -Wextra
OMP     ?= -fopenmp
SRC      = bench.c hashes.c

bench: $(SRC) hashes.h
	$(CC) $(CFLAGS) $(OMP) -o bench $(SRC)

# macOS: Apple clang no trae OpenMP; se instala con `brew install libomp`.
# Este target le pasa las rutas de libomp automaticamente.
mac: $(SRC) hashes.h
	$(CC) $(CFLAGS) -Xpreprocessor -fopenmp \
	  -I$(shell brew --prefix libomp)/include \
	  -L$(shell brew --prefix libomp)/lib -lomp \
	  -o bench $(SRC)

# Baseline sin paralelismo (sirve para verificar que seq no depende de OpenMP).
seq: $(SRC) hashes.h
	$(CC) $(CFLAGS) -o bench $(SRC)

test: bench
	./bench --selftest

clean:
	rm -f bench

.PHONY: mac seq test clean
