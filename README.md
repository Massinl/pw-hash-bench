# Parallel Password-Hash Benchmarking

**CIIC 5019 — High-Performance Computing · Proyecto #12**
Cristian J. Massini Pérez

Benchmark que compara un hash rápido (**SHA-256**) contra un KDF costoso
(**PBKDF2-HMAC-SHA256**), en versión **secuencial** vs **paralela (OpenMP)**.
Mide throughput, speedup, eficiencia y escalabilidad.


## Compilar
```bash
# macOS
brew install libomp
make mac

# Linux / Colab
make

# verificar correctitud
make test        # debe imprimir: selftest OK
```

## Correr
```bash
./scripts/run_experiments.sh        # genera results.csv
python3 scripts/plot_results.py     # genera figures/
```
Correr más grande (opcional):
```bash
SHA_N=20000000 PBK_N=6000 PBK_ITERS=1000 REPS=3 ./scripts/run_experiments.sh
```

## Archivos
- `hashes.c` / `hashes.h` — SHA-256, HMAC, PBKDF2 (C puro, sin dependencias)
- `bench.c` — benchmark (secuencial + OpenMP, self-test, salida CSV)
- `scripts/` — corre los experimentos y genera las gráficas
- `results.csv`, `figures/` — resultados

## Experimentos
Strong scaling, weak scaling, size scaling y cost sweep de PBKDF2.
Correctitud: el checksum paralelo debe ser igual al secuencial.