#!/usr/bin/env bash
# run_experiments.sh -- Orquesta todos los experimentos y genera results.csv
#
# Cada corrida del binario 'bench' escribe UNA fila CSV. Aqui barremos:
#   1) strong scaling : trabajo fijo, variamos # de hilos
#   2) size scaling   : variamos el tamano del problema (n)
#   3) cost sweep     : variamos el factor de costo de PBKDF2 (iteraciones)
#   4) weak scaling   : trabajo por hilo constante (n crece con los hilos)
#
# Tamanos por defecto: pensados para terminar en pocos minutos en una laptop.
# Para numeros "serios" en el reporte, subelos con variables de entorno, p.ej.:
#   SHA_N=40000000 PBK_N=80000 PBK_ITERS=4000 REPS=5 ./scripts/run_experiments.sh
set -eu

cd "$(dirname "$0")/.."              # raiz del proyecto
BIN=./bench
[ -x "$BIN" ] || { echo "No existe ./bench. Corre 'make' primero."; exit 1; }

OUT=results.csv

# ---- Detectar numero de cores (Linux: nproc, macOS: sysctl) -----------------
if command -v nproc >/dev/null 2>&1; then
    CORES=$(nproc)
else
    CORES=$(sysctl -n hw.ncpu 2>/dev/null || echo 4)
fi

# Lista de hilos: potencias de 2 hasta CORES, mas CORES si no es potencia de 2.
gen_threads() {
    local c=$1 t=1 list=""
    while [ "$t" -lt "$c" ]; do list="$list $t"; t=$((t*2)); done
    case " $list " in *" $c "*) : ;; *) list="$list $c";; esac
    echo "$list"
}
THREADS=$(gen_threads "$CORES")

# ---- Parametros (overridables por entorno) ----------------------------------
SHA_N=${SHA_N:-8000000}       # candidatos para SHA-256 (hash rapido)
PBK_N=${PBK_N:-20000}         # candidatos para PBKDF2 (hash caro)
PBK_ITERS=${PBK_ITERS:-1000}  # factor de costo base de PBKDF2
REPS=${REPS:-3}               # repeticiones; se reporta el mejor tiempo

echo "Cores detectados : $CORES"
echo "Lista de hilos   : $THREADS"
echo "SHA_N=$SHA_N  PBK_N=$PBK_N  PBK_ITERS=$PBK_ITERS  REPS=$REPS"
echo

$BIN --header > "$OUT"        # cabecera una sola vez

run() { echo "  $*"; $BIN "$@" --reps "$REPS" >> "$OUT"; }

# ---- 1) STRONG SCALING ------------------------------------------------------
# Trabajo total fijo; variamos los hilos. El baseline secuencial se mide 1 vez.
echo "[1/4] Strong scaling (SHA-256)"
run --tag strong --algo sha256 --mode seq --n "$SHA_N"
for p in $THREADS; do
    run --tag strong --algo sha256 --mode par --n "$SHA_N" --threads "$p"
done

echo "[1/4] Strong scaling (PBKDF2)"
run --tag strong --algo pbkdf2 --mode seq --n "$PBK_N" --iters "$PBK_ITERS"
for p in $THREADS; do
    run --tag strong --algo pbkdf2 --mode par --n "$PBK_N" --iters "$PBK_ITERS" --threads "$p"
done

# ---- 2) SIZE SCALING --------------------------------------------------------
# Variamos n (SHA-256) en secuencial y en paralelo al maximo de cores.
echo "[2/4] Size scaling (SHA-256)"
for frac in 1 2 4 8; do
    n=$((SHA_N / frac))
    run --tag size --algo sha256 --mode seq --n "$n"
    run --tag size --algo sha256 --mode par --n "$n" --threads "$CORES"
done

# ---- 3) COST SWEEP (impacto del parametro de costo de PBKDF2) ---------------
echo "[3/4] Cost sweep (PBKDF2)"
for it in 500 1000 2000 4000; do
    run --tag cost --algo pbkdf2 --mode seq --n "$PBK_N" --iters "$it"
    run --tag cost --algo pbkdf2 --mode par --n "$PBK_N" --iters "$it" --threads "$CORES"
done

# ---- 4) WEAK SCALING --------------------------------------------------------
# Trabajo POR HILO constante: n = BASE * p. Idealmente el tiempo se mantiene.
echo "[4/4] Weak scaling (SHA-256)"
BASE=$((SHA_N / CORES))
for p in $THREADS; do
    n=$((BASE * p))
    run --tag weak --algo sha256 --mode par --n "$n" --threads "$p"
done

echo
echo "Listo -> $OUT"
