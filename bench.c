/* bench.c -- Harness de benchmarking paralelo de hashing de contrasenas.
 *
 * Objetivo (del enunciado del curso): CARACTERIZACION DE RENDIMIENTO.
 *   NO se recuperan credenciales reales. Se hashean "candidatos" sinteticos
 *   (bloques de 16 bytes derivados de un indice) y se mide cuantos hashes por
 *   segundo logra cada algoritmo, en secuencial y en paralelo con OpenMP.
 *
 * El programa corre UNA configuracion por invocacion y escribe UNA fila CSV.
 * El script run_experiments.sh orquesta los barridos; plot_results.py
 * calcula speedup/eficiencia y dibuja las graficas.
 *
 * Columnas CSV:
 *   exp,algo,mode,n,iters,threads,reps,time_s,throughput_hps,checksum
 *
 *   - exp      : etiqueta del experimento (strong|weak|size|cost|adhoc),
 *                la pone el script para poder separar las graficas
 *   - mode     : seq (baseline, un hilo, sin OpenMP) o par (OpenMP)
 *   - time_s   : MEJOR tiempo de 'reps' repeticiones (reduce el ruido del SO)
 *   - checksum : XOR-fold de todos los hashes; debe ser IGUAL en seq y par
 *                para la misma (algo,n,iters) -> metrica de correctitud.
 */
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include "hashes.h"

#ifdef _OPENMP
#include <omp.h>
#endif

/* Semilla fija -> candidatos deterministas -> checksum reproducible. */
#define SEED 0xC0FFEEULL

static double now_s(void) {
#ifdef _OPENMP
    return omp_get_wtime();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
#endif
}

/* Candidato sintetico #i: 16 bytes deterministas (no es una contrasena real).
 * Usamos una mezcla barata para que el costo de generar NO domine al de
 * hashear (sobre todo con SHA-256, que es muy rapido). */
static inline void make_candidate(uint64_t i, uint8_t buf[16]) {
    uint64_t x = i;
    uint64_t y = SEED ^ (i * 0x9E3779B97F4A7C15ULL);
    memcpy(buf,     &x, 8);
    memcpy(buf + 8, &y, 8);
}

/* algo: 0 = SHA-256 (una pasada), 1 = PBKDF2-HMAC-SHA256 con 'iters'. */
static inline void hash_candidate(int algo, const uint8_t cand[16],
                                  uint32_t iters, uint8_t out[32]) {
    if (algo == 0) {
        sha256(cand, 16, out);
    } else {
        pbkdf2_hmac_sha256(cand, 16,
                           (const uint8_t *)"benchsalt", 9,
                           iters, out, 32);
    }
}

/* Corre una pasada completa (n hashes) y devuelve el checksum.
 * 'parallel' decide si se usa OpenMP. El tiempo se guarda en *time_out. */
static uint64_t run_once(int algo, size_t n, uint32_t iters,
                         int parallel, int threads, double *time_out) {
    uint64_t a0 = 0, a1 = 0, a2 = 0, a3 = 0;
    double t0 = now_s();

    if (parallel) {
#ifdef _OPENMP
        omp_set_num_threads(threads);
        #pragma omp parallel for schedule(static) \
                reduction(^:a0,a1,a2,a3)
#endif
        for (size_t i = 0; i < n; i++) {
            uint8_t cand[16], out[32];
            uint64_t w[4];
            make_candidate(i, cand);
            hash_candidate(algo, cand, iters, out);
            memcpy(w, out, 32);
            a0 ^= w[0]; a1 ^= w[1]; a2 ^= w[2]; a3 ^= w[3];
        }
    } else {
        for (size_t i = 0; i < n; i++) {
            uint8_t cand[16], out[32];
            uint64_t w[4];
            make_candidate(i, cand);
            hash_candidate(algo, cand, iters, out);
            memcpy(w, out, 32);
            a0 ^= w[0]; a1 ^= w[1]; a2 ^= w[2]; a3 ^= w[3];
        }
    }

    *time_out = now_s() - t0;
    return a0 ^ a1 ^ a2 ^ a3;
}

/* ---- Self-test: valida los algoritmos contra vectores de prueba oficiales.
 * Si esto falla, los numeros del benchmark no valdrian nada, asi que abortamos. */
static int hex_eq(const uint8_t *d, const char *hex) {
    char buf[65];
    for (int i = 0; i < 32; i++) sprintf(buf + 2*i, "%02x", d[i]);
    return strcmp(buf, hex) == 0;
}

static int selftest(void) {
    uint8_t d[32];
    int ok = 1;

    /* SHA-256 (NIST FIPS 180-4) */
    sha256((const uint8_t *)"abc", 3, d);
    ok &= hex_eq(d, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    sha256((const uint8_t *)"", 0, d);
    ok &= hex_eq(d, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    /* PBKDF2-HMAC-SHA256, P="password" S="salt" (vectores conocidos) */
    pbkdf2_hmac_sha256((const uint8_t *)"password", 8,
                       (const uint8_t *)"salt", 4, 1, d, 32);
    ok &= hex_eq(d, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
    pbkdf2_hmac_sha256((const uint8_t *)"password", 8,
                       (const uint8_t *)"salt", 4, 4096, d, 32);
    ok &= hex_eq(d, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");

    return ok;
}

static void usage(const char *p) {
    fprintf(stderr,
      "Uso: %s --algo sha256|pbkdf2 --mode seq|par --n N\n"
      "        [--iters IT] [--threads P] [--reps R] [--tag EXP]\n"
      "        [--header] [--selftest]\n", p);
}

int main(int argc, char **argv) {
    const char *algo_s = "sha256", *mode_s = "seq", *tag = "adhoc";
    size_t n = 1000000;
    uint32_t iters = 10000;
    int threads = 1, reps = 3;
    int want_header = 0, want_selftest = 0;

    for (int i = 1; i < argc; i++) {
        if      (!strcmp(argv[i], "--algo")    && i+1 < argc) algo_s  = argv[++i];
        else if (!strcmp(argv[i], "--tag")     && i+1 < argc) tag     = argv[++i];
        else if (!strcmp(argv[i], "--mode")    && i+1 < argc) mode_s  = argv[++i];
        else if (!strcmp(argv[i], "--n")       && i+1 < argc) n       = strtoull(argv[++i], 0, 10);
        else if (!strcmp(argv[i], "--iters")   && i+1 < argc) iters   = (uint32_t)strtoul(argv[++i], 0, 10);
        else if (!strcmp(argv[i], "--threads") && i+1 < argc) threads = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--reps")    && i+1 < argc) reps    = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--header"))   want_header   = 1;
        else if (!strcmp(argv[i], "--selftest")) want_selftest = 1;
        else { usage(argv[0]); return 1; }
    }

    if (want_header) {
        printf("exp,algo,mode,n,iters,threads,reps,time_s,throughput_hps,checksum\n");
        return 0;
    }

    /* La correctitud del algoritmo se verifica SIEMPRE antes de medir. */
    if (!selftest()) {
        fprintf(stderr, "ERROR: self-test fallo (algoritmo incorrecto). Abortando.\n");
        return 2;
    }
    if (want_selftest) { printf("selftest OK\n"); return 0; }

    int algo = strcmp(algo_s, "pbkdf2") == 0 ? 1 : 0;
    int parallel = strcmp(mode_s, "par") == 0 ? 1 : 0;
    if (!parallel) threads = 1;
    if (reps < 1) reps = 1;

    /* Tomamos el MEJOR (minimo) tiempo de 'reps' corridas. */
    double best = 1e30;
    uint64_t checksum = 0;
    for (int r = 0; r < reps; r++) {
        double t;
        checksum = run_once(algo, n, iters, parallel, threads, &t);
        if (t < best) best = t;
    }

    double thr = best > 0 ? (double)n / best : 0.0;
    printf("%s,%s,%s,%zu,%u,%d,%d,%.6f,%.2f,%016llx\n",
           tag, algo_s, mode_s, n, iters, threads, reps,
           best, thr, (unsigned long long)checksum);
    return 0;
}
