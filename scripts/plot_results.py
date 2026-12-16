#!/usr/bin/env python3
"""plot_results.py -- Analiza results.csv y genera las graficas del reporte.

Solo depende de matplotlib (pip install matplotlib). No usa pandas ni numpy
para mantener las dependencias al minimo.

Produce, en figures/:
  - correctness.txt           verificacion seq==par (metrica de correctitud)
  - strong_speedup.png        speedup vs # hilos (con linea ideal)
  - strong_efficiency.png     eficiencia vs # hilos
  - strong_throughput.png     throughput (hashes/s) vs # hilos
  - size_throughput.png       throughput vs tamano del problema (SHA-256)
  - cost_sweep.png            throughput vs iteraciones de PBKDF2
  - weak_scaling.png          tiempo vs # hilos (ideal = plano)
"""
import csv, os, sys
import matplotlib
matplotlib.use("Agg")            # backend sin pantalla (sirve en Colab/servidor)
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CSV  = os.path.join(ROOT, "results.csv")
FIG  = os.path.join(ROOT, "figures")
os.makedirs(FIG, exist_ok=True)

def load(path):
    rows = []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            r["n"]       = int(r["n"])
            r["iters"]   = int(r["iters"])
            r["threads"] = int(r["threads"])
            r["time_s"]  = float(r["time_s"])
            r["throughput_hps"] = float(r["throughput_hps"])
            rows.append(r)
    return rows

def sel(rows, **kw):
    out = rows
    for k, v in kw.items():
        out = [r for r in out if r[k] == v]
    return out

def save(name):
    p = os.path.join(FIG, name)
    plt.tight_layout(); plt.savefig(p, dpi=130); plt.close()
    print("  ->", os.path.relpath(p, ROOT))

# ---------------------------------------------------------------- correctitud
def check_correctness(rows):
    """Para cada (algo,n,iters) todos los checksums (seq y par) deben coincidir."""
    groups = {}
    for r in rows:
        groups.setdefault((r["algo"], r["n"], r["iters"]), set()).add(r["checksum"])
    lines, ok = [], True
    for (algo, n, it), cks in sorted(groups.items()):
        passed = len(cks) == 1
        ok &= passed
        lines.append(f"[{'PASS' if passed else 'FAIL'}] algo={algo} n={n} iters={it} "
                     f"-> {len(cks)} checksum(s) distinto(s)")
    summary = ("CORRECTITUD: TODOS los resultados paralelos coinciden con el "
               "secuencial.\n" if ok else
               "CORRECTITUD: HAY DISCREPANCIAS (ver abajo).\n")
    text = summary + "\n".join(lines) + "\n"
    with open(os.path.join(FIG, "correctness.txt"), "w") as f:
        f.write(text)
    print(text)
    return ok

# ------------------------------------------------------------- strong scaling
def plot_strong(rows):
    data = sel(rows, exp="strong")
    algos = sorted({r["algo"] for r in data})

    # speedup y eficiencia (baseline = tiempo secuencial de ese algo)
    for metric in ("speedup", "efficiency"):
        plt.figure(figsize=(6, 4))
        maxp = 1
        for algo in algos:
            base = sel(data, algo=algo, mode="seq")
            if not base:
                continue
            t_seq = base[0]["time_s"]
            par = sorted(sel(data, algo=algo, mode="par"), key=lambda r: r["threads"])
            xs = [r["threads"] for r in par]
            sp = [t_seq / r["time_s"] for r in par]
            ys = sp if metric == "speedup" else [s / p for s, p in zip(sp, xs)]
            plt.plot(xs, ys, "o-", label=algo)
            maxp = max(maxp, *(xs or [1]))
        if metric == "speedup":
            plt.plot([1, maxp], [1, maxp], "k--", alpha=.5, label="ideal")
            plt.ylabel("Speedup  (T_seq / T_par)")
        else:
            plt.axhline(1.0, ls="--", color="k", alpha=.5, label="ideal")
            plt.ylabel("Eficiencia  (speedup / hilos)")
        plt.xlabel("# de hilos")
        plt.title(f"Strong scaling: {metric}")
        plt.legend(); plt.grid(True, alpha=.3)
        save(f"strong_{metric}.png")

    # throughput vs hilos
    plt.figure(figsize=(6, 4))
    for algo in algos:
        par = sorted(sel(data, algo=algo, mode="par"), key=lambda r: r["threads"])
        plt.plot([r["threads"] for r in par],
                 [r["throughput_hps"] for r in par], "o-", label=algo)
    plt.xlabel("# de hilos"); plt.ylabel("Throughput (hashes/s)")
    plt.title("Strong scaling: throughput")
    plt.legend(); plt.grid(True, alpha=.3); plt.yscale("log")
    save("strong_throughput.png")

# --------------------------------------------------------------- size scaling
def plot_size(rows):
    data = sel(rows, exp="size", algo="sha256")
    if not data:
        return
    plt.figure(figsize=(6, 4))
    for mode in ("seq", "par"):
        d = sorted(sel(data, mode=mode), key=lambda r: r["n"])
        if d:
            plt.plot([r["n"] for r in d],
                     [r["throughput_hps"] for r in d], "o-", label=mode)
    plt.xlabel("Tamano del problema (# candidatos)")
    plt.ylabel("Throughput (hashes/s)")
    plt.title("Size scaling (SHA-256)")
    plt.legend(); plt.grid(True, alpha=.3)
    save("size_throughput.png")

# ------------------------------------------------------------------ cost sweep
def plot_cost(rows):
    data = sel(rows, exp="cost", algo="pbkdf2")
    if not data:
        return
    plt.figure(figsize=(6, 4))
    for mode in ("seq", "par"):
        d = sorted(sel(data, mode=mode), key=lambda r: r["iters"])
        if d:
            plt.plot([r["iters"] for r in d],
                     [r["throughput_hps"] for r in d], "o-", label=mode)
    plt.xlabel("Iteraciones de PBKDF2 (factor de costo)")
    plt.ylabel("Throughput (hashes/s)")
    plt.title("Impacto del factor de costo (PBKDF2)")
    plt.legend(); plt.grid(True, alpha=.3)
    save("cost_sweep.png")

# ---------------------------------------------------------------- weak scaling
def plot_weak(rows):
    data = sorted(sel(rows, exp="weak"), key=lambda r: r["threads"])
    if not data:
        return
    plt.figure(figsize=(6, 4))
    plt.plot([r["threads"] for r in data],
             [r["time_s"] for r in data], "o-", label="tiempo medido")
    t1 = data[0]["time_s"]
    plt.axhline(t1, ls="--", color="k", alpha=.5, label="ideal (plano)")
    plt.xlabel("# de hilos (trabajo por hilo constante)")
    plt.ylabel("Tiempo (s)")
    plt.title("Weak scaling (SHA-256)")
    plt.legend(); plt.grid(True, alpha=.3)
    save("weak_scaling.png")

def main():
    if not os.path.exists(CSV):
        print("No existe results.csv. Corre scripts/run_experiments.sh primero.")
        sys.exit(1)
    rows = load(CSV)
    print("Filas leidas:", len(rows))
    print("\n== Verificacion de correctitud ==")
    check_correctness(rows)
    print("== Graficas ==")
    plot_strong(rows)
    plot_size(rows)
    plot_cost(rows)
    plot_weak(rows)
    print("\nListo. Revisa la carpeta figures/.")

if __name__ == "__main__":
    main()
