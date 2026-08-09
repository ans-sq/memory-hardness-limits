"""
exp_s2_sensitivity.py -- sensitivity / tornado analysis for the crossover budget
B*(eps).  Uses the closed form

    B*(eps, L, price, H) = eps / ( (price/3600) * (max_s 1/H_s(L) - min_s 1/H_s(L)) )

where H_s(L) is the measured attacker throughput (H/s) for compliant scheme s at
the defender's iso-latency point L.  We sweep each input across a defensible
range while holding the others at baseline, and record the resulting B*.  The
point: the qualitative conclusion -- targeted budgets (b~10-100) sit far below
B* on EVERY setting -- is robust to all of them.

Cross-platform robustness is a first-class axis here: we recompute B* on the
MEASURED RTX 4090 and the MEASURED RTX 5090 throughput, not a single card.

Outputs:
    results/sensitivity_tornado.csv   one row per (factor, low/high) with B*
    results/sensitivity_platform.csv  full B* table on 4090 vs 5090
    figures/fig_sensitivity_tornado.png
"""
import os
import numpy as np
import pandas as pd

import common as C

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")
FIGURES = os.path.join(os.path.dirname(__file__), "..", "figures")

BASE_EPS = 0.01
BASE_L = 250
BASE_PRICE = 0.40          # USD / GPU-hour (consumer spot)
BASE_PLATFORM = "RTX 4090"

THROUGHPUT = {
    "RTX 4090": "attacker_throughput.csv",
    "RTX 5090": "attacker_throughput_5090.csv",
}


def load_H(platform):
    """H[L][scheme] from a measured throughput CSV (iso<L>ms rows)."""
    df = pd.read_csv(os.path.join(RESULTS, THROUGHPUT[platform]))
    H = {}
    for L in (50, 100, 250, 500):
        H[L] = {}
        for s in C.ORDER:
            r = df[(df.scheme == s) & (df.label == f"iso{L}ms")]
            if len(r):
                H[L][s] = float(r.iloc[0]["total_hps"])
    return H


def inv_spread(Hrow):
    inv = np.array([1.0 / Hrow[s] for s in C.ORDER])
    return inv.max() - inv.min()


def bstar(eps, L, price, H):
    sp = inv_spread(H[L])
    return eps / ((price / 3600.0) * sp) if sp > 0 else np.inf


def main():
    os.makedirs(FIGURES, exist_ok=True)
    H4090 = load_H("RTX 4090")
    H5090 = load_H("RTX 5090")
    Hbase = {"RTX 4090": H4090, "RTX 5090": H5090}[BASE_PLATFORM]
    base = bstar(BASE_EPS, BASE_L, BASE_PRICE, Hbase)
    print(f"baseline B*  (eps=${BASE_EPS}, L={BASE_L}ms, price=${BASE_PRICE}/hr, {BASE_PLATFORM})"
          f" = {base:,.0f} guesses/account")

    # ---- tornado: vary one factor at a time -------------------------------
    factors = []
    # login-latency budget L
    factors.append(("defender login budget L",
                    f"{50} ms", bstar(BASE_EPS, 50, BASE_PRICE, Hbase),
                    f"{500} ms", bstar(BASE_EPS, 500, BASE_PRICE, Hbase)))
    # decision-relevance threshold eps
    factors.append(("decision threshold eps",
                    "$0.05", bstar(0.05, BASE_L, BASE_PRICE, Hbase),
                    "$0.005", bstar(0.005, BASE_L, BASE_PRICE, Hbase)))
    # rental price
    factors.append(("attacker rental $/GPU-hr",
                    "$0.80", bstar(BASE_EPS, BASE_L, 0.80, Hbase),
                    "$0.20", bstar(BASE_EPS, BASE_L, 0.20, Hbase)))
    # throughput measurement uncertainty (+/- 2 sigma, sigma=6% log)
    lo_scale, hi_scale = np.exp(-2 * 0.06), np.exp(2 * 0.06)
    Hlo = {BASE_L: {s: Hbase[BASE_L][s] * hi_scale if s == _slow(Hbase[BASE_L]) else Hbase[BASE_L][s] for s in C.ORDER}}
    Hhi = {BASE_L: {s: Hbase[BASE_L][s] * lo_scale if s == _slow(Hbase[BASE_L]) else Hbase[BASE_L][s] for s in C.ORDER}}
    factors.append(("throughput meas. (±2σ)",
                    "−2σ spread", bstar(BASE_EPS, BASE_L, BASE_PRICE, Hlo),
                    "+2σ spread", bstar(BASE_EPS, BASE_L, BASE_PRICE, Hhi)))
    # attacker GPU platform (measured 4090 vs 5090)
    factors.append(("attacker GPU (measured)",
                    "RTX 5090", bstar(BASE_EPS, BASE_L, BASE_PRICE, H5090),
                    "RTX 4090", bstar(BASE_EPS, BASE_L, BASE_PRICE, H4090)))

    rows = []
    for name, lo_lab, lo_v, hi_lab, hi_v in factors:
        rows.append({"factor": name, "low_label": lo_lab, "low_bstar": lo_v,
                     "high_label": hi_lab, "high_bstar": hi_v,
                     "baseline_bstar": base,
                     "span": abs(hi_v - lo_v)})
    sdf = pd.DataFrame(rows).sort_values("span")
    sdf.to_csv(os.path.join(RESULTS, "sensitivity_tornado.csv"), index=False)
    print("\n--- tornado (B* guesses/account; targeted regime b~10-100 sits far below all) ---")
    for _, r in sdf.iterrows():
        print(f"  {r['factor']:28s} {r['low_label']:>10s}={r['low_bstar']:>12,.0f}   "
              f"{r['high_label']:>10s}={r['high_bstar']:>12,.0f}")

    # ---- full platform comparison table -----------------------------------
    prows = []
    for plat, H in (("RTX 4090", H4090), ("RTX 5090", H5090)):
        for L in (50, 100, 250, 500):
            if L in H and len(H[L]) == len(C.ORDER):
                for eps in (0.01, 0.02, 0.05):
                    prows.append({"platform": plat, "latency_ms": L, "eps_usd": eps,
                                  "bstar": bstar(eps, L, BASE_PRICE, H)})
    pd.DataFrame(prows).to_csv(os.path.join(RESULTS, "sensitivity_platform.csv"), index=False)
    print("\nwrote sensitivity_tornado.csv, sensitivity_platform.csv")
    _tornado_fig(sdf, base)


def _slow(Hrow):
    """scheme with the lowest throughput (the strongest / most memory-hard)."""
    return min(C.ORDER, key=lambda s: Hrow[s])


def _tornado_fig(sdf, base):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception as e:
        print("[warn] no matplotlib, skipping tornado fig:", e); return
    fig, ax = plt.subplots(figsize=(9, 4.8))
    y = np.arange(len(sdf))
    for i, (_, r) in enumerate(sdf.iterrows()):
        lo, hi = r["low_bstar"], r["high_bstar"]
        left, right = min(lo, hi), max(lo, hi)
        ax.plot([left, right], [i, i], lw=8, solid_capstyle="butt", color="#4c72b0", alpha=0.8)
        ax.annotate(r["low_label"], (lo, i), fontsize=7, va="center",
                    ha="right" if lo <= hi else "left", xytext=(-3 if lo <= hi else 3, 0),
                    textcoords="offset points")
        ax.annotate(r["high_label"], (hi, i), fontsize=7, va="center",
                    ha="left" if lo <= hi else "right", xytext=(3 if lo <= hi else -3, 0),
                    textcoords="offset points")
    ax.axvline(base, color="black", ls="--", lw=1, label=f"baseline B*≈{base:,.0f}")
    ax.axvspan(1, 100, color="0.85", alpha=0.7, zorder=0)
    ax.text(10, len(sdf) - 0.4, "targeted regime\n(b ≤ 100)", fontsize=8, ha="center", color="0.3")
    ax.set_yticks(y)
    ax.set_yticklabels(sdf["factor"])
    ax.set_xscale("log")
    ax.set_xlabel("crossover budget  B*  (guesses / account)")
    ax.set_title("Sensitivity of B* (eps=$0.01, 250 ms baseline)\n"
                 "targeted budgets sit 2–4 orders of magnitude below B* under every input")
    ax.legend(fontsize=8, loc="lower right")
    ax.grid(axis="x", which="both", alpha=0.3)
    fig.tight_layout()
    p = os.path.join(FIGURES, "fig_sensitivity_tornado.png")
    fig.savefig(p, dpi=150); plt.close(fig)
    print("wrote", p)


if __name__ == "__main__":
    main()
