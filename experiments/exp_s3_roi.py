"""
exp_s3_roi.py -- ground the decision-relevance threshold eps in the attacker's
ECONOMICS, so B*(eps) is not an arbitrary "one cent" knob.

The reviewer-facing question this answers: "why eps = $0.01?  why not $1, or
attacker ROI?"  Answer: eps is the per-account cost difference that is large
enough to change a RATIONAL attacker's go/no-go decision.  A rational attacker
proceeds against an account iff its expected value V (the price of a cracked
credential on the underground market) exceeds the cost of cracking it.  So:

  * The security-meaningful threshold is V, the per-account value, not a
    hand-picked cent.  Empirically V spans ~$1-$30 (median single stolen-record
    ad prices cluster around $6; see paper refs credprice, cybermarket).
  * Memory-hardness only changes the attacker's go/no-go if it can push the
    per-account COST across V for some account.  In the targeted regime the
    per-account cost of even the STRONGEST compliant hash at b=100 guesses is
    ~5 orders of magnitude below V, so the hash NEVER flips the decision.
  * Equivalently, even if we set eps to the FULL street value of an account
    ($6, or $30 for a premium account), B*(eps=V) is still millions of guesses
    -- far above the ~100-guess targeted operating point.  The qualitative
    conclusion is therefore robust across the entire plausible value range, not
    an artefact of eps=$0.01.

Closed form (same as exp_s1 / exp_s2):
    B*(eps, L) = eps / [ (price/3600) * (max_s 1/H_s(L) - min_s 1/H_s(L)) ]

Outputs:
    results/roi_bstar.csv      B*(eps) over a value-spanning eps grid, per L
    results/roi_headroom.json  per-account cost vs value headroom at b=100
    figures/fig_roi.png        B*(eps) vs eps with the credential-value band
                               shaded and the targeted operating point marked
"""
import json
import os

import numpy as np
import pandas as pd

import common as C

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")
FIGURES = os.path.join(os.path.dirname(__file__), "..", "figures")

USD_PER_GPU_HOUR = 0.40           # consumer RTX-4090-class spot, 2026 (mirrors exp_s1/s2)
USD_PER_SEC = USD_PER_GPU_HOUR / 3600.0
PRIMARY_L = 250
TARGETED_B = 100                  # PassLLM-class operating point

# Per-account value of a cracked credential V (USD), literature-anchored:
#   median single stolen-record darknet ad price ~ $6, with a defensible
#   $1-$30 working range (refs credprice, cybermarket; consistent with the
#   value-of-a-cracked-password figures in blockiecon).  These are the eps
#   anchors that carry an economic meaning, replacing the bare $0.01.
V_LOW, V_MED, V_HIGH = 1.0, 6.0, 30.0

# eps grid spanning sub-cent commodity creds up to a premium account's value.
EPS_GRID = [0.001, 0.01, 0.10, 1.0, V_MED, V_HIGH, 100.0]


def load_H():
    """H[L][scheme] from the measured RTX 4090 throughput (iso<L>ms rows)."""
    df = pd.read_csv(os.path.join(RESULTS, "attacker_throughput.csv"))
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


def bstar(eps, Hrow, price=USD_PER_GPU_HOUR):
    sp = inv_spread(Hrow)
    return eps / ((price / 3600.0) * sp) if sp > 0 else np.inf


def main():
    os.makedirs(FIGURES, exist_ok=True)
    H = load_H()

    # strongest (lowest H) and weakest (highest H) compliant scheme at L=250
    strong = min(C.ORDER, key=lambda s: H[PRIMARY_L][s])
    weak = max(C.ORDER, key=lambda s: H[PRIMARY_L][s])
    NAME = {"hashchain": "PBKDF2", "bcrypt": "bcrypt", "scrypt": "scrypt", "argon2id": "Argon2id"}

    # per-account cost at the targeted operating point b=100
    cost_strong = TARGETED_B / H[PRIMARY_L][strong] * USD_PER_SEC
    cost_weak = TARGETED_B / H[PRIMARY_L][weak] * USD_PER_SEC

    # --- B*(eps) over the value-spanning grid, per latency budget ---
    rows = []
    for L in (50, 100, 250, 500):
        if len(H[L]) < len(C.ORDER):
            continue
        for eps in EPS_GRID:
            rows.append({"latency_ms": L, "eps_usd": eps,
                         "bstar": bstar(eps, H[L])})
    pd.DataFrame(rows).to_csv(os.path.join(RESULTS, "roi_bstar.csv"), index=False)

    # B* at the value anchors (L=250) and the ROI headroom
    bstar_v = {v: bstar(v, H[PRIMARY_L]) for v in (V_LOW, V_MED, V_HIGH)}
    headroom = {
        "latency_ms": PRIMARY_L,
        "targeted_b": TARGETED_B,
        "price_usd_per_gpu_hour": USD_PER_GPU_HOUR,
        "strong_scheme": NAME[strong],
        "weak_scheme": NAME[weak],
        "cost_strong_b100_usd": cost_strong,
        "cost_weak_b100_usd": cost_weak,
        "v_low": V_LOW, "v_med": V_MED, "v_high": V_HIGH,
        # how many times the account's value exceeds the cost of the strongest hash
        "headroom_strong_at_vmed": V_MED / cost_strong,
        "headroom_orders_strong_at_vmed": float(np.log10(V_MED / cost_strong)),
        "bstar_at_vlow": bstar_v[V_LOW],
        "bstar_at_vmed": bstar_v[V_MED],
        "bstar_at_vhigh": bstar_v[V_HIGH],
        "bstar_at_eps001": bstar(0.01, H[PRIMARY_L]),
    }
    with open(os.path.join(RESULTS, "roi_headroom.json"), "w") as f:
        json.dump(headroom, f, indent=2)

    # --- figure: B*(eps) vs eps, value band shaded, targeted point marked ---
    _fig(H, headroom)

    print("=== EXP-S3: grounding eps in attacker value ===")
    print(f"strongest scheme @250ms = {NAME[strong]} ({H[PRIMARY_L][strong]:,.0f} H/s); "
          f"weakest = {NAME[weak]} ({H[PRIMARY_L][weak]:,.0f} H/s)")
    print(f"per-account cost at b={TARGETED_B}:  strongest=${cost_strong:.2e}  weakest=${cost_weak:.2e}")
    print(f"account value V (median ${V_MED}) exceeds strongest-hash cost by "
          f"{V_MED/cost_strong:,.0f}x (~{np.log10(V_MED/cost_strong):.1f} orders of magnitude)")
    for v in (V_LOW, V_MED, V_HIGH):
        print(f"  B*(eps=V=${v:>5.2f}) @250ms = {bstar_v[v]:,.0f} guesses/account  "
              f"(targeted point = {TARGETED_B})")
    print("wrote roi_bstar.csv, roi_headroom.json, figures/fig_roi.png")


def _fig(H, hr):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception as e:
        print("[warn] no matplotlib, skipping fig_roi:", e); return
    eps = np.logspace(-3, 2, 200)
    LAT_COLOR = {50: "#4c72b0", 250: "#c44e52", 500: "#8172b3"}
    fig, ax = plt.subplots(figsize=(8.2, 5.2))
    for L in (50, 250, 500):
        if len(H[L]) < len(C.ORDER):
            continue
        ax.plot(eps, [bstar(e, H[L]) for e in eps],
                color=LAT_COLOR[L], lw=2,
                label=f"{L} ms login budget")
    # credential-value band V in [1, 30]
    ax.axvspan(hr["v_low"], hr["v_high"], color="#dab600", alpha=0.18, zorder=0)
    ax.axvline(hr["v_med"], color="#b8860b", ls="-.", lw=1)
    ax.text(hr["v_med"], ax.get_ylim()[1], " median account\n value V$\\approx$$6",
            fontsize=8, color="#8a6d00", va="top")
    ax.text(np.sqrt(hr["v_low"] * hr["v_high"]), 3,
            "per-account value of a\ncracked credential ($1–$30)",
            fontsize=8, ha="center", va="bottom", color="#8a6d00")
    # eps = $0.01 reference
    ax.axvline(0.01, color="black", ls=":", lw=1)
    ax.text(0.01, 3, " $\\varepsilon$=$0.01", fontsize=8, rotation=90, va="bottom")
    # targeted operating point b=100
    ax.axhline(hr["targeted_b"], color="0.25", ls="--", lw=1.2)
    ax.text(1e-3, hr["targeted_b"] * 1.25, "targeted operating point  (b $\\approx$ 100)",
            fontsize=8, color="0.25")
    ax.axhspan(1, hr["targeted_b"], color="0.85", alpha=0.6, zorder=0)
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.set_xlabel("decision threshold  $\\varepsilon$  =  per-account value at stake  ($)")
    ax.set_ylabel("crossover budget  $B^*(\\varepsilon)$  (guesses / account)")
    ax.set_title("Grounding $\\varepsilon$ in attacker value: $B^*$ stays far above the targeted\n"
                 "operating point even when $\\varepsilon$ equals the full street value of an account")
    ax.legend(fontsize=8, loc="lower right")
    ax.grid(True, which="both", alpha=0.3)
    ax.set_xlim(1e-3, 1e2)
    os.makedirs(FIGURES, exist_ok=True)
    p = os.path.join(FIGURES, "fig_roi.png")
    fig.tight_layout(); fig.savefig(p, dpi=150); plt.close(fig)


if __name__ == "__main__":
    main()
