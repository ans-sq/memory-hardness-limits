"""
make_figures.py (v2) -- generate the cost-model / crossover / calibration figures
for the two-regime paper from results/*.csv.  The three hardware-inversion figures
(inversion_raw_hps.png, inversion_hps_per_dollar.png, inversion_deployed_dollar.png)
are produced by exp_a2_inversion.py; this script makes the rest:

    fig_bstar.png          B*(eps): per-account USD cost gap between best/worst
                           OWASP-compliant scheme vs budget, per defender latency,
                           with the targeted regime (b<~100) shaded -- the crossover.
    fig_targeted_cost.png  attacker $/account vs budget for the four schemes at
                           250 ms: all trivially cheap below B* (scheme irrelevant).
    fig_memory_gap.png     per-guess working set per scheme across latency budgets.
    fig_trawling.png       account coverage vs guesses (dictionary/Markov/PCFG).

All numbers are read from the measured CSVs; nothing is hard-coded.
"""
import json
import os

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(__file__)
RESULTS = os.path.join(HERE, "..", "results")
FIGURES = os.path.join(HERE, "..", "figures")

ORDER = ["hashchain", "bcrypt", "scrypt", "argon2id"]
NAME = {"hashchain": "PBKDF2", "bcrypt": "bcrypt", "scrypt": "scrypt", "argon2id": "Argon2id"}
COLOR = {"hashchain": "#9467bd", "bcrypt": "#1f77b4", "scrypt": "#2ca02c", "argon2id": "#d62728"}
LAT_COLOR = {50: "#4c72b0", 100: "#55a868", 250: "#c44e52", 500: "#8172b3"}


def _save(fig, name):
    os.makedirs(FIGURES, exist_ok=True)
    p = os.path.join(FIGURES, name)
    fig.tight_layout()
    fig.savefig(p, dpi=150)
    plt.close(fig)
    print("wrote", p)


def fig_bstar():
    """THE crossover figure: absolute $ gap between best and worst compliant scheme
    as a function of the attacker's per-account guess budget, one line per defender
    latency budget.  The targeted regime (b<=100 guesses, PassLLM-class) is shaded:
    there the gap is negligible, so hash choice does not change the outcome."""
    raw = pd.read_csv(os.path.join(RESULTS, "costmodel_bstar_raw.csv"))
    bstar = pd.read_csv(os.path.join(RESULTS, "costmodel_bstar.csv"))
    fig, ax = plt.subplots(figsize=(8.2, 5.2))
    for L in sorted(raw.latency_ms.unique()):
        sub = raw[raw.latency_ms == L].sort_values("budget")
        ax.plot(sub.budget, sub.abs_usd_gap, label=f"{int(L)} ms login budget",
                color=LAT_COLOR.get(int(L)), lw=2)
    ax.axvspan(1, 100, color="0.85", alpha=0.6, zorder=0)
    ax.text(10, ax.get_ylim()[1] * 0.5 if ax.get_ylim()[1] > 0 else 0.01,
            "targeted regime\n(PassLLM-class,\n≤100 guesses)", fontsize=8,
            ha="center", va="center", color="0.3")
    # eps=$0.01 decision-relevance line
    ax.axhline(0.01, color="black", ls="--", lw=1)
    ax.text(1.2, 0.0115, "ε = $0.01 / account (decision-relevance)", fontsize=8)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("attacker per-account guess budget  b")
    ax.set_ylabel("best-vs-worst scheme cost gap  ($ / account)")
    ax.set_title("When does hash choice start to matter?  Cost gap vs attack budget\n"
                 "(below B* the strongest and weakest OWASP scheme cost the attacker the same)")
    ax.legend(fontsize=8, loc="lower right")
    ax.grid(True, which="both", alpha=0.3)
    # annotate B* at 250 ms / eps=0.01
    r = bstar[(bstar.latency_ms == 250) & (np.isclose(bstar.eps_usd, 0.01))]
    if len(r) and r.iloc[0]["bstar_budget"] == r.iloc[0]["bstar_budget"]:
        b = float(r.iloc[0]["bstar_budget"])
        ax.axvline(b, color=LAT_COLOR[250], ls=":", lw=1)
        ax.text(b, 0.0125, f"  B*≈{int(b):,}\n  (250 ms)", fontsize=8, color=LAT_COLOR[250])
    _save(fig, "fig_bstar.png")


def fig_targeted_cost():
    """attacker $/account vs per-account budget for the four schemes at 250 ms.
    All four are trivially cheap in the targeted regime -- the absolute cost, not
    just the gap, is negligible, so memory-hardness buys nothing there."""
    cur = pd.read_csv(os.path.join(RESULTS, "costmodel_curves.csv"))
    sub = cur[(cur.latency_ms == 250) & (cur.regime == "targeted")]
    fig, ax = plt.subplots(figsize=(8.2, 5.2))
    for s in ORDER:
        d = sub[sub.scheme == s].sort_values("budget")
        ax.plot(d.budget, d.attacker_usd, label=NAME[s], color=COLOR[s], lw=2)
    ax.axvspan(1, 100, color="0.85", alpha=0.6, zorder=0)
    ax.axhline(0.01, color="black", ls="--", lw=1)
    ax.text(1.2, 0.012, "ε = $0.01 / account", fontsize=8)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("attacker per-account guess budget  b")
    ax.set_ylabel("attacker cost  ($ / account)  at 250 ms")
    ax.set_title("Targeted regime: per-account attacker cost on the RTX 4090\n"
                 "(all four schemes are far below the decision-relevance threshold until b≫100)")
    ax.legend(fontsize=9, title="defender scheme")
    ax.grid(True, which="both", alpha=0.3)
    _save(fig, "fig_targeted_cost.png")


def fig_memory_gap():
    """per-guess working set (bytes the attacker must commit) per scheme across the
    four defender latency budgets -- the memory gap memory-hardness creates."""
    iso = json.load(open(os.path.join(RESULTS, "iso_latency.json")))["targets"]
    budgets = sorted(iso.keys(), key=lambda x: int(x))
    fig, ax = plt.subplots(figsize=(8.2, 5.2))
    x = np.arange(len(budgets))
    w = 0.8 / len(ORDER)
    for i, s in enumerate(ORDER):
        vals = [iso[L][s]["workset_bytes"] for L in budgets]
        ax.bar(x + i * w, vals, w, label=NAME[s], color=COLOR[s],
               edgecolor="black", linewidth=0.4)
    ax.set_yscale("log")
    ax.set_xticks(x + 0.4 - w / 2)
    ax.set_xticklabels([f"{L} ms" for L in budgets])
    ax.set_xlabel("defender login-latency budget")
    ax.set_ylabel("attacker working set per guess  (bytes, log)")
    ax.set_title("Per-guess memory at matched defender cost\n"
                 "(memory-hard schemes force 4–6 orders of magnitude more memory than bcrypt/PBKDF2)")
    ax.legend(fontsize=9)
    ax.grid(axis="y", which="both", alpha=0.3)
    _save(fig, "fig_memory_gap.png")


def fig_trawling():
    """account coverage vs guesses for the three trawling generators (EXP-G1)."""
    cc = pd.read_csv(os.path.join(RESULTS, "compression_curves.csv"))
    fig, ax = plt.subplots(figsize=(8.2, 5.2))
    gcol = {"dictionary": "#7f7f7f", "markov": "#ff7f0e", "pcfg": "#17becf",
            "passgpt": "#d62728"}
    for gen in ["dictionary", "markov", "pcfg", "passgpt"]:
        d = cc[cc.generator == gen].sort_values("guesses")
        if len(d):
            lbl = "passgpt (RockYou-trained, optimistic)" if gen == "passgpt" else gen
            ax.plot(d.guesses, d.account_coverage * 100, label=lbl, lw=2,
                    ls="--" if gen == "passgpt" else "-", color=gcol.get(gen))
    ax.set_xscale("log")
    ax.set_xlabel("guesses (log)")
    ax.set_ylabel("account coverage  (% of accounts cracked)")
    ax.set_title("Trawling: Zipf-weighted account coverage vs guesses (RockYou, held-out)\n"
                 "(a few thousand high-probability guesses crack a large share of accounts)")
    ax.legend(fontsize=9, title="generator")
    ax.grid(True, which="both", alpha=0.3)
    _save(fig, "fig_trawling.png")


def main():
    fig_bstar()
    fig_targeted_cost()
    fig_memory_gap()
    fig_trawling()
    print("done.")


if __name__ == "__main__":
    main()
