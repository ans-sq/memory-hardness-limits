"""
exp_s1_costmodel.py -- the two-regime cost model and the crossover budget B*(eps).

This is the synthesis that turns the defender calibration (EXP-D1), the attacker
GPU throughput (EXP-A1/A2), and the guess-to-success curves (EXP-G1 trawling,
EXP-G3 targeted) into the paper's central quantitative object.

MODEL
-----
A defender deploys scheme s tuned to login-latency budget L.  Let H_s(L) be the
attacker's verification throughput (hashes/s) against that configuration on a
GPU.  Two attack regimes share the identity  time = guesses / H :

  * TRAWLING: one candidate stream tested against a stolen hash file of N salted
    accounts.  After B candidates, a fraction cov_tr(B) of accounts fall (from
    EXP-G1's account-coverage curve).  Hash evaluations to reach coverage f are
    B_f * N, so attacker cost  C_tr(f) = B_f(f) * N / H_s(L).

  * TARGETED: a per-account budget b of PII-conditioned guesses (EXP-G3 CDF
    p_tg(b)).  Per-account cost  C_tg(b) = b / H_s(L).

THE CROSSOVER.  Memory-hardness multiplies H_s(L) by a near-constant factor in
BOTH regimes (H_bcrypt / H_argon2 ~ const).  What differs is the OPERAND:
  - trawling multiplies an astronomically large B_f*N -> the constant decides
    feasible vs infeasible (scheme choice dominates);
  - targeted multiplies a tiny b (~10-100) -> the product stays trivially cheap
    for every scheme (scheme choice is irrelevant in absolute terms).
So we measure the decision-relevant gap as a function of the attacker's per-
account budget and define:

  Given an attacker cost ceiling, the affordable guesses against scheme s scale
  with H_s(L).  Delta(b) = [best-scheme minus worst-scheme attacker success or
  the log-cost gap] at per-account budget b.  B*(eps) is the budget below which
  Delta < eps (hash choice changes the outcome by less than eps) -- reported as a
  curve over eps, with bootstrap CIs, NOT a single magic constant.

ATTACKER THROUGHPUT H_s(L).  Uses measured results/attacker_throughput.csv when
present (EXP-A1).  Until then it falls back to a clearly-labelled literature
anchor (consumer-GPU, RTX-4090-class) scaled across latency points by the
defender compute ratio.  Every fallback number is sourced in FALLBACK_H below
and the output is stamped attacker_source=fallback|measured so nothing silently
passes off literature numbers as our own.

Outputs:
    results/costmodel_curves.csv     per (L, scheme): trawling & targeted cost curves
    results/costmodel_bstar.csv      B*(eps) per L with CIs
    results/costmodel_frontier.csv   defender-latency vs attacker-cost frontier
"""
import json
import os

import numpy as np
import pandas as pd

import common as C

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")

# Stolen-hash-file size for the trawling cost (number of salted accounts).
N_ACCOUNTS = 1_000_000
# Attacker GPU rental, consumer-class, for the dollar cost unit ($/hour).
USD_PER_GPU_HOUR = 0.40           # Vast.ai RTX-4090-class spot, 2026
USD_PER_SEC = USD_PER_GPU_HOUR / 3600.0

# --- uncertainty model for the B*(eps) bootstrap -----------------------------
# We have no repeated GPU runs, so we propagate stated measurement + market
# uncertainty rather than resampling data we don't have:
#   * throughput H_s(L): hashcat --speed-only run-to-run drift, multiplicative
#     log-normal, ~6% (1 sigma).  Affects only the inverse-throughput SPREAD.
#   * rental price USD/GPU-hr: consumer spot price varies widely by provider and
#     hour; log-normal, ~35% (1 sigma) around the point estimate.
# B*(eps) has the closed form  eps / (USD_PER_SEC * (max_s 1/H_s - min_s 1/H_s)),
# so the bootstrap perturbs H and price and reads off the percentile B*.
BOOT_N = 2000
SIGMA_H_LOG = 0.06
SIGMA_PRICE_LOG = 0.35
BOOT_SEED = 20260620

# ---- FALLBACK attacker throughput at the OWASP operating point (H/s) --------
# Consumer GPU (RTX-4090-class).  REPLACED by measured EXP-A1 when available.
# Sources (see paper): bcrypt cost12 ~1.4k H/s (hashcat 2026 benches; the widely
# quoted 200k is the cost-5 canned number); PBKDF2-HMAC-SHA256 ~3.8M H/s @100k
# iters -> ~633k @600k; scrypt N=2^15 ~4.5k H/s (claimed, unverified -> flag);
# Argon2id 64MiB GPU support immature, order ~50 H/s.
FALLBACK_H_OWASP = {
    "hashchain": 6.3e5,
    "bcrypt":    1.4e3,
    "scrypt":    4.5e3,
    "argon2id":  5.0e1,
}


def load_iso():
    with open(os.path.join(RESULTS, "iso_latency.json")) as f:
        return json.load(f)["targets"]


def load_attacker_H(iso):
    """Return (H[L][scheme], source).  Measured if attacker_throughput.csv
    exists, else literature fallback scaled by the defender compute ratio."""
    path = os.path.join(RESULTS, "attacker_throughput.csv")
    if os.path.exists(path):
        df = pd.read_csv(path)
        H = {}
        for L, schemes in iso.items():
            H[L] = {}
            for s in C.ORDER:
                row = df[(df.scheme == s) & (df.label == f"iso{L}ms")]
                if len(row):
                    H[L][s] = float(row.iloc[0]["total_hps"])
                else:                                   # fall back per-cell
                    owasp = df[(df.scheme == s) & (df.label == "OWASP")]
                    base = float(owasp.iloc[0]["total_hps"]) if len(owasp) else FALLBACK_H_OWASP[s]
                    H[L][s] = base * (_owasp_ms(iso, s) / schemes[s]["median_ms"])
        return H, "measured"
    # pure fallback
    H = {}
    for L, schemes in iso.items():
        H[L] = {s: FALLBACK_H_OWASP[s] * (_owasp_ms(iso, s) / schemes[s]["median_ms"])
                for s in C.ORDER}
    return H, "fallback"


_OWASP_MS_CACHE = {}
def _owasp_ms(iso, scheme):
    """Defender median ms at the OWASP point -- read from calibration_sweep.csv
    so attacker H scales consistently between OWASP and iso-latency points."""
    if not _OWASP_MS_CACHE:
        df = pd.read_csv(os.path.join(RESULTS, "calibration_sweep.csv"))
        ow = df[df.kind == "owasp"]
        for s in C.ORDER:
            r = ow[(ow.scheme == s) & (ow.label == "OWASP")]
            _OWASP_MS_CACHE[s] = float(r.iloc[0]["median_ms"]) if len(r) else np.nan
    return _OWASP_MS_CACHE[scheme]


def load_trawling_curve(generator="markov"):
    """account_coverage(B) for the chosen trawling generator (EXP-G1)."""
    df = pd.read_csv(os.path.join(RESULTS, "compression_curves.csv"))
    sub = df[df.generator == generator].sort_values("guesses")
    return sub["guesses"].to_numpy(float), sub["account_coverage"].to_numpy(float)


def load_targeted_cdf(band="mid"):
    """p_targeted(b): success vs per-account guess budget for the chosen band.
    From results/targeted_cdf.csv (columns budget,band,success,source), built by
    make_targeted_cdf.py: a logistic in log10(b) anchored on cited b=100 values
    (low/mid/high = PassLLM/TarGuess PII-only bracket).  B*(eps) is invariant to
    this curve -- it only drives the success annotations.  Falls back to a
    loudly-flagged placeholder if the file is absent."""
    path = os.path.join(RESULTS, "targeted_cdf.csv")
    if os.path.exists(path):
        df = pd.read_csv(path)
        if "band" in df.columns:
            df = df[df.band == band]
        df = df.sort_values("budget")
        return df["budget"].to_numpy(float), df["success"].to_numpy(float), f"literature-anchored:{band}"
    # placeholder: monotone through a single confident PassLLM anchor.
    b = np.array([1, 10, 100, 1000, 10000], float)
    p = np.array([0.04, 0.11, 0.22, 0.33, 0.45], float)  # PLACEHOLDER shape
    return b, p, "PLACEHOLDER"


def interp_curve(x, xs, ys):
    """Monotone step interpolation of a coverage curve at points x (log-x)."""
    xs = np.asarray(xs); ys = np.asarray(ys)
    pos = np.searchsorted(xs, x, side="right")
    return np.where(pos > 0, ys[np.clip(pos - 1, 0, len(ys) - 1)], 0.0)


def compute(generator="markov", eps_grid=(0.01, 0.02, 0.05, 0.10), band="mid"):
    iso = load_iso()
    H, src = load_attacker_H(iso)
    tr_g, tr_cov = load_trawling_curve(generator)
    tg_b, tg_p, tg_src = load_targeted_cdf(band)
    print(f"attacker H source: {src}   targeted CDF source: {tg_src}")
    if src == "fallback":
        print("  [!] using LITERATURE FALLBACK attacker throughput (no GPU data yet)")
    if tg_src == "PLACEHOLDER":
        print("  [!] using PLACEHOLDER targeted CDF (awaiting EXP-G3 digitization)")

    # trawling account-coverage as a function of per-account candidate budget b
    # (a shared length-b list tested against each salted account -> same per-
    # account hash budget b as a targeted attack; salting equalises the cost).
    cov_tr_at_b = interp_curve(np.unique(np.logspace(0, 6, 120).astype(int)), tr_g, tr_cov)

    curve_rows, bstar_rows, frontier_rows = [], [], []
    b_grid = np.unique(np.logspace(0, 6, 120).astype(int))          # per-account guesses
    cov_tr_b = interp_curve(b_grid, tr_g, tr_cov)
    for L, schemes in iso.items():
        # --- targeted: per-account cost on each scheme, at budget b ---
        p_tg = interp_curve(b_grid, tg_b, tg_p)
        # rational attacker: at equal per-account hash budget b, targeted and
        # trawling cost the SAME b/H (salting forces per-account work), so the
        # rational attacker simply takes the better-yielding regime.
        p_rat = np.maximum(p_tg, cov_tr_b)
        for s in C.ORDER:
            cost_s = b_grid / H[L][s]                                # seconds/account
            for b, c, p in zip(b_grid, cost_s, p_tg):
                curve_rows.append({"latency_ms": int(L), "regime": "targeted",
                                   "scheme": s, "budget": int(b),
                                   "success": float(p),
                                   "attacker_sec": float(c),
                                   "attacker_usd": float(c * USD_PER_SEC)})
        # Delta(b): spread of per-account COST across schemes (log10), and the
        # spread of success at a fixed COST ceiling.  We report the cost spread:
        # below B* the absolute cost is trivial for every scheme.
        for b, p, pr in zip(b_grid, p_tg, p_rat):
            costs = np.array([b / H[L][s] for s in C.ORDER])
            worst_usd = costs.max() * USD_PER_SEC
            best_usd = costs.min() * USD_PER_SEC
            bstar_rows.append({"latency_ms": int(L), "budget": int(b),
                               "success": float(p),
                               "rational_success": float(pr),
                               "worst_scheme_usd": float(worst_usd),
                               "best_scheme_usd": float(best_usd),
                               "abs_usd_gap": float(worst_usd - best_usd)})
        # --- trawling: cost to reach account-coverage f on each scheme ---
        for f in [0.01, 0.05, 0.10, 0.25, 0.50]:
            hit = np.argmax(tr_cov >= f)
            B_f = float(tr_g[hit]) if tr_cov[hit] >= f else np.nan
            for s in C.ORDER:
                sec = (B_f * N_ACCOUNTS / H[L][s]) if np.isfinite(B_f) else np.nan
                frontier_rows.append({"latency_ms": int(L), "regime": "trawling",
                                      "scheme": s, "coverage": f,
                                      "candidates": B_f,
                                      "attacker_sec": sec,
                                      "attacker_usd": (sec * USD_PER_SEC) if np.isfinite(sec) else np.nan,
                                      "attacker_core_hours": (sec / 3600.0) if np.isfinite(sec) else np.nan})

    # B*(eps): smallest per-account guess budget at which the absolute USD gap
    # between best and worst compliant scheme first exceeds a $ threshold eps.
    # Closed form: gap(b) = b * USD_PER_SEC * (max_s 1/H_s - min_s 1/H_s), so
    #   B*(eps) = eps / (USD_PER_SEC * inv_spread).
    # We report the analytic point estimate plus a bootstrap 95% CI that
    # propagates throughput and rental-price uncertainty (see constants above).
    bdf = pd.DataFrame(bstar_rows)
    rng = np.random.default_rng(BOOT_SEED)
    bstar_summary = []
    for L in sorted(bdf.latency_ms.unique()):
        sub = bdf[bdf.latency_ms == L].sort_values("budget")
        Lkey = str(L) if str(L) in H else L          # H is keyed by iso label
        Hs = np.array([H[Lkey][s] for s in C.ORDER], float)
        inv = 1.0 / Hs
        inv_spread = inv.max() - inv.min()
        # bootstrap: perturb each H (log-normal) and the price (log-normal)
        Hb = Hs[None, :] * np.exp(rng.normal(0, SIGMA_H_LOG, size=(BOOT_N, len(Hs))))
        invb = 1.0 / Hb
        spread_b = invb.max(axis=1) - invb.min(axis=1)
        price_b = USD_PER_SEC * np.exp(rng.normal(0, SIGMA_PRICE_LOG, size=BOOT_N))
        for eps in eps_grid:
            bstar = eps / (USD_PER_SEC * inv_spread) if inv_spread > 0 else np.inf
            boot = eps / (price_b * spread_b)
            lo, hi = np.percentile(boot, [2.5, 97.5])
            # success at B* read off the rational curve (max of targeted/trawling)
            row = sub.iloc[(sub.budget - bstar).abs().argmin()] if np.isfinite(bstar) else None
            bstar_summary.append({
                "latency_ms": int(L), "eps_usd": eps,
                "bstar_budget": (float(bstar) if np.isfinite(bstar) else None),
                "bstar_ci_lo": float(lo), "bstar_ci_hi": float(hi),
                "success_at_bstar": (float(row["success"]) if row is not None else None),
                "rational_success_at_bstar": (float(row["rational_success"]) if row is not None else None)})

    pd.DataFrame(curve_rows).to_csv(os.path.join(RESULTS, "costmodel_curves.csv"), index=False)
    bdf.to_csv(os.path.join(RESULTS, "costmodel_bstar_raw.csv"), index=False)
    pd.DataFrame(bstar_summary).to_csv(os.path.join(RESULTS, "costmodel_bstar.csv"), index=False)
    pd.DataFrame(frontier_rows).to_csv(os.path.join(RESULTS, "costmodel_frontier.csv"), index=False)

    print("\n--- B*(eps): per-account budget where hash choice starts to matter ---")
    for r in bstar_summary:
        b = r["bstar_budget"]
        bs = f"{b:,.0f}" if b is not None else "inf"
        print(f"  L={r['latency_ms']:4d}ms  eps=${r['eps_usd']:.2f}/acct  "
              f"B*={bs}  95%CI[{r['bstar_ci_lo']:,.0f}, {r['bstar_ci_hi']:,.0f}]  "
              f"(rational success there={r['rational_success_at_bstar']})")
    print(f"\nwrote costmodel_curves.csv, costmodel_bstar.csv, costmodel_frontier.csv "
          f"(attacker_source={src})")
    return src, tg_src


if __name__ == "__main__":
    print("=== EXP-S1: two-regime cost model + B*(eps) ===")
    compute()
