"""
exp_g1_compression.py -- trawling candidate generators: guess-to-success curves
and candidate-set compression (the trawling-regime G(.) input to the cost model).

Supersedes v1's exp3 + exp3b.  Fixes the v1 reporting bug where any coverage mark
the generators could not reach within budget was logged as `inf` in the summary
and compression-factor tables (a credibility hit).  Here:

  * The primary operational metric is ACCOUNT coverage -- Zipf-weighted by
    popularity rank, i.e. the fraction of real user *accounts* an attacker cracks
    after B guesses.  Learned generators reach high account coverage (the popular
    head dominates), so these numbers are finite and meaningful.  This curve IS
    the trawling-regime success-vs-budget function the two-regime model consumes.
  * TYPE coverage (distinct passwords) is also reported, but we NEVER write `inf`:
    unreached marks are labelled reached=False with the max coverage actually
    attained, not an infinite guess count.
  * A brute-force ACCOUNT baseline (keyspace-ascending, Zipf-weighted) makes the
    compression factor finite at every reported account-coverage mark.
  * Bootstrap CIs over the target account population at fixed guess budgets.

rockyou is used only as a benchmark distribution under a disjoint, deterministic
train/test split; it is not redistributed.

Outputs:
    results/compression_curves.csv   (generator, guesses, type_coverage, account_coverage)
    results/compression_summary.csv  (account-coverage marks: guesses, bf, compression, reached)
    results/compression_ci.csv       (generator, budget, account_cov, lo, hi)
"""

import hashlib
import os
import time

import numpy as np
import pandas as pd

import common as C
from generators import MangledDictionary, MarkovGenerator, PCFGGenerator

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")
CORPUS = os.path.join(os.path.dirname(__file__), "..", "corpus", "rockyou.txt")

N_CORPUS = 2_000_000
MARKOV_TRAIN = 800_000
PCFG_TRAIN = 800_000
DICT_BASEWORDS = 250_000
GUESS_BUDGET = 1_000_000
MARKOV_ORDER = 3
ACCOUNT_MARKS = [0.01, 0.05, 0.10, 0.25, 0.50]
TYPE_MARKS = [0.01, 0.02, 0.05, 0.10]
CI_BUDGETS = [1_000, 10_000, 100_000, 1_000_000, GUESS_BUDGET]
GENS = ["dictionary", "markov", "pcfg"]


def load_corpus():
    pwds = []
    with open(CORPUS, "rb") as f:
        for line in f:
            s = line.decode("latin-1").rstrip("\n").rstrip("\r")
            if s:
                pwds.append(s)
                if len(pwds) >= N_CORPUS:
                    break
    return pwds


def split(pwds):
    """Disjoint type split: ~30% target, ~70% train, deterministic by hash.
    Keep popularity rank (corpus index) for Zipf account-weighting."""
    train, target = [], []
    for rank, pw in enumerate(pwds):
        b = hashlib.md5(pw.encode("latin-1")).digest()[0] % 10
        (target if b < 3 else train).append((pw, rank))
    return train, target


def charset_size(pw):
    lo = up = di = sy = 0
    for c in pw:
        if "a" <= c <= "z": lo = 26
        elif "A" <= c <= "Z": up = 26
        elif "0" <= c <= "9": di = 10
        else: sy = 33
    return max(1, lo + up + di + sy)


def evaluate(name, gen, target_index, target_weight, xgrid):
    """Stream guesses; record, per cracked target, (guess_index, weight).
    Return (type_cov[xgrid], acct_cov[xgrid], cracked dict pw->(gidx,weight))."""
    t0 = time.perf_counter()
    cracked = {}
    g = 0
    for cand in gen.guesses(GUESS_BUDGET):
        g += 1
        w = target_index.get(cand)
        if w is not None and cand not in cracked:
            cracked[cand] = (g, w)
    total_types = len(target_index)
    total_weight = target_weight
    if cracked:
        ev = np.array(sorted(cracked.values()), dtype=float)   # by guess_index
        gidx = ev[:, 0]
        cum_types = np.arange(1, len(ev) + 1)
        cum_w = np.cumsum(ev[:, 1])
        pos = np.searchsorted(gidx, xgrid, side="right")
        tcov = np.where(pos > 0, cum_types[np.clip(pos - 1, 0, len(ev) - 1)], 0) / total_types
        acov = np.where(pos > 0, cum_w[np.clip(pos - 1, 0, len(ev) - 1)], 0) / total_weight
    else:
        tcov = np.zeros_like(xgrid, float)
        acov = np.zeros_like(xgrid, float)
    dt = time.perf_counter() - t0
    print(f"  {name:11s} guesses={g:,} cracked={len(cracked):,} "
          f"type_cov={tcov[-1]*100:5.2f}% acct_cov={acov[-1]*100:5.2f}% ({dt:.1f}s)")
    return tcov, acov, cracked


def guesses_to(cov_curve, xs, f):
    """First x with coverage >= f, else (np.inf internally -> caller handles)."""
    hit = np.argmax(cov_curve >= f)
    if cov_curve[hit] >= f:
        return float(xs[hit]), True
    return float("nan"), False


def bootstrap_account_cov(cracked, target_list, total_weight, budget,
                          n_boot=1000, seed=20240617):
    """CI for account coverage at a guess budget, resampling target accounts.
    target_list: list of (pw, weight). cracked: pw -> (gidx, weight)."""
    rng = np.random.default_rng(seed)
    weights = np.array([w for _, w in target_list], dtype=float)
    cracked_w = np.array([cracked[pw][1] if (pw in cracked and cracked[pw][0] <= budget)
                          else 0.0 for pw, _ in target_list], dtype=float)
    n = len(target_list)
    point = cracked_w.sum() / total_weight
    # Loop (not an n_boot x n matrix): one resample vector at a time keeps peak
    # memory at O(n) instead of O(n_boot * n) (which OOMs at n ~ 6e5).
    ratios = np.empty(n_boot, dtype=float)
    for i in range(n_boot):
        idx = rng.integers(0, n, size=n)
        ratios[i] = cracked_w[idx].sum() / weights[idx].sum()
    lo, hi = np.percentile(ratios, [2.5, 97.5])
    return point, float(lo), float(hi)


if __name__ == "__main__":
    print("=== EXP-G1: trawling generator guess-to-success + compression ===")
    print(f"loading top {N_CORPUS:,} rockyou entries ...")
    pwds = load_corpus()
    train, target = split(pwds)
    print(f"  train types={len(train):,}  target types={len(target):,}")

    train_pw = [pw for pw, _ in train]
    target_index = {pw: 1.0 / (rank + 1) for pw, rank in target}   # Zipf weight
    target_list = [(pw, target_index[pw]) for pw in target_index]
    total_weight = sum(target_index.values())

    xgrid = np.unique(np.logspace(0, np.log10(GUESS_BUDGET), 240).astype(np.int64))
    xgrid = xgrid[xgrid >= 1]

    print("training generators ...")
    base_words = [w for w in train_pw if w.isalpha()][:DICT_BASEWORDS]
    md = MangledDictionary(base_words)
    mk = MarkovGenerator(order=MARKOV_ORDER, max_len=20).train(train_pw[:MARKOV_TRAIN])
    pc = PCFGGenerator(top_terminals=50).train(train_pw[:PCFG_TRAIN])
    gen_objs = {"dictionary": md, "markov": mk, "pcfg": pc}

    rows, curves, cracked_all = [], {}, {}
    for name in GENS:
        tcov, acov, cracked = evaluate(name, gen_objs[name], target_index,
                                       total_weight, xgrid)
        curves[name] = (tcov, acov)
        cracked_all[name] = cracked
        for x, tc, ac in zip(xgrid, tcov, acov):
            rows.append({"generator": name, "guesses": int(x),
                         "type_coverage": float(tc), "account_coverage": float(ac)})

    # --- brute-force baselines (type + account), keyspace-ascending ---
    keyspace = np.array([float(charset_size(pw) ** min(len(pw), 24)) for pw, _ in target])
    weights = np.array([w for _, w in target_list])
    order = np.argsort(keyspace)
    ks_sorted = keyspace[order]
    bf_typecov = np.arange(1, len(ks_sorted) + 1) / len(ks_sorted)
    bf_acctcov = np.cumsum(weights[order]) / total_weight
    bf_x = np.logspace(0, np.log10(ks_sorted[-1] + 1), 240)
    bf_pos = np.searchsorted(ks_sorted, bf_x, side="right")
    for x, tp in zip(bf_x, np.where(bf_pos > 0, bf_typecov[np.clip(bf_pos - 1, 0, len(bf_typecov) - 1)], 0.0)):
        rows.append({"generator": "bruteforce", "guesses": float(x),
                     "type_coverage": float(tp), "account_coverage": np.nan})
    for x, ap in zip(bf_x, np.where(bf_pos > 0, bf_acctcov[np.clip(bf_pos - 1, 0, len(bf_acctcov) - 1)], 0.0)):
        rows.append({"generator": "bruteforce_account", "guesses": float(x),
                     "type_coverage": np.nan, "account_coverage": float(ap)})
    pd.DataFrame(rows).to_csv(os.path.join(RESULTS, "compression_curves.csv"), index=False)

    def bf_account_guesses_to(f):
        hit = np.argmax(bf_acctcov >= f)
        return float(ks_sorted[hit]) if bf_acctcov[hit] >= f else float("nan")

    # --- summary: account-coverage marks (finite compression), no inf ---
    summ = []
    for name in GENS:
        _, acov = curves[name]
        max_acov = float(acov[-1])
        for f in ACCOUNT_MARKS:
            lg, reached = guesses_to(acov, xgrid, f)
            bg = bf_account_guesses_to(f)
            comp = (bg / lg) if (reached and np.isfinite(bg) and lg > 0) else np.nan
            summ.append({"generator": name, "metric": "account", "coverage": f,
                         "reached": reached, "learned_guesses": lg,
                         "bruteforce_guesses": bg, "compression_factor": comp,
                         "max_coverage_reached": max_acov})
    # type-coverage marks, reported honestly (reached flag, no inf)
    for name in GENS:
        tcov, _ = curves[name]
        max_tcov = float(tcov[-1])
        for f in TYPE_MARKS:
            lg, reached = guesses_to(tcov, xgrid, f)
            summ.append({"generator": name, "metric": "type", "coverage": f,
                         "reached": reached, "learned_guesses": lg,
                         "bruteforce_guesses": np.nan, "compression_factor": np.nan,
                         "max_coverage_reached": max_tcov})
    pd.DataFrame(summ).to_csv(os.path.join(RESULTS, "compression_summary.csv"), index=False)

    # --- bootstrap CIs on account coverage at fixed budgets ---
    ci_rows = []
    for name in GENS:
        for B in CI_BUDGETS:
            pt, lo, hi = bootstrap_account_cov(cracked_all[name], target_list,
                                               total_weight, B)
            ci_rows.append({"generator": name, "budget": B,
                            "account_cov": pt, "lo": lo, "hi": hi})
    pd.DataFrame(ci_rows).to_csv(os.path.join(RESULTS, "compression_ci.csv"), index=False)

    print("\n--- account-coverage compression (no inf) ---")
    for r in summ:
        if r["metric"] != "account":
            continue
        if r["reached"]:
            print(f"  {r['generator']:11s} acct={int(r['coverage']*100):3d}%  "
                  f"learned={r['learned_guesses']:12,.0f}  "
                  f"bf={r['bruteforce_guesses']:.2e}  "
                  f"compression={r['compression_factor']:.2e}")
        else:
            print(f"  {r['generator']:11s} acct={int(r['coverage']*100):3d}%  "
                  f"NOT REACHED (max acct_cov={r['max_coverage_reached']*100:.1f}%)")
    print("\nwrote compression_curves.csv, compression_summary.csv, compression_ci.csv")
