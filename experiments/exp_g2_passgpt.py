"""
exp_g2_passgpt.py -- add the PassGPT learned generator (EXP-G2) to the trawling
account-coverage panel, evaluated locally against the SAME held-out RockYou
target split used in EXP-G1, so its curve is directly comparable to the
dictionary / Markov / PCFG curves.

INPUT: results/passgpt_candidates.txt -- the ranked candidate stream generated on
the rented GPU (Part B).  PassGPT's char-level tokenizer decodes each password
with spaces between characters ("s t r a w b e r r y"); we strip those (a clean
bijection: the vocab has no space token) and de-duplicate preserving rank.

CONTAMINATION CAVEAT (propagated to the paper): the public PassGPT-10char
checkpoint was trained on RockYou, and our target split is also RockYou, so
PassGPT has very likely seen the target passwords.  Its coverage is therefore an
OPTIMISTIC UPPER BOUND on a learned generator -- unlike the Markov/PCFG/dict
generators, which are trained only on the disjoint 70% train split.  The row is
tagged generator="passgpt" with note="rockyou-trained-optimistic-bound".

Appends passgpt rows to results/compression_curves.csv and rewrites the trawling
figure.  Idempotent: existing passgpt rows are dropped before re-adding.
"""
import hashlib
import os
import numpy as np
import pandas as pd

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")
CORPUS = os.path.join(os.path.dirname(__file__), "..", "corpus", "rockyou.txt")
CAND = os.path.join(RESULTS, "passgpt_candidates.txt")

N_CORPUS = 2_000_000          # must match exp_g1
GUESS_BUDGET = 1_000_000      # evaluate the ranked stream up to this depth
NOTE = "rockyou-trained-optimistic-bound"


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
    """Identical disjoint split to exp_g1: md5(pw)[0] % 10 < 3 -> target."""
    target = []
    for rank, pw in enumerate(pwds):
        if hashlib.md5(pw.encode("latin-1")).digest()[0] % 10 < 3:
            target.append((pw, rank))
    return target


def load_candidates():
    seen = set()
    ranked = []
    with open(CAND, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            pw = line.rstrip("\n").replace(" ", "")   # strip char-level decode spaces
            if pw and pw not in seen:
                seen.add(pw)
                ranked.append(pw)
    return ranked


def main():
    if not os.path.exists(CAND):
        print(f"[!] {CAND} not present yet -- drop passgpt_candidates.txt there and re-run.")
        return
    print("loading corpus + building target split (matches EXP-G1) ...")
    target = split(load_corpus())
    target_index = {pw: 1.0 / (rank + 1) for pw, rank in target}   # Zipf weight
    total_weight = sum(target_index.values())
    total_types = len(target_index)
    print(f"  target types={total_types:,}")

    ranked = load_candidates()
    print(f"  passgpt candidates (unique, space-stripped)={len(ranked):,}")

    xgrid = np.unique(np.logspace(0, np.log10(GUESS_BUDGET), 240).astype(np.int64))
    xgrid = xgrid[xgrid >= 1]

    cracked = {}
    for g, cand in enumerate(ranked[:GUESS_BUDGET], start=1):
        w = target_index.get(cand)
        if w is not None and cand not in cracked:
            cracked[cand] = (g, w)
    if cracked:
        ev = np.array(sorted(cracked.values()), dtype=float)
        gidx = ev[:, 0]
        cum_types = np.arange(1, len(ev) + 1)
        cum_w = np.cumsum(ev[:, 1])
        pos = np.searchsorted(gidx, xgrid, side="right")
        tcov = np.where(pos > 0, cum_types[np.clip(pos - 1, 0, len(ev) - 1)], 0) / total_types
        acov = np.where(pos > 0, cum_w[np.clip(pos - 1, 0, len(ev) - 1)], 0) / total_weight
    else:
        tcov = np.zeros_like(xgrid, float)
        acov = np.zeros_like(xgrid, float)
    print(f"  passgpt: cracked={len(cracked):,} type_cov={tcov[-1]*100:.2f}% "
          f"acct_cov={acov[-1]*100:.2f}%  [{NOTE}]")

    cc = pd.read_csv(os.path.join(RESULTS, "compression_curves.csv"))
    if "note" not in cc.columns:
        cc["note"] = ""
    cc = cc[cc.generator != "passgpt"]
    rows = [{"generator": "passgpt", "guesses": int(x),
             "type_coverage": float(tc), "account_coverage": float(ac), "note": NOTE}
            for x, tc, ac in zip(xgrid, tcov, acov)]
    out = pd.concat([cc, pd.DataFrame(rows)], ignore_index=True)
    out.to_csv(os.path.join(RESULTS, "compression_curves.csv"), index=False)
    print(f"wrote passgpt rows into compression_curves.csv ({len(rows)} points)")


if __name__ == "__main__":
    main()
