"""
make_targeted_cdf.py -- construct the targeted-regime success CDF p_tg(b) used by
the cost model (EXP-S1), replacing the earlier hand-typed PLACEHOLDER.

WHAT THIS IS (and is not).  The published targeted-guessing literature reports
success almost exclusively at the canonical *online-guessing* threshold of 100
guesses (online guessing is rate-limited, so 10/100/1000 are the reported
operating points).  We therefore do NOT have a directly-digitised per-budget
curve; we have firm, independently-sourced anchors at b=100:

    band   p(100)   source
    ----   ------   ------------------------------------------------------------
    low    0.1254   PassLLM-I, PII-only, common users (lower end of 12.54-31.63%)
                    -- Zou, An & Wang, USENIX Security 2025
    mid    0.20     TarGuess-I, PII-only, normal users
                    -- Wang et al., CCS 2016 (researchgate:305654413)
    high   0.3163   PassLLM-I, PII-only, common users (upper end of 12.54-31.63%)
                    -- Zou, An & Wang, USENIX Security 2025

To extend each anchor to a full p_tg(b) we fit a 2-parameter logistic in
log10(b):  p(b) = cap / (1 + exp(-k*(log10 b - x0))).  cap (saturation) and k
(slope) are FIXED modelling choices documented below; x0 is solved so the curve
passes exactly through the cited b=100 anchor.  The result is a transparent,
monotone, saturating bracket -- NOT a measurement.  Every output row is tagged
source="logistic-fit(anchor=<cited>)" so provenance is explicit.

CRUCIAL CAVEAT propagated to the paper: the crossover budget B*(eps) is INVARIANT
to this CDF -- B* is defined by the attacker's per-account *cost* spread b/H_s(L),
which depends only on measured throughput, not on success probability.  The CDF
enters only the *success annotations* ("what fraction is already cracked at B*").
So the shape assumption cannot move any headline cost result.

A separate, stronger-side-information reference point (TarGuess-III, PII+sister:
0.73 normal / 0.32 savvy at b=100; Wang et al. CCS 2016, eprints.lancs.ac.uk/85017)
is emitted as band="sister_ref" for context but is not the default operating CDF.
"""
import os
import numpy as np
import pandas as pd

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")

# band -> (cap saturation, k slope-per-decade, anchor p(100), citation)
BANDS = {
    "low":  (0.45, 0.55, 0.1254, "PassLLM-I PII-only common-low; usenixsec25-zou-yunkai"),
    "mid":  (0.625, 0.55, 0.20,  "TarGuess-I PII-only normal; researchgate:305654413"),
    "high": (0.80, 0.55, 0.3163, "PassLLM-I PII-only common-high; usenixsec25-zou-yunkai"),
    # stronger side-information context curve (PII + one sister password):
    "sister_ref": (0.85, 0.55, 0.73, "TarGuess-III PII+sister normal; eprints.lancs.ac.uk/85017"),
}


def solve_x0(cap, k, anchor_p, anchor_b=100.0):
    """x0 such that logistic(cap,k,x0) hits anchor_p at log10(anchor_b)."""
    la = np.log10(anchor_b)
    # anchor_p = cap / (1 + exp(-k*(la - x0)))  ->  solve for x0
    z = cap / anchor_p - 1.0
    return la + np.log(z) / k


def logistic(b, cap, k, x0):
    return cap / (1.0 + np.exp(-k * (np.log10(b) - x0)))


def main():
    b_grid = np.unique(np.round(np.logspace(0, 6, 61)).astype(int))
    rows = []
    for band, (cap, k, anchor, cite) in BANDS.items():
        x0 = solve_x0(cap, k, anchor)
        for b in b_grid:
            p = float(logistic(float(b), cap, k, x0))
            src = (f"cited:{cite}" if b == 100
                   else f"logistic-fit(cap={cap},k={k},anchor100={anchor};{cite})")
            rows.append({"budget": int(b), "band": band, "success": round(p, 5),
                         "source": src})
    df = pd.DataFrame(rows)
    out = os.path.join(RESULTS, "targeted_cdf.csv")
    df.to_csv(out, index=False)
    print(f"wrote {out} ({len(df)} rows; bands={list(BANDS)})")
    # sanity print at the canonical online thresholds
    print("\n  band        b=1     b=10    b=100   b=1k    b=10k   b=1M")
    for band in BANDS:
        sub = df[df.band == band].set_index("budget")["success"]
        def g(b):
            i = sub.index[np.argmin(np.abs(sub.index - b))]
            return sub.loc[i]
        print(f"  {band:10s} {g(1):.4f}  {g(10):.4f}  {g(100):.4f}  "
              f"{g(1000):.4f}  {g(10000):.4f}  {g(1000000):.4f}")


if __name__ == "__main__":
    main()
