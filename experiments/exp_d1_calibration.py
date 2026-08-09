"""
exp_d1_calibration.py -- Defender-cost calibration (the defender axis).

Two things, on whatever CPU this runs on (laptop now, desktop later):

  1. A parameter *sweep* for all four schemes, measuring single-thread latency
     (median / p95 / p99 + a bootstrap CI on the median) and peak resident set.
     From the sweep we pick, per scheme, the config whose median latency is
     closest (in log space) to each defender target in {50,100,250,500} ms.
     These iso-latency operating points are the fair-comparison backbone.

  2. The *as-deployed* OWASP / RFC-9106 recommended configs (common.OWASP_PARAMS),
     benchmarked explicitly so the paper can say what current guidance costs on
     real hardware -- and so the cost model can use a realistic defender point.

Every row is stamped with platform provenance so a laptop run and a desktop-CPU
run merge into one cross-platform table (addresses the v1 "single-machine" gap
on the *defender* side; the attacker side moves to GPU in EXP-A1/A2).

Outputs:
    results/calibration_sweep.csv   one row per configuration (kind=sweep|owasp)
    results/iso_latency.json        chosen params per (target_ms, scheme)
"""

import json
import os

import numpy as np
import pandas as pd

import common as C

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")
os.makedirs(RESULTS, exist_ok=True)

TARGETS_MS = [50, 100, 250, 500]
REPS = 15
WARMUP = 3

# Parameter sweep grids.  Argon2id now uses t=3 (RFC-9106 2nd recommendation);
# memory swept to span ~50-500 ms on a modern CPU.
GRIDS = {
    "hashchain": [
        (f"it={it//1000}k", {"iterations": it})
        for it in [120_000, 240_000, 360_000, 480_000, 600_000, 800_000,
                   1_000_000, 1_200_000, 1_600_000, 2_000_000, 2_400_000,
                   3_000_000]
    ],
    "bcrypt": [
        (f"cost={c}", {"cost": c}) for c in [8, 9, 10, 11, 12, 13, 14]
    ],
    "scrypt": [
        (f"N=2^{e},r=8", {"N": 1 << e, "r": 8, "p": 1})
        for e in [12, 13, 14, 15, 16, 17, 18, 19]
    ],
    "argon2id": [
        (f"m={m}MiB,t=3", {"m_kib": m * 1024, "t": 3, "p": 1})
        for m in [16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512]
    ],
}


def _measure(scheme, label, params, kind):
    lat = C.time_latency(scheme, params, reps=REPS, warmup=WARMUP,
                         return_samples=True)
    med_ms = lat["median"] * 1e3
    _, lo, hi = C.bootstrap_ci([s * 1e3 for s in lat["samples"]])
    rss = C.measure_peak_rss_mib(scheme, params, n_hashes=3)
    ws = C.working_set_bytes(scheme, params)
    print(f"  [{kind:5s}] {scheme:10s} {label:14s} "
          f"med={med_ms:8.2f}ms (CI {lo:.1f}-{hi:.1f}) "
          f"p99={lat['p99']*1e3:8.2f}ms rss={rss:7.1f}MiB ws={ws:,}B")
    return {
        "kind": kind,
        "scheme": scheme,
        "label": label,
        "params": json.dumps(params),
        "median_ms": med_ms,
        "median_ci_lo_ms": lo,
        "median_ci_hi_ms": hi,
        "p95_ms": lat["p95"] * 1e3,
        "p99_ms": lat["p99"] * 1e3,
        "min_ms": lat["min"] * 1e3,
        "rss_mib": rss,
        "workset_bytes": ws,
    }


def run_all():
    prov = C.platform_info()
    print("platform:", prov)
    rows = []
    print("\n--- parameter sweep ---")
    for scheme in C.ORDER:
        for label, params in GRIDS[scheme]:
            rows.append(_measure(scheme, label, params, "sweep"))
    print("\n--- OWASP / RFC-9106 as-deployed points ---")
    for scheme in C.ORDER:
        rows.append(_measure(scheme, "OWASP", C.OWASP_PARAMS[scheme], "owasp"))
    # Argon2id OWASP-minimum, for sensitivity.
    rows.append(_measure("argon2id", "OWASP-min", C.OWASP_ARGON2_MIN, "owasp"))
    df = pd.DataFrame(rows)
    for k, v in prov.items():
        df[k] = v
    return df


def pick_iso_latency(df):
    """Per target and scheme, the sweep config with median latency closest to
    the target in log space (symmetric over/under-shoot)."""
    sweep = df[df.kind == "sweep"]
    iso = {}
    for t in TARGETS_MS:
        iso[t] = {}
        for scheme in C.ORDER:
            sub = sweep[sweep.scheme == scheme].copy()
            sub["dist"] = (np.log(sub["median_ms"]) - np.log(t)).abs()
            best = sub.sort_values("dist").iloc[0]
            iso[t][scheme] = {
                "params": json.loads(best["params"]),
                "label": best["label"],
                "median_ms": float(best["median_ms"]),
                "median_ci_lo_ms": float(best["median_ci_lo_ms"]),
                "median_ci_hi_ms": float(best["median_ci_hi_ms"]),
                "rss_mib": float(best["rss_mib"]),
                "workset_bytes": int(best["workset_bytes"]),
            }
    return iso


if __name__ == "__main__":
    print("=== EXP-D1: defender-cost calibration (OWASP-anchored) ===")
    df = run_all()
    df.to_csv(os.path.join(RESULTS, "calibration_sweep.csv"), index=False)
    iso = pick_iso_latency(df)
    iso_out = {"platform": C.platform_info(), "targets": iso}
    with open(os.path.join(RESULTS, "iso_latency.json"), "w") as f:
        json.dump(iso_out, f, indent=2)
    print("\n--- chosen iso-latency operating points ---")
    for t in TARGETS_MS:
        print(f"target {t} ms:")
        for scheme in C.ORDER:
            e = iso[t][scheme]
            print(f"    {scheme:10s} {e['label']:14s} "
                  f"median={e['median_ms']:7.1f}ms ws={e['workset_bytes']:,}B")
    print("\nwrote results/calibration_sweep.csv, results/iso_latency.json")
