"""
exp_a2_inversion.py -- assemble the consumer-vs-datacenter hardware-inversion
table + figures from three sources, all kept clearly labelled by provenance:

  1. results/attacker_inversion.csv   MEASURED datacenter panel (EXP-A2, modal):
                                      deployed-owasp rows + canned -b rows.
  2. results/literature_inversion.csv CITED flagship anchors (Chick3nman gists):
                                      RTX 4090 / 5090 / H100, canned modes.
  3. results/attacker_throughput.csv  MEASURED consumer card (EXP-A1, desktop):
                                      the user's RTX 4060, deployed params.

Two comparisons come out of it:
  * RAW H/s on INT32/bitwise hashes (MD5/NTLM/SHA*): the inversion proper --
    a ~$1.6k RTX 4090 out-hashes a ~$30k H100. (measured datacenter + cited consumer)
  * $/hash = H/s per $/hr of rental: the economic inversion -- holds by a wide
    margin for EVERY consumer card, including the modest 4060, on fast hashes.

Outputs: results/inversion_table.csv, figures/inversion_raw_hps.png,
         figures/inversion_hps_per_dollar.png.  Skips any figure whose inputs
         are absent so it runs end-to-end at any stage of data collection.
"""
import os

import numpy as np
import pandas as pd

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")
FIGURES = os.path.join(os.path.dirname(__file__), "..", "figures")

# Rental $/hr.  Datacenter = modal on-demand (the market we measured on).
# Consumer = community/spot cloud (vast.ai-class, 2026); sourced in the paper.
# The inversion is robust to these exact values -- a ~2x raw-H/s win combined
# with a ~10x price gap swamps any plausible rate choice.
RENTAL_USD_HR = {
    "T4": 0.59, "L4": 0.80, "A10G": 1.10, "L40S": 1.95,
    "A100-40GB": 2.10, "A100-80GB": 2.50, "H100": 3.95, "H100 PCIe": 3.95,
    "H200": 4.54, "B200": 6.25,
    "RTX 4060": 0.12, "RTX 4090": 0.30, "RTX 5090": 0.45,
}
CONSUMER_GPU = "RTX 4090"   # EXP-A1 consumer card: rented vast.ai RTX 4090 (2026-06-19)

# Canonical scheme -> display name for the deployed (OWASP) rows.
DEPLOYED_NAMES = {"hashchain": "PBKDF2-600k", "bcrypt": "bcrypt-cost12",
                  "scrypt": "scrypt-2^15", "argon2id": "Argon2id-64MiB"}


def _rate(gpu):
    return RENTAL_USD_HR.get(gpu, np.nan)


def load_datacenter():
    p = os.path.join(RESULTS, "attacker_inversion.csv")
    if not os.path.exists(p):
        return pd.DataFrame()
    df = pd.read_csv(p)
    df["measured"] = "measured"
    df["class"] = "datacenter"
    # align deployed-scheme names with the desktop loader (canned names pass through)
    df["name"] = df["name"].map(lambda n: DEPLOYED_NAMES.get(n, n))
    return df[["class", "gpu", "name", "mode", "hps", "usd_per_hr", "measured"]]


def load_literature():
    p = os.path.join(RESULTS, "literature_inversion.csv")
    if not os.path.exists(p):
        return pd.DataFrame()
    df = pd.read_csv(p)
    # Drop any cited anchor we now have a first-party MEASURED point for, so the
    # measured row wins and nothing is double-counted (RTX 5090: see EXP-A2-5090).
    if os.path.exists(os.path.join(RESULTS, "canned_5090.csv")):
        df = df[df.gpu != "RTX 5090"]
    df["usd_per_hr"] = df["gpu"].map(_rate)
    df["measured"] = "cited"
    return df[["class", "gpu", "name", "mode", "hps", "usd_per_hr", "measured"]]


def load_consumer_5090():
    """Rented RTX 5090 (EXP-A2-5090): measured canned INT32 hashes + deployed
    OWASP params on hashcat 7.1.2 / CUDA.  This promotes the flagship from a
    cited early estimate to a first-party measured point on the inversion."""
    canned_p = os.path.join(RESULTS, "canned_5090.csv")
    dep_p = os.path.join(RESULTS, "attacker_throughput_5090.csv")
    rows = []
    if os.path.exists(canned_p):
        cd = pd.read_csv(canned_p)
        for _, r in cd.iterrows():
            rows.append({"class": "consumer", "gpu": "RTX 5090", "name": r["name"],
                         "mode": r["mode"], "hps": r["hps"]})
    if os.path.exists(dep_p):
        dd = pd.read_csv(dep_p)
        ow = dd[dd.label == "OWASP"]
        for _, r in ow.iterrows():
            rows.append({"class": "consumer", "gpu": "RTX 5090",
                         "name": DEPLOYED_NAMES.get(r["scheme"], r["scheme"]),
                         "mode": r["mode"], "hps": r["total_hps"]})
    if not rows:
        return pd.DataFrame()
    df = pd.DataFrame(rows)
    df["usd_per_hr"] = _rate("RTX 5090")
    df["measured"] = "measured"
    return df[["class", "gpu", "name", "mode", "hps", "usd_per_hr", "measured"]]


def load_consumer_desktop():
    """The user's RTX 4060 deployed-param sweep (EXP-A1). OWASP rows only."""
    p = os.path.join(RESULTS, "attacker_throughput.csv")
    if not os.path.exists(p):
        return pd.DataFrame()
    df = pd.read_csv(p)
    ow = df[df.label == "OWASP"].copy()
    if not len(ow):
        return pd.DataFrame()
    ow["name"] = ow["scheme"].map(DEPLOYED_NAMES).fillna(ow["scheme"])
    ow["gpu"] = CONSUMER_GPU
    ow["class"] = "consumer"
    ow["usd_per_hr"] = _rate(CONSUMER_GPU)
    ow["measured"] = "measured"
    ow = ow.rename(columns={"total_hps": "hps"})
    return ow[["class", "gpu", "name", "mode", "hps", "usd_per_hr", "measured"]]


def main():
    os.makedirs(FIGURES, exist_ok=True)
    parts = [load_datacenter(), load_literature(), load_consumer_desktop(), load_consumer_5090()]
    parts = [p for p in parts if len(p)]
    if not parts:
        print("[!] no inversion inputs present yet (need attacker_inversion.csv etc.)")
        return
    df = pd.concat(parts, ignore_index=True)
    df["hps"] = pd.to_numeric(df["hps"], errors="coerce")
    df = df[np.isfinite(df["hps"]) & (df["hps"] > 0)].copy()
    df["hps_per_usd_hr"] = df["hps"] / df["usd_per_hr"]
    df = df.sort_values(["name", "class", "gpu"]).reset_index(drop=True)
    df.to_csv(os.path.join(RESULTS, "inversion_table.csv"), index=False)
    print(f"wrote inversion_table.csv ({len(df)} rows)")

    # quick textual inversion summary on MD5 (the canonical INT32 case)
    md5 = df[df.name == "MD5"].sort_values("hps", ascending=False)
    if len(md5):
        print("\n--- MD5 raw H/s (the INT32 inversion) ---")
        for _, r in md5.iterrows():
            print(f"  {r['gpu']:14s} {r['class']:10s} {r['hps']/1e9:8.1f} GH/s "
                  f"({r['measured']}; {r['hps_per_usd_hr']/1e9:7.1f} GH/s per $/hr)")

    _plots(df)


def _plots(df):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception as e:
        print("[warn] matplotlib unavailable, skipping figures:", e)
        return

    # Figure 1: RAW H/s on fast INT32 hashes (the inversion proper)
    fast = ["MD5", "NTLM", "SHA1", "SHA2-256"]
    sub = df[df.name.isin(fast)]
    if len(sub):
        _grouped_bar(plt, sub, fast, "hps", "hashes / second (log)",
                     "Raw throughput on INT32/bitwise hashes\n(consumer cards out-hash datacenter accelerators)",
                     os.path.join(FIGURES, "inversion_raw_hps.png"))
    # Figure 2: $/hash on the same hashes (economic inversion)
    if len(sub):
        _grouped_bar(plt, sub, fast, "hps_per_usd_hr", "H/s per $/hr of rental (log)",
                     "Cost efficiency: hashes per dollar-hour\n(consumer wins by an even wider margin)",
                     os.path.join(FIGURES, "inversion_hps_per_dollar.png"))
    # Figure 3: deployed password hashes at the fixed deployment parameters (the paper-relevant comparison)
    deployed = ["bcrypt-cost12", "Argon2id-64MiB", "scrypt-2^15", "PBKDF2-600k"]
    dsub = df[df.name.isin(deployed)]
    if len(dsub):
        _grouped_bar(plt, dsub, deployed, "hps_per_usd_hr", "H/s per $/hr (log)",
                     "Cost efficiency on deployed password hashes\n(hashes per rental dollar-hour; consumer vs datacenter)",
                     os.path.join(FIGURES, "inversion_deployed_dollar.png"))


def _grouped_bar(plt, sub, hashes, value, ylabel, title, path):
    gpus = list(dict.fromkeys(sub.sort_values(["class", "gpu"]).gpu))
    x = np.arange(len(hashes))
    w = 0.8 / max(len(gpus), 1)
    fig, ax = plt.subplots(figsize=(11, 5.5))
    for i, g in enumerate(gpus):
        gd = sub[sub.gpu == g].set_index("name")
        vals = [gd.loc[h, value] if h in gd.index else np.nan for h in hashes]
        cls = sub[sub.gpu == g]["class"].iloc[0]
        hatch = "//" if cls == "consumer" else ("xx" if cls == "datacenter" else None)
        ax.bar(x + i * w, vals, w, label=g, hatch=hatch, edgecolor="black", linewidth=0.4)
    ax.set_yscale("log")
    ax.set_xticks(x + 0.4 - w / 2)
    ax.set_xticklabels(hashes)
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.legend(fontsize=8, ncol=2)
    ax.grid(axis="y", which="both", alpha=0.3)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
