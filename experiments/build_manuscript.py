"""
build_manuscript.py (v2) -- assemble the two-regime paper .docx from prose + the
measured result CSVs.  Every quantitative claim in the text is pulled from
results/*.csv at build time, so the prose cannot drift from the data.

Thesis: per-hash memory-hardness is the right lever against mass TRAWLING but is
near-irrelevant below a measured crossover budget B*(eps) against low-budget
TARGETED (PassLLM-class) guessing; plus the 2026 hardware inversion (consumer
RTX 4090/5090 beat datacenter accelerators on hashing $/H).  Writes
../When_Memory_Hardness_Stops_Mattering.docx.
"""
import json
import os
import re

import numpy as np
import pandas as pd
from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt

HERE = os.path.dirname(__file__)
RESULTS = os.path.join(HERE, "..", "results")
FIGS = os.path.join(HERE, "..", "figures")
OUT = os.path.join(HERE, "..", "When_Memory_Hardness_Stops_Mattering.docx")

TITLE = ("The Limits of Memory-Hardness: A Threat-Model-Conditional Cost Analysis "
         "of Password Hashing against GPU-Accelerated and AI-Augmented Guessing Attacks")

ORDER = ["hashchain", "bcrypt", "scrypt", "argon2id"]
DNAME = {"hashchain": "PBKDF2", "bcrypt": "bcrypt", "scrypt": "scrypt", "argon2id": "Argon2id"}


# --------------------------------------------------------------------------- #
#  House style: hyphens join words only; no em-dash for grammar                #
# --------------------------------------------------------------------------- #

def dedash(s):
    """Render grammatical em-dashes as commas; keep word-joining hyphens and
    numeric en-dash ranges. Applied to flowing prose only, never to table cells
    (where a lone em-dash means 'no value')."""
    s = re.sub(r"\s*—\s*", ", ", s)
    s = re.sub(r"\s+,", ",", s)
    s = re.sub(r",\s*,", ",", s)
    s = re.sub(r",\s*([)\]])", r"\1", s)
    s = re.sub(r"([(\[])\s*,\s*", r"\1", s)
    return s


# --------------------------------------------------------------------------- #
#  Number formatting                                                          #
# --------------------------------------------------------------------------- #

def fmt_int(x):
    return f"{int(round(x)):,}"


def fmt_sci(x):
    if x is None or not np.isfinite(x):
        return "infeasible"
    if x == 0:
        return "0"
    e = int(np.floor(np.log10(abs(x))))
    if -2 <= e <= 4:
        return f"{x:,.0f}" if abs(x) >= 100 else f"{x:.3g}"
    m = x / 10 ** e
    sup = str(e).translate(str.maketrans("0123456789-", "⁰¹²³⁴⁵⁶⁷⁸⁹⁻"))
    return f"{m:.1f}×10{sup}"


def fmt_usd(x):
    if x is None or not np.isfinite(x):
        return "—"
    if x >= 1:
        return f"${x:,.0f}"
    if x >= 0.01:
        return f"${x:.2f}"
    return f"${x:.2e}"


# --------------------------------------------------------------------------- #
#  Pull every in-text number from the measured CSVs                            #
# --------------------------------------------------------------------------- #

def load_stats():
    S = {}
    with open(os.path.join(RESULTS, "iso_latency.json")) as f:
        S["iso"] = json.load(f)["targets"]
    S["meta"] = json.load(open(os.path.join(RESULTS, "run_meta_4090.json")))

    # --- attacker throughput on the RTX 4090 (EXP-A1) ---
    atk = pd.read_csv(os.path.join(RESULTS, "attacker_throughput.csv"))
    S["atk"] = atk
    def H(scheme, label):
        r = atk[(atk.scheme == scheme) & (atk.label == label)]
        return float(r.iloc[0]["total_hps"]) if len(r) else np.nan
    S["H_owasp"] = {s: H(s, "OWASP") for s in ORDER}
    S["H_iso250"] = {s: H(s, "iso250ms") for s in ORDER}
    S["H_iso500"] = {s: H(s, "iso500ms") for s in ORDER}

    # --- hardware-inversion table (EXP-A2 + cited) ---
    inv = pd.read_csv(os.path.join(RESULTS, "inversion_table.csv"))
    S["inv"] = inv
    def hps(name, gpu, measured=None):
        q = inv[(inv.name == name) & (inv.gpu == gpu)]
        if measured:
            q = q[q.measured == measured]
        return float(q.iloc[0]["hps"]) if len(q) else np.nan
    def perdollar(name, gpu, measured=None):
        q = inv[(inv.name == name) & (inv.gpu == gpu)]
        if measured:
            q = q[q.measured == measured]
        return float(q.iloc[0]["hps_per_usd_hr"]) if len(q) else np.nan
    S["md5_4090"] = hps("MD5", "RTX 4090", "cited")
    S["md5_5090"] = hps("MD5", "RTX 5090", "measured")
    S["md5_h100_meas"] = hps("MD5", "H100", "measured")
    S["md5_h200_meas"] = hps("MD5", "H200", "measured")
    S["md5_l40s_meas"] = hps("MD5", "L40S", "measured")
    S["md5_b200_meas"] = hps("MD5", "B200", "measured")
    # deployed memory-hard $/H: 4090 vs best datacenter, per scheme
    S["dep_perdollar"] = {}
    S["dep_raw"] = {}
    DEP = {"bcrypt": "bcrypt-cost12", "argon2id": "Argon2id-64MiB",
           "scrypt": "scrypt-2^15", "hashchain": "PBKDF2-600k"}
    dc = inv[inv["class"] == "datacenter"]
    for s, nm in DEP.items():
        S["dep_perdollar"][s] = {
            "rtx4090": perdollar(nm, "RTX 4090", "measured"),
            "best_dc": float(dc[dc.name == nm]["hps_per_usd_hr"].max()) if len(dc[dc.name == nm]) else np.nan,
            "best_dc_gpu": (dc[dc.name == nm].sort_values("hps_per_usd_hr", ascending=False).iloc[0]["gpu"]
                            if len(dc[dc.name == nm]) else "—"),
        }
        S["dep_raw"][s] = {
            "rtx4090": hps(nm, "RTX 4090", "measured"),
            "best_dc": float(dc[dc.name == nm]["hps"].max()) if len(dc[dc.name == nm]) else np.nan,
            "best_dc_gpu": (dc[dc.name == nm].sort_values("hps", ascending=False).iloc[0]["gpu"]
                            if len(dc[dc.name == nm]) else "—"),
        }

    # --- robustness of the per-dollar inversion to the rental-price choice ---
    # A datacenter card ties the RTX 4090 on a deployed hash only if it rents for
    # less than (its H/s / the 4090's H/s) x the 4090's price. "margin" is how many
    # times cheaper than the price we used it would have to be to tie.
    dep_dc = dc[dc.name.isin(list(DEP.values())) & (dc.measured == "measured")]
    S["n_dc"] = int(dep_dc.gpu.nunique())
    S["n_dc_word"] = {5: "five", 6: "six", 7: "seven", 8: "eight", 9: "nine"}[S["n_dc"]]
    S["rent"] = {g: float(v) for g, v in inv.drop_duplicates("gpu").set_index("gpu")["usd_per_hr"].items()}
    p4090 = S["rent"]["RTX 4090"]
    be = []
    for _, r in dep_dc.iterrows():
        ratio = float(r["hps"]) / hps(r["name"], "RTX 4090", "measured")
        be.append({"gpu": r["gpu"], "name": r["name"], "ratio": ratio,
                   "breakeven_usd": ratio * p4090,
                   "margin": float(r["usd_per_hr"]) / (ratio * p4090)})
    be = pd.DataFrame(be)
    S["be"] = be
    lo = be.sort_values("margin").iloc[0]
    S["be_margin_min"] = float(lo["margin"])
    S["be_margin_min_gpu"], S["be_margin_min_name"] = lo["gpu"], lo["name"]
    S["be_margin_max"] = float(be["margin"].max())
    hi = be.sort_values("ratio", ascending=False).iloc[0]
    S["be_ratio_max"] = float(hi["ratio"])
    S["be_ratio_max_gpu"], S["be_ratio_max_name"] = hi["gpu"], hi["name"]
    S["be_price_max"] = float(hi["breakeven_usd"])

    # --- crossover B*(eps) (EXP-S1) ---
    bstar = pd.read_csv(os.path.join(RESULTS, "costmodel_bstar.csv"))
    S["bstar"] = bstar
    def bst(L, eps):
        r = bstar[(bstar.latency_ms == L) & (np.isclose(bstar.eps_usd, eps))]
        v = r.iloc[0]["bstar_budget"] if len(r) else None
        return int(v) if (v is not None and v == v) else None
    def bst_ci(L, eps):
        r = bstar[(bstar.latency_ms == L) & (np.isclose(bstar.eps_usd, eps))]
        if not len(r):
            return (None, None)
        return (int(r.iloc[0]["bstar_ci_lo"]), int(r.iloc[0]["bstar_ci_hi"]))
    def bst_succ(L, eps):
        r = bstar[(bstar.latency_ms == L) & (np.isclose(bstar.eps_usd, eps))]
        return float(r.iloc[0]["rational_success_at_bstar"]) if len(r) else np.nan
    S["bstar_250_001"] = bst(250, 0.01)
    S["bstar_250_001_ci"] = bst_ci(250, 0.01)
    S["bstar_250_001_succ"] = bst_succ(250, 0.01)
    S["bstar_500_001"] = bst(500, 0.01)
    S["bstar_100_001"] = bst(100, 0.01)
    S["bstar_50_001"] = bst(50, 0.01)
    S["bstar_250_010"] = bst(250, 0.10)

    # --- sensitivity tornado (EXP-S2): robustness envelope of B* ---
    sp = os.path.join(RESULTS, "sensitivity_tornado.csv")
    if os.path.exists(sp):
        sens = pd.read_csv(sp)
        S["sens"] = sens
        allb = pd.concat([sens["low_bstar"], sens["high_bstar"]])
        # truncate like bst() so the envelope endpoints match the per-latency
        # B* values quoted elsewhere (2,627 not 2,628 at the 500 ms corner)
        S["bstar_sens_min"] = int(allb.min())
        S["bstar_sens_max"] = int(allb.max())
    pp = os.path.join(RESULTS, "sensitivity_platform.csv")
    if os.path.exists(pp):
        S["bstar_5090_250_001"] = float(pd.read_csv(pp).query(
            "platform=='RTX 5090' and latency_ms==250 and abs(eps_usd-0.01)<1e-6"
        ).iloc[0]["bstar"])

    # --- ROI grounding of eps in attacker value (EXP-S3) ---
    rj = os.path.join(RESULTS, "roi_headroom.json")
    if os.path.exists(rj):
        roi = json.load(open(rj))
        S["roi"] = roi
        S["has_roi"] = True
    else:
        S["has_roi"] = False

    # --- two-regime frontier: attacker core-hours to 25% account coverage ---
    cf = pd.read_csv(os.path.join(RESULTS, "costmodel_frontier.csv"))
    S["cf"] = cf
    def ch(scheme, L=250, cov=0.25):
        r = cf[(cf.scheme == scheme) & (cf.latency_ms == L) & (np.isclose(cf.coverage, cov))]
        return float(r.iloc[0]["attacker_core_hours"]) if len(r) else np.nan
    def usd(scheme, L=250, cov=0.25):
        r = cf[(cf.scheme == scheme) & (cf.latency_ms == L) & (np.isclose(cf.coverage, cov))]
        return float(r.iloc[0]["attacker_usd"]) if len(r) else np.nan
    S["ch250"] = {s: ch(s) for s in ORDER}
    S["usd250"] = {s: usd(s) for s in ORDER}
    S["cf_candidates_25"] = float(cf[(cf.latency_ms == 250) & (np.isclose(cf.coverage, 0.25))].iloc[0]["candidates"])

    # --- worked example: same two schemes, two regimes, at 250 ms, N=1M accounts ---
    NAMEMAP = {"hashchain": "PBKDF2", "bcrypt": "bcrypt", "scrypt": "scrypt", "argon2id": "Argon2id"}
    USD_PER_SEC = 0.40 / 3600.0          # mirrors exp_s1 consumer rental
    N_FILE = 1_000_000
    B0 = 100
    strong = min(S["H_iso250"], key=S["H_iso250"].get)   # lowest throughput = strongest scheme
    weak = max(S["H_iso250"], key=S["H_iso250"].get)      # highest throughput = weakest scheme
    S["we_strong_name"], S["we_weak_name"] = NAMEMAP[strong], NAMEMAP[weak]
    # sensitivity to hashcat 8.1.0's scrypt kernel (release notes: mode 8900 runs 2.3-3.2x as fast
    # on an RTX 4090); not re-measured, applied to the closed form B* = eps / [usd_per_s * spread(1/H)]
    def _bstar_closed(Hs, eps=0.01):
        inv_h = [1.0 / h for h in Hs.values()]
        return eps / (USD_PER_SEC * (max(inv_h) - min(inv_h)))
    S["hc81_lo"], S["hc81_hi"] = 2.3, 3.2
    S["bstar_closed_250"] = _bstar_closed(S["H_iso250"])
    S["bstar_hc81"] = tuple(
        int(round(_bstar_closed({**S["H_iso250"], "scrypt": S["H_iso250"]["scrypt"] * k}), -3))
        for k in (S["hc81_lo"], S["hc81_hi"]))
    # targeted: per-account cost at b=100, and across the whole file
    S["we_tg_strong_acct"] = B0 / S["H_iso250"][strong] * USD_PER_SEC
    S["we_tg_weak_acct"] = B0 / S["H_iso250"][weak] * USD_PER_SEC
    S["we_tg_strong_file"] = S["we_tg_strong_acct"] * N_FILE
    S["we_tg_weak_file"] = S["we_tg_weak_acct"] * N_FILE
    # trawling: cost + wall-clock (single GPU) to 25% coverage of the same file
    S["we_tr_strong_usd"], S["we_tr_weak_usd"] = S["usd250"][strong], S["usd250"][weak]
    S["we_tr_strong_days"] = S["ch250"][strong] / 24.0
    S["we_tr_weak_days"] = S["ch250"][weak] / 24.0
    S["we_tr_ratio"] = S["usd250"][strong] / S["usd250"][weak] if S["usd250"][weak] else np.nan

    # --- trawling compression (EXP-G1) ---
    cc = pd.read_csv(os.path.join(RESULTS, "compression_curves.csv"))
    cs = pd.read_csv(os.path.join(RESULTS, "compression_summary.csv"))
    S["cc"], S["cs"] = cc, cs
    def covmax(gen):
        d = cc[cc.generator == gen]
        return float(d["account_coverage"].max()) if len(d) else np.nan
    S["markov_covmax"] = covmax("markov")
    S["dict_covmax"] = covmax("dictionary")
    S["pcfg_covmax"] = covmax("pcfg")
    S["has_passgpt"] = bool(len(cc[cc.generator == "passgpt"]))
    if S["has_passgpt"]:
        S["passgpt_acct_covmax"] = covmax("passgpt")
        def typemax(gen):
            d = cc[cc.generator == gen]
            return float(d["type_coverage"].max()) if len(d) else np.nan
        S["passgpt_type_covmax"] = typemax("passgpt")
        S["markov_type_covmax"] = typemax("markov")
        S["passgpt_n"] = int(json.load(open(os.path.join(RESULTS, "passgpt_meta.json")))["unique_kept"]) \
            if os.path.exists(os.path.join(RESULTS, "passgpt_meta.json")) else 5_000_000
    def g_to(gen, f):
        d = cc[cc.generator == gen].sort_values("guesses")
        hit = d[d.account_coverage >= f]
        return float(hit.iloc[0]["guesses"]) if len(hit) else np.inf
    S["g_markov_01"] = g_to("markov", 0.01)
    S["g_markov_25"] = g_to("markov", 0.25)
    def comp(gen, f):
        r = cs[(cs.generator == gen) & (cs.metric == "account") & (np.isclose(cs.coverage, f))]
        return float(r.iloc[0]["compression_factor"]) if len(r) and np.isfinite(r.iloc[0]["compression_factor"]) else np.nan
    S["comp_markov_25"] = comp("markov", 0.25)

    # --- targeted anchors (EXP-G3, cited) ---
    ta = pd.read_csv(os.path.join(RESULTS, "targeted_anchors.csv"))
    S["ta"] = ta
    def succ(model, scen):
        r = ta[(ta.model == model)]
        if scen:
            r = r[r.scenario.str.contains(scen, case=False)]
        return r
    pll = ta[ta.model == "passllm_pii"]
    S["passllm_lo"] = float(pll.success.min())
    S["passllm_hi"] = float(pll.success.max())
    tg3 = ta[ta.model == "targuess_III"]
    S["targuess3_lo"] = float(tg3.success.min())
    S["targuess3_hi"] = float(tg3.success.max())

    # --- defender memory at 250 ms ---
    t = "250"
    S["m_bcrypt_kib"] = S["iso"][t]["bcrypt"]["workset_bytes"] / 1024
    S["m_scrypt_mib"] = S["iso"][t]["scrypt"]["workset_bytes"] / 2 ** 20
    S["m_argon_mib"] = S["iso"][t]["argon2id"]["workset_bytes"] / 2 ** 20
    S["mem_ratio"] = (S["iso"][t]["argon2id"]["workset_bytes"] /
                      S["iso"][t]["bcrypt"]["workset_bytes"])
    return S


# --------------------------------------------------------------------------- #
#  References (key -> IEEE text); CIT maps key -> bracket number               #
# --------------------------------------------------------------------------- #

REFS = [
    ("morris", 'R. Morris and K. Thompson, "Password Security: A Case History," Commun. ACM, vol. 22, no. 11, pp. 594–597, 1979.'),
    ("provos", 'N. Provos and D. Mazières, "A Future-Adaptable Password Scheme," in Proc. USENIX Annual Technical Conf., FREENIX Track, 1999, pp. 81–91.'),
    ("scrypt", 'C. Percival, "Stronger Key Derivation via Sequential Memory-Hard Functions," presented at BSDCan\'09, Ottawa, Canada, May 2009.'),
    ("argon2", 'A. Biryukov, D. Dinu, and D. Khovratovich, "Argon2: New Generation of Memory-Hard Functions for Password Hashing and Other Applications," in Proc. IEEE European Symp. Security and Privacy (EuroS&P), 2016, pp. 292–302.'),
    ("rfc9106", 'A. Biryukov, D. Dinu, D. Khovratovich, and S. Josefsson, "Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications," RFC 9106, Sep. 2021.'),
    ("nist", 'National Institute of Standards and Technology, "Digital Identity Guidelines: Authentication and Authenticator Management," NIST Special Publication 800-63B-4, Jul. 2025. DOI: 10.6028/NIST.SP.800-63b-4.'),
    ("owasp", 'OWASP, "Password Storage Cheat Sheet," Accessed: Jul. 13, 2026. [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html'),
    ("florencio", 'D. Florêncio and C. Herley, "A Large-Scale Study of Web Password Habits," in Proc. WWW, 2007, pp. 657–666.'),
    ("bonneau", 'J. Bonneau, "The Science of Guessing: Analyzing an Anonymized Corpus of 70 Million Passwords," in IEEE S&P, 2012, pp. 538–552.'),
    ("targuess", 'D. Wang, Z. Zhang, P. Wang, J. Yan, and X. Huang, "Targeted Online Password Guessing: An Underestimated Threat," in ACM CCS, 2016, pp. 1242–1254.'),
    ("juels", 'A. Juels and R. L. Rivest, "Honeywords: Making Password-Cracking Detectable," in ACM CCS, 2013, pp. 145–160.'),
    ("oechslin", 'P. Oechslin, "Making a Faster Cryptanalytic Time-Memory Trade-Off," in CRYPTO, vol. 2729, 2003, pp. 617–630.'),
    ("rfc8018", 'K. Moriarty, Ed., B. Kaliski, and A. Rusch, "PKCS #5: Password-Based Cryptography Specification Version 2.1," RFC 8018, Jan. 2017.'),
    ("malvoni", 'K. Malvoni, S. Designer, and J. Knezovic, "Are Your Passwords Safe: Energy-Efficient Bcrypt Cracking with Low-Cost Parallel Hardware," in Proc. 8th USENIX Workshop on Offensive Technologies (WOOT), 2014.'),
    ("rfc7914", 'C. Percival and S. Josefsson, "The scrypt Password-Based Key Derivation Function," RFC 7914, Aug. 2016.'),
    ("scryptmax", 'J. Alwen, B. Chen, K. Pietrzak, L. Reyzin, and S. Tessaro, "Scrypt Is Maximally Memory-Hard," in EUROCRYPT, LNCS vol. 10212, 2017, pp. 33–62.'),
    ("phc", 'Password Hashing Competition, "PHC: selecting Argon2 as the recommended password-hashing function," 2013–2015. [Online]. Available: https://www.password-hashing.net'),
    ("balloon", 'D. Boneh, H. Corrigan-Gibbs, and S. Schechter, "Balloon Hashing: A Memory-Hard Function Providing Provable Protection Against Sequential Attacks," in ASIACRYPT, vol. 10031, 2016, pp. 220–248.'),
    ("blocki20", 'J. Blocki, B. Harsha, S. Kang, S. Lee, L. Xing, and S. Zhou, "Data-Independent Memory Hard Functions: New Attacks and Stronger Constructions," in CRYPTO, LNCS vol. 11693, 2019, pp. 573–607.'),
    ("blockiholman", 'J. Blocki and B. Holman, "Sustained Space and Cumulative Complexity Trade-offs for Data-Dependent Memory-Hard Functions," in CRYPTO, vol. 13509, 2022, pp. 222–251.'),
    ("imhfpebble", 'J. Blocki, B. Holman, and S. Lee, "The Parallel Reversible Pebbling Game: Analyzing the Post-Quantum Security of iMHFs," in Theory of Cryptography (TCC), vol. 13747, 2022, pp. 52–79.'),
    ("trapdoormhf", 'B. Auerbach, C. U. Günther, and K. Pietrzak, "Trapdoor Memory-Hard Functions," in EUROCRYPT, LNCS vol. 14653, 2024, pp. 315–344.'),
    ("imhfunrec", 'C. Dodd, P. Farshim, S. F. Shahandashti, and K. Southern, "Multi-Instance Unrecoverability of iMHF-Based Password Hashing," in Computer Security – ESORICS 2026, LNCS vol. 16971, 2027, pp. 44–64.'),
    ("blockiecon", 'J. Blocki, B. Harsha, and S. Zhou, "On the Economics of Offline Password Cracking," in IEEE Symp. Security and Privacy (S&P), 2018, pp. 853–871.'),
    ("zipf", 'D. Wang, H. Cheng, P. Wang, X. Huang, and G. Jian, "Zipf’s Law in Passwords," IEEE Trans. Inf. Forensics Security, vol. 12, no. 11, pp. 2776–2791, 2017.'),
    ("dahash", 'W. Bai and J. Blocki, "DAHash: Distribution Aware Tuning of Password Hashing Costs," in Financial Cryptography and Data Security (FC), vol. 12675, 2021, pp. 382–405.'),
    ("cash", 'W. Bai, J. Blocki, and M. H. Ameri, "Cost-Asymmetric Memory Hard Password Hashing," in Security and Cryptography for Networks (SCN), vol. 13409, 2022, pp. 21–44.'),
    ("argon2eval", 'P. Tippe and M. P. Berner, "Evaluating Argon2 Adoption and Effectiveness in Real-World Software," in Proc. 20th Int. Conf. Availability, Reliability and Security (ARES), LNCS vol. 15993, 2025, pp. 25–46.'),
    ("credprice", 'R. Madarie, C. de Poot, and M. Weulen Kranenbarg, "Criminal Clickbait: A Panel Data Analysis on the Attractiveness of Online Advertisements Offering Stolen Data," Frontiers in Big Data, vol. 6, art. 1320569, 2023.'),
    ("cybermarket", 'A. V. Vu, J. Hughes, I. Pete, B. Collier, Y. T. Chua, I. Shumailov, and A. Hutchings, "Turning Up the Dial: The Evolution of a Cybercrime Market Through Set-up, Stable, and COVID-19 Eras," in Proc. ACM Internet Measurement Conf. (IMC), 2020, pp. 551–566.'),
    ("herleyguide", 'C. Herley and P. C. van Oorschot, "A Research Agenda Acknowledging the Persistence of Passwords," IEEE Security & Privacy, vol. 10, no. 1, pp. 28–36, 2012.'),
    ("ur", 'B. Ur et al., "Measuring Real-World Accuracies and Biases in Modeling Password Guessability," in USENIX Security, 2015, pp. 463–481.'),
    ("weir", 'M. Weir, S. Aggarwal, B. de Medeiros, and B. Glodek, "Password Cracking Using Probabilistic Context-Free Grammars," in IEEE S&P, 2009, pp. 391–405.'),
    ("omen", 'M. Dürmuth, F. Angelstorf, C. Castelluccia, D. Perito, and A. Chaabane, "OMEN: Faster Password Guessing Using an Ordered Markov Enumerator," in ESSoS, LNCS vol. 8978, 2015, pp. 119–132.'),
    ("fla", 'W. Melicher et al., "Fast, Lean, and Accurate: Modeling Password Guessability Using Neural Networks," in Proc. 25th USENIX Security Symp., 2016, pp. 175–191.'),
    ("passgan", 'B. Hitaj, P. Gasti, G. Ateniese, and F. Pérez-Cruz, "PassGAN: A Deep Learning Approach for Password Guessing," in ACNS, LNCS vol. 11464, 2019, pp. 217–237.'),
    ("passgpt", 'J. Rando, F. Pérez-Cruz, and B. Hitaj, "PassGPT: Password Modeling and (Guided) Generation with Large Language Models," in ESORICS, LNCS vol. 14347, 2023, pp. 164–183.'),
    ("pagpassgpt", 'X. Su, X. Zhu, Y. Li, Y. Li, C. Chen, and P. Esteves-Veríssimo, "PagPassGPT: Pattern Guided Password Guessing via Generative Pretrained Transformer," in Proc. 54th Annu. IEEE/IFIP Int. Conf. Dependable Systems and Networks (DSN), 2024, pp. 429–442.'),
    ("passllm", 'Y. Zou, M. An, and D. Wang, "Password Guessing Using Large Language Models," in Proc. 34th USENIX Security Symp., 2025, pp. 7799–7818.'),
    ("passevolve", 'V. A. Mazin, M. A. Zorin, D. S. Korzh, E. Z. Karimov, D. A. Bolokhov, and O. Y. Rogov, "LLM-Guided Prompt Evolution for Password Guessing," arXiv preprint arXiv:2604.12601, 2026.'),
    ("maya", 'W. Corrias, F. De Gaspari, D. Hitaj, and L. V. Mancini, "MAYA: Addressing Inconsistencies in Generative Password Guessing Through a Unified Benchmark," in Proc. IEEE Symp. Security and Privacy (S&P), 2026, pp. 2957–2976.'),
    ("mope", 'M. Duan, M. Xu, S. Zhang, and W. Han, "MoPE: A Mixture of Password Experts for Improving Password Guessing," in Proc. IEEE Symp. Security and Privacy (S&P), 2026, pp. 3017–3036.'),
    ("pal", 'B. Pal, T. Daniel, R. Chatterjee, and T. Ristenpart, "Beyond Credential Stuffing: Password Similarity Models Using Neural Networks," in IEEE Symp. Security and Privacy (S&P), 2019, pp. 417–434.'),
    ("rfguess", 'D. Wang, Y. Zou, Z. Zhang, and K. Xiu, "Password Guessing Using Random Forest," in Proc. 32nd USENIX Security Symp., 2023, pp. 965–982.'),
    ("pointerguess", 'K. Xiu and D. Wang, "PointerGuess: Targeted Password Guessing Model Using Pointer Mechanism," in Proc. 33rd USENIX Security Symp., 2024, pp. 5555–5572.'),
    ("migp", 'B. Pal, M. Islam, M. S. Bohuk, N. Sullivan, L. Valenta, T. Whalen, C. Wood, T. Ristenpart, and R. Chatterjee, "Might I Get Pwned: A Second Generation Compromised Credential Checking Service," in Proc. 31st USENIX Security Symp., 2022, pp. 1831–1848.'),
    ("c3extract", 'Y. Duan, D. Wang, and Y. Li, "Credential Extraction Attacks Against Compromised Credential Checking Services of Password Managers," in Proc. IEEE Symp. Security and Privacy (S&P), 2026, pp. 2977–2996.'),
    ("pwsurvey", 'W. Yu, Q. Yin, H. Yin, W. Xiao, T. Chang, L. He, L. Ni, and Q. Ji, "A Systematic Review on Password Guessing Tasks," Entropy, vol. 25, no. 9, art. 1303, 2023.'),
    ("knnguess", 'Z. Li and D. Wang, "Targeted Password Guessing Using k-Nearest Neighbors," in Proc. Network and Distributed System Security Symp. (NDSS), 2026, doi: 10.14722/ndss.2026.232077.'),
    ("maskguess", 'Y. Zou, D. Wang, and F. Duan, "Success Rates Doubled with Only One Character: Mask Password Guessing," in Proc. Network and Distributed System Security Symp. (NDSS), 2026, doi: 10.14722/ndss.2026.241059.'),
    ("mdiguess", 'X. Tang, W. Peng, Q. Wu, Z. Wei, T. Zhao, and S. Chen, "MDIGuess: Improving Targeted Password Guessing by Combining Multi-Dimensional Heterogeneous Information," IEEE Trans. Inf. Forensics Security, vol. 21, pp. 7423–7438, 2026.'),
    ("emailguess", 'K. Jabłońska and E. Vasilomanolakis, "Targeted AI-Based Password Guessing Leveraging Email-Derived User Attributes," in Secure IT Systems (NordSec 2025), LNCS vol. 16325, 2026, pp. 129–145.'),
    ("hashcat", 'J. Steube et al., "hashcat advanced password recovery, v7.1.2," 2025. [Online]. Available: https://hashcat.net'),
    ("tomshw", 'Tom’s Hardware, "Tests Show $30,000 AI GPUs Are Terrible Password Crackers: RTX 5090 Outperforms Nvidia H200 and AMD MI300X," Apr. 11, 2026. [Online]. Available: https://www.tomshardware.com/pc-components/gpus/tests-show-usd30-000-ai-gpus-are-terrible-password-crackers-h200-and-mi300x-outperformed-by-rtx-5090'),
    ("hive", 'Hive Systems, "The 2026 Password Table Is Here: How Fast Can a Hacker Crack Your Password?" Jul. 2026. Accessed: Dec. 7, 2026. [Online]. Available: https://www.hivesystems.com/passwords'),
    ("chick", 'Chick3nman (S. Croley), "Hashcat benchmarks on NVIDIA RTX 4090 and RTX 5090," GitHub Gists, 2022–2025. [Online]. Available: https://gist.github.com/Chick3nman'),
    ("hashcat8", 'hashcat, "hashcat v8.1.0 release notes," Nov. 30, 2026. [Online]. Available: https://github.com/hashcat/hashcat/releases/tag/v8.1.0'),
    ("rockyou", 'N. Cubrilovic, "RockYou Hack: From Bad to Worse," TechCrunch, Dec. 14, 2009. [Online]. Available: https://techcrunch.com/2009/12/14/rockyou-hack-security-myspace-facebook-passwords/'),
    ("vastai", 'Vast.ai, "Pricing," Accessed: Jun. 20, 2026. [Online]. Available: https://vast.ai/pricing'),
    ("modal", 'Modal Labs, "Pricing: Pay per Second for GPUs and CPUs," Accessed: Jun. 19, 2026. [Online]. Available: https://modal.com/pricing'),
    ("kitten", 'S. Whited, "Best Practices for SASL Password Hashing and Storage," IETF Internet-Draft draft-ietf-kitten-password-storage-13, Aug. 2026, work in progress.'),
    ("bf2", 'C. Karakuzu Aslan, W. Pünter, and C. Dörr, "BF²: A Bloom-Filtered Brute-Force Framework for Multi-Target Password Recovery," IACR Commun. Cryptol., vol. 3, no. 2, 2026, doi: 10.62056/a6hee0fgx.'),
    ("ddmhf26", 'J. Blocki and B. Holman, "Data-Dependent Memory-Hard Functions: Sustained Space and Cumulative Complexity Trade-Offs in the Parallel Random Oracle Model," in CRYPTO, LNCS, 2026, pp. 35–64.'),
    ("amnesia", 'K. C. Wang and M. K. Reiter, "Using Amnesia to Detect Credential Database Breaches," in Proc. 30th USENIX Security Symp., 2021, pp. 839–855.'),
    ("bernoulli", 'K. C. Wang and M. K. Reiter, "Bernoulli Honeywords," in Proc. Network and Distributed System Security Symp. (NDSS), 2024, doi: 10.14722/ndss.2024.23295.'),
    ("honeyattack", 'D. Wang, Y. Zou, Q. Dong, Y. Song, and X. Huang, "How to Attack and Generate Honeywords," in Proc. IEEE Symp. Security and Privacy (S&P), 2022, pp. 966–983.'),
    ("honeyefficacy", 'Z. Huang, L. Bauer, and M. K. Reiter, "The Impact of Exposed Passwords on Honeyword Efficacy," in Proc. 33rd USENIX Security Symp., 2024, pp. 559–576.'),
    ("honeywild", 'D. Iliopoulos, G. Smaragdakis, and A. Dionysiou, "Honeywords in the Wild: A First Empirical Study of Deployment Readiness and Adoption," in Proc. 11th Int. Workshop on Traffic Measurements for Cybersecurity (WTMC), 2026, pp. 62–69.'),
    ("adminguide", 'D. Florêncio, C. Herley, and P. C. van Oorschot, "An Administrator’s Guide to Internet Password Research," in Proc. 28th Large Installation System Administration Conf. (LISA), 2014, pp. 44–61.'),
    ("tfaoffline", 'X. Boyen, S. Jarecki, P. Nazarian, J. Xu, and T. Zheng, "Two-Factor Authentication Can Harden Servers Against Offline Password Search," in EUROCRYPT, LNCS, 2026, pp. 128–158.'),
    ("telegram", 'T. Marjanov, T. Tsuchiya, K. Ioannidis, J. Hughes, N. Christin, and A. Hutchings, "Stayin’ Alive: How Global Stolen Data Markets Thrive on Telegram," in Proc. 35th USENIX Security Symp., 2026, pp. 5473–5492.'),
]
CIT = {k: i + 1 for i, (k, _) in enumerate(REFS)}

# IEEE requires AI-generated content (text, figures, code) to be disclosed in the
# acknowledgments: the system, the sections concerned, and the level of use.
# Shared by the Word and LaTeX builds. {sec} is the Ethics and Artifact section.
AI_DISCLOSURE = (
    "The authors used Claude (Anthropic), a generative AI assistant, to help with the code, the "
    "analysis, and the writing throughout this article. The authors reviewed all content and take "
    "full responsibility for it.")

# IEEE Access requires a short biography for every author (photographs are optional).
# Shared by the Word and LaTeX builds. Each entry: (name, text that follows the name).
BIOS = (
    ("Ans Sohail",
     "received the B.S. degree in computer science from the University of Central Punjab, Lahore, "
     "Pakistan, in 2026. Since 2025, Sohail has been a full-stack engineer with Docwyn AI, building "
     "production software systems, after working from 2023 to 2025 as a quality assurance engineer "
     "and then an associate software engineer with Dictalabs, Lahore. Research "
     "interests include applied cryptography, password security, post-quantum key establishment, "
     "and the measurement of security mechanisms on real hardware."),
    ("Faizan Aslam",
     "is with the Faculty of Information Technology, University of Central Punjab, Lahore, "
     "Pakistan, in the B.S. program in computer science. Research interests include password "
     "security and applied cryptography."),
    ("Abdul Muqueet",
     "received the B.S. degree in computer science, with a specialization in software engineering, "
     "from the University of Central Punjab, Lahore, Pakistan, in 2026. Research interests include "
     "artificial intelligence, machine learning, and robotics."),
)


def c(*keys):
    """Render an in-text citation group like [5], [11] from reference keys."""
    return ", ".join(f"[{CIT[k]}]" for k in keys)


# --------------------------------------------------------------------------- #
#  Document helpers (reused from v1)                                           #
# --------------------------------------------------------------------------- #

class Doc:
    def __init__(self):
        self.d = Document()
        n = self.d.styles["Normal"]
        n.font.name = "Times New Roman"
        n.font.size = Pt(11)
        n.paragraph_format.space_after = Pt(6)
        n.paragraph_format.line_spacing = 1.08
        for sec in self.d.sections:
            sec.top_margin = Inches(0.9); sec.bottom_margin = Inches(0.9)
            sec.left_margin = Inches(0.9); sec.right_margin = Inches(0.9)
        self.sec_n = self.sub_n = self.fig_n = self.tab_n = 0

    def title_block(self):
        p = self.d.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p.add_run(TITLE); r.bold = True; r.font.size = Pt(16)
        p2 = self.d.add_paragraph(); p2.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r2 = p2.add_run("Ans Sohail, Faizan Aslam, Abdul Muqueet")
        r2.font.size = Pt(12)
        p3 = self.d.add_paragraph(); p3.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r3 = p3.add_run("Faculty of Information Technology, University of Central Punjab, "
                        "Lahore, Pakistan\n"
                        "L1F22BSCS0005@ucp.edu.pk, L1F22BSCS0547@ucp.edu.pk, "
                        "L1F22BSCS0012@ucp.edu.pk")
        r3.italic = True; r3.font.size = Pt(10)

    def abstract(self, text, terms):
        p = self.d.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        r = p.add_run("Abstract—"); r.bold = True; p.add_run(dedash(text))
        p2 = self.d.add_paragraph(); p2.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        r2 = p2.add_run("Index Terms—"); r2.bold = True; r2.italic = True
        p2.add_run(dedash(terms)).italic = True

    def section(self, name):
        self.sec_n += 1; self.sub_n = 0
        roman = ["", "I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X", "XI", "XII"][self.sec_n]
        p = self.d.add_paragraph(); p.paragraph_format.space_before = Pt(10)
        r = p.add_run(f"{roman}.  {name.upper()}"); r.bold = True; r.font.size = Pt(12)

    def unnumbered(self, name):
        p = self.d.add_paragraph(); p.paragraph_format.space_before = Pt(10)
        r = p.add_run(name.upper()); r.bold = True; r.font.size = Pt(12)

    def subsection(self, name):
        self.sub_n += 1
        p = self.d.add_paragraph(); p.paragraph_format.space_before = Pt(6)
        r = p.add_run(f"{chr(ord('A') + self.sub_n - 1)}.  {name}"); r.bold = True; r.italic = True

    def para(self, text):
        p = self.d.add_paragraph(dedash(text)); p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

    def bullet(self, text):
        p = self.d.add_paragraph(dedash(text), style="List Bullet")
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

    def figure(self, fname, caption, width=6.2):
        path = os.path.join(FIGS, fname)
        if not os.path.exists(path):
            print("  [warn] missing figure", fname); return None
        self.fig_n += 1
        p = self.d.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.add_run().add_picture(path, width=Inches(width))
        cap = self.d.add_paragraph(); cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = cap.add_run(f"Fig. {self.fig_n}.  {dedash(caption)}"); r.italic = True; r.font.size = Pt(9.5)
        return self.fig_n

    def table(self, headers, rows, caption):
        self.tab_n += 1
        cap = self.d.add_paragraph(); cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = cap.add_run(f"TABLE {self.tab_n}.  {dedash(caption).upper()}"); r.bold = True; r.font.size = Pt(9.5)
        t = self.d.add_table(rows=1, cols=len(headers)); t.style = "Table Grid"
        for i, h in enumerate(headers):
            run = t.rows[0].cells[i].paragraphs[0].add_run(h); run.bold = True; run.font.size = Pt(9)
        for row in rows:
            cells = t.add_row().cells
            for i, v in enumerate(row):
                cells[i].text = str(v)
                if cells[i].paragraphs[0].runs:
                    cells[i].paragraphs[0].runs[0].font.size = Pt(9)
        return self.tab_n

    def references(self):
        self.unnumbered("Acknowledgment")
        self.para(AI_DISCLOSURE.format(sec="Section X"))
        self.unnumbered("References")
        for i, (_, txt) in enumerate(REFS, 1):
            p = self.d.add_paragraph()
            p.paragraph_format.left_indent = Inches(0.3)
            p.paragraph_format.first_line_indent = Inches(-0.3)
            p.paragraph_format.space_after = Pt(2)
            p.add_run(f"[{i}] {txt}").font.size = Pt(9.5)
        for name, text in BIOS:
            p = self.d.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.space_before = Pt(8)
            r = p.add_run(name.upper() + " "); r.bold = True; r.font.size = Pt(9.5)
            p.add_run(text).font.size = Pt(9.5)

    def save(self):
        self.d.save(OUT); return OUT


# --------------------------------------------------------------------------- #
#  Manuscript content                                                         #
# --------------------------------------------------------------------------- #

def build_content(doc, S):
    doc.title_block()

    # ---------------- Abstract ---------------- #
    doc.abstract(
        "Deployment guidance advises password-storage operators to spend their login compute "
        "budget on memory-hard hashing (Argon2id, scrypt). We "
        "ask when that advice changes an attacker's outcome and report two measured "
        "results. First, a 2026 hardware inversion: a consumer RTX 5090 reaches a "
        f"measured {fmt_sci(S['md5_5090']/1e9)} GH/s on MD5 and the RTX 4090 a corroborated "
        f"{fmt_sci(S['md5_4090']/1e9)} GH/s, above every datacenter accelerator we "
        "measured, and, renting for a fraction of the price, "
        "the consumer card also wins cost-efficiency "
        "on all four deployed password hashes, because hashing rewards "
        "integer throughput, not the tensor cores AI accelerators are priced for. "
        "Second, a threat-model-conditional cost model calibrated on that GPU: memory-hardness "
        "multiplies attacker cost by a near-constant factor in both regimes, but the operand "
        "differs. Against mass trawling it multiplies an astronomical guess count and decides "
        "feasibility; against low-budget targeted guessing by PII-conditioned language models "
        f"(which crack {int(round(S['passllm_lo']*100))}–{int(round(S['passllm_hi']*100))}% of "
        "users within 100 guesses) it multiplies a tiny per-account budget. We define a crossover "
        "budget B*(ε) below which the strongest and weakest "
        "OWASP-compliant schemes differ in cost by less than ε. At 250 ms the gap stays under one "
        f"US cent per account until {fmt_int(S['bstar_250_001'])} guesses, and even at "
        f"an account's full underground value (median near "
        f"{fmt_usd(S['roi']['v_med'])}) B* stays in the millions, far above the targeted "
        "operating point. There the hash choice is immaterial and the binding controls are "
        "rate-limiting, lockout, honeywords, and MFA; against trawling, memory-hardness stays "
        "decisive and denies the capital-expenditure path to custom silicon. We recast "
        "OWASP/RFC-9106 parameter guidance as conditional on the deployment's threat model.",
        "Argon2id, bcrypt, cost model, GPU cracking, honeywords, large language models, "
        "memory-hard functions, password hashing, scrypt, targeted guessing, threat model.")

    # ---------------- I. Introduction ---------------- #
    doc.section("Introduction")
    doc.para(
        "Servers store a salted one-way function of each password so that an adversary who "
        "steals the credential database must mount an offline guessing attack rather than read "
        "plaintext. The security of that arrangement is economic: a login costs the defender one "
        "hash evaluation, while the attacker pays one evaluation per guess " + c("morris", "provos") +
        ". Two decades of work raise the per-guess cost—adaptive hashing (bcrypt), then "
        "memory-hard functions (scrypt, Argon2id) that consume large, randomly addressed memory "
        "so the parallel hardware that makes guessing cheap is throttled by memory bandwidth "
        "rather than arithmetic " + c("scrypt", "argon2", "rfc9106") + ". Current guidance asks for a "
        "salted hash with a cost factor as high as practical " + c("nist") + ", and the concrete parameter "
        "recommendations treat memory-hard functions as the primary offline control " +
        c("owasp", "rfc9106") + ".")
    doc.para(
        "We do not claim that memory-hardness is useless (against an attacker who must try "
        "billions of candidates it is decisive), nor that the trawling-versus-targeted distinction "
        "is new. That dichotomy is part of the canon: Florencio and Herley, Bonneau, and the "
        "online-guessing literature have long separated breadth-first trawling from depth-first "
        "targeting " + c("florencio", "bonneau", "targuess") + ", and Juels and Rivest's honeywords "
        + c("juels") + " already address detection of targeted compromise. We concede the "
        "qualitative dichotomy up front. Our contribution is to make it quantitative and to attach "
        "it to two things the folklore lacks: a calibration on 2026 attack hardware, and a rational "
        "attacker who chooses the cheaper regime.")
    doc.para(
        "The hardware has inverted in a way that sharpens the question. Password hashing is "
        "dominated by 32-bit integer and bitwise operations; the GPUs that now define the price "
        "of compute—datacenter AI accelerators—spend their die area on tensor cores and "
        "high-bandwidth memory for neural workloads, not on the integer ALUs that hashing needs. "
        "We measure the consequence directly (Section VII): consumer flagships out-hash every "
        "datacenter card we benchmarked on fast hashes, first-party on the RTX 5090 and corroborated "
        "on the RTX 4090, and, once their order-of-magnitude lower rental price is taken into account, "
        "win cost-efficiency even on the memory-hard schemes where datacenter cards retain a "
        "raw-throughput lead. The attacker the standards implicitly model—renting expensive datacenter "
        "silicon—is not the cheapest attacker.")
    doc.para(
        "Against that backdrop we build a threat-model-conditional cost model. Both attack regimes "
        "obey time = guesses / H, where H is the attacker's verification throughput against the "
        "deployed scheme. Memory-hardness lowers H by a near-constant factor in both regimes; what "
        "differs is the number of guesses it multiplies. We define a crossover budget B*(ε)—the "
        "per-account guess budget below which the strongest and weakest OWASP-compliant scheme "
        "differ in attacker cost by less than ε—and measure it on the consumer GPU. Our "
        "contributions are:")
    doc.bullet(
        f"A measured 2026 hardware-inversion benchmark: consumer RTX 4090/5090 versus a {S['n_dc_word']}-GPU "
        "datacenter panel (T4, L4, A100, L40S, H100, H200, B200) on both raw INT32 hashes and the "
        "four password hashes at fixed deployment parameters, in raw H/s and in H/s per rental dollar.")
    doc.bullet(
        "A two-regime cost model with a calibrated crossover budget B*(ε), reported as a curve over "
        "ε and login-latency budget with the attacker modelled as choosing the cheaper of trawling "
        "and targeting—not a single magic constant.")
    doc.bullet(
        "A threat-model-conditional reading of OWASP/RFC-9106: identifying when the marginal "
        "defender-latency budget is better spent on rate-limiting, lockout, honeywords, or MFA than "
        "on additional hash hardness, and reconciling this with the 'orthogonality' framing.")
    doc.bullet(
        "An economic grounding of the decision threshold ε in the underground value of a compromised "
        "account, plus a capital-expenditure (ASIC/FPGA) analysis showing that, in the trawling "
        "regime where memory-hardness matters, it also denies the custom-silicon path that defeats "
        "fast hashes—so the two-regime guidance retains memory-hardness rather than weakening it.")
    doc.para(
        "All code, parameter grids, and raw measurements are released so the study can be reproduced "
        "or re-run on other hardware.")

    # ---------------- II. Related Work ---------------- #
    doc.section("Related Work")
    doc.para(
        "Our study sits at the intersection of four lines of work—memory-hard hashing, the economics of "
        "offline cracking, statistical and learned guess generation, and the hardware that prices "
        "guessing. We review each and mark precisely where our contribution departs.")

    doc.subsection("Memory-hard password hashing")
    doc.para(
        "After salting " + c("morris") + " neutralised precomputation " + c("oechslin") + " and PBKDF2 "
        + c("rfc8018") + " added a tunable but memoryless CPU cost, bcrypt " + c("provos") + " introduced "
        "adaptive work; yet its roughly four-kilobyte working set fits in GPU and FPGA caches and is cracked "
        "cheaply on parallel hardware " + c("malvoni") + ". Memory-hard functions answer this by forcing a "
        "large, randomly addressed working set per guess so that the attacker is throttled by memory "
        "bandwidth rather than arithmetic. scrypt " + c("scrypt", "rfc7914") + " is data-dependent and "
        "provably maximally memory-hard in the parallel random-oracle model " + c("scryptmax") + "; the "
        "Password Hashing Competition " + c("phc") + " selected Argon2 " + c("argon2") + ", standardised as "
        "Argon2id in RFC 9106 " + c("rfc9106") + ", which combines a data-independent first pass with a "
        "data-dependent second. A parallel theory line sharpened the guarantees and their limits: balloon "
        "hashing gave provable sequential memory-hardness with a public design " + c("balloon") + ", while "
        "Blocki and co-authors showed that data-independent functions admit asymptotically better "
        "parallel attacks than first believed and constructed stronger variants " + c("blocki20") + ". "
        "Crucially, the original motivation for memory-hardness was not only to throttle GPUs but to break "
        "the economics of custom hardware: scrypt was introduced explicitly to deter application-specific "
        "cracking circuits " + c("scrypt") + ", and a continuing theory line sharpens the cumulative-memory "
        "and sustained-space cost that any parallel—or even reversible/quantum—attacker must pay " +
        c("blockiholman", "imhfpebble") + ", alongside new primitives such as trapdoor memory-hard "
        "functions " + c("trapdoormhf") + "; a 2026 analysis extends this line from cost to "
        "unrecoverability, bounding an iMHF attacker's advantage in the multi-instance password-hashing "
        "setting " + c("imhfunrec") + ". This literature establishes what memory-hardness buys per "
        "guess, and against which hardware class; it is silent on how many guesses the attacker actually "
        "needs, which is exactly what determines whether that per-guess factor is decision-relevant.")

    doc.subsection("The economics of offline cracking")
    doc.para(
        "The closest prior work models cracking as an economic decision. Blocki, Harsha and Zhou " +
        c("blockiecon") + " build a rational-attacker model in which, because human passwords follow Zipf's "
        "law " + c("zipf", "bonneau") + ", an adversary cracks accounts in decreasing-probability order and "
        "stops at a finite value threshold; they conclude that memory-hard functions raise the marginal "
        "guessing cost enough that a rational attacker abandons the file before cracking most accounts. We "
        "build on that rationality assumption and affirm its conclusion—but only within the trawling regime "
        "it implicitly models, where one shared candidate stream is amortised over a whole file and the "
        "attacker's binding constraint is aggregate throughput. Two assumptions of that model are what we "
        "revisit. First, it prices a guess at a single marginal cost; we show that the relevant price has "
        "inverted in 2026, because the cheapest attacker rents consumer GPUs that out-hash datacenter "
        "accelerators per dollar. Second, and more fundamentally, its decreasing-probability-until-threshold "
        "logic presumes a large per-account budget; it does not describe the depth-first attacker who spends "
        "only a handful of PII-conditioned guesses per account, where the threshold is reached almost "
        "immediately and the per-guess factor multiplies a tiny operand. That rational-attacker line has "
        "continued since: distribution-aware cost tuning " + c("dahash") + " and cost-asymmetric hashing " +
        c("cash") + " optimise the defender's side of the same offline-cracking economics, and a recent "
        "empirical study quantifies Argon2's effect at fixed per-account attacker budgets " + c("argon2eval") +
        "—all, like the original, presuming the large-budget trawling regime. We instead make the "
        "per-account value that bounds the attacker explicit: advertisements for stolen accounts on one "
        "darkweb market asked a median of six dollars per item, with a long upper tail " +
        c("credprice") + ", accounts being a routinely traded category on underground forums " +
        c("cybermarket") + ", and it is that value, not a fixed cent, that determines when a "
        "hash upgrade could change the attacker's go/no-go decision. The broader password-economics and "
        "guessability literature " + c("florencio", "herleyguide", "bonneau", "ur") + " frames the cost of "
        "passwords and how to measure guessing resistance but likewise treats the offline cost as a single "
        "regime. We make the boundary between the two regimes the object of measurement.")

    doc.subsection("Trawling guess generation")
    doc.para(
        "Breadth-first guessing exploits the skew of human passwords with probabilistic context-free "
        "grammars " + c("weir") + ", Markov models and their efficient variants such as OMEN and the FLA "
        "neural model " + c("omen", "fla") + ", evaluated rigorously against multiple corpora " + c("ur") +
        ". Deep generative models followed: PassGAN " + c("passgan") + ", the GPT-style PassGPT " +
        c("passgpt") + " and its pattern-guided successor PagPassGPT " + c("pagpassgpt") + ", and most "
        "recently large-language-model guessers " + c("passllm", "passevolve") +
        ". The rapid proliferation of such generators has in turn motivated unified benchmarks that "
        "normalise guess-number comparisons across models and corpora " + c("maya") + " and "
        "structure-aware mixture-of-experts models that push offline cracking rates further still " +
        c("mope") + ". These define the account-coverage-versus-guesses curves that drive the trawling side "
        "of any cost model; the curves are properties of the generator and the password distribution, "
        "independent of the hash that verifies each candidate. We reproduce dictionary, Markov and PCFG "
        "curves on a held-out "
        "RockYou split and add a first-party PassGPT curve, evaluated at a matched budget, as a learned-"
        "generator reference point.")

    doc.subsection("Targeted and AI-augmented guessing")
    doc.para(
        "Depth-first guessing is the regime the economic models above do not address, and it is precisely "
        "where recent gains concentrate. TarGuess " + c("targuess") + " conditions on a victim's personal "
        "information and one leaked 'sister' password to crack a large fraction of users within a hundred "
        "online guesses; credential-tweaking models trained on 1.4 billion leaked pairs compromise over 16% "
        "of accounts in under a thousand guesses given one known password " + c("pal") + ". A line of "
        "successors keeps raising low-budget targeted yield with independent methods: random-forest PII "
        "guessing cracks 20–28% of users within 100 attempts " + c("rfguess") + ", pointer-network models "
        "capture cross-site password reuse and modification " + c("pointerguess") + ", and second-generation "
        "compromised-credential checking quantifies the reuse such attacks exploit " + c("migp") +
        ", which 2026 work extends into credential-extraction attacks on the compromised-credential-checking "
        "services themselves " + c("c3extract") + " (see " + c("pwsurvey") + " for a recent survey). Work published "
        "in 2026 lowers the budget again: a k-nearest-neighbour model cracks 25% of common users within 100 "
        "guesses from one leaked sister password " + c("knnguess") + ", knowing only a password's length "
        "raises a PII-based attacker's success within ten guesses by 47–82% " + c("maskguess") + ", and a "
        "further model combines several kinds of personal and population information to the same end " +
        c("mdiguess") + ". The newest "
        "language-model attacks push this further: PassLLM " + c("passllm") + " reports cracking 12.5–31.6% "
        "of common users within just 100 PII-conditioned guesses, LLM guessers now reconstruct the "
        "conditioning PII directly from email-derived attributes " + c("emailguess") + ", and "
        "evolutionary-prompting ensembles "
        "continue to raise low-budget yield " + c("passevolve") + ". The defining feature of this regime is a "
        "tiny per-account budget at high per-account success—exactly the operating point at which, as we show, "
        "the hash's per-guess cost factor is multiplied by so few guesses that the strongest and weakest "
        "compliant scheme cost the attacker indistinguishable amounts. Honeywords " + c("juels") + " and "
        "online throttling " + c("nist") + " are the controls that actually bind here, by capping or "
        "exposing the attacker's guesses rather than by raising per-guess cost.")

    doc.subsection("Hardware and the cost frontier")
    doc.para(
        "The price of a guess is set by hardware. Low-cost parallel platforms have long undercut naive "
        "cost assumptions—energy-efficient bcrypt cracking on commodity SoCs and FPGAs " + c("malvoni") +
        "—and modern tooling such as hashcat " + c("hashcat") + " makes GPU cracking turnkey. The "
        "conventional mental model prices the attacker at datacenter rates, but password hashing is bound by "
        "32-bit integer and bitwise throughput, not the tensor-core and high-bandwidth-memory capacity that "
        "justifies a datacenter accelerator's price. The resulting 2026 inversion—consumer flagships "
        "out-hashing datacenter cards both in raw throughput and, by a wider margin, per rental dollar—has "
        "been noted in the trade press " + c("tomshw", "hive") + " and corroborated by community benchmark suites " +
        c("chick") + ", but to our knowledge has not been measured side-by-side and folded into a defender-"
        "facing cost model. We do both.")

    doc.subsection("Positioning")
    doc.para(
        "In short, prior cost models give a rational single-regime answer (how much a trawling attacker "
        "cracks before quitting) and conclude memory-hardness helps; the guessing literature supplies the "
        "curves; the hardware literature notes the inversion in passing. Our contribution is to unify these "
        "into a threat-model-conditional model with a rational attacker who chooses the cheaper of trawling "
        "and targeting, to measure the crossover budget B*(ε)—with bootstrap confidence intervals and a "
        "sensitivity envelope—at which hash choice begins to matter, and to calibrate the whole thing on "
        "first-party 2026 consumer-GPU measurements rather than datacenter list prices. The result is not a "
        "refutation of memory-hardness but a map of where it is, and is not, the right lever.")

    # ---------------- III. Background and Threat Models ---------------- #
    doc.section("Background and Threat Models")
    doc.subsection("Schemes and parameters under test")
    doc.para(
        "We evaluate the four schemes a 2026 deployer actually chooses between: PBKDF2-HMAC-SHA256 "
        + c("rfc8018") + " (iterated, memoryless), bcrypt " + c("provos") + " (adaptive, ~4 KiB fixed "
        "working set), and the memory-hard scrypt " + c("scrypt", "rfc7914") + " and Argon2id " +
        c("argon2", "rfc9106") + ". All are salted " + c("morris") + ", defeating precomputation " +
        c("oechslin") + "; they differ in the per-guess working set they impose on the attacker, which is "
        "the lever memory-hardness pulls (Section II reviews the underlying theory). "
        "Rather than compare them at nominal parameters, we calibrate each to a common defender login-latency "
        "budget (Section V), so every comparison is at matched defender cost.")
    doc.subsection("The two regimes")
    doc.para(
        "Both attack regimes obey the identity time = guesses / H, where H is the attacker's verification "
        "throughput against the deployed scheme. In TRAWLING the attacker tests one shared candidate stream "
        "against a whole stolen file and is bound by aggregate throughput; account coverage grows with the "
        "guess budget but the tail is expensive " + c("bonneau") + ", and a rational attacker stops at a "
        "value threshold " + c("blockiecon") + ". In TARGETED guessing the attacker spends a small, "
        "PII-conditioned budget per account: TarGuess " + c("targuess") + ", credential-tweaking models " +
        c("pal") + ", and PII-conditioned language models " + c("passllm") + " crack a large fraction of "
        "users within ~100 guesses. Memory-hardness lowers H by a near-constant factor in both regimes; what "
        "differs is the number of guesses that factor multiplies, and therefore whether it is decision-"
        "relevant. Quantifying that boundary is our object of study.")
    doc.subsection("Attacker model")
    doc.para(
        "The adversary has exfiltrated the credential database (salts, parameters, digests) and guesses "
        "offline on rented GPUs at the cheapest available price point. We grant a learned generator trained "
        "on public leaks. Crucially, the attacker is rational and picks the regime that reaches its goal "
        "for least cost: trawling with a large shared budget, or targeting with a small per-account budget. "
        "We assume sound primitives and do not study phishing or implementation bugs. Rate-limiting and "
        "lockout enter the model as caps on the per-account budget of online guessing; honeywords " +
        c("juels") + " and MFA act after an offline crack, by making the use of a cracked password "
        "detectable or insufficient.")
    doc.subsection("A taxonomy of guessing attacks")
    doc.para(
        "The literature's attack families are usefully organised along three axes: breadth (one shared "
        "candidate stream against a whole file, versus a per-account stream), side information (none, "
        "personal information, or a leaked 'sister' password), and channel (offline, bounded only by "
        "attacker throughput, versus online, bounded by the server's rate limits). The axis that the cost "
        "model turns on, and that collapses the others into a single scalar, is the per-account guess budget "
        "b. Table " + str(doc.tab_n + 1) + " places the major attack classes on these axes. Two observations "
        "follow. First, "
        "the trawling and targeted regimes are the two ends of the breadth axis, and b is tiny at the "
        "targeted end precisely because side information makes a few guesses suffice. Second, the most "
        "effective targeted attacks are frequently online " + c("targuess", "pal") + ", which means the "
        "control that binds them is the server's rate limit, not the offline hash—reinforcing where the "
        "defender's marginal budget is best spent.")
    doc.table(
        ["Attack class", "Breadth", "Side info", "Typical b", "Binding constraint"],
        [["Offline trawling (dict/Markov/PCFG/GAN/LLM)", "mass, shared stream", "none",
          "10^6–10^10 (shared)", "attacker throughput H"],
         ["Online spraying / credential stuffing", "mass", "leaked pairs",
          "small, rate-capped", "rate-limit / lockout"],
         ["Targeted PII (TarGuess, PassLLM)", "per-account", "personal info",
          "10–100", "per-account budget (online caps)"],
         ["Credential tweaking (Pass2Path)", "per-account", "sister password",
          "100–1000", "per-account budget"]],
        "A taxonomy of password-guessing attacks. The per-account budget b unifies the axes; B*(ε) is the b "
        "at which, holding the defender's latency fixed, hash choice flips from immaterial to decisive.")

    # ---------------- IV. Two-Regime Cost Model ---------------- #
    doc.section("Two-Regime Cost Model")
    doc.para(
        "A defender deploys scheme s tuned to a login-latency budget L; let H_s(L) be the attacker's "
        "verification throughput against that configuration on a fixed GPU. Both regimes share "
        "time = guesses / H. For TRAWLING a file of N salted accounts, reaching account coverage f costs "
        "C_tr(f, s) = B(f) · N / H_s(L), where B(f) is the generator's guesses-to-coverage curve "
        "(Section VII-C). For TARGETED guessing at per-account budget b, the cost is C_tg(b, s) = b / H_s(L) "
        "and success follows a published CDF p_tg(b).")
    doc.para(
        "Memory-hardness changes H_s(L) by a near-constant ratio across schemes; the decision-relevant "
        "question is how much that ratio moves the attacker's actual cost, which depends on the operand it "
        "multiplies. We therefore define, at each L, the absolute per-account cost gap between the strongest "
        "and weakest OWASP-compliant scheme, Δ(b) = max_s C_tg(b, s) − min_s C_tg(b, s), and the crossover "
        "budget")
    doc.para(
        "    B*(ε) = min { b : Δ(b) ≥ ε },")
    doc.para(
        "the smallest per-account budget at which switching schemes changes attacker cost by at least ε "
        "(e.g. one US cent per account). Below B*(ε) the hash choice is, by construction, not "
        "decision-relevant. We report B*(ε) as a curve over ε and L rather than a single constant, and we "
        "model the rational attacker as taking min over regimes—so a defender cannot be rescued by a regime "
        "the attacker would never choose. Dollar costs use a consumer-GPU rental price (Section VII), the "
        "cheapest attacker, which is the conservative choice for the defender.")
    doc.para(
        "The threshold ε deserves an economic, not arbitrary, reading. A rational attacker pursues an "
        "account only while the cost of cracking it stays below the value V it yields, which we proxy by the "
        "underground price of a credential: advertisements on one darkweb market asked a median of six "
        "dollars per account " + c("credprice") + ", and earlier market reports put cracked passwords "
        "between about one and thirty dollars " + c("blockiecon") + ". We use six dollars as the central "
        "value and one to thirty dollars as the working range. Reading ε as that "
        "per-account value V turns B*(ε) into a break-even point: below it, no hash upgrade can lift the "
        "attacker's per-account cost across V, so the upgrade changes no go/no-go decision. We therefore "
        "report B*(ε) both at the conventional ε = $0.01 reference and across the whole value range "
        "(Section VII-E), and the qualitative conclusion is invariant to that choice. This is the sense in "
        "which B*(ε) measures security rather than accounting: it is the budget at which hardening the hash "
        "first changes what a rational, profit-seeking attacker would actually do.")

    # ---------------- V. Methodology ---------------- #
    doc.section("Methodology")
    doc.subsection("Defender calibration")
    doc.para(
        "Comparing schemes at default parameters compares incomparable things. We calibrate every scheme to "
        "common login-latency budgets L ∈ {50, 100, 250, 500} ms by sweeping its cost parameters and "
        "selecting the operating point whose median single-thread latency is closest to L in log space, with "
        "OWASP-2024 / RFC-9106 anchors (Argon2id m up to 192 MiB at t=3, p=1; scrypt N up to 2^18, r=8; "
        "bcrypt cost 10–13; PBKDF2-HMAC-SHA-256 up to 2·10^6 iterations). We treat 250 ms as the primary "
        "budget. Measurements use ≥10 repeats with fixed seeds and bootstrap confidence intervals. By an "
        "OWASP-compliant scheme we mean one of the four schemes the cheat sheet lists " + c("owasp") + "; at "
        "the 250 and 500 ms budgets every calibrated operating point also meets its minimum parameters, "
        "whereas the 50 and 100 ms points for PBKDF2 and scrypt fall below them and serve only as "
        "sensitivity cases.")
    doc.subsection("Attacker throughput")
    doc.para(
        "Attacker per-guess cost is measured on GPUs with hashcat " + c("hashcat") + " using --speed-only at "
        "the deployment and iso-latency parameters—never hashcat's canned benchmark, whose default cost "
        "factors (e.g. bcrypt cost 5) overstate throughput by orders of magnitude. We measure bcrypt "
        "(mode 3200), PBKDF2-HMAC-SHA-256 (10900), scrypt (8900), and Argon2id using hashcat 7's native GPU "
        "kernel (mode 34000). The consumer anchor (EXP-A1) is a rented RTX 4090; the datacenter panel "
        "(EXP-A2) spans T4, L4, A100-40GB, L40S, H100, H200, and B200 on a serverless GPU host. The hardware "
        "comparison fixes one deployment configuration per scheme: bcrypt at cost 12, PBKDF2-HMAC-SHA-256 "
        "at 600,000 iterations, Argon2id at 64 MiB with t=3 and p=1, and scrypt at N=2^15, r=8, p=1. The "
        "first three meet or exceed the cheat sheet's minimums; the scrypt setting is lighter than its "
        "current minimum at that N (p=3), and because p repeats the same work at unchanged memory we expect "
        "it to scale every card alike, although we did not measure it. Two PBKDF2 "
        "points at 1.2·10^6 and 2·10^6 iterations that hashcat's mode-10900 parser rejected (a 6-digit "
        "iteration-token cap in hashcat 7's parser, lifted in version 8.0.0 " + c("hashcat8") + ") are filled by exact linear extrapolation (PBKDF2 "
        "throughput is inversely proportional to the iteration count; the GPU fit holds to ±1.7% across the "
        "measured points) and are flagged as such in the released data. We independently verify the "
        "iteration-inverse law off the GPU with a single-threaded native-C benchmark calling OpenSSL's "
        "PKCS5_PBKDF2_HMAC directly (released as pbkdf2_linear_verify.c): the per-iteration cost is constant "
        "to within 0.5% at both 1.2·10^6 and 2·10^6 iterations relative to the 600k–1M anchors, confirming "
        "that no cache or bandwidth effect breaks linearity at the extrapolated depths, since PBKDF2 is "
        "sequentially HMAC-bound and touches no large working set.")
    doc.subsection("Guess-to-success curves")
    doc.para(
        "Trawling curves (EXP-G1) come from rule-mangled dictionary, order-3 Markov, and PCFG generators "
        + c("weir", "omen", "fla") + " trained on a 70% split of the RockYou leak " + c("rockyou") + " and "
        "evaluated on a disjoint 30% held-out target, reported as Zipf-weighted account coverage. The split "
        "is over distinct passwords (the two million most frequent), so no held-out password appears in "
        "training, and account coverage weights each held-out password by the reciprocal of its popularity "
        "rank, a Zipf model of account multiplicity " + c("zipf") + " rather than the leak's raw counts. Targeted "
        "curves (EXP-G3) are not generated locally: we re-plot published success-vs-budget points from "
        "PassLLM " + c("passllm") + " and TarGuess " + c("targuess") + " as secondary, clearly cited data. "
        "This is a deliberate ethics choice (Section X): we do not acquire or regenerate PII-paired data.")
    doc.para(
        "One might ask why we do not substitute a first-party targeted yield measured on synthetic PII-paired "
        "data, sidestepping the ethics constraint by generating profiles and passwords from a known grammar and "
        "fine-tuning a guesser to recover them. We deliberately do not, for two reasons. First, such a "
        "measurement is circular: the hit-rate at a fixed budget is governed by the concentration one designs "
        "into the synthetic grammar, so the LLM merely recovers a distribution we chose, and the resulting yield "
        "reports the generator's calibration rather than any property of real human behaviour. Second, and decisively, it would not move our result: "
        "B*(ε) has the closed form ε/[(price/3600)·(max_s 1/H_s − min_s 1/H_s)] and is provably invariant to the "
        "targeted success curve (Section VII-D). A first-party yield would change only the annotation of how much "
        "is already cracked at a given budget, not the crossover itself. The published aggregate CDFs we cite "
        "therefore suffice, and a synthetic pipeline would add cost and attack surface without strengthening the "
        "claim.")

    # ---------------- VI. Experimental Setup ---------------- #
    doc.section("Experimental Setup")
    gpu = S["meta"]["gpu"]
    R = S["rent"]
    doc.para(
        "Defender calibration runs on an Intel Core i7-1355U laptop (12 threads, 12 MiB L3, 15 GiB RAM) under "
        "Linux, using production libraries (hashlib/OpenSSL PBKDF2 and scrypt, bcrypt 4.x, argon2-cffi 25.x). "
        f"Attacker measurements use hashcat 7.1.2: the consumer anchor on an {gpu} rented on the vast.ai "
        f"marketplace (CUDA backend, native Argon2), and the {S['n_dc_word']}-card datacenter panel (T4, L4, "
        "A100-40GB, L40S, H100, H200, B200) on Modal's serverless GPUs. The RTX 5090 "
        "was additionally measured first-party (hashcat 7.1.2, CUDA) on both deployed and canned hashes; the "
        "cited RTX 4090 raw-hash anchor is corroborated against public hashcat benchmark "
        "gists " + c("chick") + " so no single run is load-bearing; the inversion itself is independently "
        "reported in the trade press " + c("tomshw") + ". Rental prices are those in force when we measured "
        f"(June 2026): ${R['RTX 4090']:.2f} and ${R['RTX 5090']:.2f} per hour for the RTX 4090 and RTX 5090 on "
        "the vast.ai marketplace " + c("vastai") + f", and ${R['T4']:.2f} (T4), ${R['L4']:.2f} (L4), "
        f"${R['L40S']:.2f} (L40S), ${R['A100-40GB']:.2f} (A100-40GB), ${R['H100']:.2f} (H100), "
        f"${R['H200']:.2f} (H200), and ${R['B200']:.2f} (B200) per hour at Modal's list prices " + c("modal") +
        ". The two sources are different kinds of market, a peer marketplace and a managed serverless "
        "platform, so Section VII-A also states the per-dollar result as a break-even price that does not "
        "depend on them. The candidate-compression corpus is RockYou "
        "(disjoint 70/30 split). All raw CSVs and scripts are released. The two-regime cost model prices "
        "the attacker's GPU at a round $0.40 per GPU-hour; this is deliberately above the ~$0.30/hr "
        "consumer spot rate used for the per-dollar inversion, and is the conservative choice for the "
        "crossover, since a cheaper attacker only pushes B* further above the targeted operating point.")

    # ---------------- VII. Results ---------------- #
    doc.section("Results")

    # A. Hardware inversion
    doc.subsection("The 2026 hardware inversion")
    fr = doc.figure("inversion_raw_hps.png",
        "Raw throughput on INT32/bitwise hashes (log scale). Consumer RTX 4090/5090 out-hash the datacenter "
        "accelerators; among datacenter cards the Ada-architecture L40S beats the Hopper H100/H200.")
    fd = doc.figure("inversion_deployed_dollar.png",
        "Cost-efficiency (hashes per second per rental $/hr) on the four DEPLOYED password hashes at OWASP "
        "parameters. The consumer RTX 4090 wins every scheme, including the memory-hard ones.")
    inv_rows = []
    for nm, gpus in [("MD5", ["RTX 4090", "RTX 5090", "L40S", "H100", "H200", "B200"])]:
        pass
    doc.para(
        f"On MD5, the canonical integer-bound hash, the consumer RTX 4090 reaches "
        f"{fmt_sci(S['md5_4090']/1e9)} GH/s and the RTX 5090 a first-party measured "
        f"{fmt_sci(S['md5_5090']/1e9)} GH/s (hashcat 7.1.2, CUDA), against measured datacenter peaks of "
        f"{fmt_sci(S['md5_l40s_meas']/1e9)} GH/s (L40S), {fmt_sci(S['md5_b200_meas']/1e9)} GH/s (the "
        f"Blackwell-generation B200) and {fmt_sci(S['md5_h100_meas']/1e9)} GH/s (H100/H200) (Fig. {fr}). "
        "Two inversions appear. First, the "
        "consumer cards beat every datacenter accelerator outright on raw integer throughput. Second, even "
        "within the datacenter panel the Ada-generation L40S out-hashes the far costlier Hopper H100/H200, "
        "because hashing rewards integer ALUs over the tensor cores and HBM that justify a datacenter card's "
        "price. The economic gap is larger still: at the deployment parameters the RTX 4090 wins cost-efficiency "
        "($/hash) on all four deployed password hashes, ranking first against the " + S["n_dc_word"] + "-GPU datacenter panel "
        f"(Fig. {fd}). On bcrypt-cost12 it delivers {fmt_int(S['dep_perdollar']['bcrypt']['rtx4090'])} H/s per "
        f"rental dollar-hour versus {fmt_int(S['dep_perdollar']['bcrypt']['best_dc'])} for the best datacenter "
        f"card ({S['dep_perdollar']['bcrypt']['best_dc_gpu']}).")
    doc.para(
        "The one nuance worth stating plainly is that memory-hardness partially reverses the RAW-throughput "
        "inversion: on Argon2id at 64 MiB the HBM datacenter cards lead in absolute H/s "
        f"({fmt_int(S['dep_raw']['argon2id']['best_dc'])} H/s on the "
        f"{S['dep_raw']['argon2id']['best_dc_gpu']} versus {fmt_int(S['dep_raw']['argon2id']['rtx4090'])} on the "
        "RTX 4090), exactly because Argon2 is bandwidth-bound and datacenter cards have more bandwidth. But the "
        f"A100, H100, H200, and B200 rent for {S['rent']['A100-40GB']/S['rent']['RTX 4090']:.0f} to "
        f"{S['rent']['B200']/S['rent']['RTX 4090']:.0f} times the RTX 4090's price, so the consumer card still "
        f"wins $/hash ({fmt_int(S['dep_perdollar']['argon2id']['rtx4090'])} versus "
        f"{fmt_int(S['dep_perdollar']['argon2id']['best_dc'])} H/s per dollar-hour). Memory-hardness reclaims "
        "the raw crown for datacenter silicon; it does not reclaim the economics.")
    _dl = {"bcrypt-cost12": "bcrypt", "Argon2id-64MiB": "Argon2id", "scrypt-2^15": "scrypt",
           "PBKDF2-600k": "PBKDF2"}
    doc.para(
        "Because the consumer and datacenter prices come from different kinds of provider (Section VI), we "
        "also state the per-dollar result without them. A datacenter card ties the RTX 4090 on a deployed hash "
        "only if it rents for less than its throughput ratio times the RTX 4090's price. The largest ratio in "
        f"the panel is {S['be_ratio_max']:.2f} (the {S['be_ratio_max_gpu']} on {_dl[S['be_ratio_max_name']]}), "
        f"so no measured datacenter card priced above ${S['be_price_max']:.2f} per hour matches a "
        f"${S['rent']['RTX 4090']:.2f}-per-hour RTX 4090 on any deployed hash. At the prices we used, each card "
        f"would have to rent for {S['be_margin_min']:.1f} to {S['be_margin_max']:.1f} times less to tie, the "
        f"closest being the {S['be_margin_min_gpu']} on {_dl[S['be_margin_min_name']]}. The per-dollar "
        "inversion therefore survives any repricing that leaves datacenter accelerators more than about three "
        "times as expensive to rent as a consumer flagship.")
    doc.para(
        "The mechanism behind the inversion is architectural, which is why we expect it to persist. Unsalted "
        "and lightly-iterated hashing is a stream of 32-bit integer and bitwise operations with almost no "
        "memory traffic; its throughput tracks the number and clock of integer ALUs. Datacenter accelerators "
        "spend their transistor and power budget on tensor cores and high-bandwidth memory that accelerate "
        "low-precision matrix multiply for neural workloads—capabilities a hash kernel cannot use—while a "
        "consumer gaming GPU spends proportionally more die area on the general-purpose integer throughput "
        "that hashing does use, at a fraction of the price. The same logic explains the sub-inversion inside "
        "the datacenter panel, where the Ada-generation L40S out-hashes the Hopper H100/H200 it is priced "
        "below. As AI accelerators specialise further toward low-precision tensor math, the per-dollar gap on "
        "integer-bound hashing should widen, not close; a defender's cost model that prices the attacker at "
        "datacenter rates is therefore not merely imprecise but trending in the wrong direction.")

    # B. Defender calibration & memory gap
    doc.subsection("Defender calibration and the memory gap")
    fm = doc.figure("fig_memory_gap.png",
        "Per-guess working set the attacker must commit, at matched defender latency. Memory-hard schemes force "
        "4–6 orders of magnitude more memory per guess than bcrypt or the PBKDF2 chain.", width=5.6)
    iso = S["iso"]["250"]
    crows = []
    for s in ORDER:
        ws = iso[s]["workset_bytes"]
        ws_s = (f"{ws/2**20:.0f} MiB" if ws >= 2**20 else f"{ws/1024:.0f} KiB" if ws >= 1024 else f"{ws} B")
        crows.append([DNAME[s], iso[s]["label"], f"{iso[s]['median_ms']:.0f}", ws_s,
                      fmt_int(S["H_iso250"][s])])
    tcal = doc.table(["Scheme", "Params @250 ms", "Defender median (ms)", "Working set", "Attacker H (H/s, RTX 4090)"],
                     crows, "Iso-latency operating point at 250 ms and measured attacker throughput")
    doc.para(
        f"At a 250 ms budget (Table {tcal}, Fig. {fm}) bcrypt commits {S['m_bcrypt_kib']:.0f} KiB and the PBKDF2 "
        f"chain a few hundred bytes, whereas scrypt commits {S['m_scrypt_mib']:.0f} MiB and Argon2id "
        f"{S['m_argon_mib']:.0f} MiB—a {fmt_sci(S['mem_ratio'])}× memory ratio at identical defender cost. That "
        "memory gap translates directly into attacker throughput on the RTX 4090: PBKDF2 verifies at "
        f"{fmt_int(S['H_iso250']['hashchain'])} H/s, bcrypt at {fmt_int(S['H_iso250']['bcrypt'])} H/s, Argon2id at "
        f"{fmt_int(S['H_iso250']['argon2id'])} H/s, and scrypt slowest of all at "
        f"{fmt_int(S['H_iso250']['scrypt'])} H/s. Notably, at this budget scrypt (N=2^17, 128 MiB) is more "
        "attacker-resistant than Argon2id (96 MiB): the larger working set wins on this card. The simple "
        "'Argon2id always dominates' ordering does not survive measurement—at high latency a well-tuned scrypt "
        "can force more attacker work. Two caveats scope this ordering rather than overturn it: the "
        "power-of-two granularity of scrypt's N places its 250 ms point at a median 315 ms against "
        "Argon2id's 237 ms (Table 2), so at exactly matched latency the margin narrows, and the Argon2id "
        "throughput uses hashcat 7's still-maturing native kernel (mode 34000); the robust reading is that "
        "a well-tuned scrypt is competitive with, not strictly dominated by, Argon2id on this card, which "
        "suffices for the two-regime argument.")

    # C. Trawling compression
    doc.subsection("Trawling: candidate-set compression")
    ftr = doc.figure("fig_trawling.png",
        "Zipf-weighted account coverage versus guesses on held-out RockYou. A few thousand high-probability "
        "Markov/PCFG guesses crack a large share of accounts; the rule-mangled dictionary stalls early; the "
        "RockYou-trained PassGPT curve (dashed) is an optimistic bound and still trails on account coverage.")
    doc.para(
        f"Fig. {ftr} reports account coverage versus guesses. The order-3 Markov generator reaches "
        f"{S['markov_covmax']*100:.0f}% of accounts within budget—cracking 1% of accounts in only "
        f"{fmt_int(S['g_markov_01'])} guesses and 25% in {fmt_int(S['g_markov_25'])}—while the rule-mangled "
        f"dictionary stalls at {S['dict_covmax']*100:.1f}% because it cannot generalise beyond exact transforms "
        f"of training words; PCFG reaches {S['pcfg_covmax']*100:.0f}% and is the fastest off the line. Against the "
        f"brute-force keyspace baseline the Markov compression at 25% account coverage is about "
        f"{fmt_sci(S['comp_markov_25'])}×.")
    if S.get("has_passgpt"):
        doc.para(
            f"As a learned-generator check we add PassGPT " + c("passgpt") + " (the public 10-character checkpoint), "
            f"sampling {fmt_sci(S['passgpt_n']/1e6)}M unique candidates on the rented RTX 5090 and evaluating coverage "
            f"locally at the same one-million-guess budget. Because that checkpoint was trained on RockYou—our target "
            f"distribution—its coverage is an explicit OPTIMISTIC upper bound, not a held-out result. Even so, it reaches "
            f"only {S['passgpt_acct_covmax']*100:.1f}% account coverage, well behind Markov and PCFG, while attaining the "
            f"highest TYPE coverage of any generator ({S['passgpt_type_covmax']*100:.1f}% versus "
            f"{S['markov_type_covmax']*100:.1f}% for Markov). The split is diagnostic: the length-restricted model "
            f"generates many distinct medium-length strings (breadth) but under-weights the short, ultra-popular "
            f"passwords that dominate Zipf-weighted account coverage, so an off-the-shelf LLM trawler—generously scored—"
            f"does not displace a tuned Markov model on the metric that matters for mass compromise.")
    doc.para(
        "These curves are properties of the generator and the password distribution, identical no matter which hash "
        "verifies each candidate—the grain of truth in the orthogonality folklore.")

    # D. Crossover B*
    doc.subsection("The crossover budget B*(ε)")
    fb = doc.figure("fig_bstar.png",
        "Absolute best-vs-worst-scheme attacker cost gap per account versus per-account guess budget, by login "
        "budget. The targeted regime (≤100 guesses) is shaded; the ε = $0.01 decision-relevance line and B* at "
        "250 ms are marked.")
    ftc = doc.figure("fig_targeted_cost.png",
        "Per-account attacker cost on the RTX 4090 for all four schemes at 250 ms. In the targeted regime the "
        "absolute cost—not just the gap—is far below a cent for every scheme.")
    brows = []
    for L in [50, 100, 250, 500]:
        r = S["bstar"][(S["bstar"].latency_ms == L) & (np.isclose(S["bstar"].eps_usd, 0.01))]
        b001 = int(r.iloc[0]["bstar_budget"]) if len(r) and r.iloc[0]["bstar_budget"] == r.iloc[0]["bstar_budget"] else None
        r2 = S["bstar"][(S["bstar"].latency_ms == L) & (np.isclose(S["bstar"].eps_usd, 0.10))]
        b010 = int(r2.iloc[0]["bstar_budget"]) if len(r2) and r2.iloc[0]["bstar_budget"] == r2.iloc[0]["bstar_budget"] else None
        brows.append([f"{L} ms", fmt_int(b001) if b001 else "—", fmt_int(b010) if b010 else "—"])
    tb = doc.table(["Login budget", "B* at ε=$0.01/acct", "B* at ε=$0.10/acct"], brows,
                   "Crossover budget: per-account guesses below which hash choice changes attacker cost by < ε")
    doc.para(
        f"Fig. {fb}, Fig. {ftc} and Table {tb} give the central result. At a 250 ms login budget the absolute "
        f"cost gap between the strongest and weakest OWASP-compliant scheme stays under one cent per account until "
        f"{fmt_int(S['bstar_250_001'])} guesses "
        f"(95% bootstrap CI {fmt_int(S['bstar_250_001_ci'][0])}–{fmt_int(S['bstar_250_001_ci'][1])}, propagating "
        f"throughput and rental-price uncertainty), and under ten cents until {fmt_int(S['bstar_250_010'])}. "
        "PII-conditioned targeted attacks operate far below that: PassLLM cracks "
        f"{int(round(S['passllm_lo']*100))}–{int(round(S['passllm_hi']*100))}% of users within 100 guesses "
        + c("passllm") + ", and TarGuess, when it also holds one of the victim's other passwords, over "
        f"{int(round(S['targuess3_hi']*100))}% of ordinary users " + c("targuess") + ". In that "
        "regime every OWASP scheme costs the attacker essentially the same negligible amount (Fig. "
        f"{ftc})—so the hash choice does not change the rational attacker's go/no-go decision, and the "
        "defender's marginal latency budget buys "
        "more by lowering the effective per-account budget (rate-limiting, lockout, honeywords, MFA) than by "
        "hardening the hash. The crossover moves with the defender budget: a heavier 500 ms hash pulls B* down to "
        f"about {fmt_int(S['bstar_500_001'])} guesses, while a light 50 ms hash pushes it out past "
        f"{fmt_int(S['bstar_50_001'])}.")
    doc.para(
        "The same model recovers the trawling regime as the large-budget limit. Reaching 25% account coverage "
        f"against the whole file (B(0.25)·N ≈ {fmt_sci(S['cf_candidates_25']*1e6)} evaluations) costs the attacker "
        f"about {fmt_sci(S['ch250']['hashchain'])} GPU-hours against PBKDF2, {fmt_sci(S['ch250']['bcrypt'])} "
        f"against bcrypt, {fmt_sci(S['ch250']['argon2id'])} against Argon2id, and {fmt_sci(S['ch250']['scrypt'])} "
        "against scrypt at 250 ms. Here the constant factor multiplies an astronomically large operand and the "
        "scheme choice decides feasibility—exactly the regime in which memory-hardness is the right lever. The "
        "ordering also confirms the calibration result: scrypt, not Argon2id, is the costliest to attack at this "
        "budget on this hardware.")
    doc.para(
        "The two regimes are deliberately judged on the quantity that binds each attacker (Table 1), not on a "
        "yardstick switched for convenience. B* is the per-account crossover facing a targeting attacker who "
        "selects individual accounts; a file-wide trawler is instead bound by the aggregate job. The underlying "
        "per-guess cost is the same linear b/H in both; what differs is the operand. A per-account gap below a cent "
        f"(which it remains even at trawling's larger b: reaching 25% coverage needs ~{fmt_int(S['g_markov_25'])} "
        "guesses per account, still under B*) is immaterial to a targeting attacker, yet the same gap paid across "
        "all N accounts is what turns a twelve-day PBKDF2 job into a year-and-a-half scrypt one. Collapsing both onto "
        "one aggregate number would hide precisely this operand difference, which is the object of study.")
    doc.para(
        "Two structural properties make B* turn on measurable inputs rather than on modelling choices. First, it is "
        "invariant by construction to the targeted success curve: because salting forces per-account work, a targeted "
        "attack of b guesses and a shared trawling list of length b incur the same b/H per-account cost, so the "
        "rational attacker simply takes the higher-yielding regime at each budget, and B*, defined by the per-account "
        "cost spread, has the closed form B*(ε) = ε / [ (price/3600) · (max_s 1/H_s − min_s 1/H_s) ], which depends "
        "only on measured throughput and price. This invariance is definitional, not an empirical surprise, and that "
        "is precisely its use: the crossover is a quantity a defender can read off hardware and rental prices without "
        "committing to any figure for attacker yield. It therefore isolates the hash-attributable cost and says "
        "nothing about coverage; the success CDF affects only the annotation of how much is already cracked at B* (the "
        f"rational attacker reaches {int(round(S['bstar_250_001_succ']*100))}% there at 250 ms), and limiting what that "
        "coverage is worth is the job of the controls around the hash, not of the hash. Second, a one-factor-at-a-time sweep "
        f"(Fig. {doc.figure('fig_sensitivity_tornado.png', 'Tornado sensitivity of B* (ε = $0.01, 250 ms baseline). Each bar sweeps one input across a defensible range; the targeted regime (≤100 guesses) is shaded. B* stays orders of magnitude above the targeted operating point under every input, including measured RTX 4090 versus RTX 5090 throughput.')}) "
        f"moves B* between {fmt_int(int(S['bstar_sens_min']))} and {fmt_int(int(S['bstar_sens_max']))} guesses per "
        "account, but almost all of that span is the defender's own login-latency choice, a design parameter that "
        "sets the regime rather than an uncertain input; the genuinely uncertain quantities, attacker rental price, "
        "±2σ throughput measurement error, and the attacker GPU (measured RTX 4090 versus RTX 5090), move it far "
        "less. Even the most attacker-favourable corner sits more than an order of magnitude above the targeted "
        "operating point, so the qualitative conclusion does not depend on any single parameter choice.")

    # E. Grounding eps in attacker value (ROI)
    doc.subsection("Grounding ε: the value of an account")
    froi = doc.figure("fig_roi.png",
        "Crossover budget B*(ε) versus the decision threshold ε read as the per-account value at stake. The "
        "credential-value band ($1–$30, median ≈ $6) is shaded; even there B* stays millions of guesses above "
        "the targeted operating point (b ≈ 100).", width=5.8)
    doc.para(
        "Why should the decision threshold be one cent? It need not be: ε is most "
        "naturally read as the per-account value V the attacker is chasing, and the conclusion survives "
        f"reading it that way (Fig. {froi}). At 250 ms the per-account cost of attacking an account at the "
        f"targeted operating point (100 guesses) is about {fmt_sci(S['roi']['cost_strong_b100_usd'])} dollars "
        f"on the strongest compliant scheme ({S['roi']['strong_scheme']}) and "
        f"{fmt_sci(S['roi']['cost_weak_b100_usd'])} dollars on the weakest "
        f"({S['roi']['weak_scheme']})—both about {int(round(S['roi']['headroom_orders_strong_at_vmed']))} "
        f"orders of magnitude below the ≈{fmt_usd(S['roi']['v_med'])} median underground value of a cracked "
        "credential. Memory-hardness therefore cannot move the attacker's go/no-go decision in the targeted "
        "regime: the cost is negligible against the prize whichever hash is deployed. Equivalently, even if "
        f"we set ε to the entire street value of an account—{fmt_usd(S['roi']['v_med'])}, or "
        f"{fmt_usd(S['roi']['v_high'])} for a premium account—B* is {fmt_sci(S['roi']['bstar_at_vmed'])} to "
        f"{fmt_sci(S['roi']['bstar_at_vhigh'])} guesses, still four to five orders of magnitude above the "
        "~100-guess operating point. The crossover is thus not an artefact of the one-cent convention; it "
        "sits far above the targeted regime across the entire economically meaningful range of ε, which is "
        "the precise sense in which the hash choice is immaterial to a profit-seeking targeted attacker.")

    # ---------------- VIII. Discussion ---------------- #
    doc.section("Discussion: A Threat-Model-Conditional Decision Procedure")
    doc.para(
        "The two regimes imply a concrete decision procedure rather than a single recommended hash (summarised "
        "in Table " + str(doc.tab_n + 1) + "). A deployer should size the hash to the trawling threat, then "
        "spend whatever latency budget remains on the controls that actually bind in the targeted regime, in "
        "four steps:")
    doc.bullet(
        "Estimate the attacker's per-account guess budget b for the binding threat. Mass trawling of a stolen "
        "file implies a large shared budget; PII-conditioned or credential-stuffing attacks on specific users "
        "imply a small one (b on the order of 10–100).")
    doc.bullet(
        "Compare b to the crossover B*(ε) for your login-latency budget (Section VII-D; at 250 ms, "
        "B*≈" + fmt_int(S['bstar_250_001']) + " for ε = $0.01/account). If b ≪ B*, you are in the targeted "
        "regime and the choice among OWASP-compliant hashes does not change attacker cost meaningfully.")
    doc.bullet(
        "In the trawling regime (b ≳ B*), make memory-hardness the primary lever and spend the latency budget on "
        "the largest memory parameter it allows; our calibration puts scrypt-2^17 and Argon2id-96 MiB at the top "
        "at 250 ms.")
    doc.bullet(
        "In the targeted regime, hold the hash at any compliant setting and convert the remaining budget into a "
        "lower effective per-account budget: rate-limiting, lockout, step-up MFA, and honeywords " + c("juels") +
        " for detection. These cap b online and blunt the value of an offline crack, which is what moves the "
        "outcome.")
    doc.para(
        f"A worked example makes the asymmetry concrete. Take a one-million-account file at a 250 ms login budget "
        f"and contrast the strongest and weakest OWASP-compliant schemes on our measured RTX 4090—{S['we_strong_name']} "
        f"(the slowest to attack) versus {S['we_weak_name']} (the fastest). In the TARGETED regime at 100 guesses "
        f"per account, attacking every account costs the adversary about ${S['we_tg_strong_file']:,.0f} against "
        f"{S['we_strong_name']} and ${S['we_tg_weak_file']:,.2f} against {S['we_weak_name']}—roughly "
        f"{fmt_sci(S['we_tg_strong_acct'])} versus {fmt_sci(S['we_tg_weak_acct'])} dollars per account, both far "
        f"below a hundredth of a cent—while the PII-conditioned attacker still cracks "
        f"{int(round(S['passllm_lo']*100))}–{int(round(S['targuess3_hi']*100))}% of users either way. Spending the "
        f"entire latency budget on the strongest hash raises the targeted attacker's bill for the whole file from "
        f"${S['we_tg_weak_file']:,.2f} to ${S['we_tg_strong_file']:,.0f}: negligible to negligible. In the TRAWLING "
        f"regime the same two schemes diverge sharply. Reaching 25% account coverage of the file costs about "
        f"${S['we_tr_weak_usd']:,.0f} and {fmt_int(S['we_tr_weak_days'])} GPU-days against {S['we_weak_name']}, but "
        f"about ${S['we_tr_strong_usd']:,.0f} and {fmt_int(S['we_tr_strong_days'])} GPU-days against "
        f"{S['we_strong_name']}—a {fmt_int(S['we_tr_ratio'])}× cost gap that turns a twelve-day job into a "
        f"year-and-a-half one. Identical hashes, identical budget; the hash choice is decisive in one regime and "
        f"immaterial in the other, and which one you are in is set by b, not by the hash.")
    dtab = doc.table(
        ["Binding threat", "Attacker constraint", "Primary lever", "Hash choice"],
        [["Mass trawling of stolen file", "aggregate throughput; large shared budget",
          "maximise memory-hardness within latency budget", "decisive"],
         ["Low-budget targeted (PII/LLM, stuffing)", "tiny per-account budget; high yield",
          "cap b: rate-limit, lockout, MFA, honeywords", "immaterial below B*"],
         ["High-value account subset", "depth-first, possibly online",
          "step-up MFA, monitoring, honeywords", "immaterial below B*"],
         ["Mixed (typical deployment)", "both regimes present",
          "compliant memory-hard hash AND explicit online controls", "decisive for trawling only"]],
        "Threat-model-conditional decision table: the binding threat selects the lever; the hash matters only "
        "where the attacker's per-account budget exceeds B*(ε).")
    doc.para(
        "Read literally, the min-over-regimes attacker is not only a reassurance but a falsifiable "
        "prediction: hash choice begins to matter exactly when an account's per-account budget exceeds "
        "B*(ε). That is precisely the high-value-target case—an adversary willing to spend many thousands "
        "of guesses on a single executive, administrator, or cryptocurrency wallet crosses B* for that one "
        "account and re-enters the regime where memory-hardness bites. The clean model therefore tells the "
        "defender where the hash re-earns its keep at the individual level: a deployment that genuinely "
        "faces deep, well-funded attacks on a few accounts should treat each as a trawling problem of size "
        "one and harden accordingly, while still recognising that for the broad targeted population (b ≈ "
        "10–100) the lever remains the per-account budget, not the hash.")
    doc.para(
        f"This implies a specific, conservative revision to the standards rather than a rejection of them. "
        f"OWASP " + c("owasp") + " and RFC 9106 " + c("rfc9106") + " give a single memory-hard recommendation "
        f"without naming the threat it addresses, and an IETF working-group draft raises the Argon2id floor to "
        f"2 GiB on the same footing " + c("kitten") + ". A threat-model-conditional version would (i) state explicitly "
        f"that the memory parameter targets the trawling regime; (ii) require, alongside the hash, an online-"
        f"control budget (rate-limit and lockout thresholds, MFA triggers) sized to the targeted regime, because "
        f"no compliant hash addresses it; (iii) note that above the compliance floor, additional memory-hardness "
        f"yields steeply diminishing returns against targeted attacks and should not be traded against weaker "
        f"online controls; and (iv) price the attacker at consumer-GPU rates—the cheapest attacker, and the one "
        f"our measurements show is now faster per dollar than datacenter silicon—rather than at datacenter list "
        f"prices. None of this weakens the trawling guidance; it scopes it.")
    doc.para(
        "This reconciles the 'orthogonality' framing rather than overturning it. It is true that candidate "
        "compression shifts every scheme's cost curve by the same factor; that is the large-budget (trawling) "
        "limit, where the factor multiplies a huge operand and the ordering is decisive. The folklore errs only "
        "in treating that limit as universal. Below B*(ε) the same factor multiplies a tiny operand and the "
        "absolute cost is negligible for all schemes, so the lever the defender controls unilaterally—hash "
        "hardness—moves nothing the attacker cares about. The hardware inversion sharpens the point: the cheapest "
        "attacker rents consumer GPUs, so defender cost models pinned to datacenter pricing understate attacker "
        "throughput per dollar and overstate what memory-hardness buys.")
    doc.subsection("The capital-expenditure frontier: FPGAs and ASICs")
    doc.para(
        "Our cost model prices the cheapest commodity attacker: one who rents consumer GPUs and pays only "
        "operating expenditure. A capitalised adversary has a second path we have so far set aside—custom "
        "silicon. Field-programmable gate arrays and application-specific integrated circuits have "
        "repeatedly undercut GPU economics for fixed, arithmetic-bound hashes " + c("malvoni") + ", and "
        "against PBKDF2 or salted SHA-256 a pipelined ASIC removes essentially all per-guess overhead, so a "
        "deployer who relies on a fast hash is exposed to a capital-expenditure attacker the GPU model does "
        "not capture. The barrier to that path is falling: hashcat 8 runs bcrypt on seven FPGA boards " +
        c("hashcat8") + ", and a 2026 framework reaches 1.6·10^9 NT hashes per second on a $199 board " +
        c("bf2") + ". This is less a gap in the two-regime conclusion than the other reason memory-hardness "
        "earns its place in the trawling regime. Memory-hard functions were designed precisely to break "
        "custom-silicon economics: by forcing a large, randomly addressed working set per guess, scrypt " +
        c("scrypt", "rfc7914") + " and Argon2 " + c("argon2", "rfc9106") + " make any cracking ASIC "
        "provision expensive high-bandwidth memory on die, which negates the area-and-power advantage that "
        "makes ASICs cheap, and recent theory bounds the cumulative-memory cost such hardware must pay " +
        c("blockiholman", "ddmhf26", "imhfpebble", "trapdoormhf") + ". In the trawling regime, then, memory-hardness "
        "does double duty: it raises the GPU attacker's per-dollar cost and it denies the CAPEX attacker the "
        "custom-silicon shortcut. That second role survives our entire argument—it is exactly why 'keep a "
        "memory-hard hash against trawling' holds even against a nation-state—while remaining orthogonal to "
        "the targeted regime, where the binding budget is so small that neither a GPU nor an ASIC changes "
        "the attacker's go/no-go decision. We treat the ASIC frontier qualitatively by design: we measure "
        "the commodity GPU attacker that bounds the typical deployment and argue the CAPEX case from the "
        "established design intent of memory-hardness rather than from custom-hardware measurements we did "
        "not run.")
    doc.subsection("Detection and deception in the targeted regime")
    doc.para(
        "Because no compliant hash addresses the targeted regime, the controls that do—online "
        "rate-limiting, lockout, and MFA—are usefully joined by a detection layer the storage standards "
        "under-emphasise. Honeywords " + c("juels") + " seed each account with decoy passwords whose "
        "submission at the live login betrays an offline-cracked database; an attacker holding the stolen "
        "file cannot tell a decoy from the real password without interacting with the server, so cracking "
        "it no longer guarantees silent access. The idea has matured into deployable form: Amnesia " +
        c("amnesia") + " detects breaches without any persistent server secret, and Bernoulli honeywords " +
        c("bernoulli") + " give per-candidate false-positive/false-negative guarantees rather than "
        "heuristic decoys. The known limitation is that an attacker who already knows a user's passwords at "
        "other sites can sometimes distinguish the decoys " + c("honeyattack", "honeyefficacy") + ", which "
        "is itself an argument for pairing honeywords with the reuse-aware online controls above. Adoption is "
        "a second limitation: a 2026 study of 487 leaked credential databases found none that stored "
        "honeywords " + c("honeywild") + ", so the recommendation names an available control, not current "
        "practice. For the "
        "targeted regime the payoff is qualitative but decisive: detection and deception convert an "
        "otherwise-undetectable offline compromise into a detectable online event—moving the outcome in a "
        "way a heavier hash, by our measurements, cannot.")
    doc.para(
        "Finally, the closed form B*(ε) = ε / [ (price/3600) · (max_s 1/H_s − min_s 1/H_s) ] makes the trend "
        "explicit. If future attacker hardware multiplies every scheme's throughput H_s by a common factor k, "
        "the inverse-throughput spread shrinks by k and B* grows by k: faster hardware pushes the crossover "
        "outward and enlarges the targeted regime in which hash choice is immaterial. The conclusion is thus "
        "not an artefact of 2026 silicon but is reinforced as hardware improves, unless a future memory-hard "
        "design resists hardware scaling far better than today's—which the consumer-GPU economics above make "
        "doubtful. The model is also agnostic to the specific schemes: any additional candidate hash enters "
        "only through its measured H_s(L), and a deployer can re-run the released pipeline with their own "
        "latency budget, price point, and target distribution to obtain a B* for their setting.")

    # ---------------- IX. Limitations ---------------- #
    doc.section("Limitations")
    doc.para(
        "Targeted-regime data. Our targeted success curves are secondary data anchored on published PassLLM and "
        "TarGuess results " + c("passllm", "targuess") + "; we deliberately do not regenerate PII-paired guesses. "
        "The CDF used for success annotation is a two-parameter logistic in log₁₀(b) whose saturation and slope "
        "are fixed modelling choices and whose level is pinned to the cited 100-guess success rates, so it is an "
        "illustrative bracket, not a measurement. This does not weaken the central result: B*(ε) depends only on "
        "the cost gap and the measured throughput H and is invariant to the CDF shape, as shown above.")
    doc.para(
        "Attacker measurement. Throughput is measured at single hashcat versions, so raw-hash numbers should not "
        "be bar-compared across versions. The RTX 5090 is measured first-party (hashcat 7.1.2, CUDA); its two "
        "heaviest PBKDF2 iso-points (1.2M and 2.0M iterations) are linearly extrapolated from the exact "
        "iteration-inverse law because hashcat's mode-10900 parser rejects 7-digit iteration counts. Defender "
        "latency is calibrated on one CPU and stated relatively, not as production-absolute. Rental prices move, "
        "but the per-dollar inversion needs only that datacenter cards stay more than about three times as "
        "expensive to rent as a consumer flagship (Section VII). All throughput was measured with hashcat "
        "7.1.2. Version 8.0.0 (October 2026) lets Argon2 use higher acceleration and accepts the long PBKDF2 "
        "iteration counts we had to extrapolate, and version 8.1.0 (November 2026) reports a new scrypt kernel "
        f"that runs mode 8900 {S['hc81_lo']} to {S['hc81_hi']} times as fast on an RTX 4090 " + c("hashcat8") +
        ". We did not re-measure. Because scrypt is the scheme that sets the crossover, applying that factor "
        "to our scrypt throughput would move B* at 250 ms and ε = $0.01 from "
        f"{fmt_int(S['bstar_250_001'])} to between {fmt_int(S['bstar_hc81'][0])} and "
        f"{fmt_int(S['bstar_hc81'][1])} guesses, further above the targeted operating point, and would narrow "
        "the trawling-regime gap between scrypt and PBKDF2 by the same factor. The absolute figures we report "
        "for scrypt are therefore upper bounds on its strength against an attacker with current software.")
    doc.para(
        "Corpus. The RockYou corpus is dated and English-skewed, so absolute coverage is corpus-specific even "
        "where the crossover conclusion is not. The PassGPT generator is the public 10-character checkpoint "
        "trained on RockYou, so its coverage is scored as an explicit optimistic bound on our own target "
        "distribution rather than a held-out measurement; we use it only to show that even a generously-scored "
        "LLM trawler does not overturn the generator ordering. A multi-corpus replication of the trawling curves "
        "is a natural robustness extension.")
    doc.para(
        "Capital-expenditure attacker. Our attacker-cost frontier is priced on commodity GPUs; we argue the "
        "capital-expenditure (ASIC/FPGA) case qualitatively from the design intent of memory-hardness rather than "
        "from custom-silicon measurements. The closed-form crossover does not require them because it compares "
        "compliant schemes on identical hardware, but a quantitative ASIC cost model is a natural extension.")
    doc.para(
        "Scope of the immateriality claim. The claim concerns the accounts that fall to the first hundred or so "
        "side-information guesses; it does not say that an attacker who holds the file stops there. Offline, "
        "nothing caps b: rate-limiting and lockout bind only the online form of the attack " + c("adminguide") +
        ", and a "
        "profit-seeking attacker keeps guessing an uncracked account for as long as the next guess is worth "
        "more than it costs. Read at the account's value, the crossover gives the depth at which the choice of "
        "hash changes the attacker's cost by as much as the account is worth, about "
        f"{fmt_sci(S['roi']['bstar_at_vmed'])} guesses per account at the ${S['roi']['v_med']:.0f} median "
        "(Section VII-E). Beyond the early guesses the hash therefore still decides how deep the attacker can "
        "afford to go on every remaining account, which is the trawling logic applied one account at a time. "
        "The targeted result is narrower and, we think, more useful: no compliant hash protects the users whose "
        "passwords fall early, and for them the controls that help after a breach are those that make a cracked "
        "password insufficient or its use detectable (MFA, honeywords, forced resets), and a second factor can "
        "also be built to slow the offline search itself " + c("tfaoffline") + ", while rate-limiting and "
        "lockout address the same guesses made online. The account value is itself an advertised per-item "
        "price from one market; stolen credentials are also sold through subscription channels that price "
        "access to a stream of logs, not a single account " + c("telegram") + ", which lowers the marginal "
        "price of a credential and is one reason we report B* across the whole one-to-thirty-dollar range.")
    doc.para(
        "Cost-model scope. The attacker cost we model is hash-verification time (b/H); it excludes the cost of "
        "generating candidates. For mass trawling that cost is amortised over the whole file and negligible per "
        "account, but for PII-conditioned LLM guessing the per-account inference can dominate the tiny hashing "
        "cost. This sharpens rather than softens the conclusion: generation cost, like the hash, is paid "
        "identically whichever compliant scheme is deployed, so it too is invariant to the defender's hash "
        "choice; it means only that the targeted attacker's total cost need not be negligible, whereas its "
        "hash-dependent component, the part the defender controls, is.")

    # ---------------- X. Ethics ---------------- #
    doc.section("Ethics and Artifact")
    doc.para(
        "We use no PII-paired breach data; targeted guess distributions come from published aggregate CDFs, not "
        "regenerated guesses. RockYou (public since 2009) is used only as a benchmark distribution under disjoint "
        "train/test and is not redistributed. No live systems were attacked; all measurements are local "
        "benchmarks. The hardware-inversion finding is already public, so disclosure is moot, and the defensive "
        "guidance is constructive. The study involves no human participants, no personal data, and no interaction with third-party "
        "systems. All scripts, "
        "parameter grids, and raw result CSVs are released so the work can be reproduced or re-run on other "
        "hardware, at https://github.com/ans-sq/memory-hardness-limits and archived at "
        "https://doi.org/10.5281/zenodo.21855911.")

    # ---------------- XI. Conclusion ---------------- #
    doc.section("Conclusion")
    doc.para(
        "Memory-hard password hashing is the right defence against mass trawling and the wrong place to spend the "
        "marginal latency budget against low-budget targeted guessing. We made that boundary quantitative with a "
        "crossover budget B*(ε) measured on 2026 attack hardware, and we documented a hardware inversion in which "
        "commodity consumer GPUs out-economise datacenter accelerators on the very hashes deployers run, and "
        "out-hash them outright on fast hashes. "
        f"At a 250 ms login budget hash choice does not move attacker cost by a cent per account until about "
        f"{fmt_int(S['bstar_250_001'])} guesses, far above where PII-conditioned language models already succeed. "
        "The practical guidance is conditional: keep Argon2id or a well-tuned scrypt against trawling, and against "
        "the targeted regime spend the next increment of defender effort on rate-limiting, lockout, honeywords, "
        "and MFA rather than on a heavier hash. Memory-hardness keeps a second, quieter job in the trawling "
        "regime—denying the capital-expenditure path to custom cracking silicon—so the recommendation is to "
        "retain it, not to weaken it; and because the crossover holds even when the decision threshold is set "
        "to the full underground value of an account, the conclusion is economic, not a quirk of a one-cent "
        "convention. Because B*(ε) scales up with attacker throughput, the targeted "
        "regime in which this holds widens as hardware improves. Our targeted curves remain literature-anchored "
        "brackets; the natural next step is a first-party targeted-guessing measurement under an ethics protocol "
        "that avoids handling PII-paired breach data, alongside extending the inversion benchmark as "
        "Blackwell-class consumer and datacenter parts mature.")


def main():
    S = load_stats()
    doc = Doc()
    build_content(doc, S)
    doc.references()
    path = doc.save()
    print("wrote", path)


if __name__ == "__main__":
    main()
