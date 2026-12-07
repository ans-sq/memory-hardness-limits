"""
build_latex.py -- generate the Elsevier (elsarticle) LaTeX port of the manuscript.

Reuses the SAME data layer as the python-docx build (experiments/build_manuscript.py):
load_stats() supplies every number and REFS supplies every reference, so the LaTeX
output cannot drift from the .docx.  The prose is re-authored LaTeX-native (\\cite,
\\ref, math for symbols); numbers are pulled from S via LaTeX-safe formatters.

Run:  python3 build_latex.py   ->   main.tex   (then latexmk/pdflatex + bibtex)
"""
import os
import re
import sys

import numpy as np

# import the data layer from the docx build
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "experiments"))
from build_manuscript import load_stats, REFS, ORDER, DNAME, TITLE, AI_DISCLOSURE, BIOS  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
S = load_stats()


# --------------------------------------------------------------------------- #
#  LaTeX-safe formatters and helpers                                          #
# --------------------------------------------------------------------------- #
def I(x):
    """Integer with thousands separators (text-safe)."""
    if x is None or (isinstance(x, float) and not np.isfinite(x)):
        return "--"
    return f"{int(round(x)):,}"


def T(x):
    """Mirror fmt_sci but emit inline LaTeX (math-wrapped scientific notation)."""
    if x is None or not np.isfinite(x):
        return "infeasible"
    if x == 0:
        return "0"
    e = int(np.floor(np.log10(abs(x))))
    if -2 <= e <= 4:
        return f"{x:,.0f}" if abs(x) >= 100 else f"{x:.3g}"
    m = x / 10 ** e
    return f"${m:.1f}\\times10^{{{e}}}$"


def cite(*keys):
    return "\\cite{" + ",".join(keys) + "}"


def lab(s):
    """Format a short parameter label (e.g. 'N=2^17,r=8') for LaTeX text mode."""
    s = esc(s)
    s = re.sub(r"(\d+)\^(\d+)", r"$\1^{\2}$", s)
    return s


def brk(s):
    """Allow line breaks inside long slash-separated tokens in narrow table cells."""
    return s.replace("/", "/\\allowbreak{}")


_UNI = {
    "–": "--", "—": "---", "‘": "`", "’": "'", "“": "``", "”": "''",
    "×": r"$\times$", "≈": r"$\approx$", "·": r"$\cdot$", "≥": r"$\ge$",
    "≤": r"$\le$", "≫": r"$\gg$", "≪": r"$\ll$", "→": r"$\rightarrow$",
    "ε": r"$\varepsilon$", "Δ": r"$\Delta$", "∈": r"$\in$", "μ": r"$\mu$",
    "²": "$^2$", "⁻": "-",
}


def esc(s):
    """Escape a free-text string (e.g. a reference) for LaTeX, protecting URLs.

    ``$`` is escaped before the unicode map runs, because the map itself emits
    math-mode ``$`` delimiters that must survive.
    """
    s = s.replace("$", r"\$")
    s = re.sub(r'"([^"]+)"', r"``\1''", s)
    for a, b in _UNI.items():
        s = s.replace(a, b)
    urls = []
    def _stash(m):
        urls.append(m.group(0))
        return f"\x00{len(urls) - 1}\x00"
    s = re.sub(r"https?://[^\s]+", _stash, s)
    for a, b in [("&", r"\&"), ("%", r"\%"), ("#", r"\#"), ("_", r"\_")]:
        s = s.replace(a, b)
    s = re.sub("\x00(\\d+)\x00", lambda m: r"\url{" + urls[int(m.group(1))] + "}", s)
    return s


def dep_label(name):
    """Display name of a deployed-hash row of the inversion table."""
    return {"bcrypt-cost12": "bcrypt", "Argon2id-64MiB": "Argon2id",
            "scrypt-2^15": "scrypt", "PBKDF2-600k": "PBKDF2"}[name]


def bibliography():
    out = ["\\begin{thebibliography}{99}"]
    for k, txt in REFS:
        out.append(f"\\bibitem{{{k}}} {esc(txt)}")
    out.append("\\end{thebibliography}")
    return "\n".join(out)


# --------------------------------------------------------------------------- #
#  Document assembly                                                          #
# --------------------------------------------------------------------------- #
def abstract_text():
    return (
        "Deployment guidance advises password-storage operators to spend their login compute budget on "
        "memory-hard hashing (Argon2id, scrypt). We ask when that advice "
        "changes an attacker's outcome and report two measured results. First, a 2026 hardware "
        f"inversion: a consumer RTX~5090 reaches a measured {T(S['md5_5090']/1e9)}~GH/s on "
        f"MD5 and the RTX~4090 a corroborated {T(S['md5_4090']/1e9)}~GH/s, above every datacenter "
        "accelerator we measured, and, renting for a fraction of the price, the consumer "
        "card also wins cost-efficiency on all four deployed password hashes, "
        "because hashing rewards integer throughput, not the tensor cores AI accelerators are "
        "priced for. Second, a threat-model-conditional cost model "
        "calibrated on that GPU: memory-hardness "
        "multiplies attacker cost by a near-constant factor in both regimes, but the operand differs. "
        "Against mass trawling it multiplies an astronomical guess count and decides feasibility; "
        "against low-budget targeted guessing by PII-conditioned language models (which crack "
        f"{int(round(S['passllm_lo']*100))}--{int(round(S['passllm_hi']*100))}\\% of users within 100 "
        "guesses) it multiplies a tiny per-account budget. We define a crossover budget "
        "$B^*(\\varepsilon)$ below which the strongest and weakest "
        "OWASP-compliant schemes differ in cost by less than $\\varepsilon$. At 250~ms the gap stays "
        f"under one US cent per account until {I(S['bstar_250_001'])} guesses, and even at "
        f"an account's full underground value (median near "
        f"\\${int(S['roi']['v_med'])}) $B^*$ stays in the millions, far above the targeted operating "
        "point. There the hash choice is immaterial and the binding controls are rate-limiting, "
        "lockout, honeywords, and MFA; against trawling, memory-hardness stays decisive and denies the "
        "capital-expenditure path to custom silicon. We recast OWASP/RFC-9106 parameter guidance as "
        "conditional on the deployment's threat model.")


def fig(path, caption, label, width="\\linewidth"):
    return ("\\begin{figure}[t]\n\\centering\n"
            "\\includegraphics[width=" + width + "]{" + path + "}\n"
            "\\caption{" + caption + "}\n"
            "\\label{" + label + "}\n"
            "\\end{figure}\n")


def body():
    L = []
    A = L.append

    # ---- Introduction ----
    A("\\section{Introduction}\\label{sec:intro}")
    A("Servers store a salted one-way function of each password so that an adversary who steals the "
      "credential database must mount an offline guessing attack rather than read plaintext. The "
      "security of that arrangement is economic: a login costs the defender one hash evaluation, while "
      "the attacker pays one evaluation per guess " + cite("morris", "provos") + ". Two decades of work "
      "raise the per-guess cost---adaptive hashing (bcrypt), then memory-hard functions (scrypt, "
      "Argon2id) that consume large, randomly addressed memory so the parallel hardware that makes "
      "guessing cheap is throttled by memory bandwidth rather than arithmetic " +
      cite("scrypt", "argon2", "rfc9106") + ". Current guidance asks for a salted hash with a cost factor "
      "as high as practical " + cite("nist") + ", and the concrete parameter recommendations treat "
      "memory-hard functions as the primary offline control " + cite("owasp", "rfc9106") + ".")
    A("We do not claim that memory-hardness is useless (against an attacker who must try billions of "
      "candidates it is decisive), nor that the trawling-versus-targeted distinction is new. That "
      "dichotomy is part of the canon: Florencio and Herley, Bonneau, and the online-guessing "
      "literature have long separated breadth-first trawling from depth-first targeting " +
      cite("florencio", "bonneau", "targuess") + ", and Juels and Rivest's honeywords " + cite("juels") +
      " already address detection of targeted compromise. We concede the qualitative dichotomy up "
      "front. Our contribution is to make it quantitative and to attach it to two things the folklore "
      "lacks: a calibration on 2026 attack hardware, and a rational attacker who chooses the cheaper "
      "regime.")
    A("The hardware has inverted in a way that sharpens the question. Password hashing is dominated by "
      "32-bit integer and bitwise operations; the GPUs that now define the price of compute---datacenter "
      "AI accelerators---spend their die area on tensor cores and high-bandwidth memory for neural "
      "workloads, not on the integer ALUs that hashing needs. We measure the consequence directly "
      "(Section~\\ref{sec:results}): consumer flagships out-hash every datacenter card we benchmarked on "
      "fast hashes, first-party on the RTX~5090 and corroborated on the RTX~4090, and, once their "
      "order-of-magnitude lower rental price is taken into account, win cost-efficiency even on the "
      "memory-hard schemes where datacenter cards retain a raw-throughput lead. The attacker the "
      "standards implicitly model---renting expensive datacenter silicon---is not the cheapest attacker.")
    A("Against that backdrop we build a threat-model-conditional cost model. Both attack regimes obey "
      "$\\text{time} = \\text{guesses}/H$, where $H$ is the attacker's verification throughput against "
      "the deployed scheme. Memory-hardness lowers $H$ by a near-constant factor in both regimes; what "
      "differs is the number of guesses it multiplies. We define a crossover budget $B^*(\\varepsilon)$"
      "---the per-account guess budget below which the strongest and weakest OWASP-compliant scheme "
      "differ in attacker cost by less than $\\varepsilon$---and measure it on the consumer GPU. Our "
      "contributions are:")
    A("\\begin{itemize}")
    A(f"\\item A measured 2026 hardware-inversion benchmark: consumer RTX~4090/5090 versus a {S['n_dc_word']}-GPU "
      "datacenter panel (T4, L4, A100, L40S, H100, H200, B200) on both raw INT32 hashes and the four "
      "password hashes at fixed deployment parameters, in raw H/s and in H/s per rental dollar.")
    A("\\item A two-regime cost model with a calibrated crossover budget $B^*(\\varepsilon)$, reported "
      "as a curve over $\\varepsilon$ and login-latency budget with the attacker modelled as choosing "
      "the cheaper of trawling and targeting---not a single magic constant.")
    A("\\item A threat-model-conditional reading of OWASP/RFC-9106: identifying when the marginal "
      "defender-latency budget is better spent on rate-limiting, lockout, honeywords, or MFA than on "
      "additional hash hardness, and reconciling this with the `orthogonality' framing.")
    A("\\item An economic grounding of the decision threshold $\\varepsilon$ in the underground value of "
      "a compromised account, plus a capital-expenditure (ASIC/FPGA) analysis showing that, in the "
      "trawling regime where memory-hardness matters, it also denies the custom-silicon path that defeats "
      "fast hashes---so the two-regime guidance retains memory-hardness rather than weakening it.")
    A("\\end{itemize}")
    A("All code, parameter grids, and raw measurements are released so the study can be reproduced or "
      "re-run on other hardware.")

    # ---- Related Work ----
    A("\\section{Related Work}\\label{sec:related}")
    A("Our study sits at the intersection of four lines of work---memory-hard hashing, the economics of "
      "offline cracking, statistical and learned guess generation, and the hardware that prices "
      "guessing. We review each and mark precisely where our contribution departs.")
    A("\\subsection{Memory-hard password hashing}")
    A("After salting " + cite("morris") + " neutralised precomputation " + cite("oechslin") +
      " and PBKDF2 " + cite("rfc8018") + " added a tunable but memoryless CPU cost, bcrypt " +
      cite("provos") + " introduced adaptive work; yet its roughly four-kilobyte working set fits in "
      "GPU and FPGA caches and is cracked cheaply on parallel hardware " + cite("malvoni") + ". "
      "Memory-hard functions answer this by forcing a large, randomly addressed working set per guess "
      "so that the attacker is throttled by memory bandwidth rather than arithmetic. scrypt " +
      cite("scrypt", "rfc7914") + " is data-dependent and provably maximally memory-hard in the "
      "parallel random-oracle model " + cite("scryptmax") + "; the Password Hashing Competition " +
      cite("phc") + " selected Argon2 " + cite("argon2") + ", standardised as Argon2id in RFC~9106 " +
      cite("rfc9106") + ", which combines a data-independent first pass with a data-dependent second. A "
      "parallel theory line sharpened the guarantees and their limits: balloon hashing gave provable "
      "sequential memory-hardness with a public design " + cite("balloon") + ", while Blocki and "
      "co-authors showed that data-independent functions admit asymptotically better parallel attacks "
      "than first believed and constructed stronger variants " + cite("blocki20") + ". Crucially, the "
      "original motivation for memory-hardness was not only to throttle GPUs but to break the economics of "
      "custom hardware: scrypt was introduced explicitly to deter application-specific cracking circuits " +
      cite("scrypt") + ", and a continuing theory line sharpens the cumulative-memory and sustained-space "
      "cost that any parallel---or even reversible/quantum---attacker must pay " +
      cite("blockiholman", "imhfpebble") + ", alongside new primitives such as trapdoor memory-hard "
      "functions " + cite("trapdoormhf") + "; a 2026 analysis extends this line from cost to "
      "unrecoverability, bounding an iMHF attacker's advantage in the multi-instance password-hashing "
      "setting " + cite("imhfunrec") + ". This literature establishes what memory-hardness buys per "
      "guess, and against which hardware class; it is silent on how many guesses the attacker actually "
      "needs, which is exactly what determines whether that per-guess factor is decision-relevant.")
    A("\\subsection{The economics of offline cracking}")
    A("The closest prior work models cracking as an economic decision. Blocki, Harsha and Zhou " +
      cite("blockiecon") + " build a rational-attacker model in which, because human passwords follow "
      "Zipf's law " + cite("zipf", "bonneau") + ", an adversary cracks accounts in "
      "decreasing-probability order and stops at a finite value threshold; they conclude that "
      "memory-hard functions raise the marginal guessing cost enough that a rational attacker abandons "
      "the file before cracking most accounts. We build on that rationality assumption and affirm its "
      "conclusion---but only within the trawling regime it implicitly models, where one shared "
      "candidate stream is amortised over a whole file and the attacker's binding constraint is "
      "aggregate throughput. Two assumptions of that model are what we revisit. First, it prices a "
      "guess at a single marginal cost; we show that the relevant price has inverted in 2026, because "
      "the cheapest attacker rents consumer GPUs that out-hash datacenter accelerators per dollar. "
      "Second, and more fundamentally, its decreasing-probability-until-threshold logic presumes a "
      "large per-account budget; it does not describe the depth-first attacker who spends only a "
      "handful of PII-conditioned guesses per account, where the threshold is reached almost "
      "immediately and the per-guess factor multiplies a tiny operand. That rational-attacker line has "
      "continued since: distribution-aware cost tuning " + cite("dahash") + " and cost-asymmetric hashing " +
      cite("cash") + " optimise the defender's side of the same offline-cracking economics, and a recent "
      "empirical study quantifies Argon2's effect at fixed per-account attacker budgets " + cite("argon2eval") +
      "---all, like the original, presuming the large-budget trawling regime. We instead make the "
      "per-account value that bounds the attacker explicit: advertisements for stolen accounts on one "
      "darkweb market asked a median of six dollars per item, with a long upper tail " +
      cite("credprice") + ", accounts being a routinely traded category on underground forums " +
      cite("cybermarket") + ", and it is that value, not a fixed cent, that determines when a "
      "hash upgrade could change the attacker's go/no-go decision. The broader password-economics "
      "and guessability literature " + cite("florencio", "herleyguide", "bonneau", "ur") + " frames the "
      "cost of passwords and how to measure guessing resistance but likewise treats the offline cost as "
      "a single regime. We make the boundary between the two regimes the object of measurement.")
    A("\\subsection{Trawling guess generation}")
    A("Breadth-first guessing exploits the skew of human passwords with probabilistic context-free "
      "grammars " + cite("weir") + ", Markov models and their efficient variants such as OMEN and the "
      "FLA neural model " + cite("omen", "fla") + ", evaluated rigorously against multiple corpora " +
      cite("ur") + ". Deep generative models followed: PassGAN " + cite("passgan") + ", the GPT-style "
      "PassGPT " + cite("passgpt") + " and its pattern-guided successor PagPassGPT " + cite("pagpassgpt") +
      ", and most recently large-language-model guessers " +
      cite("passllm", "passevolve") + ". The rapid proliferation of such generators has in turn motivated "
      "unified benchmarks that normalise guess-number comparisons across models and corpora " +
      cite("maya") + " and structure-aware mixture-of-experts models that push offline cracking rates "
      "further still " + cite("mope") + ". These define the account-coverage-versus-guesses curves that "
      "drive the trawling side of any cost model; the curves are properties of the generator and the "
      "password distribution, independent of the hash that verifies each candidate. We reproduce "
      "dictionary, Markov and PCFG curves on a held-out RockYou split and add a first-party PassGPT "
      "curve, evaluated at a matched budget, as a learned-generator reference point.")
    A("\\subsection{Targeted and AI-augmented guessing}")
    A("Depth-first guessing is the regime the economic models above do not address, and it is precisely "
      "where recent gains concentrate. TarGuess " + cite("targuess") + " conditions on a victim's "
      "personal information and one leaked `sister' password to crack a large fraction of users within "
      "a hundred online guesses; credential-tweaking models trained on 1.4 billion leaked pairs "
      "compromise over 16\\% of accounts in under a thousand guesses given one known password " +
      cite("pal") + ". A line of successors keeps raising low-budget targeted yield with independent "
      "methods: random-forest PII guessing cracks 20--28\\% of users within 100 attempts " + cite("rfguess") +
      ", pointer-network models capture cross-site password reuse and modification " + cite("pointerguess") +
      ", and second-generation compromised-credential checking quantifies the reuse such attacks exploit " +
      cite("migp") + ", which 2026 work extends into credential-extraction attacks on the "
      "compromised-credential-checking services themselves " + cite("c3extract") + " (see " +
      cite("pwsurvey") + " for a recent survey). "
      "Work published in 2026 lowers the budget again: a $k$-nearest-neighbour model cracks 25\\% of "
      "common users within 100 guesses from one leaked sister password " + cite("knnguess") +
      ", knowing only a password's length raises a PII-based attacker's success within ten guesses by "
      "47--82\\% " + cite("maskguess") + ", and a further model combines several kinds of personal and "
      "population information to the same end " + cite("mdiguess") + ". "
      "The newest language-model attacks push this further: PassLLM " + cite("passllm") +
      f" reports cracking {int(round(S['passllm_lo']*100))}--{int(round(S['passllm_hi']*100))}\\% of "
      "common users within just 100 PII-conditioned guesses, LLM guessers now reconstruct the "
      "conditioning PII directly from email-derived attributes " + cite("emailguess") + ", and "
      "evolutionary-prompting ensembles "
      "continue to raise low-budget yield " + cite("passevolve") + ". The defining feature of this "
      "regime is a tiny per-account budget at high per-account success---exactly the operating point at "
      "which, as we show, the hash's per-guess cost factor is multiplied by so few guesses that the "
      "strongest and weakest compliant scheme cost the attacker indistinguishable amounts. Honeywords " +
      cite("juels") + " and online throttling " + cite("nist") + " are the controls that actually bind "
      "here, by capping or exposing the attacker's guesses rather than by raising per-guess cost.")
    A("\\subsection{Hardware and the cost frontier}")
    A("The price of a guess is set by hardware. Low-cost parallel platforms have long undercut naive "
      "cost assumptions---energy-efficient bcrypt cracking on commodity SoCs and FPGAs " +
      cite("malvoni") + "---and modern tooling such as hashcat " + cite("hashcat") + " makes GPU "
      "cracking turnkey. The conventional mental model prices the attacker at datacenter rates, but "
      "password hashing is bound by 32-bit integer and bitwise throughput, not the tensor-core and "
      "high-bandwidth-memory capacity that justifies a datacenter accelerator's price. The resulting "
      "2026 inversion---consumer flagships out-hashing datacenter cards both in raw throughput and, by "
      "a wider margin, per rental dollar---has been noted in the trade press " + cite("tomshw", "hive") + " and "
      "corroborated by community benchmark suites " + cite("chick") + ", but to our knowledge has not "
      "been measured side-by-side and folded into a defender-facing cost model. We do both.")
    A("\\subsection{Positioning}")
    A("In short, prior cost models give a rational single-regime answer (how much a trawling attacker "
      "cracks before quitting) and conclude memory-hardness helps; the guessing literature supplies the "
      "curves; the hardware literature notes the inversion in passing. Our contribution is to unify "
      "these into a threat-model-conditional model with a rational attacker who chooses the cheaper of "
      "trawling and targeting, to measure the crossover budget $B^*(\\varepsilon)$---with bootstrap "
      "confidence intervals and a sensitivity envelope---at which hash choice begins to matter, and to "
      "calibrate the whole thing on first-party 2026 consumer-GPU measurements rather than datacenter "
      "list prices. The result is not a refutation of memory-hardness but a map of where it is, and is "
      "not, the right lever.")

    # ---- Background and Threat Models ----
    A("\\section{Background and Threat Models}\\label{sec:background}")
    A("\\subsection{Schemes and parameters under test}")
    A("We evaluate the four schemes a 2026 deployer actually chooses between: PBKDF2-HMAC-SHA256 " +
      cite("rfc8018") + " (iterated, memoryless), bcrypt " + cite("provos") + " (adaptive, "
      "$\\sim$4~KiB fixed working set), and the memory-hard scrypt " + cite("scrypt", "rfc7914") +
      " and Argon2id " + cite("argon2", "rfc9106") + ". All are salted " + cite("morris") + ", "
      "defeating precomputation " + cite("oechslin") + "; they differ in the per-guess working set they "
      "impose on the attacker, which is the lever memory-hardness pulls (Section~\\ref{sec:related} "
      "reviews the underlying theory). Rather than compare them at nominal parameters, we calibrate "
      "each to a common defender login-latency budget (Section~\\ref{sec:method}), so every comparison "
      "is at matched defender cost.")
    A("\\subsection{The two regimes}")
    A("Both attack regimes obey the identity $\\text{time}=\\text{guesses}/H$, where $H$ is the "
      "attacker's verification throughput against the deployed scheme. In \\textsc{trawling} the "
      "attacker tests one shared candidate stream against a whole stolen file and is bound by aggregate "
      "throughput; account coverage grows with the guess budget but the tail is expensive " +
      cite("bonneau") + ", and a rational attacker stops at a value threshold " + cite("blockiecon") +
      ". In \\textsc{targeted} guessing the attacker spends a small, PII-conditioned budget per "
      "account: TarGuess " + cite("targuess") + ", credential-tweaking models " + cite("pal") + ", and "
      "PII-conditioned language models " + cite("passllm") + " crack a large fraction of users within "
      "$\\sim$100 guesses. Memory-hardness lowers $H$ by a near-constant factor in both regimes; what "
      "differs is the number of guesses that factor multiplies, and therefore whether it is "
      "decision-relevant. Quantifying that boundary is our object of study.")
    A("\\subsection{Attacker model}")
    A("The adversary has exfiltrated the credential database (salts, parameters, digests) and guesses "
      "offline on rented GPUs at the cheapest available price point. We grant a learned generator "
      "trained on public leaks. Crucially, the attacker is rational and picks the regime that reaches "
      "its goal for least cost: trawling with a large shared budget, or targeting with a small "
      "per-account budget. We assume sound primitives and do not study phishing or implementation bugs. "
      "Rate-limiting and lockout enter the model as caps on the per-account budget of online guessing; "
      "honeywords " + cite("juels") + " and MFA act after an offline crack, by making the use of a "
      "cracked password detectable or insufficient.")
    A("\\subsection{A taxonomy of guessing attacks}")
    A("The literature's attack families are usefully organised along three axes: breadth (one shared "
      "candidate stream against a whole file, versus a per-account stream), side information (none, "
      "personal information, or a leaked `sister' password), and channel (offline, bounded only by "
      "attacker throughput, versus online, bounded by the server's rate limits). The axis that the cost "
      "model turns on, and that collapses the others into a single scalar, is the per-account guess "
      "budget $b$. Table~\\ref{tab:taxonomy} places the major attack classes on these axes. Two "
      "observations follow. First, the trawling and targeted regimes are the two ends of the breadth "
      "axis, and $b$ is tiny at the targeted end precisely because side information makes a few guesses "
      "suffice. Second, the most effective targeted attacks are frequently online " +
      cite("targuess", "pal") + ", which means the control that binds them is the server's rate limit, "
      "not the offline hash---reinforcing where the defender's marginal budget is best spent.")
    A(table_taxonomy())

    # ---- Two-Regime Cost Model ----
    A("\\section{Two-Regime Cost Model}\\label{sec:model}")
    A("A defender deploys scheme $s$ tuned to a login-latency budget $L$; let $H_s(L)$ be the "
      "attacker's verification throughput against that configuration on a fixed GPU. Both regimes share "
      "$\\text{time}=\\text{guesses}/H$. For \\textsc{trawling} a file of $N$ salted accounts, reaching "
      "account coverage $f$ costs $C_{tr}(f,s)=B(f)\\cdot N / H_s(L)$, where $B(f)$ is the generator's "
      "guesses-to-coverage curve (Section~\\ref{subsec:trawl}). For \\textsc{targeted} guessing at "
      "per-account budget $b$, the cost is $C_{tg}(b,s)=b/H_s(L)$ and success follows a published CDF "
      "$p_{tg}(b)$.")
    A("Memory-hardness changes $H_s(L)$ by a near-constant ratio across schemes; the decision-relevant "
      "question is how much that ratio moves the attacker's actual cost, which depends on the operand "
      "it multiplies. We therefore define, at each $L$, the absolute per-account cost gap between the "
      "strongest and weakest OWASP-compliant scheme, $\\Delta(b)=\\max_s C_{tg}(b,s)-\\min_s "
      "C_{tg}(b,s)$, and the crossover budget")
    A("\\begin{equation}\nB^*(\\varepsilon) = \\min\\{\\, b : \\Delta(b) \\ge \\varepsilon \\,\\},\n"
      "\\label{eq:bstar}\n\\end{equation}")
    A("the smallest per-account budget at which switching schemes changes attacker cost by at least "
      "$\\varepsilon$ (e.g. one US cent per account). Below $B^*(\\varepsilon)$ the hash choice is, by "
      "construction, not decision-relevant. We report $B^*(\\varepsilon)$ as a curve over $\\varepsilon$ "
      "and $L$ rather than a single constant, and we model the rational attacker as taking $\\min$ over "
      "regimes---so a defender cannot be rescued by a regime the attacker would never choose. Dollar "
      "costs use a consumer-GPU rental price (Section~\\ref{sec:results}), the cheapest attacker, which "
      "is the conservative choice for the defender.")
    A("The threshold $\\varepsilon$ deserves an economic, not arbitrary, reading. A rational attacker "
      "pursues an account only while the cost of cracking it stays below the value $V$ it yields"
      ", which we proxy by the underground price of a credential: advertisements on one darkweb market "
      "asked a median of six dollars per account " + cite("credprice") + ", and earlier market reports "
      "put cracked passwords between about one and thirty dollars " + cite("blockiecon") + ". We use six "
      "dollars as the central value and one to thirty dollars as the working range. "
      "Reading $\\varepsilon$ as that per-account value $V$ turns $B^*(\\varepsilon)$ into a break-even "
      "point: below it, no hash upgrade can lift the attacker's per-account cost across $V$, so the "
      "upgrade changes no go/no-go decision. We therefore report $B^*(\\varepsilon)$ both at the "
      "conventional $\\varepsilon = \\$0.01$ reference and across the whole value range "
      "(Section~\\ref{subsec:roi}), and the qualitative conclusion is invariant to that choice. This is "
      "the sense in which $B^*(\\varepsilon)$ measures security rather than accounting: it is the budget "
      "at which hardening the hash first changes what a rational, profit-seeking attacker would actually "
      "do.")

    # ---- Methodology ----
    A("\\section{Methodology}\\label{sec:method}")
    A("\\subsection{Defender calibration}")
    A("Comparing schemes at default parameters compares incomparable things. We calibrate every scheme "
      "to common login-latency budgets $L\\in\\{50,100,250,500\\}$~ms by sweeping its cost parameters "
      "and selecting the operating point whose median single-thread latency is closest to $L$ in log "
      "space, with OWASP-2024 / RFC-9106 anchors (Argon2id $m$ up to 192~MiB at $t{=}3$, $p{=}1$; "
      "scrypt $N$ up to $2^{18}$, $r{=}8$; bcrypt cost 10--13; PBKDF2-HMAC-SHA-256 up to "
      "$2\\cdot10^{6}$ iterations). We treat 250~ms as the primary budget. Measurements use $\\ge$10 "
      "repeats with fixed seeds and bootstrap confidence intervals. By an OWASP-compliant scheme we mean "
      "one of the four schemes the cheat sheet lists " + cite("owasp") + "; at the 250 and 500~ms budgets "
      "every calibrated operating point also meets its minimum parameters, whereas the 50 and 100~ms "
      "points for PBKDF2 and scrypt fall below them and serve only as sensitivity cases.")
    A("\\subsection{Attacker throughput}")
    A("Attacker per-guess cost is measured on GPUs with hashcat " + cite("hashcat") + " using "
      "\\texttt{--speed-only} at the deployment and iso-latency parameters---never hashcat's canned "
      "benchmark, whose default cost factors (e.g. bcrypt cost~5) overstate throughput by orders of "
      "magnitude. We measure bcrypt (mode 3200), PBKDF2-HMAC-SHA-256 (10900), scrypt (8900), and "
      "Argon2id using hashcat~7's native GPU kernel (mode 34000). The consumer anchor (EXP-A1) is a "
      "rented RTX~4090; the datacenter panel (EXP-A2) spans T4, L4, A100-40GB, L40S, H100, H200, and "
      "B200 on a serverless GPU host. The hardware comparison fixes one deployment configuration per "
      "scheme: bcrypt at cost~12, PBKDF2-HMAC-SHA-256 at 600{,}000 iterations, Argon2id at 64~MiB with "
      "$t{=}3$ and $p{=}1$, and scrypt at $N{=}2^{15}$, $r{=}8$, $p{=}1$. The first three meet or exceed "
      "the cheat sheet's minimums; the scrypt setting is lighter than its current minimum at that $N$ "
      "($p{=}3$), and because $p$ repeats the same work at unchanged memory we expect it to scale every "
      "card alike, although we did not measure it. Two PBKDF2 points at $1.2\\cdot10^{6}$ and $2\\cdot10^{6}$ "
      "iterations that hashcat's mode-10900 parser rejected (a 6-digit iteration-token cap in "
      "hashcat~7's parser, lifted in version 8.0.0 " + cite("hashcat8") + ") are filled by exact linear extrapolation (PBKDF2 throughput is inversely "
      "proportional to the iteration count; the GPU fit holds to $\\pm1.7\\%$ across the measured "
      "points) and are flagged as such in the released data. We independently verify the "
      "iteration-inverse law off the GPU with a single-threaded native-C benchmark calling OpenSSL's "
      "\\texttt{PKCS5\\_PBKDF2\\_HMAC} directly (released as \\texttt{pbkdf2\\_linear\\_verify.c}): the "
      "per-iteration cost is constant to within 0.5\\% at both $1.2\\cdot10^{6}$ and $2\\cdot10^{6}$ "
      "iterations relative to the 600k--1M anchors, confirming that no cache or bandwidth effect breaks "
      "linearity at the extrapolated depths, since PBKDF2 is sequentially HMAC-bound and touches no "
      "large working set.")
    A("\\subsection{Guess-to-success curves}")
    A("Trawling curves (EXP-G1) come from rule-mangled dictionary, order-3 Markov, and PCFG generators " +
      cite("weir", "omen", "fla") + " trained on a 70\\% split of the RockYou leak " + cite("rockyou") +
      " and evaluated on a disjoint 30\\% held-out target, reported as Zipf-weighted account coverage. "
      "The split is over distinct passwords (the two million most frequent), so no held-out password "
      "appears in training, and account coverage weights each held-out password by the reciprocal of "
      "its popularity rank, a Zipf model of account multiplicity " + cite("zipf") + " rather than the "
      "leak's raw counts. "
      "We additionally generate a PassGPT " + cite("passgpt") + " candidate stream on the rented GPU "
      "and score its coverage locally at a matched budget; because that checkpoint is RockYou-trained, "
      "its coverage is treated as an optimistic bound (Section~\\ref{subsec:trawl}). Targeted curves "
      "are not generated locally: we anchor on published success-vs-budget points from PassLLM " +
      cite("passllm") + " and TarGuess " + cite("targuess") + " as secondary, clearly cited data. This "
      "is a deliberate ethics choice (Section~\\ref{sec:ethics}): we do not acquire or regenerate "
      "PII-paired data.")
    A("One might ask why we do not substitute a first-party targeted yield measured on synthetic "
      "PII-paired data, sidestepping the ethics constraint by generating profiles and passwords from a "
      "known grammar and fine-tuning a guesser to recover them. We deliberately do not, for two reasons. "
      "First, such a measurement is circular: the hit-rate at a fixed budget is governed by the "
      "concentration one designs into the synthetic grammar, so the LLM merely recovers a distribution we "
      "chose, and the resulting yield reports the generator's calibration rather than any property of real "
      "human behaviour. Second, and "
      "decisively, it would not move our result: $B^*(\\varepsilon)$ has the closed form "
      "$\\varepsilon/[(\\text{price}/3600)\\cdot(\\max_s 1/H_s-\\min_s 1/H_s)]$ and is provably invariant "
      "to the targeted success curve (Section~\\ref{subsec:bstar}). A first-party yield would change only "
      "the annotation of how much is already cracked at a given budget, not the crossover itself. The "
      "published aggregate CDFs we cite therefore suffice, and a synthetic pipeline would add cost and "
      "attack surface without strengthening the claim.")

    # ---- Experimental Setup ----
    A("\\section{Experimental Setup}\\label{sec:setup}")
    gpu = S["meta"]["gpu"]
    R = S["rent"]
    A("Defender calibration runs on an Intel Core i7-1355U laptop (12 threads, 12~MiB L3, 15~GiB RAM) "
      "under Linux, using production libraries (hashlib/OpenSSL PBKDF2 and scrypt, bcrypt~4.x, "
      f"argon2-cffi~25.x). Attacker measurements use hashcat~7.1.2: the consumer anchor on an "
      f"{esc(gpu)} rented on the vast.ai marketplace (CUDA backend, native Argon2), and the "
      f"{S['n_dc_word']}-card datacenter panel (T4, L4, A100-40GB, L40S, H100, H200, B200) on Modal's "
      "serverless GPUs. The RTX~5090 was additionally measured first-party "
      "(hashcat~7.1.2, CUDA) on both deployed and canned hashes; the cited RTX~4090 raw-hash anchor is "
      "corroborated against public hashcat benchmark gists " + cite("chick") + " so no single run is "
      "load-bearing; the inversion itself is independently reported in the trade press " + cite("tomshw") +
      ". Rental prices are those in force when we measured (June 2026): "
      f"\\${R['RTX 4090']:.2f} and \\${R['RTX 5090']:.2f} per hour for the RTX~4090 and RTX~5090 on the "
      "vast.ai marketplace " + cite("vastai") + ", and "
      f"\\${R['T4']:.2f} (T4), \\${R['L4']:.2f} (L4), \\${R['L40S']:.2f} (L40S), "
      f"\\${R['A100-40GB']:.2f} (A100-40GB), \\${R['H100']:.2f} (H100), \\${R['H200']:.2f} (H200), and "
      f"\\${R['B200']:.2f} (B200) per hour at Modal's list prices " + cite("modal") + ". The two sources "
      "are different kinds of market, a peer marketplace and a managed serverless platform, so "
      "Section~\\ref{subsec:inv} also states the per-dollar result as a break-even price that does not "
      "depend on them. The candidate-compression corpus is RockYou (disjoint 70/30 split). All raw CSVs "
      "and scripts are released. The two-regime cost model prices the attacker's GPU at a round \\$0.40 per "
      "GPU-hour; this is deliberately above the $\\approx$\\$0.30/hr consumer spot rate used for the "
      "per-dollar inversion, and is the conservative choice for the crossover, since a cheaper attacker "
      "only pushes $B^*$ further above the targeted operating point.")

    # ---- Results ----
    A("\\section{Results}\\label{sec:results}")
    A("\\subsection{The 2026 hardware inversion}\\label{subsec:inv}")
    A(fig("inversion_raw_hps.png",
          "Raw throughput on INT32/bitwise hashes (log scale). Consumer RTX~4090/5090 out-hash the "
          "datacenter accelerators; among datacenter cards the Ada-architecture L40S beats the Hopper "
          "H100/H200.", "fig:invraw"))
    A(fig("inversion_deployed_dollar.png",
          "Cost-efficiency (hashes per second per rental \\$/hr) on the four deployed password hashes "
          "at the deployment parameters. The consumer RTX~4090 wins every scheme, including the memory-hard "
          "ones.", "fig:invdollar"))
    A(f"On MD5, the canonical integer-bound hash, the consumer RTX~4090 reaches {T(S['md5_4090']/1e9)}~"
      f"GH/s and the RTX~5090 a first-party measured {T(S['md5_5090']/1e9)}~GH/s (hashcat~7.1.2, CUDA), "
      f"against measured datacenter peaks of {T(S['md5_l40s_meas']/1e9)}~GH/s (L40S), "
      f"{T(S['md5_b200_meas']/1e9)}~GH/s (the Blackwell-generation B200) and "
      f"{T(S['md5_h100_meas']/1e9)}~GH/s (H100/H200) "
      "(Fig.~\\ref{fig:invraw}). Two inversions appear. First, the consumer cards beat every datacenter "
      "accelerator outright on raw integer throughput. Second, even within the datacenter panel the "
      "Ada-generation L40S out-hashes the far costlier Hopper H100/H200, because hashing rewards integer "
      "ALUs over the tensor cores and HBM that justify a datacenter card's price. The economic gap is "
      "larger still: at the deployment parameters the RTX~4090 wins cost-efficiency (\\$/hash) on all four "
      "deployed password hashes, ranking first against the " + S["n_dc_word"] + "-GPU datacenter panel "
      f"(Fig.~\\ref{{fig:invdollar}}). On bcrypt-cost12 it delivers {I(S['dep_perdollar']['bcrypt']['rtx4090'])}~"
      f"H/s per rental dollar-hour versus {I(S['dep_perdollar']['bcrypt']['best_dc'])} for the best "
      f"datacenter card ({esc(S['dep_perdollar']['bcrypt']['best_dc_gpu'])}).")
    A("The one nuance worth stating plainly is that memory-hardness partially reverses the raw-throughput "
      f"inversion: on Argon2id at 64~MiB the HBM datacenter cards lead in absolute H/s "
      f"({I(S['dep_raw']['argon2id']['best_dc'])}~H/s on the {esc(S['dep_raw']['argon2id']['best_dc_gpu'])} "
      f"versus {I(S['dep_raw']['argon2id']['rtx4090'])} on the RTX~4090), exactly because Argon2 is "
      "bandwidth-bound and datacenter cards have more bandwidth. But the A100, H100, H200, and B200 rent "
      f"for {S['rent']['A100-40GB']/S['rent']['RTX 4090']:.0f} to "
      f"{S['rent']['B200']/S['rent']['RTX 4090']:.0f} times the RTX~4090's price, so the consumer card "
      f"still wins \\$/hash ({I(S['dep_perdollar']['argon2id']['rtx4090'])} "
      f"versus {I(S['dep_perdollar']['argon2id']['best_dc'])}~H/s per dollar-hour). Memory-hardness "
      "reclaims the raw crown for datacenter silicon; it does not reclaim the economics.")
    A("Because the consumer and datacenter prices come from different kinds of provider "
      "(Section~\\ref{sec:setup}), we also state the per-dollar result without them. A datacenter card "
      "ties the RTX~4090 on a deployed hash only if it rents for less than its throughput ratio times "
      f"the RTX~4090's price. The largest ratio in the panel is {S['be_ratio_max']:.2f} (the "
      f"{esc(S['be_ratio_max_gpu'])} on {dep_label(S['be_ratio_max_name'])}), so no measured datacenter card "
      f"priced above \\${S['be_price_max']:.2f} per hour matches a \\${S['rent']['RTX 4090']:.2f}-per-hour "
      "RTX~4090 on any deployed hash. At the prices we used, each card would have to rent for "
      f"{S['be_margin_min']:.1f} to {S['be_margin_max']:.1f} times less to tie, the closest being the "
      f"{esc(S['be_margin_min_gpu'])} on {dep_label(S['be_margin_min_name'])}. The per-dollar inversion "
      "therefore survives any repricing that leaves datacenter accelerators more than about three times "
      "as expensive to rent as a consumer flagship.")
    A("The mechanism behind the inversion is architectural, which is why we expect it to persist. "
      "Unsalted and lightly-iterated hashing is a stream of 32-bit integer and bitwise operations with "
      "almost no memory traffic; its throughput tracks the number and clock of integer ALUs. Datacenter "
      "accelerators spend their transistor and power budget on tensor cores and high-bandwidth memory "
      "that accelerate low-precision matrix multiply for neural workloads---capabilities a hash kernel "
      "cannot use---while a consumer gaming GPU spends proportionally more die area on the "
      "general-purpose integer throughput that hashing does use, at a fraction of the price. The same "
      "logic explains the sub-inversion inside the datacenter panel, where the Ada-generation L40S "
      "out-hashes the Hopper H100/H200 it is priced below. As AI accelerators specialise further toward "
      "low-precision tensor math, the per-dollar gap on integer-bound hashing should widen, not close; a "
      "defender's cost model that prices the attacker at datacenter rates is therefore not merely "
      "imprecise but trending in the wrong direction.")

    A("\\subsection{Defender calibration and the memory gap}")
    A(fig("fig_memory_gap.png",
          "Per-guess working set the attacker must commit, at matched defender latency. Memory-hard "
          "schemes force 4--6 orders of magnitude more memory per guess than bcrypt or the PBKDF2 "
          "chain.", "fig:memgap", width="0.82\\linewidth"))
    A(table_calibration())
    A(f"At a 250~ms budget (Table~\\ref{{tab:calib}}, Fig.~\\ref{{fig:memgap}}) bcrypt commits "
      f"{S['m_bcrypt_kib']:.0f}~KiB and the PBKDF2 chain a few hundred bytes, whereas scrypt commits "
      f"{S['m_scrypt_mib']:.0f}~MiB and Argon2id {S['m_argon_mib']:.0f}~MiB---a {T(S['mem_ratio'])}$\\times$ "
      "memory ratio at identical defender cost. That memory gap translates directly into attacker "
      f"throughput on the RTX~4090: PBKDF2 verifies at {I(S['H_iso250']['hashchain'])}~H/s, bcrypt at "
      f"{I(S['H_iso250']['bcrypt'])}~H/s, Argon2id at {I(S['H_iso250']['argon2id'])}~H/s, and scrypt "
      f"slowest of all at {I(S['H_iso250']['scrypt'])}~H/s. Notably, at this budget scrypt ($N{{=}}2^{{17}}$, "
      "128~MiB) is more attacker-resistant than Argon2id (96~MiB): the larger working set wins on this "
      "card. The simple `Argon2id always dominates' ordering does not survive measurement---at high "
      "latency a well-tuned scrypt can force more attacker work. Two caveats scope this ordering rather "
      "than overturn it: the power-of-two granularity of scrypt's $N$ places its 250~ms point at a "
      "median 315~ms against Argon2id's 237~ms (Table~\\ref{tab:calib}), so at exactly matched latency "
      "the margin narrows, and the Argon2id throughput uses hashcat~7's still-maturing native kernel "
      "(mode~34000); the robust reading is that a well-tuned scrypt is competitive with, not strictly "
      "dominated by, Argon2id on this card, which suffices for the two-regime argument.")

    A("\\subsection{Trawling: candidate-set compression}\\label{subsec:trawl}")
    A(fig("fig_trawling.png",
          "Zipf-weighted account coverage versus guesses on held-out RockYou. A few thousand "
          "high-probability Markov/PCFG guesses crack a large share of accounts; the rule-mangled "
          "dictionary stalls early; the RockYou-trained PassGPT curve (dashed) is an optimistic bound "
          "and still trails on account coverage.", "fig:trawl", width="0.82\\linewidth"))
    A(f"Fig.~\\ref{{fig:trawl}} reports account coverage versus guesses. The order-3 Markov generator "
      f"reaches {S['markov_covmax']*100:.0f}\\% of accounts within budget---cracking 1\\% of accounts in "
      f"only {I(S['g_markov_01'])} guesses and 25\\% in {I(S['g_markov_25'])}---while the rule-mangled "
      f"dictionary stalls at {S['dict_covmax']*100:.1f}\\% because it cannot generalise beyond exact "
      f"transforms of training words; PCFG reaches {S['pcfg_covmax']*100:.0f}\\% and is the fastest off "
      f"the line. Against the brute-force keyspace baseline the Markov compression at 25\\% account "
      f"coverage is about {T(S['comp_markov_25'])}$\\times$.")
    if S.get("has_passgpt"):
        A("As a learned-generator check we add PassGPT " + cite("passgpt") + " (the public 10-character "
          f"checkpoint), sampling {T(S['passgpt_n']/1e6)}M unique candidates on the rented RTX~5090 and "
          "evaluating coverage locally at the same one-million-guess budget. Because that checkpoint was "
          "trained on RockYou---our target distribution---its coverage is an explicit \\emph{optimistic} "
          f"upper bound, not a held-out result. Even so, it reaches only {S['passgpt_acct_covmax']*100:.1f}\\% "
          f"account coverage, well behind Markov and PCFG, while attaining the highest \\emph{{type}} "
          f"coverage of any generator ({S['passgpt_type_covmax']*100:.1f}\\% versus "
          f"{S['markov_type_covmax']*100:.1f}\\% for Markov). The split is diagnostic: the "
          "length-restricted model generates many distinct medium-length strings (breadth) but "
          "under-weights the short, ultra-popular passwords that dominate Zipf-weighted account "
          "coverage, so an off-the-shelf LLM trawler---generously scored---does not displace a tuned "
          "Markov model on the metric that matters for mass compromise.")
    A("These curves are properties of the generator and the password distribution, identical no matter "
      "which hash verifies each candidate---the grain of truth in the orthogonality folklore.")

    A("\\subsection{The crossover budget $B^*(\\varepsilon)$}\\label{subsec:bstar}")
    A(fig("fig_bstar.png",
          "Absolute best-vs-worst-scheme attacker cost gap per account versus per-account guess budget, "
          "by login budget. The targeted regime ($\\le$100 guesses) is shaded; the "
          "$\\varepsilon = \\$0.01$ decision-relevance line and $B^*$ at 250~ms are marked.",
          "fig:bstar", width="0.86\\linewidth"))
    A(fig("fig_targeted_cost.png",
          "Per-account attacker cost on the RTX~4090 for all four schemes at 250~ms. In the targeted "
          "regime the absolute cost---not just the gap---is far below a cent for every scheme.",
          "fig:tgcost", width="0.82\\linewidth"))
    A(table_bstar())
    A(f"Fig.~\\ref{{fig:bstar}}, Fig.~\\ref{{fig:tgcost}} and Table~\\ref{{tab:bstar}} give the central "
      f"result. At a 250~ms login budget the absolute cost gap between the strongest and weakest "
      f"OWASP-compliant scheme stays under one cent per account until {I(S['bstar_250_001'])} "
      f"guesses (95\\% bootstrap CI {I(S['bstar_250_001_ci'][0])}--{I(S['bstar_250_001_ci'][1])}, "
      f"propagating throughput and rental-price uncertainty), and under ten cents until "
      f"{I(S['bstar_250_010'])}. PII-conditioned targeted attacks operate far below that: PassLLM cracks "
      f"{int(round(S['passllm_lo']*100))}--{int(round(S['passllm_hi']*100))}\\% of users within 100 guesses "
      + cite("passllm") + ", and TarGuess, when it also holds one of the victim's other passwords, over "
      f"{int(round(S['targuess3_hi']*100))}\\% of ordinary users " + cite("targuess") +
      ". In that regime every OWASP scheme costs the attacker essentially the same negligible amount "
      "(Fig.~\\ref{fig:tgcost})---so the hash choice does not change the rational attacker's go/no-go "
      "decision, and the defender's "
      "marginal latency budget buys more by lowering the effective per-account budget (rate-limiting, "
      "lockout, honeywords, MFA) than by hardening the hash. The crossover moves with the defender "
      f"budget: a heavier 500~ms hash pulls $B^*$ down to about {I(S['bstar_500_001'])} guesses, while a "
      f"light 50~ms hash pushes it out past {I(S['bstar_50_001'])}.")
    A("The same model recovers the trawling regime as the large-budget limit. Reaching 25\\% account "
      f"coverage against the whole file ($B(0.25)\\cdot N \\approx$ {T(S['cf_candidates_25']*1e6)} "
      f"evaluations) costs the attacker about {T(S['ch250']['hashchain'])} GPU-hours against PBKDF2, "
      f"{T(S['ch250']['bcrypt'])} against bcrypt, {T(S['ch250']['argon2id'])} against Argon2id, and "
      f"{T(S['ch250']['scrypt'])} against scrypt at 250~ms. Here the constant factor multiplies an "
      "astronomically large operand and the scheme choice decides feasibility---exactly the regime in "
      "which memory-hardness is the right lever. The ordering also confirms the calibration result: "
      "scrypt, not Argon2id, is the costliest to attack at this budget on this hardware.")
    A("The two regimes are deliberately judged on the quantity that binds each attacker "
      "(Table~\\ref{tab:taxonomy}), not on a yardstick switched for convenience. $B^*$ is the "
      "per-account crossover facing a targeting attacker who selects individual accounts; a file-wide "
      "trawler is instead bound by the aggregate job. The underlying per-guess cost is the same linear "
      f"$b/H$ in both; what differs is the operand. A per-account gap below a cent (which it remains even "
      f"at trawling's larger $b$: reaching 25\\% coverage needs $\\approx${I(S['g_markov_25'])} "
      "guesses per account, still under $B^*$) is immaterial to a targeting attacker, yet the same gap "
      "paid across all $N$ accounts is what turns a twelve-day PBKDF2 job into a year-and-a-half scrypt one. "
      "Collapsing both onto one aggregate number would hide precisely this operand difference, which is "
      "the object of study.")
    A("Two structural properties make $B^*$ turn on measurable inputs rather than on modelling choices. "
      "First, it is invariant \\emph{by construction} to the targeted success curve: because salting "
      "forces per-account work, a targeted attack of $b$ guesses and a shared trawling list of length "
      "$b$ incur the same $b/H$ per-account cost, so the rational attacker simply takes the "
      "higher-yielding regime at each budget, and $B^*$, defined by the per-account cost spread, has "
      "the closed form $B^*(\\varepsilon)=\\varepsilon/[(\\text{price}/3600)\\cdot(\\max_s 1/H_s-\\min_s "
      "1/H_s)]$, which depends only on measured throughput and price. This invariance is definitional, "
      "not an empirical surprise, and that is precisely its use: the crossover is a quantity a defender "
      "can read off hardware and rental prices without committing to any figure for attacker yield. It "
      "therefore isolates the hash-attributable cost and says nothing about coverage; the success CDF "
      "affects only the annotation of how much is already cracked at $B^*$ (the rational attacker "
      f"reaches {int(round(S['bstar_250_001_succ']*100))}\\% there at 250~ms), and limiting what that "
      "coverage is worth is the job of the controls around the hash, not of the hash. Second, a one-factor-at-a-time sweep "
      f"(Fig.~\\ref{{fig:tornado}}) moves $B^*$ between {I(S['bstar_sens_min'])} and "
      f"{I(S['bstar_sens_max'])} guesses per account, but almost all of that span is the defender's own "
      "login-latency choice, a design parameter that sets the regime rather than an uncertain input; the "
      "genuinely uncertain quantities, attacker rental price, $\\pm2\\sigma$ throughput measurement "
      "error, and the attacker GPU (measured RTX~4090 versus RTX~5090), move it far less. Even the most "
      "attacker-favourable corner sits more than an order of magnitude above the targeted operating "
      "point, so the qualitative conclusion does not depend on any single parameter choice.")
    A(fig("fig_sensitivity_tornado.png",
          "Tornado sensitivity of $B^*$ ($\\varepsilon = \\$0.01$, 250~ms baseline). Each bar sweeps one "
          "input across a defensible range; the targeted regime ($\\le$100 guesses) is shaded. $B^*$ "
          "stays orders of magnitude above the targeted operating point under every input, including "
          "measured RTX~4090 versus RTX~5090 throughput.", "fig:tornado", width="0.92\\linewidth"))

    A("\\subsection{Grounding $\\varepsilon$: the value of an account}\\label{subsec:roi}")
    A(fig("fig_roi.png",
          "Crossover budget $B^*(\\varepsilon)$ versus the decision threshold $\\varepsilon$ read as the "
          "per-account value at stake. The credential-value band (\\$1--\\$30, median $\\approx$\\,\\$6) is "
          "shaded; even there $B^*$ stays millions of guesses above the targeted operating point "
          "($b\\approx100$).", "fig:roi", width="0.82\\linewidth"))
    A("Why should the decision threshold be one cent? It need not be: "
      "$\\varepsilon$ is most naturally read as the per-account value $V$ the attacker is chasing, and the "
      f"conclusion survives reading it that way (Fig.~\\ref{{fig:roi}}). At 250~ms the per-account cost of "
      f"attacking an account at the targeted operating point (100 guesses) is about "
      f"{T(S['roi']['cost_strong_b100_usd'])} dollars on the strongest compliant scheme "
      f"({esc(S['roi']['strong_scheme'])}) and {T(S['roi']['cost_weak_b100_usd'])} dollars on the weakest "
      f"({esc(S['roi']['weak_scheme'])})---both about "
      f"{int(round(S['roi']['headroom_orders_strong_at_vmed']))} orders of magnitude below the "
      f"$\\approx$\\${int(S['roi']['v_med'])} median underground value of a cracked credential. "
      "Memory-hardness therefore cannot move the attacker's go/no-go decision in the targeted regime: the "
      "cost is negligible against the prize whichever hash is deployed. Equivalently, even if we set "
      f"$\\varepsilon$ to the entire street value of an account---\\${int(S['roi']['v_med'])}, or "
      f"\\${int(S['roi']['v_high'])} for a premium account---$B^*$ is {T(S['roi']['bstar_at_vmed'])} to "
      f"{T(S['roi']['bstar_at_vhigh'])} guesses, still four to five orders of magnitude above the "
      "$\\sim$100-guess operating point. The crossover is thus not an artefact of the one-cent convention; "
      "it sits far above the targeted regime across the entire economically meaningful range of "
      "$\\varepsilon$, which is the precise sense in which the hash choice is immaterial to a profit-seeking "
      "targeted attacker.")

    # ---- Discussion ----
    A("\\section{Discussion: A Threat-Model-Conditional Decision Procedure}\\label{sec:discussion}")
    A("The two regimes imply a concrete decision procedure rather than a single recommended hash "
      "(summarised in Table~\\ref{tab:decision}). A deployer should size the hash to the trawling "
      "threat, then spend whatever latency budget remains on the controls that actually bind in the "
      "targeted regime, in four steps:")
    A("\\begin{enumerate}")
    A("\\item Estimate the attacker's per-account guess budget $b$ for the binding threat. Mass trawling "
      "of a stolen file implies a large shared budget; PII-conditioned or credential-stuffing attacks "
      "on specific users imply a small one ($b$ on the order of 10--100).")
    A(f"\\item Compare $b$ to the crossover $B^*(\\varepsilon)$ for your login-latency budget "
      f"(Section~\\ref{{subsec:bstar}}; at 250~ms, $B^*\\approx{I(S['bstar_250_001'])}$ for "
      "$\\varepsilon = \\$0.01$/account). If $b \\ll B^*$, you are in the targeted regime and the choice "
      "among OWASP-compliant hashes does not change attacker cost meaningfully.")
    A("\\item In the trawling regime ($b \\gtrsim B^*$), make memory-hardness the primary lever and "
      "spend the latency budget on the largest memory parameter it allows; our calibration puts "
      "scrypt-$2^{17}$ and Argon2id-96~MiB at the top at 250~ms.")
    A("\\item In the targeted regime, hold the hash at any compliant setting and convert the remaining "
      "budget into a lower effective per-account budget: rate-limiting, lockout, step-up MFA, and "
      "honeywords " + cite("juels") + " for detection. These cap $b$ online and blunt the value of an offline "
      "crack, which is what moves the outcome.")
    A("\\end{enumerate}")
    A(f"A worked example makes the asymmetry concrete. Take a one-million-account file at a 250~ms login "
      f"budget and contrast the strongest and weakest OWASP-compliant schemes on our measured RTX~4090"
      f"---{S['we_strong_name']} (the slowest to attack) versus {S['we_weak_name']} (the fastest). In "
      f"the \\textsc{{targeted}} regime at 100 guesses per account, attacking every account costs the "
      f"adversary about \\${S['we_tg_strong_file']:,.0f} against {S['we_strong_name']} and "
      f"\\${S['we_tg_weak_file']:,.2f} against {S['we_weak_name']}---roughly {T(S['we_tg_strong_acct'])} "
      f"versus {T(S['we_tg_weak_acct'])} dollars per account, both far below a hundredth of a cent---"
      f"while the PII-conditioned attacker still cracks {int(round(S['passllm_lo']*100))}--"
      f"{int(round(S['targuess3_hi']*100))}\\% of users either way. Spending the entire latency budget "
      f"on the strongest hash raises the targeted attacker's bill for the whole file from "
      f"\\${S['we_tg_weak_file']:,.2f} to \\${S['we_tg_strong_file']:,.0f}: negligible to negligible. In "
      f"the \\textsc{{trawling}} regime the same two schemes diverge sharply. Reaching 25\\% account "
      f"coverage of the file costs about \\${S['we_tr_weak_usd']:,.0f} and {I(S['we_tr_weak_days'])} "
      f"GPU-days against {S['we_weak_name']}, but about \\${S['we_tr_strong_usd']:,.0f} and "
      f"{I(S['we_tr_strong_days'])} GPU-days against {S['we_strong_name']}---a {I(S['we_tr_ratio'])}"
      "$\\times$ cost gap that turns a twelve-day job into a year-and-a-half one. Identical hashes, "
      "identical budget; the hash choice is decisive in one regime and immaterial in the other, and "
      "which one you are in is set by $b$, not by the hash.")
    A(table_decision())
    A("Read literally, the $\\min$-over-regimes attacker is not only a reassurance but a falsifiable "
      "prediction: hash choice begins to matter exactly when an account's per-account budget exceeds "
      "$B^*(\\varepsilon)$. That is precisely the high-value-target case---an adversary willing to spend "
      "many thousands of guesses on a single executive, administrator, or cryptocurrency wallet crosses "
      "$B^*$ for that one account and re-enters the regime where memory-hardness bites. The clean model "
      "therefore tells the defender where the hash re-earns its keep at the individual level: a deployment "
      "that genuinely faces deep, well-funded attacks on a few accounts should treat each as a trawling "
      "problem of size one and harden accordingly, while still recognising that for the broad targeted "
      "population ($b\\approx10$--$100$) the lever remains the per-account budget, not the hash.")
    A("This implies a specific, conservative revision to the standards rather than a rejection of them. "
      "OWASP " + cite("owasp") + " and RFC~9106 " + cite("rfc9106") + " give a single memory-hard "
      "recommendation without naming the threat it addresses, and an IETF working-group draft raises "
      "the Argon2id floor to 2~GiB on the same footing " + cite("kitten") + ". A threat-model-conditional version would "
      "(i) state explicitly that the memory parameter targets the trawling regime; (ii) require, "
      "alongside the hash, an online-control budget (rate-limit and lockout thresholds, MFA triggers) "
      "sized to the targeted regime, because no compliant hash addresses it; (iii) note that above the "
      "compliance floor, additional memory-hardness yields steeply diminishing returns against targeted "
      "attacks and should not be traded against weaker online controls; and (iv) price the attacker at "
      "consumer-GPU rates---the cheapest attacker, and the one our measurements show is now faster per "
      "dollar than datacenter silicon---rather than at datacenter list prices. None of this weakens the "
      "trawling guidance; it scopes it.")
    A("This reconciles the `orthogonality' framing rather than overturning it. It is true that candidate "
      "compression shifts every scheme's cost curve by the same factor; that is the large-budget "
      "(trawling) limit, where the factor multiplies a huge operand and the ordering is decisive. The "
      "folklore errs only in treating that limit as universal. Below $B^*(\\varepsilon)$ the same factor "
      "multiplies a tiny operand and the absolute cost is negligible for all schemes, so the lever the "
      "defender controls unilaterally---hash hardness---moves nothing the attacker cares about. The "
      "hardware inversion sharpens the point: the cheapest attacker rents consumer GPUs, so defender "
      "cost models pinned to datacenter pricing understate attacker throughput per dollar and overstate "
      "what memory-hardness buys.")
    A("\\subsection{The capital-expenditure frontier: FPGAs and ASICs}")
    A("Our cost model prices the cheapest commodity attacker: one who rents consumer GPUs and pays only "
      "operating expenditure. A capitalised adversary has a second path we have so far set aside---custom "
      "silicon. Field-programmable gate arrays and application-specific integrated circuits have repeatedly "
      "undercut GPU economics for fixed, arithmetic-bound hashes " + cite("malvoni") + ", and against "
      "PBKDF2 or salted SHA-256 a pipelined ASIC removes essentially all per-guess overhead, so a deployer "
      "who relies on a fast hash is exposed to a capital-expenditure attacker the GPU model does not "
      "capture. The barrier to that path is falling: hashcat~8 runs bcrypt on seven FPGA boards " +
      cite("hashcat8") + ", and a 2026 framework reaches $1.6\\times10^{9}$ NT hashes per second on a "
      "\\$199 board " + cite("bf2") + ". This is less a gap in the two-regime conclusion than the other reason memory-hardness earns "
      "its place in the trawling regime. Memory-hard functions were designed precisely to break "
      "custom-silicon economics: by forcing a large, randomly addressed working set per guess, scrypt " +
      cite("scrypt", "rfc7914") + " and Argon2 " + cite("argon2", "rfc9106") + " make any cracking ASIC "
      "provision expensive high-bandwidth memory on die, which negates the area-and-power advantage that "
      "makes ASICs cheap, and recent theory bounds the cumulative-memory cost such hardware must pay " +
      cite("blockiholman", "ddmhf26", "imhfpebble", "trapdoormhf") + ". In the trawling regime, then, memory-hardness "
      "does double duty: it raises the GPU attacker's per-dollar cost and it denies the CAPEX attacker the "
      "custom-silicon shortcut. That second role survives our entire argument---it is exactly why `keep a "
      "memory-hard hash against trawling' holds even against a nation-state---while remaining orthogonal to "
      "the targeted regime, where the binding budget is so small that neither a GPU nor an ASIC changes the "
      "attacker's go/no-go decision. We treat the ASIC frontier qualitatively by design: we measure the "
      "commodity GPU attacker that bounds the typical deployment and argue the CAPEX case from the "
      "established design intent of memory-hardness rather than from custom-hardware measurements we did "
      "not run.")
    A("\\subsection{Detection and deception in the targeted regime}")
    A("Because no compliant hash addresses the targeted regime, the controls that do---online "
      "rate-limiting, lockout, and MFA---are usefully joined by a detection layer the storage standards "
      "under-emphasise. Honeywords " + cite("juels") + " seed each account with decoy passwords whose "
      "submission at the live login betrays an offline-cracked database; an attacker holding the stolen "
      "file cannot tell a decoy from the real password without interacting with the server, so cracking it "
      "no longer guarantees silent access. The idea has matured into deployable form: Amnesia " +
      cite("amnesia") + " detects breaches without any persistent server secret, and Bernoulli honeywords " +
      cite("bernoulli") + " give per-candidate false-positive/false-negative guarantees rather than "
      "heuristic decoys. The known limitation is that an attacker who already knows a user's passwords at "
      "other sites can sometimes distinguish the decoys " + cite("honeyattack", "honeyefficacy") + ", which "
      "is itself an argument for pairing honeywords with the reuse-aware online controls above. Adoption "
      "is a second limitation: a 2026 study of 487 leaked credential databases found none that stored "
      "honeywords " + cite("honeywild") + ", so the recommendation names an available control, not "
      "current practice. For the "
      "targeted regime the payoff is qualitative but decisive: detection and deception convert an "
      "otherwise-undetectable offline compromise into a detectable online event---moving the outcome in a "
      "way a heavier hash, by our measurements, cannot.")
    A("Finally, the closed form $B^*(\\varepsilon)=\\varepsilon/[(\\text{price}/3600)\\cdot(\\max_s "
      "1/H_s-\\min_s 1/H_s)]$ makes the trend explicit. If future attacker hardware multiplies every "
      "scheme's throughput $H_s$ by a common factor $k$, the inverse-throughput spread shrinks by $k$ "
      "and $B^*$ grows by $k$: faster hardware pushes the crossover outward and enlarges the targeted "
      "regime in which hash choice is immaterial. The conclusion is thus not an artefact of 2026 "
      "silicon but is reinforced as hardware improves, unless a future memory-hard design resists "
      "hardware scaling far better than today's---which the consumer-GPU economics above make doubtful. "
      "The model is also agnostic to the specific schemes: any additional candidate hash enters only "
      "through its measured $H_s(L)$, and a deployer can re-run the released pipeline with their own "
      "latency budget, price point, and target distribution to obtain a $B^*$ for their setting.")

    # ---- Limitations ----
    A("\\section{Limitations}\\label{sec:limitations}")
    A("\\emph{Targeted-regime data.} Our targeted success curves are secondary data anchored on "
      "published PassLLM and TarGuess results " + cite("passllm", "targuess") + "; we deliberately do "
      "not regenerate PII-paired guesses. The CDF used for success annotation is a two-parameter "
      "logistic in $\\log_{10}(b)$ whose saturation and slope are fixed modelling choices and whose "
      "level is pinned to the cited 100-guess success rates, so it is an illustrative bracket, not a "
      "measurement. This does not weaken the central result: $B^*(\\varepsilon)$ depends only on the "
      "cost gap and the measured throughput $H$ and is invariant to the CDF shape, as shown above.")
    A("\\emph{Attacker measurement.} Throughput is measured at single hashcat versions, so raw-hash "
      "numbers should not be bar-compared across versions. The RTX~5090 is measured first-party "
      "(hashcat~7.1.2, CUDA); its two heaviest PBKDF2 iso-points (1.2M and 2.0M iterations) are "
      "linearly extrapolated from the exact iteration-inverse law because hashcat's mode-10900 parser "
      "rejects 7-digit iteration counts. Defender latency is calibrated on one CPU and stated "
      "relatively, not as production-absolute. Rental prices move, but the per-dollar inversion needs only "
      "that datacenter cards stay more than about three times as expensive to rent as a consumer flagship "
      "(Section~\\ref{sec:results}). All throughput was measured with hashcat~7.1.2. Version 8.0.0 "
      "(October 2026) lets Argon2 use higher acceleration and accepts the long PBKDF2 iteration counts we "
      "had to extrapolate, and version 8.1.0 (November 2026) reports a new scrypt kernel that runs mode "
      f"8900 {S['hc81_lo']} to {S['hc81_hi']} times as fast on an RTX~4090 " + cite("hashcat8") +
      ". We did not re-measure. Because scrypt is the scheme that sets the crossover, applying that "
      "factor to our scrypt throughput would move $B^*$ at 250~ms and $\\varepsilon=\\$0.01$ from "
      f"{I(S['bstar_250_001'])} to between {I(S['bstar_hc81'][0])} and {I(S['bstar_hc81'][1])} guesses, "
      "further above the targeted operating point, and would narrow the trawling-regime gap between "
      "scrypt and PBKDF2 by the same factor. The absolute figures we report for scrypt are therefore "
      "upper bounds on its strength against an attacker with current software.")
    A("\\emph{Corpus.} The RockYou corpus is dated and English-skewed, so absolute coverage is "
      "corpus-specific even where the crossover conclusion is not. The PassGPT generator is the public "
      "10-character checkpoint trained on RockYou, so its coverage is scored as an explicit optimistic "
      "bound on our own target distribution rather than a held-out measurement; we use it only to show "
      "that even a generously-scored LLM trawler does not overturn the generator ordering. A "
      "multi-corpus replication of the trawling curves is a natural robustness extension.")
    A("\\emph{Capital-expenditure attacker.} Our attacker-cost frontier is priced on commodity GPUs; "
      "we argue the capital-expenditure (ASIC/FPGA) case qualitatively from the design intent of "
      "memory-hardness rather than from custom-silicon measurements. The closed-form crossover does "
      "not require them because it compares compliant schemes on identical hardware, but a "
      "quantitative ASIC cost model is a natural extension.")
    A("\\emph{Scope of the immateriality claim.} The claim concerns the accounts that fall to the "
      "first hundred or so side-information guesses; it does not say that an attacker who holds the file "
      "stops there. Offline, nothing caps $b$: rate-limiting and lockout bind only the online form of "
      "the attack " + cite("adminguide") + ", and a profit-seeking attacker keeps guessing an uncracked account for as long as the "
      "next guess is worth more than it costs. Read at the account's value, the crossover gives the "
      "depth at which the choice of hash changes the attacker's cost by as much as the account is "
      f"worth, about {T(S['roi']['bstar_at_vmed'])} guesses per account at the \\$"
      f"{S['roi']['v_med']:.0f} median (Section~\\ref{{subsec:roi}}). Beyond the early guesses the hash "
      "therefore still decides how deep the attacker can afford to go on every remaining account, "
      "which is the trawling logic applied one account at a time. The targeted result is narrower "
      "and, we think, more useful: no compliant hash protects the users whose passwords fall early, "
      "and for them the controls that help after a breach are those that make a cracked password "
      "insufficient or its use detectable (MFA, honeywords, forced resets), and a second factor can "
      "also be built to slow the offline search itself " + cite("tfaoffline") + ", while rate-limiting "
      "and lockout address the same guesses made online. The account value is itself an advertised "
      "per-item price from one market; stolen credentials are also sold through subscription channels "
      "that price access to a stream of logs, not a single account " + cite("telegram") + ", which "
      "lowers the marginal price of a credential and is one reason we report $B^*$ across the whole "
      "one-to-thirty-dollar range.")
    A("\\emph{Cost-model scope.} The attacker cost we model is hash-verification time ($b/H$); it "
      "excludes the cost of generating candidates. For mass trawling that cost is amortised over the "
      "whole file and negligible per account, but for PII-conditioned LLM guessing the per-account "
      "inference can dominate the tiny hashing cost. This sharpens rather than softens the conclusion: "
      "generation cost, like the hash, is paid identically whichever compliant scheme is deployed, so it "
      "too is invariant to the defender's hash choice; it means only that the targeted attacker's "
      "\\emph{total} cost need not be negligible, whereas its \\emph{hash-dependent} component, the part "
      "the defender controls, is.")

    # ---- Ethics ----
    A("\\section{Ethics and Artifact}\\label{sec:ethics}")
    A("We use no PII-paired breach data; targeted guess distributions come from published aggregate "
      "CDFs, not regenerated guesses. RockYou (public since 2009) is used only as a benchmark "
      "distribution under disjoint train/test and is not redistributed. No live systems were attacked; "
      "all measurements are local benchmarks. The hardware-inversion finding is already public, so "
      "disclosure is moot, and the defensive guidance is constructive. The study involves no human participants, no "
      "personal data, and no interaction with third-party systems. All scripts, parameter grids, and raw result CSVs are released so the "
      "work can be reproduced or re-run on other hardware, at "
      "\\url{https://github.com/ans-sq/memory-hardness-limits} and archived at "
      "\\url{https://doi.org/10.5281/zenodo.21855911}.")

    # ---- Conclusion ----
    A("\\section{Conclusion}\\label{sec:conclusion}")
    A("Memory-hard password hashing is the right defence against mass trawling and the wrong place to "
      "spend the marginal latency budget against low-budget targeted guessing. We made that boundary "
      "quantitative with a crossover budget $B^*(\\varepsilon)$ measured on 2026 attack hardware, and "
      "we documented a hardware inversion in which commodity consumer GPUs out-economise datacenter "
      "accelerators on the very hashes deployers run, and out-hash them outright on fast hashes. At a "
      "250~ms login "
      f"budget hash choice does not move attacker cost by a cent per account until about "
      f"{I(S['bstar_250_001'])} guesses, far above where PII-conditioned language models already "
      "succeed. The practical guidance is conditional: keep Argon2id or a well-tuned scrypt against "
      "trawling, and against the targeted regime spend the next increment of defender effort on "
      "rate-limiting, lockout, honeywords, and MFA rather than on a heavier hash. Memory-hardness keeps a "
      "second, quieter job in the trawling regime---denying the capital-expenditure path to custom "
      "cracking silicon---so the recommendation is to retain it, not to weaken it; and because the "
      "crossover holds even when the decision threshold is set to the full underground value of an account, "
      "the conclusion is economic, not a quirk of a one-cent convention. Because "
      "$B^*(\\varepsilon)$ scales up with attacker throughput, the targeted regime in which this holds "
      "widens as hardware improves. Our targeted curves remain literature-anchored brackets; the "
      "natural next step is a first-party targeted-guessing measurement under an ethics protocol that "
      "avoids handling PII-paired breach data, alongside extending the inversion benchmark as "
      "Blackwell-class consumer and datacenter parts mature.")

    return "\n\n".join(L)


# --------------------------------------------------------------------------- #
#  Tables                                                                     #
# --------------------------------------------------------------------------- #
def table_taxonomy():
    rows = [
        ("Offline trawling (dict/Markov/PCFG/GAN/LLM)", "mass, shared stream", "none",
         "$10^6$--$10^{10}$ (shared)", "attacker throughput $H$"),
        ("Online spraying / credential stuffing", "mass", "leaked pairs",
         "small, rate-capped", "rate-limit / lockout"),
        ("Targeted PII (TarGuess, PassLLM)", "per-account", "personal info",
         "10--100", "per-account budget (online caps)"),
        ("Credential tweaking (Pass2Path)", "per-account", "sister password",
         "100--1000", "per-account budget"),
    ]
    body = " \\\\\n".join(" & ".join(brk(x) for x in c) for c in rows)
    return ("\\begin{table*}[t]\\centering\\footnotesize\n"
            "\\setlength{\\tabcolsep}{4pt}\n"
            "\\caption{A taxonomy of password-guessing attacks. The per-account budget $b$ unifies the "
            "axes; $B^*(\\varepsilon)$ is the $b$ at which, holding the defender's latency fixed, hash "
            "choice flips from immaterial to decisive.}\\label{tab:taxonomy}\n"
            "\\begin{tabularx}{\\textwidth}{@{}>{\\raggedright\\arraybackslash}p{2.9cm}"
            ">{\\raggedright\\arraybackslash}X>{\\raggedright\\arraybackslash}X"
            ">{\\raggedright\\arraybackslash}p{2.1cm}>{\\raggedright\\arraybackslash}X@{}}\n"
            "\\toprule\nAttack class & Breadth & Side info & Typical $b$ & Binding constraint \\\\\n"
            "\\midrule\n" + body + " \\\\\n\\bottomrule\n\\end{tabularx}\n\\end{table*}\n")


def table_calibration():
    iso = S["iso"]["250"]
    rows = []
    for s in ORDER:
        ws = iso[s]["workset_bytes"]
        ws_s = (f"{ws/2**20:.0f}~MiB" if ws >= 2**20 else
                f"{ws/1024:.0f}~KiB" if ws >= 1024 else f"{ws}~B")
        rows.append((DNAME[s], lab(iso[s]["label"]), f"{iso[s]['median_ms']:.0f}", ws_s,
                     I(S["H_iso250"][s])))
    body = " \\\\\n".join(" & ".join(c) for c in rows)
    return ("\\begin{table}[t]\\centering\\footnotesize\n"
            "\\setlength{\\tabcolsep}{3pt}\n"
            "\\caption{Iso-latency operating point at 250~ms and measured attacker throughput.}"
            "\\label{tab:calib}\n"
            "\\begin{tabular}{@{}llrrr@{}}\n\\toprule\n"
            "Scheme & Params @250~ms & Median (ms) & Working set & $H$ (H/s, 4090) \\\\\n"
            "\\midrule\n" + body + " \\\\\n\\bottomrule\n\\end{tabular}\n\\end{table}\n")


def table_bstar():
    rows = []
    for Lms in [50, 100, 250, 500]:
        r = S["bstar"][(S["bstar"].latency_ms == Lms) & (np.isclose(S["bstar"].eps_usd, 0.01))]
        r2 = S["bstar"][(S["bstar"].latency_ms == Lms) & (np.isclose(S["bstar"].eps_usd, 0.10))]
        b001 = r.iloc[0]["bstar_budget"] if len(r) else None
        b010 = r2.iloc[0]["bstar_budget"] if len(r2) else None
        # truncate like load_stats' bst() so table and prose agree to the guess
        rows.append((f"{Lms}~ms", I(int(b001)) if b001 == b001 else "--",
                     I(int(b010)) if b010 == b010 else "--"))
    body = " \\\\\n".join(" & ".join(c) for c in rows)
    return ("\\begin{table}[t]\\centering\\small\n"
            "\\caption{Crossover budget: per-account guesses below which hash choice changes attacker "
            "cost by less than $\\varepsilon$.}\\label{tab:bstar}\n"
            "\\begin{tabular}{@{}lrr@{}}\n\\toprule\n"
            "Login budget & $B^*$ at $\\varepsilon=\\$0.01$ & $B^*$ at $\\varepsilon=\\$0.10$ \\\\\n"
            "\\midrule\n" + body + " \\\\\n\\bottomrule\n\\end{tabular}\n\\end{table}\n")


def table_decision():
    rows = [
        ("Mass trawling of stolen file", "aggregate throughput; large shared budget",
         "maximise memory-hardness within latency budget", "decisive"),
        ("Low-budget targeted (PII/LLM, stuffing)", "tiny per-account budget; high yield",
         "cap $b$: rate-limit, lockout, MFA, honeywords", "immaterial below $B^*$"),
        ("High-value account subset", "depth-first, possibly online",
         "step-up MFA, monitoring, honeywords", "immaterial below $B^*$"),
        ("Mixed (typical deployment)", "both regimes present",
         "compliant memory-hard hash AND explicit online controls", "decisive for trawling only"),
    ]
    body = " \\\\\n".join(" & ".join(brk(x) for x in c) for c in rows)
    return ("\\begin{table*}[t]\\centering\\footnotesize\n"
            "\\setlength{\\tabcolsep}{4pt}\n"
            "\\caption{Threat-model-conditional decision table: the binding threat selects the lever; "
            "the hash matters only where the attacker's per-account budget exceeds $B^*(\\varepsilon)$.}"
            "\\label{tab:decision}\n"
            "\\begin{tabularx}{\\textwidth}{@{}>{\\raggedright\\arraybackslash}p{3.0cm}"
            ">{\\raggedright\\arraybackslash}X>{\\raggedright\\arraybackslash}X"
            ">{\\raggedright\\arraybackslash}p{2.3cm}@{}}\n"
            "\\toprule\nBinding threat & Attacker constraint & Primary lever & Hash choice \\\\\n"
            "\\midrule\n" + body + " \\\\\n\\bottomrule\n\\end{tabularx}\n\\end{table*}\n")


# --------------------------------------------------------------------------- #
def dedash(s):
    """House style: hyphens join words only; em-dashes are not used for grammar.

    Render every grammatical em-dash (``---``) as a comma. Word-joining hyphens
    (``memory-hard``) and numeric en-dash ranges (``10--100``) are left intact,
    since the regex targets the three-hyphen em-dash exclusively.
    """
    s = re.sub(r"\s*---\s*", ", ", s)
    # tidy artefacts from the substitution
    s = re.sub(r"\s+,", ",", s)        # no space before a comma
    s = re.sub(r",\s*,", ",", s)       # collapse doubled commas
    s = re.sub(r",\s*([)\]])", r"\1", s)  # ", )" -> ")"
    s = re.sub(r"([(\[])\s*,\s*", r"\1", s)  # "( ," -> "("
    return s


def main():
    # IEEE Access template: ieeeaccess.cls wraps IEEEtran and loads hyperref
    # itself, so hyperref must not be loaded again here.
    preamble = (
        "\\documentclass{ieeeaccess}\n"
        "\\usepackage[T1]{fontenc}\n"
        "\\usepackage{amsmath,amssymb}\n"
        "\\usepackage{graphicx}\n"
        "\\usepackage{booktabs}\n"
        "\\usepackage{tabularx}\n"
        "\\usepackage{array}\n"
        "\\usepackage{url}\n"
        "\\usepackage{cite}\n"
        "\\usepackage{microtype}\n"
        # two paths: ../figures/ for the local tree, figures/ for the
        # self-contained Overleaf zip (which copies the PNGs alongside main.tex)
        "\\graphicspath{{../figures/}{figures/}}\n"
        "\\emergencystretch=3em\n"
        "% long hyphenated URLs in the references must break at hyphens too\n"
        "\\makeatletter\\g@addto@macro\\UrlBreaks{\\do\\-}\\makeatother\n"
        "% ieeeaccess.cls: IEEEbiographynophoto uses a switch and a counter that the class\n"
        "% never declares; declare them so biographies without photographs compile\n"
        "\\makeatletter\\newif\\if@biographyTOCentrynotmade\\@biographyTOCentrynotmadetrue\n"
        "\\@ifundefined{c@biography}{\\newcounter{biography}}{}\\makeatother\n")
    title = TITLE.replace("&", "\\&")
    authors = (
        "Ans Sohail", "Faizan Aslam", "Abdul Muqueet")
    emails = (
        "L1F22BSCS0005@ucp.edu.pk",
        "L1F22BSCS0547@ucp.edu.pk",
        "L1F22BSCS0012@ucp.edu.pk")
    author_block = ("\\author{" + ", ".join(
        "\\uppercase{" + n + "}\\authorrefmark{1}" for n in authors[:-1])
        + ", and \\uppercase{" + authors[-1] + "}\\authorrefmark{1}}\n")
    address = ("\\address[1]{Faculty of Information Technology, "
               "University of Central Punjab, Lahore 54000, Pakistan (e-mail: "
               + "; ".join(emails) + ")}\n")
    running_head = "Sohail \\headeretal: The Limits of Memory-Hardness"
    front = (
        "\\begin{document}\n"
        "\\newlength{\\xfigwd}\n"
        "\\setlength{\\xfigwd}{\\columnwidth}\n"
        "\\history{Date of publication xxxx 00, 0000, date of current version xxxx 00, 0000.}\n"
        "\\doi{10.1109/ACCESS.2026.DOI}\n"
        f"\\title{{{title}}}\n"
        + author_block + address +
        f"\\markboth{{{running_head}}}{{{running_head}}}\n"
        "\\corresp{Corresponding author: Ans Sohail (e-mail: "
        + emails[0] + ").}\n"
        f"\\begin{{abstract}}\n{abstract_text()}\n\\end{{abstract}}\n"
        "\\begin{keywords}\n"
        "Argon2id, bcrypt, cost model, GPU cracking, honeywords, "
        "large language models, memory-hard functions, password hashing, scrypt, "
        "targeted guessing, threat model\n\\end{keywords}\n"
        "\\titlepgskip=-15pt\n"
        "\\maketitle\n")
    ack = ("\\section*{Acknowledgment}\n"
           + AI_DISCLOSURE.format(sec="Section~\\ref{sec:ethics}") + "\n")
    # biographies are required for every author; photographs are optional
    bios = "\n".join("\\begin{IEEEbiographynophoto}{" + n + "}\n" + t
                     + "\n\\end{IEEEbiographynophoto}\n" for n, t in BIOS)
    doc = (preamble + front + "\n" + body() + "\n\n" + ack + "\n" + bibliography()
           + "\n" + bios + "\n\\EOD\n\\end{document}\n")
    doc = dedash(doc)
    out = os.path.join(HERE, "main.tex")
    with open(out, "w") as f:
        f.write(doc)
    print("wrote", out, f"({len(doc.split())} words approx)")


if __name__ == "__main__":
    main()
