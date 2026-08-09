"""
generators.py -- learned candidate generators (proxies for AI-class guessers).

Three families, all *generalizing* (they emit passwords never seen in training),
so each is a fair attacker against a disjoint held-out target:

    * MangledDictionary : leaked-word list + a standard rule set (capitalisation,
                          digit/symbol affixes, leetspeak) -- the classic
                          wordlist attack.
    * MarkovGenerator   : order-k character model, Monte-Carlo enumeration in
                          descending model probability (OMEN family, refs [15,16]).
    * PCFGGenerator     : Weir-style probabilistic context-free grammar over
                          letter/digit/symbol structure (refs [9,17]).

The review places these on one "learned-distribution" axis together with
PassGAN/PassLLM; the orthogonality result we test does not depend on which
learned model is used, only that it compresses the candidate set.

Each generator exposes .guesses(budget) -> iterator of distinct candidate
strings, emitted in (approximately) most-probable-first order.
"""

import heapq
import random
import re
from collections import Counter, defaultdict

START = "\x02"
END = "\x03"


# --------------------------------------------------------------------------- #
#  1. Rule-mangled dictionary                                                 #
# --------------------------------------------------------------------------- #

DIGIT_SUFFIXES = ["1", "2", "12", "123", "1234", "0", "01", "11", "21", "69",
                  "07", "08", "09", "10", "13", "99", "00", "2010", "2011",
                  "2012", "2013", "2020", "2021", "2022", "2023"]
SYMBOL_SUFFIXES = ["!", "@", "#", "$", ".", "!!", "*", "?"]
LEET = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0", "s": "$"})


def _mangles(word):
    """Yield rule transforms of a base word, roughly by decreasing likelihood."""
    yield word
    if word:
        yield word.capitalize()
        yield word.upper()
    for s in DIGIT_SUFFIXES:
        yield word + s
    yield word.capitalize() + "1"
    yield word.capitalize() + "123"
    for s in SYMBOL_SUFFIXES:
        yield word + s
    yield word + "1!"
    yield word.translate(LEET)
    yield word.capitalize() + "!"
    yield "1" + word
    yield word + word


class MangledDictionary:
    def __init__(self, words):
        # words: list of base words in descending popularity.
        self.words = words

    def guesses(self, budget):
        seen = set()
        emitted = 0
        for w in self.words:
            for cand in _mangles(w):
                if cand in seen:
                    continue
                seen.add(cand)
                yield cand
                emitted += 1
                if emitted >= budget:
                    return


# --------------------------------------------------------------------------- #
#  2. Order-k Markov model (Monte-Carlo, descending-probability enumeration)   #
# --------------------------------------------------------------------------- #

class MarkovGenerator:
    def __init__(self, order=3, max_len=20):
        self.order = order
        self.max_len = max_len
        self.trans = defaultdict(Counter)     # context -> Counter(next char)

    def train(self, passwords):
        k = self.order
        for pw in passwords:
            s = START * k + pw + END
            for i in range(k, len(s)):
                self.trans[s[i - k:i]][s[i]] += 1
        # Pre-bake per-context (choices, weights) for fast sampling.
        self._ctx = {}
        for ctx, ctr in self.trans.items():
            chars = list(ctr.keys())
            weights = list(ctr.values())
            self._ctx[ctx] = (chars, weights)
        return self

    def _sample(self, rng):
        k = self.order
        ctx = START * k
        out = []
        for _ in range(self.max_len):
            cw = self._ctx.get(ctx)
            if cw is None:
                break
            c = rng.choices(cw[0], weights=cw[1], k=1)[0]
            if c == END:
                break
            out.append(c)
            ctx = (ctx + c)[-k:]
        return "".join(out)

    def guesses(self, budget, oversample=2.0, seed=12345):
        """Sample, rank by empirical frequency (== model probability), dedup."""
        rng = random.Random(seed)
        n_samples = int(budget * oversample)
        counts = Counter()
        for _ in range(n_samples):
            s = self._sample(rng)
            if s:
                counts[s] += 1
        for cand, _ in counts.most_common(budget):
            yield cand


# --------------------------------------------------------------------------- #
#  3. PCFG (Weir-style), probability-ordered enumeration via k-way merge       #
# --------------------------------------------------------------------------- #

_SEG_RE = re.compile(r"[a-zA-Z]+|[0-9]+|[^a-zA-Z0-9]+")

def _classify(seg):
    c = seg[0]
    if c.isalpha():
        return "L"
    if c.isdigit():
        return "D"
    return "S"


def _structure(pw):
    segs = _SEG_RE.findall(pw)
    return tuple((_classify(s), len(s)) for s in segs), segs


class PCFGGenerator:
    def __init__(self, top_terminals=40):
        self.top_terminals = top_terminals
        self.struct_counts = Counter()
        self.term_counts = defaultdict(Counter)    # (class,len) -> Counter(string)
        self.total = 0

    def train(self, passwords):
        for pw in passwords:
            struct, segs = _structure(pw)
            if not struct:
                continue
            self.struct_counts[struct] += 1
            self.total += 1
            for (cls, ln), s in zip(struct, segs):
                self.term_counts[(cls, ln)][s] += 1
        # Pre-rank terminals per slot (descending probability).
        self.term_ranked = {}
        for slot, ctr in self.term_counts.items():
            tot = sum(ctr.values())
            ranked = [(s, c / tot) for s, c in ctr.most_common(self.top_terminals)]
            self.term_ranked[slot] = ranked
        return self

    def guesses(self, budget):
        # Global max-heap (via negated log-prob) over (structure, terminal-index
        # vector).  Each structure seeds with its most-probable terminal in every
        # slot; popping a node pushes its one-step-worse neighbours (Weir's next).
        import math
        seen = set()
        heap = []   # (neg_logprob, struct_id, idx_tuple)
        structs = []
        struct_tot = self.total or 1
        for sid, (struct, cnt) in enumerate(self.struct_counts.most_common()):
            slots = [self.term_ranked.get(slot) for slot in struct]
            if any(not s for s in slots):
                continue
            structs.append((struct, slots, cnt / struct_tot))
            base_lp = math.log(cnt / struct_tot) + sum(math.log(s[0][1]) for s in slots)
            idx0 = tuple([0] * len(slots))
            heapq.heappush(heap, (-base_lp, sid, idx0))

        emitted = 0
        pushed = {(sid, tuple([0] * len(structs[sid][1]))) for sid in range(len(structs))}
        while heap and emitted < budget:
            neg_lp, sid, idx = heapq.heappop(heap)
            struct, slots, sp = structs[sid]
            cand = "".join(slots[j][idx[j]][0] for j in range(len(slots)))
            if cand not in seen:
                seen.add(cand)
                yield cand
                emitted += 1
            # Push neighbours: advance each slot index by one if in range.
            for j in range(len(slots)):
                if idx[j] + 1 < len(slots[j]):
                    nidx = list(idx); nidx[j] += 1; nidx = tuple(nidx)
                    key = (sid, nidx)
                    if key not in pushed:
                        pushed.add(key)
                        import math as _m
                        lp = (_m.log(sp) +
                              sum(_m.log(slots[t][nidx[t]][1]) for t in range(len(slots))))
                        heapq.heappush(heap, (-lp, sid, nidx))


if __name__ == "__main__":
    # Tiny smoke test on a toy corpus (sub-second, negligible CPU).
    toy = ["password", "password1", "iloveyou", "123456", "qwerty", "monkey",
           "dragon", "letmein", "football", "princess", "sunshine", "summer2020",
           "hello123", "abc123", "Password1", "michael", "shadow", "master"]
    md = MangledDictionary([w for w in toy if w.isalpha()][:10])
    print("dict:", list(md.guesses(8)))
    mk = MarkovGenerator(order=2, max_len=12).train(toy)
    print("markov:", list(mk.guesses(8)))
    pc = PCFGGenerator(top_terminals=5).train(toy)
    print("pcfg:", list(pc.guesses(8)))
