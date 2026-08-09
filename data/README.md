# Data

The trawling and compression experiments use the **RockYou** password corpus. It is
**not redistributed in this repository** (consistent with the paper's ethics statement);
it is used only as a public benchmark distribution under a disjoint train/test split.

## Obtaining RockYou

RockYou has been public since the 2009 breach and ships with common security
distributions (e.g. it is included in Kali Linux under
`/usr/share/wordlists/rockyou.txt.gz`) and is widely mirrored. Obtain `rockyou.txt`
from any such source and place it at the repository root as:

```
corpus/rockyou.txt
```

The build and figure scripts do **not** need the corpus; only the experiment scripts
that regenerate the trawling curves do (`experiments/exp_g1_compression.py`,
`experiments/exp_g2_passgpt.py`).

## Train/test split

Throughout the paper the corpus is partitioned into a **disjoint 70% train / 30% test**
split. The split is deterministic given the seed used in the experiment scripts; see the
`--seed` handling in `experiments/exp_g1_compression.py` (and `common.py`) so that the
held-out 30% target set is reproduced exactly.

## What is already released

All first-party measurements derived from the corpus are provided as processed results
in `../results/` (coverage-vs-guesses curves, compression summaries, confidence
intervals), so the paper's numbers and figures can be reproduced **without** the corpus.
