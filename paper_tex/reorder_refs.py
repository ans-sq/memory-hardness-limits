"""Reorder REFS in build_manuscript.py to the order of first citation in the generated main.tex."""
import re, sys
import os
HERE = os.path.dirname(os.path.abspath(__file__))
BM = os.path.join(HERE, "..", "experiments", "build_manuscript.py")
TEX = os.path.join(HERE, "main.tex")
tex = open(TEX, encoding="utf-8").read()
body = tex[:tex.index("\\begin{thebibliography}")]
order = []
for m in re.finditer(r"\\cite\{([^}]*)\}", body):
    for k in m.group(1).split(","):
        k = k.strip()
        if k not in order:
            order.append(k)
s = open(BM, encoding="utf-8").read()
a = s.index("REFS = [\n") + len("REFS = [\n")
b = s.index("]\nCIT = {")
lines = s[a:b].splitlines(keepends=True)
entries = {}
for ln in lines:
    m = re.match(r'\s*\("([a-z0-9]+)",', ln)
    assert m, ln[:60]
    entries[m.group(1)] = ln
missing = [k for k in order if k not in entries]
uncited = [k for k in entries if k not in order]
print("cited:", len(order), "entries:", len(entries), "missing:", missing, "uncited:", uncited)
assert not missing
if "--write" in sys.argv:
    new = "".join(entries[k] for k in order) + "".join(entries[k] for k in uncited)
    open(BM, "w", encoding="utf-8").write(s[:a] + new + s[b:])
    print("rewritten")
