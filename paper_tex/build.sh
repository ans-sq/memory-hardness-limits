#!/usr/bin/env bash
# Regenerate and compile the IEEE Access LaTeX manuscript (ieeeaccess.cls).
#   1. build_latex.py reads the SAME result CSVs / REFS as the .docx build
#      (../experiments/build_manuscript.py) and writes main.tex, so the numbers
#      and references cannot drift from the Word version.
#   2. two pdflatex passes resolve \cite and \ref (manual thebibliography -> no
#      bibtex needed).
set -e
cd "$(dirname "$0")"
python3 build_latex.py
pdflatex -interaction=nonstopmode main.tex >/dev/null
pdflatex -interaction=nonstopmode main.tex >/dev/null
# keep main.aux: a later manual single-pass pdflatex then still resolves \cite
# (deleting it is what turned every citation into [?] once)
rm -f main.log main.out main.spl
echo "built main.pdf ($(pdfinfo main.pdf 2>/dev/null | awk '/Pages/{print $2}') pages)"
