#!/usr/bin/env bash
# Assemble overleaf_ieee_access.zip: a self-contained project for Overleaf
# (New Project > Upload Project). Run ./build.sh first so main.tex is current.
# Contents: main.tex, the two class files, the class's logo images, and the
# figures main.tex includes (copied into figures/, which \graphicspath covers).
set -euo pipefail
cd "$(dirname "$0")"
T=$(mktemp -d)
mkdir -p "$T/images" "$T/figures"
cp main.tex ieeeaccess.cls IEEEtran.cls "$T/"
cp images/*.png "$T/images/"
for f in $(grep -o 'includegraphics[^{]*{[^}]*}' main.tex | sed 's/.*{\(.*\)}/\1/' | sort -u); do
  cp "../figures/$f" "$T/figures/"
done
rm -f overleaf_ieee_access.zip
(cd "$T" && zip -q -r - .) > overleaf_ieee_access.zip
rm -rf "$T"
unzip -l overleaf_ieee_access.zip | tail -1
