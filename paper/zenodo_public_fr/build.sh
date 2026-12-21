#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
python3 generate_figures.py
for svg in figures/*.svg; do
  rsvg-convert -f pdf -o "${svg%.svg}.pdf" "$svg"
done
pdflatex -interaction=nonstopmode -halt-on-error cryptoshield_tout_public_fr.tex
pdflatex -interaction=nonstopmode -halt-on-error cryptoshield_tout_public_fr.tex
rm -f cryptoshield_tout_public_fr.aux cryptoshield_tout_public_fr.log \
      cryptoshield_tout_public_fr.out cryptoshield_tout_public_fr.toc
echo "Built cryptoshield_tout_public_fr.pdf"
