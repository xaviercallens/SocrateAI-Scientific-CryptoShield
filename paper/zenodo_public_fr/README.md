# Guide tout public — Manuscrit LaTeX & PDF (prêt pour dépôt Zenodo)

Ce dossier contient la version grand public en français expliquant le chiffrement, les risques sur les courbes elliptiques (`ECC P-256`), les avancées de l'IA et des mathématiques, l'approche post-quantique (`ML-KEM`), notre expérience Linux `2 → 22` bits et la solution open source **SocrateAI CryptoShield & RunuX**.

> **Statut :** **Publié sur Zenodo** — DOI : [`10.5281/zenodo.25485490`](https://doi.org/10.5281/zenodo.25485490) · Page : <https://zenodo.org/record/25485490> (`CC-BY-4.0`, prépublication ouverte non évaluée par les pairs).

## Contenu
- `cryptoshield_tout_public_fr.tex` — source LaTeX complète (compilable avec `pdflatex`).
- `cryptoshield_tout_public_fr.pdf` — PDF compilé, prêt à être téléversé sur Zenodo.
- `zenodo_metadata.json` — métadonnées prêtes pour le formulaire Zenodo (`CC-BY-4.0`, langue `fra`).
- `generate_figures.py` — générateur pur Python stdlib des 3 figures vectorielles à fond blanc (`figures/*.svg`).
- `build.sh` — script de compilation reproductible (`SVG → PDF` + 2 passes `pdflatex` + nettoyage des auxiliaires).

## Reconstruire le PDF
```bash
bash paper/zenodo_public_fr/build.sh
```

## Déposer sur Zenodo (3 étapes)
1. Connectez-vous sur <https://zenodo.org/deposit/new>.
2. Téléversez `cryptoshield_tout_public_fr.pdf` (et optionnellement `cryptoshield_tout_public_fr.tex` + `figures/`).
3. Recopiez le titre, la description, les mots-clés, la licence (`CC-BY-4.0`) et le lien GitHub depuis `zenodo_metadata.json`, puis cliquez sur **Publish** pour obtenir le DOI permanent.
