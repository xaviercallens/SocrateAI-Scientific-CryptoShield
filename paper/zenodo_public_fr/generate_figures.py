#!/usr/bin/env python3
"""Generate 3 high-contrast, light-background print-ready SVG figures (French, tout public)
for the Zenodo LaTeX monograph `cryptoshield_tout_public_fr.tex`.

Strictly pure Python 3.11+ stdlib. Reads real measured numbers from `reports/`.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
FIG_DIR = HERE / "figures"


def _map(val: float, a: float, b: float, o0: float, o1: float) -> float:
    return o0 + (val - a) / (b - a) * (o1 - o0) if b > a else (o0 + o1) / 2.0


def build_fig1_padlocks() -> str:
    """Visual analogy: Symmetric vs Classical ECC/RSA vs Triple Hybrid Post-Quantum SXPQ."""
    w, h = 760, 260
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}"
     style="background:#ffffff;font-family:DejaVu Sans,Liberation Sans,sans-serif;">
  <rect x="1" y="1" width="{w-2}" height="{h-2}" rx="8" fill="#ffffff" stroke="#e2e8f0"/>
  <text x="{w/2}" y="28" text-anchor="middle" font-size="14" font-weight="bold" fill="#0f172a">
    Trois familles de cadenas numériques : du secret partagé au triple verrou post-quantique
  </text>

  <!-- Card 1: Symmetric -->
  <rect x="20" y="48" width="225" height="190" rx="10" fill="#f8fafc" stroke="#0ea5e9" stroke-width="1.8"/>
  <text x="132" y="72" text-anchor="middle" font-size="12" font-weight="bold" fill="#0369a1">1. Clé secrète (Symétrique)</text>
  <rect x="108" y="102" width="48" height="38" rx="6" fill="#0284c7"/>
  <path d="M118,102 V91 A14,14 0 0 1 146,91 V102" fill="none" stroke="#0284c7" stroke-width="5"/>
  <circle cx="132" cy="118" r="4.5" fill="#ffffff"/>
  <rect x="130" y="121" width="4" height="9" fill="#ffffff"/>
  <text x="132" y="164" text-anchor="middle" font-size="10.5" fill="#1e293b">Ex. : AES-256, PPK-256</text>
  <text x="132" y="182" text-anchor="middle" font-size="10" fill="#475569">Même clé pour fermer et ouvrir.</text>
  <text x="132" y="198" text-anchor="middle" font-size="10" fill="#475569">Grover coupe l'exposant en 2.</text>
  <rect x="44" y="210" width="176" height="20" rx="4" fill="#dcfce7" stroke="#16a34a" stroke-width="0.9"/>
  <text x="132" y="224" text-anchor="middle" font-size="9.5" font-weight="bold" fill="#15803d">256 bits → 128 q-bits (sûr)</text>

  <!-- Card 2: Classical ECC / RSA -->
  <rect x="267" y="48" width="225" height="190" rx="10" fill="#fff7ed" stroke="#dc2626" stroke-width="1.8"/>
  <text x="380" y="72" text-anchor="middle" font-size="12" font-weight="bold" fill="#991b1b">2. Classique (ECC / RSA)</text>
  <rect x="356" y="102" width="48" height="38" rx="6" fill="#dc2626"/>
  <path d="M366,102 V91 A14,14 0 0 1 394,91 V97" fill="none" stroke="#dc2626" stroke-width="5"/>
  <circle cx="380" cy="118" r="4.5" fill="#ffffff"/>
  <rect x="378" y="121" width="4" height="9" fill="#ffffff"/>
  <text x="380" y="164" text-anchor="middle" font-size="10.5" fill="#1e293b">Ex. : P-256, RSA-2048</text>
  <text x="380" y="182" text-anchor="middle" font-size="10" fill="#475569">Raccourci périodique de Shor</text>
  <text x="380" y="198" text-anchor="middle" font-size="10" fill="#475569">(horloge / courbe elliptique).</text>
  <rect x="281" y="210" width="198" height="20" rx="4" fill="#fee2e2" stroke="#dc2626" stroke-width="0.9"/>
  <text x="380" y="224" text-anchor="middle" font-size="8.6" font-weight="bold" fill="#991b1b">À remplacer (Chrome 164 : 2027)</text>

  <!-- Card 3: Triple Hybrid SXPQ -->
  <rect x="515" y="48" width="225" height="190" rx="10" fill="#f0fdf4" stroke="#15803d" stroke-width="2.0"/>
  <text x="627" y="72" text-anchor="middle" font-size="12" font-weight="bold" fill="#14532d">3. Hybride PQC (SXPQ v1)</text>
  <!-- Three mini locks -->
  <g transform="translate(556,96)">
    <rect x="0" y="14" width="36" height="28" rx="4" fill="#64748b"/>
    <path d="M8,14 V6 A10,10 0 0 1 28,6 V14" fill="none" stroke="#64748b" stroke-width="3.5"/>
    <text x="18" y="32" text-anchor="middle" font-size="8" font-weight="bold" fill="#ffffff">ECC</text>
  </g>
  <text x="601" y="128" text-anchor="middle" font-size="13" font-weight="bold" fill="#15803d">+</text>
  <g transform="translate(609,96)">
    <rect x="0" y="14" width="36" height="28" rx="4" fill="#15803d"/>
    <path d="M8,14 V6 A10,10 0 0 1 28,6 V14" fill="none" stroke="#15803d" stroke-width="3.5"/>
    <text x="18" y="32" text-anchor="middle" font-size="8" font-weight="bold" fill="#ffffff">KEM</text>
  </g>
  <text x="654" y="128" text-anchor="middle" font-size="13" font-weight="bold" fill="#15803d">+</text>
  <g transform="translate(662,96)">
    <rect x="0" y="14" width="36" height="28" rx="4" fill="#0369a1"/>
    <path d="M8,14 V6 A10,10 0 0 1 28,6 V14" fill="none" stroke="#0369a1" stroke-width="3.5"/>
    <text x="18" y="32" text-anchor="middle" font-size="8" font-weight="bold" fill="#ffffff">PPK</text>
  </g>
  <text x="627" y="164" text-anchor="middle" font-size="10.5" fill="#1e293b">P-384 + ML-KEM-1024 + PPK-256</text>
  <text x="627" y="182" text-anchor="middle" font-size="10" fill="#475569">Il faut casser les 3 verrous</text>
  <text x="627" y="198" text-anchor="middle" font-size="10" fill="#475569">indépendants en même temps.</text>
  <rect x="539" y="210" width="176" height="20" rx="4" fill="#dcfce7" stroke="#15803d" stroke-width="1.0"/>
  <text x="627" y="224" text-anchor="middle" font-size="9.5" font-weight="bold" fill="#14532d">174,6 bits même en stress S4</text>
</svg>
"""


def build_fig2_grover_22b() -> str:
    """Two-panel print-ready SVG: zoom 2..32b + full projection 2..256b from measured JSON."""
    data = json.loads((REPO_ROOT / "reports" / "pqc_linux_max_sweep.json").read_text(encoding="utf-8"))
    steps = data["grover_sweep"]["steps"]
    fit = data["grover_sweep"]["asymptotic_grover_log2_fit_k_ge_4"]
    slope = fit["slope"]
    intercept = fit["intercept"]

    def m_log2(k: float) -> float:
        return max(0.0, slope * k + intercept)

    w, h = 760, 290
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
        'style="background:#ffffff;font-family:DejaVu Sans,Liberation Sans,sans-serif;">',
        f'<rect x="1" y="1" width="{w-2}" height="{h-2}" rx="8" fill="#ffffff" stroke="#e2e8f0"/>',
        f'<text x="{w/2}" y="24" text-anchor="middle" font-size="13.5" font-weight="bold" fill="#0f172a">'
        'Expérience Linux (2 vCPU / 8 GB RAM) : déchiffrement quantique Grover vs force brute classique</text>',
    ]

    for idx, (px, kmax, ymax, xticks, yticks, title) in enumerate([
        (16, 32, 32, (2, 6, 10, 14, 18, 22, 26, 29, 32), (0, 8, 16, 24, 32), "A. Zoom mesuré en direct (2 → 32 bits)"),
        (392, 256, 260, (2, 22, 64, 128, 192, 256), (0, 64, 128, 192, 256), "B. Projection modèle OLS (2 → 256 bits)"),
    ]):
        pw, ph = 352, 236
        x0, y0, x1, y1 = px + 46, 38 + 26, px + pw - 16, 38 + ph - 34
        parts.append(f'<rect x="{px}" y="38" width="{pw}" height="{ph}" rx="7" fill="#f8fafc" stroke="#cbd5e1"/>')
        parts.append(f'<text x="{px+pw/2:.1f}" y="55" text-anchor="middle" font-size="11" font-weight="bold" fill="#1e293b">{title}</text>')

        # Shaded measured band
        xs0, xs1 = _map(2, 2, kmax, x0, x1), _map(22, 2, kmax, x0, x1)
        parts.append(f'<rect x="{xs0:.1f}" y="{y0}" width="{max(4, xs1-xs0):.1f}" height="{y1-y0}" fill="#0284c7" fill-opacity="0.10"/>')

        for yt in yticks:
            yy = _map(yt, 0, ymax, y1, y0)
            is128 = (idx == 1 and yt == 128)
            parts.append(f'<line x1="{x0}" y1="{yy:.1f}" x2="{x1}" y2="{yy:.1f}" stroke="{("#16a34a" if is128 else "#cbd5e1")}" stroke-dasharray="{("5,3" if is128 else "2,3")}" stroke-width="{(1.4 if is128 else 0.8)}"/>')
            parts.append(f'<text x="{x0-5}" y="{yy+3.5:.1f}" text-anchor="end" font-size="8.8" fill="{("#15803d" if is128 else "#475569")}">2^{yt}</text>')
        for xt in xticks:
            xx = _map(xt, 2, kmax, x0, x1)
            parts.append(f'<text x="{xx:.1f}" y="{y1+14}" text-anchor="middle" font-size="8.8" fill="{("#b91c1c" if xt==22 else "#475569")}" font-weight="{("bold" if xt==22 else "normal")}">{xt}b</text>')
        parts.append(f'<text x="{(x0+x1)/2:.1f}" y="{y1+27}" text-anchor="middle" font-size="9" fill="#475569">Taille de clé (bits)</text>')

        # Classical line
        parts.append(f'<polyline fill="none" stroke="#ea580c" stroke-width="2.0" points="{_map(2,2,kmax,x0,x1):.1f},{_map(1,0,ymax,y1,y0):.1f} {_map(kmax,2,kmax,x0,x1):.1f},{_map(kmax-1,0,ymax,y1,y0):.1f}"/>')

        # Projection line (22 -> kmax)
        ppts = " ".join(
            f"{_map(k,2,kmax,x0,x1):.1f},{_map(m_log2(k),0,ymax,y1,y0):.1f}"
            for k in (list(range(22, kmax + 1, 1 if idx == 0 else 6)) + ([kmax] if (kmax - 22) % (1 if idx == 0 else 6) != 0 else []))
        )
        parts.append(f'<polyline fill="none" stroke="#0284c7" stroke-width="1.9" stroke-dasharray="5,3" points="{ppts}"/>')

        # Measured live line (2 -> 22)
        lpts = " ".join(
            f"{_map(s['key_bits'],2,kmax,x0,x1):.1f},{_map(math.log2(s['grover_queries']),0,ymax,y1,y0):.1f}"
            for s in steps
        )
        parts.append(f'<polyline fill="none" stroke="#0284c7" stroke-width="2.4" points="{lpts}"/>')
        for s in steps:
            if idx == 0 or s["key_bits"] in (2, 12, 22):
                cx = _map(s["key_bits"], 2, kmax, x0, x1)
                cy = _map(math.log2(s["grover_queries"]), 0, ymax, y1, y0)
                col = "#dc2626" if s["key_bits"] == 22 else "#0284c7"
                r = 3.8 if s["key_bits"] == 22 else 2.2
                parts.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r}" fill="{col}"/>')

        # Seuil 22b vertical line
        x22 = _map(22, 2, kmax, x0, x1)
        parts.append(f'<line x1="{x22:.1f}" y1="{y0}" x2="{x22:.1f}" y2="{y1}" stroke="#dc2626" stroke-width="1.5" stroke-dasharray="4,3"/>')
        if idx == 0:
            x29 = _map(29, 2, kmax, x0, x1)
            parts.append(f'<line x1="{x29:.1f}" y1="{y0}" x2="{x29:.1f}" y2="{y1}" stroke="#7c3aed" stroke-width="1.2" stroke-dasharray="3,3"/>')
            parts.append(f'<text x="{x22-4:.1f}" y="{y0+14}" text-anchor="end" font-size="8.6" font-weight="bold" fill="#b91c1c">Seuil live 22b</text>')
            parts.append(f'<text x="{x22-4:.1f}" y="{y0+25}" text-anchor="end" font-size="8.2" fill="#b91c1c">64 MB · 9,1 s</text>')
            parts.append(f'<text x="{x29-3:.1f}" y="{y1-8}" text-anchor="end" font-size="8.1" fill="#6d28d9">Mur RAM 8 GB</text>')
            parts.append(f'<text x="{x0+6}" y="{y0+14}" font-size="8.2" fill="#ea580c" font-weight="bold">Classique (pente 1,00)</text>')
            parts.append(f'<text x="{x0+6}" y="{y0+25}" font-size="8.2" fill="#0284c7" font-weight="bold">Grover (pente {slope:.4f})</text>')
        else:
            parts.append(f'<text x="{x22+5:.1f}" y="{y0+14}" font-size="8.4" font-weight="bold" fill="#b91c1c">Seuil 22b</text>')
            parts.append(f'<circle cx="{_map(128,2,kmax,x0,x1):.1f}" cy="{_map(64,0,ymax,y1,y0):.1f}" r="3.6" fill="#ea580c"/>')
            parts.append(f'<text x="{_map(128,2,kmax,x0,x1):.1f}" y="{_map(64,0,ymax,y1,y0)+14:.1f}" text-anchor="middle" font-size="8.2" fill="#c2410c">AES-128 (64q)</text>')
            parts.append(f'<circle cx="{_map(256,2,kmax,x0,x1):.1f}" cy="{_map(128,0,ymax,y1,y0):.1f}" r="4.2" fill="#16a34a"/>')
            parts.append(f'<text x="{_map(256,2,kmax,x0,x1)-5:.1f}" y="{_map(128,0,ymax,y1,y0)-9:.1f}" text-anchor="end" font-size="8.4" font-weight="bold" fill="#15803d">256b → 128 q-bits (sûr)</text>')
            parts.append(f'<text x="{x22+6:.1f}" y="{_map(128,0,ymax,y1,y0)-6:.1f}" font-size="8.0" fill="#15803d">Plancher sûr 2^128</text>')

    parts.append("</svg>\n")
    return "\n".join(parts)


def build_fig3_scenarios() -> str:
    """Print-ready light SVG showing security bits across S0..S4 from exact JSON report."""
    data = json.loads((REPO_ROOT / "reports" / "pqc_ai_quantum_extrapolation.json").read_text(encoding="utf-8"))
    scenarios = data["scenario_extrapolation"]["scenarios"]
    w, h = 760, 275
    x0, y0, x1, y1 = 68, 56, w - 165, h - 46
    ymax = 260.0

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
        'style="background:#ffffff;font-family:DejaVu Sans,Liberation Sans,sans-serif;">',
        f'<rect x="1" y="1" width="{w-2}" height="{h-2}" rx="8" fill="#ffffff" stroke="#e2e8f0"/>',
        f'<text x="{w/2}" y="24" text-anchor="middle" font-size="13.5" font-weight="bold" fill="#0f172a">'
        'Évolution de la sécurité effective selon 5 scénarios (S0 actuel → S4 stress extrême IA + Quantique)</text>',
        f'<text x="{w/2}" y="40" text-anchor="middle" font-size="9.5" fill="#475569">'
        'S0 : publié · S1 : IA-ECC k/3 (hypothèse) · S2 : Shor ECC=0 · S3 : 0,220β (hypothèse) · S4 : 0,200β (stress extrême)</text>',
    ]

    for yt in (0, 64, 128, 192, 256):
        yy = _map(yt, 0, ymax, y1, y0)
        is128 = yt == 128
        parts.append(f'<line x1="{x0}" y1="{yy:.1f}" x2="{x1}" y2="{yy:.1f}" stroke="{("#dc2626" if is128 else "#cbd5e1")}" stroke-dasharray="{("6,3" if is128 else "2,3")}" stroke-width="{(1.6 if is128 else 0.8)}"/>')
        parts.append(f'<text x="{x0-8}" y="{yy+4:.1f}" text-anchor="end" font-size="9.5" fill="{("#b91c1c" if is128 else "#475569")}" font-weight="{("bold" if is128 else "normal")}">{yt} b</text>')
    parts.append(f'<text x="{x0+6}" y="{_map(128,0,ymax,y1,y0)-6:.1f}" font-size="8.4" font-weight="bold" fill="#b91c1c">Plancher 128 b</text>')

    labels = ["S0\n(2026)", "S1\n(IA-ECC*)", "S2\n(Shor*)", "S3\n(0,220β*)", "S4\n(0,200β*)"]
    for i, lbl in enumerate(labels):
        xx = _map(i, 0, len(scenarios) - 1, x0, x1)
        l1, l2 = lbl.split("\n")
        parts.append(f'<text x="{xx:.1f}" y="{y1+16}" text-anchor="middle" font-size="9.5" font-weight="bold" fill="#1e293b">{l1}</text>')
        parts.append(f'<text x="{xx:.1f}" y="{y1+28}" text-anchor="middle" font-size="8.4" fill="#64748b">{l2}</text>')

    series = [
        ("RunuX-SXPQ-Triple", "RunuX-SXPQ (triple)", "#15803d", "3.0"),
        ("ML-KEM-768", "ML-KEM-768", "#0284c7", "2.2"),
        ("ML-KEM-512", "ML-KEM-512", "#d97706", "2.0"),
        ("ECC-P384", "ECC P-384", "#7c3aed", "2.0"),
        ("ECC-P256", "ECC P-256", "#dc2626", "2.0"),
    ]
    for key, label, color, sw in series:
        pts = " ".join(
            f"{_map(i, 0, len(scenarios) - 1, x0, x1):.1f},{_map(sc['security_bits'][key], 0, ymax, y1, y0):.1f}"
            for i, sc in enumerate(scenarios)
        )
        parts.append(f'<polyline fill="none" stroke="{color}" stroke-width="{sw}" points="{pts}"/>')
        for i, sc in enumerate(scenarios):
            cx = _map(i, 0, len(scenarios) - 1, x0, x1)
            cy = _map(sc["security_bits"][key], 0, ymax, y1, y0)
            parts.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="3.2" fill="{color}"/>')

    # Clean right-hand legend
    ly = y0 + 18
    for _, label, color, _ in series:
        parts.append(f'<rect x="{x1+14}" y="{ly-7}" width="11" height="4" rx="1" fill="{color}"/>')
        parts.append(f'<text x="{x1+30}" y="{ly-2}" font-size="9.5" fill="#1e293b">{label}</text>')
        ly += 20

    parts.append("</svg>\n")
    return "\n".join(parts)


def main() -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    (FIG_DIR / "fig1_cle_et_cadenas.svg").write_text(build_fig1_padlocks(), encoding="utf-8")
    (FIG_DIR / "fig2_grover_22b_projection.svg").write_text(build_fig2_grover_22b(), encoding="utf-8")
    (FIG_DIR / "fig3_scenarios_s0_s4.svg").write_text(build_fig3_scenarios(), encoding="utf-8")
    print("Generated 3 print-ready SVGs in", FIG_DIR)


if __name__ == "__main__":
    main()
