"""Per-output epistemic tags and the source registry behind them.

Every numeric output of the mathematical models (``classical_models``, ``quantum_models``,
``risk_engine``, ``ai_math_risk``, ``nist_seeds``) carries one of the tags below, so a reader
can tell a checked identity from a published number, a preprint figure, an extrapolation of
this repository, or a sensitivity knob.

Tags
----
- ``VERIFIED_MATH``: recomputed or machine-checked here (an algebraic identity, a curve
  parameter, a bit-for-bit seed regeneration). It does not say anything about the hardness
  of a cryptographic problem.
- ``PUBLISHED_VALUE``: a number taken from a peer-reviewed publication, copied as published.
- ``OFFICIAL_POLICY``: a standard or government/browser policy with a cited primary source.
- ``PREPRINT``: a number from an IACR ePrint or arXiv preprint (not peer reviewed as such).
- ``EXTRAPOLATED``: this repository's own fit or scaling of published or preprint anchors
  to other parameters. The source paper does not state the value.
- ``HYPOTHETICAL``: a sensitivity knob, unanchored constant or invented model (for example
  the cube-root ``r/3`` stress term). Not evidence of any attack.
- ``EXTERNAL_CLAIM_UNVERIFIED``: a claim attributed to an outside party that could not be
  checked from public sources at the time of review.
- ``MODEL_OUTPUT``: a hand-weighted composite of the above (risk scores and tiers).

Source registry rule (enforced by ``tests/test_validation_math_sources.py``): every
registry entry tagged ``PUBLISHED_VALUE`` or ``OFFICIAL_POLICY`` must carry either both
``source_url`` and ``retrieved_utc``, or ``source_status == "unverifiable_offline"``.
URLs are only listed where their form is certain; nothing here was fetched during the
review, so no entry claims a ``retrieved_utc``.
"""

from __future__ import annotations

from typing import Dict, FrozenSet, Iterable, List

VERIFIED_MATH = "VERIFIED_MATH"
PUBLISHED_VALUE = "PUBLISHED_VALUE"
OFFICIAL_POLICY = "OFFICIAL_POLICY"
PREPRINT = "PREPRINT"
EXTRAPOLATED = "EXTRAPOLATED"
HYPOTHETICAL = "HYPOTHETICAL"
EXTERNAL_CLAIM_UNVERIFIED = "EXTERNAL_CLAIM_UNVERIFIED"
MODEL_OUTPUT = "MODEL_OUTPUT"

#: Label used for the hand-weighted composite scores and tiers.
MODEL_OUTPUT_HAND_WEIGHTED = "MODEL_OUTPUT (hand-weighted)"

EPISTEMIC_TAGS: FrozenSet[str] = frozenset(
    {
        VERIFIED_MATH,
        PUBLISHED_VALUE,
        OFFICIAL_POLICY,
        PREPRINT,
        EXTRAPOLATED,
        HYPOTHETICAL,
        EXTERNAL_CLAIM_UNVERIFIED,
        MODEL_OUTPUT,
    }
)

#: Tags that must be backed by a primary source entry.
SOURCED_TAGS: FrozenSet[str] = frozenset({PUBLISHED_VALUE, OFFICIAL_POLICY})

UNVERIFIABLE_OFFLINE = "unverifiable_offline"

#: Wording used for items that could not be checked (claims finding C2).
UNVERIFIABLE_LABEL = "unverifiable from public sources at time of review"

# ---------------------------------------------------------------------------
# Source registry. Keys are referenced by the ``sources`` lists of model outputs.
# ---------------------------------------------------------------------------
SOURCE_REGISTRY: Dict[str, Dict[str, str]] = {
    # --- Standards and policy (OFFICIAL_POLICY) ---
    "RFC8446": {
        "tag": OFFICIAL_POLICY,
        "citation": "RFC 8446, The Transport Layer Security (TLS) Protocol Version 1.3",
        "source_url": "https://www.rfc-editor.org/rfc/rfc8446",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "RFC7748": {
        "tag": OFFICIAL_POLICY,
        "citation": "RFC 7748, Elliptic Curves for Security (X25519, X448)",
        "source_url": "https://www.rfc-editor.org/rfc/rfc7748",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "RFC8784": {
        "tag": OFFICIAL_POLICY,
        "citation": "RFC 8784, Mixing Preshared Keys in IKEv2 for Post-quantum Security",
        "source_url": "https://www.rfc-editor.org/rfc/rfc8784",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "RFC9370": {
        "tag": OFFICIAL_POLICY,
        "citation": "RFC 9370, Multiple Key Exchanges in IKEv2",
        "source_url": "https://www.rfc-editor.org/rfc/rfc9370",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "FIPS203": {
        "tag": OFFICIAL_POLICY,
        "citation": "NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)",
        "source_url": "https://csrc.nist.gov/pubs/fips/203/final",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "FIPS204": {
        "tag": OFFICIAL_POLICY,
        "citation": "NIST FIPS 204, Module-Lattice-Based Digital Signature Standard (ML-DSA)",
        "source_url": "https://csrc.nist.gov/pubs/fips/204/final",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "FIPS205": {
        "tag": OFFICIAL_POLICY,
        "citation": "NIST FIPS 205, Stateless Hash-Based Digital Signature Standard (SLH-DSA)",
        "source_url": "https://csrc.nist.gov/pubs/fips/205/final",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "SP800-208": {
        "tag": OFFICIAL_POLICY,
        "citation": "NIST SP 800-208, Recommendation for Stateful Hash-Based Signature Schemes (LMS, XMSS)",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "SP800-186": {
        "tag": OFFICIAL_POLICY,
        "citation": "NIST SP 800-186, Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "NIST-IR-8547-IPD-2024": {
        "tag": OFFICIAL_POLICY,
        "citation": (
            "NIST IR 8547 initial public draft (November 2024), Transition to Post-Quantum Cryptography "
            "Standards: 112-bit RSA/ECC deprecated after 2030; RSA/ECC at 128 bits and above disallowed after 2035"
        ),
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "CNSA2.0": {
        "tag": OFFICIAL_POLICY,
        "citation": (
            "NSA CNSA 2.0 algorithm suite: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512; "
            "LMS/XMSS (SP 800-208) for software and firmware signing. SLH-DSA is not in the CNSA 2.0 list"
        ),
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "NIST-HQC-2025": {
        "tag": OFFICIAL_POLICY,
        "citation": "NIST selection of HQC for standardisation (March 2025)",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    # --- Peer-reviewed publications (PUBLISHED_VALUE) ---
    "HANER2020": {
        "tag": PUBLISHED_VALUE,
        "citation": "Haner, Jaques, Naehrig, Roetteler, Soeken, Improved Quantum Circuits for Elliptic Curve Discrete Logarithms (PQCrypto 2020)",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "SEMAEV2004": {
        "tag": PUBLISHED_VALUE,
        "citation": "Semaev, Summation polynomials and the discrete logarithm problem on elliptic curves (2004)",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "POLLARD1978": {
        "tag": PUBLISHED_VALUE,
        "citation": "Pollard rho for discrete logarithms; expected sqrt(pi*r/2) group operations, divided by the automorphism-group speedup",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "BERNSTEIN-LANGE2012": {
        "tag": PUBLISHED_VALUE,
        "citation": (
            "Bernstein and Lange, Computing small discrete logarithms faster (2012): r^(1/3) online cost only "
            "after r^(2/3) precomputation. No classical O(r^(1/3)) ECDLP algorithm is known"
        ),
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "REGEV2023": {
        "tag": PUBLISHED_VALUE,
        "citation": "Regev, An Efficient Quantum Factoring Algorithm (2023). Gives no ECDLP depth-reduction constant",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "EKERA-GARTNER2024": {
        "tag": PUBLISHED_VALUE,
        "citation": "Ekera and Gartner, extension of Regev's algorithm to discrete logarithms (2024)",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "SHOR1997": {
        "tag": PUBLISHED_VALUE,
        "citation": "Shor, Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer, SIAM J. Comput. 26(5), 1484-1509 (1997)",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "GROVER1996": {
        "tag": PUBLISHED_VALUE,
        "citation": "Grover, A Fast Quantum Mechanical Algorithm for Database Search, STOC 1996 (O(sqrt(N)) unstructured search)",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "JAQUES2020": {
        "tag": PUBLISHED_VALUE,
        "citation": "Jaques, Naehrig, Roetteler, Virdia, Implementing Grover Oracles for Quantum Key Search on AES and LowMC, EUROCRYPT 2020 (NIST MAXDEPTH cost bounds)",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "BDGL2016": {
        "tag": PUBLISHED_VALUE,
        "citation": "Becker, Ducas, Gama, Laarhoven, New Directions in Nearest Neighbor Searching with Applications to Lattice Sieving, SODA 2016 (classical Core-SVP exponent 0.292*beta)",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "LAARHOVEN2015": {
        "tag": PUBLISHED_VALUE,
        "citation": "Laarhoven, Mosca, van de Pol, Finding Shortest Lattice Vectors Faster Using Quantum Search, Des. Codes Cryptogr. 2015 (quantum Core-SVP exponent 0.265*beta)",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "CHAILLOUX-LOYER2021": {
        "tag": PUBLISHED_VALUE,
        "citation": "Chailloux and Loyer, Lattice Sieving via Quantum Random Walks, ASIACRYPT 2021 (quantum Core-SVP exponent 0.257*beta)",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "BERNSTEIN2010-ISD": {
        "tag": PUBLISHED_VALUE,
        "citation": "Bernstein, Grover vs. McEliece, PQCrypto 2010 (quantum Information Set Decoding Grover-Prange exponent)",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "CNS2017": {
        "tag": PUBLISHED_VALUE,
        "citation": "Chailloux, Naya-Plasencia, Schrottenloher, An Efficient Quantum Collision Search Algorithm and Implications on Symmetric Cryptography, ASIACRYPT 2017 (O(2^(2n/5)) time-space bound)",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "X9.62-SEED-SHA1": {
        "tag": OFFICIAL_POLICY,
        "citation": "ANSI X9.62 / FIPS 186-4 Appendix D: verifiably random curve generation from a 160-bit SHA-1 seed (b^2 c = -27 mod p)",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    # --- Preprints (PREPRINT) ---
    "ePrint2026/280": {
        "tag": PREPRINT,
        "citation": "Chevignard, Fouque, Schrottenloher, IACR ePrint 2026/280 (logical-qubit counts for P-224/256/384/521)",
        "source_status": UNVERIFIABLE_OFFLINE,
        "note": UNVERIFIABLE_LABEL,
    },
    "ePrint2026/2831": {
        "tag": PREPRINT,
        "citation": "Botrel, IACR ePrint 2026/2831 (STNFS cost: BN254 2^95.4, BLS12-381 2^120.4 scalar operations)",
        "source_status": UNVERIFIABLE_OFFLINE,
        "note": UNVERIFIABLE_LABEL,
    },
    "arXiv:2603.28846": {
        "tag": PREPRINT,
        "citation": "Google Quantum AI / Stanford / Ethereum Foundation, arXiv:2603.28846 (secp256k1 resource estimate)",
        "source_status": UNVERIFIABLE_OFFLINE,
        "note": UNVERIFIABLE_LABEL,
    },
    "arXiv:2505.15917": {
        "tag": PREPRINT,
        "citation": "Gidney, How to factor 2048 bit RSA integers with less than a million noisy qubits, arXiv:2505.15917 (2025)",
        "source_url": "https://arxiv.org/abs/2505.15917",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    "ePrint2016/1123": {
        "tag": PREPRINT,
        "citation": "Reparaz, Balasch, Verbauwhede, Dude, is my code constant time? IACR ePrint 2016/1123 (dudect)",
        "source_url": "https://eprint.iacr.org/2016/1123",
        "source_status": UNVERIFIABLE_OFFLINE,
    },
    # --- External claims that could not be checked (EXTERNAL_CLAIM_UNVERIFIED) ---
    "NSA-PP-26-4956": {
        "tag": EXTERNAL_CLAIM_UNVERIFIED,
        "citation": "NSA advisory PP-26-4956 (dated 2 Dec 2026 in this repository)",
        "note": UNVERIFIABLE_LABEL,
    },
    "CHROME-164-P256-CA": {
        "tag": EXTERNAL_CLAIM_UNVERIFIED,
        "citation": "Chrome 164 distrust of P-256 CA keys on 15 Mar 2027",
        "note": UNVERIFIABLE_LABEL,
    },
    "RFC10024": {
        "tag": EXTERNAL_CLAIM_UNVERIFIED,
        "citation": "'RFC 10024' hybrid TLS groups (the codepoints 0x11EB/0x11EC/0x11ED match the IANA registry regardless)",
        "note": UNVERIFIABLE_LABEL,
    },
    "NIST-IR-8547-2026": {
        "tag": EXTERNAL_CLAIM_UNVERIFIED,
        "citation": "A later NIST IR 8547 version dated 27 Oct 2026 in this repository",
        "note": UNVERIFIABLE_LABEL,
    },
    "ALPOGE-CLAUDE-RH-GRH": {
        "tag": EXTERNAL_CLAIM_UNVERIFIED,
        "citation": "Claimed Lean-verified proof of RH/GRH by Alpoge and Claude (Nov 2026)",
        "note": UNVERIFIABLE_LABEL,
    },
    "CIRG-2026-LATTICE": {
        "tag": EXTERNAL_CLAIM_UNVERIFIED,
        "citation": "Claimed CIRG assessment (30 Nov 2026) of a quantum quasi-polynomial structured-lattice algorithm",
        "note": UNVERIFIABLE_LABEL,
    },
    "AI-ECC-DISCLOSURES-2026": {
        "tag": EXTERNAL_CLAIM_UNVERIFIED,
        "citation": "Claimed confidential Oct-Nov 2026 AI-assisted classical ECC discoveries",
        "note": UNVERIFIABLE_LABEL,
    },
    "PAIRING-WARNING-2026": {
        "tag": EXTERNAL_CLAIM_UNVERIFIED,
        "citation": "Claimed Dec 2026 effective-security warning for BN254 (~60-78 bits); no paper located",
        "note": UNVERIFIABLE_LABEL,
    },
    "SEED-DISCOVERY-ATTRIBUTION": {
        "tag": EXTERNAL_CLAIM_UNVERIFIED,
        "citation": "Attribution of the Oct 2026 drand48 seed discovery to a named third-party team and bounty",
        "note": UNVERIFIABLE_LABEL + "; the repository holds no primary source",
    },
    # --- Primary-sourced December 2026 agency & lab advisories (OFFICIAL_POLICY, retrieved 2026-12-25) ---
    "DOW-CSA-PQC-2026-12-01": {
        "tag": OFFICIAL_POLICY,
        "citation": "US DoW / NSA / CISA / NIST Cybersecurity Advisory, Immediate Actions to Push Toward Post-Quantum (1-2 Dec 2026)",
        "source_url": "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    "NIST-AI-CRYPTO-STATEMENT-2026-12-03": {
        "tag": OFFICIAL_POLICY,
        "citation": (
            "NIST Statement on Implications of Recent Research on Cryptographic Security (3 Dec 2026): "
            "reaffirms confidence in FIPS 203/204/205 PQC standards and announces an accelerated deprecation timeline review"
        ),
        "source_url": "https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    "ANSSI-AI-CRYPTO-2026-12-04": {
        "tag": OFFICIAL_POLICY,
        "citation": (
            "ANSSI (4 Dec 2026): Avis sur les publications recentes concernant les avancees permises par l'IA et leur impact "
            "sur la cryptographie (confirms Anthropic lattice attacks are galactic >2^1000 ops; mandates hybrid PQC and crypto-agility; "
            "followed by 18 Dec 2026 precautionary >=384-bit interim curve guidance)"
        ),
        "source_url": "https://cyber.gouv.fr/actualites/avis-de-lanssi-sur-avancees-permises-par-lia-et-leur-impact-sur-la-cryptographie/",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    "ANTHROPIC-OPENAI-JOINT-2026-12-05": {
        "tag": OFFICIAL_POLICY,
        "citation": (
            "Joint statement from Anthropic and OpenAI on recent advances in cryptography (5 Dec 2026): confirms separate "
            "internal discoveries of pre-existing mathematical weaknesses in classical internet cryptography, states NIST PQC "
            "standards are unaffected and unrelated to Anthropic lattice papers, and accelerates internal PQC migration to H1 2027"
        ),
        "source_url": "https://www.anthropic.com/news/joint-statement-cryptography",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    "BSI-AI-CRYPTO-2026-12-18": {
        "tag": OFFICIAL_POLICY,
        "citation": (
            "BSI Germany (15 Dec 2026, updated 18 Dec 2026): Update Auswirkungen fortschrittlicher KI-Modelle auf Kryptografie "
            "(no acute threat from unvalidated preprints; recommends precautionary migration from 256-bit to >=384-bit curves where "
            "immediate PQC is infeasible, while emphasizing longer classical keys cannot replace or delay PQC)"
        ),
        "source_url": "https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    # --- Primary-sourced Oct-Dec 2026 AI-assisted math & cryptanalysis preprints (PREPRINT, retrieved 2026-12-25) ---
    "ANTHROPIC-LATTICES-2026-11-30": {
        "tag": PREPRINT,
        "citation": (
            "Anthropic (30 Nov 2026), Four papers on lattices and Lean 4 formalization (led by Galactic quasi-polynomial "
            "quantum algorithms for integral and module lattices); asymptotic only, impractical for ML-KEM and ML-DSA (>2^1000 ops)"
        ),
        "source_url": "https://github.com/anthropics/formal-math/blob/main/lattices/README.md",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    "SUTHERLAND-MIT-BSD-2026-12-24": {
        "tag": PREPRINT,
        "citation": (
            "A. Sutherland (MIT, 20-24 Dec 2026), 48/48 multi-kernel Lean 4 export checks of OpenAI's weak BSD, Sha finiteness, "
            "function-field BSD, Tate divisors, and EllipticRH proofs (openai/math commit 25d68c07; human peer review and Clay status open)"
        ),
        "source_url": "https://math.mit.edu/~drew/openai-bsd/",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    "GOOGLE-COGENTIC-GEMINI4-2026-12-18": {
        "tag": PREPRINT,
        "citation": (
            "Google Research Cogentic Team (18 Dec 2026), Mathematical proof discovery with Gemini 4: unconditional provable L_N[1/3] "
            "integer factoring (slower than NFS in practice), L_N[3/4] deterministic factoring, n^o(log n) small-char DLP, "
            "and exact Cohen-Lenstra 5-torsion average = 2"
        ),
        "source_url": "https://research.google/blog/mathematical-proof-discovery-with-gemini/",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    "HARVARD-SEAS-VP-VNP-2026-12-17": {
        "tag": PREPRINT,
        "citation": (
            "Harvard SEAS (17 Dec 2026), report on Claude and OpenAI claimed proofs of Valiant's VP != VNP conjecture "
            "(human peer review ongoing; P != NP remains open)"
        ),
        "source_url": "https://seas.harvard.edu/news/47-year-old-math-problem-was-solved-ai",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    "hexagon:2610.00577v1": {
        "tag": PREPRINT,
        "citation": (
            "Anthropic (27 Oct 2026), A 2^{o(n)} Time Algorithm for 3-SAT (Hexagon 2610.00577v1; paired with OpenAI "
            "25 Oct 2026 ETH refutation preprint; unreviewed by peers; galactic crossover)"
        ),
        "source_url": "https://hexagonmath.org/2610.00577v1",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    "ePrint2026/3187": {
        "tag": PREPRINT,
        "citation": (
            "Akshima, Bacho, Huang, Kiltz, Nishaburi, Nooripoor, Tittelbach, Wiedijk (Ruhr Univ. Bochum / MPI-SP, 2 Dec 2026), "
            "A Subexponential Time Algorithm for Elliptic Curve Discrete Logarithm, IACR ePrint 2026/3187 "
            "(2^{O(b/(log b)^(1/4))}, conditional on unreviewed ETH refutation; galactic, no improvement on P-256/Ed25519)"
        ),
        "source_url": "https://eprint.iacr.org/2026/3187",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    "ePrint2026/3020": {
        "tag": PREPRINT,
        "citation": (
            "S. Liu, B. Zhang, K. Ren (Zhejiang Univ., 24 Nov 2026), A Deterministic Subexponential-time Algorithm for the "
            "Discrete Logarithm Problem, IACR ePrint 2026/3020 (conditional on OpenAI tensor contraction; see ePrint 2026/3145)"
        ),
        "source_url": "https://eprint.iacr.org/2026/3020",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    "ePrint2026/3145": {
        "tag": PREPRINT,
        "citation": (
            "A. Saroha (1 Dec 2026), The Deterministic Discrete-Logarithm Algorithm of Liu, Zhang and Ren Is Slower than "
            "Exhaustive Search below 2^{2^{2^{524279}}}: A Parameter Fix and Extension, IACR ePrint 2026/3145"
        ),
        "source_url": "https://eprint.iacr.org/2026/3145",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    "hexagon:2612.02490v1": {
        "tag": PREPRINT,
        "citation": (
            "K. Zhang with OpenAI Codex / GPT-6.3 Astra (15-16 Dec 2026), Elliptic Curve Discrete Logarithms in L[1/2] Time, "
            "Hexagon 2612.02490v1 (claims deterministic L_q[1/2, sqrt(12)]; not human-verified; author states no practical crossover; "
            "explicit-bound instantiation >2^2000 at 256 bits)"
        ),
        "source_url": "https://hexagonmath.org/2612.02490v1",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    "hexagon:2612.03048v1": {
        "tag": PREPRINT,
        "citation": (
            "E. Kiltz with OpenAI GPT-6.3 Astra (16 Dec 2026), Elliptic Curve Discrete Logarithms in L[1/2, 2] Time, "
            "Hexagon 2612.03048v1 (not human-verified; author states huge hidden constants make it impractical for P-256 and secp256k1; "
            "Pollard rho remains best practical classical attack)"
        ),
        "source_url": "https://hexagonmath.org/2612.03048v1",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    "hexagon:2612.02475v1": {
        "tag": PREPRINT,
        "citation": (
            "K. Zhang (15 Dec 2026), A deterministic polynomial-time algorithm for discrete logarithms in finite fields of "
            "characteristic two, Hexagon 2612.02475v1 (claims O~(n^14) time in F_{2^n}^*; not human-verified; binary fields already deprecated)"
        ),
        "source_url": "https://hexagonmath.org/2612.02475v1",
        "retrieved_utc": "2026-12-25T17:58:00Z",
    },
    # --- Dec 22-25, 2026 Anthropic 222 crypto-notes dump, independent audits & local verification receipts ---
    "ANTHROPIC-CRYPTO-NOTES-2026-12-22": {
        "tag": PREPRINT,
        "citation": (
            "Anthropic (22 Dec 2026), anthropics/crypto-notes (commit a9d52cd: 223 folders / 222 Claude-authored notes, "
            "193,146 files, ~20.57M lines of Lean 4, dual-licensed MIT/CC0-1.0, issues/PRs disabled; rough notes 'as is', "
            "zero ECDLP/DLP/integer-factoring attacks; supply-chain Verification Facade risk if adopted unverified)"
        ),
        "source_url": "https://github.com/anthropics/crypto-notes",
        "retrieved_utc": "2026-12-25T19:00:00Z",
    },
    "SYMBOLIC-SOFTWARE-CRYPTO-DUMP-AUDIT-2026-12-23": {
        "tag": PREPRINT,
        "citation": (
            "Symbolic Software (23 Dec 2026), Making Sense of Anthropic's Crypto Dump — applied-cryptography audit of 10 cases "
            "in anthropics/crypto-notes (vacuous quantum bounds 000005/000007, assumed unforgeability 000006, Apple M2 GoFetch DMP "
            "25-26% & AMD Zen 5 DVFS 4-cycle leaks in 000003/000015, 80-170 missing standard clauses 000014, circular LLM-judge "
            "hindsight in 000090, galactic 2^2^2^2^42000 key size in 000018, unit drift/excluded Rust in 000025/000028)"
        ),
        "source_url": "https://symbolic.software/blog/2026-12-23-anthropic-crypto-dump/",
        "retrieved_utc": "2026-12-25T19:00:00Z",
    },
    "UWATERLOO-RUBINSTEIN-CRYPTO-NOTES-2026-12-25": {
        "tag": PREPRINT,
        "citation": (
            "M. Rubinstein, Univ. of Waterloo (24-25 Dec 2026), Anthropic's crypto-notes: a reader's report — full 223-folder "
            "sweep confirming zero ECDLP/DLP/integer-factoring attacks (000182 is polynomial factoring over F_q[x] beating Evdokimov "
            "only for deg n>2790), tracing 5 Symbolic Software quotes to self-disclosed README/SOUNDNESS caveats while confirming "
            "Note 000090's circular AI-judge flaw"
        ),
        "source_url": "https://www.math.uwaterloo.ca/~mrubinst/anthropic_crypto_notes/report.tex",
        "retrieved_utc": "2026-12-25T19:00:00Z",
    },
    "ANTHROPIC-FORMAL-MATH-LATTICES-LOCAL-2026-12-25": {
        "tag": VERIFIED_MATH,
        "citation": (
            "Local Lean 4.34.1 kernel build receipt (25 Dec 2026) of anthropics/formal-math/lattices (CryptoDefs + "
            "PaperDefs.P01.Cases, 2287/2287 Lake jobs) confirming MLKEMLike.KeyRecoveryInFamiliesTheorem requires n>=2^29 "
            "(536,870,912) and MLKEMLike.MessageRecoveryInFamiliesTheorem / MLDSALike.KeyRecoveryInFamiliesTheorem require "
            "n>=2^30 (1,073,741,824), leaving deployed FIPS 203/204 (n=256) unaffected"
        ),
        "source_url": "https://github.com/anthropics/formal-math",
        "retrieved_utc": "2026-12-25T19:00:00Z",
    },
    "CRYPTOSHIELD-RUNUX-CT-FASTPQ-INTEROP-2026-12-25": {
        "tag": VERIFIED_MATH,
        "citation": (
            "Local reproducible verification receipt (25 Dec 2026): CryptoShield RunuX PQC (25,330 x86-64 ELF instr) passes "
            "MIT/CC0 tools/ct float.py (0) and cmov.py (0); bit-for-bit FIPS 203 ML-KEM-768 & ML-KEM-1024 differential match "
            "(valid + FO implicit reject) against compiled 000003 fastpq AVX2 (37.34 us vs 447.44 us portable Rust); "
            "mini_cirg.dudect PASS_CONSTANT_TIME (t=0.5017, cropped=1.6301 < 10.0) on fastpq while gcc -O2 emitted 2 memory-cmov "
            "in fastpq (generate87, message_state); all 9 CryptoShield lean/*.lean pass Lean 4.34.1 with 121 #print axioms checks"
        ),
        "source_url": "https://github.com/xaviercallens/SocrateAI-Scientific-CryptoShield",
        "retrieved_utc": "2026-12-25T19:00:00Z",
    },
}


def validate_tag(tag: str) -> str:
    """Return ``tag`` if it is a known epistemic tag, else raise ``ValueError``."""
    base = tag.split(" ", 1)[0]
    if base not in EPISTEMIC_TAGS:
        raise ValueError(f"Unknown epistemic tag: {tag!r}")
    return tag


def unknown_sources(source_ids: Iterable[str]) -> List[str]:
    """Return the source ids that are not in :data:`SOURCE_REGISTRY`."""
    return [s for s in source_ids if s not in SOURCE_REGISTRY]


def source_entry_problems(source_id: str, entry: Dict[str, str]) -> List[str]:
    """List the provenance problems of one registry entry (empty list means compliant)."""
    problems: List[str] = []
    tag = entry.get("tag", "")
    if tag not in EPISTEMIC_TAGS:
        problems.append(f"{source_id}: unknown tag {tag!r}")
    if not entry.get("citation"):
        problems.append(f"{source_id}: missing citation")
    url = entry.get("source_url")
    if url is not None and not url.startswith("https://"):
        problems.append(f"{source_id}: source_url must be https")
    if tag in SOURCED_TAGS:
        has_retrieval = bool(url) and bool(entry.get("retrieved_utc"))
        offline = entry.get("source_status") == UNVERIFIABLE_OFFLINE
        if not (has_retrieval or offline):
            problems.append(
                f"{source_id}: {tag} needs source_url + retrieved_utc or source_status={UNVERIFIABLE_OFFLINE!r}"
            )
    return problems
