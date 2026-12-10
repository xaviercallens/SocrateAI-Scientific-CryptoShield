"""Defensive TLS/PKI & Cryptographic Configuration Auditor (Hardened Loop 1).

Audits X.509 PEM certificate chains (strict allowlist via system OpenSSL) and repository
source/config files against:
- NSA Cybersecurity Advisory PP-26-4956 (Dec 2, 2026): Strict allowlist for interim roots
  (P-384, P-521, RSA >= 3072, ML-DSA, SLH-DSA); flags all other curves, explicit EC params,
  DSA, EdDSA, pairings, RSA < 3072, RSA-PSS SHA-1, deprecated DH/IKE groups, and TLS < 1.3.
- Google Chrome 164 Policy (Mar 15, 2027 00:00:00 UTC): Rejects P-256 and non-allowlisted CA
  keys across roots, intermediates, v1 implicit self-signed roots, and chain issuers.
- NSA CNSA 2.0 & NIST IR 8547 (Oct 27, 2026) post-quantum migration baselines.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import ipaddress
import json
import math
import re
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


@dataclass(frozen=True)
class AuditFinding:
    """Single structured compliance or cryptographic risk finding."""

    rule_id: str
    severity: str  # CRITICAL | HIGH | MEDIUM | INFO
    standard: str
    location: str
    summary: str
    remediation: str
    matched_token: str = ""


@dataclass(frozen=True)
class CertSummary:
    """Parsed metadata for a single X.509 certificate in a PEM chain."""

    position: int
    subject: str
    issuer: str
    is_ca: bool
    key_algorithm: str
    curve_or_bits: str
    signature_algorithm: str
    x509_version: int


# All config regexes are compiled with re.IGNORECASE for evasion resistance.
# Tuple: (rule_id, severity, standard, pattern, summary, remediation)
CONFIG_AUDIT_RULES: Sequence[Tuple[str, str, str, str, str, str]] = (
    (
        "ecc-bn254-pairing-critical",
        "CRITICAL",
        "NSA PP-26-4956 / Botrel ePrint 2026/2831",
        r"\b(?:bn254|bn_254|bn256|bn_256|ark[-_]bn254|alt[-_]?bn128|optimized_bn128|bn128|ecAdd|ecMul|ecPairing)\b",
        "BN254 / alt_bn128 / bn256 / ark_bn254 pairing curve detected (STNFS 2^95.4 scalar ops; ~60-78b effective warning).",
        "Migrate zk-SNARK circuits and contracts off BN254 to EIP-2537 BLS12-381 or hash-based STARK verifiers.",
    ),
    (
        "ecc-p256-standalone",
        "HIGH",
        "NSA PP-26-4956 / Chrome 164 (Mar 15, 2027)",
        r"\b(?:prime256v1|secp256r1|nistp256|p-?256|ecp256|es256|curvep256|ec256|ec_prime256v1|ec_secp256r1|dh_group_19|brainpoolp256[rt]1|1\.2\.840\.10045\.3\.1\.7)\b",
        "256-bit elliptic curve (P-256/BrainpoolP256/CurveP256/EC_prime256v1/DH Group 19) referenced; excluded by NSA PP-26-4956 & Chrome 164 CA policy.",
        "Replace CA keys with P-384 / RSA-3072+ before Mar 15, 2027; adopt RFC 10024 hybrids, IKEv2 ECP-384 (dh20), and ML-DSA-87.",
    ),
    (
        "ecc-25519-standalone",
        "HIGH",
        "NSA PP-26-4956 / NIST IR 8547",
        r"\b(?:ed25519|x25519|curve25519|ed448|eddsa)\b(?!mlkem)",
        "Standalone Curve25519/Ed25519/X25519/EdDSA detected (flagged by NSA PP-26-4956).",
        "For key exchange, upgrade to RFC 10024 hybrid `X25519MLKEM768`; for signatures, plan ML-DSA migration.",
    ),
    (
        "ecc-bls12-381-pairing",
        "HIGH",
        "NSA PP-26-4956 / Botrel ePrint 2026/2831",
        r"\b(?:bls12[-_]?381)\b",
        "BLS12-381 pairing curve detected (255-bit prime subgroup r; STNFS 2^120.4 scalar ops).",
        "Track consensus/signature migration to post-quantum hash-based (leanXMSS / SLH-DSA) or ML-DSA.",
    ),
    (
        "ecc-secp256k1-standalone",
        "HIGH",
        "arXiv:2603.28846 / NSA PP-26-4956",
        r"\b(?:secp256k1|k-?256|es256k)\b",
        "secp256k1 curve detected (GLV endomorphism + <500k physical qubits in minutes under arXiv:2603.28846).",
        "Enforce hash-hidden keys (zero address reuse), RFC 6979, and post-quantum signature roadmap.",
    ),
    (
        "ecc-binary-or-legacy-curve",
        "CRITICAL",
        "NIST SP 800-186 / NSA PP-26-4956",
        r"\b(?:secp192[kr]1|prime192v[123]|p-?192|secp224[kr]1|p-?224|sect233[kr]1|k-?233|b-?233|prime239v[123])\b",
        "Deprecated legacy or binary elliptic curve (<256-bit or Weil-descent exposed) detected.",
        "Immediately remove and migrate to CNSA 2.0 (ML-KEM-1024 / ML-DSA-87) or P-384 interim bridge.",
    ),
    (
        "crypto-deprecated-dh-ike",
        "HIGH",
        "NSA PP-26-4956 Action 2 / RFC 8784",
        r"(?:\b(?:modp(?:768|1024|1536|2048)|modp1024s160|modp2048s(?:224|256)|ffdhe2048|ecp(?:192|224)|dh_group_(?:1|2|5|14|2[234])|diffie-hellman-group(?:1|2|5|14)-sha\d+|diffie-hellman-group-exchange-sha(?:1|256)|ssh-dss|ssh-rsa)\b|\bkeyexchange\s*=\s*ikev1\b|\bikev2\s*=\s*(?:no|never|permit|propose)\b|\bppk\s*=\s*(?:no|never|permit)\b|\bppk_required\s*=\s*(?:no|false|0)\b)",
        "Deprecated Diffie-Hellman / IKE group (incl. IKEv1, RFC 5114 groups 22-24, weak/disabled RFC 8784 PPK) or legacy SSH RSA/DSA/DH-GEX algorithm detected.",
        "Disable IKEv1 & deprecated DH/IKE/SSH algorithms; enforce IKEv2 ECP-384 (dh20) + mandatory RFC 8784 PPK, or OpenSSH mlkem768x25519-sha256 + ecdsa-sha2-nistp384.",
    ),
    (
        "jwt-unsafe-alg-policy",
        "CRITICAL",
        "RFC 8725 §3.1 / Plan B B4",
        r"(?:['\"]?alg['\"]?\s*:\s*(?:['\"]none['\"]|\bnone\b)|['\"]?alg['\"]?\s*=\s*['\"]none['\"]|['\"]?verify_?signature['\"]?\s*[:=]\s*['\"]?false['\"]?\b|\bjwt\.decode\((?:[^()]|\([^()]*\))*(?:\bverify\s*=\s*False\b|\bcomplete\s*:\s*true\b)|(?<![A-Za-z0-9_])['\"]?algorithms['\"]?\s*[:=]\s*[\[\(\{][^\]\)\}]*['\"]none['\"])",
        "Unauthenticated JWT `alg: none` or disabled signature verification (`verify_signature: false` / unverified decode) detected.",
        "Fail closed: reject `none`, enforce ES384/PS384 (RSA>=3072) or internal HS384 (>=48B) / HS512 (>=64B), and reject inline `jwk`/`jku`/`x5u`/`x5c` headers.",
    ),
    (
        "jwt-legacy-256-alg",
        "HIGH",
        "RFC 8725 / NSA PP-26-4956 / Plan B B4",
        r"\b(?:RS256|HS256|PS256)\b",
        "Legacy 256-bit JWS/JWT signing algorithm (`RS256`/`HS256`/`PS256`) detected.",
        "Upgrade external OIDC/JWKS tokens to `ES384`/`PS384` (RSA>=3072) or single-domain internal tokens to `HS384` (>=48B) / `HS512` (>=64B) with TTL <= 900s.",
    ),
    (
        "tls-legacy-protocol",
        "HIGH",
        "NSA PP-26-4956 Action 2",
        r"\b(?:tlsv1\.[012](?!\d)|tlsv1(?!\.\d)|tlsv1(?:\.[012])?_\d{4}|sslv[23]|protocol_tlsv1(?:_[12])?|VersionTLS1[012]|ELBSecurityPolicy-(?:201[1-6]-\d{2}|FS-2018-06|(?:TLS|FS)-1-[012]-[A-Za-z0-9-]+|TLS13-1-[012]-[A-Za-z0-9-]+))\b",
        "Legacy TLS/SSL protocol (< TLS 1.3, Traefik VersionTLS10-12, AWS ALB TLS<=1.2, or CloudFront TLSv1.2_2025/older) configured; blocks RFC 10024 PQ hybrid key agreement.",
        "Enforce TLS 1.3 minimum (`VersionTLS13`, `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`, CloudFront `TLSv1.3_2025`, or OpenSSL 3.5+ `MinProtocol = TLSv1.3`).",
    ),
    (
        "crypto-forbidden-symmetric-cipher",
        "CRITICAL",
        "NIST SP 800-131A Rev 2 / RFC 7465 / CNSA 2.0",
        r"(?<![A-Za-z0-9!])(?<![:,\s]-)(?:aes[-_/]?(?:128|192|256)?[-_/]?ecb|mode_ecb|des[-_]?ede3(?:[-_]?cbc)?|des[-_]?cbc3(?:[-_]?sha)?|3des(?:_ede_cbc)?|triple[-_]?des|rc4(?:[-_]?(?:128|sha|md5))?|arc4)(?![A-Za-z0-9])",
        "Forbidden non-AEAD or broken symmetric cipher (AES-ECB, 3DES/DES-EDE3/DES-CBC3, or RC4/ARC4) detected.",
        "Replace immediately with authenticated AES-256-GCM (FIPS 197 + SP 800-38D) or ChaCha20-Poly1305 on TLS 1.3.",
    ),
    (
        "crypto-weak-hash",
        "MEDIUM",
        "CNSA 2.0 / FIPS 180-4",
        r"\b(?:hashlib\.md5|hashlib\.sha1|hashlib\.new\(['\"](?:md5|sha1)['\"]\)|createHash\(['\"](?:md5|sha1)['\"]\)|sha1WithRSAEncryption|ecdsa-with-SHA1|hmac-sha1)\b",
        "Weak hash algorithm (MD5/SHA-1) detected in cryptographic context.",
        "Use SHA-384 or SHA-512 (CNSA 2.0) or SHA-256 minimum for non-NSS applications.",
    ),
    (
        "sec-hardcoded-private-key",
        "CRITICAL",
        "OWASP / omer-metin Cybersecurity Validations",
        r"-----BEGIN (?:EC |RSA |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
        "Hardcoded private key material detected in file.",
        "Remove private key from source control, rotate immediately, and use HSM/KMS or secrets vault.",
    ),
)

SCANNABLE_EXTENSIONS = {
    ".py", ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".php",
    ".rs", ".sol", ".cairo", ".java", ".kt", ".kts", ".cs", ".c", ".cpp", ".h",
    ".conf", ".cnf", ".cf", ".cfg", ".ini", ".ovpn", ".gitconfig", ".desc", ".rego", ".yaml", ".yml", ".json", ".hujson", ".toml", ".tf", ".hcl", ".nginx",
    ".env", ".sh", ".txt", ".properties", ".xml", ".pem", ".key", ".crt",
}

SCANNABLE_BASENAMES = {
    "sshd_config", "ssh_config", "Dockerfile", "swanctl.conf", "openssl.cnf", "kong.conf",
    "Makefile", "GNUmakefile", ".env", ".env.local", ".env.production",
    ".gitconfig", "gitconfig", "gpg.conf", "gpg-agent.conf", ".gitlab-ci.yml",
}

BINARY_KEY_EXTENSIONS = {".der", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".p8", ".pkcs8", ".pkcs12", ".bks"}

MAX_SCANNABLE_TEXT_BYTES = 2 * 1024 * 1024
_MAX_BINARY_INSPECT_BYTES = 4096
_MAX_LINE_SCAN_LEN = 65536
_LONG_LINE_CHUNK_SIZE = 32768
_LONG_LINE_CHUNK_OVERLAP = 512

_RAW_HEX_KEY_RE = re.compile(
    r"(?:(?<![0-9A-Za-z_])0x|(?<![0-9A-Fa-f]))([0-9A-Fa-f]{128}|[0-9A-Fa-f]{96}|[0-9A-Fa-f]{64})(?![0-9A-Fa-f])"
)
_HEX_SECRET_CTX_RE = re.compile(
    r"(?:priv|private|secret|seed|mnemonic|ppk|psk|wallet|eth_?key|btc_?key|signing_?key|hmac_?key|hs384|hs512|jwt_?secret|api_?secret|bearer)",
    re.IGNORECASE,
)
_PUBLIC_DIGEST_CTX_RE = re.compile(
    r"(?:sha[-_]?256|sha[-_]?384|sha[-_]?512|digest|checksum|fingerprint|commit|pubkey|public_?key|publickey|peer_?pub|feed_sha256|hash|merkle|txid|block)",
    re.IGNORECASE,
)
_EXPLICIT_SECRET_KEY_RE = re.compile(
    r"(?:private_?key|priv_?key|secret_?key|signing_?key|hmac_?key|jwt_?secret|api_?secret|wallet_?secret|client_?secret|master_?(?:key|secret|seed)|presharedkey|wg_?psk|wg_?private|eth_?private|eth_?key|btc_?key|mnemonic|seed_?phrase|\bppk\b|\bpsk\b|\bbearer\b)",
    re.IGNORECASE,
)
_NEXT_ASSIGN_RE = re.compile(r"\s+[A-Za-z_][A-Za-z0-9_]*\s*[=:]")
# Matches headerless standard/URL-safe Base64-encoded PEM (`LS0tLS1CRUdJTi`) or ASN.1 DER SEQUENCE (`M...` >= 36 chars,
# verified structurally by decoding the first bytes via `_detect_binary_key_container`).
_HEADERLESS_PEM_ASN1_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])((?:LS0tLS1CRUdJTi|M[A-Za-z0-9+/_-]{3})[A-Za-z0-9+/_-]{32,}={0,2})(?![A-Za-z0-9+/_=-])"
)
# Covers standard & URL-safe Base64 secrets from 32B unpadded (43 chars) up to 128B RFC 8784 PPKs (172-176 chars).
_SECRET_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{43,176}={0,2})(?![A-Za-z0-9+/_=-])"
)
_B64_SECRET_CTX_RE = re.compile(
    r"(?:priv|private|privatekey|presharedkey|secret|seed|mnemonic|ppk|psk|wg_?psk|signing_?key|hmac_?key|jwt_?secret|api_?secret|bearer|wallet)",
    re.IGNORECASE,
)
_B64_PUBLIC_CTX_RE = re.compile(
    r"(?:pubkey|public_?key|publickey|peer_?pub|sha[-_]?256|sha[-_]?384|sha[-_]?512|digest|checksum|fingerprint|integrity|sri|signature|feed_signature|cert)",
    re.IGNORECASE,
)
_PURE_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/_-]{16,80}={0,2}$")
_QUOTED_SINGLE_WORD_LINE_RE = re.compile(r"""^\s*(?:-\s*)?['"]([A-Za-z]{3,8})['"]\s*,?\s*$""")
_WORD_RUN_RE = re.compile(
    r"(?<![A-Za-z0-9_])((?:(?:\d{1,2}[.)]\s*)?['\"]?[A-Za-z]{3,8}['\"]?(?:[ \t,;]+(?:\d{1,2}[.)]\s*)?['\"]?[A-Za-z]{3,8}['\"]?){11,23}))(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
_MNEMONIC_CTX_RE = re.compile(
    r"(?:mnemonic|seed_?phrase|bip-?39|recovery|wallet|seed|passphrase)",
    re.IGNORECASE,
)
_NON_BIP39_STOPWORDS = frozenset({
    "the", "and", "for", "with", "this", "from", "into", "are", "was", "were",
    "has", "had", "not", "but", "your", "our", "its", "his", "her", "she",
    "that", "have", "been", "they", "their", "which", "would", "could",
})
# Balanced A-Z English BIP-39 anchor set (verified BIP-39 wordlist entries across all 26 letters).
_BIP39_ANCHOR_WORDS = frozenset({
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd", "abuse",
    "access", "account", "achieve", "acid", "acoustic", "acquire", "across", "action", "actor", "actual",
    "adapt", "address", "adjust", "admit", "adult", "advance", "advice", "aerobic", "affair", "afford",
    "afraid", "again", "agent", "agree", "ahead", "airport", "aisle", "alarm", "album", "alcohol",
    "alert", "alien", "allow", "almost", "alone", "alpha", "already", "alter", "always", "amateur",
    "amazing", "among", "amount", "amused", "analyst", "anchor", "ancient", "anger", "angle", "animal",
    "ankle", "announce", "annual", "another", "answer", "antenna", "antique", "anxiety", "apart", "apple",
    "approve", "april", "arctic", "arena", "argue", "armor", "around", "arrange", "arrest", "arrive",
    "arrow", "artist", "artwork", "aspect", "assault", "asset", "assist", "assume", "asthma", "athlete",
    "atom", "attack", "attend", "auction", "audit", "august", "author", "autumn", "average", "avocado",
    "avoid", "awake", "aware", "awesome", "awful", "awkward", "axis",
    "baby", "bachelor", "bacon", "badge", "balance", "balcony", "bamboo", "banana", "banner", "barrel",
    "basic", "basket", "battle", "beach", "beauty", "because", "become", "before", "begin", "behave",
    "behind", "believe", "below", "bench", "benefit", "better", "between", "beyond", "bicycle", "blanket",
    "cabin", "cable", "cactus", "camera", "camp", "canal", "cancel", "candy", "cannon", "canvas",
    "canyon", "capable", "capital", "captain", "carbon", "cargo", "carpet", "carry", "casino", "castle",
    "catalog", "catch", "category", "cattle", "caught", "cause", "caution", "ceiling", "celery", "cement",
    "census", "century", "cereal", "certain", "chair", "chalk", "champion", "change", "chaos", "chapter",
    "charge", "chase", "cheap", "check", "cheese", "cherry", "chest", "chicken", "chief", "child",
    "chimney", "choice", "choose", "chronic", "chuckle", "chunk", "cigar", "cinnamon", "circle", "citizen",
    "civil", "claim", "clap", "clarify", "claw", "clean", "clerk", "clever", "click", "client",
    "cliff", "climb", "clinic", "clock", "close", "cloth", "cloud", "clown", "cluster", "coach",
    "coconut", "coffee", "collect", "color", "column", "combine", "comfort", "comic", "common", "company",
    "concert", "conduct", "confirm", "congress", "connect", "consider", "control", "convince", "cookie", "copper",
    "coral", "corner", "correct", "cotton", "couch", "country", "couple", "course", "cousin", "cover",
    "coyote", "crack", "cradle", "craft", "cram", "crane", "crash", "crater", "crawl", "crazy",
    "cream", "credit", "creek", "cricket", "crime", "crisp", "critic", "cross", "crouch", "crowd",
    "crucial", "cruel", "cruise", "crumble", "crunch", "crush", "crystal", "culture", "cupboard", "curious",
    "current", "curtain", "curve", "cushion", "custom", "cycle",
    "damage", "damp", "dance", "danger", "daring", "daughter", "dawn", "debate", "debris", "decade",
    "december", "decide", "decline", "decorate", "decrease", "defense", "define", "degree", "delay", "deliver",
    "demand", "denial", "dentist", "depart", "depend", "deposit", "depth", "deputy", "derive", "describe",
    "desert", "design", "despair", "destroy", "detail", "detect", "develop", "device", "devote", "diagram",
    "diamond", "diary", "diesel", "differ", "digital", "dignity", "dilemma", "dinner", "dinosaur", "direct",
    "disagree", "discover", "disease", "dismiss", "display", "distance", "divert", "divide", "divorce", "dizzy",
    "doctor", "document", "dolphin", "domain", "donate", "donkey", "donor", "double", "dragon", "drama",
    "drastic", "dream", "dress", "drift", "drill", "drink", "drive", "during", "dynamic",
    "eager", "eagle", "early", "earth", "easily", "echo", "ecology", "economy", "editor", "educate",
    "effort", "either", "elbow", "elder", "electric", "elegant", "element", "elephant", "elevator", "elite",
    "embark", "embody", "embrace", "emerge", "emotion", "employ", "empower", "empty", "enable", "enact",
    "endorse", "enemy", "energy", "enforce", "engage", "engine", "enhance", "enjoy", "enlist", "enough",
    "enrich", "enroll", "ensure", "enter", "entire", "entry", "envelope", "episode", "equal", "equip",
    "erode", "erosion", "error", "erupt", "escape", "essay", "essence", "estate", "eternal", "ethics",
    "evidence", "evolve", "exact", "example", "excess", "exchange", "excite", "exclude", "excuse", "execute",
    "exercise", "exhaust", "exhibit", "exile", "exist", "exotic", "expand", "expect", "expire", "explain",
    "expose", "express", "extend", "extra", "eyebrow",
    "fabric", "faculty", "faith", "family", "famous", "fancy", "fantasy", "fashion", "father", "fatigue",
    "fault", "favorite", "feature", "february", "federal", "female", "fence", "festival", "fetch", "fever",
    "fiber", "fiction", "field", "figure", "filter", "final", "finger", "finish", "fiscal", "fitness",
    "flame", "flash", "flavor", "flight", "float", "flock", "floor", "flower", "fluid", "flush",
    "focus", "follow", "force", "forest", "forget", "fortune", "forum", "forward", "fossil", "foster",
    "fragile", "frame", "frequent", "fresh", "friend", "fringe", "front", "frost", "frown", "frozen",
    "fruit", "furnace", "fury", "future",
    "gadget", "galaxy", "gallery", "garage", "garbage", "garden", "garlic", "garment", "gather", "gauge",
    "general", "genius", "genre", "gentle", "genuine", "gesture", "ghost", "giant", "giggle", "ginger",
    "giraffe", "glacier", "glance", "glimpse", "globe", "gloom", "glory", "glove", "goddess", "golden",
    "goose", "gorilla", "gospel", "gossip", "govern", "grace", "grain", "grant", "grape", "grass",
    "gravity", "great", "green", "grid", "grief", "grocery", "group", "grunt", "guard", "guess",
    "guide", "guilt", "guitar",
    "habit", "hammer", "hamster", "hand", "happy", "harbor", "hard", "harsh", "harvest", "hazard",
    "health", "heart", "heavy", "hedgehog", "height", "hello", "helmet", "hidden", "history", "hobby",
    "hockey", "hollow", "honey", "horizon", "horror", "horse", "hospital", "hotel", "hover", "human",
    "humble", "humor", "hundred", "hungry", "hurdle", "hurry", "hybrid",
    "ice", "icon", "idea", "identify", "idle", "ignore", "illegal", "illness", "image", "imitate",
    "immense", "immune", "impact", "impose", "improve", "impulse", "inch", "include", "income", "increase",
    "index", "indicate", "indoor", "industry", "infant", "inflict", "inform", "inhale", "inherit", "initial",
    "inject", "injury", "inmate", "inner", "innocent", "input", "inquiry", "insane", "insect", "inside",
    "inspire", "install", "intact", "interest", "invest", "invite", "involve", "iron", "island", "isolate",
    "issue", "ivory",
    "jacket", "jaguar", "jealous", "jeans", "jelly", "jewel", "join", "journey", "judge", "juice",
    "jump", "jungle", "junior", "junk", "just", "kangaroo", "keen", "kernel", "kettle", "kidney",
    "kingdom", "kiss", "kitchen", "kite", "kitten", "kiwi", "knee", "knife", "knock", "know",
    "label", "labor", "ladder", "lady", "lamp", "language", "laptop", "large", "later", "latin",
    "laugh", "laundry", "lava", "lawn", "lawsuit", "layer", "lazy", "leader", "leaf", "learn",
    "leave", "lecture", "legal", "legend", "leisure", "lemon", "length", "lens", "leopard", "lesson",
    "letter", "level", "liar", "liberty", "library", "license", "life", "lift", "light", "limit",
    "link", "lion", "liquid", "list", "little", "live", "lizard", "load", "loan", "lobster",
    "local", "lock", "logic", "lonely", "long", "loop", "lottery", "loud", "lounge", "love",
    "loyal", "lucky", "luggage", "lumber", "lunar", "lunch", "luxury", "lyrics",
    "machine", "magic", "magnet", "maid", "mail", "main", "major", "make", "mammal", "manage",
    "mandate", "mango", "mansion", "manual", "maple", "marble", "march", "margin", "marine", "market",
    "marriage", "mask", "mass", "master", "match", "material", "math", "matrix", "matter", "maximum",
    "meadow", "mean", "measure", "meat", "mechanic", "medal", "media", "melody", "melt", "member",
    "memory", "mention", "menu", "mercy", "merge", "merit", "merry", "mesh", "message", "metal",
    "method", "middle", "midnight", "milk", "million", "mimic", "mind", "minimum", "minor", "minute",
    "miracle", "mirror", "misery", "miss", "mistake", "mixed", "mixture", "mobile", "model", "modify",
    "moment", "monitor", "monkey", "monster", "month", "moon", "moral", "more", "morning", "mosquito",
    "mother", "motion", "motor", "mountain", "mouse", "move", "movie", "much", "muffin", "mule",
    "multiply", "muscle", "museum", "mushroom", "music", "must", "mutual", "myself", "mystery", "myth",
    "naive", "name", "napkin", "narrow", "nasty", "nation", "nature", "near", "neck", "need",
    "negative", "neglect", "neither", "nephew", "nerve", "nest", "network", "neutral", "never", "news",
    "next", "nice", "night", "noble", "noise", "nominee", "noodle", "normal", "north", "nose",
    "notable", "note", "nothing", "notice", "novel", "nuclear", "number", "nurse",
    "oak", "obey", "object", "oblige", "obscure", "observe", "obtain", "obvious", "occur", "ocean",
    "october", "odor", "off", "offer", "office", "often", "oil", "okay", "olive", "olympic",
    "omit", "once", "onion", "online", "only", "open", "opera", "opinion", "oppose", "option",
    "orange", "orbit", "orchard", "order", "ordinary", "organ", "orient", "original", "orphan", "ostrich",
    "other", "outdoor", "outer", "output", "outside", "oval", "oven", "over", "owner", "oxygen",
    "oyster", "ozone",
    "pact", "paddle", "page", "pair", "palace", "palm", "panda", "panel", "panic", "panther",
    "paper", "parade", "parent", "park", "parrot", "party", "pass", "patch", "path", "patient",
    "patrol", "pattern", "pause", "pave", "payment", "peace", "peanut", "pear", "peasant", "pelican",
    "penalty", "pencil", "people", "pepper", "perfect", "permit", "person", "pet", "phone", "photo",
    "phrase", "physical", "piano", "picnic", "picture", "piece", "pig", "pigeon", "pill", "pilot",
    "pink", "pioneer", "pipe", "pistol", "pitch", "pizza", "place", "planet", "plastic", "plate",
    "play", "please", "pledge", "pluck", "plug", "plunge", "poem", "poet", "point", "polar",
    "pole", "police", "pond", "pony", "pool", "popular", "portion", "position", "possible", "post",
    "potato", "pottery", "poverty", "powder", "power", "practice", "praise", "predict", "prefer", "prepare",
    "present", "pretty", "prevent", "price", "pride", "primary", "print", "priority", "prison", "private",
    "prize", "problem", "process", "produce", "profit", "program", "project", "promote", "proof", "property",
    "prosper", "protect", "proud", "provide", "public", "pudding", "pull", "pulp", "pulse", "pumpkin",
    "punch", "pupil", "puppy", "purchase", "purity", "purpose", "purse", "push", "puzzle", "pyramid",
    "quality", "quantum", "quarter", "question", "quick", "quit", "quiz", "quote",
    "rabbit", "raccoon", "race", "rack", "radar", "radio", "rail", "rain", "raise", "rally",
    "ramp", "ranch", "random", "range", "rapid", "rare", "rate", "rather", "raven", "razor",
    "ready", "real", "reason", "rebel", "rebuild", "recall", "receive", "recipe", "record", "recycle",
    "reduce", "reflect", "reform", "refuse", "region", "regret", "regular", "reject", "relax", "release",
    "relief", "rely", "remain", "remember", "remind", "remove", "render", "renew", "rent", "reopen",
    "repair", "repeat", "replace", "report", "require", "rescue", "resemble", "resist", "resource", "response",
    "result", "retire", "retreat", "return", "reunion", "reveal", "review", "reward", "rhythm", "ribbon",
    "rice", "rich", "ride", "ridge", "rifle", "right", "rigid", "ring", "riot", "ripple",
    "risk", "ritual", "rival", "river", "road", "roast", "robot", "robust", "rocket", "romance",
    "roof", "rookie", "room", "rose", "rotate", "rough", "round", "route", "royal", "rubber",
    "rude", "rug", "rule", "runway", "rural",
    "sad", "saddle", "sadness", "safe", "sail", "salad", "salmon", "salon", "salt", "salute",
    "same", "sample", "sand", "satisfy", "satoshi", "sauce", "sausage", "save", "scale", "scan",
    "scare", "scatter", "scene", "scheme", "school", "science", "scissors", "scorpion", "scout", "scrap",
    "screen", "script", "scrub", "sea", "search", "season", "seat", "second", "secret", "section",
    "security", "seed", "seek", "segment", "select", "sell", "seminar", "senior", "sense", "sentence",
    "series", "service", "session", "settle", "setup", "seven", "shadow", "shaft", "shallow", "share",
    "shed", "shell", "sheriff", "shield", "shift", "shine", "ship", "shiver", "shock", "shoe",
    "shoot", "shop", "short", "shoulder", "shove", "shrimp", "shrug", "shuffle", "shy", "sibling",
    "sick", "side", "siege", "sight", "sign", "silent", "silk", "silly", "silver", "similar",
    "simple", "since", "sing", "siren", "sister", "situate", "six", "size", "skate", "sketch",
    "ski", "skill", "skin", "skirt", "skull", "slab", "slam", "sleep", "slender", "slice",
    "slide", "slight", "slim", "slogan", "slot", "slow", "slush", "small", "smart", "smile",
    "smoke", "smooth", "snack", "snake", "snap", "sniff", "snow", "soap", "soccer", "social",
    "sock", "soda", "soft", "solar", "soldier", "solid", "solution", "solve", "someone", "song",
    "soon", "sorry", "sort", "soul", "sound", "soup", "source", "south", "space", "spare",
    "spatial", "spawn", "speak", "special", "speed", "spell", "spend", "sphere", "spice", "spider",
    "spike", "spin", "spirit", "split", "spoil", "sponsor", "spoon", "sport", "spot", "spray",
    "spread", "spring", "spy", "square", "squeeze", "squirrel", "stable", "stadium", "staff", "stage",
    "stairs", "stamp", "stand", "start", "state", "stay", "steak", "steel", "stem", "step",
    "stereo", "stick", "still", "sting", "stock", "stomach", "stone", "stool", "story", "stove",
    "strategy", "street", "strike", "strong", "struggle", "student", "stuff", "stumble", "style", "subject",
    "submit", "subway", "success", "such", "sudden", "suffer", "sugar", "suggest", "suit", "summer",
    "sun", "sunny", "sunset", "super", "supply", "supreme", "sure", "surface", "surge", "surprise",
    "surround", "survey", "suspect", "sustain", "swallow", "swamp", "swap", "swarm", "swear", "sweet",
    "swift", "swim", "swing", "switch", "sword", "symbol", "symptom", "syrup", "system",
    "table", "tackle", "tag", "tail", "talent", "talk", "tank", "tape", "target", "task",
    "taste", "tattoo", "taxi", "teach", "team", "tell", "ten", "tenant", "tennis", "tent",
    "term", "test", "text", "thank", "theme", "then", "theory", "there", "thing", "thought",
    "thousand", "three", "thumb", "thunder", "ticket", "tide", "tiger", "tilt", "timber", "time",
    "tiny", "tip", "tired", "tissue", "title", "toast", "tobacco", "today", "toddler", "toe",
    "together", "toilet", "token", "tomato", "tomorrow", "tone", "tongue", "tonight", "tool", "tooth",
    "top", "topic", "topple", "torch", "tornado", "tortoise", "toss", "total", "tourist", "toward",
    "tower", "town", "toy", "track", "trade", "traffic", "tragic", "train", "transfer", "trap",
    "trash", "travel", "tray", "treat", "tree", "trend", "trial", "tribe", "trick", "trigger",
    "trim", "trip", "trophy", "trouble", "truck", "true", "truly", "trumpet", "trust", "truth",
    "try", "tube", "tuition", "tumble", "tuna", "tunnel", "turkey", "turn", "turtle", "twelve",
    "twenty", "twice", "twin", "twist", "two", "type", "typical",
    "ugly", "umbrella", "unable", "unaware", "uncle", "uncover", "under", "undo", "unfair", "unfold",
    "unhappy", "uniform", "unique", "unit", "universe", "unknown", "unlock", "until", "unusual", "unveil",
    "update", "upgrade", "uphold", "upon", "upper", "upset", "urban", "urge", "usage", "use",
    "used", "useful", "useless", "usual", "utility",
    "vacant", "vacuum", "vague", "valid", "valley", "valve", "van", "vanish", "vapor", "various",
    "vast", "vault", "vehicle", "velvet", "vendor", "venture", "venue", "verb", "verify", "version",
    "very", "vessel", "veteran", "viable", "vibrant", "vicious", "victory", "video", "view", "village",
    "vintage", "violin", "virtual", "virus", "visa", "visit", "visual", "vital", "vivid", "vocal",
    "voice", "void", "volcano", "volume", "vote", "voyage",
    "wage", "wagon", "wait", "walk", "wall", "walnut", "want", "warfare", "warm", "warrior",
    "wash", "wasp", "waste", "water", "wave", "way", "wealth", "weapon", "wear", "weasel",
    "weather", "web", "wedding", "weekend", "weird", "welcome", "west", "wet", "whale", "what",
    "wheat", "wheel", "when", "where", "whip", "whisper", "wide", "width", "wife", "wild",
    "will", "win", "window", "wine", "wing", "wink", "winner", "winter", "wire", "wisdom",
    "wise", "wish", "witness", "wolf", "woman", "wonder", "wood", "wool", "word", "work",
    "world", "worry", "worth", "wrap", "wreck", "wrestle", "wrist", "write", "wrong",
    "yard", "year", "yellow", "you", "young", "youth",
    "zebra", "zero", "zone", "zoo",
})

_STATEFUL_HASHSIG_RE = re.compile(r"\b(?:lms|hss|xmss|xmssmt)\b", re.IGNORECASE)
_HSM_GUARD_RE = re.compile(
    r"\b(?:hsm|pkcs11|pkcs#11|tpm|monotonic[-_ ]?counter|nv[-_ ]?counter|hardware[-_ ]?state|cloudhsm|yubihsm)\b",
    re.IGNORECASE,
)
_SHARED_HMAC_ALG_RE = re.compile(r"\b(?:hs384|hs512|hmac[-_]?sha[-_]?(?:384|512))\b", re.IGNORECASE)
_MULTI_VERIFIER_CTX_RE = re.compile(
    r"\b(?:jwks|jwks_uri|verifier_services|shared_secret|microservice|microservices|external_verifier|public_verifier)\b",
    re.IGNORECASE,
)
_PUBLIC_PEM_BEGIN_RE = re.compile(r"^-----BEGIN (CERTIFICATE|PUBLIC KEY|CERTIFICATE REQUEST|X509 CRL|PKCS7)-----$")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


def _split_pem_blocks(pem_text: str) -> List[str]:
    # L2-M1 fix: Support CERTIFICATE, TRUSTED CERTIFICATE, and X509 CERTIFICATE PEM headers.
    return re.findall(
        r"-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----.*?-----END (?:TRUSTED |X509 )?CERTIFICATE-----",
        pem_text,
        flags=re.S,
    )


def _strip_line_comment(line: str, *, is_properties: bool = False, is_ovpn: bool = False) -> str:
    """Strip full-line AND inline `#` / `//` (and OpenVPN `;`) comments outside quoted strings and URLs (`://`)."""
    stripped = line.lstrip()
    if (
        stripped.startswith(("#", "//", "/*", "*"))
        or (is_properties and stripped.startswith("!"))
        or (is_ovpn and stripped.startswith(";"))
    ):
        return ""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and (in_single or in_double) and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "#" or (is_ovpn and ch == ";"):
                return line[:i]
            if ch == "/" and i + 1 < n and line[i + 1] == "/":
                # Preserve URLs like https://...
                if i == 0 or line[i - 1] != ":":
                    return line[:i]
        i += 1
    return line


def _parse_single_cert_openssl(pem_block: str, position: int) -> CertSummary:
    """Parse one X.509 PEM certificate safely using local OpenSSL."""
    proc = subprocess.run(
        ["openssl", "x509", "-noout", "-text"],
        input=pem_block,
        capture_output=True,
        text=True,
        check=True,
    )
    txt = proc.stdout

    def grab(pattern: str, default: str = "unknown") -> str:
        m = re.search(pattern, txt)
        return m.group(1).strip() if m else default

    ver_str = grab(r"Version:\s*(\d+)", "3")
    x509_ver = int(ver_str) if ver_str.isdigit() else 3
    subject = grab(r"Subject:\s*(.+)")
    issuer = grab(r"Issuer:\s*(.+)")
    sig_alg = grab(r"Signature Algorithm:\s*(.+)")
    pub_alg = grab(r"Public Key Algorithm:\s*(.+)")

    # H2 fix: When Signature Algorithm is rsassaPss, capture Hash Algorithm & Mask Algorithm!
    if "rsassapss" in sig_alg.lower():
        pss_hash = grab(r"Hash Algorithm:\s*([^\n]+)", "sha1 (default)")
        sig_alg = f"{sig_alg} ({pss_hash})"

    # C2 fix: Parse CA:TRUE strictly inside the X509v3 Basic Constraints extension block,
    # NEVER across Subject/CN! Also detect explicit Key Usage: Certificate Sign and v1 roots.
    bc_match = re.search(
        r"X509v3 Basic Constraints:(?:\s*critical)?\s*\n\s*([^\n]+)",
        txt,
    )
    bc_val = bc_match.group(1).strip() if bc_match else ""
    ku_match = re.search(
        r"X509v3 Key Usage:(?:\s*critical)?\s*\n\s*([^\n]+)",
        txt,
    )
    ku_val = ku_match.group(1).strip() if ku_match else ""

    if bc_val:
        is_ca = "CA:TRUE" in bc_val
    else:
        # X.509 v1 or missing Basic Constraints: self-signed cert or Key Usage Certificate Sign => treat as CA!
        is_ca = (subject == issuer and subject != "unknown") or ("Certificate Sign" in ku_val)

    curve_or_bits = "unknown"
    pub_up = pub_alg.upper()
    if "ID-ECPUBLICKEY" in pub_up or "EC" in pub_up:
        nist_name = grab(r"NIST CURVE:\s*([^\s]+)", "")
        asn1_oid = grab(r"ASN1 OID:\s*([^\s]+)", "")
        bits = grab(r"Public-Key:\s*\((\d+)\s*bit\)", "")
        if nist_name:
            curve_or_bits = nist_name
        elif asn1_oid:
            curve_or_bits = asn1_oid
        elif bits:
            curve_or_bits = f"EC-explicit-{bits}"
        else:
            curve_or_bits = "EC-unknown"
    elif "RSAENCRYPTION" in pub_up or "RSA" in pub_up:
        bits = grab(r"Public-Key:\s*\((\d+)\s*bit\)", "0")
        curve_or_bits = f"RSA-{bits}"
    elif "DSAENCRYPTION" in pub_up or pub_up == "DSA":
        bits = grab(r"Public-Key:\s*\((\d+)\s*bit\)", "0")
        curve_or_bits = f"DSA-{bits}"
    elif "ED25519" in pub_up:
        curve_or_bits = "Ed25519"
    elif "ED448" in pub_up:
        curve_or_bits = "Ed448"
    elif "ML-DSA" in pub_up or "DILITHIUM" in pub_up or "SLH-DSA" in pub_up:
        curve_or_bits = pub_alg

    return CertSummary(
        position=position,
        subject=subject,
        issuer=issuer,
        is_ca=is_ca,
        key_algorithm=pub_alg,
        curve_or_bits=curve_or_bits,
        signature_algorithm=sig_alg,
        x509_version=x509_ver,
    )


def _classify_cert_key(curve_or_bits: str) -> Tuple[str, Optional[int]]:
    """Classify parsed cert key into strict allowlist vs disallowed buckets."""
    c_low = curve_or_bits.lower()
    if any(tok in c_low for tok in ("p-384", "secp384r1", "p-521", "secp521r1")):
        return ("ALLOWED_ECC_INTERIM", 384 if "384" in c_low else 521)
    if any(tok in c_low for tok in ("ml-dsa", "dilithium", "slh-dsa")):
        return ("ALLOWED_PQC", None)
    if c_low.startswith("rsa-"):
        bits = int(c_low.split("-")[1]) if c_low.split("-")[1].isdigit() else 0
        return ("ALLOWED_RSA_INTERIM" if bits >= 3072 else "WEAK_RSA", bits)
    if any(tok in c_low for tok in ("p-256", "prime256v1", "secp256r1")):
        return ("P256", 256)
    if "ed25519" in c_low or "ed448" in c_low:
        return ("EDDSA", 255 if "25519" in c_low else 448)
    if c_low.startswith("dsa-"):
        bits = int(c_low.split("-")[1]) if c_low.split("-")[1].isdigit() else 0
        return ("DSA", bits)
    return ("DISALLOWED_OR_UNKNOWN", None)


def audit_pem_chain(pem_path: Union[Path, str]) -> Dict[str, object]:
    """Audit an X.509 PEM certificate chain (Path or inline PEM string) using a strict allowlist (Chrome 164 & NSA PP-26-4956)."""
    if isinstance(pem_path, str):
        if "-----BEGIN " in pem_path:
            pem_text = pem_path
            chain_label = "inline.pem"
            chain_file_repr = "inline.pem"
        else:
            p_obj = Path(pem_path)
            pem_text = p_obj.read_text(encoding="utf-8")
            chain_label = p_obj.name
            chain_file_repr = str(p_obj)
    else:
        pem_text = pem_path.read_text(encoding="utf-8")
        chain_label = pem_path.name
        chain_file_repr = str(pem_path)

    blocks = _split_pem_blocks(pem_text)
    if not blocks:
        raise ValueError(f"No PEM CERTIFICATE blocks found in {chain_file_repr}")

    raw_certs = [_parse_single_cert_openssl(blk, idx) for idx, blk in enumerate(blocks)]
    # L2-H1 fix: Promote ANY certificate that issued a different certificate in the chain,
    # regardless of ordering (handles leaf-first, root-first, or intermediate-first chains).
    certs: List[CertSummary] = []
    for c in raw_certs:
        issued_another = (
            c.subject != "unknown"
            and any(other.position != c.position and other.issuer == c.subject for other in raw_certs)
        )
        promoted_ca = c.is_ca or issued_another
        certs.append(
            CertSummary(
                position=c.position,
                subject=c.subject,
                issuer=c.issuer,
                is_ca=promoted_ca,
                key_algorithm=c.key_algorithm,
                curve_or_bits=c.curve_or_bits,
                signature_algorithm=c.signature_algorithm,
                x509_version=c.x509_version,
            )
        )

    findings: List[AuditFinding] = []
    per_cert_chrome_ok: Dict[int, bool] = {}
    per_cert_pp26_ok: Dict[int, bool] = {}

    for cert in certs:
        loc = f"{chain_label}[cert#{cert.position}:{cert.subject}]"
        key_class, bits = _classify_cert_key(cert.curve_or_bits)
        cert_findings: List[AuditFinding] = []

        # 1. Key algorithm allowlist checks (C1 fix: fail-closed on P-224, P-192, secp256k1, EC-explicit, DSA, unknown!)
        if key_class == "P256":
            if cert.is_ca:
                cert_findings.append(
                    AuditFinding(
                        rule_id="chrome164-p256-ca-distrust",
                        severity="CRITICAL",
                        standard="Google Chrome 164 (Mar 15, 2027 00:00 UTC) / NSA PP-26-4956",
                        location=loc,
                        summary="CA certificate uses ECDSA P-256 key; Chrome 164 blocks this chain on Mar 15, 2027.",
                        remediation="Re-chain to a P-384 or RSA >= 3072 CA before Mar 15, 2027, and plan ML-DSA CA transition.",
                        matched_token=cert.curve_or_bits,
                    )
                )
            else:
                cert_findings.append(
                    AuditFinding(
                        rule_id="pp26-4956-p256-leaf",
                        severity="HIGH",
                        standard="NSA PP-26-4956 Action 1 / Chrome 164 Guidance",
                        location=loc,
                        summary="Leaf certificate uses ECDSA P-256 (flagged by NSA PP-26-4956; Chrome strongly advises migrating).",
                        remediation="Rotate leaf key to P-384 / RSA-3072+ as interim step and prepare ML-DSA-87 certificates.",
                        matched_token=cert.curve_or_bits,
                    )
                )
        elif key_class == "EDDSA":
            cert_findings.append(
                AuditFinding(
                    rule_id="pp26-4956-eddsa-flagged",
                    severity="CRITICAL" if cert.is_ca else "HIGH",
                    standard="NSA PP-26-4956 Action 1",
                    location=loc,
                    summary=f"Certificate uses {cert.curve_or_bits} (EdDSA is explicitly flagged as non-CNSA).",
                    remediation="Use P-384/RSA-3072+ interim roots for NSS compatibility and migrate to ML-DSA-87.",
                    matched_token=cert.curve_or_bits,
                )
            )
        elif key_class == "WEAK_RSA":
            cert_findings.append(
                AuditFinding(
                    rule_id="pp26-4956-rsa-below-3072",
                    severity="CRITICAL" if cert.is_ca else "HIGH",
                    standard="NSA PP-26-4956 Action 3 / CNSA 1.0",
                    location=loc,
                    summary=f"RSA-{bits} key is below the NSA PP-26-4956 Action 3 baseline of RSA-3072.",
                    remediation="Upgrade to RSA-3072/4096 or P-384 interim root, then transition to ML-DSA-87.",
                    matched_token=cert.curve_or_bits,
                )
            )
        elif key_class == "DSA":
            cert_findings.append(
                AuditFinding(
                    rule_id="pp26-4956-dsa-disallowed",
                    severity="CRITICAL",
                    standard="NSA PP-26-4956 Action 1 / Chrome Root Policy",
                    location=loc,
                    summary=f"Certificate uses disallowed DSA key ({cert.curve_or_bits}).",
                    remediation="Immediately replace DSA certificate with P-384 / RSA-3072+ interim or ML-DSA-87.",
                    matched_token=cert.curve_or_bits,
                )
            )
        elif key_class == "DISALLOWED_OR_UNKNOWN":
            cert_findings.append(
                AuditFinding(
                    rule_id="pp26-4956-unapproved-key-curve",
                    severity="CRITICAL" if cert.is_ca else "HIGH",
                    standard="NSA PP-26-4956 Action 1 / Chrome 164 Allowlist",
                    location=loc,
                    summary=(
                        f"Certificate uses unapproved/weak/explicit key `{cert.curve_or_bits}` "
                        f"({cert.key_algorithm}) outside strict allowlist (P-384, P-521, RSA>=3072, ML-DSA)."
                    ),
                    remediation="Replace with P-384 / RSA-3072+ interim key or CNSA 2.0 ML-DSA-87.",
                    matched_token=cert.curve_or_bits,
                )
            )
        elif key_class in ("ALLOWED_ECC_INTERIM", "ALLOWED_RSA_INTERIM"):
            cert_findings.append(
                AuditFinding(
                    rule_id="nist-ir8547-classical-stopgap",
                    severity="INFO",
                    standard="NIST IR 8547 (Oct 27, 2026) / CNSA 2.0",
                    location=loc,
                    summary=f"Certificate key ({cert.curve_or_bits}) is acceptable as an interim stopgap only (deprecated >2030, disallowed >2035).",
                    remediation="Stand up parallel ML-DSA-87 / CNSA 2.0 PKI roots per NSA PP-26-4956 Action 3.",
                    matched_token=cert.curve_or_bits,
                )
            )

        # 2. Weak signature hash check (including RSA-PSS SHA-1 — H2 fix!)
        if re.search(r"sha1|md5", cert.signature_algorithm, re.I):
            cert_findings.append(
                AuditFinding(
                    rule_id="cert-weak-sig-hash",
                    severity="CRITICAL",
                    standard="CNSA 2.0 / WebPKI Baseline",
                    location=loc,
                    summary=f"Certificate signed with weak hash algorithm: {cert.signature_algorithm}.",
                    remediation="Re-issue certificate using SHA-384 / SHA-512 or ML-DSA.",
                    matched_token=cert.signature_algorithm,
                )
            )

        findings.extend(cert_findings)
        # L2-H3 fix: Chrome 164 / Root Program fails on ANY CA with P-256, EdDSA, DSA,
        # RSA < 2048, explicit/unapproved curves, or any cert with SHA-1/MD5 signature.
        ca_rsa_below_2048 = cert.is_ca and key_class == "WEAK_RSA" and (bits is None or bits < 2048)
        per_cert_chrome_ok[cert.position] = not (
            ca_rsa_below_2048
            or any(
                (cert.is_ca and f.rule_id in (
                    "chrome164-p256-ca-distrust",
                    "pp26-4956-eddsa-flagged",
                    "pp26-4956-dsa-disallowed",
                    "pp26-4956-unapproved-key-curve",
                ))
                or f.rule_id == "cert-weak-sig-hash"
                for f in cert_findings
            )
        )
        per_cert_pp26_ok[cert.position] = not any(
            f.severity in ("CRITICAL", "HIGH") for f in cert_findings
        )

    chrome164_pass = all(per_cert_chrome_ok.values())
    pp26_interim_pass = all(per_cert_pp26_ok.values())
    return {
        "epistemic_tag": "OFFICIAL_POLICY",
        "chain_file": chain_file_repr,
        "certificates": [
            {
                **asdict(c),
                "chrome_164_compliant": per_cert_chrome_ok[c.position],
                "nsa_pp26_4956_interim_compliant": per_cert_pp26_ok[c.position],
            }
            for c in certs
        ],
        "chrome_164_mar2027_compliant": chrome164_pass,
        "chrome_164_ready": chrome164_pass,
        "nsa_pp26_4956_interim_compliant": pp26_interim_pass,
        "pp26_4956_compliant": pp26_interim_pass,
        "findings": [asdict(f) for f in findings],
    }


def _shannon_entropy(s: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not s:
        return 0.0
    n = len(s)
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((cnt / n) * math.log2(cnt / n) for cnt in counts.values())


def _asn1_seq_inner_offset(data: bytes) -> Optional[int]:
    """Return byte offset of inner DER/BER content inside an ASN.1 SEQUENCE (0x30)."""
    if len(data) < 4 or data[0] != 0x30:
        return None
    length_byte = data[1]
    if length_byte < 0x80:
        return 2
    if length_byte == 0x80:
        return 2  # BER indefinite length (used by some PKCS#12 containers)
    num_len_bytes = length_byte & 0x7F
    if num_len_bytes > 4 or len(data) < 2 + num_len_bytes:
        return None
    return 2 + num_len_bytes


def _asn1_read_tlv_header(data: bytes, pos: int) -> Optional[Tuple[int, int, Optional[int]]]:
    """Parse ASN.1 DER/BER tag + length at `pos`. Returns `(tag, val_start, val_len_or_none)`."""
    if pos + 2 > len(data):
        return None
    tag = data[pos]
    lb = data[pos + 1]
    if lb < 0x80:
        return tag, pos + 2, lb
    if lb == 0x80:
        return tag, pos + 2, None  # BER indefinite length
    nlen = lb & 0x7F
    if nlen > 4 or pos + 2 + nlen > len(data):
        return None
    vlen = int.from_bytes(data[pos + 2 : pos + 2 + nlen], "big")
    return tag, pos + 2 + nlen, vlen


def _detect_binary_key_container(head: bytes, ext: str = "") -> Optional[str]:
    """Structurally inspect binary header bytes (extension-agnostic) for private-key containers.

    Detects JKS/JCEKS, KeePass KDBX, PKCS#8 PrivateKeyInfo (ANY algorithm OID incl. RSA/RSA-PSS/
    ECDSA/Ed25519/Ed448/X25519/X448/ML-DSA/ML-KEM/SLH-DSA), PKCS#8 EncryptedPrivateKeyInfo (PBES2/PBE),
    SEC1 ECPrivateKey, PKCS#1 RSAPrivateKey, and PKCS#12 PFX, while excluding public X.509 certs & SPKI.
    """
    if not head:
        return None
    if head.startswith(b"\xfe\xed\xfe\xed") or head.startswith(b"\xce\xce\xce\xce"):
        return "Java KeyStore (JKS/JCEKS)"
    if head.startswith(b"\x03\xd9\xa2\x9a"):
        return "KeePass KDBX database"

    outer = _asn1_read_tlv_header(head, 0)
    if outer is None or outer[0] != 0x30:
        return None
    inner_pos = outer[1]
    c1 = _asn1_read_tlv_header(head, inner_pos)
    if c1 is None:
        return None
    c1_tag, c1_val_start, c1_len = c1

    # 1. PKCS#12 PFX: SEQUENCE { INTEGER(3), SEQUENCE { OID(1.2.840.113549.1.7.1) ... } }
    if c1_tag == 0x02 and c1_len == 1 and c1_val_start + 1 <= len(head) and head[c1_val_start] == 0x03:
        if b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01" in head[:96]:
            return "ASN.1 PKCS#12 (PFX) container"
    if ext in (".p12", ".pfx") and b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01" in head[:96]:
        return "ASN.1 PKCS#12 (PFX) container"

    # 2. PKCS#8 EncryptedPrivateKeyInfo: SEQUENCE { SEQUENCE { OID(PBES2 / PKCS#5 / PKCS#12 PBE) ... }, OCTET STRING }
    if c1_tag == 0x30 and c1_len is not None:
        alg_slice = head[c1_val_start : c1_val_start + min(c1_len, 96)]
        pbe_prefixes = (
            b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d",  # PBES2 (1.2.840.113549.1.5.13)
            b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x05",      # PKCS#5 pbeWith* (1.2.840.113549.1.5.*)
            b"\x06\x0a\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01",  # PKCS#12 PBE (1.2.840.113549.1.12.1.*)
        )
        if any(p in alg_slice for p in pbe_prefixes):
            c2_pos = c1_val_start + c1_len
            c2 = _asn1_read_tlv_header(head, c2_pos)
            if c2 is not None and c2[0] == 0x04 and (c2[2] is None or c2[2] >= 16):
                return "ASN.1 PKCS#8 EncryptedPrivateKeyInfo"

    # 3. Structural PKCS#8 PrivateKeyInfo (v0 or v1): SEQUENCE { INTEGER(0|1), SEQUENCE { OID ... }, OCTET STRING (>=16B) }
    #    Note: Public X.509 Certificates & SubjectPublicKeyInfo start with SEQUENCE (0x30), NOT INTEGER (0x02).
    if c1_tag == 0x02 and c1_len == 1 and c1_val_start + 1 <= len(head) and head[c1_val_start] in (0x00, 0x01):
        ver = head[c1_val_start]
        c2_pos = c1_val_start + 1
        c2 = _asn1_read_tlv_header(head, c2_pos)
        if c2 is not None:
            c2_tag, c2_val_start, c2_len = c2
            # 3a. PKCS#8 PrivateKeyInfo: child 2 is AlgorithmIdentifier SEQUENCE starting with OID (0x06), child 3 is OCTET STRING (0x04)
            if c2_tag == 0x30 and c2_len is not None and c2_len >= 5 and c2_val_start < len(head) and head[c2_val_start] == 0x06:
                c3_pos = c2_val_start + c2_len
                c3 = _asn1_read_tlv_header(head, c3_pos)
                if c3 is not None and c3[0] == 0x04 and (c3[2] is None or c3[2] >= 16):
                    return "ASN.1 PKCS#8 PrivateKeyInfo"
                # Truncated base64 prefix check (e.g. first 36-48 bytes of a PKCS#8 header where c3 starts past decoded prefix)
                if c3_pos >= len(head) and len(head) >= 24:
                    alg_slice = head[c2_val_start : min(len(head), c2_val_start + c2_len)]
                    known_key_oids = (
                        b"\x2a\x86\x48\xce\x3d\x02\x01",          # id-ecPublicKey
                        b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01",  # rsaEncryption
                        b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a",  # id-RSASSA-PSS
                        b"\x2b\x65\x6e",                          # X25519
                        b"\x2b\x65\x6f",                          # X448
                        b"\x2b\x65\x70",                          # Ed25519
                        b"\x2b\x65\x71",                          # Ed448
                        b"\x2a\x86\x48\xce\x38\x04\x01",          # id-dsa
                        b"\x60\x86\x48\x01\x65\x03\x04\x03",      # NIST ML-DSA / SLH-DSA
                        b"\x60\x86\x48\x01\x65\x03\x04\x04",      # NIST ML-KEM
                    )
                    if any(oid in alg_slice for oid in known_key_oids):
                        return "ASN.1 PKCS#8 PrivateKeyInfo"
            # 3b. SEC1 ECPrivateKey: SEQUENCE { INTEGER(1), OCTET STRING (16..96B), ... }
            if ver == 0x01 and c2_tag == 0x04 and c2_len is not None and 16 <= c2_len <= 96:
                return "ASN.1 SEC1 ECPrivateKey"
            # 3c. PKCS#1 RSAPrivateKey: SEQUENCE { INTEGER(0), INTEGER(modulus >= 64B), ... }
            if ver == 0x00 and c2_tag == 0x02 and c2_len is not None and c2_len >= 64:
                return "ASN.1 PKCS#1 RSAPrivateKey"
    return None


def _is_scannable_file(path: Path) -> bool:
    name = path.name
    return (
        path.suffix.lower() in SCANNABLE_EXTENSIONS
        or name in SCANNABLE_BASENAMES
        or name.startswith("Dockerfile")
        or name.startswith(".env")
        or (name.lower() == "config" and path.parent.name.lower() in {".ssh", "ssh"})
    )


def _is_binary_key_file(path: Path) -> bool:
    return path.suffix.lower() in BINARY_KEY_EXTENSIONS


def _find_closed_public_pem_body_lines(lines: List[str]) -> set:
    """Return 1-based line numbers strictly inside verified closed multi-line PUBLIC PEM blocks.

    Never skips private-key blocks, arbitrary `-----BEGIN NOTE-----` comments, single-line escaped PEMs,
    unclosed banners, or fake `-----BEGIN CERTIFICATE-----` blocks wrapping ASN.1/PEM private keys
    (closing Loop 1 CRITICAL #1 & Loop 2 HIGH-1).
    """
    skip_lines: set = set()
    n = len(lines)
    i = 0
    while i < n:
        m = _PUBLIC_PEM_BEGIN_RE.match(lines[i].strip())
        if not m:
            i += 1
            continue
        end_marker = f"-----END {m.group(1)}-----"
        j = i + 1
        limit = min(n, i + 258)
        closed_at = -1
        while j < limit:
            st = lines[j].strip()
            if st == end_marker:
                closed_at = j
                break
            if not st or not re.fullmatch(r"[A-Za-z0-9+/=]+", st):
                break
            j += 1
        if closed_at > i:
            joined_body = "".join(lines[k].strip() for k in range(i + 1, closed_at))
            # Loop 2 HIGH-1: Refuse to skip fake public PEM wrappers hiding PKCS#8/SEC1/PKCS#1/PEM private keys!
            if _decode_headerless_b64_private_key(joined_body) is None:
                for k in range(i + 1, closed_at + 1):
                    skip_lines.add(k)
                skip_lines.add(closed_at + 1)
            i = closed_at + 1
        else:
            i += 1
    return skip_lines


def _local_field_context(chunk: str, start: int, end: int) -> Tuple[str, str]:
    """Extract local `(left_ctx, right_ctx)` stripping trailing `#`/`//`/`/*` comments & next assignments."""
    left_slice = chunk[max(0, start - 96) : start]
    for sep in (",", ";", "{", "}", "\n"):
        idx = left_slice.rfind(sep)
        if idx != -1:
            left_slice = left_slice[idx + 1 :]
    right_slice = chunk[end : min(len(chunk), end + 48)]
    for sep in (",", ";", "{", "}", "\n", "#", "//", "/*"):
        idx = right_slice.find(sep)
        if idx != -1:
            right_slice = right_slice[:idx]
    nm = _NEXT_ASSIGN_RE.search(right_slice)
    if nm is not None:
        right_slice = right_slice[: nm.start()]
    return left_slice, right_slice


def _iter_line_chunks(line: str) -> List[str]:
    """Yield overlapping bounded chunks so lines >65 KiB are still fully scanned without ReDoS."""
    if len(line) <= _MAX_LINE_SCAN_LEN:
        return [line]
    chunks: List[str] = []
    step = _LONG_LINE_CHUNK_SIZE - _LONG_LINE_CHUNK_OVERLAP
    pos = 0
    while pos < len(line):
        chunks.append(line[pos : pos + _LONG_LINE_CHUNK_SIZE])
        if pos + _LONG_LINE_CHUNK_SIZE >= len(line):
            break
        pos += step
    return chunks


def _decode_headerless_b64_private_key(b64_blob: str) -> Optional[str]:
    """Verify if a headerless standard/URL-safe Base64 blob decodes to a PEM or ASN.1 private-key container."""
    clean = re.sub(r"\s+", "", b64_blob).replace("-", "+").replace("_", "/")
    if len(clean) < 36:
        return None
    sample = clean[:256]
    pad = (-len(sample)) % 4
    try:
        decoded = base64.b64decode(sample + ("=" * pad), validate=False)
    except Exception:
        return None
    if len(decoded) < 16:
        return None
    if b"-----BEGIN " in decoded:
        if b"PRIVATE KEY" in decoded:
            return "Headerless Base64-encoded PEM private key"
        return None
    return _detect_binary_key_container(decoded, ".der")


def _mask_secret_token(token: str) -> str:
    if len(token) <= 16:
        return f"{token[:6]}...[REDACTED:{len(token)}]"
    return f"{token[:12]}...[REDACTED:{len(token)}]"


def _validate_live_host_port(host: str, port: int, timeout: float) -> Tuple[str, Optional[str]]:
    if not isinstance(host, str) or not host or host.startswith("-"):
        raise ValueError(f"Invalid host identifier: {host!r}")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in host):
        raise ValueError(f"Invalid whitespace/control characters in host: {host!r}")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Port must be an integer in 1..65535, got {port!r}")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0.0:
        raise ValueError(f"Timeout must be a positive finite float, got {timeout!r}")

    bare = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
    if "%" in bare:
        raise ValueError(f"IPv6 scope/zone identifiers are not permitted: {host!r}")
    try:
        ip_obj = ipaddress.ip_address(bare)
        # RFC 6066 §3: literal IPv4 and IPv6 addresses MUST NOT be sent in TLS SNI (`-servername`)
        if ip_obj.version == 6:
            return f"[{ip_obj.compressed}]:{port}", None
        return f"{ip_obj.compressed}:{port}", None
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(host):
        raise ValueError(f"Invalid RFC 1123 hostname or IP address: {host!r}")
    return f"{host}:{port}", host


def audit_live_upstream_tls_cert(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Connect out-of-band to `(host, port)` via `openssl s_client`, extract post-ServerHello PEM chain, and audit it.

    Closes the Zero-TLS-Termination blind spot without touching server private keys.
    Fails closed on timeouts, unreachable endpoints, or missing certificate chains.
    """
    connect_target, servername = _validate_live_host_port(host, port, timeout)
    cmd = ["openssl", "s_client", "-showcerts"]
    if servername:
        cmd.extend(["-servername", servername])
    cmd.extend(["-connect", connect_target])

    try:
        proc = subprocess.run(
            cmd,
            input="",
            capture_output=True,
            text=True,
            timeout=float(timeout),
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Timed out retrieving upstream TLS certificate chain from {connect_target}") from exc
    except OSError as exc:
        raise RuntimeError(f"Failed executing openssl s_client against {connect_target}: {exc}") from exc

    combined = proc.stdout + "\n" + proc.stderr
    raw_blocks = _split_pem_blocks(combined)
    pems: List[str] = []
    seen_pems = set()
    for blk in raw_blocks:
        if blk not in seen_pems:
            seen_pems.add(blk)
            pems.append(blk)

    if not pems:
        raise RuntimeError(f"Failed to retrieve X.509 certificate chain from {connect_target}")

    with tempfile.TemporaryDirectory(prefix="socrate_upstream_tls_") as td:
        chain_file = Path(td) / "upstream_chain.pem"
        chain_file.write_text("\n".join(pems) + "\n", encoding="utf-8")
        chain_audit = audit_pem_chain(chain_file)

    chrome_ok = bool(chain_audit["chrome_164_mar2027_compliant"])
    pp26_ok = bool(chain_audit["nsa_pp26_4956_interim_compliant"])
    blocking_reasons = [
        f"{f['rule_id']} ({f['severity']}): {f['summary']}"
        for f in chain_audit.get("findings", [])
        if str(f.get("severity", "")).upper() in ("CRITICAL", "HIGH")
    ]
    if not (chrome_ok and pp26_ok) and not blocking_reasons:
        blocking_reasons.append("Upstream TLS certificate chain failed Chrome 164 / NSA PP-26-4956 compliance")

    return {
        "epistemic_tag": "OFFICIAL_POLICY",
        "host": host,
        "port": port,
        "compliant": bool(chrome_ok and pp26_ok),
        "blocking_reasons": blocking_reasons,
        "chain_audit": chain_audit,
    }


# REX-002: Secret/key-leak and post-restore sentinel rules are NEVER suppressible via .cryptoshieldignore or inline comments!
NON_SUPPRESSIBLE_RULES = frozenset({
    "sec-hardcoded-private-key",
    "sec-raw-hex-private-key",
    "sec-headerless-base64-key",
    "sec-bip39-mnemonic-seed",
    "sec-binary-private-key-container",
    "psbt-xprv-or-private-key-leak",
    "sec-btc-extended-privkey",
    "crypto-post-restore-rotation-required",
})
_MAX_IGNORE_FILE_BYTES = 65536
_MAX_IGNORE_PATTERNS = 200
_INLINE_SUPPRESS_RE = re.compile(
    r"(?:#|//)\s*cryptoshield\s*:\s*ignore\s+([a-z][a-z0-9-]{2,64})\s+--\s+(.+?)\s*$",
    re.IGNORECASE,
)


def _load_cryptoshieldignore(target_dir: Path) -> List[str]:
    """Load root-contained `.cryptoshieldignore` globs (H1 fail-closed: refuses symlinks, `\\`, `..`, & wildcard-leading patterns)."""
    ig_path = target_dir / ".cryptoshieldignore"
    if not ig_path.exists() or ig_path.is_symlink() or not ig_path.is_file():
        return []
    try:
        raw = ig_path.read_bytes()
    except OSError:
        return []
    if len(raw) > _MAX_IGNORE_FILE_BYTES:
        return []
    patterns: List[str] = []
    for raw_line in raw.decode("utf-8", errors="ignore").splitlines():
        pat = raw_line.strip()
        if not pat or pat.startswith("#"):
            continue
        # Reject backslashes, absolute paths, and parent traversal in any segment
        if "\\" in pat or pat.startswith("/") or ".." in pat.split("/"):
            continue
        norm_pat = pat[2:] if pat.startswith("./") else pat
        if norm_pat.endswith("/"):
            norm_pat = norm_pat.rstrip("/") + "/*"
        # H1: Require a concrete literal non-wildcard leading segment (blocks `*.py`, `*/*`, `**/`, `a*`, `[!a]*`)
        first_seg = norm_pat.split("/")[0]
        if not first_seg or first_seg in (".", "..") or any(ch in first_seg for ch in ("*", "?", "[", "]")):
            continue
        patterns.append(norm_pat)
        if len(patterns) >= _MAX_IGNORE_PATTERNS:
            break
    return patterns


def _match_cryptoshieldignore(rel_posix: str, patterns: Sequence[str]) -> Optional[str]:
    """Return the first matching `.cryptoshieldignore` pattern for `rel_posix`, or None."""
    for pat in patterns:
        if fnmatch.fnmatchcase(rel_posix, pat):
            return pat
        if pat.endswith("/*") and rel_posix.startswith(pat[:-1]):
            return pat
    return None


def _extract_inline_suppression(raw_line: str, active_part: str) -> Optional[Tuple[str, str]]:
    """Extract audited inline `# cryptoshield: ignore <rule_id> -- <reason>` strictly from the comment tail."""
    comment_tail = raw_line[len(active_part):] if active_part else raw_line
    m = _INLINE_SUPPRESS_RE.search(comment_tail)
    if not m:
        return None
    rule_id = m.group(1).strip().lower()
    reason = m.group(2).strip()
    if rule_id in ("all", "any") or rule_id in NON_SUPPRESSIBLE_RULES or len(reason) < 8:
        return None
    return rule_id, reason


_PG_CTX_RE = re.compile(
    r"\b(?:ssl_min_protocol_version|ssl_max_protocol_version|ssl_ecdh_curve|ssl_cert_file|password_encryption|shared_buffers|pg_hba|postgresql)\b",
    re.IGNORECASE,
)
_PG_SSL_OFF_RE = re.compile(r"^\s*ssl(?:\s*=\s*|\s+)['\"]?(?:off|false|no|0|f|n)['\"]?\s*$", re.IGNORECASE)
_PG_MD5_AUTH_RE = re.compile(r"^\s*password_encryption(?:\s*=\s*|\s+)['\"]?md5['\"]?\s*$", re.IGNORECASE)
_PG_EMPTY_MIN_PROTO_RE = re.compile(r"^\s*ssl_min_protocol_version(?:\s*=\s*|\s+)(?:''|\"\")\s*$", re.IGNORECASE)
_PG_HBA_NETMASK_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:]*$")
_REDIS_TLS_PORT_RE = re.compile(r"^\s*tls-port\s+['\"]?[1-9]\d*['\"]?\s*$", re.IGNORECASE | re.MULTILINE)
_REDIS_PORT_ZERO_RE = re.compile(r"^\s*port\s+['\"]?0['\"]?\s*$", re.IGNORECASE | re.MULTILINE)
_REDIS_CLEARTEXT_PORT_RE = re.compile(r"^\s*port\s+['\"]?[1-9]\d*['\"]?\s*$", re.IGNORECASE)
_REDIS_TLS_NO_MTLS_RE = re.compile(r"^\s*tls-auth-clients\s+['\"]?(?:no|optional)['\"]?\s*$", re.IGNORECASE)
_REDIS_TLS_REPL_CLUSTER_OFF_RE = re.compile(r"^\s*tls-(?:replication|cluster)\s+['\"]?no['\"]?\s*$", re.IGNORECASE)
_REDIS_EMPTY_TLS_PROTOS_RE = re.compile(r"^\s*tls-protocols\s+(?:''|\"\")\s*$", re.IGNORECASE)
_KAFKA_EMPTY_HOST_VERIFY_RE = re.compile(
    r"^\s*(?:listener\.name\.[^.\s:=]+\.)?ssl\.endpoint\.identification\.algorithm\s*[:=]\s*(?:['\"]?\s*['\"]?|['\"]?(?:none|false)['\"]?)\s*$",
    re.IGNORECASE,
)
_KAFKA_PLAINTEXT_IB_RE = re.compile(
    r"^\s*security\.inter\.broker\.protocol\s*[:=]\s*['\"]?(?:PLAINTEXT|SASL_PLAINTEXT)['\"]?\s*$",
    re.IGNORECASE,
)
_KAFKA_PLAINTEXT_LISTENER_RE = re.compile(
    r"^\s*(?:advertised\.)?listeners\s*[:=]\s*.*\b(?:PLAINTEXT|SASL_PLAINTEXT)://",
    re.IGNORECASE,
)
_KAFKA_PROTO_MAP_WEAK_RE = re.compile(
    r"^\s*listener\.security\.protocol\.map\s*[:=]\s*.*:(?:PLAINTEXT|SASL_PLAINTEXT)(?:\b|['\"\s,]|$)",
    re.IGNORECASE,
)
_KAFKA_NO_CLIENT_AUTH_RE = re.compile(
    r"^\s*(?:listener\.name\.[^.\s:=]+\.)?ssl\.client\.auth\s*[:=]\s*['\"]?(?:none|requested)['\"]?\s*$",
    re.IGNORECASE,
)
# REX-006: Top OSS Web / Runtime / Data-Tier TLS 1.3 & Verification checks (PHP, MySQL/MariaDB, MongoDB, RabbitMQ, Node.js, Python)
_MONGO_DISABLED_PROTOS_RE = re.compile(
    r"^\s*(?:net\.(?:tls|ssl)\.)?disabledProtocols\s*[:=]\s*['\"]?(?:TLS1_[012](?:\s*,\s*TLS1_[012])*|TLSv1\.[012](?:\s*,\s*TLSv1\.[012])*|none)['\"]?\s*$",
    re.IGNORECASE,
)
_MONGO_DISABLED_PROTOS_VAL_RE = re.compile(
    r"^\s*(?:net\.(?:tls|ssl)\.)?disabledProtocols\s*[:=]\s*['\"]?([^'\"\n]+?)['\"]?\s*$",
    re.IGNORECASE,
)
_MONGO_CTX_RE = re.compile(
    r"\b(?:certificateKeyFile|allowInvalidCertificates|allowInvalidHostnames|allowConnectionsWithoutCertificates|disabledProtocols|clusterAuthMode|mongod)\b",
    re.IGNORECASE,
)
_MONGO_NET_KEY_RE = re.compile(r"^\s*net\s*:\s*$", re.IGNORECASE | re.MULTILINE)
_MONGO_TLS_KEY_RE = re.compile(r"^\s*(?:tls|ssl)\s*:\s*$", re.IGNORECASE | re.MULTILINE)
_MONGO_URI_BYPASS_RE = re.compile(
    r"mongodb(?:\+srv)?://[^\s'\"`<>]*[?&](?:tlsAllowInvalidCertificates=true|tlsAllowInvalidHostnames=true|tlsInsecure=true|tls=false|ssl=false)\b",
    re.IGNORECASE,
)
_PHP_CURL_VERIFY_OFF_RE = re.compile(
    r"\bCURLOPT_SSL_VERIFYPEER\b\s*(?:=>|,)\s*(?:false\b|0\b|['\"](?:0|false)['\"])"
    r"|\bCURLOPT_SSL_VERIFYHOST\b\s*(?:=>|,)\s*(?:false\b|true\b|[01]\b|['\"](?:0|1|false|true)['\"])",
    re.IGNORECASE,
)
_PHP_PDO_VERIFY_OFF_RE = re.compile(
    r"\bPDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT\b\s*=>\s*(?:false\b|0\b|['\"](?:0|false)['\"])",
    re.IGNORECASE,
)
_PHP_STREAM_VERIFY_OFF_RE = re.compile(
    r"['\"](?:verify_peer|verify_peer_name)['\"]\s*=>\s*(?:false\b|0\b|['\"](?:0|false)['\"])"
    r"|['\"]allow_self_signed['\"]\s*=>\s*(?:true\b|1\b|['\"](?:1|true)['\"])",
    re.IGNORECASE,
)
_PHP_TLS_LEGACY_RE = re.compile(
    r"\b(?:STREAM_CRYPTO_METHOD_(?:TLSv1_[012]_(?:CLIENT|SERVER)|TLS_(?:CLIENT|SERVER)|SSLv[23]_(?:CLIENT|SERVER)|SSLv23_(?:CLIENT|SERVER)|ANY_(?:CLIENT|SERVER))"
    r"|CURL_SSLVERSION_(?:TLSv1(?:_[012])?|SSLv[23]|DEFAULT|MAX_TLSv1_[012]))\b",
    re.IGNORECASE,
)
_MYSQL_CTX_RE = re.compile(
    r"(?:^\s*\[(?:mysqld|mariadb|mysql|client)\]\s*$|\b(?:require[_-]secure[_-]transport|tls[_-]version|admin_tls_version|innodb_buffer_pool|mysqld)\b)",
    re.IGNORECASE | re.MULTILINE,
)
_MYSQL_CLEARTEXT_TRANSPORT_RE = re.compile(
    r"^\s*(?:require[_-]secure[_-]transport\s*[:=]\s*['\"]?(?:off|0|false|no)['\"]?"
    r"|skip[_-]ssl\b"
    r"|ssl[_-]mode\s*[:=]\s*['\"]?(?:DISABLED|PREFERRED)['\"]?"
    r"|(?:admin_)?tls[_-]version\s*[:=]\s*(?:''|\"\"))\s*$",
    re.IGNORECASE,
)
_MYSQL_SSL_OFF_RE = re.compile(r"^\s*ssl\s*[:=]\s*['\"]?(?:0|off|false|no)['\"]?\s*$", re.IGNORECASE)
_MONGO_TLS_MODE_WEAK_RE = re.compile(
    r"^\s*(?:net\.(?:tls|ssl)\.)?mode\s*[:=]\s*['\"]?(?:disabled|allowTLS|preferTLS|allowSSL|preferSSL)['\"]?\s*$",
    re.IGNORECASE,
)
_MONGO_TLS_VERIFY_BYPASS_RE = re.compile(
    r"^\s*(?:net\.(?:tls|ssl)\.)?(?:allowInvalidCertificates|allowInvalidHostnames|allowConnectionsWithoutCertificates)\s*[:=]\s*['\"]?(?:true|1|yes)['\"]?\s*$",
    re.IGNORECASE,
)
_RABBITMQ_VERIFY_NONE_RE = re.compile(
    r"^\s*(?:management\.)?ssl_options\.verify\s*=\s*['\"]?verify_none['\"]?\s*$",
    re.IGNORECASE,
)
_RABBITMQ_NO_PEER_CERT_RE = re.compile(
    r"^\s*(?:management\.)?ssl_options\.fail_if_no_peer_cert\s*=\s*['\"]?(?:false|0|no)['\"]?\s*$",
    re.IGNORECASE,
)
_RABBITMQ_SSL_LISTENER_RE = re.compile(r"^\s*listeners\.ssl\.[A-Za-z0-9_]+\s*=", re.IGNORECASE | re.MULTILINE)
_RABBITMQ_TCP_NONE_RE = re.compile(r"^\s*listeners\.tcp\s*=\s*none\s*$", re.IGNORECASE | re.MULTILINE)
_RABBITMQ_TCP_OPEN_RE = re.compile(r"^\s*listeners\.tcp\.[A-Za-z0-9_]+\s*=\s*(?!none\b)\S+", re.IGNORECASE)
_NODE_REJECT_UNAUTH_FALSE_RE = re.compile(
    r"['\"]?rejectUnauthorized['\"]?\s*:\s*(?:false\b|!1\b|0\b)"
    r"|['\"]?NODE_TLS_REJECT_UNAUTHORIZED['\"]?\]?\s*[:=]\s*['\"]?0['\"]?(?=\s|$|[,;})\]])"
    r"|^\s*ENV\s+NODE_TLS_REJECT_UNAUTHORIZED(?:\s*=\s*|\s+)['\"]?0['\"]?(?:\s|$)",
    re.IGNORECASE,
)
_NODE_TLS_LEGACY_METHOD_RE = re.compile(r"\b(?:TLSv1(?:_[12])?_method|SSLv23_method)\b")
_PYTHON_SSL_VERIFY_OFF_RE = re.compile(
    r"\bssl\._create_(?:unverified|stdlib)_context\b"
    r"|\bcheck_hostname\s*=\s*(?:False|0)\b"
    r"|\bverify_mode\s*=\s*(?:(?:ssl\.)?CERT_NONE\b|0\b)"
    r"|\bcert_reqs\s*=\s*(?:(?:ssl\.)?CERT_NONE\b|['\"]CERT_NONE['\"]|0\b)"
    r"|\.\s*verify\s*=\s*False\b"
    r"|\(\s*[^)\n]*\b(?:verify|ssl)\s*=\s*False\b",
)
_PYTHON_TLS_LEGACY_VER_RE = re.compile(r"\bTLSVersion\.(?:TLSv1(?:_[12])?|SSLv3)\b")

# Wave B1.2: Enterprise & Top OSS Runtime Stacks (Go crypto/tls, Rust rustls/reqwest, Java/Spring Boot, Elasticsearch/OpenSearch, Postfix)
_GO_INSECURE_SKIP_VERIFY_RE = re.compile(r"\bInsecureSkipVerify\s*[:=]\s*true\b")
_GO_TLS_LEGACY_VER_RE = re.compile(
    r"\b(?:MinVersion|MaxVersion)\s*[:=]\s*[A-Za-z_]\w*\.Version(?:SSL30|TLS1[012])\b"
    r"|\b[A-Za-z_]\w*\.Version(?:SSL30|TLS1[01])\b"
)
_RUST_DANGER_ACCEPT_RE = re.compile(
    r"\bdanger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)"
    r"|\bSslVerifyMode::NONE\b"
)
_RUST_DANGEROUS_VERIFIER_RE = re.compile(
    r"\.\s*with_custom_certificate_verifier\b|\bDangerousClientConfigBuilder\b"
)
_RUST_TLS_LEGACY_VER_RE = re.compile(
    r"&\s*(?:rustls::version::)?TLS12\b"
    r"|\b(?:native_tls::)?Protocol::(?:Sslv3|Tlsv10|Tlsv11|Tlsv12)\b"
    r"|\b(?:reqwest::tls::)?Version::TLS_1_[012]\b"
)
_JAVA_HOSTNAME_VERIFY_ID_RE = re.compile(
    r"\b(?:NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllStrategy|InsecureTrustManagerFactory)\b"
    r"|\b(?:setHostnameVerifier|setDefaultHostnameVerifier|hostnameVerifier)\s*(?:\(\s*\([^)]*\)\s*->\s*true\s*\)|\{\s*[^{}]*->\s*true\s*\})"
)
_JAVA_ENDPOINT_ID_OFF_RE = re.compile(r"\bsetEndpointIdentificationAlgorithm\s*\(\s*(?:\"\"|null)\s*\)")
_JAVA_SSLCONTEXT_LEGACY_RE = re.compile(
    r"\bSSLContext\.getInstance\s*\(\s*[\"'](?:SSL|SSLv2|SSLv3|TLSv1\.[012]|TLSv1)[\"']\s*\)",
    re.IGNORECASE,
)
_LEGACY_TLS_VAL_RE = re.compile(r"\b(?:SSLv[23]|TLSv1\.[012](?!\d)|TLSv1(?!\.\d))\b", re.IGNORECASE)
_SPRING_SSL_PROTO_WEAK_VAL_RE = re.compile(r"^(?:SSL|SSLv[23]|TLSv1\.[012]|TLSv1)$", re.IGNORECASE)
_SPRING_PROPS_SSL_DISABLED_RE = re.compile(
    r"^\s*server\.ssl\.enabled\s*=\s*['\"]?false['\"]?\s*$",
    re.IGNORECASE,
)
_SPRING_PROPS_ENABLED_PROTO_WEAK_RE = re.compile(
    r"^\s*server\.ssl\.enabled-protocols\s*=\s*.*\b(?:SSLv[23]|TLSv1\.[012](?!\d)|TLSv1(?!\.\d))\b",
    re.IGNORECASE,
)
_SPRING_PROPS_PROTO_WEAK_RE = re.compile(
    r"^\s*server\.ssl\.protocol\s*=\s*['\"]?(?:SSL|SSLv[23]|TLSv1\.[012]|TLSv1)['\"]?\s*$",
    re.IGNORECASE,
)
_POSTFIX_TLS_SECURITY_NONE_RE = re.compile(
    r"^\s*(?:smtpd?|lmtp|tlsproxy)_tls_security_level\s*=\s*['\"]?none['\"]?\s*$",
    re.IGNORECASE,
)
_POSTFIX_TLS_PROTOCOLS_RE = re.compile(
    r"^\s*((?:smtpd?|lmtp|tlsproxy)_tls_(?:mandatory_)?protocols)\s*=\s*(.*?)\s*$",
    re.IGNORECASE,
)
_POSTFIX_TLS_WEAK_CIPHERS_RE = re.compile(
    r"^\s*(?:smtpd?|lmtp|tlsproxy)_tls_(?:mandatory_)?ciphers\s*=\s*['\"]?(?:export|low|medium|null)['\"]?\s*$",
    re.IGNORECASE,
)
_YAML_KEY_VAL_RE = re.compile(r"^([ \t]*)(?:(['\"])([A-Za-z0-9_.-]+)\2|([A-Za-z0-9_.-]+))\s*:\s*(.*)$")
_YAML_LIST_ITEM_RE = re.compile(r"^([ \t]*)-\s+(.*)$")


def is_postfix_protocol_value_weak(raw_val: str) -> bool:
    """Fail-closed validator for Postfix `*_tls_*protocols` directives (rejects <=TLSv1.3, <TLSv1.3, mixed weak tokens, and incomplete exclusion lists)."""
    val = raw_val.strip().strip("\"'").strip().lower()
    if not val:
        return True
    tokens = [t.strip() for t in re.split(r"[\s,]+", val) if t.strip()]
    if not tokens:
        return True
    required_excl = {"sslv2", "sslv3", "tlsv1", "tlsv1.1", "tlsv1.2"}
    excl_toks: set = set()
    has_min_tls13 = False
    for tok in tokens:
        if tok.startswith("<"):
            return True  # `<=TLSv1.3` allows legacy; `<TLSv1.3` forbids TLS 1.3
        if tok.startswith("!"):
            inner = tok.lstrip("!")
            if inner == "tlsv1.3":
                return True
            excl_toks.add(inner)
            continue
        if tok in (">=tlsv1.3", "tlsv1.3"):
            has_min_tls13 = True
            continue
        # Any other positive token (e.g. SSLv3, TLSv1.2, >=TLSv1.2, >=TLSv1) is weak -> fail closed!
        return True
    if has_min_tls13:
        return False
    return not required_excl.issubset(excl_toks)


def _scan_c_style_lines(
    lines: Sequence[str],
    *,
    mask_strings: bool = False,
    is_go: bool = False,
    is_rust: bool = False,
    is_csharp: bool = False,
) -> Tuple[List[str], List[List[Tuple[int, int]]]]:
    """Strip `/* ... */` and `//` comments across lines (and optionally mask string literals) while tracking exact code spans."""
    out_lines: List[str] = []
    code_spans_per_line: List[List[Tuple[int, int]]] = []
    in_block_comment = False
    in_go_raw_str = False
    in_rust_raw_hashes: Optional[int] = None
    in_cs_verbatim = False
    in_cs_raw_quotes: Optional[int] = None

    for line in lines:
        n = len(line)
        buf = list(line)
        spans: List[Tuple[int, int]] = []
        span_start: Optional[int] = None
        i = 0

        def _close_span(end_idx: int) -> None:
            nonlocal span_start
            if span_start is not None:
                if end_idx > span_start:
                    spans.append((span_start, end_idx))
                span_start = None

        while i < n:
            ch = line[i]
            if in_block_comment:
                buf[i] = " "
                if ch == "*" and i + 1 < n and line[i + 1] == "/":
                    buf[i + 1] = " "
                    in_block_comment = False
                    i += 2
                    continue
                i += 1
                continue
            if in_go_raw_str:
                if mask_strings:
                    buf[i] = " "
                if ch == "`":
                    in_go_raw_str = False
                i += 1
                continue
            if in_cs_verbatim:
                if mask_strings:
                    buf[i] = " "
                if ch == '"':
                    if i + 1 < n and line[i + 1] == '"':
                        if mask_strings:
                            buf[i + 1] = " "
                        i += 2
                        continue
                    in_cs_verbatim = False
                i += 1
                continue
            if in_cs_raw_quotes is not None:
                if mask_strings:
                    buf[i] = " "
                if ch == '"':
                    q_cnt = 1
                    while q_cnt < in_cs_raw_quotes and i + q_cnt < n and line[i + q_cnt] == '"':
                        q_cnt += 1
                    if q_cnt == in_cs_raw_quotes:
                        if mask_strings:
                            for k in range(1, q_cnt):
                                buf[i + k] = " "
                        in_cs_raw_quotes = None
                        i += q_cnt
                        continue
                i += 1
                continue
            if in_rust_raw_hashes is not None:
                if mask_strings:
                    buf[i] = " "
                if ch == '"':
                    end_hashes = 0
                    while end_hashes < in_rust_raw_hashes and i + 1 + end_hashes < n and line[i + 1 + end_hashes] == "#":
                        end_hashes += 1
                    if end_hashes == in_rust_raw_hashes:
                        if mask_strings:
                            for k in range(1, end_hashes + 1):
                                buf[i + k] = " "
                        in_rust_raw_hashes = None
                        i += 1 + end_hashes
                        continue
                i += 1
                continue

            # Outside comments and multiline raw strings: check for comment starts
            if ch == "/" and i + 1 < n and line[i + 1] == "/":
                _close_span(i)
                for k in range(i, n):
                    buf[k] = " "
                break
            if ch == "/" and i + 1 < n and line[i + 1] == "*":
                _close_span(i)
                buf[i] = " "
                buf[i + 1] = " "
                in_block_comment = True
                i += 2
                continue

            # Check Go raw backtick string
            if is_go and ch == "`":
                _close_span(i)
                if mask_strings:
                    buf[i] = " "
                in_go_raw_str = True
                i += 1
                continue

            # Check C# verbatim string (@"...", $@"...", @$"...") and C# 11 raw string ($*"""...""")
            if is_csharp:
                if (
                    (ch == "@" and i + 1 < n and line[i + 1] == '"')
                    or (ch == "$" and i + 2 < n and line[i + 1] == "@" and line[i + 2] == '"')
                    or (ch == "@" and i + 2 < n and line[i + 1] == "$" and line[i + 2] == '"')
                ):
                    q_pos = i + 1 if (ch == "@" and line[i + 1] == '"') else i + 2
                    _close_span(i)
                    if mask_strings:
                        for k in range(i, q_pos + 1):
                            buf[k] = " "
                    in_cs_verbatim = True
                    i = q_pos + 1
                    continue
                if ch in ('$', '"'):
                    j = i
                    while j < n and line[j] == "$":
                        j += 1
                    q_start = j
                    while j < n and line[j] == '"':
                        j += 1
                    if j - q_start >= 3:
                        _close_span(i)
                        if mask_strings:
                            for k in range(i, j):
                                buf[k] = " "
                        in_cs_raw_quotes = j - q_start
                        i = j
                        continue

            # Check Rust raw string r#"..."# / br#"..."# / cr#"..."#
            if is_rust and (
                (ch == "r" and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")))
                or (
                    ch in ("b", "c")
                    and i + 1 < n
                    and line[i + 1] == "r"
                    and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_"))
                )
            ):
                r_pos = i if ch == "r" else i + 1
                j = r_pos + 1
                while j < n and line[j] == "#":
                    j += 1
                if j < n and line[j] == '"':
                    _close_span(i)
                    hashes = j - (r_pos + 1)
                    if mask_strings:
                        for k in range(i, j + 1):
                            buf[k] = " "
                    in_rust_raw_hashes = hashes
                    i = j + 1
                    continue

            # Double-quoted string literal
            if ch == '"':
                _close_span(i)
                j = i + 1
                escaped = False
                while j < n:
                    if escaped:
                        escaped = False
                    elif line[j] == "\\":
                        escaped = True
                    elif line[j] == '"':
                        break
                    j += 1
                end_q = min(n, j + 1)
                if mask_strings:
                    for k in range(i, end_q):
                        buf[k] = " "
                i = end_q
                continue

            # Single-quoted char literal (Go/Java/Rust rune/char, avoid Rust lifetimes like `'static`)
            if ch == "'" and (not is_rust or (i + 2 < n and (line[i + 2] == "'" or (line[i + 1] == "\\" and i + 3 < n)))):
                _close_span(i)
                j = i + 1
                escaped = False
                while j < n:
                    if escaped:
                        escaped = False
                    elif line[j] == "\\":
                        escaped = True
                    elif line[j] == "'":
                        break
                    j += 1
                end_q = min(n, j + 1)
                if mask_strings:
                    for k in range(i, end_q):
                        buf[k] = " "
                i = end_q
                continue

            if span_start is None:
                span_start = i
            i += 1

        _close_span(n)
        out_lines.append("".join(buf))
        code_spans_per_line.append(spans)

    return out_lines, code_spans_per_line


def iter_yaml_key_path_events(active_lines: Sequence[Tuple[int, str]]) -> List[Tuple[int, Tuple[str, ...], str, bool]]:
    """Parse indentation-scoped YAML key paths (dotted keys, nested maps, recursive `{k: v}` flow maps, and `- item` lists)."""
    events: List[Tuple[int, Tuple[str, ...], str, bool]] = []
    stack: List[Tuple[int, Tuple[str, ...]]] = []

    def _cur_path() -> Tuple[str, ...]:
        out: List[str] = []
        for _, segs in stack:
            out.extend(segs)
        return tuple(out)

    def _split_top_level_commas(text: str) -> List[str]:
        parts: List[str] = []
        buf: List[str] = []
        brace_d = 0
        bracket_d = 0
        in_s = False
        in_d = False
        esc = False
        for ch in text:
            if esc:
                buf.append(ch)
                esc = False
                continue
            if ch == "\\" and (in_s or in_d):
                buf.append(ch)
                esc = True
                continue
            if ch == "'" and not in_d:
                in_s = not in_s
            elif ch == '"' and not in_s:
                in_d = not in_d
            elif not in_s and not in_d:
                if ch == "{":
                    brace_d += 1
                elif ch == "}":
                    brace_d = max(0, brace_d - 1)
                elif ch == "[":
                    bracket_d += 1
                elif ch == "]":
                    bracket_d = max(0, bracket_d - 1)
                elif ch == "," and brace_d == 0 and bracket_d == 0:
                    parts.append("".join(buf))
                    buf = []
                    continue
            buf.append(ch)
        if buf:
            parts.append("".join(buf))
        return parts

    def _emit_flow_value(lineno: int, full_p: Tuple[str, ...], fv: str, depth: int = 0) -> None:
        if depth > 8:
            return
        fv_s = fv.strip()
        if fv_s.startswith("{") and fv_s.endswith("}"):
            _emit_flow_map(lineno, full_p, fv_s, depth + 1)
        elif fv_s.startswith("[") and fv_s.endswith("]") and "{" in fv_s:
            for elem in _split_top_level_commas(fv_s[1:-1].strip()):
                es = elem.strip()
                if es.startswith("{") and es.endswith("}"):
                    _emit_flow_map(lineno, full_p, es, depth + 1)
                elif es:
                    events.append((lineno, full_p, es, True))
        else:
            events.append((lineno, full_p, fv_s, False))

    def _emit_flow_map(lineno: int, base_path: Tuple[str, ...], raw_map: str, depth: int = 0) -> None:
        if depth > 8:
            return
        inner = raw_map[1:-1].strip()
        if not inner:
            # RT-B44-L2-C2: Preserve empty `{}` flow-map values so fail-closed auditors catch `server.insecure: {}` / `insecure: {}`!
            events.append((lineno, base_path, "{}", False))
            return
        for pair in _split_top_level_commas(inner):
            # Split on first unquoted `:`
            in_s = False
            in_d = False
            colon_idx = -1
            for idx, ch in enumerate(pair):
                if ch == "'" and not in_d:
                    in_s = not in_s
                elif ch == '"' and not in_s:
                    in_d = not in_d
                elif ch == ":" and not in_s and not in_d:
                    colon_idx = idx
                    break
            if colon_idx == -1:
                continue
            fk = pair[:colon_idx].strip()
            fv = pair[colon_idx + 1 :].strip()
            fk_segs = tuple(s.strip().strip("\"'").lower() for s in fk.split(".") if s.strip().strip("\"'"))
            if not fk_segs:
                continue
            full_p = base_path + fk_segs
            _emit_flow_value(lineno, full_p, fv, depth + 1)

    flow_stack: List[Tuple[int, Tuple[str, ...]]] = []
    flow_list_path: Optional[Tuple[str, ...]] = None
    flow_list_depth = 0
    flow_list_obj_depth = 0

    def _bracket_delta_unquoted(raw_s: str) -> int:
        d_b = 0
        in_sq = False
        in_dq = False
        esc_q = False
        for ch_q in raw_s:
            if esc_q:
                esc_q = False
                continue
            if ch_q == "\\" and (in_sq or in_dq):
                esc_q = True
                continue
            if ch_q == "'" and not in_dq:
                in_sq = not in_sq
            elif ch_q == '"' and not in_sq:
                in_dq = not in_dq
            elif not in_sq and not in_dq:
                if ch_q == "[":
                    d_b += 1
                elif ch_q == "]":
                    d_b -= 1
        return d_b

    def _brace_delta_unquoted(raw_s: str) -> int:
        d_c = 0
        in_sq = False
        in_dq = False
        esc_q = False
        for ch_q in raw_s:
            if esc_q:
                esc_q = False
                continue
            if ch_q == "\\" and (in_sq or in_dq):
                esc_q = True
                continue
            if ch_q == "'" and not in_dq:
                in_sq = not in_sq
            elif ch_q == '"' and not in_sq:
                in_dq = not in_dq
            elif not in_sq and not in_dq:
                if ch_q == "{":
                    d_c += 1
                elif ch_q == "}":
                    d_c -= 1
        return d_c

    def _pop_flow_frames(n_close: int) -> None:
        for _ in range(max(0, n_close)):
            if flow_stack:
                f_ind, _ = flow_stack.pop()
                while stack and stack[-1][0] >= f_ind:
                    stack.pop()

    def _strip_flow_trailing_punct(raw_v: str) -> Tuple[str, int]:
        """Strip trailing `,` and unmatched `}` outside quotes in multiline YAML flow-maps."""
        s = raw_v.strip()
        closed_braces = 0
        while s:
            if s.endswith(","):
                s = s[:-1].strip()
                continue
            if s.endswith("}"):
                # Only treat `}` as closing a multiline flow-map if quotes/braces are balanced or unmatched
                in_sq = False
                in_dq = False
                esc_q = False
                b_bal = 0
                for ch_q in s:
                    if esc_q:
                        esc_q = False
                        continue
                    if ch_q == "\\" and (in_sq or in_dq):
                        esc_q = True
                        continue
                    if ch_q == "'" and not in_dq:
                        in_sq = not in_sq
                    elif ch_q == '"' and not in_sq:
                        in_dq = not in_dq
                    elif not in_sq and not in_dq:
                        if ch_q == "{":
                            b_bal += 1
                        elif ch_q == "}":
                            b_bal -= 1
                if not in_sq and not in_dq and b_bal < 0:
                    s = s[:-1].strip()
                    closed_braces += 1
                    continue
            break
        return s, closed_braces

    for lineno, act in active_lines:
        stripped = act.strip()
        if not stripped:
            continue
        if stripped in ("---", "..."):
            stack.clear()
            flow_stack.clear()
            flow_list_path = None
            flow_list_depth = 0
            flow_list_obj_depth = 0
            continue
        # Handle multiline YAML flow-list (`key: [\n  "a",\n  { k: v }\n]`) & `]}` outer flow-map closes (RT-B44-H6, L2-H1, L2-H2)
        if flow_list_path is not None:
            b_delta = _bracket_delta_unquoted(stripped)
            c_delta = _brace_delta_unquoted(stripped)
            if re.fullmatch(r"[\]\},\s]+", stripped):
                # Consume `}` against nested flow-list objects first, then pop enclosing `flow_stack` frames (e.g., `]}`)!
                n_rbrace = max(0, -c_delta)
                if flow_list_obj_depth > 0:
                    used_for_obj = min(flow_list_obj_depth, n_rbrace)
                    flow_list_obj_depth -= used_for_obj
                    n_rbrace -= used_for_obj
                flow_list_depth += b_delta
                if flow_list_depth <= 0:
                    flow_list_path = None
                    flow_list_depth = 0
                    flow_list_obj_depth = 0
                    if n_rbrace > 0:
                        _pop_flow_frames(n_rbrace)
                continue
            # Check if inside (or opening) a multiline `{ ... }` object inside the flow-list (RT-B44-L2-H2)
            if flow_list_obj_depth > 0 or (stripped.startswith("{") and c_delta > 0):
                outer_closes = 0
                if c_delta < 0:
                    n_rb = -c_delta
                    used_o = min(flow_list_obj_depth, n_rb)
                    flow_list_obj_depth -= used_o
                    outer_closes = n_rb - used_o
                else:
                    flow_list_obj_depth += c_delta
                inner_obj = stripped
                if inner_obj.startswith("{"):
                    inner_obj = inner_obj[1:].strip()
                inner_obj = inner_obj.rstrip(", ").rstrip("]").rstrip(", ").rstrip("}").rstrip(", ").strip()
                if inner_obj and ":" in inner_obj:
                    _emit_flow_map(lineno, flow_list_path, "{" + inner_obj + "}")
                flow_list_depth += b_delta
                if flow_list_depth <= 0:
                    flow_list_path = None
                    flow_list_depth = 0
                    flow_list_obj_depth = 0
                    if outer_closes > 0:
                        _pop_flow_frames(outer_closes)
                continue
            body_fl = stripped
            outer_rbraces = max(0, -c_delta) if b_delta < 0 else 0
            if b_delta < 0:
                body_fl = re.sub(r"[\]\},\s]+$", "", body_fl).strip()
            for elem_fl in _split_top_level_commas(body_fl):
                es_fl = elem_fl.strip().rstrip(",").strip()
                if not es_fl:
                    continue
                if es_fl.startswith("{") and es_fl.endswith("}"):
                    _emit_flow_map(lineno, flow_list_path, es_fl)
                else:
                    events.append((lineno, flow_list_path, es_fl, True))
            flow_list_depth += b_delta
            if flow_list_depth <= 0:
                flow_list_path = None
                flow_list_depth = 0
                flow_list_obj_depth = 0
                if outer_rbraces > 0:
                    _pop_flow_frames(outer_rbraces)
            continue
        # Handle pure closing `}` / `},` lines for multiline YAML flow-maps (RT-B34-L2-M3)
        if flow_stack and re.fullmatch(r"[\}\],\s]+", stripped):
            for _ in range(stripped.count("}")):
                if flow_stack:
                    f_ind, _ = flow_stack.pop()
                    while stack and stack[-1][0] >= f_ind:
                        stack.pop()
            continue
        m_list = _YAML_LIST_ITEM_RE.match(act)
        if m_list:
            ind = len(m_list.group(1).expandtabs(2))
            while stack and stack[-1][0] > ind:
                stack.pop()
            item_text = m_list.group(2).strip()
            if item_text.startswith("{") and item_text.endswith("}"):
                _emit_flow_map(lineno, _cur_path(), item_text)
            else:
                # Support YAML list-of-mappings (`- tls:\n    mode: DISABLE` and `- tls: {mode: DISABLE}`)
                m_item_kv = _YAML_KEY_VAL_RE.match(item_text)
                if m_item_kv:
                    raw_key = m_item_kv.group(3) if m_item_kv.group(3) is not None else m_item_kv.group(4)
                    key_segs = tuple(s.strip().lower() for s in raw_key.split(".") if s.strip())
                    val = m_item_kv.group(5).strip()
                    expanded = act.expandtabs(2)
                    dash_idx = expanded.find("-")
                    key_col = dash_idx + 1
                    while key_col < len(expanded) and expanded[key_col] == " ":
                        key_col += 1
                    base_path = _cur_path() + key_segs
                    if not val:
                        stack.append((key_col, key_segs))
                    elif val.startswith("{") and not val.rstrip(",").endswith("}"):
                        stack.append((key_col, key_segs))
                        flow_stack.append((key_col, key_segs))
                        rem_f = val[1:].strip().rstrip(",").strip()
                        if rem_f:
                            _emit_flow_map(lineno, base_path, "{" + rem_f + "}")
                    else:
                        if flow_stack:
                            val, n_cl = _strip_flow_trailing_punct(val)
                        else:
                            n_cl = 0
                        _emit_flow_value(lineno, base_path, val)
                        for _ in range(n_cl):
                            if flow_stack:
                                f_ind, _ = flow_stack.pop()
                                while stack and stack[-1][0] >= f_ind:
                                    stack.pop()
            if stack:
                events.append((lineno, _cur_path(), item_text, True))
            continue
        m_kv = _YAML_KEY_VAL_RE.match(act)
        if not m_kv:
            continue
        ind = len(m_kv.group(1).expandtabs(2))
        raw_key = m_kv.group(3) if m_kv.group(3) is not None else m_kv.group(4)
        key_segs = tuple(s.strip().lower() for s in raw_key.split(".") if s.strip())
        val = m_kv.group(5).strip()
        if flow_stack:
            # Inside a multiline flow-map, preserve the parent flow-map frame(s) on `stack`
            min_keep = flow_stack[-1][0]
            while stack and stack[-1][0] >= ind and stack[-1][0] > min_keep:
                stack.pop()
        else:
            while stack and stack[-1][0] >= ind:
                stack.pop()
        base_path = _cur_path() + key_segs
        if not val:
            stack.append((ind, key_segs))
            continue
        # Multiline flow-map open (`spec: {` or `spec: { wireguardEnabled: true,`) (RT-B34-L2-M3)
        if val.startswith("{") and not val.rstrip(",").endswith("}"):
            stack.append((ind, key_segs))
            flow_stack.append((ind, key_segs))
            rem_f = val[1:].strip().rstrip(",").strip()
            if rem_f:
                _emit_flow_map(lineno, base_path, "{" + rem_f + "}")
            continue
        # Multiline flow-list open (`sourceRepos: [` or `responseTypes: [ "code",`) (RT-B44-H6)
        if val.startswith("[") and _bracket_delta_unquoted(val) > 0:
            flow_list_path = base_path
            flow_list_depth = _bracket_delta_unquoted(val)
            rem_l = val[1:].strip()
            if rem_l:
                for elem_fl in _split_top_level_commas(rem_l):
                    es_fl = elem_fl.strip().rstrip(",").strip()
                    if not es_fl:
                        continue
                    if es_fl.startswith("{") and es_fl.endswith("}"):
                        _emit_flow_map(lineno, flow_list_path, es_fl)
                    else:
                        events.append((lineno, flow_list_path, es_fl, True))
            continue
        n_closed = 0
        if flow_stack:
            val, n_closed = _strip_flow_trailing_punct(val)
        _emit_flow_value(lineno, base_path, val)
        for _ in range(n_closed):
            if flow_stack:
                f_ind, _ = flow_stack.pop()
                while stack and stack[-1][0] >= f_ind:
                    stack.pop()

    return events


def hcl_brace_delta(code_line: str) -> int:
    """Return net `{` minus `}` count on an HCL code line, ignoring braces inside double-quoted strings."""
    delta = 0
    in_str = False
    escaped = False
    for ch in code_line:
        if escaped:
            escaped = False
            continue
        if in_str:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            delta += 1
        elif ch == "}":
            delta -= 1
    return delta


def hcl_has_unquoted_open_brace(code_line: str) -> bool:
    """Return True if an HCL code line contains at least one `{` outside double-quoted strings."""
    in_str = False
    escaped = False
    for ch in code_line:
        if escaped:
            escaped = False
            continue
        if in_str:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            return True
    return False


def strip_hcl_comments_and_heredocs(raw_lines: Sequence[str]) -> List[Tuple[int, str, bool]]:
    """Strip HCL `/* ... */`, `#`, and `//` comments outside quotes and heredocs.

    Returns `(lineno, active_code, is_inside_heredoc_or_block_comment)` for every input line.
    Heredoc bodies (`<<EOF` / `<<-EOF`) are never parsed for `/*` comments so globs/paths inside
    heredocs cannot blind downstream Terraform auditing or dry-run diffing.
    """
    out: List[Tuple[int, str, bool]] = []
    in_block = False
    heredoc_delim: Optional[str] = None
    heredoc_indent = False
    _HEREDOC_START_RE = re.compile(r"<<(-?)([A-Za-z_][A-Za-z0-9_]*)\s*$")

    for lineno, raw_l in enumerate(raw_lines, start=1):
        line_no_eol = raw_l.rstrip("\r\n")
        if heredoc_delim is not None:
            candidate = line_no_eol.lstrip(" \t") if heredoc_indent else line_no_eol
            if candidate == heredoc_delim:
                heredoc_delim = None
                heredoc_indent = False
            out.append((lineno, "", True))
            continue

        started_in_block = in_block
        out_chars: List[str] = []
        i = 0
        n = len(line_no_eol)
        in_q = False
        while i < n:
            ch = line_no_eol[i]
            if in_block:
                if ch == "*" and i + 1 < n and line_no_eol[i + 1] == "/":
                    in_block = False
                    i += 2
                else:
                    i += 1
                continue
            if ch == "\\" and in_q and i + 1 < n:
                out_chars.append(line_no_eol[i : i + 2])
                i += 2
                continue
            if ch == '"':
                in_q = not in_q
                out_chars.append(ch)
                i += 1
                continue
            if not in_q:
                if ch == "/" and i + 1 < n and line_no_eol[i + 1] == "*":
                    in_block = True
                    i += 2
                    continue
                if ch == "#" or (ch == "/" and i + 1 < n and line_no_eol[i + 1] == "/" and (i == 0 or line_no_eol[i - 1] != ":")):
                    break
            out_chars.append(ch)
            i += 1

        active_code = "".join(out_chars).strip()
        if not in_block and active_code:
            hm = _HEREDOC_START_RE.search(active_code)
            if hm:
                heredoc_indent = hm.group(1) == "-"
                heredoc_delim = hm.group(2)
        out.append((lineno, active_code, started_in_block and not active_code))
    return out


def _split_yaml_documents(active_lines: Sequence[Tuple[int, str]]) -> List[List[Tuple[int, str]]]:
    """Split active YAML lines into independent document slices at `---` / `...` boundaries."""
    docs: List[List[Tuple[int, str]]] = []
    cur: List[Tuple[int, str]] = []
    for lineno, act in active_lines:
        if act.strip() in ("---", "..."):
            if cur:
                docs.append(cur)
                cur = []
            continue
        cur.append((lineno, act))
    if cur:
        docs.append(cur)
    return docs


def _extract_yaml_list_of_maps(
    doc_lines: Sequence[Tuple[int, str]],
    target_key: str,
) -> List[List[Tuple[int, Tuple[str, ...], str]]]:
    """Extract independent list-element event lists for a YAML key (handling block `-` lists, flow `[{...}]`, and single maps)."""
    items_out: List[List[Tuple[int, Tuple[str, ...], str]]] = []
    key_re = re.compile(rf"^([ \t]*)['\"]?{re.escape(target_key)}['\"]?\s*:\s*(.*)$", re.IGNORECASE)
    i = 0
    n = len(doc_lines)
    while i < n:
        ln, act = doc_lines[i]
        m = key_re.match(act)
        if not m:
            i += 1
            continue
        base_ind = len(m.group(1).expandtabs(2))
        rhs = m.group(2).strip()
        if rhs:
            if rhs.startswith("[") and rhs.endswith("]"):
                # Split top-level comma elements inside `[ ... ]`
                elems: List[str] = []
                buf: List[str] = []
                bd = 0
                bk = 0
                ins = False
                ind_q = False
                for ch in rhs[1:-1]:
                    if ch == "'" and not ind_q:
                        ins = not ins
                    elif ch == '"' and not ins:
                        ind_q = not ind_q
                    elif not ins and not ind_q:
                        if ch == "{":
                            bd += 1
                        elif ch == "}":
                            bd = max(0, bd - 1)
                        elif ch == "[":
                            bk += 1
                        elif ch == "]":
                            bk = max(0, bk - 1)
                        elif ch == "," and bd == 0 and bk == 0:
                            elems.append("".join(buf).strip())
                            buf = []
                            continue
                    buf.append(ch)
                if buf:
                    elems.append("".join(buf).strip())
                for el in elems:
                    if not el:
                        continue
                    evs = iter_yaml_key_path_events([(ln, f"__item__: {el}")])
                    items_out.append([(e_ln, e_p[1:], e_v) for e_ln, e_p, e_v, _ii in evs if e_p and e_p[0] == "__item__"])
            elif rhs.startswith("{") and rhs.endswith("}"):
                evs = iter_yaml_key_path_events([(ln, f"__item__: {rhs}")])
                items_out.append([(e_ln, e_p[1:], e_v) for e_ln, e_p, e_v, _ii in evs if e_p and e_p[0] == "__item__"])
            i += 1
            continue

        # Block body following `target_key:`
        j = i + 1
        body: List[Tuple[int, str]] = []
        while j < n:
            b_ln, b_act = doc_lines[j]
            b_exp = b_act.expandtabs(2)
            b_ind = len(b_exp) - len(b_exp.lstrip(" "))
            if b_ind < base_ind or (b_ind == base_ind and not b_exp.lstrip(" ").startswith("-")):
                break
            body.append((b_ln, b_exp))
            j += 1

        if body:
            # Determine if this is a `- ` sequence or a single mapping
            first_stripped = body[0][1].lstrip(" ")
            if first_stripped.startswith("-"):
                item_ind = len(body[0][1]) - len(first_stripped)
                cur_slice: List[Tuple[int, str]] = []
                for b_ln, b_exp in body:
                    b_ind = len(b_exp) - len(b_exp.lstrip(" "))
                    if b_ind == item_ind and b_exp.lstrip(" ").startswith("-"):
                        if cur_slice:
                            evs = iter_yaml_key_path_events(cur_slice)
                            items_out.append([(e_ln, e_p, e_v) for e_ln, e_p, e_v, _ii in evs])
                            cur_slice = []
                        rest = b_exp[item_ind + 1 :]
                        if rest.lstrip(" ").startswith("{") and rest.strip().endswith("}"):
                            evs = iter_yaml_key_path_events([(b_ln, f"__item__: {rest.strip()}")])
                            items_out.append([(e_ln, e_p[1:], e_v) for e_ln, e_p, e_v, _ii in evs if e_p and e_p[0] == "__item__"])
                        else:
                            cur_slice.append((b_ln, " " * (item_ind + 1) + rest))
                    else:
                        cur_slice.append((b_ln, b_exp))
                if cur_slice:
                    evs = iter_yaml_key_path_events(cur_slice)
                    items_out.append([(e_ln, e_p, e_v) for e_ln, e_p, e_v, _ii in evs])
            else:
                evs = iter_yaml_key_path_events(body)
                items_out.append([(e_ln, e_p, e_v) for e_ln, e_p, e_v, _ii in evs])
        i = j
    return items_out


def audit_config_directory(target_dir: Path, ignore_dirs: Optional[Sequence[str]] = None) -> Dict[str, object]:
    """Scan code, configuration, and binary key-container files for ECC/PQC & secret-leakage issues."""
    skip = set(ignore_dirs or (".git", "__pycache__", ".venv", "node_modules"))
    findings: List[AuditFinding] = []
    files_scanned = 0
    rfc10024_hybrid_found = False
    ignore_patterns = _load_cryptoshieldignore(target_dir)
    inline_suppressions: Dict[Tuple[str, int], Tuple[str, str]] = {}

    compiled_rules = [
        (rule_id, sev, std, re.compile(pattern, re.IGNORECASE), summary, remediation)
        for rule_id, sev, std, pattern, summary, remediation in CONFIG_AUDIT_RULES
    ]
    rfc10024_re = re.compile(r"\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b", re.IGNORECASE)
    # AWS CloudFront OriginSslProtocols API enum caps at "TLSv1.2" (CloudFront auto-negotiates TLS 1.3 with TLS 1.3 origins).
    cf_origin_tls12_only_re = re.compile(
        r"^\s*origin_ssl_protocols\s*=\s*\[\s*['\"]TLSv1\.2['\"]\s*,?\s*\]\s*$",
        re.IGNORECASE,
    )

    root_resolved = target_dir.resolve()
    for path in sorted(target_dir.rglob("*")):
        rel = path.relative_to(target_dir)
        if any(part in skip for part in rel.parts):
            continue
        if path.is_symlink():
            try:
                path.resolve().relative_to(root_resolved)
            except (ValueError, OSError, RuntimeError):
                continue
        if not path.is_file():
            continue

        # Scenario #4 runtime enforcement: detect unacknowledged post-restore snapshot rotation sentinel!
        if path.name == ".cryptoshield_post_restore_reseed.json":
            try:
                sentinel_raw = path.read_bytes()[:4096].decode("utf-8", errors="ignore")
            except OSError:
                sentinel_raw = ""
            files_scanned += 1
            if "POST_RESTORE_ROTATION_REQUIRED" in sentinel_raw:
                findings.append(
                    AuditFinding(
                        rule_id="crypto-post-restore-rotation-required",
                        severity="HIGH",
                        standard="NIST SP 800-38D / RFC 8452 Snapshot Nonce-Reuse Guard (Scenario #4)",
                        location=f"{rel}:1",
                        summary="Unacknowledged post-restore snapshot rotation sentinel detected; AEAD/HSM keys must be rotated before production traffic.",
                        remediation="Rotate all AES-256-GCM / session / LMS-XMSS keys (or migrate to AES-256-GCM-SIV RFC 8452) and remove .cryptoshield_post_restore_reseed.json once verified.",
                        matched_token="POST_RESTORE_ROTATION_REQUIRED",
                    )
                )
            continue

        # Extension-agnostic binary key-container check (closes Loop 1 HIGH #2 rename/OID bypass!)
        try:
            with path.open("rb") as fh:
                head = fh.read(_MAX_BINARY_INSPECT_BYTES)
        except OSError:
            continue

        is_binary_ext = _is_binary_key_file(path)
        looks_binary_container = (
            is_binary_ext
            or b"\x00" in head
            or head.startswith((b"\x30", b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce", b"\x03\xd9\xa2\x9a"))
        )
        if looks_binary_container:
            container_kind = _detect_binary_key_container(head, path.suffix.lower())
            if container_kind is not None:
                files_scanned += 1
                findings.append(
                    AuditFinding(
                        rule_id="sec-binary-private-key-container",
                        severity="CRITICAL",
                        standard="OWASP / PKCS#8 / PKCS#12 / JKS Key Hygiene",
                        location=f"{rel}:1",
                        summary=f"Binary private-key container ({container_kind}) committed in workspace.",
                        remediation="Remove binary keystore/private-key container from repository, rotate keys, and store in KMS/HSM.",
                        matched_token=container_kind,
                    )
                )
                continue
            if is_binary_ext:
                files_scanned += 1
                continue

        if not _is_scannable_file(path):
            continue
        try:
            st = path.stat()
            if st.st_size > MAX_SCANNABLE_TEXT_BYTES:
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        if len(raw) > MAX_SCANNABLE_TEXT_BYTES or b"\x00" in raw[:_MAX_BINARY_INSPECT_BYTES]:
            continue
        text = raw.decode("utf-8", errors="ignore")
        files_scanned += 1

        all_lines = text.splitlines()
        public_pem_body_lines = _find_closed_public_pem_body_lines(all_lines)
        active_lines: List[Tuple[int, str]] = []
        file_ext_l = path.suffix.lower()
        is_c_style_code = file_ext_l in {".go", ".rs", ".java", ".kt", ".kts", ".cs", ".cairo"}
        c_comment_stripped_lines: Optional[List[str]] = None
        c_string_masked_lines: Optional[List[str]] = None
        if is_c_style_code:
            c_comment_stripped_lines, _ = _scan_c_style_lines(
                all_lines,
                mask_strings=False,
                is_go=(file_ext_l == ".go"),
                is_rust=(file_ext_l == ".rs"),
                is_csharp=(file_ext_l == ".cs"),
            )
            c_string_masked_lines, _ = _scan_c_style_lines(
                all_lines,
                mask_strings=True,
                is_go=(file_ext_l == ".go"),
                is_rust=(file_ext_l == ".rs"),
                is_csharp=(file_ext_l == ".cs"),
            )

        # Also detect multiline-wrapped headerless Base64 ASN.1 private keys & multiline BIP-39 JSON/YAML arrays
        b64_run_start = 0
        b64_run_buf: List[str] = []
        word_arr_start = 0
        word_arr_buf: List[str] = []
        word_arr_ctx = ""

        def _flush_b64_run() -> None:
            nonlocal b64_run_start, b64_run_buf
            if len(b64_run_buf) >= 2:
                joined = "".join(b64_run_buf)
                if len(joined) >= 56:
                    kind = _decode_headerless_b64_private_key(joined)
                    if kind is not None and _shannon_entropy(joined[:128]) >= 3.5:
                        findings.append(
                            AuditFinding(
                                rule_id="sec-headerless-base64-key",
                                severity="CRITICAL",
                                standard="OWASP / PKCS#8 / SEC1 Secret Hygiene (Scenario #7)",
                                location=f"{rel}:{b64_run_start}",
                                summary=f"Multiline headerless Base64 private key blob ({kind}) detected.",
                                remediation="Remove encoded private key from source/config, rotate immediately, and inject via KMS/vault.",
                                matched_token=_mask_secret_token(joined[:64]),
                            )
                        )
            b64_run_start = 0
            b64_run_buf = []

        def _flush_word_arr() -> None:
            nonlocal word_arr_start, word_arr_buf, word_arr_ctx
            if len(word_arr_buf) in (12, 15, 18, 21, 24):
                if not any(w in _NON_BIP39_STOPWORDS for w in word_arr_buf):
                    anchor_hits = sum(1 for w in word_arr_buf if w in _BIP39_ANCHOR_WORDS)
                    has_ctx = bool(_MNEMONIC_CTX_RE.search(word_arr_ctx))
                    if (has_ctx and anchor_hits >= 4) or anchor_hits >= int(0.65 * len(word_arr_buf)):
                        findings.append(
                            AuditFinding(
                                rule_id="sec-bip39-mnemonic-seed",
                                severity="CRITICAL",
                                standard="BIP-39 / Custody Secret Hygiene (Scenario #7)",
                                location=f"{rel}:{word_arr_start}",
                                summary=f"Potential multiline {len(word_arr_buf)}-word BIP-39 mnemonic seed array detected ({anchor_hits}/{len(word_arr_buf)} anchor words).",
                                remediation="Purge mnemonic seed from repository/history immediately and sweep funds to fresh hardware/HSM-backed custody.",
                                matched_token=f"{word_arr_buf[0]} {word_arr_buf[1]} ... ({len(word_arr_buf)} words)",
                            )
                        )
            word_arr_start = 0
            word_arr_buf = []
            word_arr_ctx = ""

        _JWT_DENY_INLINE_RE = re.compile(
            r"['\"]?(?<![A-Za-z0-9_])(?:(?:blocked|forbidden|denied|disallowed|rejected)_[a-z0-9_]{0,64}(?:alg|algs|algorithm|algorithms)|[a-z0-9_]{0,64}(?:alg|algs|algorithm|algorithms)_(?:blocked|forbidden|denied|disallowed|rejected))['\"]?\s*[:=]\s*[\[\(][^\]\)]*[\]\)]",
            re.IGNORECASE,
        )
        _JWT_DENY_YAML_START_RE = re.compile(
            r"^(\s*)['\"]?(?:(?:blocked|forbidden|denied|disallowed|rejected)_[a-z0-9_]{0,64}(?:alg|algs|algorithm|algorithms)|[a-z0-9_]{0,64}(?:alg|algs|algorithm|algorithms)_(?:blocked|forbidden|denied|disallowed|rejected))['\"]?\s*:\s*$",
            re.IGNORECASE,
        )
        _JWT_DENY_ARR_START_RE = re.compile(
            r"['\"]?(?<![A-Za-z0-9_])(?:(?:blocked|forbidden|denied|disallowed|rejected)_[a-z0-9_]{0,64}(?:alg|algs|algorithm|algorithms)|[a-z0-9_]{0,64}(?:alg|algs|algorithm|algorithms)_(?:blocked|forbidden|denied|disallowed|rejected))['\"]?\s*[:=]\s*\[\s*$",
            re.IGNORECASE,
        )
        _SSH_MAC_NEGATION_RE = re.compile(r"^\s*MACs(?:\s*=\s*|\s+)['\"]?-", re.IGNORECASE)
        yaml_deny_indent: Optional[int] = None
        in_json_deny_arr = False
        is_ovpn_config_file = (
            file_ext_l in {".ovpn", ".gitconfig"}
            or path.name.lower() in {".gitconfig", "gitconfig"}
            or (
                file_ext_l in {".conf", ".cfg"}
                and bool(
                    re.search(
                        r"(?im)^\s*(?:--)?(?:tls-crypt|tls-crypt-v2|tls-auth|tls-version-min|data-ciphers|tls-server|tls-client)\b",
                        text,
                    )
                )
            )
        )

        prev_line_ctx = ""
        for lineno, line in enumerate(all_lines, start=1):
            if lineno in public_pem_body_lines:
                _flush_b64_run()
                _flush_word_arr()
                prev_line_ctx = ""
                yaml_deny_indent = None
                in_json_deny_arr = False
                continue

            stripped_line = line.strip()
            if _PURE_B64_LINE_RE.match(stripped_line) and len(b64_run_buf) < 128:
                if not b64_run_buf:
                    b64_run_start = lineno
                b64_run_buf.append(stripped_line)
            else:
                _flush_b64_run()

            wm = _QUOTED_SINGLE_WORD_LINE_RE.match(line)
            if wm and len(word_arr_buf) < 24:
                if not word_arr_buf:
                    word_arr_start = lineno
                    word_arr_ctx = prev_line_ctx
                word_arr_buf.append(wm.group(1).lower())
            else:
                _flush_word_arr()
                prev_line_ctx = stripped_line[:160]

            if c_comment_stripped_lines is not None:
                active = c_comment_stripped_lines[lineno - 1]
            else:
                active = _strip_line_comment(
                    line,
                    is_properties=(path.suffix.lower() == ".properties"),
                    is_ovpn=is_ovpn_config_file,
                )
            sup = _extract_inline_suppression(line, active)
            if sup is not None:
                inline_suppressions[(rel.as_posix(), lineno)] = sup
            if active and active.strip():
                active_lines.append((lineno, active))
            # H1 fix: Only count RFC 10024 hybrid when present in non-comment active directives!
            if active and rfc10024_re.search(active):
                rfc10024_hybrid_found = True

            # M3 fix: Track dedicated multiline YAML/JSON algorithm deny-list blocks ONLY (never blind unrelated keys!)
            in_multiline_jwt_deny = False
            if active and active.strip():
                cur_indent = len(active) - len(active.lstrip(" \t"))
                if yaml_deny_indent is not None:
                    if cur_indent >= yaml_deny_indent and active.lstrip(" \t").startswith("-"):
                        in_multiline_jwt_deny = True
                    else:
                        yaml_deny_indent = None
                if in_json_deny_arr:
                    if "]" in active:
                        in_json_deny_arr = False
                        if re.match(r"^\s*\]\s*,?\s*$", active):
                            in_multiline_jwt_deny = True
                    elif re.match(r"^\s*['\"][A-Za-z0-9_-]+['\"]\s*,?\s*$", active):
                        in_multiline_jwt_deny = True
                    else:
                        in_json_deny_arr = False
                if not in_multiline_jwt_deny:
                    ym = _JWT_DENY_YAML_START_RE.match(active)
                    if ym:
                        yaml_deny_indent = len(ym.group(1))
                    elif active.rstrip().endswith("[") and _JWT_DENY_ARR_START_RE.search(active):
                        in_json_deny_arr = True

            # Scan line in bounded overlapping chunks so >65 KiB minified lines CANNOT evade detection
            # while active-only rules strictly use already-comment-stripped `active` (Loop 3 LOW-1)!
            seen_rule_tokens: set = set()
            is_sol = path.suffix.lower() == ".sol"
            # For Go/Rust files, mask quoted & raw string literals before active code rules so diagnostic strings do not false-trigger
            active_for_rules = (
                c_string_masked_lines[lineno - 1]
                if (c_string_masked_lines is not None and file_ext_l in {".go", ".rs"})
                else active
            )
            if active_for_rules and active_for_rules.strip():
                for active_chunk in _iter_line_chunks(active_for_rules):
                    # C1 fix: Mask ONLY the exact RHS value span of dedicated algorithm deny-lists
                    jwt_masked_chunk = _JWT_DENY_INLINE_RE.sub("", active_chunk)
                    for rule_id, sev, std, rx, summary, remediation in compiled_rules:
                        if rule_id == "sec-hardcoded-private-key" or is_sol:
                            continue
                        if rule_id == "tls-legacy-protocol" and (
                            cf_origin_tls12_only_re.match(active_chunk)
                            or _MONGO_DISABLED_PROTOS_RE.match(active_chunk)
                            or _POSTFIX_TLS_PROTOCOLS_RE.match(active_chunk)
                        ):
                            continue
                        if rule_id == "crypto-weak-hash" and _SSH_MAC_NEGATION_RE.match(active_chunk):
                            continue
                        if rule_id in ("jwt-unsafe-alg-policy", "jwt-legacy-256-alg"):
                            if in_multiline_jwt_deny:
                                continue
                            scan_target = jwt_masked_chunk
                        else:
                            scan_target = active_chunk
                        for m in rx.finditer(scan_target):
                            dedup = (rule_id, m.group(0))
                            if dedup in seen_rule_tokens:
                                continue
                            seen_rule_tokens.add(dedup)
                            findings.append(
                                AuditFinding(
                                    rule_id=rule_id,
                                    severity=sev,
                                    standard=std,
                                    location=f"{rel}:{lineno}",
                                    summary=summary,
                                    remediation=remediation,
                                    matched_token=m.group(0),
                                )
                            )

            for chunk in _iter_line_chunks(line):
                for rule_id, sev, std, rx, summary, remediation in compiled_rules:
                    if not (rule_id == "sec-hardcoded-private-key" or is_sol):
                        continue
                    # L3: On Solidity files with an inline suppression comment, scan only the non-suppression code prefix for non-secret rules
                    scan_chunk = active if (is_sol and rule_id != "sec-hardcoded-private-key" and sup is not None) else chunk
                    for m in rx.finditer(scan_chunk):
                        dedup = (rule_id, m.group(0))
                        if dedup in seen_rule_tokens:
                            continue
                        seen_rule_tokens.add(dedup)
                        findings.append(
                            AuditFinding(
                                rule_id=rule_id,
                                severity=sev,
                                standard=std,
                                location=f"{rel}:{lineno}",
                                summary=summary,
                                remediation=remediation,
                                matched_token=m.group(0),
                            )
                        )

                # Scenario #7: Raw hex private keys (64/96/128 hex chars in local secret context, entropy >= 3.2)
                for m in _RAW_HEX_KEY_RE.finditer(chunk):
                    hex_digits = m.group(1)
                    if _shannon_entropy(hex_digits) < 3.2:
                        continue
                    left_ctx, right_ctx = _local_field_context(chunk, m.start(), m.end())
                    local_ctx = left_ctx + " " + right_ctx
                    is_explicit_priv = bool(_EXPLICIT_SECRET_KEY_RE.search(left_ctx))
                    if is_explicit_priv or (_HEX_SECRET_CTX_RE.search(local_ctx) and not _PUBLIC_DIGEST_CTX_RE.search(local_ctx)):
                        dedup = ("sec-raw-hex-private-key", hex_digits[:16])
                        if dedup in seen_rule_tokens:
                            continue
                        seen_rule_tokens.add(dedup)
                        findings.append(
                            AuditFinding(
                                rule_id="sec-raw-hex-private-key",
                                severity="CRITICAL",
                                standard="OWASP / Secret Hygiene (Scenario #7)",
                                location=f"{rel}:{lineno}",
                                summary="High-entropy raw hex private key or secret material detected.",
                                remediation="Remove raw hex key from source/config, rotate immediately, and load via KMS/HSM or ZeroizingSecretBuf.",
                                matched_token=_mask_secret_token(m.group(0)),
                            )
                        )

                # Scenario #7: Headerless Base64 PEM/ASN.1 private keys (structurally decoded -> P-256/P-384/P-521/Ed25519/RSA/PQC)
                matched_b64_spans: set = set()
                for m in _HEADERLESS_PEM_ASN1_B64_RE.finditer(chunk):
                    tok = m.group(1)
                    if _shannon_entropy(tok) < 3.5:
                        continue
                    kind = _decode_headerless_b64_private_key(tok)
                    if kind is None:
                        continue
                    matched_b64_spans.add((m.start(), m.end()))
                    dedup = ("sec-headerless-base64-key", tok[:16])
                    if dedup in seen_rule_tokens:
                        continue
                    seen_rule_tokens.add(dedup)
                    findings.append(
                        AuditFinding(
                            rule_id="sec-headerless-base64-key",
                            severity="CRITICAL",
                            standard="OWASP / PKCS#8 / SEC1 Secret Hygiene (Scenario #7)",
                            location=f"{rel}:{lineno}",
                            summary=f"Headerless Base64 private key blob ({kind}) detected.",
                            remediation="Remove encoded private key from source/config, rotate immediately, and inject via KMS/vault.",
                            matched_token=_mask_secret_token(tok),
                        )
                    )

                for m in _SECRET_B64_RE.finditer(chunk):
                    if any(s <= m.start() and m.end() <= e for s, e in matched_b64_spans):
                        continue
                    tok = m.group(1)
                    if _shannon_entropy(tok) < 4.2:
                        continue
                    left_ctx, right_ctx = _local_field_context(chunk, m.start(), m.end())
                    local_ctx = left_ctx + " " + right_ctx
                    is_explicit_priv = bool(_EXPLICIT_SECRET_KEY_RE.search(left_ctx))
                    if ("=" in left_ctx or ":" in left_ctx or "=" in right_ctx or ":" in right_ctx) and (
                        is_explicit_priv or (_B64_SECRET_CTX_RE.search(local_ctx) and not _B64_PUBLIC_CTX_RE.search(local_ctx))
                    ):
                        dedup = ("sec-headerless-base64-key", tok[:16])
                        if dedup in seen_rule_tokens:
                            continue
                        seen_rule_tokens.add(dedup)
                        findings.append(
                            AuditFinding(
                                rule_id="sec-headerless-base64-key",
                                severity="CRITICAL",
                                standard="OWASP / WireGuard & Secret Key Hygiene (Scenario #7)",
                                location=f"{rel}:{lineno}",
                                summary="High-entropy 32B-128B Base64 secret/PSK/PPK/private key detected in assignment context.",
                                remediation="Move Base64 private keys/PSKs/PPKs out of tracked files into chmod 0600 vault/KMS storage and rotate.",
                                matched_token=_mask_secret_token(tok),
                            )
                        )

                # Scenario #7: BIP-39 12/15/18/21/24-word mnemonic seed phrases (upper/lowercase, spaces, commas, JSON, numbered)
                for m in _WORD_RUN_RE.finditer(chunk):
                    words = [w.lower() for w in re.findall(r"[A-Za-z]{3,8}", m.group(1))]
                    if len(words) not in (12, 15, 18, 21, 24):
                        continue
                    if any(w in _NON_BIP39_STOPWORDS for w in words):
                        continue
                    anchor_hits = sum(1 for w in words if w in _BIP39_ANCHOR_WORDS)
                    left_ctx, right_ctx = _local_field_context(chunk, m.start(), m.end())
                    local_ctx = left_ctx + " " + right_ctx
                    has_ctx = bool(_MNEMONIC_CTX_RE.search(local_ctx) or _MNEMONIC_CTX_RE.search(chunk[: min(len(chunk), 160)]))
                    if (has_ctx and anchor_hits >= 4) or anchor_hits >= int(0.65 * len(words)):
                        dedup = ("sec-bip39-mnemonic-seed", " ".join(words[:3]))
                        if dedup in seen_rule_tokens:
                            continue
                        seen_rule_tokens.add(dedup)
                        findings.append(
                            AuditFinding(
                                rule_id="sec-bip39-mnemonic-seed",
                                severity="CRITICAL",
                                standard="BIP-39 / Custody Secret Hygiene (Scenario #7)",
                                location=f"{rel}:{lineno}",
                                summary=f"Potential {len(words)}-word BIP-39 mnemonic seed phrase detected ({anchor_hits}/{len(words)} anchor words).",
                                remediation="Purge mnemonic seed from repository/history immediately and sweep funds to fresh hardware/HSM-backed custody.",
                                matched_token=f"{words[0]} {words[1]} ... ({len(words)} words)",
                            )
                        )

        _flush_b64_run()
        _flush_word_arr()

        # Scenario #4 & #8: File-level contextual checks across active (non-comment) configuration/code
        if active_lines:
            full_active = "\n".join(a for _, a in active_lines)
            if _STATEFUL_HASHSIG_RE.search(full_active) and not _HSM_GUARD_RE.search(full_active):
                for lineno, act in active_lines:
                    hm = _STATEFUL_HASHSIG_RE.search(act)
                    if hm is not None:
                        findings.append(
                            AuditFinding(
                                rule_id="crypto-stateful-hashsig-no-hsm",
                                severity="HIGH",
                                standard="NIST SP 800-208 / NSA CNSA 2.0 (Scenario #4)",
                                location=f"{rel}:{lineno}",
                                summary=f"Stateful hash-based signature ({hm.group(0)}) configured without an HSM/TPM monotonic state-counter guard.",
                                remediation="Bind LMS/HSS/XMSS signing state strictly to an HSM/TPM hardware monotonic counter (never VM/container disk snapshots) or migrate to stateless SLH-DSA / ML-DSA-87.",
                                matched_token=hm.group(0),
                            )
                        )

            if _SHARED_HMAC_ALG_RE.search(full_active) and _MULTI_VERIFIER_CTX_RE.search(full_active):
                for lineno, act in active_lines:
                    jm = _SHARED_HMAC_ALG_RE.search(act)
                    if jm is not None:
                        findings.append(
                            AuditFinding(
                                rule_id="crypto-shared-hmac-blast-radius",
                                severity="MEDIUM",
                                standard="RFC 7518 / Plan B B4 Asymmetric Verifier Isolation (Scenario #8)",
                                location=f"{rel}:{lineno}",
                                summary=f"Shared symmetric JWT/MAC ({jm.group(0)}) paired with multi-service/external verifier context increases key-compromise blast radius.",
                                remediation="Restrict HS384/HS512 strictly to single-trust-domain internal tokens; use asymmetric ES384 (FIPS 186-5 Hedged) or ML-DSA-87 (FIPS 204) for multi-service verifiers.",
                                matched_token=jm.group(0),
                            )
                        )

            # Wave B3 context-gated VPN / IPsec checks (zero false positives on Python/JS/Go variable names!)
            is_swanctl_ctx = path.name.lower() == "swanctl.conf" or (
                bool(re.search(r"\bconnections\s*\{", full_active, re.IGNORECASE))
                and bool(re.search(r"\b(?:proposals|esp_proposals|ike_proposals|ppk_required|ppk_id)\s*=", full_active, re.IGNORECASE))
            )
            is_vpn_file_ctx = is_swanctl_ctx or path.suffix.lower() in {".conf", ".cnf", ".cfg", ".ini"} or bool(
                re.search(r"\b(?:ike|esp|phase2alg|proposals|esp_proposals|ike_proposals|ipsec|swanctl|libreswan|strongswan|isakmp|keyexchange)\b", full_active, re.IGNORECASE)
            )
            _SWANCTL_VER_WEAK_RE = re.compile(r"^\s*version\s*=\s*([01])\b", re.IGNORECASE)
            _SHORT_DH_DEPRECATED_RE = re.compile(r"\b(?:dh(?:1|2|5|14|2[234])|group(?:1|2|5|14|2[234]))\b", re.IGNORECASE)
            _SHORT_DH19_P256_RE = re.compile(r"\b(?:dh19|group19)\b", re.IGNORECASE)
            _VPN_LINE_CTX_RE = re.compile(r"\b(?:ike|esp|phase2alg|proposals|esp_proposals|ike_proposals|pfs|dh|group|ipsec|crypto|kex|isakmp|oakley)\b", re.IGNORECASE)
            _CODE_LHS_ASSIGN_RE = re.compile(r"^\s*(?:(?:const|let|var)\s+)?(?:dh|group)\d+\s*=", re.IGNORECASE)

            if is_swanctl_ctx:
                for lineno, act in active_lines:
                    vm = _SWANCTL_VER_WEAK_RE.match(act)
                    if vm is not None:
                        findings.append(
                            AuditFinding(
                                rule_id="crypto-deprecated-dh-ike",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / RFC 8784",
                                location=f"{rel}:{lineno}",
                                summary=f"StrongSwan swanctl.conf allows legacy IKEv1 (`version = {vm.group(1)}`); IKEv1 cannot carry RFC 8784 PPK or RFC 9370 ML-KEM.",
                                remediation="Enforce `version = 2` (IKEv2 only) with ECP-384 + mandatory RFC 8784 PPK (`ppk_required = yes`).",
                                matched_token=f"version={vm.group(1)}",
                            )
                        )

            if is_vpn_file_ctx:
                for lineno, act in active_lines:
                    if _CODE_LHS_ASSIGN_RE.match(act):
                        continue
                    if path.suffix.lower() not in {".conf", ".cnf", ".cfg", ".ini"} and not _VPN_LINE_CTX_RE.search(act):
                        continue
                    for dm in _SHORT_DH_DEPRECATED_RE.finditer(act):
                        findings.append(
                            AuditFinding(
                                rule_id="crypto-deprecated-dh-ike",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / RFC 8784",
                                location=f"{rel}:{lineno}",
                                summary=f"Deprecated VPN/IPsec Diffie-Hellman group token ({dm.group(0)}) detected.",
                                remediation="Replace with ECP-384 (dh20 / ecp384) + mandatory RFC 8784 PPK (`ppk=insist` / `ppk_required = yes`).",
                                matched_token=dm.group(0),
                            )
                        )
                    for p256m in _SHORT_DH19_P256_RE.finditer(act):
                        findings.append(
                            AuditFinding(
                                rule_id="ecc-p256-standalone",
                                severity="HIGH",
                                standard="NSA PP-26-4956 / Chrome 164 (Mar 15, 2027)",
                                location=f"{rel}:{lineno}",
                                summary=f"256-bit elliptic curve DH Group 19 ({p256m.group(0)} / NIST P-256) referenced in VPN/IPsec config.",
                                remediation="Upgrade to IKEv2 ECP-384 (dh20 / ecp384) + RFC 8784 PPK / RFC 9370 ML-KEM-1024.",
                                matched_token=p256m.group(0),
                            )
                        )

            # Wave B4 H1 + L2-M2 + M3 multiline checks: exact match-offset line attribution (prevents decoy-line suppression hijack!)
            _JWT_MULTILINE_UNSAFE_RE = re.compile(
                r"(?:\bjwt\.decode\(\s*(?:[^()]|\([^()]*\)){0,240}?(?:\bverify\s*=\s*False\b|\bcomplete\s*:\s*true\b|['\"]verify_?signature['\"]\s*:\s*['\"]?false['\"]?\b)|(?<![A-Za-z0-9_])['\"]?algorithms['\"]?\s*[:=]\s*[\[\(\{][^\]\)\}]{0,240}?['\"]none['\"])",
                re.IGNORECASE | re.DOTALL,
            )
            masked_active_lines = [(ln, _JWT_DENY_INLINE_RE.sub("", act)) for ln, act in active_lines]
            masked_full = "\n".join(a for _, a in masked_active_lines)
            existing_jwt_locs = {
                f.location for f in findings if f.rule_id == "jwt-unsafe-alg-policy" and f.location.startswith(f"{rel}:")
            }
            for ml_jwt in _JWT_MULTILINE_UNSAFE_RE.finditer(masked_full):
                line_idx = masked_full.count("\n", 0, ml_jwt.start())
                hit_lineno = masked_active_lines[min(line_idx, len(masked_active_lines) - 1)][0]
                loc_str = f"{rel}:{hit_lineno}"
                if loc_str in existing_jwt_locs:
                    continue
                existing_jwt_locs.add(loc_str)
                findings.append(
                    AuditFinding(
                        rule_id="jwt-unsafe-alg-policy",
                        severity="CRITICAL",
                        standard="RFC 8725 §3.1 / Plan B B4",
                        location=loc_str,
                        summary="Unauthenticated multiline JWT decode or `algorithms` allowlist permitting `none` detected.",
                        remediation="Fail closed: reject `none` and verify JWT signatures with strict ES384/PS384 or internal HS384/HS512 allowlist (`jwt_es384_hs384_guard`).",
                        matched_token="jwt-none",
                    )
                )

            # Wave B4 context-gated OpenSSH legacy cipher / non-ETM MAC checks (H2, M2: `=` syntax, quoted lists, sshd_config.d)
            rel_parts_lower = [p.lower() for p in rel.parts]
            has_ssh_path_part = any(
                part in {"ssh", "sshd", "sshd_config.d", "ssh_config.d"} or "sshd" in part
                for part in rel_parts_lower[:-1]
            ) or path.name.lower().startswith(("sshd", "ssh_config", "ssh-"))
            is_ssh_cfg_ctx = (
                path.name.lower() in {"sshd_config", "ssh_config"}
                or (
                    path.suffix.lower() in {".conf", ".cfg"}
                    and (
                        has_ssh_path_part
                        or "@openssh.com" in full_active.lower()
                        or bool(
                            re.search(
                                r"^\s*(?:KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms|TrustedUserCAKeys|AuthorizedKeysFile|PermitRootLogin)(?:\s*=\s*|\s+)",
                                full_active,
                                re.IGNORECASE | re.MULTILINE,
                            )
                        )
                    )
                )
            )
            if is_ssh_cfg_ctx:
                _SSH_CIPHERS_LINE_RE = re.compile(r"^\s*Ciphers(?:\s*=\s*|\s+)(.+)$", re.IGNORECASE)
                _SSH_MACS_LINE_RE = re.compile(r"^\s*MACs(?:\s*=\s*|\s+)(.+)$", re.IGNORECASE)
                _SSH_WEAK_CIPHER_RE = re.compile(
                    r"\b(?:aes(?:128|192|256)-cbc|3des-cbc|blowfish-cbc|cast128-cbc|arcfour(?:128|256)?|rijndael-cbc@lysator\.liu\.se|aes(?:128|192)-ctr|aes128-gcm@openssh\.com)\b",
                    re.IGNORECASE,
                )
                _SSH_WEAK_MAC_RE = re.compile(
                    r"\b(?:hmac-md5(?:-96)?(?:-etm@openssh\.com)?|hmac-sha1-96(?:-etm@openssh\.com)?|hmac-sha1-etm@openssh\.com|umac-64(?:-etm)?@openssh\.com|umac-128(?!-etm\b)@openssh\.com|hmac-sha2-(?:256|512)(?!-etm\b)(?:@openssh\.com)?)\b",
                    re.IGNORECASE,
                )

                def _unwrap_ssh_val(raw_val: str) -> str:
                    v = raw_val.strip()
                    if len(v) >= 2 and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'")):
                        return v[1:-1].strip()
                    return v

                for lineno, act in active_lines:
                    cm = _SSH_CIPHERS_LINE_RE.match(act)
                    if cm:
                        cval = _unwrap_ssh_val(cm.group(1))
                        if not cval.startswith("-"):
                            for wcm in _SSH_WEAK_CIPHER_RE.finditer(cval):
                                findings.append(
                                    AuditFinding(
                                        rule_id="ssh-legacy-cipher-or-mac",
                                        severity="HIGH",
                                        standard="OpenSSH / CVE-2023-48795 / CNSA 2.0 (Plan B B4)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"Weak or non-CNSA-2.0 OpenSSH cipher ({wcm.group(0)}) enabled.",
                                        remediation="Enforce 256-bit AEAD only: `Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com`.",
                                        matched_token=wcm.group(0),
                                    )
                                )
                    mm = _SSH_MACS_LINE_RE.match(act)
                    if mm:
                        mval = _unwrap_ssh_val(mm.group(1))
                        if not mval.startswith("-"):
                            for wmm in _SSH_WEAK_MAC_RE.finditer(mval):
                                findings.append(
                                    AuditFinding(
                                        rule_id="ssh-legacy-cipher-or-mac",
                                        severity="HIGH",
                                        standard="OpenSSH / CVE-2023-48795 Terrapin / CNSA 2.0 (Plan B B4)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"Weak or non-ETM OpenSSH MAC ({wmm.group(0)}) enabled.",
                                        remediation="Enforce strict Encrypt-then-MAC only: `MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com`.",
                                        matched_token=wmm.group(0),
                                    )
                                )

            # Wave B4 context-gated GitHub Actions / Supply-Chain signing workflow checks (H3: docker://, run-only, cosign attest, cmd-scoped --key)
            is_gha_signing_ctx = (
                path.suffix.lower() in {".yml", ".yaml"}
                and "gitlab" not in path.name.lower()
                and bool(re.search(r"^\s*jobs\s*:", full_active, re.IGNORECASE | re.MULTILINE))
                and bool(re.search(r"\b(?:cosign|sigstore|id-token\s*:\s*write|slsa)\b", full_active, re.IGNORECASE))
            )
            if is_gha_signing_ctx:
                _GHA_USES_RE = re.compile(
                    r"\buses\s*:\s*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)@([^\s'\"#]+)['\"]?",
                    re.IGNORECASE,
                )
                _GHA_DOCKER_USES_RE = re.compile(
                    r"\buses\s*:\s*['\"]?(docker://[^\s'\"#]+)['\"]?",
                    re.IGNORECASE,
                )
                _SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
                _DOCKER_SHA256_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$", re.IGNORECASE)
                for lineno, act in active_lines:
                    dm_act = _GHA_DOCKER_USES_RE.search(act)
                    if dm_act:
                        img = dm_act.group(1)
                        if not _DOCKER_SHA256_RE.search(img):
                            findings.append(
                                AuditFinding(
                                    rule_id="supplychain-unpinned-crypto-action",
                                    severity="HIGH",
                                    standard="SLSA v1.0 / Plan B B4 Supply Chain",
                                    location=f"{rel}:{lineno}",
                                    summary=f"Docker release/signing GitHub Action `{img}` is not pinned to an immutable `@sha256:<64-hex>` digest.",
                                    remediation="Pin Docker GitHub Actions to an immutable `@sha256:<64-hex>` digest (see `patches/industry_plan_b/b4_ssh_jwt_supplychain/cosign_dual_sign_workflow.yml`).",
                                    matched_token=img,
                                )
                            )
                        continue
                    um = _GHA_USES_RE.search(act)
                    if um and not _SHA40_RE.match(um.group(2)):
                        findings.append(
                            AuditFinding(
                                rule_id="supplychain-unpinned-crypto-action",
                                severity="HIGH",
                                standard="SLSA v1.0 / Plan B B4 Supply Chain",
                                location=f"{rel}:{lineno}",
                                summary=f"Release/signing GitHub Action `{um.group(1)}@{um.group(2)}` is not pinned to an immutable 40-char commit SHA.",
                                remediation="Pin all release/signing workflow actions to full 40-character commit SHAs (see `patches/industry_plan_b/b4_ssh_jwt_supplychain/cosign_dual_sign_workflow.yml`).",
                                matched_token=f"{um.group(1)}@{um.group(2)}",
                            )
                        )

                # Join backslash-continued shell lines to inspect actual `cosign sign/sign-blob/attest` invocations
                joined_cmds: List[Tuple[int, str]] = []
                idx_a = 0
                while idx_a < len(active_lines):
                    start_ln, buf = active_lines[idx_a]
                    while buf.rstrip().endswith("\\") and idx_a + 1 < len(active_lines):
                        idx_a += 1
                        buf = buf.rstrip()[:-1] + " " + active_lines[idx_a][1].strip()
                    joined_cmds.append((start_ln, buf))
                    idx_a += 1

                _COSIGN_SIGN_CMD_RE = re.compile(r"\bcosign\s+(?:sign(?:-blob)?|attest)\b", re.IGNORECASE)
                _COSIGN_KEY_FLAG_RE = re.compile(
                    r"(?:^|\s)(?:--key(?:\s+|=)|-k\s+)(?:\"[^\"]+\"|'[^']+'|(?![\"'])(?!$)[^\s\"';&|]+)"
                )
                _SHELL_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||;)\s*")
                cosign_sign_subcmds: List[Tuple[int, str]] = []
                for ln, cmd in joined_cmds:
                    for subcmd in _SHELL_SPLIT_RE.split(cmd):
                        if _COSIGN_SIGN_CMD_RE.search(subcmd):
                            cosign_sign_subcmds.append((ln, subcmd))
                if cosign_sign_subcmds and not any(_COSIGN_KEY_FLAG_RE.search(subcmd) for _, subcmd in cosign_sign_subcmds):
                    seen_cosign_lns: set[int] = set()
                    for cln, _ in cosign_sign_subcmds:
                        if cln in seen_cosign_lns:
                            continue
                        seen_cosign_lns.add(cln)
                        findings.append(
                            AuditFinding(
                                rule_id="supplychain-cosign-missing-secondary-kms",
                                severity="MEDIUM",
                                standard="Plan B B4 Fail-Closed Dual Signing",
                                location=f"{rel}:{cln}",
                                summary="Cosign keyless OIDC signing/attestation workflow has no secondary P-384 HSM/KMS signature (`--key`).",
                                remediation="Enforce fail-closed dual signing (keyless Sigstore OIDC + mandatory P-384 KMS `--key` signature) to prevent silent downgrade.",
                                matched_token="cosign-keyless-only",
                            )
                        )

            # REX-004: Context-gated Data-Tier TLS 1.3 & Auth checks (PostgreSQL, pg_hba, Redis/Valkey, Apache Kafka)
            name_lower = path.name.lower()
            is_pg_hba_file = "pg_hba" in name_lower
            is_pg_ctx = (
                "postgres" in name_lower
                or is_pg_hba_file
                or bool(_PG_CTX_RE.search(full_active))
            )
            has_redis_tls_port = bool(_REDIS_TLS_PORT_RE.search(full_active))
            has_redis_port_zero = bool(_REDIS_PORT_ZERO_RE.search(full_active))
            has_redis_explicit_cleartext_port = False
            first_redis_tls_port_lineno: Optional[int] = None
            is_data_tier_ext = (
                path.suffix.lower() in {".conf", ".cnf", ".cfg", ".ini", ".properties", ".yaml", ".yml", ".toml", ".env"}
                or name_lower == ".env"
                or name_lower.startswith(".env.")
            )
            if is_data_tier_ext:
                for lineno, act in active_lines:
                    if is_pg_ctx and _PG_SSL_OFF_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="data-tier-tls-or-auth-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B REX-004 (PostgreSQL)",
                                location=f"{rel}:{lineno}",
                                summary="PostgreSQL TLS is disabled (`ssl = off/false/no/0`), exposing database traffic and credentials in cleartext.",
                                remediation="Enable `ssl = on` (requires PostgreSQL restart), `ssl_min_protocol_version = 'TLSv1.3'`, `ssl_ecdh_curve = 'secp384r1'` (or PG 18+ `ssl_groups` ML-KEM hybrid; see `postgresql_p384_tls13.conf`).",
                                matched_token="ssl=off",
                            )
                        )
                    if _PG_EMPTY_MIN_PROTO_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="data-tier-tls-or-auth-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B REX-004 (PostgreSQL)",
                                location=f"{rel}:{lineno}",
                                summary="PostgreSQL `ssl_min_protocol_version` is empty (`''`), silently falling back to OpenSSL default (TLS 1.2).",
                                remediation="Enforce `ssl_min_protocol_version = 'TLSv1.3'` (`postgresql_p384_tls13.conf`).",
                                matched_token="pg-empty-min-tls-protocol",
                            )
                        )
                    if _PG_MD5_AUTH_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="data-tier-tls-or-auth-weak",
                                severity="HIGH",
                                standard="FIPS 180-4 / CNSA 2.0 / Plan B REX-004 (PostgreSQL)",
                                location=f"{rel}:{lineno}",
                                summary="PostgreSQL legacy `password_encryption = md5` authentication enabled.",
                                remediation="Enforce `password_encryption = 'scram-sha-256'` with TLS 1.3 P-384 transport (`postgresql_p384_tls13.conf`).",
                                matched_token="pg-password-encryption-md5",
                            )
                        )
                    if is_pg_hba_file:
                        hba_toks = act.split()
                        if len(hba_toks) >= 4:
                            rec_type = hba_toks[0].lower()
                            if rec_type in {"host", "hostnossl"}:
                                findings.append(
                                    AuditFinding(
                                        rule_id="data-tier-tls-or-auth-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Plan B REX-004 (PostgreSQL pg_hba)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"PostgreSQL `pg_hba.conf` allows cleartext/non-TLS TCP connections via `{rec_type}`.",
                                        remediation="Replace `host`/`hostnossl` with `hostssl ... scram-sha-256 clientcert=verify-full` (`postgresql_p384_tls13.conf`).",
                                        matched_token="pg-hba-cleartext-host",
                                    )
                                )
                            hba_method = ""
                            if rec_type == "local":
                                hba_method = hba_toks[3].lower()
                            elif rec_type in {"host", "hostnossl", "hostssl", "hostgssenc", "hostnogssenc"} and len(hba_toks) >= 5:
                                if (
                                    "/" in hba_toks[3]
                                    or hba_toks[3].lower() in {"all", "samehost", "samenet"}
                                    or not _PG_HBA_NETMASK_RE.match(hba_toks[4])
                                ):
                                    hba_method = hba_toks[4].lower()
                                elif len(hba_toks) >= 6:
                                    hba_method = hba_toks[5].lower()
                            if hba_method in {"trust", "password", "md5"}:
                                findings.append(
                                    AuditFinding(
                                        rule_id="data-tier-tls-or-auth-weak",
                                        severity="HIGH",
                                        standard="FIPS 180-4 / CNSA 2.0 / Plan B REX-004 (PostgreSQL pg_hba)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"PostgreSQL `pg_hba.conf` permits weak authentication method `{hba_method}`.",
                                        remediation="Replace `trust`/`password`/`md5` with `scram-sha-256` and `clientcert=verify-full` (`postgresql_p384_tls13.conf`).",
                                        matched_token="pg-hba-weak-auth",
                                    )
                                )
                    if has_redis_tls_port and first_redis_tls_port_lineno is None and _REDIS_TLS_PORT_RE.match(act):
                        first_redis_tls_port_lineno = lineno
                    if has_redis_tls_port and _REDIS_CLEARTEXT_PORT_RE.match(act):
                        has_redis_explicit_cleartext_port = True
                        findings.append(
                            AuditFinding(
                                rule_id="data-tier-tls-or-auth-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B REX-004 (Redis/Valkey)",
                                location=f"{rel}:{lineno}",
                                summary="Redis/Valkey leaves cleartext TCP `port` open alongside `tls-port`, allowing silent plaintext fallback.",
                                remediation="Disable cleartext listener via `port 0` and enforce `tls-port 6379` + `tls-protocols \"TLSv1.3\"` (`redis_valkey_p384_tls13.conf`).",
                                matched_token="redis-cleartext-port-with-tls",
                            )
                        )
                    if _REDIS_EMPTY_TLS_PROTOS_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="data-tier-tls-or-auth-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B REX-004 (Redis/Valkey)",
                                location=f"{rel}:{lineno}",
                                summary="Redis/Valkey `tls-protocols` is empty (`\"\"`), silently falling back to TLS 1.2 defaults.",
                                remediation="Enforce `tls-protocols \"TLSv1.3\"` (`redis_valkey_p384_tls13.conf`).",
                                matched_token="redis-empty-tls-protocols",
                            )
                        )
                    if _REDIS_TLS_NO_MTLS_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="data-tier-tls-or-auth-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 / Plan B REX-004 (Redis/Valkey)",
                                location=f"{rel}:{lineno}",
                                summary="Redis/Valkey TLS listener disables mandatory client certificate auth (`tls-auth-clients no/optional`).",
                                remediation="Enforce `tls-auth-clients yes`, `port 0`, and `tls-protocols \"TLSv1.3\"` (`redis_valkey_p384_tls13.conf`).",
                                matched_token="tls-auth-clients=no",
                            )
                        )
                    if _REDIS_TLS_REPL_CLUSTER_OFF_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="data-tier-tls-or-auth-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B REX-004 (Redis/Valkey)",
                                location=f"{rel}:{lineno}",
                                summary="Redis/Valkey disables TLS for replication or cluster bus (`tls-replication no` / `tls-cluster no`).",
                                remediation="Enforce `tls-replication yes` and `tls-cluster yes` (`redis_valkey_p384_tls13.conf`).",
                                matched_token="redis-tls-repl-or-cluster-off",
                            )
                        )
                    if _KAFKA_EMPTY_HOST_VERIFY_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="data-tier-tls-or-auth-weak",
                                severity="HIGH",
                                standard="RFC 6125 / Plan B REX-004 (Apache Kafka)",
                                location=f"{rel}:{lineno}",
                                summary="Apache Kafka disables TLS hostname verification (`ssl.endpoint.identification.algorithm` empty/none/false), exposing brokers/clients to MITM.",
                                remediation="Enforce `ssl.endpoint.identification.algorithm=HTTPS` with TLS 1.3 P-384 (`kafka_broker_p384_tls13.properties`).",
                                matched_token="kafka-empty-hostname-verification",
                            )
                        )
                    if _KAFKA_PLAINTEXT_IB_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="data-tier-tls-or-auth-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B REX-004 (Apache Kafka)",
                                location=f"{rel}:{lineno}",
                                summary="Apache Kafka inter-broker replication uses cleartext `PLAINTEXT` / `SASL_PLAINTEXT`.",
                                remediation="Enforce `inter.broker.listener.name=SSL` + `listener.security.protocol.map=SSL:SSL,CONTROLLER:SSL` with `ssl.enabled.protocols=TLSv1.3` (`kafka_broker_p384_tls13.properties`).",
                                matched_token="kafka-plaintext-interbroker",
                            )
                        )
                    if _KAFKA_PLAINTEXT_LISTENER_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="data-tier-tls-or-auth-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B REX-004 (Apache Kafka)",
                                location=f"{rel}:{lineno}",
                                summary="Apache Kafka exposes a cleartext `PLAINTEXT://` or `SASL_PLAINTEXT://` broker listener.",
                                remediation="Replace cleartext listeners with `SSL://` (or `SASL_SSL://`) and TLS 1.3 P-384 (`kafka_broker_p384_tls13.properties`).",
                                matched_token="kafka-plaintext-listener",
                            )
                        )
                    if _KAFKA_PROTO_MAP_WEAK_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="data-tier-tls-or-auth-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B REX-004 (Apache Kafka)",
                                location=f"{rel}:{lineno}",
                                summary="Apache Kafka `listener.security.protocol.map` maps one or more broker/controller listeners to cleartext `PLAINTEXT`/`SASL_PLAINTEXT`.",
                                remediation="Map all broker & KRaft controller listeners strictly to `SSL` or `SASL_SSL` (`kafka_broker_p384_tls13.properties`).",
                                matched_token="kafka-plaintext-protocol-map",
                            )
                        )
                    if _KAFKA_NO_CLIENT_AUTH_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="data-tier-tls-or-auth-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 / Plan B REX-004 (Apache Kafka)",
                                location=f"{rel}:{lineno}",
                                summary="Apache Kafka disables mandatory mTLS client authentication (`ssl.client.auth=none|requested`).",
                                remediation="Enforce `ssl.client.auth=required` with PEM P-384 certificates (`kafka_broker_p384_tls13.properties`).",
                                matched_token="kafka-client-auth-none",
                            )
                        )
                if has_redis_tls_port and not has_redis_port_zero and not has_redis_explicit_cleartext_port:
                    findings.append(
                        AuditFinding(
                            rule_id="data-tier-tls-or-auth-weak",
                            severity="HIGH",
                            standard="NSA PP-26-4956 Action 2 / Plan B REX-004 (Redis/Valkey)",
                            location=f"{rel}:{first_redis_tls_port_lineno or 1}",
                            summary="Redis/Valkey configures `tls-port` without explicit `port 0`, leaving the default cleartext TCP port 6379 open.",
                            remediation="Add explicit `port 0` alongside `tls-port 6379` (`redis_valkey_p384_tls13.conf`).",
                            matched_token="redis-implicit-cleartext-port",
                        )
                    )

            # REX-006: Top OSS Web / Runtime / Data-Tier TLS 1.3 & Verification checks (PHP, MySQL/MariaDB, MongoDB, RabbitMQ, Node.js, Python)
            ext_lower = path.suffix.lower()
            is_mongo_ctx = (
                "mongo" in name_lower
                or bool(_MONGO_CTX_RE.search(full_active))
                or (bool(_MONGO_NET_KEY_RE.search(full_active)) and bool(_MONGO_TLS_KEY_RE.search(full_active)))
            )
            is_mysql_ctx = (
                name_lower in {"my.cnf", "my.ini"}
                or "mysql" in name_lower
                or "mariadb" in name_lower
                or bool(_MYSQL_CTX_RE.search(full_active))
            )
            has_rabbit_ssl_listener = bool(_RABBITMQ_SSL_LISTENER_RE.search(full_active))
            has_rabbit_tcp_none = bool(_RABBITMQ_TCP_NONE_RE.search(full_active))
            has_rabbit_explicit_tcp = False
            first_rabbit_ssl_lineno: Optional[int] = None

            for lineno, act in active_lines:
                if _MONGO_URI_BYPASS_RE.search(act):
                    findings.append(
                        AuditFinding(
                            rule_id="oss-runtime-tls-weak",
                            severity="HIGH",
                            standard="RFC 6125 / Plan B REX-006 (MongoDB URI)",
                            location=f"{rel}:{lineno}",
                            summary="MongoDB connection URI disables TLS or certificate/hostname verification (`tls=false`/`tlsInsecure=true`/`tlsAllowInvalid*`).",
                            remediation="Remove TLS bypass query parameters and enforce `tls=true` with verified P-384 CA (`mongodb_p384_tls13.yaml`).",
                            matched_token="mongodb-uri-tls-bypass",
                        )
                    )
                if ext_lower == ".php":
                    if _PHP_CURL_VERIFY_OFF_RE.search(act):
                        findings.append(
                            AuditFinding(
                                rule_id="oss-runtime-tls-weak",
                                severity="HIGH",
                                standard="RFC 6125 / NSA PP-26-4956 / Plan B REX-006 (PHP cURL)",
                                location=f"{rel}:{lineno}",
                                summary="PHP cURL disables TLS certificate or strict hostname verification (`CURLOPT_SSL_VERIFYPEER=false/0` or `CURLOPT_SSL_VERIFYHOST!=2`).",
                                remediation="Enforce `CURLOPT_SSL_VERIFYPEER => true`, `CURLOPT_SSL_VERIFYHOST => 2`, and `CURL_SSLVERSION_TLSv1_3` (`php_tls13_p384_hardened.php`).",
                                matched_token="php-curl-verify-disabled",
                            )
                        )
                    if _PHP_PDO_VERIFY_OFF_RE.search(act):
                        findings.append(
                            AuditFinding(
                                rule_id="oss-runtime-tls-weak",
                                severity="HIGH",
                                standard="RFC 6125 / Plan B REX-006 (PHP PDO MySQL)",
                                location=f"{rel}:{lineno}",
                                summary="PHP PDO MySQL disables server certificate verification (`PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => false/0`).",
                                remediation="Enforce `PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => true` with P-384 CA (`php_tls13_p384_hardened.php` & `mysql_mariadb_p384_tls13.cnf`).",
                                matched_token="php-pdo-verify-disabled",
                            )
                        )
                    if _PHP_STREAM_VERIFY_OFF_RE.search(act):
                        findings.append(
                            AuditFinding(
                                rule_id="oss-runtime-tls-weak",
                                severity="HIGH",
                                standard="RFC 6125 / NSA PP-26-4956 / Plan B REX-006 (PHP Streams)",
                                location=f"{rel}:{lineno}",
                                summary="PHP TLS stream context disables peer verification or allows self-signed certificates.",
                                remediation="Enforce `verify_peer => true`, `verify_peer_name => true`, `allow_self_signed => false`, and `STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT` (`php_tls13_p384_hardened.php`).",
                                matched_token="php-stream-verify-disabled",
                            )
                        )
                    if _PHP_TLS_LEGACY_RE.search(act):
                        findings.append(
                            AuditFinding(
                                rule_id="oss-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B REX-006 (PHP TLS)",
                                location=f"{rel}:{lineno}",
                                summary="PHP configures legacy TLS < 1.3 or ANY/DEFAULT/SSLv23 crypto method constant.",
                                remediation="Upgrade to `STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT` / `CURL_SSLVERSION_TLSv1_3` (`php_tls13_p384_hardened.php`).",
                                matched_token="php-tls-legacy-version",
                            )
                        )
                if is_data_tier_ext:
                    if _MYSQL_CLEARTEXT_TRANSPORT_RE.match(act) or (is_mysql_ctx and _MYSQL_SSL_OFF_RE.match(act)):
                        findings.append(
                            AuditFinding(
                                rule_id="oss-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B REX-006 (MySQL/MariaDB)",
                                location=f"{rel}:{lineno}",
                                summary="MySQL/MariaDB allows cleartext transport or disables TLS (`require_secure_transport=OFF`, `skip_ssl`, `ssl=0`, empty `tls_version`, or `ssl-mode=DISABLED/PREFERRED`).",
                                remediation="Enforce `require_secure_transport = ON`, `tls_version = TLSv1.3`, and `ssl-mode = VERIFY_IDENTITY` (`mysql_mariadb_p384_tls13.cnf`).",
                                matched_token="mysql-cleartext-transport",
                            )
                        )
                    if is_mongo_ctx and _MONGO_TLS_MODE_WEAK_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="oss-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B REX-006 (MongoDB)",
                                location=f"{rel}:{lineno}",
                                summary="MongoDB `net.tls.mode` / `net.ssl.mode` does not mandate TLS (`disabled`/`allowTLS`/`preferTLS`/`allowSSL`/`preferSSL`).",
                                remediation="Enforce `mode: requireTLS` and `disabledProtocols: TLS1_0,TLS1_1,TLS1_2` (`mongodb_p384_tls13.yaml`).",
                                matched_token="mongodb-tls-not-required",
                            )
                        )
                    if _MONGO_DISABLED_PROTOS_RE.match(act):
                        m_dp = _MONGO_DISABLED_PROTOS_VAL_RE.match(act)
                        if m_dp:
                            raw_dp = m_dp.group(1).strip().lower()
                            dp_set = {tok.strip() for tok in raw_dp.split(",") if tok.strip()}
                            has_tls12_disabled = "tls1_2" in dp_set or "tlsv1.2" in dp_set
                            has_tls11_disabled = "tls1_1" in dp_set or "tlsv1.1" in dp_set
                            has_tls10_disabled = "tls1_0" in dp_set or "tlsv1.0" in dp_set
                            if raw_dp == "none" or not (has_tls10_disabled and has_tls11_disabled and has_tls12_disabled):
                                findings.append(
                                    AuditFinding(
                                        rule_id="oss-runtime-tls-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Plan B REX-006 (MongoDB)",
                                        location=f"{rel}:{lineno}",
                                        summary="MongoDB `disabledProtocols` leaves TLS <= 1.2 enabled (`none` or missing `TLS1_0,TLS1_1,TLS1_2`).",
                                        remediation="Enforce `disabledProtocols: TLS1_0,TLS1_1,TLS1_2` (`mongodb_p384_tls13.yaml`).",
                                        matched_token="mongodb-legacy-tls-enabled",
                                    )
                                )
                    if _MONGO_TLS_VERIFY_BYPASS_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="oss-runtime-tls-weak",
                                severity="HIGH",
                                standard="RFC 6125 / Plan B REX-006 (MongoDB)",
                                location=f"{rel}:{lineno}",
                                summary="MongoDB bypasses TLS certificate, hostname, or client-certificate verification.",
                                remediation="Set `allowInvalidCertificates: false`, `allowInvalidHostnames: false`, `allowConnectionsWithoutCertificates: false` (`mongodb_p384_tls13.yaml`).",
                                matched_token="mongodb-tls-verify-bypass",
                            )
                        )
                    if has_rabbit_ssl_listener and first_rabbit_ssl_lineno is None and _RABBITMQ_SSL_LISTENER_RE.match(act):
                        first_rabbit_ssl_lineno = lineno
                    if _RABBITMQ_TCP_OPEN_RE.match(act):
                        has_rabbit_explicit_tcp = True
                        findings.append(
                            AuditFinding(
                                rule_id="oss-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B REX-006 (RabbitMQ)",
                                location=f"{rel}:{lineno}",
                                summary="RabbitMQ exposes a cleartext AMQP TCP listener (`listeners.tcp.*`).",
                                remediation="Disable cleartext TCP via `listeners.tcp = none` and enforce `listeners.ssl.default = 5671` (`rabbitmq_p384_tls13.conf`).",
                                matched_token="rabbitmq-cleartext-listener",
                            )
                        )
                    if _RABBITMQ_VERIFY_NONE_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="oss-runtime-tls-weak",
                                severity="HIGH",
                                standard="RFC 6125 / Plan B REX-006 (RabbitMQ)",
                                location=f"{rel}:{lineno}",
                                summary="RabbitMQ disables TLS peer certificate verification (`ssl_options.verify = verify_none`).",
                                remediation="Enforce `ssl_options.verify = verify_peer` and `ssl_options.versions.1 = tlsv1.3` (`rabbitmq_p384_tls13.conf`).",
                                matched_token="rabbitmq-tls-verify-none",
                            )
                        )
                    if _RABBITMQ_NO_PEER_CERT_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="oss-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 / Plan B REX-006 (RabbitMQ)",
                                location=f"{rel}:{lineno}",
                                summary="RabbitMQ disables mandatory client certificate enforcement (`ssl_options.fail_if_no_peer_cert = false`).",
                                remediation="Enforce `ssl_options.fail_if_no_peer_cert = true` (`rabbitmq_p384_tls13.conf`).",
                                matched_token="rabbitmq-mtls-disabled",
                            )
                        )
                if (
                    ext_lower in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".env", ".yaml", ".yml", ".json", ".conf", ".sh"}
                    or name_lower in {".env", "dockerfile"}
                    or name_lower.startswith((".env.", "dockerfile."))
                ):
                    if _NODE_REJECT_UNAUTH_FALSE_RE.search(act):
                        findings.append(
                            AuditFinding(
                                rule_id="oss-runtime-tls-weak",
                                severity="HIGH",
                                standard="RFC 6125 / NSA PP-26-4956 / Plan B REX-006 (Node.js TLS)",
                                location=f"{rel}:{lineno}",
                                summary="Node.js disables TLS certificate validation (`rejectUnauthorized: false/!1/0` or `NODE_TLS_REJECT_UNAUTHORIZED=0`).",
                                remediation="Enforce `rejectUnauthorized: true`, `minVersion: 'TLSv1.3'`, and remove `NODE_TLS_REJECT_UNAUTHORIZED=0` (`nodejs_tls13_p384_server.mjs`).",
                                matched_token="nodejs-tls-reject-unauthorized-false",
                            )
                        )
                    if _NODE_TLS_LEGACY_METHOD_RE.search(act):
                        findings.append(
                            AuditFinding(
                                rule_id="oss-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B REX-006 (Node.js TLS)",
                                location=f"{rel}:{lineno}",
                                summary="Node.js configures deprecated legacy TLS `secureProtocol` method (`TLSv1*_method` / `SSLv23_method`).",
                                remediation="Remove `secureProtocol` and enforce `minVersion: 'TLSv1.3'`, `maxVersion: 'TLSv1.3'` (`nodejs_tls13_p384_server.mjs`).",
                                matched_token="nodejs-tls-legacy-method",
                            )
                        )
                if ext_lower == ".py":
                    if not re.match(r"^\s*(?:async\s+)?def\b", act) and _PYTHON_SSL_VERIFY_OFF_RE.search(act):
                        findings.append(
                            AuditFinding(
                                rule_id="oss-runtime-tls-weak",
                                severity="HIGH",
                                standard="RFC 6125 / NSA PP-26-4956 / Plan B REX-006 (Python SSL/Gunicorn)",
                                location=f"{rel}:{lineno}",
                                summary="Python HTTP/SSL disables certificate or hostname verification (`verify=False`, `ssl=False`, `_create_unverified_context`, `check_hostname=False`, or `CERT_NONE`).",
                                remediation="Use `ssl.create_default_context()` with `minimum_version = ssl.TLSVersion.TLSv1_3`, `check_hostname = True`, and `CERT_REQUIRED` (`gunicorn_uvicorn_tls13_p384.py`).",
                                matched_token="python-ssl-verify-disabled",
                            )
                        )
                    if _PYTHON_TLS_LEGACY_VER_RE.search(act):
                        findings.append(
                            AuditFinding(
                                rule_id="oss-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B REX-006 (Python SSL)",
                                location=f"{rel}:{lineno}",
                                summary="Python configures legacy `ssl.TLSVersion` below TLS 1.3 (`TLSv1`, `TLSv1_1`, `TLSv1_2`, `SSLv3`).",
                                remediation="Enforce `ssl.TLSVersion.TLSv1_3` (`gunicorn_uvicorn_tls13_p384.py`).",
                                matched_token="python-tls-legacy-version",
                            )
                        )
            if is_data_tier_ext and has_rabbit_ssl_listener and not has_rabbit_tcp_none and not has_rabbit_explicit_tcp:
                findings.append(
                    AuditFinding(
                        rule_id="oss-runtime-tls-weak",
                        severity="HIGH",
                        standard="NSA PP-26-4956 Action 2 / Plan B REX-006 (RabbitMQ)",
                        location=f"{rel}:{first_rabbit_ssl_lineno or 1}",
                        summary="RabbitMQ configures `listeners.ssl.*` without explicit `listeners.tcp = none`, leaving cleartext AMQP port 5672 open by default.",
                        remediation="Add explicit `listeners.tcp = none` alongside `listeners.ssl.default = 5671` (`rabbitmq_p384_tls13.conf`).",
                        matched_token="rabbitmq-implicit-cleartext-listener",
                    )
                )

            # Wave B1.2: Enterprise & Top OSS Runtimes (Go crypto/tls, Rust rustls/reqwest, Java/Spring Boot, Elasticsearch/OpenSearch, Postfix)
            for lineno, act in active_lines:
                code_act = c_string_masked_lines[lineno - 1] if c_string_masked_lines is not None else act
                if ext_lower == ".go":
                    if _GO_INSECURE_SKIP_VERIFY_RE.search(code_act):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="RFC 6125 / NSA PP-26-4956 / Plan B Wave B1.2 (Go crypto/tls)",
                                location=f"{rel}:{lineno}",
                                summary="Go `crypto/tls` disables TLS certificate & hostname verification (`InsecureSkipVerify: true` / `= true`).",
                                remediation="Enforce `InsecureSkipVerify: false`, `MinVersion: tls.VersionTLS13`, and `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}` (`go_tls13_p384_hybrid_server.go`).",
                                matched_token="go-tls-insecure-skip-verify",
                            )
                        )
                    if _GO_TLS_LEGACY_VER_RE.search(code_act):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B Wave B1.2 (Go crypto/tls)",
                                location=f"{rel}:{lineno}",
                                summary="Go `crypto/tls` configures legacy TLS/SSL version below TLS 1.3 (`VersionTLS12`/`VersionTLS11`/`VersionTLS10`/`VersionSSL30`).",
                                remediation="Upgrade to `MinVersion: tls.VersionTLS13` with `tls.X25519MLKEM768` + `tls.CurveP384` (`go_tls13_p384_hybrid_server.go`).",
                                matched_token="go-tls-legacy-version",
                            )
                        )
                elif ext_lower == ".rs":
                    if _RUST_DANGER_ACCEPT_RE.search(code_act):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="RFC 6125 / NSA PP-26-4956 / Plan B Wave B1.2 (Rust TLS)",
                                location=f"{rel}:{lineno}",
                                summary="Rust TLS client disables certificate or hostname validation (`danger_accept_invalid_certs(true)` / `danger_accept_invalid_hostnames(true)` / `SslVerifyMode::NONE`).",
                                remediation="Remove TLS verification bypasses and enforce `rustls` TLS 1.3 + `X25519MLKEM768` / `SECP384R1` (`rustls_pqc_p384_server.rs`).",
                                matched_token="rust-tls-danger-accept-invalid",
                            )
                        )
                    if _RUST_DANGEROUS_VERIFIER_RE.search(code_act):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="RFC 6125 / Plan B Wave B1.2 (Rust rustls)",
                                location=f"{rel}:{lineno}",
                                summary="Rust `rustls` uses `.with_custom_certificate_verifier(...)` / `DangerousClientConfigBuilder`, bypassing standard WebPKI verification.",
                                remediation="Use `WebPkiServerVerifier` / `WebPkiClientVerifier` with pinned P-384 CA root store (`rustls_pqc_p384_server.rs`).",
                                matched_token="rust-rustls-dangerous-verifier",
                            )
                        )
                    if _RUST_TLS_LEGACY_VER_RE.search(code_act):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B Wave B1.2 (Rust TLS)",
                                location=f"{rel}:{lineno}",
                                summary="Rust TLS configures legacy TLS/SSL protocol below TLS 1.3 (`TLS12` / `Protocol::Tlsv10..12` / `Version::TLS_1_0..2` / `Sslv3`).",
                                remediation="Restrict `with_protocol_versions(&[&rustls::version::TLS13])` with `aws-lc-rs` `X25519MLKEM768` + `SECP384R1` (`rustls_pqc_p384_server.rs`).",
                                matched_token="rust-tls-legacy-version",
                            )
                        )
                elif ext_lower in {".java", ".kt", ".kts"}:
                    if _JAVA_HOSTNAME_VERIFY_ID_RE.search(code_act) or _JAVA_ENDPOINT_ID_OFF_RE.search(act):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="RFC 6125 / NSA PP-26-4956 / Plan B Wave B1.2 (Java/Kotlin TLS)",
                                location=f"{rel}:{lineno}",
                                summary="Java/Kotlin disables TLS hostname, endpoint-identification, or trust verification (`NoopHostnameVerifier`, `TrustAllStrategy`, `InsecureTrustManagerFactory`, pass-through verifier, or empty `setEndpointIdentificationAlgorithm`).",
                                remediation="Restore strict HTTPS endpoint identification (`HTTPS` algorithm) and enforce TLS 1.3 P-384 (`spring_boot_tomcat_tls13_p384.yml`).",
                                matched_token="java-tls-hostname-verify-disabled",
                            )
                        )
                    if _JAVA_SSLCONTEXT_LEGACY_RE.search(act):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B Wave B1.2 (Java/Kotlin TLS)",
                                location=f"{rel}:{lineno}",
                                summary="Java/Kotlin `SSLContext.getInstance(...)` pins a legacy SSL/TLS protocol below TLS 1.3.",
                                remediation="Use `SSLContext.getInstance(\"TLSv1.3\")` and `-Djdk.tls.namedGroups=X25519MLKEM768,secp384r1` (`spring_boot_tomcat_tls13_p384.yml`).",
                                matched_token="java-sslcontext-legacy-protocol",
                            )
                        )
                elif ext_lower == ".properties":
                    if _SPRING_PROPS_SSL_DISABLED_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B Wave B1.2 (Spring Boot/Tomcat)",
                                location=f"{rel}:{lineno}",
                                summary="Spring Boot / Embedded Tomcat disables server TLS (`server.ssl.enabled=false`).",
                                remediation="Enable `server.ssl.enabled=true` with `enabled-protocols=TLSv1.3` and P-384 PEM bundle (`spring_boot_tomcat_tls13_p384.yml`).",
                                matched_token="spring-boot-ssl-disabled",
                            )
                        )
                    if _SPRING_PROPS_ENABLED_PROTO_WEAK_RE.match(act) or _SPRING_PROPS_PROTO_WEAK_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B Wave B1.2 (Spring Boot/Tomcat)",
                                location=f"{rel}:{lineno}",
                                summary="Spring Boot / Embedded Tomcat enables legacy SSL/TLS protocol below TLS 1.3.",
                                remediation="Restrict `server.ssl.enabled-protocols` strictly to `TLSv1.3` with `TLS_AES_256_GCM_SHA384` (`spring_boot_tomcat_tls13_p384.yml`).",
                                matched_token="spring-boot-tls-legacy-protocol",
                            )
                        )
                if ext_lower in {".cf", ".conf", ".cfg"}:
                    if _POSTFIX_TLS_SECURITY_NONE_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B Wave B1.2 (Postfix SMTP)",
                                location=f"{rel}:{lineno}",
                                summary="Postfix disables SMTP/LMTP TLS (`*_tls_security_level = none`).",
                                remediation="Enforce `smtpd_tls_security_level = encrypt` (or `may` on port 25 MX with `>=TLSv1.3`) and `smtp_tls_security_level = dane` (`postfix_smtp_tls13_p384.cf`).",
                                matched_token="postfix-tls-disabled",
                            )
                        )
                    m_pfp = _POSTFIX_TLS_PROTOCOLS_RE.match(act)
                    if m_pfp and is_postfix_protocol_value_weak(m_pfp.group(2)):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B Wave B1.2 (Postfix SMTP)",
                                location=f"{rel}:{lineno}",
                                summary=f"Postfix `{m_pfp.group(1)}` permits legacy SSL/TLS <= 1.2 or blocks TLS 1.3 (`{m_pfp.group(2).strip()[:64]}`).",
                                remediation="Enforce `smtpd_tls_mandatory_protocols = >=TLSv1.3` and `smtpd_tls_protocols = >=TLSv1.3` (`postfix_smtp_tls13_p384.cf`).",
                                matched_token="postfix-tls-legacy-protocol",
                            )
                        )
                    if _POSTFIX_TLS_WEAK_CIPHERS_RE.match(act):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B Wave B1.2 (Postfix SMTP)",
                                location=f"{rel}:{lineno}",
                                summary="Postfix configures weak or cleartext SMTP TLS cipher grade (`export`/`low`/`medium`/`null`).",
                                remediation="Enforce `smtpd_tls_mandatory_ciphers = high` and `>=TLSv1.3` (`postfix_smtp_tls13_p384.cf`).",
                                matched_token="postfix-tls-weak-ciphers",
                            )
                        )

            # Indentation-scoped YAML key-path audit for Spring Boot, Elasticsearch 8.x, and OpenSearch 2.x
            if ext_lower in {".yml", ".yaml"}:
                for lineno, ypath, yval, _is_item in iter_yaml_key_path_events(active_lines):
                    yval_clean = yval.strip().strip("\"'").strip()
                    yval_low = yval_clean.lower()
                    # Spring Boot server.ssl.* & spring.ssl.bundle.*
                    if ypath == ("server", "ssl", "enabled") and yval_low == "false":
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B Wave B1.2 (Spring Boot/Tomcat)",
                                location=f"{rel}:{lineno}",
                                summary="Spring Boot / Embedded Tomcat disables server TLS (`server.ssl.enabled: false`).",
                                remediation="Enable `server.ssl.enabled: true` with `enabled-protocols: [TLSv1.3]` and P-384 PEM bundle (`spring_boot_tomcat_tls13_p384.yml`).",
                                matched_token="spring-boot-ssl-disabled",
                            )
                        )
                    elif ypath == ("server", "ssl", "protocol") and _SPRING_SSL_PROTO_WEAK_VAL_RE.match(yval_clean):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B Wave B1.2 (Spring Boot/Tomcat)",
                                location=f"{rel}:{lineno}",
                                summary=f"Spring Boot / Embedded Tomcat pins legacy SSL/TLS protocol (`server.ssl.protocol: {yval_clean}`).",
                                remediation="Use `server.ssl.protocol: TLS` with `enabled-protocols: [TLSv1.3]` (`spring_boot_tomcat_tls13_p384.yml`).",
                                matched_token="spring-boot-tls-legacy-protocol",
                            )
                        )
                    elif (
                        ypath == ("server", "ssl", "enabled-protocols")
                        or (len(ypath) >= 4 and ypath[:3] == ("spring", "ssl", "bundle") and ypath[-1] == "enabled-protocols")
                    ) and _LEGACY_TLS_VAL_RE.search(yval):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B Wave B1.2 (Spring Boot/Tomcat)",
                                location=f"{rel}:{lineno}",
                                summary="Spring Boot / Embedded Tomcat `enabled-protocols` permits legacy SSL/TLS below TLS 1.3.",
                                remediation="Restrict `enabled-protocols` strictly to `TLSv1.3` with `TLS_AES_256_GCM_SHA384` (`spring_boot_tomcat_tls13_p384.yml`).",
                                matched_token="spring-boot-tls-legacy-protocol",
                            )
                        )
                    # Elasticsearch 8.x (`xpack.security.*`) & OpenSearch 2.x (`plugins.security.*`)
                    elif (
                        (ypath == ("xpack", "security", "enabled") and yval_low == "false")
                        or (ypath == ("plugins", "security", "enabled") and yval_low == "false")
                        or (ypath == ("plugins", "security", "disabled") and yval_low == "true")
                    ):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="CRITICAL",
                                standard="NSA PP-26-4956 / Plan B Wave B1.2 (Elasticsearch/OpenSearch)",
                                location=f"{rel}:{lineno}",
                                summary="Elasticsearch/OpenSearch disables security & transport TLS (`xpack.security.enabled: false` / `plugins.security.disabled: true`).",
                                remediation="Enable security (`xpack.security.enabled: true` / `plugins.security.disabled: false`) and enforce HTTP + transport mTLS 1.3 P-384 (`elasticsearch_opensearch_tls13_p384.yml`).",
                                matched_token="elasticsearch-security-disabled",
                            )
                        )
                    elif (
                        (len(ypath) == 5 and ypath[:2] == ("xpack", "security") and ypath[2] in ("http", "transport") and ypath[3:] == ("ssl", "enabled") and yval_low == "false")
                        or (len(ypath) == 5 and ypath[:3] == ("plugins", "security", "ssl") and ypath[3] in ("http", "transport") and ypath[4] == "enabled" and yval_low == "false")
                    ):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B Wave B1.2 (Elasticsearch/OpenSearch)",
                                location=f"{rel}:{lineno}",
                                summary="Elasticsearch/OpenSearch disables HTTP or cluster transport TLS (`ssl.enabled: false`).",
                                remediation="Enforce `ssl.enabled: true`, TLSv1.3 protocols, and full hostname verification (`elasticsearch_opensearch_tls13_p384.yml`).",
                                matched_token="elasticsearch-tls-disabled",
                            )
                        )
                    elif (
                        (len(ypath) == 5 and ypath[:2] == ("xpack", "security") and ypath[2] in ("http", "transport") and ypath[3:] == ("ssl", "verification_mode") and yval_low == "none")
                        or (len(ypath) == 5 and ypath[:3] == ("plugins", "security", "ssl") and ypath[3] in ("http", "transport") and ypath[4] == "enforce_hostname_verification" and yval_low == "false")
                    ):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="RFC 6125 / Plan B Wave B1.2 (Elasticsearch/OpenSearch)",
                                location=f"{rel}:{lineno}",
                                summary="Elasticsearch/OpenSearch disables TLS certificate or hostname verification (`verification_mode: none` / `enforce_hostname_verification: false`).",
                                remediation="Enforce `verification_mode: full` (Elasticsearch) or `enforce_hostname_verification: true` (OpenSearch) (`elasticsearch_opensearch_tls13_p384.yml`).",
                                matched_token="elasticsearch-tls-verify-none",
                            )
                        )
                    elif (
                        (len(ypath) == 5 and ypath[:2] == ("xpack", "security") and ypath[2] in ("http", "transport") and ypath[3:] == ("ssl", "supported_protocols") and _LEGACY_TLS_VAL_RE.search(yval))
                        or (len(ypath) == 5 and ypath[:3] == ("plugins", "security", "ssl") and ypath[3] in ("http", "transport") and ypath[4] == "enabled_protocols" and _LEGACY_TLS_VAL_RE.search(yval))
                    ):
                        findings.append(
                            AuditFinding(
                                rule_id="enterprise-runtime-tls-weak",
                                severity="HIGH",
                                standard="NSA PP-26-4956 Action 2 / Plan B Wave B1.2 (Elasticsearch/OpenSearch)",
                                location=f"{rel}:{lineno}",
                                summary="Elasticsearch/OpenSearch TLS protocol list permits legacy SSL/TLS <= 1.2.",
                                remediation="Restrict `supported_protocols` / `enabled_protocols` strictly to `[\"TLSv1.3\"]` (`elasticsearch_opensearch_tls13_p384.yml`).",
                                matched_token="elasticsearch-tls-legacy-protocol",
                            )
                        )

            # Plan B Wave B3.2: WireGuard missing/zero/malformed PresharedKey (Noise_IKpsk2 HNDL PQ floor)
            if ext_lower in {".conf", ".ini", ".cfg", ".txt"} and active_lines:
                has_wg_peer = any(re.match(r"^\s*\[peer\]\s*$", a, re.IGNORECASE) for _, a in active_lines)
                has_wg_pub = any(re.match(r"^\s*PublicKey\s*=\s*\S+", a, re.IGNORECASE) for _, a in active_lines)
                has_wg_iface_or_peer_keys = any(
                    re.match(r"^\s*\[interface\]\s*$", a, re.IGNORECASE)
                    or re.match(r"^\s*(?:AllowedIPs|Endpoint|PersistentKeepalive)\s*=", a, re.IGNORECASE)
                    for _, a in active_lines
                )
                has_wg_ctx = has_wg_peer and has_wg_pub and has_wg_iface_or_peer_keys
                if has_wg_ctx:
                    wg_in_peer = False
                    wg_peer_start = 0
                    wg_peer_has_pub = False
                    wg_peer_has_valid_psk = False
                    wg_peer_weak_psk_line = 0

                    def _is_valid_wg_psk(val: str) -> bool:
                        if not val:
                            return False
                        low = val.lower()
                        if low in {"none", "null", "false", "0", "disabled", "off"}:
                            return False
                        # Accept explicit non-blank template / secret-manager placeholders (`<TOKEN>`, `${VAR}`, `{{VAR}}`, `$ENV`, `vault:...`)
                        if (
                            bool(re.fullmatch(r"<[^\s<>]+>", val))
                            or bool(re.fullmatch(r"\$\{[^\s{}]+\}", val))
                            or bool(re.fullmatch(r"\{\{\s*[^\s{}]+\s*\}\}", val))
                            or bool(re.fullmatch(r"\$[A-Z_][A-Z0-9_]*", val))
                            or bool(re.match(r"^(?:vault|kms|secretsmanager|sops|file):[^\s]+$", val, re.IGNORECASE))
                        ):
                            return True
                        # Otherwise enforce exact WireGuard 32-byte non-constant Base64 key (44 chars ending in `=`)
                        if len(val) != 44 or not val.endswith("="):
                            return False
                        try:
                            raw_k = base64.b64decode(val.encode("ascii"), validate=True)
                        except (ValueError, UnicodeEncodeError):
                            return False
                        return len(raw_k) == 32 and len(set(raw_k)) > 1

                    def _flush_wg_peer() -> None:
                        if wg_in_peer and wg_peer_has_pub and not wg_peer_has_valid_psk:
                            loc_ln = wg_peer_weak_psk_line or wg_peer_start
                            findings.append(
                                AuditFinding(
                                    rule_id="vpn-wireguard-missing-psk",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 / Plan B Wave B3.2 (WireGuard Noise_IKpsk2)",
                                    location=f"{rel}:{loc_ln}",
                                    summary="WireGuard [Peer] block omits, zeroes, or sets an invalid `PresharedKey` (standalone X25519 is exposed to HNDL).",
                                    remediation="Add a valid 256-bit Base64 `PresharedKey` per peer and rotate continuously via `rosenpass_wireguard_hybrid.toml` or `wireguard_psk_rotator.sh` (`wireguard_hardened_psk.conf`).",
                                    matched_token="wireguard-peer-missing-psk",
                                )
                            )

                    for lineno, act in active_lines:
                        sec_m = re.match(r"^\s*\[([^\]]+)\]\s*$", act)
                        if sec_m:
                            _flush_wg_peer()
                            sec_name = sec_m.group(1).strip().lower()
                            wg_in_peer = sec_name == "peer"
                            wg_peer_start = lineno
                            wg_peer_has_pub = False
                            wg_peer_has_valid_psk = False
                            wg_peer_weak_psk_line = 0
                            continue
                        if not wg_in_peer:
                            continue
                        if re.match(r"^\s*PublicKey\s*=\s*\S+", act, re.IGNORECASE):
                            wg_peer_has_pub = True
                        psk_m = re.match(r"^\s*PresharedKey\s*=\s*(.*)$", act, re.IGNORECASE)
                        if psk_m:
                            psk_val = psk_m.group(1).strip().strip("\"'").strip()
                            # WireGuard uses last-wins semantics for duplicate PresharedKey lines!
                            if _is_valid_wg_psk(psk_val):
                                wg_peer_has_valid_psk = True
                                wg_peer_weak_psk_line = 0
                            else:
                                wg_peer_has_valid_psk = False
                                wg_peer_weak_psk_line = lineno
                    _flush_wg_peer()

            # Plan B Wave B3.2: OpenVPN 2.6+ weak cipher / legacy TLS / static DH / inline block / missing tls-crypt-v2 audit
            if ext_lower in {".ovpn", ".conf", ".cfg", ".txt"} and active_lines:
                ovpn_lines: List[Tuple[int, str]] = []
                for lineno, act in active_lines:
                    # Strip OpenVPN `;` comments outside quotes on local copy only
                    in_s = False
                    in_d = False
                    cut = len(act)
                    for idx, ch in enumerate(act):
                        if ch == "'" and not in_d:
                            in_s = not in_s
                        elif ch == '"' and not in_s:
                            in_d = not in_d
                        elif ch == ";" and not in_s and not in_d:
                            cut = idx
                            break
                    cleaned = act[:cut].strip()
                    if cleaned:
                        ovpn_lines.append((lineno, cleaned))

                _OVPN_STRONG_DIRS = {
                    "tls-crypt", "tls-crypt-v2", "tls-auth", "tls-version-min", "tls-version-max",
                    "data-ciphers", "data-ciphers-fallback", "ncp-ciphers", "ncp-disable",
                    "remote-cert-tls", "ecdh-curve", "tls-ciphersuites", "tls-cipher",
                    "tls-server", "tls-client", "verify-client-cert", "client-cert-not-required",
                }
                _OVPN_INLINE_TAGS = {
                    "tls-crypt", "tls-crypt-v2", "tls-auth", "dh", "ca", "cert", "key",
                    "secret", "extra-certs", "crl-verify", "key-direction",
                }
                ovpn_parsed: List[Tuple[int, str, List[str]]] = []
                ovpn_inline_hits: List[Tuple[int, str, bool]] = []
                ovpn_strong_hit = False
                ovpn_has_dev = False
                ovpn_has_proto = False
                in_inline_tag: Optional[str] = None
                in_inline_open_ln = 0
                in_inline_has_body = False
                for lineno, cleaned in ovpn_lines:
                    if in_inline_tag is not None:
                        if cleaned.lower() == f"</{in_inline_tag}>":
                            ovpn_inline_hits.append((in_inline_open_ln, in_inline_tag, in_inline_has_body))
                            in_inline_tag = None
                            in_inline_open_ln = 0
                            in_inline_has_body = False
                        elif cleaned.strip():
                            in_inline_has_body = True
                        continue
                    m_open = re.fullmatch(r"<([A-Za-z0-9_-]+)>", cleaned)
                    if m_open and m_open.group(1).lower() in _OVPN_INLINE_TAGS:
                        tag_l = m_open.group(1).lower()
                        in_inline_tag = tag_l
                        in_inline_open_ln = lineno
                        in_inline_has_body = False
                        if tag_l in ("tls-crypt", "tls-crypt-v2", "tls-auth", "dh"):
                            ovpn_strong_hit = True
                        continue
                    parts = cleaned.split()
                    if not parts:
                        continue
                    d_name = parts[0].strip("\"'").lower()
                    if d_name.startswith("--"):
                        d_name = d_name[2:]
                    args = [p.strip("\"'") for p in parts[1:]]
                    ovpn_parsed.append((lineno, d_name, args))
                    if d_name in _OVPN_STRONG_DIRS:
                        ovpn_strong_hit = True
                    elif d_name in ("dev", "dev-type") and args and args[0].lower().startswith(("tun", "tap")):
                        ovpn_has_dev = True
                    elif d_name == "proto" and args and args[0].lower().startswith(("udp", "tcp")):
                        ovpn_has_proto = True

                if ext_lower == ".ovpn" or ovpn_strong_hit or (ovpn_has_dev and ovpn_has_proto):
                    ovpn_has_tls_crypt = False
                    ovpn_tls_auth_line = 0
                    ovpn_has_role = False
                    ovpn_role_line = 0
                    for iln, tag_l, has_body in ovpn_inline_hits:
                        if tag_l in ("tls-crypt", "tls-crypt-v2"):
                            if has_body:
                                ovpn_has_tls_crypt = True
                        elif tag_l == "tls-auth":
                            ovpn_tls_auth_line = iln
                        elif tag_l == "dh":
                            findings.append(
                                AuditFinding(
                                    rule_id="vpn-openvpn-weak-crypto",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (OpenVPN)",
                                    location=f"{rel}:{iln}",
                                    summary="OpenVPN embeds static FFDHE `<dh>` parameters instead of ephemeral ECDHE (`dh none`).",
                                    remediation="Remove `<dh>` parameters and enforce `dh none` with `tls-groups secp384r1` (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                    matched_token="openvpn-static-dh-params",
                                )
                            )

                    _OVPN_WEAK_DATA_RE = re.compile(r"(?:CBC|CFB|OFB|ECB|BF-|DES|RC2|RC4|CAST5|SEED|AES-128-|AES-192-)", re.IGNORECASE)
                    for lineno, d_name, args in ovpn_parsed:
                        arg0 = args[0] if args else ""
                        arg0_low = arg0.lower()
                        if d_name in ("tls-server", "tls-client", "server", "client"):
                            ovpn_has_role = True
                            if not ovpn_role_line:
                                ovpn_role_line = lineno
                        elif d_name in ("tls-crypt", "tls-crypt-v2") and arg0:
                            ovpn_has_tls_crypt = True
                        elif d_name == "tls-auth":
                            ovpn_tls_auth_line = lineno
                        elif d_name == "dh" and arg0 and arg0_low != "none":
                            findings.append(
                                AuditFinding(
                                    rule_id="vpn-openvpn-weak-crypto",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (OpenVPN)",
                                    location=f"{rel}:{lineno}",
                                    summary=f"OpenVPN configures static FFDHE DH parameters (`dh {arg0}`) instead of ephemeral ECDHE (`dh none`).",
                                    remediation="Replace static DH parameters with `dh none` and `tls-groups secp384r1` (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                    matched_token="openvpn-static-dh-params",
                                )
                            )
                        elif d_name == "cipher" and arg0:
                            if arg0_low == "none":
                                findings.append(
                                    AuditFinding(
                                        rule_id="vpn-openvpn-weak-crypto",
                                        severity="CRITICAL",
                                        standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (OpenVPN)",
                                        location=f"{rel}:{lineno}",
                                        summary="OpenVPN disables tunnel data-channel encryption (`cipher none`).",
                                        remediation="Remove `cipher none` and enforce `data-ciphers AES-256-GCM:CHACHA20-POLY1305` (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                        matched_token="openvpn-cipher-none",
                                    )
                                )
                            elif _OVPN_WEAK_DATA_RE.search(arg0):
                                findings.append(
                                    AuditFinding(
                                        rule_id="vpn-openvpn-weak-crypto",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (OpenVPN)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"OpenVPN configures legacy/non-AEAD/sub-256-bit cipher (`cipher {arg0}`).",
                                        remediation="Use `data-ciphers AES-256-GCM:CHACHA20-POLY1305` and `data-ciphers-fallback AES-256-GCM` (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                        matched_token="openvpn-weak-data-cipher",
                                    )
                                )
                        elif d_name in ("data-ciphers", "ncp-ciphers", "data-ciphers-fallback") and arg0:
                            ciphers = [c.strip() for c in arg0.split(":") if c.strip()]
                            if any(c.lower() == "none" for c in ciphers):
                                findings.append(
                                    AuditFinding(
                                        rule_id="vpn-openvpn-weak-crypto",
                                        severity="CRITICAL",
                                        standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (OpenVPN)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"OpenVPN `{d_name}` permits unencrypted `none` cipher.",
                                        remediation="Restrict `data-ciphers` strictly to `AES-256-GCM:CHACHA20-POLY1305` (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                        matched_token="openvpn-cipher-none",
                                    )
                                )
                            elif any(_OVPN_WEAK_DATA_RE.search(c) for c in ciphers):
                                findings.append(
                                    AuditFinding(
                                        rule_id="vpn-openvpn-weak-crypto",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (OpenVPN)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"OpenVPN `{d_name}` permits legacy non-AEAD or sub-256-bit cipher.",
                                        remediation="Restrict `data-ciphers` strictly to `AES-256-GCM:CHACHA20-POLY1305` (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                        matched_token="openvpn-weak-data-cipher",
                                    )
                                )
                        elif d_name in ("tls-version-min", "tls-version-max") and arg0:
                            if arg0_low in {"1.0", "1.1", "1.2", "tlsv1", "tlsv1.0", "tlsv1.1", "tlsv1.2"}:
                                findings.append(
                                    AuditFinding(
                                        rule_id="vpn-openvpn-weak-crypto",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (OpenVPN)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"OpenVPN control channel permits or caps at legacy TLS (`{d_name} {arg0}`).",
                                        remediation="Pin `tls-version-min 1.3` (and remove any `tls-version-max <= 1.2`) with `tls-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256` (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                        matched_token="openvpn-tls-version-legacy",
                                    )
                                )
                        elif d_name == "tls-ciphersuites" and arg0:
                            suites = [s.strip() for s in arg0.split(":") if s.strip()]
                            if any(re.search(r"AES_128_|CCM_8|NULL", s, re.IGNORECASE) for s in suites):
                                findings.append(
                                    AuditFinding(
                                        rule_id="vpn-openvpn-weak-crypto",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (OpenVPN)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"OpenVPN `tls-ciphersuites` allows 128-bit or weak TLS 1.3 suite (`{arg0}`).",
                                        remediation="Restrict `tls-ciphersuites` strictly to `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256` (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                        matched_token="openvpn-weak-tls-ciphersuite",
                                    )
                                )
                        elif d_name == "tls-cipher" and arg0:
                            suites = [s.strip() for s in arg0.split(":") if s.strip()]
                            if any(
                                re.search(
                                    r"(?:CBC|SHA$|MD5|DES|RC4|NULL|EXPORT|AES-128|AES128|DHE-RSA|@SECLEVEL=[01]\b|^(?:ALL|DEFAULT|HIGH)(?:$|@))",
                                    s,
                                    re.IGNORECASE,
                                )
                                for s in suites
                            ):
                                findings.append(
                                    AuditFinding(
                                        rule_id="vpn-openvpn-weak-crypto",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (OpenVPN)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"OpenVPN legacy `tls-cipher` configures weak TLS 1.2 cipher suite (`{arg0}`).",
                                        remediation="Remove legacy `tls-cipher` and enforce `tls-version-min 1.3` with `tls-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256` (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                        matched_token="openvpn-weak-tls-ciphersuite",
                                    )
                                )
                        elif d_name == "auth" and arg0:
                            if arg0_low == "none":
                                findings.append(
                                    AuditFinding(
                                        rule_id="vpn-openvpn-weak-crypto",
                                        severity="CRITICAL",
                                        standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (OpenVPN)",
                                        location=f"{rel}:{lineno}",
                                        summary="OpenVPN disables HMAC authentication (`auth none`).",
                                        remediation="Enforce `auth SHA384` (or `SHA512`) alongside AEAD `AES-256-GCM` (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                        matched_token="openvpn-weak-auth-digest",
                                    )
                                )
                            elif arg0_low in {"md5", "sha1", "sha", "sha224", "ripemd160"}:
                                findings.append(
                                    AuditFinding(
                                        rule_id="vpn-openvpn-weak-crypto",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (OpenVPN)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"OpenVPN uses legacy HMAC digest (`auth {arg0}`).",
                                        remediation="Upgrade to `auth SHA384` with `data-ciphers AES-256-GCM:CHACHA20-POLY1305` (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                        matched_token="openvpn-weak-auth-digest",
                                    )
                                )
                        elif d_name in ("ecdh-curve", "tls-groups") and arg0:
                            grp_tokens = [g.strip() for g in arg0.split(":") if g.strip()]
                            if any(
                                re.fullmatch(r"(?:prime256v1|secp256r1|p-256|secp224r1|secp192r1|prime192v1|x25519)", g, re.IGNORECASE)
                                for g in grp_tokens
                            ):
                                findings.append(
                                    AuditFinding(
                                        rule_id="vpn-openvpn-weak-crypto",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (OpenVPN)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"OpenVPN `{d_name}` pins deprecated/standalone 256-bit ECDH curve (`{arg0}`).",
                                        remediation="Upgrade to `tls-groups secp384r1` (or `X25519MLKEM768:secp384r1` on OpenSSL 3.5+) (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                        matched_token="openvpn-weak-ecdh-curve",
                                    )
                                )
                        elif d_name == "ncp-disable":
                            findings.append(
                                AuditFinding(
                                    rule_id="vpn-openvpn-weak-crypto",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (OpenVPN)",
                                    location=f"{rel}:{lineno}",
                                    summary="OpenVPN disables AEAD cipher negotiation (`ncp-disable`).",
                                    remediation="Remove `ncp-disable` and enforce `data-ciphers AES-256-GCM:CHACHA20-POLY1305` (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                    matched_token="openvpn-ncp-disabled",
                                )
                            )
                        elif d_name == "client-cert-not-required" or (d_name == "verify-client-cert" and arg0_low in ("none", "optional")):
                            findings.append(
                                AuditFinding(
                                    rule_id="vpn-openvpn-weak-crypto",
                                    severity="CRITICAL",
                                    standard="NSA PP-26-4956 / Plan B Wave B3.2 (OpenVPN mTLS)",
                                    location=f"{rel}:{lineno}",
                                    summary=f"OpenVPN disables mandatory client certificate verification (`{d_name} {arg0}`)." if arg0 else f"OpenVPN disables client certificate verification (`{d_name}`).",
                                    remediation="Enforce `verify-client-cert require` and `remote-cert-tls client` with P-384 PKI (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                    matched_token="openvpn-client-cert-disabled",
                                )
                            )
                    if ovpn_tls_auth_line and not ovpn_has_tls_crypt:
                        findings.append(
                            AuditFinding(
                                rule_id="vpn-openvpn-weak-crypto",
                                severity="HIGH",
                                standard="NSA PP-26-4956 / Plan B Wave B3.2 (OpenVPN Control-Channel PQ Wrap)",
                                location=f"{rel}:{ovpn_tls_auth_line}",
                                summary="OpenVPN uses legacy `tls-auth` (HMAC-only) instead of 256-bit encrypting `tls-crypt-v2`.",
                                remediation="Migrate `tls-auth` to `tls-crypt-v2` to add 256-bit symmetric control-channel encryption and HNDL/DoS defense (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                matched_token="openvpn-legacy-tls-auth",
                            )
                        )
                    elif not ovpn_has_tls_crypt and ovpn_has_dev and ovpn_has_role:
                        findings.append(
                            AuditFinding(
                                rule_id="vpn-openvpn-weak-crypto",
                                severity="HIGH",
                                standard="NSA PP-26-4956 / Plan B Wave B3.2 (OpenVPN Control-Channel PQ Wrap)",
                                location=f"{rel}:{ovpn_role_line or (ovpn_parsed[0][0] if ovpn_parsed else 1)}",
                                summary="OpenVPN config omits `tls-crypt` / `tls-crypt-v2` 256-bit pre-shared control-channel wrapping.",
                                remediation="Enable `tls-crypt-v2` with per-client 256-bit wrapped keys for immediate symmetric quantum resistance on the control channel (`openvpn_tls13_p384_tls_crypt_v2.conf`).",
                                matched_token="openvpn-missing-tls-crypt-v2",
                            )
                        )

            # Plan B Wave B3.2: Istio / Cilium Service Mesh Strict mTLS & Transparent Cluster Encryption
            if ext_lower in {".yml", ".yaml"} and active_lines:
                _MESH_WEAK_CURVE_RE = re.compile(
                    r"(?<![A-Za-z0-9_-])(?:P-256|prime256v1|secp256r1|X25519)(?![A-Za-z0-9_-])",
                    re.IGNORECASE,
                )
                for doc_lines in _split_yaml_documents(active_lines):
                    doc_events = iter_yaml_key_path_events(doc_lines)
                    if not doc_events:
                        continue
                    doc_kind = ""
                    doc_api = ""
                    doc_meta_name = ""
                    doc_has_mesh_tls = False
                    doc_is_cilium = any("cilium" in a.lower() for _, a in doc_lines)
                    for _ln, yp, yv, _ii in doc_events:
                        yv_c = yv.strip().strip("\"'").strip().lower()
                        if yp == ("kind",):
                            doc_kind = yv_c
                        elif yp == ("apiversion",):
                            doc_api = yv_c
                        elif yp == ("metadata", "name"):
                            doc_meta_name = yv_c
                        elif any(seg in ("meshconfig", "meshmtls", "meshtls", "tlsdefaults") for seg in yp):
                            doc_has_mesh_tls = True
                        elif yp[-2:] == ("encryption", "type") and yv_c in ("wireguard", "ipsec"):
                            doc_is_cilium = True
                        elif yp[-2:] in {("encryption", "nodeencryption"), ("strictmode", "enabled")} and "encryption" in yp:
                            doc_is_cilium = True

                    # HIGH-2: Parse embedded Istio `ConfigMap` (`data.mesh: |`) YAML block scalars with original line numbers
                    if doc_kind == "configmap" and (
                        doc_meta_name.startswith("istio")
                        or any(yp == ("data", "mesh") for _, yp, _, _ in doc_events)
                    ):
                        idx_l = 0
                        while idx_l < len(doc_lines):
                            ln_m, act_m = doc_lines[idx_l]
                            m_mesh = re.match(r"^([ \t]*)['\"]?mesh['\"]?\s*:\s*[|>][+-]?\s*$", act_m, re.IGNORECASE)
                            if m_mesh:
                                base_ind = len(m_mesh.group(1).expandtabs(2))
                                block_raw: List[Tuple[int, str]] = []
                                j_l = idx_l + 1
                                while j_l < len(doc_lines):
                                    ln_b, act_b = doc_lines[j_l]
                                    b_exp = act_b.expandtabs(2)
                                    b_ind = len(b_exp) - len(b_exp.lstrip(" "))
                                    if b_ind <= base_ind:
                                        break
                                    block_raw.append((ln_b, b_exp))
                                    j_l += 1
                                if block_raw:
                                    min_ind = min(len(b) - len(b.lstrip(" ")) for _, b in block_raw)
                                    dedented = [(ln_b, b[min_ind:]) for ln_b, b in block_raw]
                                    emb_events = iter_yaml_key_path_events(dedented)
                                    if emb_events:
                                        doc_events.extend(emb_events)
                                        doc_has_mesh_tls = True
                                idx_l = j_l
                                continue
                            idx_l += 1

                    # Track Cilium ConfigMap data keys (`enable-wireguard`, `enable-ipsec`, `encrypt-node`, `enable-encryption-strict-mode`)
                    cilium_cm_vals: Dict[str, Tuple[int, str]] = {}
                    for lineno, ypath, yval, _is_item in doc_events:
                        if doc_is_cilium and ypath and ypath[-1] in (
                            "enable-wireguard", "enable-ipsec", "encrypt-node", "enable-encryption-strict-mode"
                        ):
                            cilium_cm_vals[ypath[-1]] = (lineno, yval.strip().strip("\"'").strip().lower())

                    seen_mesh_locs: set = set()
                    for lineno, ypath, yval, is_item in doc_events:
                        yval_clean = yval.strip().strip("\"'").strip()
                        yval_low = yval_clean.lower()

                        if doc_kind == "peerauthentication":
                            if (
                                ypath == ("spec", "mtls", "mode")
                                or (len(ypath) == 4 and ypath[:2] == ("spec", "portlevelmtls") and ypath[3] == "mode")
                            ) and yval_low in ("permissive", "disable"):
                                key_loc = (lineno, "istio-mtls-permissive-or-disabled")
                                if key_loc not in seen_mesh_locs:
                                    seen_mesh_locs.add(key_loc)
                                    findings.append(
                                        AuditFinding(
                                            rule_id="mesh-mtls-permissive-or-weak",
                                            severity="CRITICAL" if yval_low == "disable" else "HIGH",
                                            standard="NSA PP-26-4956 / NIST SP 800-204A / Plan B Wave B3.2 (Istio)",
                                            location=f"{rel}:{lineno}",
                                            summary=f"Istio PeerAuthentication permits plaintext or permissive mTLS (`mode: {yval_clean}`).",
                                            remediation="Enforce `spec.mtls.mode: STRICT` mesh-wide with TLS 1.3 + P-384 / ML-KEM hybrid (`istio_cilium_mesh_mtls_p384.yaml`).",
                                            matched_token="istio-mtls-permissive-or-disabled",
                                        )
                                    )
                        elif doc_kind == "destinationrule":
                            if (
                                (
                                    (len(ypath) >= 3 and ypath[-3:] == ("trafficpolicy", "tls", "mode"))
                                    or ("portlevelsettings" in ypath and len(ypath) >= 2 and ypath[-2:] == ("tls", "mode"))
                                )
                                and yval_low == "disable"
                            ) or (
                                is_item
                                and ypath[-1:] == ("portlevelsettings",)
                                and re.search(r"\btls\s*:\s*\{[^}]*\bmode\s*:\s*['\"]?disable['\"]?\b", yval, re.IGNORECASE)
                            ):
                                key_loc = (lineno, "istio-destination-tls-disabled")
                                if key_loc not in seen_mesh_locs:
                                    seen_mesh_locs.add(key_loc)
                                    findings.append(
                                        AuditFinding(
                                            rule_id="mesh-mtls-permissive-or-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 / NIST SP 800-204A / Plan B Wave B3.2 (Istio)",
                                            location=f"{rel}:{lineno}",
                                            summary="Istio DestinationRule disables upstream mTLS (`tls.mode: DISABLE`).",
                                            remediation="Enforce `tls.mode: ISTIO_MUTUAL` (or `MUTUAL` with P-384 certificates) (`istio_cilium_mesh_mtls_p384.yaml`).",
                                            matched_token="istio-destination-tls-disabled",
                                        )
                                    )

                        if doc_kind in ("istiooperator", "meshconfig") or "istio.io" in doc_api or doc_has_mesh_tls:
                            if len(ypath) >= 2 and ypath[-2] in ("meshtls", "meshmtls", "tlsdefaults") and ypath[-1] == "minprotocolversion":
                                if yval_low in {"tlsv1_0", "tlsv1_1", "tlsv1_2", "tls_auto", "tlsv1.0", "tlsv1.1", "tlsv1.2"}:
                                    key_loc = (lineno, "istio-mesh-tls-legacy-protocol")
                                    if key_loc not in seen_mesh_locs:
                                        seen_mesh_locs.add(key_loc)
                                        findings.append(
                                            AuditFinding(
                                                rule_id="mesh-mtls-permissive-or-weak",
                                                severity="HIGH",
                                                standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (Istio MeshConfig)",
                                                location=f"{rel}:{lineno}",
                                                summary=f"Istio MeshConfig pins legacy mTLS minimum version (`minProtocolVersion: {yval_clean}`).",
                                                remediation="Pin `minProtocolVersion: TLSV1_3` with `ecdhCurves: [\"X25519MLKEM768\", \"P-384\"]` (`istio_cilium_mesh_mtls_p384.yaml`).",
                                                matched_token="istio-mesh-tls-legacy-protocol",
                                            )
                                        )
                            elif len(ypath) >= 2 and ypath[-2] in ("meshtls", "meshmtls", "tlsdefaults") and ypath[-1] == "ecdhcurves":
                                if _MESH_WEAK_CURVE_RE.search(yval):
                                    key_loc = (lineno, "istio-mesh-weak-ecdh-curve")
                                    if key_loc not in seen_mesh_locs:
                                        seen_mesh_locs.add(key_loc)
                                        findings.append(
                                            AuditFinding(
                                                rule_id="mesh-mtls-permissive-or-weak",
                                                severity="HIGH",
                                                standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (Istio MeshConfig)",
                                                location=f"{rel}:{lineno}",
                                                summary="Istio MeshConfig `ecdhCurves` permits deprecated P-256 or standalone X25519.",
                                                remediation="Restrict `ecdhCurves` to `[\"X25519MLKEM768\", \"P-384\"]` (`istio_cilium_mesh_mtls_p384.yaml`).",
                                                matched_token="istio-mesh-weak-ecdh-curve",
                                            )
                                        )

                        if doc_is_cilium:
                            if len(ypath) >= 2 and ypath[-2:] == ("encryption", "enabled") and yval_low == "false":
                                findings.append(
                                    AuditFinding(
                                        rule_id="mesh-mtls-permissive-or-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 / Plan B Wave B3.2 (Cilium Transparent Encryption)",
                                        location=f"{rel}:{lineno}",
                                        summary="Cilium transparent cluster encryption is disabled (`encryption.enabled: false`).",
                                        remediation="Set `encryption.enabled: true`, `encryption.nodeEncryption: true`, and `encryption.strictMode.enabled: true` (`istio_cilium_mesh_mtls_p384.yaml`).",
                                        matched_token="cilium-encryption-disabled",
                                    )
                                )
                            elif len(ypath) >= 2 and ypath[-2:] == ("encryption", "type") and yval_low in ("none", "disabled", "off"):
                                findings.append(
                                    AuditFinding(
                                        rule_id="mesh-mtls-permissive-or-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 / Plan B Wave B3.2 (Cilium Transparent Encryption)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"Cilium encryption type disables transport encryption (`encryption.type: {yval_clean}`).",
                                        remediation="Configure `encryption.type: wireguard` or `ipsec` (AES-256-GCM) with strict mode enabled (`istio_cilium_mesh_mtls_p384.yaml`).",
                                        matched_token="cilium-encryption-disabled",
                                    )
                                )
                            elif len(ypath) >= 3 and ypath[-3:] == ("encryption", "strictmode", "enabled") and yval_low == "false":
                                findings.append(
                                    AuditFinding(
                                        rule_id="mesh-mtls-permissive-or-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 / Plan B Wave B3.2 (Cilium Transparent Encryption)",
                                        location=f"{rel}:{lineno}",
                                        summary="Cilium encryption strict mode is disabled (`encryption.strictMode.enabled: false`), permitting unencrypted egress fallback.",
                                        remediation="Set `encryption.strictMode.enabled: true` to fail closed on unencrypted pod-to-pod traffic (`istio_cilium_mesh_mtls_p384.yaml`).",
                                        matched_token="cilium-strictmode-disabled",
                                    )
                                )
                            elif len(ypath) >= 2 and ypath[-2:] == ("encryption", "nodeencryption") and yval_low == "false":
                                findings.append(
                                    AuditFinding(
                                        rule_id="mesh-mtls-permissive-or-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 / Plan B Wave B3.2 (Cilium Transparent Encryption)",
                                        location=f"{rel}:{lineno}",
                                        summary="Cilium node-to-node transparent encryption is disabled (`encryption.nodeEncryption: false`).",
                                        remediation="Enable `encryption.nodeEncryption: true` alongside `encryption.strictMode.enabled: true` (`istio_cilium_mesh_mtls_p384.yaml`).",
                                        matched_token="cilium-node-encryption-disabled",
                                    )
                                )

                    # HIGH-2: Evaluate Cilium ConfigMap (`cilium-config`) data keys without false-flagging mutually exclusive WireGuard vs IPsec
                    if cilium_cm_vals:
                        wg_cm = cilium_cm_vals.get("enable-wireguard")
                        ipsec_cm = cilium_cm_vals.get("enable-ipsec")
                        any_enc_enabled = (wg_cm is not None and wg_cm[1] == "true") or (ipsec_cm is not None and ipsec_cm[1] == "true")
                        if not any_enc_enabled:
                            for enc_k, enc_pair in (("enable-wireguard", wg_cm), ("enable-ipsec", ipsec_cm)):
                                if enc_pair is not None and enc_pair[1] == "false":
                                    findings.append(
                                        AuditFinding(
                                            rule_id="mesh-mtls-permissive-or-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 / Plan B Wave B3.2 (Cilium ConfigMap)",
                                            location=f"{rel}:{enc_pair[0]}",
                                            summary=f"Cilium ConfigMap disables transparent cluster encryption (`{enc_k}: \"false\"`) without an active alternative.",
                                            remediation="Enable `enable-wireguard: \"true\"` (or `enable-ipsec: \"true\"`), `encrypt-node: \"true\"`, and `enable-encryption-strict-mode: \"true\"` (`istio_cilium_mesh_mtls_p384.yaml`).",
                                            matched_token="cilium-encryption-disabled",
                                        )
                                    )
                        if "encrypt-node" in cilium_cm_vals and cilium_cm_vals["encrypt-node"][1] == "false":
                            findings.append(
                                AuditFinding(
                                    rule_id="mesh-mtls-permissive-or-weak",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 / Plan B Wave B3.2 (Cilium ConfigMap)",
                                    location=f"{rel}:{cilium_cm_vals['encrypt-node'][0]}",
                                    summary="Cilium ConfigMap disables node-to-node encryption (`encrypt-node: \"false\"`).",
                                    remediation="Enable `encrypt-node: \"true\"` and `enable-encryption-strict-mode: \"true\"` (`istio_cilium_mesh_mtls_p384.yaml`).",
                                    matched_token="cilium-node-encryption-disabled",
                                )
                            )
                        if "enable-encryption-strict-mode" in cilium_cm_vals and cilium_cm_vals["enable-encryption-strict-mode"][1] == "false":
                            findings.append(
                                AuditFinding(
                                    rule_id="mesh-mtls-permissive-or-weak",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 / Plan B Wave B3.2 (Cilium ConfigMap)",
                                    location=f"{rel}:{cilium_cm_vals['enable-encryption-strict-mode'][0]}",
                                    summary="Cilium ConfigMap disables encryption strict mode (`enable-encryption-strict-mode: \"false\"`).",
                                    remediation="Enable `enable-encryption-strict-mode: \"true\"` to drop unencrypted pod-to-pod traffic (`istio_cilium_mesh_mtls_p384.yaml`).",
                                    matched_token="cilium-strictmode-disabled",
                                )
                            )

            # Plan B Wave B3.2: Cloud Site-to-Site VPN Terraform / HCL (AWS / GCP / Azure)
            if ext_lower in {".tf", ".hcl"} and all_lines:
                hcl_active = [
                    (ln_h, code_h)
                    for ln_h, code_h, _in_hd in strip_hcl_comments_and_heredocs(all_lines)
                    if code_h
                ]
                hcl_joined = "\n".join(a for _, a in hcl_active)
                has_cloud_vpn = bool(
                    re.search(
                        r"\b(?:aws_vpn_connection|azurerm_virtual_network_gateway_connection|google_compute_vpn_tunnel)\b",
                        hcl_joined,
                    )
                )
                if has_cloud_vpn:
                    # Collect single-line and multiline `key = [...]` / `key = val` assignments scoped by enclosing HCL resource type
                    hcl_assigns: List[Tuple[int, str, str, str]] = []
                    aws_vpn_blocks: List[Tuple[int, str, set]] = []
                    cur_aws_start = 0
                    cur_aws_name = ""
                    cur_aws_depth = 0
                    cur_aws_keys: set = set()
                    cur_res_type = ""
                    cur_res_depth = 0
                    cur_res_seen_open = False
                    pending_key: Optional[str] = None
                    pending_ln = 0
                    pending_buf: List[str] = []
                    pending_res_type = ""
                    pending_aws_top = False
                    bracket_depth = 0

                    def _count_unquoted_braces(s: str) -> Tuple[int, int]:
                        op = 0
                        cl = 0
                        in_q = False
                        esc = False
                        for ch in s:
                            if esc:
                                esc = False
                                continue
                            if ch == "\\" and in_q:
                                esc = True
                                continue
                            if ch == '"':
                                in_q = not in_q
                                continue
                            if not in_q:
                                if ch == "{":
                                    op += 1
                                elif ch == "}":
                                    cl += 1
                        return op, cl

                    for lineno, hline in hcl_active:
                        op_b, cl_b = _count_unquoted_braces(hline)
                        m_any_res = re.match(r'^resource\s+"([^"]+)"\s+"([^"]+)"', hline)
                        if m_any_res and not cur_res_type:
                            cur_res_type = m_any_res.group(1)
                            cur_res_depth = op_b - cl_b
                            cur_res_seen_open = op_b > 0
                        elif cur_res_type:
                            if op_b > 0:
                                cur_res_seen_open = True
                            cur_res_depth += op_b - cl_b

                        m_aws_res = re.match(r'^resource\s+"aws_vpn_connection"\s+"([^"]+)"\s*\{', hline)
                        if m_aws_res and cur_aws_depth == 0:
                            cur_aws_start = lineno
                            cur_aws_name = m_aws_res.group(1)
                            cur_aws_depth = op_b - cl_b
                            cur_aws_keys = set()
                            if cur_aws_depth <= 0:
                                aws_vpn_blocks.append((cur_aws_start, cur_aws_name, cur_aws_keys))
                                cur_aws_depth = 0
                        elif cur_aws_depth > 0:
                            cur_aws_depth += op_b - cl_b

                        if pending_key is not None:
                            pending_buf.append(hline)
                            bracket_depth += hline.count("[") - hline.count("]")
                            if bracket_depth <= 0:
                                joined_rhs = " ".join(pending_buf)
                                hcl_assigns.append((pending_ln, pending_key, joined_rhs, pending_res_type))
                                if pending_aws_top and not re.fullmatch(r"\[\s*\]", joined_rhs.strip()):
                                    cur_aws_keys.add(pending_key)
                                pending_key = None
                                pending_buf = []
                                pending_res_type = ""
                                pending_aws_top = False
                                bracket_depth = 0
                        else:
                            am = re.match(r"^([A-Za-z0-9_]+)\s*=\s*(.+)$", hline)
                            if am:
                                k_name = am.group(1).lower()
                                rhs = am.group(2).strip()
                                rhs_clean = rhs.strip().lower()
                                if "[" in rhs and rhs.count("[") > rhs.count("]"):
                                    pending_key = k_name
                                    pending_ln = lineno
                                    pending_buf = [rhs]
                                    pending_res_type = cur_res_type
                                    pending_aws_top = (cur_aws_depth == 1)
                                    bracket_depth = rhs.count("[") - rhs.count("]")
                                else:
                                    if (
                                        cur_aws_depth == 1
                                        and not re.fullmatch(r"\[\s*\]", rhs)
                                        and rhs_clean not in {"null", '""', "''"}
                                    ):
                                        cur_aws_keys.add(k_name)
                                    hcl_assigns.append((lineno, k_name, rhs, cur_res_type))

                        if cur_aws_start and cur_aws_depth <= 0 and not m_aws_res:
                            aws_vpn_blocks.append((cur_aws_start, cur_aws_name, cur_aws_keys))
                            cur_aws_start = 0
                            cur_aws_name = ""
                            cur_aws_depth = 0
                            cur_aws_keys = set()
                        if cur_res_type and cur_res_seen_open and cur_res_depth <= 0:
                            cur_res_type = ""
                            cur_res_depth = 0
                            cur_res_seen_open = False
                    if pending_key is not None:
                        hcl_assigns.append((pending_ln, pending_key, " ".join(pending_buf), pending_res_type))
                    if cur_aws_start and cur_aws_depth > 0:
                        aws_vpn_blocks.append((cur_aws_start, cur_aws_name, cur_aws_keys))

                    # HIGH-1: AWS `aws_vpn_connection` silently defaults omitted tunnel options to IKEv1 + DH Group 2 + AES128 + SHA1!
                    for blk_ln, blk_name, blk_keys in aws_vpn_blocks:
                        for t_prefix in ("tunnel1", "tunnel2"):
                            req_keys = (
                                f"{t_prefix}_ike_versions",
                                f"{t_prefix}_phase1_dh_group_numbers",
                                f"{t_prefix}_phase2_dh_group_numbers",
                                f"{t_prefix}_phase1_encryption_algorithms",
                                f"{t_prefix}_phase2_encryption_algorithms",
                                f"{t_prefix}_phase1_integrity_algorithms",
                                f"{t_prefix}_phase2_integrity_algorithms",
                            )
                            missing = [k for k in req_keys if k not in blk_keys]
                            if missing:
                                findings.append(
                                    AuditFinding(
                                        rule_id="cloud-vpn-weak-ike",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (AWS Site-to-Site VPN Defaults)",
                                        location=f"{rel}:{blk_ln}",
                                        summary=f"AWS Site-to-Site VPN `{blk_name}` omits {t_prefix} hardening options ({', '.join(missing[:3])}{'...' if len(missing) > 3 else ''}), inheriting AWS legacy defaults (IKEv1/DH2/AES128/SHA1).",
                                        remediation="Explicitly pin both `tunnel1_*` and `tunnel2_*` to `[\"ikev2\"]`, DH `[20, 21]`, `[\"AES256-GCM-16\"]`, and `[\"SHA2-384\", \"SHA2-512\"]` (`aws_site_to_site_vpn_ikev2_p384.tf`).",
                                        matched_token="aws-vpn-default-weak-tunnel-options",
                                    )
                                )

                    for lineno, k_name, rhs, res_type in hcl_assigns:
                        if res_type == "aws_vpn_connection" and re.fullmatch(r"tunnel[12]_ike_versions", k_name):
                            if re.search(r"['\"]ikev1['\"]", rhs, re.IGNORECASE):
                                findings.append(
                                    AuditFinding(
                                        rule_id="cloud-vpn-weak-ike",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (AWS Site-to-Site VPN)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"AWS Site-to-Site VPN `{k_name}` permits deprecated IKEv1.",
                                        remediation="Restrict `tunnel1_ike_versions` and `tunnel2_ike_versions` strictly to `[\"ikev2\"]` (`aws_site_to_site_vpn_ikev2_p384.tf`).",
                                        matched_token="aws-vpn-ikev1-enabled",
                                    )
                                )
                        elif res_type == "aws_vpn_connection" and re.fullmatch(r"tunnel[12]_phase[12]_dh_group_numbers", k_name):
                            nums = {int(n) for n in re.findall(r"\b\d+\b", rhs)}
                            crit_nums = sorted(nums & {1, 2, 5, 22, 23, 24})
                            high_nums = sorted(nums & {14, 15, 19})
                            if crit_nums or high_nums:
                                bad_nums = crit_nums or high_nums
                                findings.append(
                                    AuditFinding(
                                        rule_id="cloud-vpn-weak-ike",
                                        severity="CRITICAL" if crit_nums else "HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (AWS Site-to-Site VPN)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"AWS Site-to-Site VPN `{k_name}` allows weak/deprecated DH groups {bad_nums}.",
                                        remediation="Pin DH groups strictly to `[20, 21]` (ECP-384 / ECP-521) or `[16, 17, 18]` (MODP >= 4096) (`aws_site_to_site_vpn_ikev2_p384.tf`).",
                                        matched_token="aws-vpn-weak-dh-group",
                                    )
                                )
                        elif res_type == "aws_vpn_connection" and re.fullmatch(r"tunnel[12]_phase[12]_encryption_algorithms", k_name):
                            algs = [m.group(1) for m in re.finditer(r"['\"]([^'\"]+)['\"]", rhs)]
                            weak_algs = [a for a in algs if re.fullmatch(r"(?:DES|3DES|AES128|AES256|AES128-GCM-16)", a, re.IGNORECASE)]
                            if weak_algs:
                                findings.append(
                                    AuditFinding(
                                        rule_id="cloud-vpn-weak-ike",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (AWS Site-to-Site VPN)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"AWS Site-to-Site VPN `{k_name}` allows CBC or 128-bit encryption {weak_algs}.",
                                        remediation="Pin encryption algorithms strictly to `[\"AES256-GCM-16\"]` (`aws_site_to_site_vpn_ikev2_p384.tf`).",
                                        matched_token="aws-vpn-weak-encryption",
                                    )
                                )
                        elif res_type == "aws_vpn_connection" and re.fullmatch(r"tunnel[12]_phase[12]_integrity_algorithms", k_name):
                            algs = [m.group(1) for m in re.finditer(r"['\"]([^'\"]+)['\"]", rhs)]
                            weak_int = [a for a in algs if re.fullmatch(r"(?:MD5|SHA1)", a, re.IGNORECASE)]
                            if weak_int:
                                findings.append(
                                    AuditFinding(
                                        rule_id="cloud-vpn-weak-ike",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (AWS Site-to-Site VPN)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"AWS Site-to-Site VPN `{k_name}` allows legacy integrity digest {weak_int}.",
                                        remediation="Pin integrity algorithms to `[\"SHA2-384\", \"SHA2-512\"]` (`aws_site_to_site_vpn_ikev2_p384.tf`).",
                                        matched_token="aws-vpn-weak-integrity",
                                    )
                                )
                        elif res_type == "google_compute_vpn_tunnel" and k_name == "ike_version" and re.fullmatch(r"1", rhs.strip("\"'")):
                            findings.append(
                                AuditFinding(
                                    rule_id="cloud-vpn-weak-ike",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (GCP Cloud VPN)",
                                    location=f"{rel}:{lineno}",
                                    summary="GCP Cloud VPN tunnel configures deprecated `ike_version = 1`.",
                                    remediation="Upgrade to `ike_version = 2` with ECP-384/AES-256-GCM peer policy (`gcp_ha_vpn_ikev2_p384.tf`).",
                                    matched_token="gcp-vpn-ikev1-enabled",
                                )
                            )
                        elif res_type == "azurerm_virtual_network_gateway_connection" and k_name == "connection_protocol" and re.search(r"['\"]ikev1['\"]", rhs, re.IGNORECASE):
                            findings.append(
                                AuditFinding(
                                    rule_id="cloud-vpn-weak-ike",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (Azure VPN Gateway)",
                                    location=f"{rel}:{lineno}",
                                    summary="Azure VPN Gateway connection configures deprecated `connection_protocol = \"IKEv1\"`.",
                                    remediation="Upgrade to `connection_protocol = \"IKEv2\"` with ECP384 + GCMAES256 `ipsec_policy` (`azure_vpn_gateway_ikev2_p384.tf`).",
                                    matched_token="azure-vpn-ikev1-enabled",
                                )
                            )
                        elif res_type == "azurerm_virtual_network_gateway_connection" and (
                            (k_name == "dh_group" and re.search(r"['\"]DHGroup24['\"]", rhs, re.IGNORECASE))
                            or (k_name == "pfs_group" and re.search(r"['\"]PFS24['\"]", rhs, re.IGNORECASE))
                        ):
                            findings.append(
                                AuditFinding(
                                    rule_id="cloud-vpn-weak-ike",
                                    severity="CRITICAL",
                                    standard="NSA PP-26-4956 Action 2 (RFC 5114 Group 24 Forbidden) / Plan B Wave B3.2 (Azure VPN Gateway)",
                                    location=f"{rel}:{lineno}",
                                    summary=f"Azure VPN Gateway `ipsec_policy` configures NSA-forbidden RFC 5114 Group 24 (`{k_name} = {rhs}`).",
                                    remediation="Remove `DHGroup24`/`PFS24` immediately; use `dh_group = \"ECP384\"` and `pfs_group = \"ECP384\"` (`azure_vpn_gateway_ikev2_p384.tf`).",
                                    matched_token="azure-vpn-weak-ipsec-policy",
                                )
                            )
                        elif res_type == "azurerm_virtual_network_gateway_connection" and (
                            (k_name == "dh_group" and re.search(r"['\"](?:DHGroup1|DHGroup2|DHGroup14|DHGroup2048|ECP256|None)['\"]", rhs, re.IGNORECASE))
                            or (k_name == "pfs_group" and re.search(r"['\"](?:PFS1|PFS2|PFS14|PFS2048|PFSMM|ECP256|None)['\"]", rhs, re.IGNORECASE))
                            or (k_name in ("ike_encryption", "ipsec_encryption") and re.search(r"['\"](?:DES|DES3|AES128|AES192|GCMAES128|GCMAES192|None)['\"]", rhs, re.IGNORECASE))
                            or (k_name in ("ike_integrity", "ipsec_integrity") and re.search(r"['\"](?:MD5|SHA1|GCMAES128|GCMAES192)['\"]", rhs, re.IGNORECASE))
                        ):
                            findings.append(
                                AuditFinding(
                                    rule_id="cloud-vpn-weak-ike",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.2 (Azure VPN Gateway)",
                                    location=f"{rel}:{lineno}",
                                    summary=f"Azure VPN Gateway `ipsec_policy` sets weak `{k_name} = {rhs}`.",
                                    remediation="Use `dh_group = \"ECP384\"`, `pfs_group = \"ECP384\"`, `ike_encryption = \"GCMAES256\"`, `ike_integrity = \"SHA384\"`, `ipsec_encryption = \"GCMAES256\"`, `ipsec_integrity = \"GCMAES256\"` (`azure_vpn_gateway_ikev2_p384.tf`).",
                                    matched_token="azure-vpn-weak-ipsec-policy",
                                )
                            )

            # Plan B Wave B4.2: OpenSSH Client/Server MITM, Weak HostKey/Pubkey, RequiredRSASize & CLI Bypass
            if active_lines:
                ssh_rel_parts = [p.lower() for p in rel.parts]
                is_ssh_b42_cfg = (
                    name_lower in {"ssh_config", "sshd_config"}
                    or (name_lower == "config" and path.parent.name.lower() in {".ssh", "ssh"})
                    or name_lower.startswith(("ssh_config", "sshd_config", "ssh-", "sshd-"))
                    or any(part in {".ssh", "ssh", "sshd", "ssh_config.d", "sshd_config.d"} for part in ssh_rel_parts[:-1])
                    or (
                        ext_lower in {".conf", ".cfg"}
                        and bool(
                            re.search(
                                r"^\s*(?:StrictHostKeyChecking|UserKnownHostsFile|GlobalKnownHostsFile|ForwardAgent|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms|RequiredRSASize|KexAlgorithms)\b",
                                full_active,
                                re.IGNORECASE | re.MULTILINE,
                            )
                        )
                    )
                )
                if is_ssh_b42_cfg:
                    # Bare `ssh-rsa`/`ssh-dss` are already flagged P0 by `crypto-deprecated-dh-ike`; catch cert & P-256 variants without duplication
                    _SSH_LEGACY_KEY_RE = re.compile(
                        r"(?<![A-Za-z0-9@._-])(?:ssh-rsa-cert-v01@openssh\.com|ssh-dss-cert-v01@openssh\.com|ecdsa-sha2-nistp256|ecdsa-sha2-nistp256-cert-v01@openssh\.com)(?![A-Za-z0-9@._-])",
                        re.IGNORECASE,
                    )
                    for lineno, act in active_lines:
                        m_shkc = re.match(r"^\s*StrictHostKeyChecking(?:\s*=\s*|\s+)['\"]?([A-Za-z0-9_-]+)['\"]?\s*$", act, re.IGNORECASE)
                        if m_shkc and m_shkc.group(1).lower() in {"no", "off"}:
                            findings.append(
                                AuditFinding(
                                    rule_id="ssh-client-mitm-or-weak-policy",
                                    severity="CRITICAL",
                                    standard="NSA PP-26-4956 / OpenSSH / Plan B Wave B4.2",
                                    location=f"{rel}:{lineno}",
                                    summary=f"OpenSSH client disables host-key verification (`StrictHostKeyChecking {m_shkc.group(1)}`), enabling trivial MITM.",
                                    remediation="Enforce `StrictHostKeyChecking yes` with `HashKnownHosts yes` and P-384 CA host certificates (`ssh_client_pqc_hybrid_p384.conf`).",
                                    matched_token="ssh-strict-host-key-checking-disabled",
                                )
                            )
                        m_ukhf = re.match(r"^\s*(UserKnownHostsFile|GlobalKnownHostsFile)(?:\s*=\s*|\s+)(.+)$", act, re.IGNORECASE)
                        if m_ukhf:
                            uk_val = m_ukhf.group(2).strip().strip("\"'").lower()
                            if "/dev/null" in uk_val or uk_val == "none":
                                findings.append(
                                    AuditFinding(
                                        rule_id="ssh-client-mitm-or-weak-policy",
                                        severity="CRITICAL",
                                        standard="NSA PP-26-4956 / OpenSSH / Plan B Wave B4.2",
                                        location=f"{rel}:{lineno}",
                                        summary=f"OpenSSH client discards known hosts (`{m_ukhf.group(1)} {m_ukhf.group(2).strip()}`), defeating host-key pinning.",
                                        remediation="Remove `/dev/null` / `none` and use a verified `known_hosts` or `@cert-authority` P-384 CA (`ssh_client_pqc_hybrid_p384.conf`).",
                                        matched_token="ssh-known-hosts-dev-null",
                                    )
                                )
                        m_fa = re.match(r"^\s*ForwardAgent(?:\s*=\s*|\s+)['\"]?([A-Za-z0-9_-]+)['\"]?\s*$", act, re.IGNORECASE)
                        if m_fa and m_fa.group(1).lower() == "yes":
                            findings.append(
                                AuditFinding(
                                    rule_id="ssh-client-mitm-or-weak-policy",
                                    severity="HIGH",
                                    standard="OpenSSH Least Privilege / Plan B Wave B4.2",
                                    location=f"{rel}:{lineno}",
                                    summary="OpenSSH client enables `ForwardAgent yes`, exposing local signing keys to compromised remote hosts.",
                                    remediation="Disable agent forwarding (`ForwardAgent no`) and use `ProxyJump` (`-J`) with short-lived P-384 certs (`ssh_client_pqc_hybrid_p384.conf`).",
                                    matched_token="ssh-forward-agent-enabled",
                                )
                            )
                        m_rsa = re.match(r"^\s*RequiredRSASize(?:\s*=\s*|\s+)['\"]?(\d+)['\"]?\s*$", act, re.IGNORECASE)
                        if m_rsa and int(m_rsa.group(1)) < 3072:
                            findings.append(
                                AuditFinding(
                                    rule_id="ssh-client-mitm-or-weak-policy",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / CNSA 2.0 / Plan B Wave B4.2",
                                    location=f"{rel}:{lineno}",
                                    summary=f"OpenSSH `RequiredRSASize {m_rsa.group(1)}` permits RSA keys below the 3072-bit floor.",
                                    remediation="Enforce `RequiredRSASize 3072` (minimum) and migrate to P-384 certificates (`ssh_client_pqc_hybrid_p384.conf`).",
                                    matched_token="ssh-weak-rsa-size",
                                )
                            )
                        m_hka = re.match(
                            r"^\s*(HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms)(?:\s*=\s*|\s+)(.+)$",
                            act,
                            re.IGNORECASE,
                        )
                        if m_hka:
                            raw_list = m_hka.group(2).strip().strip("\"'").strip()
                            # Respect OpenSSH `-` removal prefix (`-ssh-rsa` removes weak algorithms!)
                            if not raw_list.startswith("-"):
                                m_weak_k = _SSH_LEGACY_KEY_RE.search(raw_list)
                                if m_weak_k:
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ssh-client-mitm-or-weak-policy",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 Action 2 / OpenSSH / Plan B Wave B4.2",
                                            location=f"{rel}:{lineno}",
                                            summary=f"OpenSSH `{m_hka.group(1)}` permits legacy/256-bit key algorithm (`{m_weak_k.group(0)}`).",
                                            remediation="Restrict to P-384 and RSA-SHA2-512 certificates (`ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp384,rsa-sha2-512`) (`ssh_client_pqc_hybrid_p384.conf`).",
                                            matched_token="ssh-legacy-hostkey-or-pubkey-alg",
                                        )
                                    )

                # CLI / CI / ProxyCommand / .env / .gitconfig SSH MITM bypass flags (with backslash continuation joining!)
                if (
                    is_ssh_b42_cfg
                    or ext_lower in {".sh", ".yml", ".yaml", ".env", ".gitconfig"}
                    or name_lower in {"makefile", "gnumakefile", "dockerfile", ".gitconfig", "gitconfig"}
                    or name_lower.startswith((".env", "dockerfile"))
                ):
                    cli_joined: List[Tuple[int, str]] = []
                    idx_c = 0
                    while idx_c < len(active_lines):
                        c_ln, c_buf = active_lines[idx_c]
                        while c_buf.rstrip().endswith("\\") and idx_c + 1 < len(active_lines):
                            idx_c += 1
                            c_buf = c_buf.rstrip()[:-1] + " " + active_lines[idx_c][1].strip()
                        cli_joined.append((c_ln, c_buf))
                        idx_c += 1
                    _SSH_CLI_MITM_RE = re.compile(
                        r"(?:\b(?:ssh|scp|sftp|rsync)\b|GIT_SSH_COMMAND|ProxyCommand|sshCommand).*?(?:-o\s*['\"]?(?:StrictHostKeyChecking\s*[=\s]\s*(?:no|off)|(?:UserKnownHostsFile|GlobalKnownHostsFile)\s*[=\s]\s*(?:/dev/null|none))['\"]?)",
                        re.IGNORECASE,
                    )
                    for lineno, act in cli_joined:
                        if _SSH_CLI_MITM_RE.search(act):
                            findings.append(
                                AuditFinding(
                                    rule_id="ssh-client-mitm-or-weak-policy",
                                    severity="CRITICAL",
                                    standard="NSA PP-26-4956 / OpenSSH CI Hygiene / Plan B Wave B4.2",
                                    location=f"{rel}:{lineno}",
                                    summary="SSH invocation disables host-key verification (`StrictHostKeyChecking=no` or `UserKnownHostsFile/GlobalKnownHostsFile=/dev/null`).",
                                    remediation="Pin remote host keys or trust a P-384 `@cert-authority` CA in `known_hosts` instead of disabling host-key checks (`ssh_client_pqc_hybrid_p384.conf`).",
                                    matched_token="ssh-cli-mitm-bypass",
                                )
                            )

                    # HIGH-6 & L2-MEDIUM-1: Git CLI & environment MITM / unsigned commit flags
                    if not is_ssh_b42_cfg:
                        _GIT_SSL_ENV_RE = re.compile(r"\bGIT_SSL_NO_VERIFY\s*=\s*['\"]?(?:1|true|yes|on)['\"]?", re.IGNORECASE)
                        _GIT_CLI_SSL_RE = re.compile(
                            r"\bgit\b[^\n]*\s-c\s*['\"]?http\.(?:[^\s='\"]+\.)?sslVerify\s*=\s*(?:false|no|0|off)['\"]?",
                            re.IGNORECASE,
                        )
                        _GIT_CLI_NOSIGN_RE = re.compile(
                            r"\bgit\b[^\n]*(?:\s-c\s*['\"]?(?:commit|tag)\.gpgSign\s*=\s*(?:false|no|0|off)['\"]?|\b(?:commit|tag)\b[^\n]*--no-gpg-sign\b)",
                            re.IGNORECASE,
                        )
                        _GIT_CLI_NOFSCK_RE = re.compile(
                            r"\bgit\b[^\n]*\s-c\s*['\"]?(?:transfer|fetch|receive)\.fsckObjects\s*=\s*(?:false|no|0|off)['\"]?",
                            re.IGNORECASE,
                        )
                        for lineno, act in cli_joined:
                            if _GIT_SSL_ENV_RE.search(act) or _GIT_CLI_SSL_RE.search(act):
                                findings.append(
                                    AuditFinding(
                                        rule_id="git-signing-policy-weak",
                                        severity="CRITICAL",
                                        standard="RFC 6125 / Plan B Wave B4.2 (Git Transport Security)",
                                        location=f"{rel}:{lineno}",
                                        summary="CI/shell command disables Git TLS certificate verification (`GIT_SSL_NO_VERIFY` or `git -c http.sslVerify=false`).",
                                        remediation="Remove `GIT_SSL_NO_VERIFY` / `http.sslVerify=false` and configure trusted P-384 CA roots (`git_ssh_p384_signing.gitconfig`).",
                                        matched_token="git-http-sslverify-disabled",
                                    )
                                )
                            if _GIT_CLI_NOSIGN_RE.search(act):
                                findings.append(
                                    AuditFinding(
                                        rule_id="git-signing-policy-weak",
                                        severity="HIGH",
                                        standard="SLSA v1.0 / Plan B Wave B4.2 (Git Commit Signing)",
                                        location=f"{rel}:{lineno}",
                                        summary="CI/shell Git invocation explicitly bypasses commit/tag signing (`--no-gpg-sign` or `gpgSign=false`).",
                                        remediation="Remove signing bypass flags and enforce SSH P-384 signing (`git_ssh_p384_signing.gitconfig`).",
                                        matched_token="git-commit-signing-disabled",
                                    )
                                )
                            if _GIT_CLI_NOFSCK_RE.search(act):
                                findings.append(
                                    AuditFinding(
                                        rule_id="git-signing-policy-weak",
                                        severity="HIGH",
                                        standard="SLSA v1.0 / Git Object Integrity / Plan B Wave B4.2",
                                        location=f"{rel}:{lineno}",
                                        summary="CI/shell Git invocation disables object integrity verification (`fsckObjects=false`).",
                                        remediation="Enforce `fsckObjects=true` (`git_ssh_p384_signing.gitconfig`).",
                                        matched_token="git-fsck-objects-disabled",
                                    )
                                )

            # Plan B Wave B4.2: Container Admission Policy (Kyverno / Sigstore) & GitLab CI Supply-Chain Audit
            if ext_lower in {".yml", ".yaml"} and active_lines:
                _DOCKER_PINNED_SHA256_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$", re.IGNORECASE)
                _WILDCARD_ID_RE = re.compile(r"^(?:\*|\^?\.\*\$?|\^?\.\+\$?|\^?https?://(?:\*|\.\*|\.\+)\$?)$")
                _SHA40_GIT_RE = re.compile(r"^[0-9a-fA-F]{40}$")
                _BARE_VAR_IMG_RE = re.compile(r"^\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)$")
                _VAR_DIGEST_SUFFIX_RE = re.compile(r"@\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)$")
                for doc_lines in _split_yaml_documents(active_lines):
                    doc_events = iter_yaml_key_path_events(doc_lines)
                    if not doc_events:
                        continue
                    doc_kind = ""
                    doc_api = ""
                    doc_has_verify_images = False
                    for _ln, yp, yv, _ii in doc_events:
                        yv_c = yv.strip().strip("\"'").strip().lower()
                        if yp == ("kind",):
                            doc_kind = yv_c
                        elif yp == ("apiversion",):
                            doc_api = yv_c
                        if "verifyimages" in yp:
                            doc_has_verify_images = True

                    # 1. Kyverno ClusterPolicy / Policy (`verifyImages`)
                    is_kyverno_verify = (
                        ("kyverno.io" in doc_api or doc_kind in ("clusterpolicy", "policy"))
                        and doc_has_verify_images
                    )
                    if is_kyverno_verify:
                        seen_kyv: set = set()
                        for lineno, ypath, yval, _is_item in doc_events:
                            yv_raw = yval.strip().strip("\"'").strip()
                            yv_l = yv_raw.lower()
                            if (
                                (ypath == ("spec", "validationfailureaction") and yv_l == "audit")
                                or (
                                    len(ypath) >= 2
                                    and "validationfailureactionoverrides" in ypath
                                    and ypath[-1] == "action"
                                    and yv_l == "audit"
                                )
                            ):
                                k_hit = (lineno, "kyverno-verify-images-audit-only")
                                if k_hit not in seen_kyv:
                                    seen_kyv.add(k_hit)
                                    findings.append(
                                        AuditFinding(
                                            rule_id="supplychain-container-policy-weak",
                                            severity="HIGH",
                                            standard="SLSA v1.0 / Kubernetes Admission / Plan B Wave B4.2 (Kyverno)",
                                            location=f"{rel}:{lineno}",
                                            summary="Kyverno image-signature policy runs in non-blocking `Audit` mode (top-level or namespace override).",
                                            remediation="Enforce `validationFailureAction: Enforce`, remove `Audit` overrides, and set `failurePolicy: Fail` (`kyverno_cosign_dual_verify_policy.yaml`).",
                                            matched_token="kyverno-verify-images-audit-only",
                                        )
                                    )
                            elif ypath == ("spec", "failurepolicy") and yv_l == "ignore":
                                findings.append(
                                    AuditFinding(
                                        rule_id="supplychain-container-policy-weak",
                                        severity="HIGH",
                                        standard="SLSA v1.0 / Kubernetes Admission / Plan B Wave B4.2 (Kyverno)",
                                        location=f"{rel}:{lineno}",
                                        summary="Kyverno image-signature policy sets `failurePolicy: Ignore` (fails open on webhook timeout).",
                                        remediation="Enforce `failurePolicy: Fail` for fail-closed admission (`kyverno_cosign_dual_verify_policy.yaml`).",
                                        matched_token="kyverno-failure-policy-ignore",
                                    )
                                )
                            elif "verifyimages" in ypath and (
                                (ypath[-1] in ("verifydigest", "required") and yv_l == "false")
                                or ("attestors" in ypath and ypath[-1] == "count" and yv_l == "0")
                                or (ypath[-1] in ("attestors", "entries") and yv_raw == "[]")
                            ):
                                k_hit = (lineno, "kyverno-cosign-verification-weakened", ypath[-1])
                                if k_hit not in seen_kyv:
                                    seen_kyv.add(k_hit)
                                    findings.append(
                                        AuditFinding(
                                            rule_id="supplychain-container-policy-weak",
                                            severity="CRITICAL",
                                            standard="SLSA v1.0 / Cosign Admission / Plan B Wave B4.2 (Kyverno)",
                                            location=f"{rel}:{lineno}",
                                            summary=f"Kyverno `verifyImages` disables mandatory signature/digest verification (`{ypath[-1]}: {yv_l}`).",
                                            remediation="Enforce `verifyDigest: true`, `mutateDigest: true`, `required: true`, and `count >= 1` dual attestors (`kyverno_cosign_dual_verify_policy.yaml`).",
                                            matched_token="kyverno-cosign-verification-weakened",
                                        )
                                    )
                            elif "verifyimages" in ypath and (
                                (ypath[-1] == "mutatedigest" and yv_l == "false")
                                or (ypath[-1] in ("ignoretlog", "ignoresct") and yv_l == "true")
                            ):
                                findings.append(
                                    AuditFinding(
                                        rule_id="supplychain-container-policy-weak",
                                        severity="HIGH",
                                        standard="SLSA v1.0 / Cosign Admission / Plan B Wave B4.2 (Kyverno)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"Kyverno `verifyImages` weakens transparency/digest enforcement (`{ypath[-1]}: {yv_l}`).",
                                        remediation="Enforce `mutateDigest: true`, `ignoreTlog: false`, and `ignoreSCT: false` (`kyverno_cosign_dual_verify_policy.yaml`).",
                                        matched_token="kyverno-cosign-verification-weakened",
                                    )
                                )
                            elif (
                                "verifyimages" in ypath
                                and "keyless" in ypath
                                and ypath[-1] in ("issuer", "subject", "issuerregexp", "subjectregexp")
                                and _WILDCARD_ID_RE.match(yv_raw)
                            ):
                                k_hit = (lineno, "kyverno-cosign-wildcard-identity", ypath[-1])
                                if k_hit not in seen_kyv:
                                    seen_kyv.add(k_hit)
                                    findings.append(
                                        AuditFinding(
                                            rule_id="supplychain-container-policy-weak",
                                            severity="CRITICAL",
                                            standard="SLSA v1.0 / Cosign Identity Pinning / Plan B Wave B4.2 (Kyverno)",
                                            location=f"{rel}:{lineno}",
                                            summary=f"Kyverno keyless attestor uses wildcard `{ypath[-1]}: {yv_raw}`, trusting arbitrary OIDC signers.",
                                            remediation="Pin exact OIDC `issuer` and org-scoped `subjectRegExp` alongside secondary P-384 KMS key (`kyverno_cosign_dual_verify_policy.yaml`).",
                                            matched_token="kyverno-cosign-wildcard-identity",
                                        )
                                    )

                    # 2. Sigstore policy-controller ClusterImagePolicy (per-authority keyless identity validation!)
                    if doc_kind == "clusterimagepolicy" or "policy.sigstore.dev" in doc_api:
                        for lineno, ypath, yval, _is_item in doc_events:
                            yv_raw = yval.strip().strip("\"'").strip()
                            yv_l = yv_raw.lower()
                            if ypath == ("spec", "mode") and yv_l == "warn":
                                findings.append(
                                    AuditFinding(
                                        rule_id="supplychain-container-policy-weak",
                                        severity="HIGH",
                                        standard="SLSA v1.0 / Sigstore Policy Controller / Plan B Wave B4.2",
                                        location=f"{rel}:{lineno}",
                                        summary="Sigstore ClusterImagePolicy runs in non-blocking `spec.mode: warn`.",
                                        remediation="Enforce `spec.mode: enforce` with dual keyless + P-384 KMS authorities (`sigstore_policy_controller_p384.yaml`, `kyverno_cosign_dual_verify_policy.yaml`).",
                                        matched_token="sigstore-policy-warn-only",
                                    )
                                )
                            elif len(ypath) >= 1 and ypath[-1] in ("insecureignoretlog", "insecureignoresct") and yv_l in ("true", "yes", "1"):
                                findings.append(
                                    AuditFinding(
                                        rule_id="supplychain-container-policy-weak",
                                        severity="CRITICAL",
                                        standard="SLSA v1.0 / Sigstore Policy Controller / Plan B Wave B4.3",
                                        location=f"{rel}:{lineno}",
                                        summary=f"Sigstore ClusterImagePolicy disables transparency log / SCT verification via `{ypath[-1]}: {yv_raw}`.",
                                        remediation="Remove `insecureIgnoreTlog`/`insecureIgnoreSCT` (or set `false`) and enforce Rekor `ctlog` verification (`sigstore_policy_controller_p384.yaml`).",
                                        matched_token="sigstore-insecure-ignore-tlog",
                                    )
                                )
                            elif len(ypath) >= 2 and ypath[-2:] == ("static", "action") and yv_l == "pass":
                                findings.append(
                                    AuditFinding(
                                        rule_id="supplychain-container-policy-weak",
                                        severity="CRITICAL",
                                        standard="SLSA v1.0 / Sigstore Policy Controller / Plan B Wave B4.2",
                                        location=f"{rel}:{lineno}",
                                        summary="Sigstore ClusterImagePolicy configures `static.action: pass`, bypassing signature verification.",
                                        remediation="Remove `static.action: pass` and require cryptographic OIDC + P-384 KMS verification (`kyverno_cosign_dual_verify_policy.yaml`).",
                                        matched_token="sigstore-static-allow-all",
                                    )
                                )
                            elif (
                                "keyless" in ypath
                                and ypath[-1] in ("issuer", "subject", "issuerregexp", "subjectregexp")
                                and _WILDCARD_ID_RE.match(yv_raw)
                            ):
                                findings.append(
                                    AuditFinding(
                                        rule_id="supplychain-container-policy-weak",
                                        severity="CRITICAL",
                                        standard="SLSA v1.0 / Sigstore Policy Controller / Plan B Wave B4.2",
                                        location=f"{rel}:{lineno}",
                                        summary=f"Sigstore ClusterImagePolicy keyless identity uses wildcard `{ypath[-1]}: {yv_raw}`.",
                                        remediation="Pin exact `issuer` and org-scoped `subjectRegExp` inside `keyless.identities` (`kyverno_cosign_dual_verify_policy.yaml`).",
                                        matched_token="sigstore-wildcard-identity",
                                    )
                                )
                        # L2-HIGH-2: Check EVERY `authorities[]` entry independently so valid Authority 1 cannot mask keyless Authority 2 lacking non-empty identities!
                        for auth_evs in _extract_yaml_list_of_maps(doc_lines, "authorities"):
                            auth_keyless_ln = 0
                            auth_has_valid_id = False
                            for a_ln, a_path, a_val in auth_evs:
                                if "keyless" in a_path:
                                    if not auth_keyless_ln:
                                        auth_keyless_ln = a_ln
                                    if a_path[-1] in ("issuer", "subject", "issuerregexp", "subjectregexp"):
                                        v_id = a_val.strip().strip("\"'").strip()
                                        if v_id and v_id != "[]":
                                            auth_has_valid_id = True
                            if auth_keyless_ln and not auth_has_valid_id:
                                findings.append(
                                    AuditFinding(
                                        rule_id="supplychain-container-policy-weak",
                                        severity="CRITICAL",
                                        standard="SLSA v1.0 / Sigstore Policy Controller / Plan B Wave B4.2",
                                        location=f"{rel}:{auth_keyless_ln}",
                                        summary="Sigstore ClusterImagePolicy `keyless` authority omits non-empty `identities` issuer/subject constraints.",
                                        remediation="Define explicit non-empty `identities` with pinned `issuer` and `subjectRegExp` (`kyverno_cosign_dual_verify_policy.yaml`).",
                                        matched_token="sigstore-wildcard-identity",
                                    )
                                )

                    # 3. GitLab CI signing/crypto pipelines (unpinned images + variable indirection + include pinning + keyless-only Cosign)
                    doc_joined = "\n".join(a for _, a in doc_lines)
                    is_gha_doc = (
                        "gitlab" not in name_lower
                        and bool(re.search(r"^\s*on\s*:", doc_joined, re.IGNORECASE | re.MULTILINE))
                        and bool(re.search(r"\b(?:runs-on|uses)\s*:", doc_joined, re.IGNORECASE))
                    )
                    is_gitlab_ci_crypto = (
                        not is_gha_doc
                        and (
                            "gitlab" in name_lower
                            or (
                                bool(re.search(r"^\s*stages\s*:", doc_joined, re.IGNORECASE | re.MULTILINE))
                                and bool(re.search(r"^\s*script\s*:", doc_joined, re.IGNORECASE | re.MULTILINE))
                            )
                        )
                        and bool(re.search(r"\b(?:cosign|sigstore|slsa|gpg|openssl|step)\b", doc_joined, re.IGNORECASE))
                    )
                    if is_gitlab_ci_crypto:
                        # Collect top-level & job-level `variables:` map to resolve `$VAR` / `${VAR}` image indirection (HIGH-5)
                        gl_vars: Dict[str, str] = {}
                        for _ln, yp, yv, _ii in doc_events:
                            if len(yp) >= 2 and yp[-2] == "variables":
                                gl_vars[yp[-1].upper()] = yv.strip().strip("\"'").strip()

                        def _resolve_gl_vars(val_s: str) -> str:
                            cur_s = val_s
                            for _ in range(3):
                                def _sub_var(m_v: re.Match) -> str:
                                    vn = (m_v.group(1) or m_v.group(2) or "").upper()
                                    return gl_vars.get(vn, m_v.group(0))
                                nxt_s = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _sub_var, cur_s)
                                if nxt_s == cur_s:
                                    break
                                cur_s = nxt_s
                            return cur_s

                        # Audit GitLab CI `image:` / `image.name:` (including resolved variables & `$CI_REGISTRY/...:latest` prefixes!)
                        for lineno, ypath, yval, _is_item in doc_events:
                            if not ypath:
                                continue
                            if ypath[-1] == "image" or (len(ypath) >= 2 and ypath[-2:] == ("image", "name")):
                                raw_img = yval.strip().strip("\"'").strip()
                                if not raw_img or raw_img.startswith(("{", "[")):
                                    continue
                                resolved_img = _resolve_gl_vars(raw_img)
                                if _BARE_VAR_IMG_RE.match(resolved_img) or _VAR_DIGEST_SUFFIX_RE.search(resolved_img):
                                    continue
                                if not _DOCKER_PINNED_SHA256_RE.search(resolved_img):
                                    findings.append(
                                        AuditFinding(
                                            rule_id="supplychain-container-policy-weak",
                                            severity="HIGH",
                                            standard="SLSA v1.0 / Plan B Wave B4.2 (GitLab CI)",
                                            location=f"{rel}:{lineno}",
                                            summary=f"GitLab CI signing/crypto image `{resolved_img}` is not pinned to an immutable `@sha256:<64-hex>` digest.",
                                            remediation="Pin CI signing images by immutable `@sha256:<64-hex>` digest (`gitlab_ci_cosign_p384_dual_sign.yml`).",
                                            matched_token="gitlab-ci-unpinned-crypto-image",
                                        )
                                    )

                        # L2-HIGH-1: Audit each GitLab CI `include:` entry independently (any key order: `ref:` before or after `project:`)
                        for inc_evs in _extract_yaml_list_of_maps(doc_lines, "include"):
                            inc_proj_ln = 0
                            inc_proj_name = ""
                            inc_proj_ref = ""
                            for i_ln, i_path, i_val in inc_evs:
                                v_clean = i_val.strip().strip("\"'").strip()
                                if not i_path or not v_clean:
                                    continue
                                k_leaf = i_path[-1]
                                if k_leaf == "remote":
                                    findings.append(
                                        AuditFinding(
                                            rule_id="supplychain-container-policy-weak",
                                            severity="HIGH",
                                            standard="SLSA v1.0 / Plan B Wave B4.2 (GitLab CI Include Pinning)",
                                            location=f"{rel}:{i_ln}",
                                            summary=f"GitLab CI includes mutable remote template URL `{v_clean}`.",
                                            remediation="Replace remote URL includes with SHA-pinned project includes (`ref: <40-hex-sha>`) (`gitlab_ci_cosign_p384_dual_sign.yml`).",
                                            matched_token="gitlab-ci-unpinned-include",
                                        )
                                    )
                                elif k_leaf == "component":
                                    comp_ref = v_clean.rsplit("@", 1)[1] if "@" in v_clean else ""
                                    if not _SHA40_GIT_RE.match(comp_ref):
                                        findings.append(
                                            AuditFinding(
                                                rule_id="supplychain-container-policy-weak",
                                                severity="HIGH",
                                                standard="SLSA v1.0 / Plan B Wave B4.2 (GitLab CI Include Pinning)",
                                                location=f"{rel}:{i_ln}",
                                                summary=f"GitLab CI `include` component `{v_clean}` is not pinned to a 40-char commit SHA.",
                                                remediation="Pin GitLab CI component to `@<40-hex-commit-sha>` (`gitlab_ci_cosign_p384_dual_sign.yml`).",
                                                matched_token="gitlab-ci-unpinned-include",
                                            )
                                        )
                                elif k_leaf == "project":
                                    inc_proj_ln = i_ln
                                    inc_proj_name = v_clean
                                elif k_leaf == "ref":
                                    inc_proj_ref = v_clean
                            if inc_proj_ln and inc_proj_name and not _SHA40_GIT_RE.match(inc_proj_ref):
                                findings.append(
                                    AuditFinding(
                                        rule_id="supplychain-container-policy-weak",
                                        severity="HIGH",
                                        standard="SLSA v1.0 / Plan B Wave B4.2 (GitLab CI Include Pinning)",
                                        location=f"{rel}:{inc_proj_ln}",
                                        summary=f"GitLab CI `include` project `{inc_proj_name}` is not pinned to a 40-char commit SHA (`ref: {inc_proj_ref or 'unset'}`).",
                                        remediation="Pin included GitLab CI templates to an immutable 40-char commit SHA `ref` (`gitlab_ci_cosign_p384_dual_sign.yml`).",
                                        matched_token="gitlab-ci-unpinned-include",
                                    )
                                )

                        # Check GitLab CI Cosign commands for missing mandatory secondary P-384 KMS `--key`
                        gl_joined_cmds: List[Tuple[int, str]] = []
                        idx_gl = 0
                        while idx_gl < len(doc_lines):
                            s_ln, s_buf = doc_lines[idx_gl]
                            while s_buf.rstrip().endswith("\\") and idx_gl + 1 < len(doc_lines):
                                idx_gl += 1
                                s_buf = s_buf.rstrip()[:-1] + " " + doc_lines[idx_gl][1].strip()
                            gl_joined_cmds.append((s_ln, s_buf))
                            idx_gl += 1
                        _GL_COSIGN_RE = re.compile(r"\bcosign\s+(?:sign(?:-blob)?|attest)\b", re.IGNORECASE)
                        _GL_KEY_RE = re.compile(
                            r"(?:^|\s)(?:--key(?:\s+|=)|-k\s+)(?:\"[^\"]+\"|'[^']+'|(?![\"'])(?!$)[^\s\"';&|]+)"
                        )
                        gl_subcmds: List[Tuple[int, str]] = []
                        for gln, gcmd in gl_joined_cmds:
                            for subc in re.split(r"\s*(?:&&|\|\||;)\s*", gcmd):
                                if _GL_COSIGN_RE.search(subc):
                                    gl_subcmds.append((gln, subc))
                        if gl_subcmds and not any(_GL_KEY_RE.search(subc) for _, subc in gl_subcmds):
                            for cln in sorted({ln for ln, _ in gl_subcmds}):
                                findings.append(
                                    AuditFinding(
                                        rule_id="supplychain-cosign-missing-secondary-kms",
                                        severity="MEDIUM",
                                        standard="Plan B Wave B4.2 Fail-Closed Dual Signing (GitLab CI)",
                                        location=f"{rel}:{cln}",
                                        summary="GitLab CI Cosign keyless OIDC signing/attestation has no secondary P-384 HSM/KMS signature (`--key`).",
                                        remediation="Enforce fail-closed dual signing (Sigstore OIDC + mandatory P-384 KMS `--key`) (`gitlab_ci_cosign_p384_dual_sign.yml`).",
                                        matched_token="cosign-keyless-only",
                                    )
                                )

            # Plan B Wave B4.2: Git Commit/Tag Signing & GnuPG Weak Crypto Policy
            if active_lines and (
                ext_lower in {".gitconfig", ".conf", ".cfg", ".ini"}
                or name_lower in {".gitconfig", "gitconfig", "gpg.conf", "gpg-agent.conf"}
            ):
                git_is_ctx = (
                    ext_lower == ".gitconfig"
                    or name_lower in {".gitconfig", "gitconfig"}
                    or bool(
                        re.search(
                            r"^\s*\[(?:commit|tag|gpg(?:\s+\"[^\"]+\")?|transfer|fetch|receive)\]\s*$",
                            full_active,
                            re.IGNORECASE | re.MULTILINE,
                        )
                    )
                    or (
                        bool(re.search(r"^\s*\[http(?:\s+\"[^\"]+\")?\]\s*$", full_active, re.IGNORECASE | re.MULTILINE))
                        and bool(re.search(r"\bsslverify\s*=", full_active, re.IGNORECASE))
                    )
                )
                if git_is_ctx:
                    git_sec = ""
                    for lineno, act in active_lines:
                        # Strip inline `;` outside quotes
                        in_q_g = False
                        cut_g = len(act)
                        for idx_g, ch_g in enumerate(act):
                            if ch_g == '"':
                                in_q_g = not in_q_g
                            elif ch_g == ";" and not in_q_g:
                                cut_g = idx_g
                                break
                        gline = act[:cut_g].strip()
                        if not gline:
                            continue
                        m_gsec = re.match(r"^\[\s*([A-Za-z0-9_-]+)(?:\s+\"[^\"]*\")?\s*\]$", gline)
                        if m_gsec:
                            git_sec = m_gsec.group(1).lower()
                            continue
                        m_gkv = re.match(r"^([A-Za-z0-9_-]+)\s*=\s*(.+)$", gline)
                        if not m_gkv:
                            continue
                        gk = m_gkv.group(1).lower()
                        gv = m_gkv.group(2).strip().strip("\"'").strip().lower()
                        if git_sec in ("commit", "tag") and gk == "gpgsign" and gv in {"false", "no", "0", "off"}:
                            findings.append(
                                AuditFinding(
                                    rule_id="git-signing-policy-weak",
                                    severity="HIGH",
                                    standard="SLSA v1.0 / Plan B Wave B4.2 (Git Commit Signing)",
                                    location=f"{rel}:{lineno}",
                                    summary=f"Git `[{git_sec}]` explicitly disables commit/tag signing (`gpgSign = {gv}`).",
                                    remediation="Enable `gpgSign = true` with SSH P-384 signing (`gpg.format = ssh`) and `allowedSignersFile` (`git_ssh_p384_signing.gitconfig`).",
                                    matched_token="git-commit-signing-disabled",
                                )
                            )
                        elif git_sec in ("transfer", "fetch", "receive", "core") and gk == "fsckobjects" and gv in {"false", "no", "0", "off"}:
                            findings.append(
                                AuditFinding(
                                    rule_id="git-signing-policy-weak",
                                    severity="HIGH",
                                    standard="SLSA v1.0 / Git Object Integrity / Plan B Wave B4.2",
                                    location=f"{rel}:{lineno}",
                                    summary=f"Git `[{git_sec}]` disables object integrity verification (`fsckObjects = {gv}`).",
                                    remediation="Enforce `fsckObjects = true` across `[transfer]`, `[fetch]`, and `[receive]` (`git_ssh_p384_signing.gitconfig`).",
                                    matched_token="git-fsck-objects-disabled",
                                )
                            )
                        elif git_sec == "http" and gk == "sslverify" and gv in {"false", "no", "0", "off"}:
                            findings.append(
                                AuditFinding(
                                    rule_id="git-signing-policy-weak",
                                    severity="CRITICAL",
                                    standard="RFC 6125 / Plan B Wave B4.2 (Git Transport Security)",
                                    location=f"{rel}:{lineno}",
                                    summary=f"Git `[http]` disables TLS certificate verification (`sslVerify = {gv}`), enabling MITM.",
                                    remediation="Remove `sslVerify = false` and enforce TLS 1.3 + P-384 trusted CA verification (`git_ssh_p384_signing.gitconfig`).",
                                    matched_token="git-http-sslverify-disabled",
                                )
                            )

                # GnuPG weak digest/cipher preferences (`gpg.conf`, incl. RFC 4880 H1/H2/H3/H11 & S1..S4/S7/S11 codes!)
                is_gpg_conf = name_lower in {"gpg.conf", "gpg-agent.conf"} or bool(
                    re.search(
                        r"^\s*(?:personal-digest-preferences|cert-digest-algo|digest-algo|s2k-digest-algo|personal-cipher-preferences|cipher-algo|s2k-cipher-algo)\b",
                        full_active,
                        re.IGNORECASE | re.MULTILINE,
                    )
                )
                if is_gpg_conf:
                    for lineno, act in active_lines:
                        parts = act.strip().split()
                        if len(parts) < 2:
                            continue
                        gdir = parts[0].lower()
                        gvals = [p.strip("\"',").upper().replace("-", "") for p in parts[1:]]
                        if gdir in ("personal-digest-preferences", "cert-digest-algo", "digest-algo", "s2k-digest-algo"):
                            weak_d = [v for v in gvals if v in {"MD5", "SHA1", "RIPEMD160", "SHA224", "H1", "H2", "H3", "H11"}]
                            if weak_d:
                                findings.append(
                                    AuditFinding(
                                        rule_id="git-signing-policy-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / GnuPG / Plan B Wave B4.2",
                                        location=f"{rel}:{lineno}",
                                        summary=f"GnuPG `{gdir}` permits weak hash digest {weak_d}.",
                                        remediation="Restrict GnuPG digests to `SHA512 SHA384` or migrate Git signing to SSH P-384 (`git_ssh_p384_signing.gitconfig`).",
                                        matched_token="gpg-weak-digest-algo",
                                    )
                                )
                        elif gdir in ("personal-cipher-preferences", "cipher-algo", "s2k-cipher-algo"):
                            weak_c = [
                                v for v in gvals
                                if v in {"3DES", "CAST5", "IDEA", "BLOWFISH", "AES", "AES128", "CAMELLIA128", "S1", "S2", "S3", "S4", "S7", "S11"}
                            ]
                            if weak_c:
                                findings.append(
                                    AuditFinding(
                                        rule_id="git-signing-policy-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / GnuPG / Plan B Wave B4.2",
                                        location=f"{rel}:{lineno}",
                                        summary=f"GnuPG `{gdir}` permits legacy/128-bit cipher {weak_c}.",
                                        remediation="Restrict GnuPG ciphers to `AES256` or migrate Git signing to SSH P-384 (`git_ssh_p384_signing.gitconfig`).",
                                        matched_token="gpg-weak-cipher-algo",
                                    )
                                )

            # Plan B Wave B5.2: Bitcoin BIP-380 Extended Private Key & Base58Check WIF Leak (NON-SUPPRESSIBLE) & Custody Policy / EIP-7702 Guard Audit
            if all_lines:
                _B52_EXT_PRIV_RE = re.compile(
                    r"(?<![1-9A-HJ-NP-Za-km-z])(?:[xyzXYZtuvTUV]prv[1-9A-HJ-NP-Za-km-z]{80,115})(?![1-9A-HJ-NP-Za-km-z])"
                )
                _B52_WIF_CANDIDATE_RE = re.compile(
                    r"(?<![1-9A-HJ-NP-Za-km-z])(?:5[HJK][1-9A-HJ-NP-Za-km-z]{49}|[KLc][1-9A-HJ-NP-Za-km-z]{51}|9[1-9A-HJ-NP-Za-km-z]{50})(?![1-9A-HJ-NP-Za-km-z])"
                )
                _B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

                def _is_valid_btc_wif(tok: str) -> bool:
                    num = 0
                    for ch in tok:
                        idx = _B58_ALPHABET.find(ch)
                        if idx < 0:
                            return False
                        num = num * 58 + idx
                    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
                    pad = len(tok) - len(tok.lstrip("1"))
                    full = (b"\x00" * pad) + raw
                    if len(full) not in (37, 38):
                        return False
                    if full[0] not in (0x80, 0xEF):
                        return False
                    if len(full) == 38 and full[-5] != 0x01:
                        return False
                    payload, csum = full[:-4], full[-4:]
                    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] == csum

                for lineno, raw_l in enumerate(all_lines, start=1):
                    if lineno in public_pem_body_lines:
                        continue
                    for m_xp in _B52_EXT_PRIV_RE.finditer(raw_l):
                        findings.append(
                            AuditFinding(
                                rule_id="sec-btc-extended-privkey",
                                severity="CRITICAL",
                                standard="BIP-32 / BIP-380 Custody Secret Hygiene (Plan B Wave B5.2)",
                                location=f"{rel}:{lineno}",
                                summary="Bitcoin extended private key (`xprv`/`yprv`/`zprv`/`tprv`) detected in source or config file.",
                                remediation="Purge extended private key immediately, rotate compromised seed, sweep funds to hardware-backed `wsh(sortedmulti(2,...))`, and store strictly `xpub` watch-only descriptors.",
                                matched_token=_mask_secret_token(m_xp.group(0)),
                            )
                        )
                    for m_wif in _B52_WIF_CANDIDATE_RE.finditer(raw_l):
                        cand = m_wif.group(0)
                        if _is_valid_btc_wif(cand):
                            findings.append(
                                AuditFinding(
                                    rule_id="sec-btc-extended-privkey",
                                    severity="CRITICAL",
                                    standard="Bitcoin WIF Private Key Hygiene (Plan B Wave B5.2)",
                                    location=f"{rel}:{lineno}",
                                    summary="Bitcoin Wallet Import Format (WIF) raw secp256k1 private key (valid Base58Check) detected in file.",
                                    remediation="Purge WIF private key immediately, sweep funds to hardware-backed `wsh(sortedmulti(2,...))`, and never store raw private keys in files.",
                                    matched_token=_mask_secret_token(cand),
                                )
                            )

            if active_lines:
                # 1. Bitcoin Taproot `tr(...)` / raw `pk(...)` / `combo(...)` output descriptors in custody/descriptor configs & code
                if ext_lower in {
                    ".desc", ".txt", ".json", ".yaml", ".yml", ".conf", ".cfg", ".toml", ".env",
                    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs",
                }:
                    has_btc_desc_ctx = (
                        ext_lower == ".desc"
                        or bool(re.search(r"(?:desc|btc|bitcoin|custody|wallet|treasury)", str(rel), re.IGNORECASE))
                        or bool(re.search(r"\b(?:descriptor|descriptors|xpub|tpub|ypub|zpub|sortedmulti|btc|bitcoin|custody|bip380|bip360|musig)\b", full_active, re.IGNORECASE))
                    )
                    if has_btc_desc_ctx:
                        _B52_DESC_TR_RE = re.compile(
                            r"(?<![A-Za-z0-9_])tr\(\s*(?:\[[0-9a-fA-F]{8}(?:/|\])|musig\(|[xyzXYZtuvTUV]pub|[0-9a-fA-F]{64,130})",
                            re.IGNORECASE,
                        )
                        _B52_DESC_PK_RE = re.compile(
                            r"(?<![A-Za-z0-9_:])(?:pk|combo)\(\s*(?:\[[0-9a-fA-F]{8}(?:/|\])|[xyzXYZtuvTUV]pub|0[234][0-9a-fA-F]{64,128})",
                            re.IGNORECASE,
                        )
                        _B52_HASH_WRAPPER_START_RE = re.compile(
                            r"(?<![A-Za-z0-9_])(?:wsh|sh|thresh|and_v|and_b|and_n|or_b|or_c|or_d|or_i|andor)\(",
                            re.IGNORECASE,
                        )

                        def _inside_unclosed_hash_wrapper(prefix: str) -> bool:
                            for wm in _B52_HASH_WRAPPER_START_RE.finditer(prefix):
                                depth = 0
                                bracket_depth = 0
                                closed_or_broken = False
                                tail = prefix[wm.end() - 1 :]
                                for idx, ch in enumerate(tail):
                                    if ch == "[":
                                        bracket_depth += 1
                                    elif ch == "]" and bracket_depth > 0:
                                        bracket_depth -= 1
                                    elif ch == '"':
                                        closed_or_broken = True
                                        break
                                    elif ch == "'":
                                        # Ignore BIP-32 hardened path apostrophes (inside `[...]` or right after a digit like `48'`)
                                        if bracket_depth == 0 and not (idx > 0 and tail[idx - 1].isdigit()):
                                            closed_or_broken = True
                                            break
                                    elif ch == "(":
                                        depth += 1
                                    elif ch == ")":
                                        depth -= 1
                                        if depth <= 0:
                                            closed_or_broken = True
                                            break
                                if not closed_or_broken and depth > 0:
                                    return True
                            return False

                        for lineno, act in active_lines:
                            for m_pk in _B52_DESC_PK_RE.finditer(act):
                                prefix_slice = act[:m_pk.start()]
                                # Do NOT false-positive on nested Miniscript `pk(...)` inside an UNCLOSED `wsh(...)`/`thresh(...)`
                                if m_pk.group(0).lower().startswith("pk(") and _inside_unclosed_hash_wrapper(prefix_slice):
                                    continue
                                findings.append(
                                    AuditFinding(
                                        rule_id="custody-eip7702-or-descriptor-weak",
                                        severity="CRITICAL",
                                        standard="arXiv:2603.28846 / BIP-380 / Plan B Wave B5.2",
                                        location=f"{rel}:{lineno}",
                                        summary="Bitcoin `pk(...)` or `combo(...)` output descriptor exposes raw secp256k1 pubkeys directly on-chain.",
                                        remediation="Migrate cold storage to hash-hidden `wsh(sortedmulti(2,...))` with zero address reuse (`btc_wsh_multisig_descriptor_policy.yaml`).",
                                        matched_token="btc-descriptor-p2pk-or-combo",
                                    )
                                )
                                break
                            if _B52_DESC_TR_RE.search(act):
                                findings.append(
                                    AuditFinding(
                                        rule_id="custody-eip7702-or-descriptor-weak",
                                        severity="HIGH",
                                        standard="arXiv:2603.28846 / BIP-386 / BIP-360 / Plan B Wave B5.2",
                                        location=f"{rel}:{lineno}",
                                        summary="Bitcoin Taproot `tr(...)` output descriptor exposes a tweaked x-only secp256k1 pubkey before first spend.",
                                        remediation="Avoid `tr(...)` for cold treasury; use native SegWit `wsh(sortedmulti(2,...))` until BIP-360 P2MR activation (`btc_wsh_multisig_descriptor_policy.yaml`).",
                                        matched_token="btc-descriptor-taproot-exposed",
                                    )
                                )

                # 2. Custody policy guardrails in JSON / YAML / TOML (Safe Commit-Reveal, EIP-7702, BIP-360/380)
                if ext_lower in {".yaml", ".yml", ".json", ".toml"}:
                    has_custody_policy_ctx = bool(
                        re.search(
                            r"\b(?:commit_reveal|commitReveal|guardian_threshold|guardianThreshold|min_guardian_threshold|min_multisig_threshold|min_reveal_delay|minRevealDelay|eip7702|eip_7702|allow_eip7702|allowEip7702|allow_address_reuse|allowAddressReuse|allow_p2tr_cold_storage|allowP2tr|p2mr|safe_multisig|custody|bip380|bip360)\b",
                            full_active,
                            re.IGNORECASE,
                        )
                    )
                    if has_custody_policy_ctx:
                        for lineno, act in active_lines:
                            m_gt = re.search(
                                r"['\"]?(?:guardian_threshold|guardianThreshold|min_guardian_threshold|min_multisig_threshold|min_threshold)['\"]?\s*[:=]\s*['\"]?(-?\d+)['\"]?(?!\d)",
                                act,
                                re.IGNORECASE,
                            )
                            if m_gt and int(m_gt.group(1)) < 2:
                                findings.append(
                                    AuditFinding(
                                        rule_id="custody-eip7702-or-descriptor-weak",
                                        severity="HIGH",
                                        standard="arXiv:2603.28846 / Plan B Wave B5.2 (Safe/ERC-4337 Custody)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"Custody policy sets weak threshold `{m_gt.group(1)}` (< 2 single-signer quorum).",
                                        remediation="Enforce `guardian_threshold >= 2` distinct hardware guardians (`eth_erc4337_commit_reveal_guard.sol`).",
                                        matched_token="custody-policy-guardrail-weak",
                                    )
                                )
                            m_rd = re.search(
                                r"['\"]?(?:min_reveal_delay_seconds|min_reveal_delay|minRevealDelaySeconds|minRevealDelay)['\"]?\s*[:=]\s*['\"]?(-?\d+)['\"]?(?!\d)",
                                act,
                                re.IGNORECASE,
                            )
                            if m_rd and int(m_rd.group(1)) < 3600:
                                findings.append(
                                    AuditFinding(
                                        rule_id="custody-eip7702-or-descriptor-weak",
                                        severity="HIGH",
                                        standard="arXiv:2603.28846 / Plan B Wave B5.2 (Commit-Reveal Delay)",
                                        location=f"{rel}:{lineno}",
                                        summary=f"Custody policy sets `min_reveal_delay_seconds: {m_rd.group(1)}` (< 3600s), insufficient against rapid-ECC mempool front-running.",
                                        remediation="Enforce `min_reveal_delay_seconds >= 3600` (1 hour minimum) (`eth_erc4337_commit_reveal_guard.sol`).",
                                        matched_token="custody-policy-guardrail-weak",
                                    )
                                )
                            if re.search(
                                r"['\"]?(?:commit_reveal_enabled|commitRevealEnabled)['\"]?\s*[:=]\s*['\"]?(?:false|no|off|0)['\"]?\b",
                                act,
                                re.IGNORECASE,
                            ):
                                findings.append(
                                    AuditFinding(
                                        rule_id="custody-eip7702-or-descriptor-weak",
                                        severity="HIGH",
                                        standard="arXiv:2603.28846 / Plan B Wave B5.2 (Commit-Reveal)",
                                        location=f"{rel}:{lineno}",
                                        summary="Custody policy disables hash-commit reveal protection (`commit_reveal_enabled: false`).",
                                        remediation="Enable `commit_reveal_enabled: true` with standalone contract vault (`eth_erc4337_commit_reveal_guard.sol`).",
                                        matched_token="custody-policy-guardrail-weak",
                                    )
                                )
                            if re.search(
                                r"['\"]?(?:allow_eip7702_delegated_eoa|allowEip7702DelegatedEoa)['\"]?\s*[:=]\s*['\"]?(?:true|yes|on|1)['\"]?\b",
                                act,
                                re.IGNORECASE,
                            ):
                                findings.append(
                                    AuditFinding(
                                        rule_id="custody-eip7702-or-descriptor-weak",
                                        severity="HIGH",
                                        standard="EIP-7702 / arXiv:2603.28846 / Plan B Wave B5.2",
                                        location=f"{rel}:{lineno}",
                                        summary="Custody policy permits EIP-7702 delegated EOAs (`allow_eip7702_delegated_eoa: true`), retaining a re-delegatable secp256k1 master key.",
                                        remediation="Set `allow_eip7702_delegated_eoa: false` and deploy standalone contract vaults (`eip7702_delegation_blocklist_policy.yaml`).",
                                        matched_token="eth-eip7702-delegation-custody-risk",
                                    )
                                )
                            if re.search(
                                r"['\"]?(?:allow_address_reuse|allowAddressReuse|allow_p2tr_cold_storage|allowP2trColdStorage)['\"]?\s*[:=]\s*['\"]?(?:true|yes|on|1)['\"]?\b",
                                act,
                                re.IGNORECASE,
                            ):
                                findings.append(
                                    AuditFinding(
                                        rule_id="custody-eip7702-or-descriptor-weak",
                                        severity="HIGH",
                                        standard="arXiv:2603.28846 / BIP-360 / Plan B Wave B5.2",
                                        location=f"{rel}:{lineno}",
                                        summary="Bitcoin custody policy permits address reuse or P2TR Taproot cold storage, exposing secp256k1 pubkeys on-chain.",
                                        remediation="Enforce `allow_address_reuse: false` and `allow_p2tr_cold_storage: false` (`btc_wsh_multisig_descriptor_policy.yaml`).",
                                        matched_token="custody-policy-guardrail-weak",
                                    )
                                )

                # 3. EIP-7702 delegation signing in custody/wallet JS/TS/Py/Go/Rs scripts
                if ext_lower in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rs"}:
                    has_wallet_ctx = bool(
                        re.search(
                            r"(?:custody|treasury|vault|multisig|safe|cold_?wallet|wallet|signer|eth_account|viem|ethers|alloy|eip7702|set_?code)",
                            str(rel) + "\n" + full_active,
                            re.IGNORECASE,
                        )
                    )
                    if has_wallet_ctx:
                        _EIP7702_SIGN_RE = re.compile(
                            r"\b(?:signAuthorization|experimental_signAuthorization|authorizationList|"
                            r"sign_authorization|authorization_list|"
                            r"SignSetCode|SetCodeTx|SetCodeAuthorization|TxEip7702|AuthList)\b"
                        )
                        for lineno, act in active_lines:
                            if _EIP7702_SIGN_RE.search(act):
                                findings.append(
                                    AuditFinding(
                                        rule_id="custody-eip7702-or-descriptor-weak",
                                        severity="HIGH",
                                        standard="EIP-7702 / arXiv:2603.28846 / Plan B Wave B5.2",
                                        location=f"{rel}:{lineno}",
                                        summary="Treasury/custody wallet code invokes EIP-7702 EOA delegation (`signAuthorization`/`authorizationList`/`SetCodeTx`), exposing the underlying secp256k1 master key.",
                                        remediation="Do not use EIP-7702 delegated EOAs for cold treasury; migrate funds to standalone `CommitRevealCustodyGuard` (`eip7702_delegation_blocklist_policy.yaml`).",
                                        matched_token="eth-eip7702-delegation-custody-risk",
                                    )
                                )

                # Plan B Wave B6.2: CBOM Governance Policy, OPA/Rego Gate & K8s Fleet Audit SecurityContext Rules
                if ext_lower in {".json", ".yaml", ".yml", ".toml"}:
                    has_cbom_gov_ctx = bool(
                        re.search(
                            r"(?:max_forbidden|maxForbidden|max_deprecated_deadline|maxDeprecatedDeadline|"
                            r"min_pqc_or_interim_ratio|minPqcOrInterimRatio|max_ratio_drop|maxRatioDrop|"
                            r"cbom[-_]?governance|cbom[-_]?policy|cbom[-_]?gate|chrome_164|pqc_gate)",
                            str(rel) + "\n" + full_active,
                            re.IGNORECASE,
                        )
                    )
                    if has_cbom_gov_ctx:
                        for lineno, act in active_lines:
                            for m_forb in re.finditer(
                                r"['\"]?(?:max_forbidden|maxForbidden)['\"]?\s*[:=]\s*['\"]?([^,}\]\s'\"]+)['\"]?",
                                act,
                                re.IGNORECASE,
                            ):
                                val_s = m_forb.group(1).strip()
                                if val_s != "0":
                                    findings.append(
                                        AuditFinding(
                                            rule_id="governance-cbom-policy-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 / Plan B Wave B6.2 (CBOM Governance Policy)",
                                            location=f"{rel}:{lineno}",
                                            summary=f"CBOM governance policy sets `max_forbidden: {val_s}` (must be strictly integer `0` fail-closed).",
                                            remediation="Set `max_forbidden: 0` in `cbom_governance_policy.json` / `opa_cbom_pqc_gate.rego`.",
                                            matched_token="cbom-policy-fail-open",
                                        )
                                    )
                            for m_depr in re.finditer(
                                r"['\"]?(?:max_deprecated_deadline|maxDeprecatedDeadline)['\"]?\s*[:=]\s*['\"]?([^,}\]\s'\"]+)['\"]?",
                                act,
                                re.IGNORECASE,
                            ):
                                val_s = m_depr.group(1).strip()
                                if val_s != "0":
                                    findings.append(
                                        AuditFinding(
                                            rule_id="governance-cbom-policy-weak",
                                            severity="HIGH",
                                            standard="Chrome 164 (Mar 15 2027) / Plan B Wave B6.2 (CBOM Governance Policy)",
                                            location=f"{rel}:{lineno}",
                                            summary=f"CBOM governance policy permits Chrome 164 / deprecated deadline algorithms (`max_deprecated_deadline: {val_s}`).",
                                            remediation="Enforce `max_deprecated_deadline: 0` to freeze P-256/RSA-2048 regressions (`cbom_governance_policy.json`).",
                                            matched_token="cbom-policy-fail-open",
                                        )
                                    )
                            for m_rat in re.finditer(
                                r"['\"]?(?:min_pqc_or_interim_ratio|minPqcOrInterimRatio)['\"]?\s*[:=]\s*['\"]?(-?\d+(?:\.\d+)?|null)['\"]?",
                                act,
                                re.IGNORECASE,
                            ):
                                r_raw = m_rat.group(1).strip().lower()
                                bad_ratio = r_raw == "null"
                                if not bad_ratio:
                                    try:
                                        r_f = float(r_raw)
                                        bad_ratio = (r_f <= 0.0) or (r_f > 1.0)
                                    except ValueError:
                                        bad_ratio = True
                                if bad_ratio:
                                    findings.append(
                                        AuditFinding(
                                            rule_id="governance-cbom-policy-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 / Plan B Wave B6.2 (CBOM Readiness Floor)",
                                            location=f"{rel}:{lineno}",
                                            summary=f"CBOM governance policy sets invalid or disabled `min_pqc_or_interim_ratio: {m_rat.group(1)}`.",
                                            remediation="Enforce a positive PQC/Interim readiness floor in `(0.0, 1.0]` (e.g. `0.90`).",
                                            matched_token="cbom-policy-fail-open",
                                        )
                                    )
                            for m_drop in re.finditer(
                                r"['\"]?(?:max_ratio_drop|maxRatioDrop)['\"]?\s*[:=]\s*['\"]?(-?\d+(?:\.\d+)?|null)['\"]?",
                                act,
                                re.IGNORECASE,
                            ):
                                d_raw = m_drop.group(1).strip().lower()
                                bad_drop = d_raw == "null"
                                if not bad_drop:
                                    try:
                                        bad_drop = float(d_raw) != 0.0
                                    except ValueError:
                                        bad_drop = True
                                if bad_drop:
                                    findings.append(
                                        AuditFinding(
                                            rule_id="governance-cbom-policy-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 / Plan B Wave B6.2 (CBOM Drift Ratchet)",
                                            location=f"{rel}:{lineno}",
                                            summary=f"CBOM drift policy permits readiness regression (`max_ratio_drop: {m_drop.group(1)}`).",
                                            remediation="Set `max_ratio_drop: 0.0` to enforce a strict non-regressing cryptographic ratchet.",
                                            matched_token="cbom-policy-fail-open",
                                        )
                                    )
                            for _m_fo in re.finditer(
                                r"['\"]?(?:allow_unknown|allowUnknown|allow_empty|allowEmpty|fail_open|failOpen)['\"]?\s*[:=]\s*['\"]?(?:true|yes|on|1)['\"]?\b",
                                act,
                                re.IGNORECASE,
                            ):
                                findings.append(
                                    AuditFinding(
                                        rule_id="governance-cbom-policy-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 / Plan B Wave B6.2 (Fail-Closed CBOM Gate)",
                                        location=f"{rel}:{lineno}",
                                        summary="CBOM governance policy enables fail-open bypass (`allow_unknown` / `allow_empty` / `fail_open: true`).",
                                        remediation="Set `allow_unknown: false`, `allow_empty: false`, and `fail_open: false` (`cbom_governance_policy.json`).",
                                        matched_token="cbom-policy-fail-open",
                                    )
                                )
                            for _m_enf in re.finditer(
                                r"['\"]?(?:enforcement|enforcement_mode|enforcementMode|gate_mode|gateMode)['\"]?\s*[:=]\s*['\"]?(?:audit|warn|advisory|monitor|shadow|dry[_-]?run|report[_-]?only|log[_-]?only|soft|disabled|off|permissive)['\"]?\b",
                                act,
                                re.IGNORECASE,
                            ):
                                findings.append(
                                    AuditFinding(
                                        rule_id="governance-cbom-policy-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 / Plan B Wave B6.2 (CBOM Gate Enforcement)",
                                        location=f"{rel}:{lineno}",
                                        summary="CBOM governance gate is downgraded to non-blocking audit/warn/advisory/disabled mode.",
                                        remediation="Enforce blocking CI/CD CBOM gate mode (`github_actions_cbom_diff_sarif.yml`).",
                                        matched_token="cbom-policy-fail-open",
                                    )
                                )

                if ext_lower == ".rego":
                    has_rego_crypto_ctx = bool(
                        re.search(
                            r"(?:cbom|cyclonedx|cryptoshield|pqc|tls|cipher|ecc|pp26|cnsa|crypto)",
                            str(rel) + "\n" + full_active,
                            re.IGNORECASE,
                        )
                    )
                    if has_rego_crypto_ctx:
                        rego_flagged_lines: set[int] = set()
                        for lineno, act in active_lines:
                            if re.search(
                                r"(?<![A-Za-z0-9_])default\s+(?:allow|pass|compliant|permit)\s*:?=\s*true\b"
                                r"|^\s*(?:allow|pass|compliant|permit)\s*(?:if\s*)?\{\s*true\s*\}"
                                r"|^\s*(?:allow|pass|compliant|permit)\s*:?=\s*true\b"
                                r"|^\s*(?:default\s+)?deny\s*:?=\s*(?:set\(\s*\)|\[\s*\])",
                                act,
                                re.IGNORECASE,
                            ):
                                rego_flagged_lines.add(lineno)
                                findings.append(
                                    AuditFinding(
                                        rule_id="governance-cbom-policy-weak",
                                        severity="HIGH",
                                        standard="OPA/Rego Fail-Closed Governance / Plan B Wave B6.2",
                                        location=f"{rel}:{lineno}",
                                        summary="OPA/Rego cryptographic policy allows unconditionally or hardcodes empty `deny` (fail-open).",
                                        remediation="Use `default allow := false` and explicit `deny contains msg` rules (`opa_cbom_pqc_gate.rego`).",
                                        matched_token="opa-cbom-default-allow",
                                    )
                                )
                        # Multi-line Rego blocks: `allow if {\n    true\n}` or `default allow :=\n    true`
                        if not rego_flagged_lines:
                            m_ml_rego = re.search(
                                r"(?:^|\n)\s*(?:(?:allow|pass|compliant|permit)\s*(?:if\s*)?\{\s*true\s*\}|default\s+(?:allow|pass|compliant|permit)\s*:?=\s*\n\s*true\b)",
                                full_active,
                                re.IGNORECASE,
                            )
                            if m_ml_rego:
                                findings.append(
                                    AuditFinding(
                                        rule_id="governance-cbom-policy-weak",
                                        severity="HIGH",
                                        standard="OPA/Rego Fail-Closed Governance / Plan B Wave B6.2",
                                        location=f"{rel}:1",
                                        summary="OPA/Rego cryptographic policy contains a multi-line unconditional allow block (fail-open).",
                                        remediation="Use `default allow := false` and explicit `deny contains msg` rules (`opa_cbom_pqc_gate.rego`).",
                                        matched_token="opa-cbom-default-allow",
                                    )
                                )

                if ext_lower in {".yaml", ".yml"}:
                    has_k8s_audit_ctx = (
                        bool(re.search(r"\bkind\s*:\s*(?:CronJob|Job|Deployment|DaemonSet|Pod)\b", full_active))
                        and bool(re.search(r"(?:cryptoshield|cbom|socrate[-_]crypto)", str(rel) + "\n" + full_active, re.IGNORECASE))
                    )
                    if has_k8s_audit_ctx:
                        k8s_sc_found = bool(re.search(r"\bsecurityContext\s*:", full_active))
                        k8s_finding_emitted = False
                        for lineno, act in active_lines:
                            if re.search(
                                r"['\"]?(?:privileged|allowPrivilegeEscalation|hostPID|hostNetwork|hostIPC|automountServiceAccountToken)['\"]?\s*:\s*['\"]?(?:true|yes)['\"]?\b"
                                r"|['\"]?(?:runAsNonRoot|readOnlyRootFilesystem)['\"]?\s*:\s*['\"]?(?:false|no)['\"]?\b"
                                r"|['\"]?runAsUser['\"]?\s*:\s*['\"]?0['\"]?(?!\d)"
                                r"|['\"]?type['\"]?\s*:\s*['\"]?Unconfined['\"]?\b"
                                r"|['\"]?add['\"]?\s*:\s*\[[^\]]*(?:SYS_ADMIN|NET_ADMIN|DAC_OVERRIDE|SYS_PTRACE|ALL)[^\]]*\]",
                                act,
                                re.IGNORECASE,
                            ):
                                k8s_finding_emitted = True
                                findings.append(
                                    AuditFinding(
                                        rule_id="governance-cbom-policy-weak",
                                        severity="HIGH",
                                        standard="Kubernetes Pod Security Standards (Restricted) / Plan B Wave B6.2",
                                        location=f"{rel}:{lineno}",
                                        summary="Kubernetes CryptoShield/CBOM audit workload weakens Restricted Pod Security Standards (`privileged`/host namespace/root UID 0/dangerous capabilities/Unconfined seccomp/automount token).",
                                        remediation="Enforce Restricted Pod SecurityContext (`runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`) (`k8s_cronjob_cbom_fleet_audit.yaml`).",
                                        matched_token="k8s-cbom-audit-privileged",
                                    )
                                )
                        # Detect multi-line `capabilities:\n  add:\n    - NET_BIND_SERVICE\n    - SYS_ADMIN` (any bullet!)
                        if re.search(
                            r"capabilities\s*:[\s\S]{0,240}?\badd\s*:\s*(?:\n\s*-\s*[^\n]+)*?\n\s*-\s*['\"]?(?:SYS_ADMIN|NET_ADMIN|DAC_OVERRIDE|SYS_PTRACE|ALL)['\"]?\b",
                            full_active,
                            re.IGNORECASE,
                        ):
                            k8s_finding_emitted = True
                            findings.append(
                                AuditFinding(
                                    rule_id="governance-cbom-policy-weak",
                                    severity="HIGH",
                                    standard="Kubernetes Pod Security Standards (Restricted) / Plan B Wave B6.2",
                                    location=f"{rel}:1",
                                    summary="Kubernetes CryptoShield/CBOM audit workload adds elevated Linux capabilities (`capabilities.add`).",
                                    remediation="Drop ALL capabilities (`capabilities.drop: [ALL]`) and add none (`k8s_cronjob_cbom_fleet_audit.yaml`).",
                                    matched_token="k8s-cbom-audit-privileged",
                                )
                            )
                        if not k8s_sc_found and not k8s_finding_emitted:
                            findings.append(
                                AuditFinding(
                                    rule_id="governance-cbom-policy-weak",
                                    severity="HIGH",
                                    standard="Kubernetes Pod Security Standards (Restricted) / Plan B Wave B6.2",
                                    location=f"{rel}:1",
                                    summary="Kubernetes CryptoShield/CBOM audit workload omits `securityContext` (fails Restricted PSS).",
                                    remediation="Define explicit pod and container `securityContext` (`k8s_cronjob_cbom_fleet_audit.yaml`).",
                                    matched_token="k8s-cbom-audit-privileged",
                                )
                            )

                # Plan B Wave B1.3: Multi-Cloud Edge Gateways (GCP SSL Policy, Azure AppGw/FrontDoor/Storage/DB),
                # Kong API Gateway 3.x (conf/env/declarative YAML), and C# / .NET Kestrel & HttpClient TLS 1.3 Audits
                if ext_lower in {".tf", ".hcl"}:
                    hcl_b13_lines = [
                        (ln_h, code_h)
                        for ln_h, code_h, in_hd in strip_hcl_comments_and_heredocs(all_lines)
                        if not in_hd and code_h.strip()
                    ]
                    # Per-resource string-aware HCL block tracking (prevents cross-resource bleed, quoted-brace & next-line `{` bugs!)
                    active_res_type = ""
                    res_brace_depth = 0
                    res_seen_open_brace = False
                    res_start_ln = 1
                    gcp_has_min_tls = False
                    gcp_has_profile = False
                    az_storage_has_min_tls = False
                    az_fd_has_tls_block = False
                    az_fd_has_min_tls = False

                    _AZURE_TLS_RESOURCES = {
                        "azurerm_application_gateway",
                        "azurerm_cdn_frontdoor_custom_domain",
                        "azurerm_storage_account",
                        "azurerm_linux_web_app",
                        "azurerm_windows_web_app",
                        "azurerm_app_service",
                        "azurerm_api_management",
                        "azurerm_postgresql_flexible_server",
                        "azurerm_mysql_flexible_server",
                        "azurerm_mssql_server",
                        "azurerm_redis_cache",
                    }
                    _GCP_SSL_RESOURCES = {"google_compute_ssl_policy", "google_compute_region_ssl_policy"}

                    def _flush_closed_hcl_resource() -> None:
                        if active_res_type in _GCP_SSL_RESOURCES:
                            if not gcp_has_min_tls:
                                findings.append(
                                    AuditFinding(
                                        rule_id="cloud-gateway-or-dotnet-tls-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / GCP Cloud LB (Plan B Wave B1.3)",
                                        location=f"{rel}:{res_start_ln}",
                                        summary=f"GCP `{active_res_type}` omits `min_tls_version` (GCP defaults to TLS 1.0).",
                                        remediation='Explicitly set `min_tls_version = "TLS_1_3"` and `profile = "RESTRICTED"` (`gcp_cloud_lb_tls13_policy.tf`).',
                                        matched_token="gcp-ssl-policy-legacy-tls",
                                    )
                                )
                            if not gcp_has_profile:
                                findings.append(
                                    AuditFinding(
                                        rule_id="cloud-gateway-or-dotnet-tls-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / GCP Cloud LB (Plan B Wave B1.3)",
                                        location=f"{rel}:{res_start_ln}",
                                        summary=f"GCP `{active_res_type}` omits `profile` (GCP defaults to permissive `COMPATIBLE`).",
                                        remediation='Explicitly set `profile = "RESTRICTED"` with `min_tls_version = "TLS_1_3"` (`gcp_cloud_lb_tls13_policy.tf`).',
                                        matched_token="gcp-ssl-policy-weak-profile",
                                    )
                                )
                        elif active_res_type == "azurerm_storage_account" and not az_storage_has_min_tls:
                            findings.append(
                                AuditFinding(
                                    rule_id="cloud-gateway-or-dotnet-tls-weak",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / Azure Storage (Plan B Wave B1.3)",
                                    location=f"{rel}:{res_start_ln}",
                                    summary="Azure `azurerm_storage_account` omits `min_tls_version` (defaults to legacy TLS 1.0 in older providers).",
                                    remediation='Explicitly set `min_tls_version = "TLS1_2"` (AzureRM maximum) (`azure_app_gateway_tls13_policy.tf`).',
                                    matched_token="azure-tls-policy-legacy",
                                )
                            )
                        elif active_res_type == "azurerm_cdn_frontdoor_custom_domain" and az_fd_has_tls_block and not az_fd_has_min_tls:
                            findings.append(
                                AuditFinding(
                                    rule_id="cloud-gateway-or-dotnet-tls-weak",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / Azure Front Door (Plan B Wave B1.3)",
                                    location=f"{rel}:{res_start_ln}",
                                    summary="Azure `azurerm_cdn_frontdoor_custom_domain` `tls` block omits `minimum_tls_version`.",
                                    remediation='Explicitly set `minimum_tls_version = "TLS12"` (AzureRM ARM max; auto-negotiates TLS 1.3) (`azure_app_gateway_tls13_policy.tf`).',
                                    matched_token="azure-tls-policy-legacy",
                                )
                            )

                    for ln_h, code_h in hcl_b13_lines:
                        if not active_res_type:
                            m_res = re.search(r'\bresource\s+"([A-Za-z0-9_]+)"\s+"[^"]*"', code_h)
                            if m_res and (m_res.group(1) in _GCP_SSL_RESOURCES or m_res.group(1) in _AZURE_TLS_RESOURCES):
                                active_res_type = m_res.group(1)
                                res_brace_depth = hcl_brace_delta(code_h)
                                res_seen_open_brace = hcl_has_unquoted_open_brace(code_h)
                                res_start_ln = ln_h
                                gcp_has_min_tls = False
                                gcp_has_profile = False
                                az_storage_has_min_tls = False
                                az_fd_has_tls_block = False
                                az_fd_has_min_tls = False
                            else:
                                continue
                        else:
                            if hcl_has_unquoted_open_brace(code_h):
                                res_seen_open_brace = True
                            res_brace_depth += hcl_brace_delta(code_h)

                        if active_res_type in _GCP_SSL_RESOURCES:
                            m_gtls = re.search(r'\bmin_tls_version\s*=\s*"([^"]+)"', code_h, re.IGNORECASE)
                            if m_gtls:
                                gcp_has_min_tls = True
                                gv = m_gtls.group(1).strip().upper()
                                if gv in {"TLS_1_0", "TLS_1_1", "TLS_1_2"}:
                                    findings.append(
                                        AuditFinding(
                                            rule_id="cloud-gateway-or-dotnet-tls-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 Action 2 / GCP Cloud LB (Plan B Wave B1.3)",
                                            location=f"{rel}:{ln_h}",
                                            summary=f"GCP `{active_res_type}` permits legacy `{gv}` (NSA PP-26-4956 mandates TLS 1.3).",
                                            remediation='Set `min_tls_version = "TLS_1_3"` and `profile = "RESTRICTED"` (`gcp_cloud_lb_tls13_policy.tf`).',
                                            matched_token="gcp-ssl-policy-legacy-tls",
                                        )
                                    )
                            m_gprof = re.search(r'\bprofile\s*=\s*"([^"]+)"', code_h, re.IGNORECASE)
                            if m_gprof:
                                gcp_has_profile = True
                                if m_gprof.group(1).strip().upper() in {"COMPATIBLE", "MODERN"}:
                                    findings.append(
                                        AuditFinding(
                                            rule_id="cloud-gateway-or-dotnet-tls-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 Action 2 / GCP Cloud LB (Plan B Wave B1.3)",
                                            location=f"{rel}:{ln_h}",
                                            summary=f"GCP `{active_res_type}` uses permissive profile `{m_gprof.group(1)}` instead of `RESTRICTED`.",
                                            remediation='Set `profile = "RESTRICTED"` with `min_tls_version = "TLS_1_3"` (`gcp_cloud_lb_tls13_policy.tf`).',
                                            matched_token="gcp-ssl-policy-weak-profile",
                                        )
                                    )
                            if re.search(r'(?:TLS_RSA_WITH_|_CBC_|3DES|\bRC4\b)', code_h, re.IGNORECASE):
                                findings.append(
                                    AuditFinding(
                                        rule_id="cloud-gateway-or-dotnet-tls-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / GCP Custom SSL Features (Plan B Wave B1.3)",
                                        location=f"{rel}:{ln_h}",
                                        summary=f"GCP `{active_res_type}` enables weak RSA/CBC/3DES/RC4 cipher in `custom_features`.",
                                        remediation='Remove weak `custom_features` and enforce `profile = "RESTRICTED"` with `min_tls_version = "TLS_1_3"` (`gcp_cloud_lb_tls13_policy.tf`).',
                                        matched_token="gcp-ssl-policy-weak-profile",
                                    )
                                )
                        elif active_res_type in _AZURE_TLS_RESOURCES:
                            if active_res_type == "azurerm_cdn_frontdoor_custom_domain" and re.search(r"\btls\s*\{", code_h):
                                az_fd_has_tls_block = True
                            m_az_mp = re.search(
                                r'\b(min_protocol_version|min_tls_version|minimum_tls_version)\s*=\s*"([^"]+)"',
                                code_h,
                                re.IGNORECASE,
                            )
                            if m_az_mp:
                                k_az = m_az_mp.group(1).lower()
                                av = m_az_mp.group(2).strip().upper()
                                if active_res_type == "azurerm_storage_account" and k_az == "min_tls_version":
                                    az_storage_has_min_tls = True
                                if active_res_type == "azurerm_cdn_frontdoor_custom_domain" and k_az == "minimum_tls_version":
                                    az_fd_has_min_tls = True
                                # Always flag TLS 1.0 / 1.1 across all Azure resources; flag TLS 1.2 on DB/cache/AppGw Custom where upgrade is needed
                                is_legacy_10_11 = av in {"TLSV1_0", "TLSV1_1", "TLS1_0", "TLS1_1", "TLS10", "TLS11", "1.0", "1.1"}
                                is_db_or_cache_12 = (
                                    active_res_type in {"azurerm_postgresql_flexible_server", "azurerm_mysql_flexible_server", "azurerm_mssql_server", "azurerm_redis_cache"}
                                    and av in {"1.2", "TLS1_2", "TLSV1_2"}
                                )
                                if is_legacy_10_11 or is_db_or_cache_12:
                                    findings.append(
                                        AuditFinding(
                                            rule_id="cloud-gateway-or-dotnet-tls-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 Action 2 / Azure Gateway, Storage & DB (Plan B Wave B1.3)",
                                            location=f"{rel}:{ln_h}",
                                            summary=f"Azure `{active_res_type}` permits legacy TLS floor `{m_az_mp.group(2)}`.",
                                            remediation='Upgrade Azure TLS floor (`AppGwSslPolicy20220101S` / `TLS12` ARM max + TLS 1.3-only edge fronting) (`azure_app_gateway_tls13_policy.tf`).',
                                            matched_token="azure-tls-policy-legacy",
                                        )
                                    )
                            m_az_pol = re.search(
                                r'\bpolicy_name\s*=\s*"(AppGwSslPolicy(?:20150501|20170401S?|20220101))"(?!S)',
                                code_h,
                                re.IGNORECASE,
                            )
                            if m_az_pol:
                                findings.append(
                                    AuditFinding(
                                        rule_id="cloud-gateway-or-dotnet-tls-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Azure App Gateway (Plan B Wave B1.3)",
                                        location=f"{rel}:{ln_h}",
                                        summary=f"Azure App Gateway uses deprecated/CBC predefined SSL policy `{m_az_pol.group(1)}`.",
                                        remediation='Upgrade to `policy_type = "Predefined"` with `policy_name = "AppGwSslPolicy20220101S"` (`azure_app_gateway_tls13_policy.tf`).',
                                        matched_token="azure-tls-policy-legacy",
                                    )
                                )
                            if re.search(r'(?:TLS_RSA_WITH_|_CBC_|3DES|\bRC4\b)', code_h, re.IGNORECASE):
                                findings.append(
                                    AuditFinding(
                                        rule_id="cloud-gateway-or-dotnet-tls-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Azure App Gateway Ciphers (Plan B Wave B1.3)",
                                        location=f"{rel}:{ln_h}",
                                        summary=f"Azure `{active_res_type}` enables weak RSA/CBC/3DES/RC4 cipher suite.",
                                        remediation='Use `policy_name = "AppGwSslPolicy20220101S"` or strict AEAD-only suites (`azure_app_gateway_tls13_policy.tf`).',
                                        matched_token="azure-tls-policy-legacy",
                                    )
                                )

                        if res_seen_open_brace and res_brace_depth <= 0:
                            _flush_closed_hcl_resource()
                            active_res_type = ""
                            res_seen_open_brace = False

                # 3. Kong API Gateway 3.x TLS 1.3 / Session Tickets / DB & Upstream SSL Verification (conf, env, declarative YAML)
                if ext_lower in {".conf", ".cfg", ".env", ".yaml", ".yml"} or path.name.lower() == "kong.conf":
                    has_kong_ctx = (
                        "kong" in str(rel).lower()
                        or bool(
                            re.search(
                                r"\b(?:KONG_SSL_|KONG_NGINX_|KONG_LUA_SSL_|KONG_PG_SSL|nginx_(?:http|proxy|admin)_ssl_|lua_ssl_protocols|lua_ssl_verify_depth|admin_ssl_cert|proxy_listen|pg_ssl_verify|pg_ssl_version)\b",
                                full_active,
                            )
                        )
                        or (
                            ext_lower in {".yaml", ".yml"}
                            and bool(re.search(r"(?:^|\n)\s*_format_version\s*:", full_active))
                            and bool(re.search(r"(?:^|\n)\s*(?:services|upstreams|routes)\s*:", full_active))
                        )
                    )
                    if has_kong_ctx:
                        for lineno, act in active_lines:
                            m_kproto = re.search(
                                r"(?<![A-Za-z0-9_])(?:KONG_(?:NGINX_(?:HTTP|PROXY|ADMIN)_)?SSL_PROTOCOLS|KONG_LUA_SSL_PROTOCOLS|"
                                r"(?:nginx_(?:http|proxy|admin)_)?ssl_protocols|lua_ssl_protocols)\s*[:=]\s*['\"]?([^'\"#;]+)",
                                act,
                                re.IGNORECASE,
                            )
                            if m_kproto and re.search(r"\b(?:SSLv[23]|TLSv1\.[012]|TLSv1(?![.\d]))\b", m_kproto.group(1), re.IGNORECASE):
                                findings.append(
                                    AuditFinding(
                                        rule_id="cloud-gateway-or-dotnet-tls-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Kong Gateway (Plan B Wave B1.3)",
                                        location=f"{rel}:{lineno}",
                                        summary="Kong Gateway TLS directive permits legacy SSL/TLS < 1.3 protocol.",
                                        remediation="Enforce `nginx_http_ssl_protocols = TLSv1.3` and `lua_ssl_protocols = TLSv1.3` (`kong_gateway_tls13_p384.conf`).",
                                        matched_token="kong-tls-legacy-protocol",
                                    )
                                )
                            if re.search(
                                r"(?<![A-Za-z0-9_])(?:KONG_PG_SSL_VERSION|pg_ssl_version)\s*[:=]\s*['\"]?(?:tlsv1(?:_[012])?|any)['\"]?\b",
                                act,
                                re.IGNORECASE,
                            ):
                                findings.append(
                                    AuditFinding(
                                        rule_id="cloud-gateway-or-dotnet-tls-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Kong DB TLS (Plan B Wave B1.3)",
                                        location=f"{rel}:{lineno}",
                                        summary="Kong PostgreSQL TLS (`pg_ssl_version`) permits legacy TLS < 1.3.",
                                        remediation="Set `pg_ssl_version = tlsv1_3` (`kong_gateway_tls13_p384.conf`).",
                                        matched_token="kong-tls-legacy-protocol",
                                    )
                                )
                            if re.search(
                                r"(?<![A-Za-z0-9_])(?:KONG_SSL_CIPHER_SUITE|ssl_cipher_suite)\s*[:=]\s*['\"]?(?:old|intermediate)['\"]?\b",
                                act,
                                re.IGNORECASE,
                            ):
                                findings.append(
                                    AuditFinding(
                                        rule_id="cloud-gateway-or-dotnet-tls-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Kong Cipher Suite (Plan B Wave B1.3)",
                                        location=f"{rel}:{lineno}",
                                        summary="Kong Gateway uses legacy `ssl_cipher_suite` (`old`/`intermediate`).",
                                        remediation="Set `ssl_cipher_suite = modern` with `nginx_http_ssl_protocols = TLSv1.3` (`kong_gateway_tls13_p384.conf`).",
                                        matched_token="kong-tls-legacy-protocol",
                                    )
                                )
                            if re.search(
                                r"(?<![A-Za-z0-9_])(?:KONG_(?:NGINX_(?:HTTP|PROXY|ADMIN)_)?SSL_SESSION_TICKETS|(?:nginx_(?:http|proxy|admin)_)?ssl_session_tickets)\s*[:=]\s*['\"]?(?:on|true|1|yes)['\"]?\b",
                                act,
                                re.IGNORECASE,
                            ):
                                findings.append(
                                    AuditFinding(
                                        rule_id="cloud-gateway-or-dotnet-tls-weak",
                                        severity="MEDIUM",
                                        standard="NSA PP-26-4956 / Kong Gateway PFS (Plan B Wave B1.3)",
                                        location=f"{rel}:{lineno}",
                                        summary="Kong Gateway enables TLS session tickets (`nginx_http_ssl_session_tickets = on`), weakening forward secrecy.",
                                        remediation="Set `nginx_http_ssl_session_tickets = off` (`kong_gateway_tls13_p384.conf`).",
                                        matched_token="kong-tls-session-tickets-on",
                                    )
                                )
                            if re.search(
                                r"(?<![A-Za-z0-9_])(?:KONG_LUA_SSL_VERIFY_DEPTH|lua_ssl_verify_depth|tls_verify_depth)\s*[:=]\s*['\"]?0['\"]?(?!\d)"
                                r"|(?<![A-Za-z0-9_])(?:KONG_PG_SSL_VERIFY|KONG_PG_SSL|pg_ssl_verify|pg_ssl|ssl_verify|tls_verify)\s*[:=]\s*['\"]?(?:off|false|0|no)['\"]?\b",
                                act,
                                re.IGNORECASE,
                            ):
                                findings.append(
                                    AuditFinding(
                                        rule_id="cloud-gateway-or-dotnet-tls-weak",
                                        severity="CRITICAL",
                                        standard="NSA PP-26-4956 / Kong Upstream & DB TLS Verification (Plan B Wave B1.3)",
                                        location=f"{rel}:{lineno}",
                                        summary="Kong Gateway disables TLS encryption or X.509 certificate verification (`tls_verify: false`, `lua_ssl_verify_depth = 0`, `pg_ssl = off`, or `pg_ssl_verify = off`).",
                                        remediation="Enforce `lua_ssl_verify_depth = 3`, `tls_verify: true`, `pg_ssl = on`, and `pg_ssl_verify = on` (`kong_gateway_tls13_p384.conf`).",
                                        matched_token="kong-tls-verify-disabled",
                                    )
                                )

                # 4. C# / .NET Kestrel & HttpClient TLS 1.3 + Multi-Line Callback & Revocation Audits
                if ext_lower == ".cs" and c_string_masked_lines is not None:
                    cs_joined = "\n".join(c_string_masked_lines)
                    cs_cb_flagged_lines: set[int] = set()
                    # Multi-line callback bypasses: `=`/`+=`, optional `new RemoteCertificateValidationCallback(...)` / `Func<...>`,
                    # lambda `=> true`, block lambda `=> { return true; }`, `delegate (...) { return true; }`, and `new SslStream(..., (...) => true)`
                    _CS_UNCOND_TRUE_BODY = (
                        r"(?:\([^;{}]*\)\s*=>\s*(?:true\b|\{\s*return\s+true\s*;\s*\})"
                        r"|delegate\b[^{;]*\{\s*return\s+true\s*;\s*\})"
                    )
                    _CS_CB_BYPASS_RE = re.compile(
                        r"(?:"
                        r"\b(?:ServerCertificateCustomValidationCallback|ServerCertificateValidationCallback|RemoteCertificateValidationCallback|ClientCertificateValidation)\s*\+?=\s*"
                        r"(?:(?:HttpClientHandler\.)?DangerousAcceptAnyServerCertificateValidator\b"
                        rf"|(?:new\s+(?:RemoteCertificateValidationCallback|Func<[^>]+>)\s*\(\s*)?{_CS_UNCOND_TRUE_BODY})"
                        rf"|\bnew\s+SslStream\s*\([^;{{}}]*,\s*(?:new\s+RemoteCertificateValidationCallback\s*\(\s*)?{_CS_UNCOND_TRUE_BODY}"
                        r")",
                        re.DOTALL,
                    )
                    for m_cb in _CS_CB_BYPASS_RE.finditer(cs_joined):
                        cb_ln = cs_joined.count("\n", 0, m_cb.start()) + 1
                        cs_cb_flagged_lines.add(cb_ln)
                        findings.append(
                            AuditFinding(
                                rule_id="cloud-gateway-or-dotnet-tls-weak",
                                severity="CRITICAL",
                                standard="CWE-295 / NSA PP-26-4956 / .NET TLS (Plan B Wave B1.3)",
                                location=f"{rel}:{cb_ln}",
                                summary=".NET TLS client/server unconditionally bypasses X.509 certificate validation (`DangerousAcceptAnyServerCertificateValidator` or `=> true` / `return true` callback).",
                                remediation="Remove certificate validation bypasses and enforce strict TLS 1.3 + revocation checks (`dotnet_kestrel_tls13_p384.cs`).",
                                matched_token="dotnet-tls-verify-disabled",
                            )
                        )
                    for lineno, cs_line in enumerate(c_string_masked_lines, start=1):
                        if not cs_line.strip():
                            continue
                        if lineno not in cs_cb_flagged_lines and re.search(r"\bDangerousAcceptAnyServerCertificateValidator\b", cs_line):
                            findings.append(
                                AuditFinding(
                                    rule_id="cloud-gateway-or-dotnet-tls-weak",
                                    severity="CRITICAL",
                                    standard="CWE-295 / NSA PP-26-4956 / .NET TLS (Plan B Wave B1.3)",
                                    location=f"{rel}:{lineno}",
                                    summary=".NET TLS handler references `DangerousAcceptAnyServerCertificateValidator`.",
                                    remediation="Remove certificate validation bypasses and enforce strict TLS 1.3 (`dotnet_kestrel_tls13_p384.cs`).",
                                    matched_token="dotnet-tls-verify-disabled",
                                )
                            )
                        if re.search(
                            r"\b(?:CheckCertificateRevocationList|CheckCertificateRevocation)\s*=\s*false\b"
                            r"|\bX509RevocationMode\.NoCheck\b",
                            cs_line,
                        ):
                            findings.append(
                                AuditFinding(
                                    rule_id="cloud-gateway-or-dotnet-tls-weak",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 / .NET TLS Revocation (Plan B Wave B1.3)",
                                    location=f"{rel}:{lineno}",
                                    summary=".NET TLS handler disables X.509 certificate revocation checking (`CheckCertificateRevocation* = false` or `X509RevocationMode.NoCheck`).",
                                    remediation="Set `CheckCertificateRevocation = true` and `CertificateRevocationCheckMode = X509RevocationMode.Online` (`dotnet_kestrel_tls13_p384.cs`).",
                                    matched_token="dotnet-tls-revocation-disabled",
                                )
                            )
                        if re.search(
                            r"\b(?:SslProtocols\.(?:Tls12|Tls11|Tls|Ssl3|Ssl2|Default|None)|SecurityProtocolType\.(?:Tls12|Tls11|Tls|Ssl3|SystemDefault))\b",
                            cs_line,
                        ):
                            findings.append(
                                AuditFinding(
                                    rule_id="cloud-gateway-or-dotnet-tls-weak",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / .NET Kestrel & HttpClient (Plan B Wave B1.3)",
                                    location=f"{rel}:{lineno}",
                                    summary=".NET Kestrel/HttpClient permits legacy TLS < 1.3 (`SslProtocols.Tls12`/older or `SecurityProtocolType`).",
                                    remediation="Pin `SslProtocols.Tls13` and 256-bit AEAD suites (`dotnet_kestrel_tls13_p384.cs`).",
                                    matched_token="dotnet-tls-legacy-protocol",
                                )
                            )

                # Wave B2.3: Unified zkVM BN254 SNARK-Wrapper, Dev/Mock Prover Bypass & FRI Soundness Scanner
                _zk_pname_l = path.name.lower()
                is_zkvm_dotenv = _zk_pname_l == ".env" or _zk_pname_l.startswith(".env.")
                is_zkvm_dockerfile = _zk_pname_l == "dockerfile" or _zk_pname_l.startswith("dockerfile.")
                if ext_lower in {
                    ".rs", ".sol", ".cairo", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
                    ".go", ".py", ".yaml", ".yml", ".toml", ".json", ".env", ".sh",
                } or is_zkvm_dotenv or is_zkvm_dockerfile:
                    from .bn254_migration import scan_zkvm_stark_findings, strip_code_comments as _zk_strip_comments

                    _zk_ext = ".env" if is_zkvm_dotenv else (".dockerfile" if is_zkvm_dockerfile else ext_lower)
                    _zk_raw = "\n".join(all_lines)
                    _zk_code = _zk_strip_comments(_zk_raw, ext=_zk_ext, blank_strings=False)
                    _zk_code_no_str = _zk_strip_comments(_zk_raw, ext=_zk_ext, blank_strings=True)
                    for _zf in scan_zkvm_stark_findings(
                        rel=str(rel),
                        ext=_zk_ext,
                        code=_zk_code,
                        code_no_strings=_zk_code_no_str,
                    ):
                        _zstd = (
                            "Botrel ePrint 2026/2831 / NSA PP-26-4956 (Plan B Wave B2.3)"
                            if _zf["rule_id"] == "zkvm-bn254-wrapper-downgrade"
                            else "CWE-345 / zkVM Receipt & FRI Soundness Policy (Plan B Wave B2.3)"
                        )
                        findings.append(
                            AuditFinding(
                                rule_id="zkvm-stark-wrapper-or-devmode",
                                severity=_zf["severity"],
                                standard=_zstd,
                                location=_zf["location"],
                                summary=_zf["summary"],
                                remediation=_zf["remediation"],
                                matched_token=_zf["matched_token"],
                            )
                        )

                # Wave B3.3: Multi-Cloud VPN (GCP/Azure omitted ipsec_policy & hardcoded secrets), Linkerd mTLS & Tailscale/Headscale ZTNA
                if ext_lower in {".tf", ".hcl"}:
                    hcl_b33 = strip_hcl_comments_and_heredocs(all_lines)
                    cur_v_type = ""
                    cur_v_name = ""
                    cur_v_start = 0
                    cur_v_depth = 0
                    cur_v_seen_open = False
                    cur_v_conn_type = ""
                    cur_v_has_ipsec_policy = False

                    def _is_pure_hcl_var_interp(s_val: str) -> bool:
                        """Return True ONLY when quoted string is strictly a single `${...}` interpolation (no escaped `$${` or static prefix/suffix)."""
                        st = s_val.strip()
                        if "$${" in st:
                            return False
                        return bool(re.fullmatch(r"\$\{[^{}]+\}", st))

                    def _scan_b33_vpn_body(res_t: str, res_n: str, body_text: str, ln_no: int, is_top_level: bool) -> None:
                        nonlocal cur_v_conn_type, cur_v_has_ipsec_policy
                        if res_t == "azurerm_virtual_network_gateway_connection":
                            if is_top_level and re.search(r'(?:\bipsec_policy\s*\{|\bdynamic\s+"ipsec_policy"\s*\{)', body_text):
                                cur_v_has_ipsec_policy = True
                            if is_top_level:
                                m_ct = re.search(r'\btype\s*=\s*"([^"]+)"', body_text)
                                if m_ct:
                                    cur_v_conn_type = m_ct.group(1).strip().lower()
                                m_sk = re.search(r'\bshared_key\s*=\s*(?:"([^"]*)"|(<<-?\s*[A-Za-z0-9_]+))', body_text)
                                if m_sk:
                                    lit_val, heredoc_tok = m_sk.group(1), m_sk.group(2)
                                    if heredoc_tok or (lit_val is not None and lit_val.strip() and not _is_pure_hcl_var_interp(lit_val)):
                                        findings.append(
                                            AuditFinding(
                                                rule_id="cloud-vpn-weak-ike",
                                                severity="CRITICAL",
                                                standard="CWE-798 / NSA PP-26-4956 / Plan B Wave B3.3 (Azure VPN Gateway)",
                                                location=f"{rel}:{ln_no}",
                                                summary=f"Azure VPN Gateway connection `{res_n}` hardcodes literal `shared_key` in Terraform.",
                                                remediation="Inject `shared_key` via a `sensitive = true` variable or Key Vault data source (`azure_vpn_gateway_ikev2_p384.tf`).",
                                                matched_token="azure-vpn-hardcoded-shared-key",
                                            )
                                        )
                        elif res_t == "google_compute_vpn_tunnel" and is_top_level:
                            m_ss = re.search(r'\bshared_secret\s*=\s*(?:"([^"]*)"|(<<-?\s*[A-Za-z0-9_]+))', body_text)
                            if m_ss:
                                lit_val, heredoc_tok = m_ss.group(1), m_ss.group(2)
                                if heredoc_tok or (lit_val is not None and lit_val.strip() and not _is_pure_hcl_var_interp(lit_val)):
                                    findings.append(
                                        AuditFinding(
                                            rule_id="cloud-vpn-weak-ike",
                                            severity="CRITICAL",
                                            standard="CWE-798 / NSA PP-26-4956 / Plan B Wave B3.3 (GCP HA VPN)",
                                            location=f"{rel}:{ln_no}",
                                            summary=f"GCP VPN tunnel `{res_n}` hardcodes literal `shared_secret` in Terraform.",
                                            remediation="Inject `shared_secret` via a `sensitive = true` variable or Secret Manager (`gcp_ha_vpn_ikev2_p384.tf`).",
                                            matched_token="gcp-vpn-hardcoded-shared-secret",
                                        )
                                    )

                    def _flush_b33_vpn() -> None:
                        if (
                            cur_v_type == "azurerm_virtual_network_gateway_connection"
                            and cur_v_conn_type in ("ipsec", "vnet2vnet")
                            and not cur_v_has_ipsec_policy
                            and cur_v_start > 0
                        ):
                            findings.append(
                                AuditFinding(
                                    rule_id="cloud-vpn-weak-ike",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / Plan B Wave B3.3 (Azure VPN Gateway)",
                                    location=f"{rel}:{cur_v_start}",
                                    summary=(
                                        f"Azure VPN Gateway `{cur_v_conn_type}` connection `{cur_v_name}` omits custom `ipsec_policy`, "
                                        "falling back to weak Azure default IKE proposals (AES128/SHA1/DHGroup2)."
                                    ),
                                    remediation=(
                                        "Add explicit `ipsec_policy` with `dh_group = \"ECP384\"`, `ike_encryption = \"GCMAES256\"`, "
                                        "`ike_integrity = \"SHA384\"`, `ipsec_encryption = \"GCMAES256\"`, `ipsec_integrity = \"GCMAES256\"`, "
                                        "`pfs_group = \"ECP384\"` (`azure_vpn_gateway_ikev2_p384.tf`)."
                                    ),
                                    matched_token="azure-vpn-missing-ipsec-policy",
                                )
                            )

                    for h_ln, h_code, _h_skip in hcl_b33:
                        if not h_code.strip():
                            continue
                        if not cur_v_type:
                            m_vr = re.match(
                                r'^\s*resource\s+"(azurerm_virtual_network_gateway_connection|google_compute_vpn_tunnel)"\s+"([^"]+)"(.*)$',
                                h_code,
                            )
                            if m_vr:
                                cur_v_type = m_vr.group(1)
                                cur_v_name = m_vr.group(2)
                                cur_v_start = h_ln
                                cur_v_depth = hcl_brace_delta(h_code)
                                cur_v_seen_open = hcl_has_unquoted_open_brace(h_code)
                                cur_v_conn_type = ""
                                cur_v_has_ipsec_policy = False
                                # RT-B33-03: Inspect inline body on single-line or header-line resource blocks BEFORE flushing!
                                inline_tail = m_vr.group(3)
                                if "{" in inline_tail:
                                    _scan_b33_vpn_body(cur_v_type, cur_v_name, inline_tail[inline_tail.index("{") + 1 :], h_ln, True)
                                if cur_v_seen_open and cur_v_depth <= 0:
                                    _flush_b33_vpn()
                                    cur_v_type = ""
                            continue
                        if hcl_has_unquoted_open_brace(h_code):
                            cur_v_seen_open = True
                        # RT-B33-L2-01: Only inspect top-level attributes (`cur_v_depth == 1`) so `tags = { type = "..." }` never clobbers `cur_v_conn_type`!
                        _scan_b33_vpn_body(cur_v_type, cur_v_name, h_code, h_ln, (cur_v_depth == 1))
                        cur_v_depth += hcl_brace_delta(h_code)
                        if cur_v_seen_open and cur_v_depth <= 0:
                            _flush_b33_vpn()
                            cur_v_type = ""
                    if cur_v_type:
                        _flush_b33_vpn()

                # Linkerd 2.x Service Mesh Strict mTLS & AuthorizationPolicy Audits (.yaml / .yml)
                if ext_lower in {".yaml", ".yml"} and active_lines:
                    l_docs: List[List[Tuple[int, str]]] = []
                    cur_ld: List[Tuple[int, str]] = []
                    for ln_no, ln_act in active_lines:
                        if ln_act.strip() in ("---", "..."):
                            if cur_ld:
                                l_docs.append(cur_ld)
                                cur_ld = []
                            continue
                        cur_ld.append((ln_no, ln_act))
                    if cur_ld:
                        l_docs.append(cur_ld)

                    for l_doc in l_docs:
                        l_evs = iter_yaml_key_path_events(l_doc)
                        l_api = ""
                        l_kind = ""
                        l_kind_ln = l_doc[0][0]
                        l_meta_name = ""
                        l_meta_ns = ""
                        l_common_name = ""
                        l_secret_name = ""
                        l_dns_names: List[str] = []
                        l_pk_alg: Optional[str] = None
                        l_pk_size: Optional[int] = None
                        l_pk_ln = l_doc[0][0]
                        l_authz_req_seen = False
                        l_authz_req_empty_ln: Optional[int] = None
                        l_authz_kinds: List[Tuple[str, int]] = []
                        l_authz_has_child = False

                        # Catch Kubernetes slashed annotation `config.linkerd.io/default-inbound-policy` (incl. `audit` mode!)
                        for _l_ln, _l_act in l_doc:
                            _m_lann = re.search(
                                r"['\"]?config\.linkerd\.io/default-inbound-policy['\"]?\s*:\s*['\"]?(all-unauthenticated|cluster-unauthenticated|audit)['\"]?(?![A-Za-z0-9_-])",
                                _l_act,
                                re.IGNORECASE,
                            )
                            if _m_lann:
                                findings.append(
                                    AuditFinding(
                                        rule_id="ztna-or-linkerd-policy-weak",
                                        severity="CRITICAL",
                                        standard="NSA PP-26-4956 / NIST SP 800-204A / Plan B Wave B3.3 (Linkerd mTLS)",
                                        location=f"{rel}:{_l_ln}",
                                        summary=f"Linkerd annotation `config.linkerd.io/default-inbound-policy: {_m_lann.group(1)}` permits unauthenticated plaintext workload traffic.",
                                        remediation="Enforce `config.linkerd.io/default-inbound-policy: deny` (or `all-authenticated`) (`linkerd_mtls_p384_policy.yaml`).",
                                        matched_token="linkerd-unauthenticated-inbound",
                                    )
                                )
                        for ev_ln, ev_path, ev_val, ev_is_item in l_evs:
                            v_clean = ev_val.strip().strip("\"'").strip()
                            v_low = v_clean.lower()
                            if ev_path == ("apiversion",):
                                l_api = v_low
                            elif ev_path == ("kind",):
                                l_kind = v_low
                                l_kind_ln = ev_ln
                            elif ev_path == ("metadata", "name"):
                                l_meta_name = v_low
                            elif ev_path == ("metadata", "namespace"):
                                l_meta_ns = v_low
                            elif ev_path == ("spec", "commonname"):
                                l_common_name = v_low
                            elif ev_path == ("spec", "secretname"):
                                l_secret_name = v_low
                            elif ev_path == ("spec", "dnsnames"):
                                l_dns_names.append(v_low)
                            elif ev_path == ("spec", "privatekey", "algorithm"):
                                l_pk_alg = v_low
                                l_pk_ln = ev_ln
                            elif ev_path == ("spec", "privatekey", "size"):
                                if v_low.isdigit():
                                    l_pk_size = int(v_low)
                                    l_pk_ln = ev_ln
                            # Helm `values.yaml` `defaultInboundPolicy`
                            if (
                                len(ev_path) >= 1
                                and ev_path[-1] == "defaultinboundpolicy"
                                and v_low in ("all-unauthenticated", "cluster-unauthenticated", "audit")
                            ):
                                findings.append(
                                    AuditFinding(
                                        rule_id="ztna-or-linkerd-policy-weak",
                                        severity="CRITICAL",
                                        standard="NSA PP-26-4956 / NIST SP 800-204A / Plan B Wave B3.3 (Linkerd mTLS)",
                                        location=f"{rel}:{ev_ln}",
                                        summary=f"Linkerd inbound policy `{v_clean}` permits unauthenticated plaintext workload traffic.",
                                        remediation="Enforce `config.linkerd.io/default-inbound-policy: deny` (or `all-authenticated`) (`linkerd_mtls_p384_policy.yaml`).",
                                        matched_token="linkerd-unauthenticated-inbound",
                                    )
                                )
                            if ev_path == ("spec", "requiredauthenticationrefs"):
                                l_authz_req_seen = True
                                if re.fullmatch(r"\[\s*\]", v_low) or v_low in ("null", "~", ""):
                                    l_authz_req_empty_ln = ev_ln
                            if len(ev_path) >= 3 and ev_path[:2] == ("spec", "requiredauthenticationrefs"):
                                l_authz_has_child = True
                                if ev_path[-1] == "kind":
                                    l_authz_kinds.append((v_low, ev_ln))

                        if l_api.startswith("policy.linkerd.io/"):
                            if l_kind == "server":
                                for ev_ln, ev_path, ev_val, _is_i in l_evs:
                                    v_low = ev_val.strip().strip("\"'").strip().lower()
                                    if ev_path == ("spec", "accesspolicy") and v_low in ("all-unauthenticated", "cluster-unauthenticated", "audit"):
                                        findings.append(
                                            AuditFinding(
                                                rule_id="ztna-or-linkerd-policy-weak",
                                                severity="HIGH",
                                                standard="NSA PP-26-4956 / Plan B Wave B3.3 (Linkerd Server)",
                                                location=f"{rel}:{ev_ln}",
                                                summary=f"Linkerd `Server` sets `spec.accessPolicy: {v_low}`, bypassing strict mTLS authentication.",
                                                remediation="Remove unauthenticated `accessPolicy` or set `all-authenticated` + explicit `AuthorizationPolicy` (`linkerd_mtls_p384_policy.yaml`).",
                                                matched_token="linkerd-unauthenticated-inbound",
                                            )
                                        )
                            elif l_kind == "meshtlsauthentication":
                                for ev_ln, ev_path, ev_val, _is_i in l_evs:
                                    if ev_path == ("spec", "identities"):
                                        raw_id = ev_val.strip()
                                        if raw_id.startswith("[") and raw_id.endswith("]"):
                                            id_items = [p.strip().strip("\"'").strip() for p in raw_id[1:-1].split(",")]
                                        else:
                                            id_items = [raw_id.strip("\"'").strip()]
                                        if any(
                                            it == "*"
                                            or it.lower().startswith(("*.serviceaccount.identity.", "*.identity."))
                                            or it.lower() == "*.cluster.local"
                                            or bool(re.fullmatch(r"spiffe://[^/]+/\*", it, re.IGNORECASE))
                                            for it in id_items
                                        ):
                                            findings.append(
                                                AuditFinding(
                                                    rule_id="ztna-or-linkerd-policy-weak",
                                                    severity="HIGH",
                                                    standard="NSA PP-26-4956 / Plan B Wave B3.3 (Linkerd MeshTLSAuthentication)",
                                                    location=f"{rel}:{ev_ln}",
                                                    summary="Linkerd `MeshTLSAuthentication` grants wildcard identity (`*` / cluster-wide suffix wildcard) across the mesh.",
                                                    remediation="Pin explicit SPIFFE service-account identities (`linkerd_mtls_p384_policy.yaml`).",
                                                    matched_token="linkerd-wildcard-meshtls",
                                                )
                                            )
                            elif l_kind == "authorizationpolicy":
                                if (l_authz_req_empty_ln is not None and not l_authz_has_child) or (not l_authz_req_seen and not l_authz_kinds):
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ztna-or-linkerd-policy-weak",
                                            severity="CRITICAL",
                                            standard="NSA PP-26-4956 / Plan B Wave B3.3 (Linkerd AuthorizationPolicy)",
                                            location=f"{rel}:{l_authz_req_empty_ln or l_kind_ln}",
                                            summary="Linkerd `AuthorizationPolicy` has empty, null, or missing `requiredAuthenticationRefs`, allowing unauthenticated access.",
                                            remediation="Require a pinned `MeshTLSAuthentication` reference (`linkerd_mtls_p384_policy.yaml`).",
                                            matched_token="linkerd-empty-authz",
                                        )
                                    )
                                elif l_authz_kinds and all(k == "networkauthentication" for k, _ in l_authz_kinds):
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ztna-or-linkerd-policy-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 / Plan B Wave B3.3 (Linkerd AuthorizationPolicy)",
                                            location=f"{rel}:{l_authz_kinds[0][1]}",
                                            summary="Linkerd `AuthorizationPolicy` relies solely on IP-based `NetworkAuthentication` without `MeshTLSAuthentication`.",
                                            remediation="Require `MeshTLSAuthentication` instead of IP-only `NetworkAuthentication` (`linkerd_mtls_p384_policy.yaml`).",
                                            matched_token="linkerd-network-only-authz",
                                        )
                                    )
                        is_linkerd_cert = (
                            l_api.startswith("cert-manager.io/")
                            and l_kind == "certificate"
                            and (
                                l_meta_ns == "linkerd"
                                or "linkerd" in l_meta_name
                                or "linkerd" in l_common_name
                                or "linkerd" in l_secret_name
                                or any("linkerd" in d for d in l_dns_names)
                            )
                        )
                        if is_linkerd_cert:
                            # Apply real cert-manager defaults: algorithm -> RSA (2048); ECDSA omitted size -> 256!
                            eff_alg = l_pk_alg or "rsa"
                            eff_size = l_pk_size if l_pk_size is not None else (256 if eff_alg == "ecdsa" else 2048)
                            if (eff_alg == "ecdsa" and eff_size < 384) or (eff_alg == "rsa" and eff_size < 3072):
                                findings.append(
                                    AuditFinding(
                                        rule_id="ztna-or-linkerd-policy-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 / Chrome 164 / Plan B Wave B3.3 (Linkerd Identity CA)",
                                        location=f"{rel}:{l_pk_ln}",
                                        summary=f"Linkerd identity certificate uses legacy `{eff_alg.upper()}-{eff_size}` key (explicit or cert-manager default) below P-384 / RSA-3072 interim floor.",
                                        remediation="Upgrade Linkerd trust anchor & identity issuer to `ECDSA` `size: 384` (`linkerd_mtls_p384_policy.yaml`).",
                                        matched_token="linkerd-p256-identity-issuer",
                                    )
                                )

                # Tailscale / Headscale Zero-Trust WireGuard ACL Policy Audits (.json / .hujson)
                if ext_lower in {".json", ".hujson"} and all_lines:
                    ts_raw_text = "\n".join(all_lines)
                    # Strip HuJSON `//` & `/* */` comments preserving exact line numbers + trailing commas cleanly
                    if ext_lower == ".hujson" or "//" in ts_raw_text or "/*" in ts_raw_text:
                        ts_active_lines, _ = _scan_c_style_lines(all_lines, mask_strings=False)
                    else:
                        ts_active_lines = list(all_lines)
                    ts_clean_json = re.sub(r",(\s*[}\]])", r"\1", "\n".join(ts_active_lines))
                    try:
                        ts_obj = json.loads(ts_clean_json)
                    except (ValueError, TypeError):
                        ts_obj = None

                    def _is_tailscale_acl_doc(obj: Any) -> bool:
                        if not isinstance(obj, dict):
                            return False
                        if any(k in obj for k in ("acls", "tagOwners", "nodeAttrs", "autoApprovers", "derpMap", "postures", "defaultSrcPosture")):
                            return True
                        if isinstance(obj.get("ssh"), list) and any(
                            isinstance(r, dict) and "action" in r and "src" in r and "dst" in r for r in obj["ssh"]
                        ):
                            return True
                        if isinstance(obj.get("grants"), list) and any(
                            isinstance(g, dict)
                            and (
                                any(k in g for k in ("ip", "app", "via", "srcPosture"))
                                or any(
                                    isinstance(x, str) and x.lower().startswith(("tag:", "group:", "autogroup:"))
                                    for x in (g.get("src") if isinstance(g.get("src"), list) else [])
                                    + (g.get("dst") if isinstance(g.get("dst"), list) else [])
                                )
                            )
                            for g in obj["grants"]
                        ):
                            return True
                        return False

                    if _is_tailscale_acl_doc(ts_obj):
                        # RT-B33-L2-06: Compute exact 1-based line ranges for every array element via `json.JSONDecoder.raw_decode`!
                        def _extract_json_array_elem_lines(clean_text: str, section_key: str) -> List[Tuple[int, int]]:
                            m_sec = re.search(rf'"{re.escape(section_key)}"\s*:\s*\[', clean_text)
                            if not m_sec:
                                return []
                            dec = json.JSONDecoder()
                            pos = m_sec.end()
                            n_txt = len(clean_text)
                            spans: List[Tuple[int, int]] = []
                            while pos < n_txt:
                                while pos < n_txt and clean_text[pos] in " \t\r\n,":
                                    pos += 1
                                if pos >= n_txt or clean_text[pos] == "]":
                                    break
                                try:
                                    _obj, end_pos = dec.raw_decode(clean_text, pos)
                                except ValueError:
                                    break
                                s_ln = clean_text.count("\n", 0, pos) + 1
                                e_ln = clean_text.count("\n", 0, max(pos, end_pos - 1)) + 1
                                spans.append((s_ln, e_ln))
                                pos = end_pos
                            return spans

                        def _find_ts_line_in_span(needles: Sequence[str], span: Optional[Tuple[int, int]]) -> int:
                            s_ln, e_ln = span if span is not None else (1, len(ts_active_lines))
                            for i_ln in range(max(1, s_ln), min(len(ts_active_lines), e_ln) + 1):
                                low_l = ts_active_lines[i_ln - 1].lower()
                                if any(n.lower() in low_l for n in needles):
                                    return i_ln
                            return max(1, s_ln)

                        ts_seen: set = set()
                        _WC_SRCS = {"*", "autogroup:danger-all", "autogroup:member"}
                        _WC_ACL_DSTS = {"*:*", "*", "0.0.0.0/0:*", "*:0-65535", "*:1-65535"}
                        _WC_GRANT_IPS = {"*", "*:*", "0-65535", "1-65535", "tcp:*", "udp:*"}

                        acl_spans = _extract_json_array_elem_lines(ts_clean_json, "acls")
                        for r_idx, rule in enumerate(ts_obj.get("acls") if isinstance(ts_obj.get("acls"), list) else []):
                            if not isinstance(rule, dict):
                                continue
                            r_span = acl_spans[r_idx] if r_idx < len(acl_spans) else None
                            act = str(rule.get("action", "")).strip().lower()
                            srcs = [str(s).strip().lower() for s in (rule.get("src") if isinstance(rule.get("src"), list) else [])]
                            dsts = [str(d).strip().lower() for d in (rule.get("dst") if isinstance(rule.get("dst"), list) else [])]
                            matched_wc_dsts = [f'"{d}"' for d in dsts if d in _WC_ACL_DSTS]
                            if act == "accept" and any(s in _WC_SRCS for s in srcs) and matched_wc_dsts:
                                ln_hit = _find_ts_line_in_span(matched_wc_dsts, r_span)
                                if ("acl_wc", r_idx, ln_hit) not in ts_seen:
                                    ts_seen.add(("acl_wc", r_idx, ln_hit))
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ztna-or-linkerd-policy-weak",
                                            severity="CRITICAL",
                                            standard="NIST SP 800-207 Zero Trust / Plan B Wave B3.3 (Tailscale/Headscale ACL)",
                                            location=f"{rel}:{ln_hit}",
                                            summary="Tailscale/Headscale ACL grants wildcard/broad source to all destinations/ports (`*:*` / `0.0.0.0/0:*` / `0-65535`).",
                                            remediation="Replace wildcard ACLs with least-privilege tag/port rules (`tailscale_headscale_ztna_acl.json`).",
                                            matched_token="tailscale-wildcard-acl",
                                        )
                                    )
                            elif any(x == "autogroup:danger-all" for x in srcs + dsts):
                                ln_hit = _find_ts_line_in_span(['"autogroup:danger-all"'], r_span)
                                if ("acl_danger", r_idx, ln_hit) not in ts_seen:
                                    ts_seen.add(("acl_danger", r_idx, ln_hit))
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ztna-or-linkerd-policy-weak",
                                            severity="HIGH",
                                            standard="NIST SP 800-207 Zero Trust / Plan B Wave B3.3 (Tailscale/Headscale ACL)",
                                            location=f"{rel}:{ln_hit}",
                                            summary="Tailscale/Headscale ACL references `autogroup:danger-all`.",
                                            remediation="Replace `autogroup:danger-all` with explicit groups/tags (`tailscale_headscale_ztna_acl.json`).",
                                            matched_token="tailscale-danger-all",
                                        )
                                    )

                        grant_spans = _extract_json_array_elem_lines(ts_clean_json, "grants")
                        for g_idx, grant in enumerate(ts_obj.get("grants") if isinstance(ts_obj.get("grants"), list) else []):
                            if not isinstance(grant, dict):
                                continue
                            g_span = grant_spans[g_idx] if g_idx < len(grant_spans) else None
                            srcs = [str(s).strip().lower() for s in (grant.get("src") if isinstance(grant.get("src"), list) else [])]
                            dsts = [str(d).strip().lower() for d in (grant.get("dst") if isinstance(grant.get("dst"), list) else [])]
                            has_ip_key = "ip" in grant and isinstance(grant.get("ip"), list)
                            ips = [str(ip).strip().lower() for ip in (grant.get("ip") if has_ip_key else [])]
                            matched_wc_ips = [f'"{ip}"' for ip in ips if ip in _WC_GRANT_IPS]
                            # RT-B33-05: Only flag unrestricted IP wildcards when `ip` is explicitly present (NEVER app-only capability grants!)
                            if (
                                has_ip_key
                                and any(s in _WC_SRCS for s in srcs)
                                and any(d in ("*", "*:*", "0.0.0.0/0") for d in dsts)
                                and matched_wc_ips
                            ):
                                ln_hit = _find_ts_line_in_span(matched_wc_ips, g_span)
                                if ("grant_wc", g_idx, ln_hit) not in ts_seen:
                                    ts_seen.add(("grant_wc", g_idx, ln_hit))
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ztna-or-linkerd-policy-weak",
                                            severity="CRITICAL",
                                            standard="NIST SP 800-207 Zero Trust / Plan B Wave B3.3 (Tailscale Grants)",
                                            location=f"{rel}:{ln_hit}",
                                            summary="Tailscale `grants` policy allows broad/wildcard source to `*` with unrestricted all-ports `ip` wildcard.",
                                            remediation="Scope `grants` to explicit tags and TCP/UDP ports (`tailscale_headscale_ztna_acl.json`).",
                                            matched_token="tailscale-wildcard-acl",
                                        )
                                    )
                            elif any(x == "autogroup:danger-all" for x in srcs + dsts):
                                ln_hit = _find_ts_line_in_span(['"autogroup:danger-all"'], g_span)
                                if ("grant_danger", g_idx, ln_hit) not in ts_seen:
                                    ts_seen.add(("grant_danger", g_idx, ln_hit))
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ztna-or-linkerd-policy-weak",
                                            severity="HIGH",
                                            standard="NIST SP 800-207 Zero Trust / Plan B Wave B3.3 (Tailscale Grants)",
                                            location=f"{rel}:{ln_hit}",
                                            summary="Tailscale `grants` policy references `autogroup:danger-all`.",
                                            remediation="Replace `autogroup:danger-all` with explicit groups/tags (`tailscale_headscale_ztna_acl.json`).",
                                            matched_token="tailscale-danger-all",
                                        )
                                    )

                        ssh_spans = _extract_json_array_elem_lines(ts_clean_json, "ssh")
                        for s_idx, s_rule in enumerate(ts_obj.get("ssh") if isinstance(ts_obj.get("ssh"), list) else []):
                            if not isinstance(s_rule, dict):
                                continue
                            s_span = ssh_spans[s_idx] if s_idx < len(ssh_spans) else None
                            s_act = str(s_rule.get("action", "")).strip().lower()
                            s_srcs = [str(s).strip().lower() for s in (s_rule.get("src") if isinstance(s_rule.get("src"), list) else [])]
                            s_dsts = [str(d).strip().lower() for d in (s_rule.get("dst") if isinstance(s_rule.get("dst"), list) else [])]
                            s_users = [str(u).strip().lower() for u in (s_rule.get("users") if isinstance(s_rule.get("users"), list) else [])]
                            is_root = "root" in s_users
                            is_broad_ssh = (
                                any(s in ("*", "autogroup:danger-all") for s in s_srcs)
                                or any(d in ("*", "autogroup:danger-all") for d in s_dsts)
                            )
                            if s_act == "accept" and (is_root or is_broad_ssh):
                                ln_hit = _find_ts_line_in_span(['"root"'] if is_root else ['"*"', '"autogroup:danger-all"'], s_span)
                                sev_ssh = "CRITICAL" if is_root else "HIGH"
                                if ("ssh", s_idx, sev_ssh, ln_hit) not in ts_seen:
                                    ts_seen.add(("ssh", s_idx, sev_ssh, ln_hit))
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ztna-or-linkerd-policy-weak",
                                            severity=sev_ssh,
                                            standard="NIST SP 800-207 Zero Trust / Plan B Wave B3.3 (Tailscale SSH)",
                                            location=f"{rel}:{ln_hit}",
                                            summary=(
                                                "Tailscale SSH rule permits passwordless `action: accept` for `root` (or wildcard `*` source/destination) without `check` re-authentication."
                                            ),
                                            remediation="Use `\"action\": \"check\"`, `\"checkPeriod\": \"12h\"`, and `\"users\": [\"autogroup:nonroot\"]` (`tailscale_headscale_ztna_acl.json`).",
                                            matched_token="tailscale-ssh-root-accept",
                                        )
                                    )

                        na_spans = _extract_json_array_elem_lines(ts_clean_json, "nodeAttrs")
                        for n_idx, attr_obj in enumerate(ts_obj.get("nodeAttrs") if isinstance(ts_obj.get("nodeAttrs"), list) else []):
                            if not isinstance(attr_obj, dict):
                                continue
                            n_span = na_spans[n_idx] if n_idx < len(na_spans) else None
                            attr_list = [str(a).strip().lower() for a in (attr_obj.get("attr") if isinstance(attr_obj.get("attr"), list) else [])]
                            dis_flag = (
                                any(a in ("disablekeyexpiry", "disable-key-expiry", "keyexpirydisabled") for a in attr_list)
                                or attr_obj.get("disableKeyExpiry") is True
                            )
                            if dis_flag:
                                ln_hit = _find_ts_line_in_span(["disablekeyexpiry", "disable-key-expiry", "keyexpirydisabled"], n_span)
                                if ("expiry", n_idx, ln_hit) not in ts_seen:
                                    ts_seen.add(("expiry", n_idx, ln_hit))
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ztna-or-linkerd-policy-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 / HNDL Key-Rotation Hygiene / Plan B Wave B3.3 (Tailscale nodeAttrs)",
                                            location=f"{rel}:{ln_hit}",
                                            summary="Tailscale `nodeAttrs` disables WireGuard node key expiry (`disableKeyExpiry`), extending HNDL key exposure indefinitely.",
                                            remediation="Remove `disableKeyExpiry` to enforce periodic WireGuard key rotation and pair regulated segments with Rosenpass PQ PSK (`tailscale_headscale_ztna_acl.json`).",
                                            matched_token="tailscale-disable-key-expiry",
                                        )
                                    )

            # ------------------------------------------------------------------
            # Plan B Wave B4.3: GitHub Actions SLSA/OIDC Hardening, CNCF SPIFFE/SPIRE
            # Server/Agent HCL & HashiCorp Vault PKI P-384 + OIDC/JWT Terraform Auditor
            # ------------------------------------------------------------------
            # 1. GitHub Actions SLSA/OIDC & Cosign Hardening (per-document YAML, H1/H2/H3)
            if path.suffix.lower() in {".yml", ".yaml"} and "gitlab" not in path.name.lower():
                gha_docs_b43: List[List[Tuple[int, str]]] = []
                cur_gd: List[Tuple[int, str]] = []
                for gln, gact in active_lines:
                    if gact.strip() in ("---", "..."):
                        if cur_gd:
                            gha_docs_b43.append(cur_gd)
                            cur_gd = []
                        continue
                    cur_gd.append((gln, gact))
                if cur_gd:
                    gha_docs_b43.append(cur_gd)

                for gdoc_lines in gha_docs_b43:
                    gdoc_joined = "\n".join(a for _, a in gdoc_lines)
                    # H1: Require column-0 top-level `on:` (incl. quoted `"on":`/`'on':`) and `jobs:`, and exclude K8s manifests!
                    is_k8s_doc_b43 = bool(re.search(r"^(?:apiVersion|kind)\s*:", gdoc_joined, re.IGNORECASE | re.MULTILINE))
                    is_gha_wf_b43 = (
                        not is_k8s_doc_b43
                        and bool(re.search(r"^['\"]?on['\"]?\s*:", gdoc_joined, re.IGNORECASE | re.MULTILINE))
                        and bool(re.search(r"^['\"]?jobs['\"]?\s*:", gdoc_joined, re.IGNORECASE | re.MULTILINE))
                    )
                    if not is_gha_wf_b43:
                        continue

                    gha_evs = iter_yaml_key_path_events(gdoc_lines)
                    gha_b43_seen: set = set()
                    has_pr_target = False
                    pr_target_ln = 0
                    for gln, gpath, gval, _g_is_item in gha_evs:
                        gv_raw = gval.strip().strip("\"'").strip()
                        gv_l = gv_raw.lower()
                        if len(gpath) >= 1 and gpath[-1] == "permissions" and gv_l == "write-all":
                            if ("write-all", gln) not in gha_b43_seen:
                                gha_b43_seen.add(("write-all", gln))
                                findings.append(
                                    AuditFinding(
                                        rule_id="ci-oidc-supplychain-policy-weak",
                                        severity="CRITICAL",
                                        standard="SLSA v1.0 / GitHub Actions Least Privilege / Plan B Wave B4.3",
                                        location=f"{rel}:{gln}",
                                        summary="GitHub Actions workflow grants `permissions: write-all`, exposing OIDC `id-token`, packages, and release contents globally.",
                                        remediation="Set top-level `permissions: {}` and grant minimal job-scoped permissions (`github_actions_slsa_pqc_provenance.yml`).",
                                        matched_token="gha-permissions-write-all",
                                    )
                                )
                        g0 = gpath[0].strip("\"'") if gpath else ""
                        g1 = gpath[1].strip("\"'") if len(gpath) >= 2 else ""
                        if (
                            (len(gpath) == 1 and g0 == "on" and ("pull_request_target" in gv_l))
                            or (len(gpath) >= 2 and g0 == "on" and g1 == "pull_request_target")
                        ):
                            has_pr_target = True
                            if not pr_target_ln:
                                pr_target_ln = gln
                    # Also handle bare `on:\n  pull_request_target:` (or quoted `"on":`) with no subkeys
                    if not has_pr_target:
                        in_on_block = False
                        on_indent = -1
                        for gln, gact in gdoc_lines:
                            g_strip = gact.strip()
                            if not g_strip:
                                continue
                            g_ind = len(gact) - len(gact.lstrip(" "))
                            m_on = re.match(r"^['\"]?on['\"]?\s*:(.*)$", gact, re.IGNORECASE)
                            if m_on and g_ind == 0:
                                in_on_block = True
                                on_indent = g_ind
                                if re.search(r"\bpull_request_target\b", m_on.group(1), re.IGNORECASE):
                                    has_pr_target = True
                                    pr_target_ln = gln
                                    break
                                continue
                            if in_on_block:
                                if g_ind <= on_indent and not g_strip.startswith("-"):
                                    in_on_block = False
                                elif re.match(r"^(?:-\s*)?['\"]?pull_request_target['\"]?(?:\s*:|$)", g_strip, re.IGNORECASE):
                                    has_pr_target = True
                                    pr_target_ln = gln
                                    break
                    if has_pr_target:
                        # H2: Catch checkout `ref:` (head.sha/ref, head_ref, refs/pull/<number>/merge|head), `gh pr checkout`, and `git fetch/checkout` of PR head
                        _PR_PWN_RE = re.compile(
                            r"(?:"
                            r"\bref\s*:.*\$\{\{\s*github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)\s*\}\}"
                            r"|\bref\s*:.*refs/pull/\$\{\{[^}]*\bnumber\b[^}]*\}\}/(?:merge|head)\b"
                            r"|\bgh\s+pr\s+checkout\b"
                            r"|\bgit\s+fetch\b[^\n]*\bpull/\$\{\{[^}]*\bnumber\b[^}]*\}\}/(?:head|merge)\b"
                            r"|\bgit\s+checkout\b[^\n]*\$\{\{\s*github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)\s*\}\}"
                            r")",
                            re.IGNORECASE,
                        )
                        for gln, gact in gdoc_lines:
                            if _PR_PWN_RE.search(gact):
                                if ("pr_target_head", gln) not in gha_b43_seen:
                                    gha_b43_seen.add(("pr_target_head", gln))
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ci-oidc-supplychain-policy-weak",
                                            severity="CRITICAL",
                                            standard="SLSA v1.0 / GitHub Actions Pwn-Request Prevention / Plan B Wave B4.3",
                                            location=f"{rel}:{gln}",
                                            summary="GitHub Actions `pull_request_target` workflow checks out untrusted PR head code with privileged base-branch OIDC/signing secrets.",
                                            remediation="Use `pull_request` for untrusted builds or isolate release signing strictly to tagged `push` events (`github_actions_slsa_pqc_provenance.yml`).",
                                            matched_token="gha-pull-request-target-pwn-request",
                                        )
                                    )

                    # H3: Join BOTH backslash-continued shell lines AND YAML folded `run: >` / `>-` / `>+` block scalars
                    gha_joined_b43: List[Tuple[int, str]] = []
                    _g_buf = ""
                    _g_start = 0
                    in_folded_run = False
                    folded_run_indent = -1
                    for gln, gact in gdoc_lines:
                        gs = gact.rstrip()
                        g_ind = len(gact) - len(gact.lstrip(" "))
                        if in_folded_run:
                            if gs.strip() == "":
                                continue
                            if g_ind > folded_run_indent:
                                if _g_buf:
                                    _g_buf += " " + gs.lstrip()
                                else:
                                    _g_start = gln
                                    _g_buf = gs.lstrip()
                                continue
                            else:
                                if _g_buf:
                                    gha_joined_b43.append((_g_start, _g_buf))
                                    _g_buf = ""
                                in_folded_run = False
                                folded_run_indent = -1
                        if re.match(r"^\s*(?:-\s+)?run\s*:\s*>(?:[+-][1-9]|[1-9][+-]|[+-]|[1-9])?\s*$", gs, re.IGNORECASE):
                            if _g_buf:
                                gha_joined_b43.append((_g_start, _g_buf))
                                _g_buf = ""
                            in_folded_run = True
                            folded_run_indent = g_ind
                            continue
                        if _g_buf:
                            _g_buf += " " + gs.lstrip()
                        else:
                            _g_start = gln
                            _g_buf = gs
                        if _g_buf.endswith("\\"):
                            _g_buf = _g_buf[:-1].rstrip()
                        else:
                            gha_joined_b43.append((_g_start, _g_buf))
                            _g_buf = ""
                    if _g_buf:
                        gha_joined_b43.append((_g_start, _g_buf))

                    _COSIGN_UNSAFE_B43_RE = re.compile(
                        r"(?:"
                        r"--tlog-upload(?:=|\s+)['\"]?(?:false|0)['\"]?(?:\s|[;&|)]|$)"
                        r"|--insecure-ignore-(?:tlog|sct)(?!\s*=\s*['\"]?(?:false|0)['\"]?\b)(?:=\s*['\"]?(?:true|1)['\"]?)?(?:\s|[;&|)]|$)"
                        r"|--certificate-(?:identity|oidc-issuer)-regexp(?:=|\s+)['\"]?(?:\^?\.\*\$?|\^?\.\+\$?)['\"]?(?:\s|[;&|)]|$)"
                        r")",
                        re.IGNORECASE,
                    )
                    for cln, cmd_line in gha_joined_b43:
                        if re.search(r"\bcosign\b", cmd_line, re.IGNORECASE) and _COSIGN_UNSAFE_B43_RE.search(cmd_line):
                            if ("cosign_unsafe", cln) not in gha_b43_seen:
                                gha_b43_seen.add(("cosign_unsafe", cln))
                                findings.append(
                                    AuditFinding(
                                        rule_id="ci-oidc-supplychain-policy-weak",
                                        severity="CRITICAL",
                                        standard="SLSA v1.0 / Sigstore Cosign Verification / Plan B Wave B4.3",
                                        location=f"{rel}:{cln}",
                                        summary="GitHub Actions `cosign` invocation disables Rekor/SCT verification (`--tlog-upload=false`/`--insecure-ignore-tlog`/`--insecure-ignore-sct`) or accepts wildcard OIDC identity regexp.",
                                        remediation="Keep Rekor transparency log & SCT verification enabled and pin exact OIDC issuer/identity regexes (`github_actions_slsa_pqc_provenance.yml`).",
                                        matched_token="gha-cosign-unsafe-tlog-or-wildcard",
                                    )
                                )

                    # Catch unpinned high-privilege cloud-OIDC / attestation / publish actions even outside `is_gha_signing_ctx`
                    if not is_gha_signing_ctx:
                        _OIDC_SENSITIVE_ACTION_RE = re.compile(
                            r"\buses\s*:\s*['\"]?((?:actions/attest-build-provenance|slsa-framework/[A-Za-z0-9_.-]+|hashicorp/vault-action|aws-actions/configure-aws-credentials|google-github-actions/auth|azure/login|pypa/gh-action-pypi-publish)(?:/[A-Za-z0-9_.-]+)*)@([^\s'\"#]+)['\"]?",
                            re.IGNORECASE,
                        )
                        _SHA40_B43_RE = re.compile(r"^[0-9a-fA-F]{40}$")
                        for gln, gact in gdoc_lines:
                            m_oa = _OIDC_SENSITIVE_ACTION_RE.search(gact)
                            if m_oa and not _SHA40_B43_RE.match(m_oa.group(2)):
                                findings.append(
                                    AuditFinding(
                                        rule_id="ci-oidc-supplychain-policy-weak",
                                        severity="HIGH",
                                        standard="SLSA v1.0 / Cloud-OIDC Action Pinning / Plan B Wave B4.3",
                                        location=f"{rel}:{gln}",
                                        summary=f"High-privilege cloud-OIDC / provenance GitHub Action `{m_oa.group(1)}@{m_oa.group(2)}` is not pinned to an immutable 40-char commit SHA.",
                                        remediation="Pin all OIDC auth, SLSA provenance, and artifact-publishing actions to full 40-character commit SHAs (`github_actions_slsa_pqc_provenance.yml`).",
                                        matched_token="gha-unpinned-cloud-oidc-action",
                                    )
                                )

            # 2. CNCF SPIFFE/SPIRE Server & Agent HCL Auditor (.conf, .hcl)
            if path.suffix.lower() in {".conf", ".hcl"}:
                spire_hcl_parsed = strip_hcl_comments_and_heredocs(all_lines)
                spire_active_text = "\n".join(c for _, c, sk in spire_hcl_parsed if not sk and c)
                is_spire_ctx = (
                    (
                        bool(re.search(r"\b(?:server|agent)\s*\{", spire_active_text, re.IGNORECASE))
                        and bool(
                            re.search(
                                r"\b(?:trust_domain|ca_key_type|default_x509_svid_ttl|default_jwt_svid_ttl|default_svid_ttl|NodeAttestor|WorkloadAttestor)\b",
                                spire_active_text,
                            )
                        )
                    )
                    or (
                        bool(re.search(r"\bagent\s*\{", spire_active_text, re.IGNORECASE))
                        and bool(re.search(r"\binsecure_bootstrap\s*=", spire_active_text, re.IGNORECASE))
                    )
                )
                if is_spire_ctx:
                    def _parse_go_duration_secs(raw_dur: str) -> Optional[float]:
                        # M1: Support leading `+`, full Go units `ns/us/µs/ms/s/m/h` + `d`/`w`, and integer seconds
                        s = raw_dur.strip().strip("\"'").strip().lower()
                        if s.startswith("+"):
                            s = s[1:].strip()
                        if not s:
                            return None
                        if re.fullmatch(r"\d+", s):
                            return float(int(s))
                        pos = 0
                        total = 0.0
                        mult = {
                            "ns": 1e-9,
                            "us": 1e-6,
                            "µs": 1e-6,
                            "μs": 1e-6,
                            "ms": 1e-3,
                            "s": 1.0,
                            "m": 60.0,
                            "h": 3600.0,
                            "d": 86400.0,
                            "w": 604800.0,
                        }
                        for dm in re.finditer(r"(\d+(?:\.\d+)?)(ns|us|µs|μs|ms|[wdhms])", s):
                            if dm.start() != pos:
                                return None
                            total += float(dm.group(1)) * mult[dm.group(2)]
                            pos = dm.end()
                        return total if pos == len(s) and pos > 0 else None

                    for sln, scode, sskip in spire_hcl_parsed:
                        if sskip or not scode:
                            continue
                        m_sk = re.search(r'\bca_key_type\s*=\s*"([^"]+)"', scode, re.IGNORECASE)
                        if m_sk and m_sk.group(1).strip().lower() in ("rsa-2048", "ec-p256"):
                            findings.append(
                                AuditFinding(
                                    rule_id="workload-identity-pki-weak",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 3 / Chrome 164 / Plan B Wave B4.3 (SPIRE)",
                                    location=f"{rel}:{sln}",
                                    summary=f"SPIRE Server configures weak CA key type `ca_key_type = \"{m_sk.group(1)}\"` (below P-384 / RSA-3072 interim floor).",
                                    remediation='Upgrade SPIRE Server to `ca_key_type = "ec-p384"` (`spiffe_spire_server_p384.conf`).',
                                    matched_token="spire-weak-ca-key-type",
                                )
                            )
                        if re.search(r"\binsecure_bootstrap\s*=\s*true\b", scode, re.IGNORECASE):
                            findings.append(
                                AuditFinding(
                                    rule_id="workload-identity-pki-weak",
                                    severity="CRITICAL",
                                    standard="NIST SP 800-207 Zero Trust / Plan B Wave B4.3 (SPIRE Agent)",
                                    location=f"{rel}:{sln}",
                                    summary="SPIRE Agent enables `insecure_bootstrap = true`, disabling trust-bundle verification during node attestation.",
                                    remediation="Set `insecure_bootstrap = false` and distribute the pinned SPIRE trust bundle out-of-band (`spiffe_spire_server_p384.conf`).",
                                    matched_token="spire-insecure-bootstrap",
                                )
                            )
                        for ttl_key, max_secs, label_lim in (
                            ("default_x509_svid_ttl", 72 * 3600, "72h"),
                            ("default_svid_ttl", 72 * 3600, "72h"),
                            ("default_jwt_svid_ttl", 3600, "1h"),
                            ("ca_ttl", 168 * 3600, "168h (7d)"),
                        ):
                            m_ttl = re.search(rf'\b{ttl_key}\s*=\s*(?:"([^"]+)"|(\+?\d+))', scode, re.IGNORECASE)
                            if m_ttl:
                                raw_v = m_ttl.group(1) if m_ttl.group(1) is not None else m_ttl.group(2)
                                secs = _parse_go_duration_secs(raw_v)
                                if secs is not None and secs > max_secs:
                                    findings.append(
                                        AuditFinding(
                                            rule_id="workload-identity-pki-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 / Short-Lived Workload Identity / Plan B Wave B4.3 (SPIRE)",
                                            location=f"{rel}:{sln}",
                                            summary=f"SPIRE configures excessive `{ttl_key} = {raw_v}` (exceeds short-lived {label_lim} ceiling).",
                                            remediation="Enforce short-lived SPIRE rotation (`ca_ttl = \"24h\"`, `default_x509_svid_ttl = \"1h\"`, `default_jwt_svid_ttl = \"5m\"`; `spiffe_spire_server_p384.conf`).",
                                            matched_token="spire-excessive-svid-ttl",
                                        )
                                    )

            # 3. HashiCorp Vault PKI P-384 & OIDC/JWT Terraform Auditor (.tf, .hcl — per-resource scoped, C2 + M2)
            if path.suffix.lower() in {".tf", ".hcl"}:
                vault_hcl_parsed = strip_hcl_comments_and_heredocs(all_lines)
                vault_active_text = "\n".join(c for _, c, sk in vault_hcl_parsed if not sk and c)
                _VAULT_PKI_AUD_TYPES = {
                    "vault_pki_secret_backend_root_cert",
                    "vault_pki_secret_backend_intermediate_cert_request",
                    "vault_pki_secret_backend_root_sign_intermediate",
                    "vault_pki_secret_backend_role",
                }
                _VAULT_ALL_AUD_TYPES = _VAULT_PKI_AUD_TYPES | {"vault_jwt_auth_backend", "vault_jwt_auth_backend_role"}
                if any(rt in vault_active_text for rt in _VAULT_ALL_AUD_TYPES):
                    cur_vr_type = ""
                    cur_vr_name = ""
                    cur_vr_start = 0
                    cur_vr_depth = 0
                    cur_vr_seen_open = False
                    vr_attrs: Dict[str, Tuple[int, str]] = {}
                    vr_body_lines: List[Tuple[int, str]] = []

                    def _collect_hcl_list_items(body_lines: List[Tuple[int, str]], attr_name: str) -> List[Tuple[int, str]]:
                        """Extract `(lineno, string_value)` items from single-line or multiline `attr = [ ... ]`."""
                        items: List[Tuple[int, str]] = []
                        in_list = False
                        bracket_d = 0
                        pat = re.compile(rf"\b{attr_name}\s*=\s*(\[.*)$", re.IGNORECASE)
                        for bln, bcode in body_lines:
                            seg = ""
                            if not in_list:
                                ml = pat.search(bcode)
                                if not ml:
                                    continue
                                seg = ml.group(1)
                                in_list = True
                                bracket_d = 0
                            else:
                                seg = bcode
                            # Walk segment honoring double quotes to stop cleanly at matching `]`
                            in_q = False
                            esc = False
                            buf_start = -1
                            for idx_c, ch in enumerate(seg):
                                if esc:
                                    esc = False
                                    continue
                                if ch == "\\" and in_q:
                                    esc = True
                                    continue
                                if ch == '"':
                                    if not in_q:
                                        in_q = True
                                        buf_start = idx_c + 1
                                    else:
                                        in_q = False
                                        if bracket_d >= 1 and buf_start >= 0:
                                            items.append((bln, seg[buf_start:idx_c]))
                                        buf_start = -1
                                elif not in_q:
                                    if ch == "[":
                                        bracket_d += 1
                                    elif ch == "]":
                                        bracket_d -= 1
                                        if bracket_d <= 0:
                                            in_list = False
                                            break
                        return items

                    def _collect_hcl_map_entries(body_lines: List[Tuple[int, str]], attr_name: str) -> List[Tuple[int, str, str]]:
                        """Extract `(lineno, key, val)` entries strictly inside `attr = { ... }` (single-line or multiline)."""
                        entries: List[Tuple[int, str, str]] = []
                        in_map = False
                        brace_d = 0
                        pat = re.compile(rf"\b{attr_name}\s*=\s*(\{{.*)$", re.IGNORECASE)
                        for bln, bcode in body_lines:
                            if not in_map:
                                mm = pat.search(bcode)
                                if not mm:
                                    continue
                                seg = mm.group(1)
                                in_map = True
                                brace_d = 0
                            else:
                                seg = bcode
                            # Trim segment at matching closing `}` of the map so trailing attributes are NEVER included!
                            in_q = False
                            esc = False
                            end_pos = len(seg)
                            for idx_c, ch in enumerate(seg):
                                if esc:
                                    esc = False
                                    continue
                                if ch == "\\" and in_q:
                                    esc = True
                                    continue
                                if ch == '"':
                                    in_q = not in_q
                                elif not in_q:
                                    if ch == "{":
                                        brace_d += 1
                                    elif ch == "}":
                                        brace_d -= 1
                                        if brace_d <= 0:
                                            end_pos = idx_c
                                            in_map = False
                                            break
                            map_chunk = seg[:end_pos]
                            # Strip leading `{` when opening on same line
                            if map_chunk.lstrip().startswith("{"):
                                map_chunk = map_chunk.lstrip()[1:]
                            for mkv in re.finditer(
                                r'(?:"([^"]+)"|\'([^\']+)\'|([A-Za-z0-9_.-]+))\s*[:=]\s*(?:"([^"]*)"|\[([^\]]*)\]|([A-Za-z0-9_.*-]+))',
                                map_chunk,
                            ):
                                k_clean = (mkv.group(1) or mkv.group(2) or mkv.group(3) or "").strip()
                                if mkv.group(4) is not None:
                                    entries.append((bln, k_clean, mkv.group(4).strip()))
                                elif mkv.group(5) is not None:
                                    for lv in re.findall(r'"([^"]*)"', mkv.group(5)):
                                        entries.append((bln, k_clean, lv.strip()))
                                elif mkv.group(6) is not None:
                                    entries.append((bln, k_clean, mkv.group(6).strip()))
                        return entries

                    def _flush_vault_res() -> None:
                        nonlocal cur_vr_type, cur_vr_name, cur_vr_start, cur_vr_depth, cur_vr_seen_open, vr_attrs, vr_body_lines
                        if cur_vr_type in _VAULT_PKI_AUD_TYPES:
                            kt_info = vr_attrs.get("key_type")
                            kb_info = vr_attrs.get("key_bits")
                            sb_info = vr_attrs.get("signature_bits")
                            kt_val = kt_info[1].lower() if kt_info else ""
                            kb_int: Optional[int] = int(kb_info[1]) if (kb_info and kb_info[1].isdigit()) else None
                            sb_int: Optional[int] = int(sb_info[1]) if (sb_info and sb_info[1].isdigit()) else None
                            if cur_vr_type != "vault_pki_secret_backend_root_sign_intermediate":
                                if kt_val == "any":
                                    findings.append(
                                        AuditFinding(
                                            rule_id="workload-identity-pki-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 Action 3 / Chrome 164 / Plan B Wave B4.3 (Vault PKI)",
                                            location=f"{rel}:{kt_info[0]}",
                                            summary=f"HashiCorp Vault `{cur_vr_type}.{cur_vr_name}` permits `key_type = \"any\"`, allowing legacy P-256 or RSA-2048 keys.",
                                            remediation='Pin `key_type = "ec"`, `key_bits = 384`, and `signature_bits = 384` (`hashicorp_vault_pki_p384_oidc.tf`).',
                                            matched_token="vault-pki-weak-key",
                                        )
                                    )
                                elif kt_val == "rsa" and (kb_int is None or kb_int <= 2048):
                                    hit_ln = kb_info[0] if kb_info else kt_info[0]
                                    bits_lbl = str(kb_int) if kb_int is not None else "2048 (default)"
                                    findings.append(
                                        AuditFinding(
                                            rule_id="workload-identity-pki-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 Action 3 / Chrome 164 / Plan B Wave B4.3 (Vault PKI)",
                                            location=f"{rel}:{hit_ln}",
                                            summary=f"HashiCorp Vault `{cur_vr_type}.{cur_vr_name}` configures weak RSA-{bits_lbl} PKI key.",
                                            remediation='Upgrade Vault PKI to `key_type = "ec"`, `key_bits = 384`, and `signature_bits = 384` (`hashicorp_vault_pki_p384_oidc.tf`).',
                                            matched_token="vault-pki-weak-key",
                                        )
                                    )
                                elif kt_val == "ec" and (kb_int is None or kb_int <= 256):
                                    hit_ln = kb_info[0] if kb_info else kt_info[0]
                                    bits_lbl = str(kb_int) if kb_int is not None else "256 (default)"
                                    findings.append(
                                        AuditFinding(
                                            rule_id="workload-identity-pki-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 Action 3 / Chrome 164 / Plan B Wave B4.3 (Vault PKI)",
                                            location=f"{rel}:{hit_ln}",
                                            summary=f"HashiCorp Vault `{cur_vr_type}.{cur_vr_name}` configures deprecated EC P-{bits_lbl} PKI key.",
                                            remediation='Upgrade Vault PKI to `key_type = "ec"`, `key_bits = 384`, and `signature_bits = 384` (`hashicorp_vault_pki_p384_oidc.tf`).',
                                            matched_token="vault-pki-weak-key",
                                        )
                                    )
                                elif kt_val == "" and (kb_int is None or kb_int <= 2048):
                                    hit_ln = kb_info[0] if kb_info else cur_vr_start
                                    bits_lbl = str(kb_int) if kb_int is not None else "rsa-2048 (Vault default)"
                                    findings.append(
                                        AuditFinding(
                                            rule_id="workload-identity-pki-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 Action 3 / Chrome 164 / Plan B Wave B4.3 (Vault PKI)",
                                            location=f"{rel}:{hit_ln}",
                                            summary=f"HashiCorp Vault `{cur_vr_type}.{cur_vr_name}` omits P-384 key settings (defaults to `{bits_lbl}`).",
                                            remediation='Explicitly set `key_type = "ec"`, `key_bits = 384`, and `signature_bits = 384` (`hashicorp_vault_pki_p384_oidc.tf`).',
                                            matched_token="vault-pki-weak-key",
                                        )
                                    )
                            if sb_int is not None and sb_int <= 256:
                                findings.append(
                                    AuditFinding(
                                        rule_id="workload-identity-pki-weak",
                                        severity="HIGH",
                                        standard="CNSA 2.0 / NSA PP-26-4956 / Plan B Wave B4.3 (Vault PKI)",
                                        location=f"{rel}:{sb_info[0]}",
                                        summary=f"HashiCorp Vault `{cur_vr_type}.{cur_vr_name}` sets `signature_bits = {sb_int}` (SHA-256 instead of SHA-384).",
                                        remediation="Set `signature_bits = 384` for CNSA 2.0 / P-384 signing (`hashicorp_vault_pki_p384_oidc.tf`).",
                                        matched_token="vault-pki-weak-key",
                                    )
                                )
                            if cur_vr_type == "vault_pki_secret_backend_role":
                                any_info = vr_attrs.get("allow_any_name")
                                if any_info and any_info[1].lower() == "true":
                                    findings.append(
                                        AuditFinding(
                                            rule_id="workload-identity-pki-weak",
                                            severity="CRITICAL",
                                            standard="Zero Trust PKI Least Privilege / Plan B Wave B4.3 (Vault PKI Role)",
                                            location=f"{rel}:{any_info[0]}",
                                            summary=f"HashiCorp Vault PKI role `{cur_vr_name}` enables `allow_any_name = true`, allowing arbitrary SAN/domain certificate issuance.",
                                            remediation="Set `allow_any_name = false` and restrict `allowed_domains` (`hashicorp_vault_pki_p384_oidc.tf`).",
                                            matched_token="vault-pki-overpermissive-role",
                                        )
                                    )
                                wc_info = vr_attrs.get("allow_wildcard_certificates")
                                if wc_info and wc_info[1].lower() == "true":
                                    findings.append(
                                        AuditFinding(
                                            rule_id="workload-identity-pki-weak",
                                            severity="HIGH",
                                            standard="Zero Trust PKI Least Privilege / Plan B Wave B4.3 (Vault PKI Role)",
                                            location=f"{rel}:{wc_info[0]}",
                                            summary=f"HashiCorp Vault PKI role `{cur_vr_name}` enables `allow_wildcard_certificates = true`.",
                                            remediation="Set `allow_wildcard_certificates = false` and issue scoped workload SANs (`hashicorp_vault_pki_p384_oidc.tf`).",
                                            matched_token="vault-pki-overpermissive-role",
                                        )
                                    )
                                gd_info = vr_attrs.get("allow_glob_domains")
                                if gd_info and gd_info[1].lower() == "true":
                                    findings.append(
                                        AuditFinding(
                                            rule_id="workload-identity-pki-weak",
                                            severity="HIGH",
                                            standard="Zero Trust PKI Least Privilege / Plan B Wave B4.3 (Vault PKI Role)",
                                            location=f"{rel}:{gd_info[0]}",
                                            summary=f"HashiCorp Vault PKI role `{cur_vr_name}` enables `allow_glob_domains = true`, permitting broad glob-pattern SAN issuance.",
                                            remediation="Set `allow_glob_domains = false` and restrict explicit `allowed_domains` (`hashicorp_vault_pki_p384_oidc.tf`).",
                                            matched_token="vault-pki-overpermissive-role",
                                        )
                                    )
                        elif cur_vr_type == "vault_jwt_auth_backend":
                            alg_items = _collect_hcl_list_items(vr_body_lines, "jwt_supported_algs")
                            for a_ln, a_val in alg_items:
                                if a_val.strip().lower() in ("none", "rs256", "es256", "hs256", "ps256"):
                                    findings.append(
                                        AuditFinding(
                                            rule_id="workload-identity-pki-weak",
                                            severity="CRITICAL" if a_val.strip().lower() == "none" else "HIGH",
                                            standard="RFC 8725 / NSA PP-26-4956 / Plan B Wave B4.3 (Vault JWT Auth)",
                                            location=f"{rel}:{a_ln}",
                                            summary=f"HashiCorp Vault `vault_jwt_auth_backend.{cur_vr_name}` permits weak JWS algorithm `{a_val}` in `jwt_supported_algs`.",
                                            remediation='Restrict `jwt_supported_algs = ["ES384", "PS384"]` (`hashicorp_vault_pki_p384_oidc.tf`).',
                                            matched_token="vault-jwt-weak-alg",
                                        )
                                    )
                        elif cur_vr_type == "vault_jwt_auth_backend_role":
                            aud_items = _collect_hcl_list_items(vr_body_lines, "bound_audiences")
                            claim_entries = _collect_hcl_map_entries(vr_body_lines, "bound_claims")
                            sub_info = vr_attrs.get("bound_subject")
                            sub_val = sub_info[1].strip() if sub_info else ""
                            wildcard_ln = 0
                            if sub_info and sub_val in ("*", ".*"):
                                wildcard_ln = sub_info[0]
                            if not wildcard_ln:
                                for a_ln, a_val in aud_items:
                                    if a_val.strip() in ("*", ".*"):
                                        wildcard_ln = a_ln
                                        break
                            if not wildcard_ln:
                                for c_ln, _ck, c_val in claim_entries:
                                    if c_val.strip() in ("*", ".*"):
                                        wildcard_ln = c_ln
                                        break
                            has_bound_aud = any(v.strip() for _, v in aud_items)
                            has_bound_claims = any(v.strip() for _, _, v in claim_entries)
                            has_bound_sub = bool(sub_val and sub_val not in ("*", ".*"))
                            if wildcard_ln:
                                findings.append(
                                    AuditFinding(
                                        rule_id="workload-identity-pki-weak",
                                        severity="CRITICAL",
                                        standard="RFC 8725 / OIDC Workload Federation / Plan B Wave B4.3 (Vault JWT Role)",
                                        location=f"{rel}:{wildcard_ln}",
                                        summary=f"HashiCorp Vault `vault_jwt_auth_backend_role.{cur_vr_name}` uses a wildcard `*` / `.*` in OIDC bound claims/subject/audience.",
                                        remediation="Pin exact `bound_audiences` and org/repo-scoped `bound_claims` (`hashicorp_vault_pki_p384_oidc.tf`).",
                                        matched_token="vault-jwt-oidc-unbounded-role",
                                    )
                                )
                            elif not (has_bound_aud or has_bound_sub or has_bound_claims):
                                findings.append(
                                    AuditFinding(
                                        rule_id="workload-identity-pki-weak",
                                        severity="CRITICAL",
                                        standard="RFC 8725 / OIDC Workload Federation / Plan B Wave B4.3 (Vault JWT Role)",
                                        location=f"{rel}:{cur_vr_start}",
                                        summary=f"HashiCorp Vault `vault_jwt_auth_backend_role.{cur_vr_name}` defines no `bound_audiences`, `bound_claims`, or `bound_subject`, permitting any token from the OIDC issuer.",
                                        remediation="Configure explicit `bound_audiences` and `bound_claims` (`hashicorp_vault_pki_p384_oidc.tf`).",
                                        matched_token="vault-jwt-oidc-unbounded-role",
                                    )
                                )
                        cur_vr_type = ""
                        cur_vr_name = ""
                        cur_vr_start = 0
                        cur_vr_depth = 0
                        cur_vr_seen_open = False
                        vr_attrs = {}
                        vr_body_lines = []

                    def _capture_vault_attrs(vln: int, vcode: str, at_top: bool) -> None:
                        if not at_top:
                            return
                        for ak in ("key_type", "bound_subject"):
                            ma = re.search(rf'\b{ak}\s*=\s*"([^"]*)"', vcode, re.IGNORECASE)
                            if ma:
                                vr_attrs[ak] = (vln, ma.group(1).strip())
                        for ak in ("key_bits", "signature_bits"):
                            ma = re.search(rf"\b{ak}\s*=\s*(\d+)\b", vcode, re.IGNORECASE)
                            if ma:
                                vr_attrs[ak] = (vln, ma.group(1).strip())
                        for ak in ("allow_any_name", "allow_wildcard_certificates", "allow_glob_domains"):
                            ma = re.search(rf"\b{ak}\s*=\s*(true|false)\b", vcode, re.IGNORECASE)
                            if ma:
                                vr_attrs[ak] = (vln, ma.group(1).strip().lower())

                    for vln, vcode, vskip in vault_hcl_parsed:
                        if vskip or not vcode:
                            continue
                        if not cur_vr_type:
                            m_vr = re.search(
                                r'\bresource\s+"(vault_pki_secret_backend_(?:root_cert|intermediate_cert_request|root_sign_intermediate|role)|vault_jwt_auth_backend(?:_role)?)"\s+"([^"]+)"',
                                vcode,
                            )
                            if m_vr:
                                cur_vr_type = m_vr.group(1)
                                cur_vr_name = m_vr.group(2)
                                cur_vr_start = vln
                                cur_vr_depth = hcl_brace_delta(vcode)
                                cur_vr_seen_open = hcl_has_unquoted_open_brace(vcode)
                                vr_body_lines.append((vln, vcode))
                                _capture_vault_attrs(vln, vcode, True)
                                if cur_vr_seen_open and cur_vr_depth <= 0:
                                    _flush_vault_res()
                        else:
                            vr_body_lines.append((vln, vcode))
                            _capture_vault_attrs(vln, vcode, cur_vr_depth == 1)
                            if hcl_has_unquoted_open_brace(vcode):
                                cur_vr_seen_open = True
                            cur_vr_depth += hcl_brace_delta(vcode)
                            if cur_vr_seen_open and cur_vr_depth <= 0:
                                _flush_vault_res()
                    if cur_vr_type:
                        _flush_vault_res()

            # ------------------------------------------------------------------
            # Plan B Wave B5.3: Institutional Custody Policy Auditor (RT-B53-04, 05, 07)
            # (PSBT v2 Signing, FIPS 140-3 HSM Hedged ECDSA, Safe Timelock JSON, MPC CGGMP21/DKLs23)
            # ------------------------------------------------------------------
            if path.suffix.lower() in {".yml", ".yaml", ".json"}:
                _CUSTODY_B53_MARKERS = re.compile(
                    r"\b(?:BitcoinPsbtSigningPolicy|HsmCustodySignerPolicy|MpcThresholdCustodyPolicy|eth_safe_timelock_guard_policy|psbt_version_min|allowed_sighash_types|ecdsa_nonce_mode|post_sign_self_verify_required|require_paillier_blum_and_no_small_factors_zkp|forbid_eip7702_delegated_owners|allow_blind_eth_sign|timelock_delay_seconds|require_full_utxo_verification|require_zero_private_key_export)\b"
                )
                if _CUSTODY_B53_MARKERS.search(full_active):
                    b53_seen: set = set()
                    _MPC_SAFE_PROTOCOLS = frozenset({"CGGMP21", "DKLS23", "FROST", "CGGMP21_SECP256K1", "DKLS23_SECP256K1"})

                    def _emit_b53(ln_i: int, sev: str, std: str, summary: str, rem: str, tok: str) -> None:
                        k_b = (tok, ln_i)
                        if k_b in b53_seen:
                            return
                        b53_seen.add(k_b)
                        findings.append(
                            AuditFinding(
                                rule_id="custody-psbt-hsm-mpc-weak",
                                severity=sev,
                                standard=std,
                                location=f"{rel}:{ln_i}",
                                summary=summary,
                                remediation=rem,
                                matched_token=tok,
                            )
                        )

                    def _parse_b53_duration_or_num(raw_v: Any, allow_duration: bool = False) -> Tuple[Optional[float], bool]:
                        """Parse finite number (or duration like '10m' when enabled). Returns `(val, is_invalid_or_null)`."""
                        if raw_v is None or isinstance(raw_v, bool):
                            return None, True
                        if isinstance(raw_v, (int, float)):
                            fv = float(raw_v)
                            return (fv, False) if math.isfinite(fv) else (None, True)
                        s = str(raw_v).strip().strip("\"'").strip().lower()
                        if not s or s in ("null", "none", "~", "nan", ".nan", "inf", ".inf", "+.inf", "-.inf", "-inf", "+inf"):
                            return None, True
                        try:
                            fv = float(s)
                            return (fv, False) if math.isfinite(fv) else (None, True)
                        except ValueError:
                            pass
                        if allow_duration:
                            m_d = re.fullmatch(r"\+?(\d+(?:\.\d+)?)\s*(s|m|h|d|w)", s)
                            if m_d:
                                mult = {"s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0, "w": 604800.0}[m_d.group(2)]
                                fv = float(m_d.group(1)) * mult
                                return (fv, False) if math.isfinite(fv) else (None, True)
                        return None, True

                    def _parse_b53_bool(raw_v: Any) -> Optional[bool]:
                        if isinstance(raw_v, bool):
                            return raw_v
                        if isinstance(raw_v, int) and raw_v in (0, 1):
                            return bool(raw_v)
                        if isinstance(raw_v, str):
                            sl = raw_v.strip().strip("\"'").strip().lower()
                            if sl in ("true", "yes", "on", "1"):
                                return True
                            if sl in ("false", "no", "off", "0"):
                                return False
                        return None

                    def _eval_b53_kv(key_low: str, raw_val: Any, ln_i: int) -> None:
                        val_bool = _parse_b53_bool(raw_val)
                        val_str_list: Optional[List[str]] = None
                        val_str = ""
                        is_null = raw_val is None
                        if isinstance(raw_val, list):
                            val_str_list = [str(x).strip().strip("\"'").strip() for x in raw_val if str(x).strip().strip("\"'").strip()]
                        elif isinstance(raw_val, str):
                            s_clean = raw_val.strip().strip("\"'").strip()
                            s_low = s_clean.lower()
                            val_str = s_clean
                            if s_low in ("", "null", "none", "~"):
                                is_null = True
                                val_str_list = []
                            elif s_clean.startswith("[") and s_clean.endswith("]"):
                                inner = s_clean[1:-1]
                                val_str_list = [
                                    x.strip().strip("\"'").strip()
                                    for x in inner.split(",")
                                    if x.strip().strip("\"'").strip()
                                ]
                            else:
                                val_str_list = [s_clean]
                        elif raw_val is None:
                            val_str_list = []

                        # 1. PSBT Signing Policy checks (RT-B53-12: strict fail-closed on non-list/non-bool type confusion!)
                        if key_low == "allowed_sighash_types":
                            if val_str_list is None or len(val_str_list) == 0:
                                _emit_b53(
                                    ln_i,
                                    "CRITICAL",
                                    "BIP-174 / BIP-370 PSBT Signing / Plan B Wave B5.3",
                                    f"Bitcoin PSBT signing policy defines an empty or non-list `allowed_sighash_types` ({raw_val!r}).",
                                    "Restrict `allowed_sighash_types` strictly to `[\"SIGHASH_ALL\"]` (`btc_psbt_airgap_signing_policy.yaml`).",
                                    "psbt-non-all-sighash",
                                )
                            else:
                                for sh_item in val_str_list:
                                    sh_up = sh_item.upper()
                                    if sh_up != "SIGHASH_ALL":
                                        _emit_b53(
                                            ln_i,
                                            "CRITICAL",
                                            "BIP-174 / BIP-370 PSBT Signing / Plan B Wave B5.3",
                                            f"Bitcoin PSBT signing policy allows non-SIGHASH_ALL flag `{sh_item}`, exposing outputs/fees to malleation.",
                                            "Restrict `allowed_sighash_types` strictly to `[\"SIGHASH_ALL\"]` (`btc_psbt_airgap_signing_policy.yaml`).",
                                            "psbt-non-all-sighash",
                                        )
                        elif key_low == "psbt_version_min":
                            v_num, v_bad = _parse_b53_duration_or_num(raw_val)
                            if v_bad or v_num is None or v_num < 2:
                                _emit_b53(
                                    ln_i,
                                    "HIGH",
                                    "BIP-370 PSBT v2 / Plan B Wave B5.3",
                                    f"Bitcoin PSBT policy sets `psbt_version_min: {raw_val}` (< 2 or invalid).",
                                    "Enforce `psbt_version_min: 2` (`btc_psbt_airgap_signing_policy.yaml`).",
                                    "psbt-missing-utxo-verification",
                                )
                        elif key_low == "require_full_utxo_verification" and val_bool is not True:
                            _emit_b53(
                                ln_i,
                                "HIGH",
                                "BIP-174 / CVE-2020-14199 / Plan B Wave B5.3",
                                f"Bitcoin PSBT policy fails to enforce `require_full_utxo_verification: true` (got `{raw_val}`).",
                                "Set `require_full_utxo_verification: true` (`btc_psbt_airgap_signing_policy.yaml`).",
                                "psbt-missing-utxo-verification",
                            )
                        elif key_low == "require_bip32_derivation_origin" and val_bool is not True:
                            _emit_b53(
                                ln_i,
                                "MEDIUM",
                                "BIP-174 / BIP-370 Air-Gap Signing / Plan B Wave B5.3",
                                f"Bitcoin PSBT policy fails to enforce `require_bip32_derivation_origin: true` (got `{raw_val}`).",
                                "Set `require_bip32_derivation_origin: true` (`btc_psbt_airgap_signing_policy.yaml`).",
                                "psbt-missing-bip32-derivation",
                            )
                        elif key_low == "require_zero_private_key_export" and val_bool is not True:
                            _emit_b53(
                                ln_i,
                                "CRITICAL",
                                "BIP-174 Air-Gap Custody / Plan B Wave B5.3",
                                f"Bitcoin PSBT policy fails to enforce `require_zero_private_key_export: true` (got `{raw_val}`).",
                                "Set `require_zero_private_key_export: true` (`btc_psbt_airgap_signing_policy.yaml`).",
                                "hsm-key-extractable-enabled",
                            )
                        elif key_low == "forbid_p2tr_and_p2pk_outputs" and val_bool is not True:
                            _emit_b53(
                                ln_i,
                                "HIGH",
                                "Google QAI arXiv:2603.28846 / Plan B Wave B5.3 (Bitcoin PSBT)",
                                f"Bitcoin PSBT signing policy fails to enforce `forbid_p2tr_and_p2pk_outputs: true` (got `{raw_val}`), permitting exposed pubkey outputs.",
                                "Set `forbid_p2tr_and_p2pk_outputs: true` and route cold outputs to P2WSH/P2WPKH or BIP-360 P2MR (`btc_psbt_airgap_signing_policy.yaml`).",
                                "btc-psbt-taproot-exposed",
                            )
                        elif key_low == "require_change_output_verification" and val_bool is not True:
                            _emit_b53(
                                ln_i,
                                "HIGH",
                                "BIP-174 / BIP-370 Air-Gap Signing / Plan B Wave B5.3",
                                f"Bitcoin PSBT policy fails to enforce `require_change_output_verification: true` (got `{raw_val}`).",
                                "Set `require_change_output_verification: true` (`btc_psbt_airgap_signing_policy.yaml`).",
                                "psbt-missing-bip32-derivation",
                            )
                        elif key_low == "mandatory_hedged_rfc6979_and_post_sign_verify" and val_bool is not True:
                            _emit_b53(
                                ln_i,
                                "CRITICAL",
                                "FIPS 186-5 Hedged ECDSA / Plan B Wave B5.3",
                                f"PSBT signer policy fails to enforce `mandatory_hedged_rfc6979_and_post_sign_verify: true` (got `{raw_val}`).",
                                "Set `mandatory_hedged_rfc6979_and_post_sign_verify: true` (`btc_psbt_airgap_signing_policy.yaml`).",
                                "hsm-unhedged-ecdsa-nonce",
                            )
                        elif key_low == "max_fee_share_pct":
                            v_num, v_bad = _parse_b53_duration_or_num(raw_val)
                            if v_bad or v_num is None or v_num <= 0.0 or v_num > 10.0:
                                _emit_b53(
                                    ln_i,
                                    "HIGH",
                                    "BIP-174 / BIP-370 Fee Safety / Plan B Wave B5.3",
                                    f"PSBT policy sets invalid or excessive `max_fee_share_pct: {raw_val}` (must be finite in (0, 10]).",
                                    "Cap `max_fee_share_pct` at `<= 5.0` (`btc_psbt_airgap_signing_policy.yaml`).",
                                    "psbt-excessive-fee-or-invalid-value",
                                )

                        # 2. HSM / PKCS#11 Hedged ECDSA Policy checks
                        elif key_low == "key_extractable" and val_bool is not False:
                            _emit_b53(
                                ln_i,
                                "CRITICAL",
                                "FIPS 140-3 Level 3 HSM / Plan B Wave B5.3",
                                f"HSM PKCS#11 custody policy fails to enforce `key_extractable: false` (got `{raw_val}`), allowing private signing key export.",
                                "Set `key_extractable: false` and `key_sensitive: true` (`hsm_pkcs11_hedged_ecdsa_policy.yaml`).",
                                "hsm-key-extractable-enabled",
                            )
                        elif key_low == "key_sensitive" and val_bool is not True:
                            _emit_b53(
                                ln_i,
                                "CRITICAL",
                                "FIPS 140-3 Level 3 HSM / Plan B Wave B5.3",
                                f"HSM PKCS#11 custody policy fails to enforce `key_sensitive: true` (got `{raw_val}`), exposing private key attributes.",
                                "Set `key_sensitive: true` and `key_extractable: false` (`hsm_pkcs11_hedged_ecdsa_policy.yaml`).",
                                "hsm-key-extractable-enabled",
                            )
                        elif key_low == "allow_raw_hash_blind_signing" and val_bool is not False:
                            _emit_b53(
                                ln_i,
                                "HIGH",
                                "FIPS 140-3 HSM Policy / Plan B Wave B5.3",
                                f"HSM custody policy fails to enforce `allow_raw_hash_blind_signing: false` (got `{raw_val}`).",
                                "Set `allow_raw_hash_blind_signing: false` and require structured PSBT/EIP-712 verification (`hsm_pkcs11_hedged_ecdsa_policy.yaml`).",
                                "hsm-blind-signing-enabled",
                            )
                        elif key_low == "post_sign_self_verify_required" and val_bool is not True:
                            _emit_b53(
                                ln_i,
                                "HIGH",
                                "FIPS 186-5 Fault-Attack Defense / Plan B Wave B5.3",
                                f"HSM signer policy fails to enforce `post_sign_self_verify_required: true` (got `{raw_val}`), exposing deterministic ECDSA to single-fault key recovery.",
                                "Set `post_sign_self_verify_required: true` (`hsm_pkcs11_hedged_ecdsa_policy.yaml`).",
                                "hsm-missing-post-sign-verify",
                            )
                        elif key_low == "ecdsa_nonce_mode":
                            nm_up = val_str.upper()
                            has_bad_tok = any(
                                bad in nm_up
                                for bad in ("EXTERNAL", "WEAK", "UNHEDGED", "NON_HEDGED", "NO_HEDGED", "NO_CSPRNG", "NON_CSPRNG", "PURE_DETERMINISTIC", "STATIC", "FIXED", "DISABLE", "OFF")
                            )
                            has_both_safe = ("HEDGED" in nm_up and "CSPRNG" in nm_up and "RFC6979" in nm_up)
                            if is_null or not nm_up or has_bad_tok or not has_both_safe:
                                _emit_b53(
                                    ln_i,
                                    "CRITICAL",
                                    "FIPS 186-5 Hedged ECDSA / Plan B Wave B5.3",
                                    f"HSM custody policy uses non-hedged or invalid ECDSA nonce mode `{raw_val}` (must combine hedged RFC 6979 + CSPRNG).",
                                    "Set `ecdsa_nonce_mode: FIPS_186_5_HEDGED_RFC6979_CSPRNG` (`hsm_pkcs11_hedged_ecdsa_policy.yaml`).",
                                    "hsm-unhedged-ecdsa-nonce",
                                )
                        elif key_low == "fips_140_3_level_min":
                            v_num, v_bad = _parse_b53_duration_or_num(raw_val)
                            if v_bad or v_num is None or v_num < 3:
                                _emit_b53(
                                    ln_i,
                                    "HIGH",
                                    "FIPS 140-3 Level 3 / Plan B Wave B5.3",
                                    f"HSM custody policy allows `fips_140_3_level_min: {raw_val}` (< Level 3 physical tamper protection or invalid).",
                                    "Require `fips_140_3_level_min: 3` (`hsm_pkcs11_hedged_ecdsa_policy.yaml`).",
                                    "hsm-fips-level-weak",
                                )
                        elif key_low == "quorum_m_of_n_min":
                            v_num, v_bad = _parse_b53_duration_or_num(raw_val)
                            if v_bad or v_num is None or v_num < 2:
                                _emit_b53(
                                    ln_i,
                                    "CRITICAL",
                                    "FIPS 140-3 HSM Quorum / Plan B Wave B5.3",
                                    f"HSM custody policy sets `quorum_m_of_n_min: {raw_val}` (< 2 single-operator signing quorum).",
                                    "Set `quorum_m_of_n_min: 2` or higher (`hsm_pkcs11_hedged_ecdsa_policy.yaml`).",
                                    "safe-threshold-too-low",
                                )

                        # 3. Safe / Timelock Guard Policy checks
                        elif key_low == "allow_delegatecall" and val_bool is not False:
                            _emit_b53(
                                ln_i,
                                "CRITICAL",
                                "Safe v1.4.1+ / Zodiac Guard / Plan B Wave B5.3",
                                f"Safe custody policy fails to enforce `allow_delegatecall: false` (got `{raw_val}`), permitting arbitrary storage takeover.",
                                "Set `allow_delegatecall: false` (`eth_safe_timelock_guard_policy.json`).",
                                "safe-delegatecall-enabled",
                            )
                        elif key_low == "allow_blind_eth_sign" and val_bool is not False:
                            _emit_b53(
                                ln_i,
                                "HIGH",
                                "EIP-712 Structured Signing / Plan B Wave B5.3",
                                f"Safe custody policy fails to enforce `allow_blind_eth_sign: false` (got `{raw_val}`).",
                                "Set `allow_blind_eth_sign: false` and require EIP-712 chainId-bound typed data (`eth_safe_timelock_guard_policy.json`).",
                                "safe-blind-eth-sign-enabled",
                            )
                        elif key_low == "require_eip712_domain_chain_id_binding" and val_bool is not True:
                            _emit_b53(
                                ln_i,
                                "HIGH",
                                "EIP-712 Cross-Chain Replay Defense / Plan B Wave B5.3",
                                f"Safe custody policy fails to enforce `require_eip712_domain_chain_id_binding: true` (got `{raw_val}`).",
                                "Set `require_eip712_domain_chain_id_binding: true` (`eth_safe_timelock_guard_policy.json`).",
                                "safe-blind-eth-sign-enabled",
                            )
                        elif key_low == "allow_unlimited_erc20_approvals" and val_bool is not False:
                            _emit_b53(
                                ln_i,
                                "HIGH",
                                "Safe Treasury Guardrails / Plan B Wave B5.3",
                                f"Safe custody policy fails to enforce `allow_unlimited_erc20_approvals: false` (got `{raw_val}`).",
                                "Set `allow_unlimited_erc20_approvals: false` (`eth_safe_timelock_guard_policy.json`).",
                                "safe-unlimited-erc20-approval",
                            )
                        elif key_low == "forbid_eip7702_delegated_owners" and val_bool is not True:
                            _emit_b53(
                                ln_i,
                                "HIGH",
                                "EIP-7702 / Google QAI arXiv:2603.28846 / Plan B Wave B5.3",
                                f"Safe custody policy fails to enforce `forbid_eip7702_delegated_owners: true` (got `{raw_val}`).",
                                "Set `forbid_eip7702_delegated_owners: true` (`eth_safe_timelock_guard_policy.json`).",
                                "eth-eip7702-delegation-custody-risk",
                            )
                        elif key_low == "require_contract_only_safe" and val_bool is not True:
                            _emit_b53(
                                ln_i,
                                "HIGH",
                                "Safe v1.4.1+ / EIP-7702 Defense / Plan B Wave B5.3",
                                f"Safe custody policy fails to enforce `require_contract_only_safe: true` (got `{raw_val}`).",
                                "Set `require_contract_only_safe: true` (`eth_safe_timelock_guard_policy.json`).",
                                "eth-eip7702-delegation-custody-risk",
                            )
                        elif key_low == "timelock_delay_seconds":
                            v_num, v_bad = _parse_b53_duration_or_num(raw_val, allow_duration=True)
                            if v_bad or v_num is None or v_num < 3600:
                                _emit_b53(
                                    ln_i,
                                    "HIGH",
                                    "Safe Delay Modifier / Commit-Reveal / Plan B Wave B5.3",
                                    f"Safe timelock policy sets `timelock_delay_seconds: {raw_val}` (< 3600s minimum incident-response window or invalid).",
                                    "Set `timelock_delay_seconds` to at least `3600` (recommended `86400`; `eth_safe_timelock_guard_policy.json`).",
                                    "safe-timelock-too-short",
                                )
                        elif key_low == "min_owner_threshold":
                            v_num, v_bad = _parse_b53_duration_or_num(raw_val)
                            if v_bad or v_num is None or v_num < 2:
                                _emit_b53(
                                    ln_i,
                                    "CRITICAL",
                                    "Institutional Multisig Quorum / Plan B Wave B5.3",
                                    f"Safe custody policy sets `min_owner_threshold: {raw_val}` (< 2 single-key quorum or invalid).",
                                    "Set `min_owner_threshold` >= 2 (recommended 3-of-5; `eth_safe_timelock_guard_policy.json`).",
                                    "safe-threshold-too-low",
                                )

                        # 4. MPC / Threshold ECDSA Policy checks
                        elif key_low == "protocol_allowlist":
                            if val_str_list is None or len(val_str_list) == 0:
                                _emit_b53(
                                    ln_i,
                                    "CRITICAL",
                                    "CVE-2023-33241 (BitForge) / Plan B Wave B5.3 (MPC Custody)",
                                    f"MPC custody policy defines an empty or non-list `protocol_allowlist` ({raw_val!r}).",
                                    "Restrict `protocol_allowlist` to `[\"CGGMP21\", \"DKLS23\"]` (`mpc_threshold_ecdsa_custody_policy.yaml`).",
                                    "mpc-legacy-gg18-gg20-bitforge",
                                )
                            else:
                                for proto_item in val_str_list:
                                    p_up = proto_item.upper()
                                    if p_up not in _MPC_SAFE_PROTOCOLS:
                                        _emit_b53(
                                            ln_i,
                                            "CRITICAL",
                                            "CVE-2023-33241 (BitForge) / Plan B Wave B5.3 (MPC Custody)",
                                            f"MPC custody policy allows unapproved/legacy threshold protocol `{proto_item}` (BitForge CVE-2023-33241 / unverified protocol surface).",
                                            "Restrict `protocol_allowlist` strictly to `[\"CGGMP21\", \"DKLS23\"]` (`mpc_threshold_ecdsa_custody_policy.yaml`).",
                                            "mpc-legacy-gg18-gg20-bitforge",
                                        )
                        elif key_low == "require_paillier_blum_and_no_small_factors_zkp" and val_bool is not True:
                            _emit_b53(
                                ln_i,
                                "CRITICAL",
                                "CVE-2023-33241 (BitForge) / Plan B Wave B5.3 (MPC Custody)",
                                f"MPC custody policy fails to enforce `require_paillier_blum_and_no_small_factors_zkp: true` (got `{raw_val}`).",
                                "Set `require_paillier_blum_and_no_small_factors_zkp: true` (`mpc_threshold_ecdsa_custody_policy.yaml`).",
                                "mpc-missing-zkp-or-abort",
                            )
                        elif key_low == "require_identifiable_abort" and val_bool is not True:
                            _emit_b53(
                                ln_i,
                                "HIGH",
                                "CGGMP21 / Plan B Wave B5.3 (MPC Custody)",
                                f"MPC custody policy fails to enforce `require_identifiable_abort: true` (got `{raw_val}`).",
                                "Set `require_identifiable_abort: true` (`mpc_threshold_ecdsa_custody_policy.yaml`).",
                                "mpc-missing-zkp-or-abort",
                            )
                        elif key_low == "forbid_single_vendor_colocated_shares" and val_bool is not True:
                            _emit_b53(
                                ln_i,
                                "HIGH",
                                "Institutional MPC Key Isolation / Plan B Wave B5.3",
                                f"MPC custody policy fails to enforce `forbid_single_vendor_colocated_shares: true` (got `{raw_val}`).",
                                "Set `forbid_single_vendor_colocated_shares: true` (`mpc_threshold_ecdsa_custody_policy.yaml`).",
                                "mpc-colocated-shares-or-low-t",
                            )
                        elif key_low == "min_threshold_t":
                            v_num, v_bad = _parse_b53_duration_or_num(raw_val)
                            if v_bad or v_num is None or v_num < 2:
                                _emit_b53(
                                    ln_i,
                                    "CRITICAL",
                                    "Threshold ECDSA Quorum / Plan B Wave B5.3 (MPC Custody)",
                                    f"MPC custody policy allows `min_threshold_t: {raw_val}` (< 2 non-threshold single point of compromise or invalid).",
                                    "Set `min_threshold_t` >= 2 (`mpc_threshold_ecdsa_custody_policy.yaml`).",
                                    "mpc-colocated-shares-or-low-t",
                                )

                    if path.suffix.lower() in {".yml", ".yaml"}:
                        b53_docs: List[List[Tuple[int, str]]] = []
                        cur_bd: List[Tuple[int, str]] = []
                        for bln, bact in active_lines:
                            if bact.strip() in ("---", "..."):
                                if cur_bd:
                                    b53_docs.append(cur_bd)
                                    cur_bd = []
                                continue
                            cur_bd.append((bln, bact))
                        if cur_bd:
                            b53_docs.append(cur_bd)
                        for bdoc in b53_docs:
                            if not _CUSTODY_B53_MARKERS.search("\n".join(a for _, a in bdoc)):
                                continue
                            for bln, bpath, bval, _bitem in iter_yaml_key_path_events(bdoc):
                                if bpath:
                                    _eval_b53_kv(bpath[-1], bval, bln)
                    else:
                        # RT-B53-04: Preserve duplicate JSON keys (`object_pairs_hook=list`), walk arrays & nested objects,
                        # and assign sequential per-occurrence line numbers!
                        try:
                            j_root = json.loads(text, object_pairs_hook=list)
                        except json.JSONDecodeError:
                            j_root = None
                        if j_root is not None:
                            key_occ_lines: Dict[str, List[int]] = {}
                            for j_idx, j_ln in enumerate(all_lines, start=1):
                                for mk in re.finditer(r'"((?:[^"\\]|\\.)*)"\s*:', j_ln):
                                    key_occ_lines.setdefault(mk.group(1), []).append(j_idx)
                            key_occ_cursor: Dict[str, int] = {}

                            def _next_json_key_line(k_name: str) -> int:
                                lns = key_occ_lines.get(k_name)
                                if not lns:
                                    return 1
                                c_idx = key_occ_cursor.get(k_name, 0)
                                key_occ_cursor[k_name] = c_idx + 1
                                return lns[c_idx] if c_idx < len(lns) else lns[-1]

                            def _is_pair_list(obj: Any) -> bool:
                                return isinstance(obj, list) and all(
                                    isinstance(el, tuple) and len(el) == 2 and isinstance(el[0], str)
                                    for el in obj
                                )

                            def _walk_json_b53(node: Any) -> None:
                                if _is_pair_list(node):
                                    for jk, jv in node:
                                        ln_k = _next_json_key_line(jk)
                                        # Only pass scalar/list-of-scalars to _eval_b53_kv; recurse into nested objects/arrays!
                                        if isinstance(jv, list) and any(isinstance(x, list) for x in jv):
                                            _walk_json_b53(jv)
                                        elif _is_pair_list(jv) and len(jv) > 0:
                                            _walk_json_b53(jv)
                                        else:
                                            _eval_b53_kv(jk.strip().lower(), jv, ln_k)
                                elif isinstance(node, list):
                                    for elem in node:
                                        if isinstance(elem, list):
                                            _walk_json_b53(elem)

                            _walk_json_b53(j_root)

            # ------------------------------------------------------------------
            # Plan B Wave B6.3: K8s ValidatingAdmissionPolicy (CEL), OpenTelemetry
            # Collector TLS, In-Toto v1/DSSE Attestation & Compliance Matrix Auditor
            # ------------------------------------------------------------------
            if path.suffix.lower() in {".yml", ".yaml"}:
                b63_docs: List[List[Tuple[int, str]]] = []
                cur_b6d: List[Tuple[int, str]] = []
                for bln, bact in active_lines:
                    if bact.strip() in ("---", "..."):
                        if cur_b6d:
                            b63_docs.append(cur_b6d)
                            cur_b6d = []
                        continue
                    cur_b6d.append((bln, bact))
                if cur_b6d:
                    b63_docs.append(cur_b6d)

                for b6_doc in b63_docs:
                    b6_joined = "\n".join(a for _, a in b6_doc)
                    b6_evs = iter_yaml_key_path_events(b6_doc)
                    b6_kind = ""
                    b6_api = ""
                    for _ln, ep, ev, _ii in b6_evs:
                        if ep == ("kind",):
                            b6_kind = ev.strip().strip("\"'").strip().lower()
                        elif ep == ("apiversion",):
                            b6_api = ev.strip().strip("\"'").strip().lower()

                    # 1. K8s ValidatingAdmissionPolicy & ValidatingAdmissionPolicyBinding
                    if b6_kind == "validatingadmissionpolicy":
                        for bln, ep, ev, _ii in b6_evs:
                            ev_l = ev.strip().strip("\"'").strip().lower()
                            if ep == ("spec", "failurepolicy") and ev_l == "ignore":
                                findings.append(
                                    AuditFinding(
                                        rule_id="governance-admission-otel-weak",
                                        severity="CRITICAL",
                                        standard="Kubernetes admissionregistration.k8s.io/v1 / Plan B Wave B6.3",
                                        location=f"{rel}:{bln}",
                                        summary="Kubernetes ValidatingAdmissionPolicy configures `spec.failurePolicy: Ignore`, failing open on admission/CEL errors.",
                                        remediation="Enforce `spec.failurePolicy: Fail` (`k8s_validating_admission_cbom_cel.yaml`).",
                                        matched_token="k8s-vap-failure-policy-ignore",
                                    )
                                )
                    elif b6_kind == "validatingadmissionpolicybinding":
                        va_vals: List[str] = []
                        va_ln = 0
                        spec_ln = 0
                        kind_ln = 0
                        for bln, ep, ev, _ii in b6_evs:
                            if ep == ("kind",) and not kind_ln:
                                kind_ln = bln
                            elif ep and ep[0] == "spec" and not spec_ln:
                                spec_ln = bln
                            if ep == ("spec", "validationactions"):
                                if not va_ln:
                                    va_ln = bln
                                s_c = ev.strip().strip("\"'").strip()
                                if s_c.startswith("[") and s_c.endswith("]"):
                                    for part in s_c[1:-1].split(","):
                                        p_c = part.strip().strip("\"'").strip()
                                        if p_c:
                                            va_vals.append(p_c.lower())
                                elif s_c:
                                    va_vals.append(s_c.lower())
                        if "deny" not in va_vals:
                            loc_ln = va_ln or spec_ln or kind_ln or (b6_doc[0][0] if b6_doc else 1)
                            findings.append(
                                AuditFinding(
                                    rule_id="governance-admission-otel-weak",
                                    severity="HIGH",
                                    standard="Kubernetes admissionregistration.k8s.io/v1 / Plan B Wave B6.3",
                                    location=f"{rel}:{loc_ln}",
                                    summary="Kubernetes ValidatingAdmissionPolicyBinding omits `Deny` in `spec.validationActions` (audit/warn only or omitted).",
                                    remediation="Include `Deny` in `spec.validationActions` for fail-closed CBOM enforcement (`k8s_validating_admission_cbom_cel.yaml`).",
                                    matched_token="k8s-vap-audit-only",
                                )
                            )

                    # 2. OpenTelemetry Collector TLS Hardening
                    is_otel_doc = (
                        bool(re.search(r"^\s*(?:receivers|exporters)\s*:", b6_joined, re.IGNORECASE | re.MULTILINE))
                        and bool(re.search(r"\b(?:pipelines|otlp|otelcol)\b", b6_joined, re.IGNORECASE))
                    )
                    if is_otel_doc:
                        for bln, ep, ev, _ii in b6_evs:
                            ev_l = ev.strip().strip("\"'").strip().lower()
                            if len(ep) >= 2 and ep[-2] == "tls":
                                if ep[-1] in ("insecure", "insecure_skip_verify") and ev_l in ("true", "yes", "on", "1"):
                                    findings.append(
                                        AuditFinding(
                                            rule_id="governance-admission-otel-weak",
                                            severity="CRITICAL",
                                            standard="NSA PP-26-4956 Action 2 / OpenTelemetry Collector / Plan B Wave B6.3",
                                            location=f"{rel}:{bln}",
                                            summary=f"OpenTelemetry Collector TLS config enables `{ep[-1]}: {ev.strip()}` (plaintext or unverified telemetry transport).",
                                            remediation="Set `insecure: false`, `insecure_skip_verify: false`, and `min_version: \"1.3\"` (`otel_collector_cryptoshield_pipeline.yaml`).",
                                            matched_token="otel-tls-insecure-enabled",
                                        )
                                    )
                                elif ep[-1] in ("min_version", "max_version") and ev_l in (
                                    "1.0", "1.1", "1.2", "tlsv1.0", "tlsv1.1", "tlsv1.2", "tls1.0", "tls1.1", "tls1.2"
                                ):
                                    findings.append(
                                        AuditFinding(
                                            rule_id="governance-admission-otel-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 Action 2 / OpenTelemetry Collector / Plan B Wave B6.3",
                                            location=f"{rel}:{bln}",
                                            summary=f"OpenTelemetry Collector sets legacy `tls.{ep[-1]}: {ev.strip()}` (below TLS 1.3 floor).",
                                            remediation='Enforce `min_version: "1.3"` (and do not cap `max_version` below `"1.3"`) with P-384 mTLS (`otel_collector_cryptoshield_pipeline.yaml`).',
                                            matched_token="otel-tls-legacy-min-version",
                                        )
                                    )

            # 3. In-Toto v1 / DSSE Attestation & Multi-Framework Compliance Matrix Policy Auditor (.json / .yaml / .yml)
            if path.suffix.lower() in {".yml", ".yaml", ".json"}:
                _GOV_B63_MARKERS = re.compile(
                    r"\b(?:in_toto_cbom_attestation_policy|CryptoComplianceControlMatrix|allowed_dsse_signature_algs|forbid_unsigned_envelopes|require_rekor_tlog_inclusion|require_subject_sha256_digest|require_signed_cbom_attestation|forbid_unverified_waivers|max_attestation_age_hours|max_waiver_duration_days)\b"
                )
                if _GOV_B63_MARKERS.search(full_active):
                    b63_seen: set = set()
                    _DSSE_SAFE_ALGS = frozenset({
                        "ES384", "PS384", "ES512", "PS512",
                        "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-256F", "SLH-DSA-SHA2-256S",
                    })
                    _B63_POLICY_KEYS = frozenset({
                        "allowed_dsse_signature_algs",
                        "forbid_unsigned_envelopes",
                        "require_rekor_tlog_inclusion",
                        "require_subject_sha256_digest",
                        "max_attestation_age_hours",
                        "require_signed_cbom_attestation",
                        "forbid_unverified_waivers",
                        "max_evidence_age_days",
                        "max_waiver_duration_days",
                    })

                    def _emit_b63(
                        ln_i: int,
                        sev: str,
                        std: str,
                        summary: str,
                        rem: str,
                        tok: str,
                        key_low: str = "",
                        detail_key: str = "",
                    ) -> None:
                        k_g = (tok, key_low, detail_key, ln_i)
                        if k_g in b63_seen:
                            return
                        b63_seen.add(k_g)
                        findings.append(
                            AuditFinding(
                                rule_id="governance-admission-otel-weak",
                                severity=sev,
                                standard=std,
                                location=f"{rel}:{ln_i}",
                                summary=summary,
                                remediation=rem,
                                matched_token=tok,
                            )
                        )

                    def _parse_b63_bool(raw_v: Any, strict_json: bool = False) -> Optional[bool]:
                        if isinstance(raw_v, bool):
                            return raw_v
                        if strict_json:
                            # RT-B63-H1: In strict JSON mode, reject string `"true"`, int `1`, objects, and arrays!
                            return None
                        if isinstance(raw_v, int) and raw_v in (0, 1):
                            return bool(raw_v)
                        if isinstance(raw_v, str):
                            sl = raw_v.strip().strip("\"'").strip().lower()
                            if sl in ("true", "yes", "on", "1"):
                                return True
                            if sl in ("false", "no", "off", "0"):
                                return False
                        return None

                    def _parse_b63_num(raw_v: Any, strict_json: bool = False) -> Tuple[Optional[float], bool]:
                        if raw_v is None or isinstance(raw_v, bool):
                            return None, True
                        if isinstance(raw_v, (int, float)):
                            fv = float(raw_v)
                            return (fv, False) if math.isfinite(fv) else (None, True)
                        if strict_json:
                            return None, True
                        s = str(raw_v).strip().strip("\"'").strip().lower()
                        if not s or s in ("null", "none", "~", "nan", ".nan", "inf", ".inf", "-inf", "+inf"):
                            return None, True
                        try:
                            fv = float(s)
                            return (fv, False) if math.isfinite(fv) else (None, True)
                        except ValueError:
                            return None, True

                    def _eval_b63_kv(key_low: str, raw_val: Any, ln_i: int, strict_json: bool = False) -> None:
                        v_bool = _parse_b63_bool(raw_val, strict_json=strict_json)
                        v_list: Optional[List[str]] = None
                        v_list_invalid = False
                        if strict_json:
                            if isinstance(raw_val, list):
                                # Reject JSON objects (pair-lists of tuples), nested lists `[[]]`, ints, bools, empty strings
                                if any(not isinstance(x, str) or not x.strip() for x in raw_val):
                                    v_list_invalid = True
                                else:
                                    v_list = [x.strip() for x in raw_val]
                            else:
                                v_list_invalid = True
                        else:
                            if isinstance(raw_val, list):
                                if any(not isinstance(x, str) or not x.strip().strip("\"'").strip() for x in raw_val):
                                    v_list_invalid = True
                                else:
                                    v_list = [x.strip().strip("\"'").strip() for x in raw_val]
                            elif isinstance(raw_val, str):
                                sc = raw_val.strip().strip("\"'").strip()
                                if sc.lower() in ("", "null", "none", "~"):
                                    v_list = []
                                elif sc.startswith("[") and sc.endswith("]"):
                                    v_list = [x.strip().strip("\"'").strip() for x in sc[1:-1].split(",") if x.strip().strip("\"'").strip()]
                                else:
                                    v_list = [sc]
                            elif raw_val is None:
                                v_list = []
                            else:
                                v_list_invalid = True

                        if key_low == "allowed_dsse_signature_algs":
                            if v_list_invalid or v_list is None or len(v_list) == 0:
                                _emit_b63(
                                    ln_i,
                                    "CRITICAL",
                                    "In-Toto v1 / DSSE / NSA PP-26-4956 / Plan B Wave B6.3",
                                    f"In-toto CBOM attestation policy defines an empty, malformed, or non-string-list `allowed_dsse_signature_algs` ({raw_val!r}).",
                                    'Restrict `allowed_dsse_signature_algs` to `["ES384", "PS384", "ML-DSA-87"]` (`in_toto_cbom_attestation_policy.json`).',
                                    "intoto-weak-dsse-alg",
                                    key_low=key_low,
                                    detail_key="INVALID_OR_EMPTY",
                                )
                            else:
                                for alg in v_list:
                                    au = alg.upper()
                                    if au not in _DSSE_SAFE_ALGS:
                                        _emit_b63(
                                            ln_i,
                                            "CRITICAL" if au == "NONE" else "HIGH",
                                            "In-Toto v1 / DSSE / NSA PP-26-4956 / Plan B Wave B6.3",
                                            f"In-toto CBOM attestation policy allows weak/unapproved DSSE signing algorithm `{alg}`.",
                                            'Restrict `allowed_dsse_signature_algs` to `["ES384", "PS384", "ML-DSA-87"]` (`in_toto_cbom_attestation_policy.json`).',
                                            "intoto-weak-dsse-alg",
                                            key_low=key_low,
                                            detail_key=au,
                                        )
                        elif key_low == "forbid_unsigned_envelopes" and v_bool is not True:
                            _emit_b63(
                                ln_i,
                                "CRITICAL",
                                "In-Toto v1 / DSSE / Plan B Wave B6.3",
                                f"In-toto CBOM attestation policy fails to enforce `forbid_unsigned_envelopes: true` (got `{raw_val}`).",
                                "Set `forbid_unsigned_envelopes: true` (`in_toto_cbom_attestation_policy.json`).",
                                "intoto-unsigned-envelopes-allowed",
                                key_low=key_low,
                            )
                        elif key_low == "require_rekor_tlog_inclusion" and v_bool is not True:
                            _emit_b63(
                                ln_i,
                                "HIGH",
                                "In-Toto v1 / Rekor Transparency Log / Plan B Wave B6.3",
                                f"In-toto CBOM attestation policy fails to enforce `require_rekor_tlog_inclusion: true` (got `{raw_val}`).",
                                "Set `require_rekor_tlog_inclusion: true` (`in_toto_cbom_attestation_policy.json`).",
                                "intoto-unsigned-or-no-tlog",
                                key_low=key_low,
                            )
                        elif key_low == "require_subject_sha256_digest" and v_bool is not True:
                            _emit_b63(
                                ln_i,
                                "HIGH",
                                "In-Toto v1 Subject Binding / Plan B Wave B6.3",
                                f"In-toto CBOM attestation policy fails to enforce `require_subject_sha256_digest: true` (got `{raw_val}`).",
                                "Set `require_subject_sha256_digest: true` (`in_toto_cbom_attestation_policy.json`).",
                                "intoto-unsigned-or-no-tlog",
                                key_low=key_low,
                            )
                        elif key_low == "max_attestation_age_hours":
                            vn, vbad = _parse_b63_num(raw_val, strict_json=strict_json)
                            if vbad or vn is None or vn <= 0 or vn > 720:
                                _emit_b63(
                                    ln_i,
                                    "HIGH",
                                    "In-Toto v1 Freshness / Plan B Wave B6.3",
                                    f"In-toto CBOM attestation policy sets invalid or stale `max_attestation_age_hours: {raw_val}` (must be in (0, 720]).",
                                    "Set `max_attestation_age_hours` to `<= 168` (`in_toto_cbom_attestation_policy.json`).",
                                    "intoto-unsigned-or-no-tlog",
                                    key_low=key_low,
                                )
                        elif key_low == "require_signed_cbom_attestation" and v_bool is not True:
                            _emit_b63(
                                ln_i,
                                "HIGH",
                                "EU DORA Art. 9 / NIST IR 8547 / Plan B Wave B6.3",
                                f"Compliance control matrix fails to enforce `require_signed_cbom_attestation: true` (got `{raw_val}`).",
                                "Set `require_signed_cbom_attestation: true` (`compliance_control_matrix_cnsa2_dora_pci4.yaml`).",
                                "compliance-unverified-waivers-or-stale",
                                key_low=key_low,
                            )
                        elif key_low == "forbid_unverified_waivers" and v_bool is not True:
                            _emit_b63(
                                ln_i,
                                "HIGH",
                                "EU DORA Art. 9 / PCI-DSS 4.0.1 / Plan B Wave B6.3",
                                f"Compliance control matrix fails to enforce `forbid_unverified_waivers: true` (got `{raw_val}`).",
                                "Set `forbid_unverified_waivers: true` (`compliance_control_matrix_cnsa2_dora_pci4.yaml`).",
                                "compliance-unverified-waivers-or-stale",
                                key_low=key_low,
                            )
                        elif key_low == "max_evidence_age_days":
                            vn, vbad = _parse_b63_num(raw_val, strict_json=strict_json)
                            if vbad or vn is None or vn <= 0 or vn > 90:
                                _emit_b63(
                                    ln_i,
                                    "HIGH",
                                    "EU DORA / PCI-DSS 4.0.1 Evidence Freshness / Plan B Wave B6.3",
                                    f"Compliance matrix sets invalid or stale `max_evidence_age_days: {raw_val}` (must be in (0, 90]).",
                                    "Set `max_evidence_age_days` to `<= 30` (`compliance_control_matrix_cnsa2_dora_pci4.yaml`).",
                                    "compliance-unverified-waivers-or-stale",
                                    key_low=key_low,
                                )
                        elif key_low == "max_waiver_duration_days":
                            vn, vbad = _parse_b63_num(raw_val, strict_json=strict_json)
                            if vbad or vn is None or vn <= 0 or vn > 180:
                                _emit_b63(
                                    ln_i,
                                    "HIGH",
                                    "Compliance Waiver Governance / Plan B Wave B6.3",
                                    f"Compliance matrix sets invalid or excessive `max_waiver_duration_days: {raw_val}` (must be in (0, 180]).",
                                    "Set `max_waiver_duration_days` to `<= 90` (`compliance_control_matrix_cnsa2_dora_pci4.yaml`).",
                                    "compliance-unverified-waivers-or-stale",
                                    key_low=key_low,
                                )

                    if path.suffix.lower() in {".yml", ".yaml"}:
                        for b6_doc in b63_docs:
                            if not _GOV_B63_MARKERS.search("\n".join(a for _, a in b6_doc)):
                                continue
                            b6_pol_evs = iter_yaml_key_path_events(b6_doc)
                            dsse_ev_lines = [bln for bln, ep, _ev, _ii in b6_pol_evs if ep and ep[-1] == "allowed_dsse_signature_algs"]
                            for bln, ep, ev, _ii in b6_pol_evs:
                                if ep:
                                    _eval_b63_kv(ep[-1], ev, bln, strict_json=False)
                            # RT-B63-H4 & RT-B63-L2-H1: Catch bare YAML block keys (`key:` -> implicit null or nested mapping) for ALL `_B63_POLICY_KEYS`!
                            _bare_b63_re = re.compile(
                                r'^(\s*(?:-\s+)?)["\']?(' + "|".join(sorted(_B63_POLICY_KEYS)) + r')["\']?\s*:\s*$',
                                re.IGNORECASE,
                            )
                            for d_idx, (bln, bact) in enumerate(b6_doc):
                                m_bare_b63 = _bare_b63_re.match(bact)
                                if not m_bare_b63:
                                    continue
                                bare_key_low = m_bare_b63.group(2).lower()
                                if bare_key_low == "allowed_dsse_signature_algs":
                                    k_ind = len(m_bare_b63.group(1))
                                    end_ln = 10**9
                                    for nxt_ln, nxt_act in b6_doc[d_idx + 1 :]:
                                        if not nxt_act.strip():
                                            continue
                                        nxt_ind = len(nxt_act) - len(nxt_act.lstrip(" "))
                                        nxt_s = nxt_act.lstrip(" ")
                                        if nxt_s.startswith("-") and nxt_ind >= k_ind:
                                            continue
                                        if nxt_ind <= k_ind:
                                            end_ln = nxt_ln
                                            break
                                    if not any(bln < el < end_ln for el in dsse_ev_lines):
                                        _eval_b63_kv("allowed_dsse_signature_algs", [], bln, strict_json=False)
                                else:
                                    # Scalar B6.3 policy key with empty inline RHS is ALWAYS YAML null or a nested mapping/list -> fail closed!
                                    _eval_b63_kv(bare_key_low, None, bln, strict_json=False)
                    else:
                        try:
                            j_root_b6 = json.loads(text, object_pairs_hook=list)
                        except json.JSONDecodeError:
                            j_root_b6 = None
                        if j_root_b6 is not None:
                            k_occ_b6: Dict[str, List[int]] = {}
                            for j_idx, j_ln in enumerate(all_lines, start=1):
                                for mk in re.finditer(r'"((?:[^"\\]|\\.)*)"\s*:', j_ln):
                                    k_occ_b6.setdefault(mk.group(1), []).append(j_idx)
                            k_cur_b6: Dict[str, int] = {}

                            def _next_j_ln_b6(kn: str) -> int:
                                lns = k_occ_b6.get(kn)
                                if not lns:
                                    return 1
                                ci = k_cur_b6.get(kn, 0)
                                k_cur_b6[kn] = ci + 1
                                return lns[ci] if ci < len(lns) else lns[-1]

                            def _is_pl_b6(o: Any) -> bool:
                                return isinstance(o, list) and all(
                                    isinstance(e, tuple) and len(e) == 2 and isinstance(e[0], str)
                                    for e in o
                                )

                            def _walk_j_b6(node: Any) -> None:
                                if _is_pl_b6(node):
                                    for jk, jv in node:
                                        ln_k = _next_j_ln_b6(jk)
                                        key_low = jk.strip().lower()
                                        if key_low in _B63_POLICY_KEYS:
                                            # RT-B63-H1: Always fail-closed evaluate policy keys even when value is `{...}` or `[[]]`!
                                            _eval_b63_kv(key_low, jv, ln_k, strict_json=True)
                                            if _is_pl_b6(jv) and len(jv) > 0:
                                                _walk_j_b6(jv)
                                        elif isinstance(jv, list) and any(isinstance(x, list) for x in jv):
                                            _walk_j_b6(jv)
                                        elif _is_pl_b6(jv) and len(jv) > 0:
                                            _walk_j_b6(jv)
                                        else:
                                            _eval_b63_kv(key_low, jv, ln_k, strict_json=True)
                                elif isinstance(node, list):
                                    for elem in node:
                                        if isinstance(elem, list):
                                            _walk_j_b6(elem)

                            _walk_j_b6(j_root_b6)

            # ------------------------------------------------------------------
            # Plan B Round 4 — Wave B1.4: Cloudflare Edge TLS, CNCF cert-manager,
            # Kubernetes Gateway API & CNCF etcd Control-Plane TLS 1.3 Auditor
            # ------------------------------------------------------------------
            if path.suffix.lower() in {".tf", ".hcl"}:
                cf_hcl = strip_hcl_comments_and_heredocs(all_lines)
                cf_res = ""
                cf_depth = 0
                cf_seen_open = False
                cf_sid_val = ""
                cf_val_raw = ""
                cf_val_ln = 0
                _HCL_REF_PREFIXES = ("var.", "local.", "module.", "data.", "each.", "self.", "count.", "path.", "terraform.")

                def _extract_hcl_lit(line_s: str, attr_name: str) -> Optional[str]:
                    m_a = re.search(rf'\b{attr_name}\s*=\s*(?:"([^"]*)"|([A-Za-z0-9_.-]+)(?![A-Za-z0-9_.-])(?!\s*[\(\[]))', line_s, re.IGNORECASE)
                    if not m_a:
                        return None
                    if m_a.group(1) is not None:
                        q_val = m_a.group(1).strip()
                        # RT-B14-L2-M1: Skip dynamic HCL template interpolations (`"${var.x}"`, `"%{...}"`)
                        if "${" in q_val or "%{" in q_val:
                            return None
                        return q_val
                    unq = m_a.group(2).strip()
                    if unq.lower().startswith(_HCL_REF_PREFIXES):
                        return None
                    return unq

                def _emit_cf(ln_i: int, sev: str, summary: str, rem: str, tok: str) -> None:
                    findings.append(
                        AuditFinding(
                            rule_id="edge-certmgr-gateway-etcd-weak",
                            severity=sev,
                            standard="NSA PP-26-4956 Action 2 / Cloudflare Edge TLS / Plan B Wave B1.4",
                            location=f"{rel}:{ln_i}",
                            summary=summary,
                            remediation=rem,
                            matched_token=tok,
                        )
                    )

                def _inspect_cf_override_line(code_s: str, ln_i: int) -> None:
                    v_ssl = _extract_hcl_lit(code_s, "ssl")
                    if v_ssl is not None and v_ssl.lower() not in ("strict", "strict_ssl_only_origin_pull"):
                        _emit_cf(
                            ln_i,
                            "CRITICAL",
                            f'Cloudflare zone settings configure `ssl = "{v_ssl}"` (allows plaintext or unverified origin TLS).',
                            'Enforce `ssl = "strict"` (`cloudflare_edge_tls13_policy.tf`).',
                            "cloudflare-ssl-not-strict",
                        )
                    v_mtv = _extract_hcl_lit(code_s, "min_tls_version")
                    if v_mtv is not None and v_mtv.lower() != "1.3":
                        _emit_cf(
                            ln_i,
                            "HIGH",
                            f'Cloudflare zone settings configure weak/invalid `min_tls_version = "{v_mtv}"` (must be `"1.3"`).',
                            'Enforce `min_tls_version = "1.3"` (`cloudflare_edge_tls13_policy.tf`).',
                            "cloudflare-tls-legacy-version",
                        )
                    v_t13 = _extract_hcl_lit(code_s, "tls_1_3")
                    if v_t13 is not None and v_t13.lower() != "on":
                        zrt_hint = " (0-RTT early data replay risk per RFC 8446 §8)" if v_t13.lower() == "zrt" else ""
                        _emit_cf(
                            ln_i,
                            "HIGH",
                            f'Cloudflare zone settings configure non-hardened `tls_1_3 = "{v_t13}"`{zrt_hint}.',
                            'Enforce `tls_1_3 = "on"` (`cloudflare_edge_tls13_policy.tf`).',
                            "cloudflare-tls13-or-https-disabled",
                        )
                    v_auh = _extract_hcl_lit(code_s, "always_use_https")
                    if v_auh is not None and v_auh.lower() in ("off", "false", "0", ""):
                        _emit_cf(
                            ln_i,
                            "HIGH",
                            f'Cloudflare zone settings disable `always_use_https = "{v_auh}"`.',
                            'Enforce `always_use_https = "on"` (`cloudflare_edge_tls13_policy.tf`).',
                            "cloudflare-tls13-or-https-disabled",
                        )
                    v_tca = _extract_hcl_lit(code_s, "tls_client_auth")
                    if v_tca is not None and v_tca.lower() in ("off", "false", "0"):
                        _emit_cf(
                            ln_i,
                            "HIGH",
                            f'Cloudflare zone settings disable Authenticated Origin Pulls (`tls_client_auth = "{v_tca}"`).',
                            'Enforce `tls_client_auth = "on"` (`cloudflare_edge_tls13_policy.tf`).',
                            "cloudflare-tls13-or-https-disabled",
                        )

                def _flush_cf_res() -> None:
                    nonlocal cf_res, cf_depth, cf_seen_open, cf_sid_val, cf_val_raw, cf_val_ln
                    if cf_res == "cloudflare_zone_setting" and cf_sid_val and cf_val_ln:
                        vl = cf_val_raw.strip().lower()
                        if cf_sid_val == "ssl" and vl not in ("strict", "strict_ssl_only_origin_pull"):
                            _emit_cf(
                                cf_val_ln,
                                "CRITICAL",
                                f'Cloudflare `cloudflare_zone_setting` configures `ssl = "{cf_val_raw}"` (allows plaintext or unverified origin TLS).',
                                'Enforce `ssl = "strict"` with Authenticated Origin Pulls (`cloudflare_edge_tls13_policy.tf`).',
                                "cloudflare-ssl-not-strict",
                            )
                        elif cf_sid_val == "min_tls_version" and vl != "1.3":
                            _emit_cf(
                                cf_val_ln,
                                "HIGH",
                                f'Cloudflare `cloudflare_zone_setting` configures weak/invalid `min_tls_version = "{cf_val_raw}"` (must be `"1.3"`).',
                                'Enforce `min_tls_version = "1.3"` (`cloudflare_edge_tls13_policy.tf`).',
                                "cloudflare-tls-legacy-version",
                            )
                        elif cf_sid_val == "tls_1_3" and vl != "on":
                            zrt_hint = " (0-RTT early data replay risk per RFC 8446 §8)" if vl == "zrt" else ""
                            _emit_cf(
                                cf_val_ln,
                                "HIGH",
                                f'Cloudflare `cloudflare_zone_setting` configures non-hardened `tls_1_3 = "{cf_val_raw}"`{zrt_hint}.',
                                'Enforce `tls_1_3 = "on"` (`cloudflare_edge_tls13_policy.tf`).',
                                "cloudflare-tls13-or-https-disabled",
                            )
                        elif cf_sid_val in ("always_use_https", "tls_client_auth") and vl in ("off", "false", "0", ""):
                            _emit_cf(
                                cf_val_ln,
                                "HIGH",
                                f'Cloudflare `cloudflare_zone_setting` disables `{cf_sid_val} = "{cf_val_raw}"`.',
                                f'Enforce `{cf_sid_val} = "on"` (`cloudflare_edge_tls13_policy.tf`).',
                                "cloudflare-tls13-or-https-disabled",
                            )
                    cf_res = ""
                    cf_depth = 0
                    cf_seen_open = False
                    cf_sid_val = ""
                    cf_val_raw = ""
                    cf_val_ln = 0

                for ln_cf, code_cf, skip_cf in cf_hcl:
                    if skip_cf or not code_cf:
                        continue
                    if not cf_res:
                        m_cfr = re.search(r'\bresource\s+"(cloudflare_zone_settings_override|cloudflare_zone_setting)"\s+"[^"]*"', code_cf)
                        if m_cfr:
                            cf_res = m_cfr.group(1)
                            cf_depth = hcl_brace_delta(code_cf)
                            cf_seen_open = hcl_has_unquoted_open_brace(code_cf)
                            if cf_res == "cloudflare_zone_settings_override":
                                _inspect_cf_override_line(code_cf, ln_cf)
                            elif cf_res == "cloudflare_zone_setting":
                                v_sid = _extract_hcl_lit(code_cf, "setting_id")
                                if v_sid is not None:
                                    cf_sid_val = v_sid.lower()
                                v_val = _extract_hcl_lit(code_cf, "value")
                                if v_val is not None:
                                    cf_val_raw = v_val
                                    cf_val_ln = ln_cf
                            if cf_seen_open and cf_depth <= 0:
                                _flush_cf_res()
                    else:
                        if cf_res == "cloudflare_zone_settings_override":
                            _inspect_cf_override_line(code_cf, ln_cf)
                        elif cf_res == "cloudflare_zone_setting":
                            # RT-B14-H1: Strictly require top-level resource depth == 1 (never shadow from nested blocks!)
                            if cf_depth == 1 and not hcl_has_unquoted_open_brace(code_cf):
                                v_sid = _extract_hcl_lit(code_cf, "setting_id")
                                if v_sid is not None:
                                    cf_sid_val = v_sid.lower()
                                v_val = _extract_hcl_lit(code_cf, "value")
                                if v_val is not None:
                                    cf_val_raw = v_val
                                    cf_val_ln = ln_cf
                        if hcl_has_unquoted_open_brace(code_cf):
                            cf_seen_open = True
                        cf_depth += hcl_brace_delta(code_cf)
                        if cf_seen_open and cf_depth <= 0:
                            _flush_cf_res()
                if cf_res:
                    _flush_cf_res()

            if path.suffix.lower() in {".yml", ".yaml"}:
                b14_docs: List[List[Tuple[int, str]]] = []
                cur_b14: List[Tuple[int, str]] = []
                for bln, bact in active_lines:
                    if bact.strip() in ("---", "..."):
                        if cur_b14:
                            b14_docs.append(cur_b14)
                            cur_b14 = []
                        continue
                    cur_b14.append((bln, bact))
                if cur_b14:
                    b14_docs.append(cur_b14)

                for b14_doc in b14_docs:
                    b14_joined = "\n".join(a for _, a in b14_doc)
                    b14_evs = iter_yaml_key_path_events(b14_doc)
                    d_kind = ""
                    d_api = ""
                    d_kind_ln = 0
                    for bln, ep, ev, _ii in b14_evs:
                        if ep == ("kind",):
                            d_kind = ev.strip().strip("\"'").strip().lower()
                            d_kind_ln = bln
                        elif ep == ("apiversion",):
                            d_api = ev.strip().strip("\"'").strip().lower()

                    # 1. CNCF cert-manager.io/v1 Certificate & ClusterIssuer/Issuer
                    if d_api.startswith("cert-manager.io/"):
                        if d_kind == "certificate":
                            cm_alg = ""
                            cm_size_raw: Optional[str] = None
                            cm_size_ln = 0
                            cm_alg_ln = 0
                            cm_rot = ""
                            cm_rot_ln = 0
                            for bln, ep, ev, _ii in b14_evs:
                                if ep == ("spec", "privatekey", "algorithm"):
                                    cm_alg = ev.strip().strip("\"'").strip().lower()
                                    cm_alg_ln = bln
                                elif ep == ("spec", "privatekey", "size"):
                                    cm_size_raw = ev.strip().strip("\"'").strip()
                                    cm_size_ln = bln
                                elif ep == ("spec", "privatekey", "rotationpolicy"):
                                    cm_rot = ev.strip().strip("\"'").strip().lower()
                                    cm_rot_ln = bln
                            eff_alg = cm_alg or "rsa"
                            size_int: Optional[int] = None
                            if cm_size_raw is not None and cm_size_raw.isdigit():
                                size_int = int(cm_size_raw)
                            key_loc = cm_size_ln or cm_alg_ln or d_kind_ln or (b14_doc[0][0] if b14_doc else 1)
                            if eff_alg == "ecdsa":
                                # RT-B14-M2: cert-manager ECDSA only supports curve sizes 384 or 521 (reject 256, 2048, omitted, invalid!)
                                if size_int not in (384, 521):
                                    findings.append(
                                        AuditFinding(
                                            rule_id="edge-certmgr-gateway-etcd-weak",
                                            severity="HIGH",
                                            standard="Chrome 164 (Mar 15 2027) / NSA PP-26-4956 Action 3 / cert-manager v1 / Plan B Wave B1.4",
                                            location=f"{rel}:{key_loc}",
                                            summary=f"cert-manager Certificate uses ECDSA with weak/invalid/default key size `{cm_size_raw or 'omitted (defaults to P-256)'}` (must be `384` or `521`).",
                                            remediation="Set `spec.privateKey.algorithm: ECDSA` and `spec.privateKey.size: 384` (`k8s_cert_manager_p384_issuer.yaml`).",
                                            matched_token="certmgr-weak-key-params",
                                        )
                                    )
                            elif eff_alg == "rsa":
                                if size_int is None or size_int < 3072:
                                    findings.append(
                                        AuditFinding(
                                            rule_id="edge-certmgr-gateway-etcd-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 Action 3 / cert-manager v1 / Plan B Wave B1.4",
                                            location=f"{rel}:{key_loc}",
                                            summary=f"cert-manager Certificate uses RSA with weak/default key size `{cm_size_raw or 'omitted (defaults to RSA-2048)'}` (< 3072 bits).",
                                            remediation="Migrate to `algorithm: ECDSA`, `size: 384` (or RSA `size: 3072` interim floor) (`k8s_cert_manager_p384_issuer.yaml`).",
                                            matched_token="certmgr-weak-key-params",
                                        )
                                    )
                            else:
                                findings.append(
                                    AuditFinding(
                                        rule_id="edge-certmgr-gateway-etcd-weak",
                                        severity="HIGH",
                                        standard="Chrome 164 / NSA PP-26-4956 Action 3 / cert-manager v1 / Plan B Wave B1.4",
                                        location=f"{rel}:{key_loc}",
                                        summary=f"cert-manager Certificate declares non-P-384/unapproved key algorithm `{eff_alg}`.",
                                        remediation="Enforce `spec.privateKey.algorithm: ECDSA` with `size: 384` (`k8s_cert_manager_p384_issuer.yaml`).",
                                        matched_token="certmgr-weak-key-params",
                                    )
                                )
                            # RT-B14-H4: cert-manager defaults omitted/null `rotationPolicy` to `Never` -> require explicit `Always`!
                            if cm_rot != "always":
                                rot_loc = cm_rot_ln or key_loc
                                findings.append(
                                    AuditFinding(
                                        rule_id="edge-certmgr-gateway-etcd-weak",
                                        severity="MEDIUM",
                                        standard="WebPKI Key Hygiene / cert-manager v1 / Plan B Wave B1.4",
                                        location=f"{rel}:{rot_loc}",
                                        summary=f"cert-manager Certificate fails to enforce `spec.privateKey.rotationPolicy: Always` (got `{cm_rot or 'omitted (defaults to Never)'}`).",
                                        remediation="Set `spec.privateKey.rotationPolicy: Always` (`k8s_cert_manager_p384_issuer.yaml`).",
                                        matched_token="certmgr-no-key-rotation",
                                    )
                                )
                        elif d_kind in ("clusterissuer", "issuer"):
                            for bln, ep, ev, _ii in b14_evs:
                                ev_clean = ev.strip().strip("\"'").strip()
                                ev_l = ev_clean.lower()
                                if len(ep) >= 2 and ep[0] == "spec" and ep[-1] == "skiptlsverify" and ev_l in ("true", "yes", "on", "1"):
                                    findings.append(
                                        AuditFinding(
                                            rule_id="edge-certmgr-gateway-etcd-weak",
                                            severity="CRITICAL",
                                            standard="ACME / PKI Issuer Integrity / cert-manager v1 / Plan B Wave B1.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"cert-manager {d_kind} enables `skipTLSVerify: {ev.strip()}` (disables CA TLS verification to ACME/Vault server).",
                                            remediation="Remove or set `skipTLSVerify: false` (`k8s_cert_manager_p384_issuer.yaml`).",
                                            matched_token="certmgr-issuer-skip-tls-verify",
                                        )
                                    )
                                elif ep in (("spec", "acme", "server"), ("spec", "vault", "server")) and re.match(r"^http://", ev_clean, re.IGNORECASE):
                                    findings.append(
                                        AuditFinding(
                                            rule_id="edge-certmgr-gateway-etcd-weak",
                                            severity="CRITICAL",
                                            standard="ACME / PKI Issuer Integrity / cert-manager v1 / Plan B Wave B1.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"cert-manager {d_kind} configures cleartext `http://` issuer endpoint `{ev_clean}`.",
                                            remediation="Use an `https://` ACME/Vault issuer server URL with trusted CA validation (`k8s_cert_manager_p384_issuer.yaml`).",
                                            matched_token="certmgr-issuer-cleartext-http",
                                        )
                                    )

                    # 2. Kubernetes Gateway API / Envoy Gateway ClientTrafficPolicy & BackendTLSPolicy
                    if "gateway.networking.k8s.io/" in d_api or "gateway.envoyproxy.io/" in d_api:
                        gw_seen_min_ver = False
                        gw_has_tls_block = False
                        gw_tls_ln = 0
                        gw_flagged_ver_lns: set = set()
                        for bln, ep, ev, _ii in b14_evs:
                            ev_l = ev.strip().strip("\"'").strip().lower()
                            if "tls" in ep:
                                gw_has_tls_block = True
                                if not gw_tls_ln:
                                    gw_tls_ln = bln
                            # RT-B14-H2: Allowlist `"1.3"` across both `tls.minVersion` and nested `tls.options.minVersion`!
                            if "tls" in ep[:-1] and ep[-1] in ("minversion", "maxversion"):
                                if ep[-1] == "minversion":
                                    gw_seen_min_ver = True
                                if ev_l not in ("1.3", "tls1.3", "tlsv1.3"):
                                    gw_flagged_ver_lns.add(bln)
                                    findings.append(
                                        AuditFinding(
                                            rule_id="edge-certmgr-gateway-etcd-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 Action 2 / Kubernetes Gateway API / Plan B Wave B1.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"Kubernetes Gateway API policy sets legacy/null/auto `tls.{ep[-1]}: {ev.strip()}` (must be `\"1.3\"`).",
                                            remediation='Enforce `tls.minVersion: "1.3"` (`k8s_gateway_api_tls13_policy.yaml`).',
                                            matched_token="gateway-api-tls-legacy-version",
                                        )
                                    )
                            elif len(ep) >= 2 and ep[0] == "spec" and ep[-1] == "insecureskipverify" and ev_l in ("true", "yes", "on", "1"):
                                findings.append(
                                    AuditFinding(
                                        rule_id="edge-certmgr-gateway-etcd-weak",
                                        severity="CRITICAL",
                                        standard="NSA PP-26-4956 Action 2 / Kubernetes Gateway API / Plan B Wave B1.4",
                                        location=f"{rel}:{bln}",
                                        summary=f"Kubernetes Gateway API policy enables `insecureSkipVerify: {ev.strip()}` (disables backend TLS certificate validation).",
                                        remediation="Set `insecureSkipVerify: false` and pin `caCertificateRefs` (`k8s_gateway_api_tls13_policy.yaml`).",
                                        matched_token="gateway-api-insecure-skip-verify",
                                    )
                                )
                        # RT-B14-H2 & RT-B14-L2-H1: Catch bare/flow-empty/null `tls: {}` & `minVersion:` / `maxVersion:` & ClientTrafficPolicy omitting `tls.minVersion`!
                        for bln, bact in b14_doc:
                            if re.match(r'^\s*["\']?tls["\']?\s*:\s*(?:\{\s*\}|null|~)?\s*$', bact, re.IGNORECASE):
                                gw_has_tls_block = True
                                if not gw_tls_ln:
                                    gw_tls_ln = bln
                            m_gwn = re.match(r'^\s*["\']?(minVersion|maxVersion)["\']?\s*:\s*$', bact, re.IGNORECASE)
                            if m_gwn and bln not in gw_flagged_ver_lns:
                                if m_gwn.group(1).lower() == "minversion":
                                    gw_seen_min_ver = True
                                gw_flagged_ver_lns.add(bln)
                                findings.append(
                                    AuditFinding(
                                        rule_id="edge-certmgr-gateway-etcd-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Kubernetes Gateway API / Plan B Wave B1.4",
                                        location=f"{rel}:{bln}",
                                        summary=f"Kubernetes Gateway API policy sets implicit-null `{m_gwn.group(1)}:` (defaults below TLS 1.3).",
                                        remediation='Enforce `tls.minVersion: "1.3"` (`k8s_gateway_api_tls13_policy.yaml`).',
                                        matched_token="gateway-api-tls-legacy-version",
                                    )
                                )
                        if d_kind == "clienttrafficpolicy" and gw_has_tls_block and not gw_seen_min_ver:
                            findings.append(
                                AuditFinding(
                                    rule_id="edge-certmgr-gateway-etcd-weak",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / Kubernetes Gateway API / Plan B Wave B1.4",
                                    location=f"{rel}:{gw_tls_ln or d_kind_ln or (b14_doc[0][0] if b14_doc else 1)}",
                                    summary="Envoy Gateway `ClientTrafficPolicy` configures `spec.tls` without explicit `minVersion: \"1.3\"` (defaults to TLS 1.2).",
                                    remediation='Add `minVersion: "1.3"` under `spec.tls` (`k8s_gateway_api_tls13_policy.yaml`).',
                                    matched_token="gateway-api-tls-legacy-version",
                                )
                            )

                    # 3. CNCF Kubernetes Control-Plane etcd TLS 1.3 & mTLS Config
                    is_etcd_doc = (
                        not d_api
                        and not d_kind
                        and bool(
                            re.search(
                                r"^\s*(?:client-transport-security|peer-transport-security|listen-client-urls|listen-peer-urls|advertise-client-urls|initial-advertise-peer-urls|initial-cluster|peer-auto-tls|peer-client-cert-auth)\s*:",
                                b14_joined,
                                re.IGNORECASE | re.MULTILINE,
                            )
                        )
                    )
                    if is_etcd_doc:
                        et_has_client_sec = False
                        et_client_sec_ln = 0
                        et_has_peer_sec = False
                        et_peer_sec_ln = 0
                        et_client_auth_true = False
                        et_peer_auth_true = False
                        et_client_auth_flagged = False
                        et_peer_auth_flagged = False
                        et_has_tls_min = False

                        for bln, ep, ev, _ii in b14_evs:
                            ev_l = ev.strip().strip("\"'").strip().lower()
                            if ep and (ep[0] == "client-transport-security" or ep[-1] in ("listen-client-urls", "advertise-client-urls", "client-cert-auth")):
                                et_has_client_sec = True
                                if not et_client_sec_ln:
                                    et_client_sec_ln = bln
                            if ep and (ep[0] == "peer-transport-security" or ep[-1] in ("listen-peer-urls", "initial-advertise-peer-urls", "initial-cluster", "peer-client-cert-auth", "peer-auto-tls")):
                                et_has_peer_sec = True
                                if not et_peer_sec_ln:
                                    et_peer_sec_ln = bln

                            if ep in (("client-transport-security", "client-cert-auth"), ("client-cert-auth",)):
                                if ev_l in ("true", "yes", "on", "1"):
                                    et_client_auth_true = True
                                else:
                                    et_client_auth_flagged = True
                                    findings.append(
                                        AuditFinding(
                                            rule_id="edge-certmgr-gateway-etcd-weak",
                                            severity="CRITICAL",
                                            standard="CIS Kubernetes Benchmark / NSA PP-26-4956 / CNCF etcd / Plan B Wave B1.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"etcd client transport disables mandatory mTLS `{'.'.join(ep)}: {ev.strip()}` (unauthenticated cluster Secrets exposure).",
                                            remediation="Enforce `client-cert-auth: true` on client transport (`etcd_tls13_p384_cluster.yaml`).",
                                            matched_token="etcd-client-cert-auth-disabled",
                                        )
                                    )
                            elif ep in (("peer-transport-security", "client-cert-auth"), ("peer-client-cert-auth",)):
                                if ev_l in ("true", "yes", "on", "1"):
                                    et_peer_auth_true = True
                                else:
                                    et_peer_auth_flagged = True
                                    findings.append(
                                        AuditFinding(
                                            rule_id="edge-certmgr-gateway-etcd-weak",
                                            severity="CRITICAL",
                                            standard="CIS Kubernetes Benchmark / NSA PP-26-4956 / CNCF etcd / Plan B Wave B1.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"etcd peer transport disables mandatory mTLS `{'.'.join(ep)}: {ev.strip()}` (unauthenticated peer cluster join).",
                                            remediation="Enforce `client-cert-auth: true` on peer transport (`etcd_tls13_p384_cluster.yaml`).",
                                            matched_token="etcd-client-cert-auth-disabled",
                                        )
                                    )
                            elif ep[-1] in ("auto-tls", "peer-auto-tls") and ev_l in ("true", "yes", "on", "1"):
                                findings.append(
                                    AuditFinding(
                                        rule_id="edge-certmgr-gateway-etcd-weak",
                                        severity="HIGH",
                                        standard="CIS Kubernetes Benchmark / CNCF etcd / Plan B Wave B1.4",
                                        location=f"{rel}:{bln}",
                                        summary=f"etcd config enables self-signed `{ep[-1]}: {ev.strip()}` (bypasses trusted PKI CA verification).",
                                        remediation="Set `auto-tls: false` and supply explicit P-384 certs + `trusted-ca-file` (`etcd_tls13_p384_cluster.yaml`).",
                                        matched_token="etcd-auto-tls-enabled",
                                    )
                                )
                            elif ep in (("tls-min-version",), ("tls-max-version",)):
                                if ep == ("tls-min-version",):
                                    et_has_tls_min = True
                                if ev_l not in ("tls1.3", "tlsv1.3", "1.3"):
                                    findings.append(
                                        AuditFinding(
                                            rule_id="edge-certmgr-gateway-etcd-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 Action 2 / CNCF etcd / Plan B Wave B1.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"etcd config sets legacy/invalid `{ep[-1]}: {ev.strip()}` (must be `\"TLS1.3\"`).",
                                            remediation='Enforce `tls-min-version: "TLS1.3"` (`etcd_tls13_p384_cluster.yaml`).',
                                            matched_token="etcd-tls-legacy-min-version",
                                        )
                                    )
                            elif ep[-1] in (
                                "listen-client-urls",
                                "listen-peer-urls",
                                "advertise-client-urls",
                                "initial-advertise-peer-urls",
                                "initial-cluster",
                            ) and re.search(r"http://", ev, re.IGNORECASE):
                                findings.append(
                                    AuditFinding(
                                        rule_id="edge-certmgr-gateway-etcd-weak",
                                        severity="CRITICAL",
                                        standard="CIS Kubernetes Benchmark / NSA PP-26-4956 / CNCF etcd / Plan B Wave B1.4",
                                        location=f"{rel}:{bln}",
                                        summary=f"etcd `{ep[-1]}` exposes cleartext `http://` endpoint (`{ev.strip()}`).",
                                        remediation="Enforce `https://` URLs with P-384 mTLS across all etcd endpoints (`etcd_tls13_p384_cluster.yaml`).",
                                        matched_token="etcd-cleartext-http-listener",
                                    )
                                )

                        # RT-B14-C1, RT-B14-H3 & RT-B14-L2-H1: Detect empty/flow-empty/null transport blocks & bare YAML implicit-null keys!
                        cur_et_sec = ""
                        for bln, bact in b14_doc:
                            m_cts_hdr = re.match(r'^\s*["\']?client-transport-security["\']?\s*:\s*(\{\s*\}|null|~)?\s*$', bact, re.IGNORECASE)
                            m_pts_hdr = re.match(r'^\s*["\']?peer-transport-security["\']?\s*:\s*(\{\s*\}|null|~)?\s*$', bact, re.IGNORECASE)
                            if m_cts_hdr:
                                et_has_client_sec = True
                                cur_et_sec = "" if m_cts_hdr.group(1) else "client"
                                if not et_client_sec_ln:
                                    et_client_sec_ln = bln
                            elif m_pts_hdr:
                                et_has_peer_sec = True
                                cur_et_sec = "" if m_pts_hdr.group(1) else "peer"
                                if not et_peer_sec_ln:
                                    et_peer_sec_ln = bln
                            elif bact.strip() and not bact.startswith((" ", "\t")):
                                cur_et_sec = ""

                            m_cca_null = re.match(r'^\s*["\']?(peer-)?client-cert-auth["\']?\s*:\s*$', bact, re.IGNORECASE)
                            if m_cca_null:
                                if m_cca_null.group(1) or cur_et_sec == "peer":
                                    et_peer_auth_flagged = True
                                else:
                                    et_client_auth_flagged = True
                                findings.append(
                                    AuditFinding(
                                        rule_id="edge-certmgr-gateway-etcd-weak",
                                        severity="CRITICAL",
                                        standard="CIS Kubernetes Benchmark / NSA PP-26-4956 / CNCF etcd / Plan B Wave B1.4",
                                        location=f"{rel}:{bln}",
                                        summary="etcd transport config sets implicit-null `client-cert-auth:` (mTLS authentication not enforced).",
                                        remediation="Enforce `client-cert-auth: true` (`etcd_tls13_p384_cluster.yaml`).",
                                        matched_token="etcd-client-cert-auth-disabled",
                                    )
                                )
                            m_tv_null = re.match(r'^\s*["\']?(tls-min-version|tls-max-version)["\']?\s*:\s*$', bact, re.IGNORECASE)
                            if m_tv_null:
                                if m_tv_null.group(1).lower() == "tls-min-version":
                                    et_has_tls_min = True
                                findings.append(
                                    AuditFinding(
                                        rule_id="edge-certmgr-gateway-etcd-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / CNCF etcd / Plan B Wave B1.4",
                                        location=f"{rel}:{bln}",
                                        summary=f"etcd config sets implicit-null `{m_tv_null.group(1)}:` (defaults below TLS 1.3).",
                                        remediation='Enforce `tls-min-version: "TLS1.3"` (`etcd_tls13_p384_cluster.yaml`).',
                                        matched_token="etcd-tls-legacy-min-version",
                                    )
                                )

                        # RT-B14-C1: In etcd, omitted `client-cert-auth` defaults to FALSE!
                        doc_first_ln = b14_doc[0][0] if b14_doc else 1
                        if et_has_client_sec and not et_client_auth_true and not et_client_auth_flagged:
                            findings.append(
                                AuditFinding(
                                    rule_id="edge-certmgr-gateway-etcd-weak",
                                    severity="CRITICAL",
                                    standard="CIS Kubernetes Benchmark / NSA PP-26-4956 / CNCF etcd / Plan B Wave B1.4",
                                    location=f"{rel}:{et_client_sec_ln or doc_first_ln}",
                                    summary="etcd client transport omits `client-cert-auth: true` (etcd defaults to unauthenticated client access).",
                                    remediation="Explicitly set `client-transport-security.client-cert-auth: true` (`etcd_tls13_p384_cluster.yaml`).",
                                    matched_token="etcd-client-cert-auth-disabled",
                                )
                            )
                        if et_has_peer_sec and not et_peer_auth_true and not et_peer_auth_flagged:
                            findings.append(
                                AuditFinding(
                                    rule_id="edge-certmgr-gateway-etcd-weak",
                                    severity="CRITICAL",
                                    standard="CIS Kubernetes Benchmark / NSA PP-26-4956 / CNCF etcd / Plan B Wave B1.4",
                                    location=f"{rel}:{et_peer_sec_ln or doc_first_ln}",
                                    summary="etcd peer transport omits `client-cert-auth: true` (etcd defaults to unauthenticated peer cluster join).",
                                    remediation="Explicitly set `peer-transport-security.client-cert-auth: true` (`etcd_tls13_p384_cluster.yaml`).",
                                    matched_token="etcd-client-cert-auth-disabled",
                                )
                            )
                        # RT-B14-H3: In etcd v3.5/v3.6, omitted `tls-min-version` defaults to TLS 1.2!
                        if not et_has_tls_min:
                            findings.append(
                                AuditFinding(
                                    rule_id="edge-certmgr-gateway-etcd-weak",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / CNCF etcd / Plan B Wave B1.4",
                                    location=f"{rel}:{doc_first_ln}",
                                    summary="etcd config omits `tls-min-version: \"TLS1.3\"` (defaults to legacy TLS 1.2).",
                                    remediation='Explicitly set `tls-min-version: "TLS1.3"` (`etcd_tls13_p384_cluster.yaml`).',
                                    matched_token="etcd-tls-legacy-min-version",
                                )
                            )

            # ------------------------------------------------------------------
            # Plan B Round 4 — Wave B2.4: Plonky3/WHIR FRI Soundness, Fiat-Shamir
            # Transcript, L2 ZK-Rollup Multi-Prover & EIP-4844 KZG DA Auditor
            # ------------------------------------------------------------------
            if path.suffix.lower() in {".yml", ".yaml", ".json"}:
                _ZK_B24_MARKERS = re.compile(
                    r"\b(?:Plonky3FriWhirSecurityPolicy|FiatShamirTranscriptPolicy|ZkRollupSettlementGatePolicy|eip4844_kzg_da_pqc_transition_policy|log_blowup_min|num_queries_min|pow_grinding_bits_min|extension_field_bits_min|min_conjectured_bits|min_proven_johnson_bits|forbid_pairing_snark_wrapper|require_domain_separation_tag|absorb_vk_and_public_inputs_first|forbid_unabsorbed_public_inputs|forbid_legacy_or_truncated_hash|sponge_capacity_bits_min|hash_function_allowlist|require_multi_prover_diversity|min_independent_prover_families|forbid_single_pairing_settlement|require_onchain_vk_hash_pinning|forbid_instant_admin_verifier_upgrade|challenge_window_seconds_min|require_timelock_verifier_upgrade_seconds_min|forbid_legacy_pairing_ceremony|require_ceremony_transcript_verification|require_da_hash_commitment_dual_anchor|max_blob_finality_trust_window_days)\b"
                )
                if _ZK_B24_MARKERS.search(full_active):
                    b24_seen: set = set()
                    _ZK_SAFE_HASHES = frozenset({
                        "BLAKE3", "BLAKE3-256", "BLAKE3_256",
                        "SHA3-256", "SHA3-384", "SHA3-512", "KECCAK-256", "KECCAK256",
                        "SHA-256", "SHA256", "SHA-384", "SHA384", "SHA-512", "SHA512",
                        "POSEIDON2-256", "POSEIDON2_256", "POSEIDON-256", "RESCUE-PRIME-256",
                    })
                    _B24_LIST_KEYS = frozenset({"hash_function_allowlist"})
                    _B24_POLICY_KEYS = frozenset({
                        "log_blowup_min",
                        "num_queries_min",
                        "pow_grinding_bits_min",
                        "extension_field_bits_min",
                        "min_conjectured_bits",
                        "min_proven_johnson_bits",
                        "forbid_pairing_snark_wrapper",
                        "require_domain_separation_tag",
                        "absorb_vk_and_public_inputs_first",
                        "forbid_unabsorbed_public_inputs",
                        "forbid_legacy_or_truncated_hash",
                        "sponge_capacity_bits_min",
                        "hash_function_allowlist",
                        "require_multi_prover_diversity",
                        "min_independent_prover_families",
                        "forbid_single_pairing_settlement",
                        "require_onchain_vk_hash_pinning",
                        "forbid_instant_admin_verifier_upgrade",
                        "challenge_window_seconds_min",
                        "require_timelock_verifier_upgrade_seconds_min",
                        "forbid_legacy_pairing_ceremony",
                        "require_ceremony_transcript_verification",
                        "require_da_hash_commitment_dual_anchor",
                        "max_blob_finality_trust_window_days",
                    })

                    def _emit_b24(
                        ln_i: int,
                        sev: str,
                        std: str,
                        summary: str,
                        rem: str,
                        tok: str,
                        key_low: str = "",
                        detail_key: str = "",
                    ) -> None:
                        k_z = (tok, key_low, detail_key, ln_i)
                        if k_z in b24_seen:
                            return
                        b24_seen.add(k_z)
                        findings.append(
                            AuditFinding(
                                rule_id="zk-fri-fiatshamir-rollup-weak",
                                severity=sev,
                                standard=std,
                                location=f"{rel}:{ln_i}",
                                summary=summary,
                                remediation=rem,
                                matched_token=tok,
                            )
                        )

                    def _parse_b24_bool(raw_v: Any, strict_json: bool = False) -> Optional[bool]:
                        if isinstance(raw_v, bool):
                            return raw_v
                        if strict_json:
                            return None
                        # RT-B24-H3: Strict YAML boolean parsing — reject quoted `"true"`, int `1`, and YAML 1.1 `yes`/`on`!
                        if isinstance(raw_v, str):
                            s_raw = raw_v.strip()
                            if not s_raw or (len(s_raw) >= 2 and s_raw[0] in ('"', "'") and s_raw[-1] == s_raw[0]):
                                return None
                            sl = s_raw.lower()
                            if sl == "true":
                                return True
                            if sl == "false":
                                return False
                        return None

                    def _parse_b24_int(raw_v: Any, strict_json: bool = False) -> Tuple[Optional[int], bool]:
                        # RT-B24-H3 & RT-B24-L2-H1: Require bounded exact unquoted integers (reject bools, quoted strings, floats, huge ints > 10^12)!
                        if raw_v is None or isinstance(raw_v, bool):
                            return None, True
                        if isinstance(raw_v, int):
                            return (raw_v, False) if abs(raw_v) <= 10**12 else (None, True)
                        if isinstance(raw_v, float):
                            return None, True
                        if strict_json:
                            return None, True
                        if isinstance(raw_v, str):
                            s_raw = raw_v.strip()
                            if not s_raw or len(s_raw) > 15 or (len(s_raw) >= 2 and s_raw[0] in ('"', "'") and s_raw[-1] == s_raw[0]):
                                return None, True
                            if re.fullmatch(r"-?[0-9]+", s_raw):
                                iv = int(s_raw)
                                return (iv, False) if abs(iv) <= 10**12 else (None, True)
                        return None, True

                    def _eval_b24_kv(
                        key_low: str,
                        raw_val: Any,
                        ln_i: int,
                        strict_json: bool = False,
                        fri_bag: Optional[Dict[str, Tuple[int, int]]] = None,
                    ) -> None:
                        v_bool = _parse_b24_bool(raw_val, strict_json=strict_json)

                        # 1. Plonky3 / WHIR FRI Soundness Policy
                        if key_low == "log_blowup_min":
                            vn, vb = _parse_b24_int(raw_val, strict_json=strict_json)
                            if not vb and vn is not None and fri_bag is not None:
                                fri_bag[key_low] = (vn, ln_i)
                            if vb or vn is None or vn < 2:
                                _emit_b24(ln_i, "CRITICAL", "Ben-Sasson FRI / Plonky3 / WHIR / Plan B Wave B2.4",
                                          f"Plonky3/WHIR policy sets weak/invalid `log_blowup_min: {raw_val}` (must be integer >= 2).",
                                          "Set `log_blowup_min: 3` (8x blowup) (`plonky3_fri_whir_security_policy.yaml`).",
                                          "zk-fri-weak-blowup-or-queries", key_low=key_low)
                        elif key_low == "num_queries_min":
                            vn, vb = _parse_b24_int(raw_val, strict_json=strict_json)
                            if not vb and vn is not None and fri_bag is not None:
                                fri_bag[key_low] = (vn, ln_i)
                            if vb or vn is None or vn < 28:
                                _emit_b24(ln_i, "CRITICAL", "Ben-Sasson FRI / Plonky3 / WHIR / Plan B Wave B2.4",
                                          f"Plonky3/WHIR policy sets insufficient/invalid `num_queries_min: {raw_val}` (must be integer >= 28).",
                                          "Set `num_queries_min: 56` with `log_blowup_min: 3` & `pow_grinding_bits_min: 16` (100b proven Johnson / 124b classical) (`plonky3_fri_whir_security_policy.yaml`).",
                                          "zk-fri-weak-blowup-or-queries", key_low=key_low)
                        elif key_low == "pow_grinding_bits_min":
                            vn, vb = _parse_b24_int(raw_val, strict_json=strict_json)
                            if not vb and vn is not None and fri_bag is not None:
                                fri_bag[key_low] = (vn, ln_i)
                            if vb or vn is None or vn < 12:
                                _emit_b24(ln_i, "HIGH", "ethSTARK / Plonky3 PoW Grinding / Plan B Wave B2.4",
                                          f"Plonky3/WHIR policy sets weak/invalid `pow_grinding_bits_min: {raw_val}` (must be integer >= 12).",
                                          "Set `pow_grinding_bits_min: 16` (`plonky3_fri_whir_security_policy.yaml`).",
                                          "zk-fri-weak-blowup-or-queries", key_low=key_low)
                        elif key_low == "extension_field_bits_min":
                            vn, vb = _parse_b24_int(raw_val, strict_json=strict_json)
                            if not vb and vn is not None and fri_bag is not None:
                                fri_bag[key_low] = (vn, ln_i)
                            if vb or vn is None or vn < 100:
                                _emit_b24(ln_i, "CRITICAL", "Schwartz-Zippel Extension Field Floor / Plan B Wave B2.4",
                                          f"Plonky3/WHIR policy sets weak/invalid `extension_field_bits_min: {raw_val}` (must be integer >= 100 bits).",
                                          "Use a >=124-bit extension field (e.g. KoalaBear/BabyBear Ext4) (`plonky3_fri_whir_security_policy.yaml`).",
                                          "zk-fri-weak-blowup-or-queries", key_low=key_low)
                        elif key_low == "min_conjectured_bits":
                            vn, vb = _parse_b24_int(raw_val, strict_json=strict_json)
                            if not vb and vn is not None and fri_bag is not None:
                                fri_bag[key_low] = (vn, ln_i)
                            if vb or vn is None or vn < 100:
                                _emit_b24(ln_i, "CRITICAL", "Plonky3 / WHIR Soundness Floor / Plan B Wave B2.4",
                                          f"Plonky3/WHIR policy sets sub-100-bit or invalid `min_conjectured_bits: {raw_val}`.",
                                          "Set `min_conjectured_bits: 124` (`plonky3_fri_whir_security_policy.yaml`).",
                                          "zk-fri-weak-blowup-or-queries", key_low=key_low)
                        elif key_low == "min_proven_johnson_bits":
                            vn, vb = _parse_b24_int(raw_val, strict_json=strict_json)
                            if not vb and vn is not None and fri_bag is not None:
                                fri_bag[key_low] = (vn, ln_i)
                            if vb or vn is None or vn < 80:
                                _emit_b24(ln_i, "HIGH", "Johnson-Bound Proven FRI Floor / Plan B Wave B2.4",
                                          f"Plonky3/WHIR policy sets weak/invalid `min_proven_johnson_bits: {raw_val}` (must be integer >= 80).",
                                          "Set `min_proven_johnson_bits: 100` (`plonky3_fri_whir_security_policy.yaml`).",
                                          "zk-fri-weak-blowup-or-queries", key_low=key_low)
                        elif key_low == "forbid_pairing_snark_wrapper" and v_bool is not True:
                            _emit_b24(ln_i, "CRITICAL", "Botrel ePrint 2026/2831 / NSA PP-26-4956 / Plan B Wave B2.4",
                                      f"STARK policy fails to enforce `forbid_pairing_snark_wrapper: true` (got `{raw_val}`).",
                                      "Set `forbid_pairing_snark_wrapper: true` (`plonky3_fri_whir_security_policy.yaml`).",
                                      "zk-fri-weak-blowup-or-queries", key_low=key_low)

                        # 2. Fiat-Shamir Transcript Hardening Policy (Frozen Heart defense)
                        elif key_low == "require_domain_separation_tag" and v_bool is not True:
                            _emit_b24(ln_i, "HIGH", "RFC 9380 / Fiat-Shamir Domain Separation / Plan B Wave B2.4",
                                      f"Fiat-Shamir transcript policy fails to enforce `require_domain_separation_tag: true` (got `{raw_val}`).",
                                      "Set `require_domain_separation_tag: true` (`fiat_shamir_transcript_hardening_policy.yaml`).",
                                      "zk-fiat-shamir-weak-hash", key_low=key_low)
                        elif key_low == "absorb_vk_and_public_inputs_first" and v_bool is not True:
                            _emit_b24(ln_i, "CRITICAL", "Frozen Heart Disclosure / Fiat-Shamir / Plan B Wave B2.4",
                                      f"Fiat-Shamir transcript policy fails to enforce `absorb_vk_and_public_inputs_first: true` (got `{raw_val}`, enables Frozen Heart proof forgery!).",
                                      "Set `absorb_vk_and_public_inputs_first: true` (`fiat_shamir_transcript_hardening_policy.yaml`).",
                                      "zk-fiat-shamir-unabsorbed-inputs", key_low=key_low)
                        elif key_low == "forbid_unabsorbed_public_inputs" and v_bool is not True:
                            _emit_b24(ln_i, "CRITICAL", "Frozen Heart Disclosure / Fiat-Shamir / Plan B Wave B2.4",
                                      f"Fiat-Shamir transcript policy fails to enforce `forbid_unabsorbed_public_inputs: true` (got `{raw_val}`).",
                                      "Set `forbid_unabsorbed_public_inputs: true` (`fiat_shamir_transcript_hardening_policy.yaml`).",
                                      "zk-fiat-shamir-unabsorbed-inputs", key_low=key_low)
                        elif key_low == "forbid_legacy_or_truncated_hash" and v_bool is not True:
                            _emit_b24(ln_i, "HIGH", "Fiat-Shamir Collision Resistance / Plan B Wave B2.4",
                                      f"Fiat-Shamir transcript policy fails to enforce `forbid_legacy_or_truncated_hash: true` (got `{raw_val}`).",
                                      "Set `forbid_legacy_or_truncated_hash: true` (`fiat_shamir_transcript_hardening_policy.yaml`).",
                                      "zk-fiat-shamir-weak-hash", key_low=key_low)
                        elif key_low == "sponge_capacity_bits_min":
                            vn, vb = _parse_b24_int(raw_val, strict_json=strict_json)
                            if vb or vn is None or vn < 256:
                                _emit_b24(ln_i, "HIGH", "Fiat-Shamir Sponge Capacity / Plan B Wave B2.4",
                                          f"Fiat-Shamir transcript sets weak/invalid `sponge_capacity_bits_min: {raw_val}` (must be integer >= 256 bits).",
                                          "Set `sponge_capacity_bits_min: 256` (`fiat_shamir_transcript_hardening_policy.yaml`).",
                                          "zk-fiat-shamir-weak-hash", key_low=key_low)
                        elif key_low == "hash_function_allowlist":
                            h_list: Optional[List[str]] = None
                            h_inv = False
                            if strict_json:
                                if isinstance(raw_val, list) and all(isinstance(x, str) and x.strip() for x in raw_val):
                                    h_list = [x.strip() for x in raw_val]
                                else:
                                    h_inv = True
                            else:
                                if isinstance(raw_val, list):
                                    if all(isinstance(x, str) and x.strip().strip("\"'").strip() for x in raw_val):
                                        h_list = [x.strip().strip("\"'").strip() for x in raw_val]
                                    else:
                                        h_inv = True
                                elif isinstance(raw_val, str):
                                    s_raw = raw_val.strip()
                                    # RT-B24-H3: Reject quoted string masquerading as flow list (`"[BLAKE3]"`)!
                                    if len(s_raw) >= 2 and s_raw[0] in ('"', "'") and s_raw[-1] == s_raw[0]:
                                        inner_q = s_raw[1:-1].strip()
                                        if not inner_q or inner_q.startswith("[") or inner_q.startswith("{"):
                                            h_inv = True
                                        else:
                                            h_list = [inner_q]
                                    elif s_raw.startswith("[") and s_raw.endswith("]"):
                                        inner_fl = s_raw[1:-1].strip()
                                        if not inner_fl:
                                            h_list = []
                                        else:
                                            parts = [p.strip() for p in inner_fl.split(",")]
                                            cleaned_parts: List[str] = []
                                            for p_item in parts:
                                                # Reject empty items (`[BLAKE3, "", SHA3-256]`) or nested brackets/braces!
                                                if not p_item or p_item in ('""', "''") or "[" in p_item or "]" in p_item or "{" in p_item:
                                                    h_inv = True
                                                    break
                                                pc = p_item.strip("\"'").strip()
                                                if not pc:
                                                    h_inv = True
                                                    break
                                                cleaned_parts.append(pc)
                                            h_list = cleaned_parts
                                    else:
                                        sc = s_raw.strip("\"'").strip()
                                        if sc.lower() in ("", "null", "none", "~") or sc.startswith("{"):
                                            h_list = []
                                        else:
                                            h_list = [sc]
                                elif raw_val is None:
                                    h_list = []
                                else:
                                    h_inv = True
                            if h_inv or h_list is None or len(h_list) == 0:
                                _emit_b24(ln_i, "CRITICAL", "Fiat-Shamir Hash Allowlist / Plan B Wave B2.4",
                                          f"Fiat-Shamir policy defines empty or malformed `hash_function_allowlist` ({raw_val!r}).",
                                          'Restrict `hash_function_allowlist` to `["BLAKE3", "SHA3-256", "SHA-384", "POSEIDON2-256"]` (`fiat_shamir_transcript_hardening_policy.yaml`).',
                                          "zk-fiat-shamir-weak-hash", key_low=key_low, detail_key="EMPTY_OR_INVALID")
                            else:
                                for h_item in h_list:
                                    hu = h_item.upper()
                                    if hu not in _ZK_SAFE_HASHES:
                                        _emit_b24(ln_i, "CRITICAL", "Fiat-Shamir Hash Allowlist / Plan B Wave B2.4",
                                                  f"Fiat-Shamir transcript allows weak/unapproved hash `{h_item}`.",
                                                  'Restrict `hash_function_allowlist` to 256/384-bit collision-resistant hashes (`fiat_shamir_transcript_hardening_policy.yaml`).',
                                                  "zk-fiat-shamir-weak-hash", key_low=key_low, detail_key=hu)

                        # 3. L2 ZK-Rollup Multi-Prover & Verifier Timelock Policy
                        elif key_low == "require_multi_prover_diversity" and v_bool is not True:
                            _emit_b24(ln_i, "HIGH", "L2 ZK-Rollup Multi-Prover Defense / Plan B Wave B2.4",
                                      f"ZK-Rollup settlement gate disables `require_multi_prover_diversity: {raw_val}`.",
                                      "Set `require_multi_prover_diversity: true` (`zk_rollup_proof_aggregation_gate.yaml`).",
                                      "zk-rollup-single-prover-or-timelock", key_low=key_low)
                        elif key_low == "min_independent_prover_families":
                            vn, vb = _parse_b24_int(raw_val, strict_json=strict_json)
                            if vb or vn is None or vn < 2:
                                _emit_b24(ln_i, "HIGH", "L2 ZK-Rollup Multi-Prover Defense / Plan B Wave B2.4",
                                          f"ZK-Rollup gate sets `min_independent_prover_families: {raw_val}` (must be integer >= 2).",
                                          "Set `min_independent_prover_families: 2` (`zk_rollup_proof_aggregation_gate.yaml`).",
                                          "zk-rollup-single-prover-or-timelock", key_low=key_low)
                        elif key_low == "forbid_single_pairing_settlement" and v_bool is not True:
                            _emit_b24(ln_i, "CRITICAL", "Botrel ePrint 2026/2831 / L2 Settlement / Plan B Wave B2.4",
                                      f"ZK-Rollup gate fails to enforce `forbid_single_pairing_settlement: true` (got `{raw_val}`).",
                                      "Set `forbid_single_pairing_settlement: true` (`zk_rollup_proof_aggregation_gate.yaml`).",
                                      "zk-rollup-single-prover-or-timelock", key_low=key_low)
                        elif key_low == "require_onchain_vk_hash_pinning" and v_bool is not True:
                            _emit_b24(ln_i, "CRITICAL", "On-Chain Verifier Key Integrity / Plan B Wave B2.4",
                                      f"ZK-Rollup gate fails to enforce `require_onchain_vk_hash_pinning: true` (got `{raw_val}`).",
                                      "Set `require_onchain_vk_hash_pinning: true` (`zk_rollup_proof_aggregation_gate.yaml`).",
                                      "zk-rollup-instant-verifier-upgrade", key_low=key_low)
                        elif key_low == "forbid_instant_admin_verifier_upgrade" and v_bool is not True:
                            _emit_b24(ln_i, "CRITICAL", "L2BEAT Stage-2 / Verifier Timelock / Plan B Wave B2.4",
                                      f"ZK-Rollup gate allows instant admin verifier swap (`forbid_instant_admin_verifier_upgrade: {raw_val}`).",
                                      "Set `forbid_instant_admin_verifier_upgrade: true` with >=7d timelock (`zk_rollup_proof_aggregation_gate.yaml`).",
                                      "zk-rollup-instant-verifier-upgrade", key_low=key_low)
                        elif key_low == "challenge_window_seconds_min":
                            vn, vb = _parse_b24_int(raw_val, strict_json=strict_json)
                            if vb or vn is None or vn < 43200:
                                _emit_b24(ln_i, "HIGH", "L2 Settlement Challenge Window / Plan B Wave B2.4",
                                          f"ZK-Rollup gate sets short/invalid `challenge_window_seconds_min: {raw_val}` (must be integer >= 43200s / 12h).",
                                          "Set `challenge_window_seconds_min: 86400` (`zk_rollup_proof_aggregation_gate.yaml`).",
                                          "zk-rollup-single-prover-or-timelock", key_low=key_low)
                        elif key_low == "require_timelock_verifier_upgrade_seconds_min":
                            vn, vb = _parse_b24_int(raw_val, strict_json=strict_json)
                            if vb or vn is None or vn < 86400:
                                _emit_b24(ln_i, "HIGH", "Verifier Upgrade Timelock / Plan B Wave B2.4",
                                          f"ZK-Rollup gate sets short/invalid `require_timelock_verifier_upgrade_seconds_min: {raw_val}` (must be integer >= 86400s).",
                                          "Set `require_timelock_verifier_upgrade_seconds_min: 604800` (7d) (`zk_rollup_proof_aggregation_gate.yaml`).",
                                          "zk-rollup-single-prover-or-timelock", key_low=key_low)

                        # 4. EIP-4844 / PeerDAS KZG DA Transition Policy
                        elif key_low == "forbid_legacy_pairing_ceremony" and v_bool is not True:
                            _emit_b24(ln_i, "CRITICAL", "EIP-4844 KZG Ceremony / Plan B Wave B2.4",
                                      f"KZG DA transition policy fails to enforce `forbid_legacy_pairing_ceremony: true` (got `{raw_val}`).",
                                      "Set `forbid_legacy_pairing_ceremony: true` (`eip4844_kzg_da_pqc_transition_policy.json`).",
                                      "zk-kzg-da-ceremony-weak", key_low=key_low)
                        elif key_low == "require_ceremony_transcript_verification" and v_bool is not True:
                            _emit_b24(ln_i, "HIGH", "EIP-4844 KZG Ceremony Integrity / Plan B Wave B2.4",
                                      f"KZG DA transition policy fails to enforce `require_ceremony_transcript_verification: true` (got `{raw_val}`).",
                                      "Set `require_ceremony_transcript_verification: true` (`eip4844_kzg_da_pqc_transition_policy.json`).",
                                      "zk-kzg-da-ceremony-weak", key_low=key_low)
                        elif key_low == "require_da_hash_commitment_dual_anchor" and v_bool is not True:
                            _emit_b24(ln_i, "HIGH", "EIP-4844 PQC Dual-Anchor DA / Plan B Wave B2.4",
                                      f"KZG DA transition policy fails to enforce `require_da_hash_commitment_dual_anchor: true` (got `{raw_val}`).",
                                      "Set `require_da_hash_commitment_dual_anchor: true` (`eip4844_kzg_da_pqc_transition_policy.json`).",
                                      "zk-kzg-da-ceremony-weak", key_low=key_low)
                        elif key_low == "max_blob_finality_trust_window_days":
                            vn, vb = _parse_b24_int(raw_val, strict_json=strict_json)
                            if vb or vn is None or vn <= 0 or vn > 30:
                                _emit_b24(ln_i, "HIGH", "EIP-4844 Blob Pruning Window / Plan B Wave B2.4",
                                          f"KZG DA policy sets invalid/excessive `max_blob_finality_trust_window_days: {raw_val}` (must be integer in [1, 30]).",
                                          "Set `max_blob_finality_trust_window_days: 18` (`eip4844_kzg_da_pqc_transition_policy.json`).",
                                          "zk-kzg-da-ceremony-weak", key_low=key_low)

                    _B24_REQUIRED_BY_SCHEMA: Dict[str, Tuple[str, ...]] = {
                        "plonky3friwhirsecuritypolicy": (
                            "log_blowup_min",
                            "num_queries_min",
                            "pow_grinding_bits_min",
                            "extension_field_bits_min",
                            "min_conjectured_bits",
                            "min_proven_johnson_bits",
                            "forbid_pairing_snark_wrapper",
                        ),
                        "fiatshamirtranscriptpolicy": (
                            "require_domain_separation_tag",
                            "absorb_vk_and_public_inputs_first",
                            "forbid_unabsorbed_public_inputs",
                            "forbid_legacy_or_truncated_hash",
                            "sponge_capacity_bits_min",
                            "hash_function_allowlist",
                        ),
                        "zkrollupsettlementgatepolicy": (
                            "require_multi_prover_diversity",
                            "min_independent_prover_families",
                            "forbid_single_pairing_settlement",
                            "require_onchain_vk_hash_pinning",
                            "forbid_instant_admin_verifier_upgrade",
                            "challenge_window_seconds_min",
                            "require_timelock_verifier_upgrade_seconds_min",
                        ),
                        "socrateai.eip4844_kzg_da_pqc_transition_policy/v1": (
                            "forbid_legacy_pairing_ceremony",
                            "require_ceremony_transcript_verification",
                            "require_da_hash_commitment_dual_anchor",
                            "max_blob_finality_trust_window_days",
                        ),
                    }

                    def _check_fri_compound(fri_bag: Dict[str, Tuple[int, int]], anchor_ln: int) -> None:
                        # RT-B24-H1: Cross-field FRI soundness & inverted threshold verification!
                        if "min_proven_johnson_bits" in fri_bag and "min_conjectured_bits" in fri_bag:
                            j_val, j_ln = fri_bag["min_proven_johnson_bits"]
                            c_val, _c_ln = fri_bag["min_conjectured_bits"]
                            if j_val > c_val:
                                _emit_b24(
                                    j_ln,
                                    "HIGH",
                                    "Ben-Sasson FRI / Johnson Bound Consistency / Plan B Wave B2.4",
                                    f"Inverted FRI soundness thresholds: `min_proven_johnson_bits ({j_val})` > `min_conjectured_bits ({c_val})`.",
                                    "Ensure `min_proven_johnson_bits <= min_conjectured_bits` (`plonky3_fri_whir_security_policy.yaml`).",
                                    "zk-fri-weak-blowup-or-queries",
                                    key_low="compound_fri_inverted",
                                )
                        if "log_blowup_min" in fri_bag and "num_queries_min" in fri_bag:
                            lb_v, lb_ln = fri_bag["log_blowup_min"]
                            nq_v, _nq_ln = fri_bag["num_queries_min"]
                            pw_v = fri_bag["pow_grinding_bits_min"][0] if "pow_grinding_bits_min" in fri_bag else 0
                            ext_v = fri_bag["extension_field_bits_min"][0] if "extension_field_bits_min" in fri_bag else 124
                            req_c = max(100, fri_bag["min_conjectured_bits"][0] if "min_conjectured_bits" in fri_bag else 100)
                            req_j = max(80, fri_bag["min_proven_johnson_bits"][0] if "min_proven_johnson_bits" in fri_bag else 80)
                            # RT-B24-L2-H1: Pure exact integer arithmetic (zero float overflow possible!)
                            actual_c_2x = min(2 * (nq_v * lb_v + pw_v), 2 * ext_v, 256)
                            actual_j_2x = min(nq_v * lb_v + 2 * pw_v, 2 * ext_v, 256)
                            if actual_c_2x < 2 * req_c or actual_j_2x < 2 * req_j:
                                _emit_b24(
                                    lb_ln or anchor_ln,
                                    "CRITICAL",
                                    "Ben-Sasson FRI / Johnson Bound Compound Soundness / Plan B Wave B2.4",
                                    f"Compound FRI parameters (`log_blowup={lb_v}`, `queries={nq_v}`, `pow={pw_v}`) yield {actual_c_2x / 2:.1f}b classical / {actual_j_2x / 2:.1f}b proven Johnson (< required {req_c}b / {req_j}b).",
                                    "Increase `num_queries_min` / `log_blowup_min` / `pow_grinding_bits_min` (e.g. `log_blowup_min: 3`, `num_queries_min: 56`, `pow_grinding_bits_min: 16`) (`plonky3_fri_whir_security_policy.yaml`).",
                                    "zk-fri-weak-blowup-or-queries",
                                    key_low="compound_fri_soundness",
                                )

                    if path.suffix.lower() in {".yml", ".yaml"}:
                        _bare_or_flow_b24_re = re.compile(
                            r'^(\s*(?:-\s+)?)["\']?(' + "|".join(sorted(_B24_POLICY_KEYS)) + r')["\']?\s*:\s*(\{.*\})?\s*$',
                            re.IGNORECASE,
                        )
                        for b24_doc in b14_docs:
                            # RT-B24-H5 & RT-B24-L2-M1: Strip YAML 1.2 block-scalar (`|` / `>` / `|2-` / `>-2`) prose lines before auditing!
                            b24_clean_doc: List[Tuple[int, str]] = []
                            bs_ind_24: Optional[int] = None
                            for bln, bact in b24_doc:
                                st_24 = bact.strip()
                                if bs_ind_24 is not None:
                                    if not st_24:
                                        continue
                                    ci_24 = len(bact) - len(bact.lstrip(" \t"))
                                    if ci_24 > bs_ind_24:
                                        continue
                                    bs_ind_24 = None
                                b24_clean_doc.append((bln, bact))
                                if re.match(r"^\s*[^:#]+:\s*[|>](?:[+-]\d*|\d+[+-]?)?\s*$", bact):
                                    bs_ind_24 = len(bact) - len(bact.lstrip(" \t"))

                            if not _ZK_B24_MARKERS.search("\n".join(a for _, a in b24_clean_doc)):
                                continue
                            b24_evs = iter_yaml_key_path_events(b24_clean_doc)
                            h_ev_lines = [bln for bln, ep, _ev, _ii in b24_evs if ep and ep[0] != "metadata" and ep[-1] == "hash_function_allowlist"]
                            doc_seen_keys: set = set()
                            doc_fri_bag: Dict[str, Tuple[int, int]] = {}
                            doc_schema_id = ""
                            doc_anchor_ln = b24_clean_doc[0][0] if b24_clean_doc else 1
                            for bln, ep, ev, _ii in b24_evs:
                                if ep in (("kind",), ("schema",)):
                                    cand_s = ev.strip().strip("\"'").strip().lower()
                                    if cand_s in _B24_REQUIRED_BY_SCHEMA:
                                        doc_schema_id = cand_s
                                        doc_anchor_ln = bln
                                # RT-B24-L2-H2: Never let `metadata.labels` / `metadata.annotations` satisfy mandatory `spec:` keys!
                                if ep and ep[0] != "metadata":
                                    k_ep = ep[-1].lower()
                                    if k_ep in _B24_POLICY_KEYS:
                                        doc_seen_keys.add(k_ep)
                                    _eval_b24_kv(k_ep, ev, bln, strict_json=False, fri_bag=doc_fri_bag)
                            # RT-B24-C3 & RT-B24-L2-H2: Fail-closed catch bare YAML implicit-null, empty-list, AND flow-map `{...}` keys outside `metadata:`!
                            in_meta_24 = False
                            for d_idx, (bln, bact) in enumerate(b24_clean_doc):
                                if bact.strip() and not bact.startswith((" ", "\t")):
                                    in_meta_24 = bool(re.match(r'^["\']?metadata["\']?\s*:', bact, re.IGNORECASE))
                                if in_meta_24:
                                    continue
                                m_b24 = _bare_or_flow_b24_re.match(bact)
                                if not m_b24:
                                    continue
                                bk_low = m_b24.group(2).lower()
                                flow_rhs = m_b24.group(3)
                                doc_seen_keys.add(bk_low)
                                if flow_rhs is not None:
                                    _eval_b24_kv(bk_low, None, bln, strict_json=False, fri_bag=doc_fri_bag)
                                elif bk_low in _B24_LIST_KEYS:
                                    k_ind = len(m_b24.group(1))
                                    end_ln = 10**9
                                    for nxt_ln, nxt_act in b24_clean_doc[d_idx + 1 :]:
                                        if not nxt_act.strip():
                                            continue
                                        nxt_ind = len(nxt_act) - len(nxt_act.lstrip(" "))
                                        nxt_s = nxt_act.lstrip(" ")
                                        if nxt_s.startswith("-") and nxt_ind >= k_ind:
                                            continue
                                        if nxt_ind <= k_ind:
                                            end_ln = nxt_ln
                                            break
                                    if not any(bln < el < end_ln for el in h_ev_lines):
                                        _eval_b24_kv(bk_low, [], bln, strict_json=False, fri_bag=doc_fri_bag)
                                else:
                                    _eval_b24_kv(bk_low, None, bln, strict_json=False, fri_bag=doc_fri_bag)
                            # RT-B24-C3: Enforce missing mandatory keys for known Wave B2.4 policy schemas!
                            if doc_schema_id in _B24_REQUIRED_BY_SCHEMA:
                                for req_k in _B24_REQUIRED_BY_SCHEMA[doc_schema_id]:
                                    if req_k not in doc_seen_keys:
                                        _eval_b24_kv(req_k, None, doc_anchor_ln, strict_json=False, fri_bag=doc_fri_bag)
                            _check_fri_compound(doc_fri_bag, doc_anchor_ln)
                    else:
                        try:
                            j_root_b24 = json.loads(text, object_pairs_hook=list)
                        except json.JSONDecodeError as j_exc:
                            j_root_b24 = None
                            _emit_b24(
                                1,
                                "CRITICAL",
                                "Wave B2.4 Fail-Closed JSON Policy Parser",
                                f"Malformed JSON in Wave B2.4 ZK policy (`{j_exc.msg}` at line {j_exc.lineno}) — failing closed.",
                                "Fix JSON syntax so all ZK/KZG DA policy guardrails can be strictly verified (`eip4844_kzg_da_pqc_transition_policy.json`).",
                                "zk-kzg-da-ceremony-weak",
                                key_low="malformed_json",
                            )
                        if j_root_b24 is not None:
                            k_occ_b24: Dict[str, List[int]] = {}
                            for j_idx, j_ln in enumerate(all_lines, start=1):
                                for mk in re.finditer(r'"((?:[^"\\]|\\.)*)"\s*:', j_ln):
                                    k_occ_b24.setdefault(mk.group(1), []).append(j_idx)
                            k_cur_b24: Dict[str, int] = {}

                            def _next_j_ln_b24(kn: str) -> int:
                                lns = k_occ_b24.get(kn)
                                if not lns:
                                    return 1
                                ci = k_cur_b24.get(kn, 0)
                                k_cur_b24[kn] = ci + 1
                                return lns[ci] if ci < len(lns) else lns[-1]

                            def _is_pl_b24(o: Any) -> bool:
                                return isinstance(o, list) and all(
                                    isinstance(e, tuple) and len(e) == 2 and isinstance(e[0], str)
                                    for e in o
                                )

                            def _walk_j_b24(node: Any, in_metadata: bool = False) -> Tuple[set, Dict[str, Tuple[int, int]]]:
                                if _is_pl_b24(node):
                                    obj_seen_keys: set = set()
                                    obj_fri_bag: Dict[str, Tuple[int, int]] = {}
                                    obj_schema = ""
                                    obj_anchor_ln = 1
                                    for jk, jv in node:
                                        ln_k = _next_j_ln_b24(jk)
                                        key_low = jk.strip().lower()
                                        if key_low == "metadata":
                                            # RT-B24-L2-H2: Never let JSON `metadata` labels satisfy mandatory `spec` keys!
                                            if isinstance(jv, list):
                                                _walk_j_b24(jv, in_metadata=True)
                                            continue
                                        if not in_metadata and key_low in ("schema", "kind") and isinstance(jv, str):
                                            cand_j = jv.strip().lower()
                                            if cand_j in _B24_REQUIRED_BY_SCHEMA:
                                                obj_schema = cand_j
                                                obj_anchor_ln = ln_k
                                        if key_low in _B24_POLICY_KEYS:
                                            if not in_metadata:
                                                obj_seen_keys.add(key_low)
                                                _eval_b24_kv(key_low, jv, ln_k, strict_json=True, fri_bag=obj_fri_bag)
                                            if _is_pl_b24(jv) and len(jv) > 0:
                                                _walk_j_b24(jv, in_metadata=in_metadata)
                                        elif key_low == "spec" and _is_pl_b24(jv):
                                            # RT-B24-L2-H3: Aggregate K8s-style JSON `spec` keys & FRI parameters into parent CRD object!
                                            spec_keys, spec_fri = _walk_j_b24(jv, in_metadata=in_metadata)
                                            if not in_metadata:
                                                obj_seen_keys.update(spec_keys)
                                                obj_fri_bag.update(spec_fri)
                                        elif isinstance(jv, list) and any(isinstance(x, list) for x in jv):
                                            _walk_j_b24(jv, in_metadata=in_metadata)
                                        elif _is_pl_b24(jv) and len(jv) > 0:
                                            _walk_j_b24(jv, in_metadata=in_metadata)
                                        elif not in_metadata:
                                            _eval_b24_kv(key_low, jv, ln_k, strict_json=True, fri_bag=obj_fri_bag)
                                    if not in_metadata:
                                        if obj_schema in _B24_REQUIRED_BY_SCHEMA:
                                            for req_k in _B24_REQUIRED_BY_SCHEMA[obj_schema]:
                                                if req_k not in obj_seen_keys:
                                                    _eval_b24_kv(req_k, None, obj_anchor_ln, strict_json=True, fri_bag=obj_fri_bag)
                                        _check_fri_compound(obj_fri_bag, obj_anchor_ln)
                                    return obj_seen_keys, obj_fri_bag
                                elif isinstance(node, list):
                                    for elem in node:
                                        if isinstance(elem, list):
                                            _walk_j_b24(elem, in_metadata=in_metadata)
                                return set(), {}

                            _walk_j_b24(j_root_b24)

            # ------------------------------------------------------------------
            # Plan B Round 4 — Wave B3.4: HashiCorp Consul Connect mTLS P-384,
            # Cloudflare Tunnel (cloudflared) ZTNA, CNCF Calico WireGuard & Nebula Mesh
            # ------------------------------------------------------------------
            if path.suffix.lower() in {".hcl", ".conf", ".json"}:
                def _emit_b34_cs(
                    cs_seen_s: set,
                    ln_i: int,
                    sev: str,
                    std: str,
                    summary: str,
                    rem: str,
                    tok: str,
                    k_id: str = "",
                ) -> None:
                    dk = (tok, k_id, ln_i)
                    if dk in cs_seen_s:
                        return
                    cs_seen_s.add(dk)
                    findings.append(
                        AuditFinding(
                            rule_id="ztna-mesh-cni-encryption-weak",
                            severity=sev,
                            standard=std,
                            location=f"{rel}:{ln_i}",
                            summary=summary,
                            remediation=rem,
                            matched_token=tok,
                        )
                    )

                def _eval_consul_ca_cfg(
                    cs_seen_s: set,
                    ca_type: Optional[str],
                    ca_bits: Optional[Any],
                    loc_ca: int,
                ) -> None:
                    eff_t = (str(ca_type).strip().lower() if isinstance(ca_type, str) and ca_type.strip() else "ec")
                    bits_i: Optional[int] = None
                    if isinstance(ca_bits, int) and not isinstance(ca_bits, bool):
                        bits_i = ca_bits
                    elif isinstance(ca_bits, str) and ca_bits.strip().isdigit():
                        bits_i = int(ca_bits.strip())
                    if eff_t == "ec":
                        if bits_i not in (384, 521):
                            _emit_b34_cs(
                                cs_seen_s,
                                loc_ca,
                                "HIGH",
                                "NSA PP-26-4956 Action 3 / Chrome 164 / Consul Connect / Plan B Wave B3.4",
                                f"Consul Connect `ca_config` uses weak/default EC key size `{ca_bits if ca_bits is not None else 'omitted (defaults to 256-bit P-256)'}` (must be `384` or `521`).",
                                'Set `private_key_type = "ec"` and `private_key_bits = 384` inside `ca_config` (`consul_connect_mtls_p384.hcl`).',
                                "consul-weak-ca-key",
                                k_id="ca_ec_bits",
                            )
                    elif eff_t == "rsa":
                        if bits_i is None or bits_i < 3072:
                            _emit_b34_cs(
                                cs_seen_s,
                                loc_ca,
                                "HIGH",
                                "NSA PP-26-4956 Action 3 / Consul Connect / Plan B Wave B3.4",
                                f"Consul Connect `ca_config` uses weak/default RSA key size `{ca_bits if ca_bits is not None else 'omitted (<3072)'}` (must be >= 3072).",
                                'Migrate to `private_key_type = "ec"`, `private_key_bits = 384` (or RSA >= 3072) (`consul_connect_mtls_p384.hcl`).',
                                "consul-weak-ca-key",
                                k_id="ca_rsa_bits",
                            )
                    else:
                        _emit_b34_cs(
                            cs_seen_s,
                            loc_ca,
                            "HIGH",
                            "NSA PP-26-4956 Action 3 / Consul Connect / Plan B Wave B3.4",
                            f'Consul Connect `ca_config` configures unapproved `private_key_type = "{eff_t}"`.',
                            'Set `private_key_type = "ec"` and `private_key_bits = 384` (`consul_connect_mtls_p384.hcl`).',
                            "consul-weak-ca-key",
                            k_id="ca_key_type",
                        )

                if path.suffix.lower() in {".hcl", ".conf"}:
                    consul_hcl = strip_hcl_comments_and_heredocs(all_lines)
                    consul_joined = "\n".join(c for _, c, sk in consul_hcl if not sk and c)
                    is_spire_or_tf = bool(
                        re.search(r'\b(?:resource|data|provider|module)\s+"', consul_joined)
                        or re.search(r"\b(?:trust_domain\s*=|NodeAttestor|WorkloadAttestor|KeyManager)\b", consul_joined)
                    )
                    is_consul_ctx = (
                        not is_spire_or_tf
                        and (
                            bool(
                                re.search(
                                    r"\b(?:connect\s*(?:=\s*)?\{|ca_provider\s*=|ca_config\s*(?:=\s*)?\{|internal_rpc\s*(?:=\s*)?\{|encrypt_verify_incoming\s*=|encrypt_verify_outgoing\s*=|tls_min_version\s*=)",
                                    consul_joined,
                                    re.IGNORECASE,
                                )
                            )
                            or (
                                bool(re.search(r"\btls\s*(?:=\s*)?\{", consul_joined, re.IGNORECASE))
                                and bool(
                                    re.search(
                                        r"\b(?:verify_incoming|verify_outgoing|verify_server_hostname|datacenter)\s*=",
                                        consul_joined,
                                        re.IGNORECASE,
                                    )
                                )
                            )
                        )
                    )
                    if is_consul_ctx:
                        # RT-B34-H6 & RT-B34-C1: Single-pass string-aware HCL tokenizer (never matches keys inside string literals!)
                        _CONSUL_BOOL_KEYS = frozenset({
                            "verify_incoming",
                            "verify_incoming_rpc",
                            "verify_incoming_https",
                            "verify_outgoing",
                            "verify_server_hostname",
                            "encrypt_verify_incoming",
                            "encrypt_verify_outgoing",
                        })
                        cs_seen_hcl: set = set()
                        blk_stack: List[str] = []
                        cs_has_tls_blk = False
                        cs_tls_ln = 0
                        cs_has_connect_blk = False
                        cs_connect_ln = 0
                        cs_connect_enabled: Optional[bool] = None
                        cs_ca_provider = ""
                        cs_has_ca_cfg = False
                        cs_def_tls_min = False
                        cs_def_vi = False
                        cs_def_vo = False
                        cs_rpc_vsh = False
                        # Per-ca_config block state
                        ca_cfg_ln = 0
                        ca_key_type: Optional[str] = None
                        ca_key_bits: Optional[str] = None
                        ca_key_ln = 0

                        def _tokenize_hcl_line_b34(code_s: str) -> List[Tuple[str, str]]:
                            """Tokenize HCL line outside string literals into (kind, value) tokens."""
                            toks: List[Tuple[str, str]] = []
                            i_t = 0
                            n_t = len(code_s)
                            while i_t < n_t:
                                ch = code_s[i_t]
                                if ch.isspace() or ch in ",;":
                                    i_t += 1
                                    continue
                                if ch == '"':
                                    j_t = i_t + 1
                                    buf_s: List[str] = []
                                    while j_t < n_t:
                                        c2 = code_s[j_t]
                                        if c2 == "\\" and j_t + 1 < n_t:
                                            buf_s.append(code_s[j_t + 1])
                                            j_t += 2
                                            continue
                                        if c2 == '"':
                                            j_t += 1
                                            break
                                        buf_s.append(c2)
                                        j_t += 1
                                    toks.append(("STR", "".join(buf_s)))
                                    i_t = j_t
                                    continue
                                if ch in "{}[]()=":
                                    toks.append((ch, ch))
                                    i_t += 1
                                    continue
                                if ch.isalnum() or ch in "_.-":
                                    j_t = i_t
                                    while j_t < n_t and (code_s[j_t].isalnum() or code_s[j_t] in "_.-"):
                                        j_t += 1
                                    toks.append(("IDENT", code_s[i_t:j_t]))
                                    i_t = j_t
                                    continue
                                i_t += 1
                            return toks

                        for ln_cs, code_cs, skip_cs in consul_hcl:
                            if skip_cs or not code_cs:
                                continue
                            toks_cs = _tokenize_hcl_line_b34(code_cs)
                            idx_t = 0
                            n_tok = len(toks_cs)
                            while idx_t < n_tok:
                                tk_kind, tk_val = toks_cs[idx_t]
                                if tk_kind == "{":
                                    blk_stack.append("_anon")
                                    idx_t += 1
                                    continue
                                if tk_kind == "}":
                                    popped = blk_stack.pop() if blk_stack else ""
                                    if popped == "ca_config":
                                        _eval_consul_ca_cfg(cs_seen_hcl, ca_key_type, ca_key_bits, ca_key_ln or ca_cfg_ln or ln_cs)
                                        ca_cfg_ln = 0
                                        ca_key_type = None
                                        ca_key_bits = None
                                        ca_key_ln = 0
                                    idx_t += 1
                                    continue
                                # Block open: `ident {` or `ident = {` (also supports `ident "label" {`)
                                if tk_kind in ("IDENT", "STR"):
                                    name_l = tk_val.strip().lower()
                                    if idx_t + 1 < n_tok and toks_cs[idx_t + 1][0] == "{":
                                        blk_stack.append(name_l)
                                        if name_l == "tls":
                                            cs_has_tls_blk = True
                                            if not cs_tls_ln:
                                                cs_tls_ln = ln_cs
                                        elif name_l == "connect":
                                            cs_has_connect_blk = True
                                            if not cs_connect_ln:
                                                cs_connect_ln = ln_cs
                                        elif name_l == "ca_config":
                                            cs_has_ca_cfg = True
                                            ca_cfg_ln = ln_cs
                                            ca_key_type = None
                                            ca_key_bits = None
                                            ca_key_ln = 0
                                        idx_t += 2
                                        continue
                                    if idx_t + 2 < n_tok and toks_cs[idx_t + 1][0] == "=" and toks_cs[idx_t + 2][0] == "{":
                                        blk_stack.append(name_l)
                                        if name_l == "tls":
                                            cs_has_tls_blk = True
                                            if not cs_tls_ln:
                                                cs_tls_ln = ln_cs
                                        elif name_l == "connect":
                                            cs_has_connect_blk = True
                                            if not cs_connect_ln:
                                                cs_connect_ln = ln_cs
                                        elif name_l == "ca_config":
                                            cs_has_ca_cfg = True
                                            ca_cfg_ln = ln_cs
                                            ca_key_type = None
                                            ca_key_bits = None
                                            ca_key_ln = 0
                                        idx_t += 3
                                        continue
                                    # Assignment: `key = val` (skip function calls `ident(...)` and interpolations `${`/`%{`)
                                    if idx_t + 2 < n_tok and toks_cs[idx_t + 1][0] == "=":
                                        vk, vv = toks_cs[idx_t + 2]
                                        is_fn_or_idx = (idx_t + 3 < n_tok and toks_cs[idx_t + 3][0] in ("(", "["))
                                        lit_val: Optional[str] = None
                                        if vk == "STR":
                                            if "${" not in vv and "%{" not in vv:
                                                lit_val = vv.strip()
                                        elif vk == "IDENT" and not is_fn_or_idx:
                                            if "." not in vv or re.fullmatch(r"\d+(?:\.\d+)?", vv):
                                                lit_val = vv.strip()

                                        # Scope awareness (RT-B34-C1): `https`/`grpc`/`node_meta` NEVER satisfy `defaults`/`internal_rpc`!
                                        in_non_default_sub = any(b in ("https", "grpc", "node_meta") for b in blk_stack)
                                        in_defaults_or_top = (not blk_stack) or (blk_stack == ["tls", "defaults"])
                                        in_rpc_or_def_or_top = in_defaults_or_top or (blk_stack == ["tls", "internal_rpc"])

                                        if lit_val is not None:
                                            if name_l == "tls_min_version" and not any(b == "node_meta" for b in blk_stack):
                                                if in_defaults_or_top:
                                                    cs_def_tls_min = True
                                                if lit_val.lower() != "tlsv1_3":
                                                    _emit_b34_cs(
                                                        cs_seen_hcl,
                                                        ln_cs,
                                                        "HIGH",
                                                        "NSA PP-26-4956 Action 2 / HashiCorp Consul Connect / Plan B Wave B3.4",
                                                        f'Consul TLS configures legacy/invalid `tls_min_version = "{lit_val}"` (must be `"TLSv1_3"`).',
                                                        'Enforce `tls_min_version = "TLSv1_3"` (`consul_connect_mtls_p384.hcl`).',
                                                        "consul-tls-legacy-version",
                                                        k_id=f"tls_min_{'.'.join(blk_stack)}",
                                                    )
                                            elif name_l in _CONSUL_BOOL_KEYS and not any(b == "node_meta" for b in blk_stack):
                                                is_true_v = lit_val.lower() == "true"
                                                if not in_non_default_sub:
                                                    if name_l in ("verify_incoming", "verify_incoming_rpc") and in_defaults_or_top:
                                                        cs_def_vi = True
                                                    elif name_l == "verify_outgoing" and in_defaults_or_top:
                                                        cs_def_vo = True
                                                    elif name_l == "verify_server_hostname" and in_rpc_or_def_or_top:
                                                        cs_rpc_vsh = True
                                                if not is_true_v:
                                                    _emit_b34_cs(
                                                        cs_seen_hcl,
                                                        ln_cs,
                                                        "CRITICAL",
                                                        "Zero-Trust mTLS / HashiCorp Consul Connect / Plan B Wave B3.4",
                                                        f"Consul disables mandatory mTLS/gossip verification (`{name_l} = {lit_val}`).",
                                                        f"Set `{name_l} = true` (`consul_connect_mtls_p384.hcl`).",
                                                        "consul-mtls-verify-disabled",
                                                        k_id=f"{name_l}_{'.'.join(blk_stack)}",
                                                    )
                                            elif blk_stack == ["connect"] and name_l == "enabled":
                                                cs_connect_enabled = (lit_val.lower() == "true")
                                            elif blk_stack == ["connect"] and name_l == "ca_provider":
                                                cs_ca_provider = lit_val.lower()
                                            elif "ca_config" in blk_stack and name_l == "private_key_type":
                                                ca_key_type = lit_val
                                                ca_key_ln = ln_cs
                                            elif "ca_config" in blk_stack and name_l == "private_key_bits":
                                                ca_key_bits = lit_val
                                                ca_key_ln = ln_cs
                                        idx_t += 3
                                        continue
                                idx_t += 1

                        if "ca_config" in blk_stack:
                            _eval_consul_ca_cfg(cs_seen_hcl, ca_key_type, ca_key_bits, ca_key_ln or ca_cfg_ln or 1)

                        # Fail-closed Consul defaults (RT-B34-C1):
                        if (cs_has_tls_blk or cs_has_connect_blk) and not cs_def_tls_min:
                            _emit_b34_cs(
                                cs_seen_hcl,
                                cs_tls_ln or cs_connect_ln or 1,
                                "HIGH",
                                "NSA PP-26-4956 Action 2 / HashiCorp Consul Connect / Plan B Wave B3.4",
                                'Consul TLS/Connect config omits `tls.defaults.tls_min_version = "TLSv1_3"` (Consul defaults to legacy `TLSv1_2`).',
                                'Explicitly set `tls_min_version = "TLSv1_3"` inside `tls.defaults` (`consul_connect_mtls_p384.hcl`).',
                                "consul-tls-legacy-version",
                                k_id="tls_min_omitted",
                            )
                        if cs_has_tls_blk and not cs_def_vi:
                            _emit_b34_cs(
                                cs_seen_hcl,
                                cs_tls_ln or 1,
                                "CRITICAL",
                                "Zero-Trust mTLS / HashiCorp Consul Connect / Plan B Wave B3.4",
                                "Consul `tls.defaults` omits `verify_incoming = true` (defaults to unauthenticated client connections).",
                                "Explicitly set `verify_incoming = true` inside `tls.defaults` (`consul_connect_mtls_p384.hcl`).",
                                "consul-mtls-verify-disabled",
                                k_id="verify_incoming_omitted",
                            )
                        if cs_has_tls_blk and not cs_def_vo:
                            _emit_b34_cs(
                                cs_seen_hcl,
                                cs_tls_ln or 1,
                                "CRITICAL",
                                "Zero-Trust mTLS / HashiCorp Consul Connect / Plan B Wave B3.4",
                                "Consul `tls.defaults` omits `verify_outgoing = true` (defaults to unverified outbound RPC).",
                                "Explicitly set `verify_outgoing = true` inside `tls.defaults` (`consul_connect_mtls_p384.hcl`).",
                                "consul-mtls-verify-disabled",
                                k_id="verify_outgoing_omitted",
                            )
                        if cs_has_tls_blk and not cs_rpc_vsh:
                            _emit_b34_cs(
                                cs_seen_hcl,
                                cs_tls_ln or 1,
                                "CRITICAL",
                                "Zero-Trust mTLS / HashiCorp Consul Connect / Plan B Wave B3.4",
                                "Consul `tls.internal_rpc` omits `verify_server_hostname = true` (defaults to false; enables rogue agent MITM).",
                                "Explicitly set `internal_rpc { verify_server_hostname = true }` (`consul_connect_mtls_p384.hcl`).",
                                "consul-mtls-verify-disabled",
                                k_id="verify_server_hostname_omitted",
                            )
                        if cs_has_connect_blk and cs_connect_enabled is not False and cs_ca_provider in ("", "consul") and not cs_has_ca_cfg:
                            _emit_b34_cs(
                                cs_seen_hcl,
                                cs_connect_ln or 1,
                                "HIGH",
                                "NSA PP-26-4956 Action 3 / Chrome 164 / Consul Connect / Plan B Wave B3.4",
                                "Consul `connect` enables built-in CA without `ca_config` (silently defaults to EC P-256).",
                                'Add `ca_config { private_key_type = "ec"; private_key_bits = 384 }` (`consul_connect_mtls_p384.hcl`).',
                                "consul-weak-ca-key",
                                k_id="ca_cfg_omitted",
                            )

                elif path.suffix.lower() == ".json":
                    # RT-B34-C1 & RT-B34-L2-H1: Native HashiCorp Consul JSON config (`consul agent -config-dir`) support!
                    _CONSUL_JSON_MARKERS = re.compile(
                        r'"(?:connect|ca_provider|ca_config|internal_rpc|encrypt_verify_incoming|encrypt_verify_outgoing|tls_min_version|verify_server_hostname|verify_incoming|verify_incoming_rpc|verify_incoming_https|verify_outgoing|tls)"\s*:',
                        re.IGNORECASE,
                    )
                    if _CONSUL_JSON_MARKERS.search(text):
                        try:
                            cj_root = json.loads(text)
                        except json.JSONDecodeError:
                            cj_root = None
                        if isinstance(cj_root, dict):
                            # Gate strictly on real Consul JSON structure (not unrelated schema JSONs)
                            cj_keys_l = {str(k).lower(): v for k, v in cj_root.items()}
                            _cj_verify_cnt = sum(
                                1
                                for k in ("verify_incoming", "verify_incoming_rpc", "verify_incoming_https", "verify_outgoing")
                                if k in cj_keys_l
                            )
                            _cj_has_consul_meta = any(
                                k in cj_keys_l
                                for k in ("datacenter", "data_dir", "encrypt", "ca_file", "cert_file", "key_file", "server", "bootstrap_expect", "node_name")
                            )
                            is_cj_ctx = (
                                any(k in cj_keys_l for k in ("encrypt_verify_incoming", "encrypt_verify_outgoing", "tls_min_version", "verify_server_hostname"))
                                or (_cj_verify_cnt >= 2)
                                or (_cj_verify_cnt >= 1 and _cj_has_consul_meta)
                                or (isinstance(cj_keys_l.get("connect"), dict) and any(k in {str(x).lower() for x in cj_keys_l["connect"]} for k in ("enabled", "ca_provider", "ca_config")))
                                or (isinstance(cj_keys_l.get("tls"), dict) and any(k in {str(x).lower() for x in cj_keys_l["tls"]} for k in ("defaults", "internal_rpc", "https", "grpc")))
                            )
                            if is_cj_ctx:
                                cs_seen_j: set = set()
                                k_ln_map: Dict[str, int] = {}
                                for j_i, j_l in enumerate(all_lines, start=1):
                                    for mk_c in re.finditer(r'"([A-Za-z0-9_-]+)"\s*:', j_l):
                                        k_ln_map.setdefault(mk_c.group(1).lower(), j_i)

                                def _cj_ln(k_name: str) -> int:
                                    return k_ln_map.get(k_name.lower(), 1)

                                _CJ_BOOL_KEYS = (
                                    "verify_incoming",
                                    "verify_incoming_rpc",
                                    "verify_incoming_https",
                                    "verify_outgoing",
                                    "verify_server_hostname",
                                    "encrypt_verify_incoming",
                                    "encrypt_verify_outgoing",
                                )

                                def _audit_cj_tls_section(sec_dict: Dict[str, Any], sec_name: str) -> Tuple[bool, bool, bool, bool]:
                                    s_min = False
                                    s_vi = False
                                    s_vo = False
                                    s_vsh = False
                                    sec_l = {str(k).lower(): v for k, v in sec_dict.items()}
                                    if "tls_min_version" in sec_l:
                                        s_min = True
                                        tv = sec_l["tls_min_version"]
                                        if not (isinstance(tv, str) and tv.strip().lower() == "tlsv1_3"):
                                            _emit_b34_cs(
                                                cs_seen_j,
                                                _cj_ln("tls_min_version"),
                                                "HIGH",
                                                "NSA PP-26-4956 Action 2 / HashiCorp Consul Connect / Plan B Wave B3.4",
                                                f'Consul JSON `{sec_name}` configures legacy/invalid `tls_min_version: {tv!r}` (must be `"TLSv1_3"`).',
                                                'Enforce `"tls_min_version": "TLSv1_3"` (`consul_connect_mtls_p384.hcl`).',
                                                "consul-tls-legacy-version",
                                                k_id=f"j_tmin_{sec_name}",
                                            )
                                    for bk in _CJ_BOOL_KEYS:
                                        if bk in sec_l:
                                            bv = sec_l[bk]
                                            if bk in ("verify_incoming", "verify_incoming_rpc"):
                                                s_vi = True
                                            elif bk == "verify_outgoing":
                                                s_vo = True
                                            elif bk == "verify_server_hostname":
                                                s_vsh = True
                                            if bv is not True:
                                                _emit_b34_cs(
                                                    cs_seen_j,
                                                    _cj_ln(bk),
                                                    "CRITICAL",
                                                    "Zero-Trust mTLS / HashiCorp Consul Connect / Plan B Wave B3.4",
                                                    f"Consul JSON `{sec_name}` disables mandatory verification (`{bk}: {bv!r}`).",
                                                    f'Set `"{bk}": true` (`consul_connect_mtls_p384.hcl`).',
                                                    "consul-mtls-verify-disabled",
                                                    k_id=f"j_{bk}_{sec_name}",
                                                )
                                    return s_min, s_vi, s_vo, s_vsh

                                t_min, t_vi, t_vo, t_vsh = _audit_cj_tls_section(cj_keys_l, "root")
                                has_tls_j = isinstance(cj_keys_l.get("tls"), dict)
                                if has_tls_j:
                                    tls_obj = {str(k).lower(): v for k, v in cj_keys_l["tls"].items()}
                                    if isinstance(tls_obj.get("defaults"), dict):
                                        dm, dvi, dvo, dvsh = _audit_cj_tls_section(tls_obj["defaults"], "tls.defaults")
                                        t_min = t_min or dm
                                        t_vi = t_vi or dvi
                                        t_vo = t_vo or dvo
                                        t_vsh = t_vsh or dvsh
                                    if isinstance(tls_obj.get("internal_rpc"), dict):
                                        _rm, _rvi, _rvo, rvsh = _audit_cj_tls_section(tls_obj["internal_rpc"], "tls.internal_rpc")
                                        t_vsh = t_vsh or rvsh
                                    for extra_s in ("https", "grpc"):
                                        if isinstance(tls_obj.get(extra_s), dict):
                                            # Audit weak values inside https/grpc without letting them satisfy defaults/internal_rpc!
                                            _audit_cj_tls_section(tls_obj[extra_s], f"tls.{extra_s}")

                                has_conn_j = isinstance(cj_keys_l.get("connect"), dict)
                                if (has_tls_j or has_conn_j) and not t_min:
                                    _emit_b34_cs(
                                        cs_seen_j,
                                        _cj_ln("tls") if has_tls_j else _cj_ln("connect"),
                                        "HIGH",
                                        "NSA PP-26-4956 Action 2 / HashiCorp Consul Connect / Plan B Wave B3.4",
                                        'Consul JSON omits `tls.defaults.tls_min_version: "TLSv1_3"` (defaults to `TLSv1_2`).',
                                        'Set `"tls_min_version": "TLSv1_3"` under `tls.defaults` (`consul_connect_mtls_p384.hcl`).',
                                        "consul-tls-legacy-version",
                                        k_id="j_tmin_omitted",
                                    )
                                if has_tls_j and not t_vi:
                                    _emit_b34_cs(
                                        cs_seen_j,
                                        _cj_ln("tls"),
                                        "CRITICAL",
                                        "Zero-Trust mTLS / HashiCorp Consul Connect / Plan B Wave B3.4",
                                        "Consul JSON `tls.defaults` omits `verify_incoming: true`.",
                                        'Set `"verify_incoming": true` under `tls.defaults` (`consul_connect_mtls_p384.hcl`).',
                                        "consul-mtls-verify-disabled",
                                        k_id="j_vi_omitted",
                                    )
                                if has_tls_j and not t_vo:
                                    _emit_b34_cs(
                                        cs_seen_j,
                                        _cj_ln("tls"),
                                        "CRITICAL",
                                        "Zero-Trust mTLS / HashiCorp Consul Connect / Plan B Wave B3.4",
                                        "Consul JSON `tls.defaults` omits `verify_outgoing: true`.",
                                        'Set `"verify_outgoing": true` under `tls.defaults` (`consul_connect_mtls_p384.hcl`).',
                                        "consul-mtls-verify-disabled",
                                        k_id="j_vo_omitted",
                                    )
                                if has_tls_j and not t_vsh:
                                    _emit_b34_cs(
                                        cs_seen_j,
                                        _cj_ln("tls"),
                                        "CRITICAL",
                                        "Zero-Trust mTLS / HashiCorp Consul Connect / Plan B Wave B3.4",
                                        "Consul JSON omits `tls.internal_rpc.verify_server_hostname: true`.",
                                        'Set `"verify_server_hostname": true` under `tls.internal_rpc` (`consul_connect_mtls_p384.hcl`).',
                                        "consul-mtls-verify-disabled",
                                        k_id="j_vsh_omitted",
                                    )
                                if has_conn_j:
                                    conn_obj = {str(k).lower(): v for k, v in cj_keys_l["connect"].items()}
                                    c_en = conn_obj.get("enabled")
                                    c_prov = str(conn_obj.get("ca_provider", "") or "").strip().lower()
                                    if isinstance(conn_obj.get("ca_config"), dict):
                                        cac_o = {str(k).lower(): v for k, v in conn_obj["ca_config"].items()}
                                        _eval_consul_ca_cfg(
                                            cs_seen_j,
                                            cac_o.get("private_key_type"),
                                            cac_o.get("private_key_bits"),
                                            _cj_ln("private_key_bits") if "private_key_bits" in cac_o else _cj_ln("ca_config"),
                                        )
                                    elif c_en is not False and c_prov in ("", "consul"):
                                        _emit_b34_cs(
                                            cs_seen_j,
                                            _cj_ln("connect"),
                                            "HIGH",
                                            "NSA PP-26-4956 Action 3 / Chrome 164 / Consul Connect / Plan B Wave B3.4",
                                            "Consul JSON `connect` enables built-in CA without `ca_config` (silently defaults to EC P-256).",
                                            'Add `"ca_config": {"private_key_type": "ec", "private_key_bits": 384}` (`consul_connect_mtls_p384.hcl`).',
                                            "consul-weak-ca-key",
                                            k_id="j_cac_omitted",
                                        )

            if path.suffix.lower() in {".yml", ".yaml"}:
                # RT-B34-H4: Check both cleartext `http://` AND `ws://` (strict loopback allowlist only!)
                _B34_LOOPBACK_CLEAR_RE = re.compile(
                    r"^(?:http|ws)://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:/|$)",
                    re.IGNORECASE,
                )
                for b34_doc in b14_docs:
                    # Strip YAML 1.2 block scalars (`|` / `>` / `|2-` / `>-2`) before auditing
                    b34_clean_doc: List[Tuple[int, str]] = []
                    bs_ind_34: Optional[int] = None
                    for bln, bact in b34_doc:
                        st_34 = bact.strip()
                        if bs_ind_34 is not None:
                            if not st_34:
                                continue
                            ci_34 = len(bact) - len(bact.lstrip(" \t"))
                            if ci_34 > bs_ind_34:
                                continue
                            bs_ind_34 = None
                        b34_clean_doc.append((bln, bact))
                        if re.match(r"^\s*[^:#]+:\s*[|>](?:[+-]\d*|\d+[+-]?)?\s*$", bact):
                            bs_ind_34 = len(bact) - len(bact.lstrip(" \t"))

                    if not b34_clean_doc:
                        continue
                    b34_joined = "\n".join(a for _, a in b34_clean_doc)
                    b34_evs = iter_yaml_key_path_events(b34_clean_doc)
                    d34_kind = ""
                    d34_api = ""
                    d34_kind_ln = 0
                    for bln, ep, ev, _ii in b34_evs:
                        if ep == ("kind",):
                            d34_kind = ev.strip().strip("\"'").strip().lower()
                            d34_kind_ln = bln
                        elif ep == ("apiversion",):
                            d34_api = ev.strip().strip("\"'").strip().lower()
                    d34_first_ln = b34_clean_doc[0][0]

                    # 2. Cloudflare Zero Trust Tunnel (`cloudflared`) YAML (RT-B34-H4 & RT-B34-L2-M2: exclude Helm values.yaml!)
                    has_cf_tunnel_key = bool(re.search(r'^\s*["\']?tunnel["\']?\s*:', b34_joined, re.IGNORECASE | re.MULTILINE))
                    has_cf_ingress = bool(re.search(r'^\s*["\']?ingress["\']?\s*:', b34_joined, re.IGNORECASE | re.MULTILINE))
                    has_cf_origin_req = bool(re.search(r'^\s*["\']?originRequest["\']?\s*:', b34_joined, re.IGNORECASE | re.MULTILINE))
                    has_cf_aux = bool(
                        re.search(
                            r'^\s*(?:-\s+)?["\']?(?:credentials-file|noTLSVerify|service|hostname|originServerName|caPool)["\']?\s*:',
                            b34_joined,
                            re.IGNORECASE | re.MULTILINE,
                        )
                    )
                    has_cf_ingress_items = any(
                        ep in (("ingress", "service"), ("ingress", "notlsverify"))
                        or (len(ep) >= 2 and ep[0] == "ingress" and ep[1] == "originrequest")
                        for _, ep, _, _ in b34_evs
                    )
                    is_cf_tunnel_doc = (
                        not d34_api
                        and not d34_kind
                        and (
                            (has_cf_tunnel_key and (has_cf_ingress or has_cf_origin_req or has_cf_aux))
                            or (has_cf_origin_req and (has_cf_ingress or has_cf_aux))
                            or (has_cf_ingress and has_cf_ingress_items)
                        )
                    )
                    if is_cf_tunnel_doc:
                        cf_t_seen: set = set()
                        for bln, ep, ev, _ii in b34_evs:
                            ev_raw = ev.strip()
                            is_quoted_cf = len(ev_raw) >= 2 and ev_raw[0] in ('"', "'") and ev_raw[-1] == ev_raw[0]
                            ev_clean = ev_raw.strip("\"'").strip()
                            ev_l = ev_clean.lower()
                            if ep and ep[-1] == "notlsverify":
                                # RT-B34-H4: Strict unquoted YAML boolean `false` only (Go cloudflared rejects quoted `"false"`!)
                                if is_quoted_cf or ev_l != "false":
                                    if ("notlsverify", bln) not in cf_t_seen:
                                        cf_t_seen.add(("notlsverify", bln))
                                        findings.append(
                                            AuditFinding(
                                                rule_id="ztna-mesh-cni-encryption-weak",
                                                severity="CRITICAL",
                                                standard="Zero-Trust Origin TLS / Cloudflare Tunnel (cloudflared) / Plan B Wave B3.4",
                                                location=f"{rel}:{bln}",
                                                summary=f"Cloudflare Tunnel (`cloudflared`) sets unsafe/invalid `noTLSVerify: {ev_raw}` (must be unquoted `false`).",
                                                remediation="Enforce `noTLSVerify: false` with `caPool` and `originServerName` (`cloudflared_tunnel_tls13_ztna.yaml`).",
                                                matched_token="cloudflared-no-tls-verify-enabled",
                                            )
                                        )
                            elif ep and ep[-1] == "service":
                                if re.match(r"^(?:http|ws)://", ev_clean, re.IGNORECASE) and not _B34_LOOPBACK_CLEAR_RE.match(ev_clean):
                                    if ("cleartext", bln) not in cf_t_seen:
                                        cf_t_seen.add(("cleartext", bln))
                                        findings.append(
                                            AuditFinding(
                                                rule_id="ztna-mesh-cni-encryption-weak",
                                                severity="HIGH",
                                                standard="NSA PP-26-4956 Action 2 / Cloudflare Tunnel (cloudflared) / Plan B Wave B3.4",
                                                location=f"{rel}:{bln}",
                                                summary=f"Cloudflare Tunnel (`cloudflared`) routes to cleartext non-loopback origin `{ev_clean}`.",
                                                remediation="Terminate TLS 1.3 at the origin (`service: https://...` or `wss://...`) with `noTLSVerify: false` (`cloudflared_tunnel_tls13_ztna.yaml`).",
                                                matched_token="cloudflared-cleartext-origin",
                                            )
                                        )
                        # Catch bare implicit-null / flow-map `noTLSVerify:` and ONLY actual unquoted YAML flow-maps (RT-B34-H6: never quoted string scalars!)
                        for bln, bact in b34_clean_doc:
                            if re.match(r'^\s*(?:-\s+)?["\']?noTLSVerify["\']?\s*:\s*(\{.*\})?\s*$', bact, re.IGNORECASE):
                                if ("notlsverify", bln) not in cf_t_seen:
                                    cf_t_seen.add(("notlsverify", bln))
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ztna-mesh-cni-encryption-weak",
                                            severity="CRITICAL",
                                            standard="Zero-Trust Origin TLS / Cloudflare Tunnel (cloudflared) / Plan B Wave B3.4",
                                            location=f"{rel}:{bln}",
                                            summary="Cloudflare Tunnel (`cloudflared`) sets implicit-null or flow-map `noTLSVerify:` (fail-closed rejection).",
                                            remediation="Explicitly set `noTLSVerify: false` (`cloudflared_tunnel_tls13_ztna.yaml`).",
                                            matched_token="cloudflared-no-tls-verify-enabled",
                                        )
                                    )
                            # RT-B34-H6: Only inspect YAML flow-maps where `{`/`[` begins the unquoted value (not `description: "Never set {noTLSVerify: true}"`)!
                            m_flow_line = re.match(
                                r'^\s*(?:-\s+(?=\{)|["\']?(?:originRequest|ingress)["\']?\s*:\s*(?=[\{\[]))(.*)$',
                                bact,
                                re.IGNORECASE,
                            )
                            if m_flow_line:
                                flow_body = m_flow_line.group(1)
                                m_flow_ntv = re.search(
                                    r'["\']?noTLSVerify["\']?\s*:\s*([^,\}\]]+)',
                                    flow_body,
                                    re.IGNORECASE,
                                )
                                if m_flow_ntv:
                                    ntv_fv = m_flow_ntv.group(1).strip()
                                    if ntv_fv.lower() != "false" and ("notlsverify", bln) not in cf_t_seen:
                                        cf_t_seen.add(("notlsverify", bln))
                                        findings.append(
                                            AuditFinding(
                                                rule_id="ztna-mesh-cni-encryption-weak",
                                                severity="CRITICAL",
                                                standard="Zero-Trust Origin TLS / Cloudflare Tunnel (cloudflared) / Plan B Wave B3.4",
                                                location=f"{rel}:{bln}",
                                                summary=f"Cloudflare Tunnel (`cloudflared`) inline flow-map sets unsafe/invalid `noTLSVerify: {ntv_fv}`.",
                                                remediation="Enforce `noTLSVerify: false` (`cloudflared_tunnel_tls13_ztna.yaml`).",
                                                matched_token="cloudflared-no-tls-verify-enabled",
                                            )
                                        )
                                for m_flow_svc in re.finditer(
                                    r'["\']?service["\']?\s*:\s*["\']?((?:http|ws)://[^\s"\',\}\]]+)["\']?',
                                    flow_body,
                                    re.IGNORECASE,
                                ):
                                    if not _B34_LOOPBACK_CLEAR_RE.match(m_flow_svc.group(1)) and ("cleartext", bln) not in cf_t_seen:
                                        cf_t_seen.add(("cleartext", bln))
                                        findings.append(
                                            AuditFinding(
                                                rule_id="ztna-mesh-cni-encryption-weak",
                                                severity="HIGH",
                                                standard="NSA PP-26-4956 Action 2 / Cloudflare Tunnel (cloudflared) / Plan B Wave B3.4",
                                                location=f"{rel}:{bln}",
                                                summary=f"Cloudflare Tunnel (`cloudflared`) inline flow-map routes to cleartext origin `{m_flow_svc.group(1)}`.",
                                                remediation="Use `https://` / `wss://` origin transport with `noTLSVerify: false` (`cloudflared_tunnel_tls13_ztna.yaml`).",
                                                matched_token="cloudflared-cleartext-origin",
                                            )
                                        )

                    # 3. CNCF Calico `FelixConfiguration` WireGuard CNI Encryption
                    if "projectcalico.org/" in d34_api and d34_kind == "felixconfiguration":
                        cal_wg_true = False
                        cal_wg_flagged = False
                        cal_wg6_flagged_lns: set = set()
                        cal_eth_flagged_lns: set = set()
                        for bln, ep, ev, _ii in b34_evs:
                            if not ep or ep[0] == "metadata":
                                continue
                            ev_raw = ev.strip()
                            is_quoted_v = len(ev_raw) >= 2 and ev_raw[0] in ('"', "'") and ev_raw[-1] == ev_raw[0]
                            ev_clean = ev_raw.strip("\"'").strip()
                            ev_l = ev_clean.lower()
                            if ep == ("spec", "wireguardenabled"):
                                if not is_quoted_v and ev_l == "true":
                                    cal_wg_true = True
                                else:
                                    cal_wg_flagged = True
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ztna-mesh-cni-encryption-weak",
                                            severity="HIGH",
                                            standard="CIS Kubernetes Benchmark / CNCF Calico WireGuard / Plan B Wave B3.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"Calico `FelixConfiguration` fails to enforce unquoted boolean `spec.wireguardEnabled: true` (got `{ev_raw}`).",
                                            remediation="Set `spec.wireguardEnabled: true` (`calico_wireguard_encryption_policy.yaml`).",
                                            matched_token="calico-wireguard-disabled",
                                        )
                                    )
                            elif ep == ("spec", "wireguardenabledv6"):
                                # RT-B34-H5: Explicitly configured `wireguardEnabledV6` MUST be unquoted boolean `true`!
                                if is_quoted_v or ev_l != "true":
                                    cal_wg6_flagged_lns.add(bln)
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ztna-mesh-cni-encryption-weak",
                                            severity="HIGH",
                                            standard="CIS Kubernetes Benchmark / CNCF Calico WireGuard IPv6 / Plan B Wave B3.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"Calico `FelixConfiguration` disables or invalidates IPv6 WireGuard `spec.wireguardEnabledV6: {ev_raw}` (leaves IPv6 pod traffic unencrypted).",
                                            remediation="Set `spec.wireguardEnabledV6: true` (`calico_wireguard_encryption_policy.yaml`).",
                                            matched_token="calico-wireguard-disabled",
                                        )
                                    )
                            elif ep == ("spec", "defaultendpointtohostaction"):
                                if ev_l not in ("drop", "return"):
                                    cal_eth_flagged_lns.add(bln)
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ztna-mesh-cni-encryption-weak",
                                            severity="HIGH",
                                            standard="CIS Kubernetes Benchmark / CNCF Calico / Plan B Wave B3.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"Calico `FelixConfiguration` sets permissive/invalid `spec.defaultEndpointToHostAction: {ev_raw}` (allows pod-to-host lateral movement).",
                                            remediation="Set `spec.defaultEndpointToHostAction: Drop` (`calico_wireguard_encryption_policy.yaml`).",
                                            matched_token="calico-endpoint-to-host-accept",
                                        )
                                    )
                        # Catch bare implicit-null / flow-map keys outside `metadata:`
                        in_cal_meta = False
                        for bln, bact in b34_clean_doc:
                            if bact.strip() and not bact.startswith((" ", "\t")):
                                in_cal_meta = bool(re.match(r'^["\']?metadata["\']?\s*:', bact, re.IGNORECASE))
                            if in_cal_meta:
                                continue
                            if re.match(r'^\s*["\']?wireguardEnabled["\']?\s*:\s*(\{.*\})?\s*$', bact, re.IGNORECASE):
                                cal_wg_flagged = True
                                findings.append(
                                    AuditFinding(
                                        rule_id="ztna-mesh-cni-encryption-weak",
                                        severity="HIGH",
                                        standard="CIS Kubernetes Benchmark / CNCF Calico WireGuard / Plan B Wave B3.4",
                                        location=f"{rel}:{bln}",
                                        summary="Calico `FelixConfiguration` sets implicit-null or flow-map `wireguardEnabled:` (defaults to disabled).",
                                        remediation="Set `spec.wireguardEnabled: true` (`calico_wireguard_encryption_policy.yaml`).",
                                        matched_token="calico-wireguard-disabled",
                                    )
                                )
                            if (
                                re.match(r'^\s*["\']?wireguardEnabledV6["\']?\s*:\s*(\{.*\})?\s*$', bact, re.IGNORECASE)
                                and bln not in cal_wg6_flagged_lns
                            ):
                                cal_wg6_flagged_lns.add(bln)
                                findings.append(
                                    AuditFinding(
                                        rule_id="ztna-mesh-cni-encryption-weak",
                                        severity="HIGH",
                                        standard="CIS Kubernetes Benchmark / CNCF Calico WireGuard IPv6 / Plan B Wave B3.4",
                                        location=f"{rel}:{bln}",
                                        summary="Calico `FelixConfiguration` sets implicit-null or flow-map `wireguardEnabledV6:` (defaults to disabled).",
                                        remediation="Set `spec.wireguardEnabledV6: true` (`calico_wireguard_encryption_policy.yaml`).",
                                        matched_token="calico-wireguard-disabled",
                                    )
                                )
                            if (
                                re.match(r'^\s*["\']?defaultEndpointToHostAction["\']?\s*:\s*(\{.*\})?\s*$', bact, re.IGNORECASE)
                                and bln not in cal_eth_flagged_lns
                            ):
                                cal_eth_flagged_lns.add(bln)
                                findings.append(
                                    AuditFinding(
                                        rule_id="ztna-mesh-cni-encryption-weak",
                                        severity="HIGH",
                                        standard="CIS Kubernetes Benchmark / CNCF Calico / Plan B Wave B3.4",
                                        location=f"{rel}:{bln}",
                                        summary="Calico `FelixConfiguration` sets implicit-null or flow-map `defaultEndpointToHostAction:`.",
                                        remediation="Set `spec.defaultEndpointToHostAction: Drop` (`calico_wireguard_encryption_policy.yaml`).",
                                        matched_token="calico-endpoint-to-host-accept",
                                    )
                                )
                        # In Calico FelixConfiguration, omitted `wireguardEnabled` defaults to false!
                        if not cal_wg_true and not cal_wg_flagged:
                            findings.append(
                                AuditFinding(
                                    rule_id="ztna-mesh-cni-encryption-weak",
                                    severity="HIGH",
                                    standard="CIS Kubernetes Benchmark / CNCF Calico WireGuard / Plan B Wave B3.4",
                                    location=f"{rel}:{d34_kind_ln or d34_first_ln}",
                                    summary="Calico `FelixConfiguration` omits `spec.wireguardEnabled: true` (pod-to-pod node encryption defaults to disabled).",
                                    remediation="Explicitly set `spec.wireguardEnabled: true` (`calico_wireguard_encryption_policy.yaml`).",
                                    matched_token="calico-wireguard-disabled",
                                )
                            )

                    # 4. Nebula Zero-Trust Overlay Mesh YAML (RT-B34-M1: aligned context markers with Rule 24!)
                    is_nebula_doc = (
                        not d34_api
                        and not d34_kind
                        and bool(re.search(r'^\s*["\']?pki["\']?\s*:', b34_joined, re.IGNORECASE | re.MULTILINE))
                        and bool(
                            re.search(
                                r'^\s*["\']?(?:lighthouse|punchy|tun|listen|firewall)["\']?\s*:',
                                b34_joined,
                                re.IGNORECASE | re.MULTILINE,
                            )
                        )
                    )
                    if is_nebula_doc:
                        neb_disc_true = False
                        neb_disc_flagged = False
                        neb_in_act_flagged_lns: set = set()
                        neb_cipher_flagged_lns: set = set()
                        neb_pki_ln = 0
                        for bln, ep, ev, _ii in b34_evs:
                            if ep and ep[0] == "pki" and not neb_pki_ln:
                                neb_pki_ln = bln
                            ev_raw = ev.strip()
                            is_quoted_v = len(ev_raw) >= 2 and ev_raw[0] in ('"', "'") and ev_raw[-1] == ev_raw[0]
                            ev_clean = ev_raw.strip("\"'").strip()
                            ev_l = ev_clean.lower()
                            if ep == ("pki", "disconnect_invalid"):
                                if not is_quoted_v and ev_l == "true":
                                    neb_disc_true = True
                                else:
                                    neb_disc_flagged = True
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ztna-mesh-cni-encryption-weak",
                                            severity="HIGH",
                                            standard="Zero-Trust Certificate Revocation / Nebula Mesh / Plan B Wave B3.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"Nebula mesh fails to enforce unquoted boolean `pki.disconnect_invalid: true` (got `{ev_raw}`; expired/revoked hosts remain connected).",
                                            remediation="Set `pki.disconnect_invalid: true` (`nebula_mesh_p384_overlay.yaml`).",
                                            matched_token="nebula-disconnect-invalid-disabled",
                                        )
                                    )
                            elif ep == ("firewall", "inbound_action"):
                                if ev_l not in ("drop", "reject"):
                                    neb_in_act_flagged_lns.add(bln)
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ztna-mesh-cni-encryption-weak",
                                            severity="CRITICAL",
                                            standard="Zero-Trust Mesh Default-Deny / Nebula / Plan B Wave B3.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"Nebula firewall sets permissive/invalid `firewall.inbound_action: {ev_raw}` (must be `drop` or `reject`).",
                                            remediation="Enforce `firewall.inbound_action: drop` with explicit least-privilege inbound rules (`nebula_mesh_p384_overlay.yaml`).",
                                            matched_token="nebula-firewall-inbound-allow",
                                        )
                                    )
                            elif ep == ("cipher",):
                                if ev_l not in ("aes", "chachapoly"):
                                    neb_cipher_flagged_lns.add(bln)
                                    findings.append(
                                        AuditFinding(
                                            rule_id="ztna-mesh-cni-encryption-weak",
                                            severity="HIGH",
                                            standard="CNSA 2.0 AEAD / Nebula Mesh / Plan B Wave B3.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"Nebula mesh configures unapproved/weak `cipher: {ev_raw}` (must be `aes` or `chachapoly`).",
                                            remediation="Set `cipher: aes` (AES-256-GCM) or `chachapoly` (`nebula_mesh_p384_overlay.yaml`).",
                                            matched_token="nebula-weak-cipher",
                                        )
                                    )

                        # Bare implicit-null / flow-map checks & hardened wildcard `firewall.inbound` rule parser (RT-B34-H2, H6, L2-H2)
                        _NEB_WILD_PORTS = frozenset({"any", "*", "0-65535", "1-65535"})
                        in_fw_sec = False
                        fw_indent = -1
                        in_fw_inbound = False
                        in_fw_inbound_flow_list = False
                        fw_in_indent = -1
                        cur_rule_ln = 0
                        rule_item_indent = -1
                        cur_rule_port_any = False
                        cur_rule_src_any = False
                        in_rule_groups = False
                        rule_groups_indent = -1
                        neb_wild_seen: set = set()

                        def _split_top_commas_b34(raw_s: str) -> List[str]:
                            """Split on commas at bracket/brace depth 0 outside quotes (RT-B34-L2-H2)."""
                            parts_c: List[str] = []
                            buf_c: List[str] = []
                            bd_c = 0
                            bk_c = 0
                            in_sq = False
                            in_dq = False
                            esc_c = False
                            for ch_c in raw_s:
                                if esc_c:
                                    buf_c.append(ch_c)
                                    esc_c = False
                                    continue
                                if ch_c == "\\" and (in_sq or in_dq):
                                    buf_c.append(ch_c)
                                    esc_c = True
                                    continue
                                if ch_c == "'" and not in_dq:
                                    in_sq = not in_sq
                                elif ch_c == '"' and not in_sq:
                                    in_dq = not in_dq
                                elif not in_sq and not in_dq:
                                    if ch_c == "{":
                                        bd_c += 1
                                    elif ch_c == "}":
                                        bd_c = max(0, bd_c - 1)
                                    elif ch_c == "[":
                                        bk_c += 1
                                    elif ch_c == "]":
                                        bk_c = max(0, bk_c - 1)
                                    elif ch_c == "," and bd_c == 0 and bk_c == 0:
                                        parts_c.append("".join(buf_c))
                                        buf_c = []
                                        continue
                                buf_c.append(ch_c)
                            if buf_c:
                                parts_c.append("".join(buf_c))
                            return parts_c

                        def _groups_list_has_any(raw_list_str: str) -> bool:
                            # RT-B34-H6: Strict item-level parsing inside `[...]` so `company-prod` NEVER matches `any`!
                            s_g = raw_list_str.strip()
                            if s_g.startswith("["):
                                s_g = s_g[1:]
                            if s_g.endswith("]"):
                                s_g = s_g[:-1]
                            for part_g in s_g.split(","):
                                item_g = part_g.strip().strip("\"'").strip().lower()
                                if item_g in ("any", "*"):
                                    return True
                            return False

                        def _check_neb_flow_map_obj(obj_str: str, ln_f: int) -> None:
                            if ln_f in neb_wild_seen:
                                return
                            p_any = False
                            s_any = False
                            mp_f = re.search(r'["\']?port["\']?\s*:\s*["\']?([A-Za-z0-9_*-]+)["\']?', obj_str, re.IGNORECASE)
                            if mp_f and mp_f.group(1).strip().lower() in _NEB_WILD_PORTS:
                                p_any = True
                            mh_f = re.search(r'["\']?(?:host|group)["\']?\s*:\s*["\']?([A-Za-z0-9_*-]+)["\']?', obj_str, re.IGNORECASE)
                            if mh_f and mh_f.group(1).strip().lower() in ("any", "*"):
                                s_any = True
                            mc_f = re.search(r'["\']?cidr["\']?\s*:\s*["\']?(0\.0\.0\.0/0|::/0)["\']?', obj_str, re.IGNORECASE)
                            if mc_f:
                                s_any = True
                            mg_f = re.search(r'["\']?groups["\']?\s*:\s*(\[[^\]]*\])', obj_str, re.IGNORECASE)
                            if mg_f and _groups_list_has_any(mg_f.group(1)):
                                s_any = True
                            if p_any and s_any:
                                neb_wild_seen.add(ln_f)
                                findings.append(
                                    AuditFinding(
                                        rule_id="ztna-mesh-cni-encryption-weak",
                                        severity="HIGH",
                                        standard="Zero-Trust Least-Privilege / Nebula Firewall / Plan B Wave B3.4",
                                        location=f"{rel}:{ln_f}",
                                        summary="Nebula `firewall.inbound` flow rule allows wildcard port (`any`/`0-65535`) from `host: any`/`group: any`/`0.0.0.0/0`.",
                                        remediation="Restrict inbound rules to explicit ports and named security `groups` (`nebula_mesh_p384_overlay.yaml`).",
                                        matched_token="nebula-firewall-wildcard-inbound",
                                    )
                                )

                        def _scan_neb_inline_inbound(rhs_str: str, ln_f: int) -> None:
                            # RT-B34-H2: Parse inline `inbound: [{port: any, host: any}, ...]`
                            for m_obj in re.finditer(r"\{[^{}]*\}", rhs_str):
                                _check_neb_flow_map_obj(m_obj.group(0), ln_f)

                        def _flush_neb_rule() -> None:
                            nonlocal cur_rule_ln, rule_item_indent, cur_rule_port_any, cur_rule_src_any, in_rule_groups, rule_groups_indent
                            if cur_rule_ln and cur_rule_port_any and cur_rule_src_any and cur_rule_ln not in neb_wild_seen:
                                neb_wild_seen.add(cur_rule_ln)
                                findings.append(
                                    AuditFinding(
                                        rule_id="ztna-mesh-cni-encryption-weak",
                                        severity="HIGH",
                                        standard="Zero-Trust Least-Privilege / Nebula Firewall / Plan B Wave B3.4",
                                        location=f"{rel}:{cur_rule_ln}",
                                        summary="Nebula `firewall.inbound` rule allows wildcard port (`any`/`0-65535`) from `host: any`/`group: any`/`0.0.0.0/0`.",
                                        remediation="Restrict inbound rules to explicit ports and named security `groups` (`nebula_mesh_p384_overlay.yaml`).",
                                        matched_token="nebula-firewall-wildcard-inbound",
                                    )
                                )
                            cur_rule_ln = 0
                            rule_item_indent = -1
                            cur_rule_port_any = False
                            cur_rule_src_any = False
                            in_rule_groups = False
                            rule_groups_indent = -1

                        for bln, bact in b34_clean_doc:
                            if not bact.strip():
                                continue
                            ind_n = len(bact) - len(bact.lstrip(" "))
                            st_n = bact.lstrip(" ")

                            if re.match(r'^["\']?pki["\']?\s*:', st_n, re.IGNORECASE) and ind_n == 0 and not neb_pki_ln:
                                neb_pki_ln = bln
                            if re.match(r'^["\']?disconnect_invalid["\']?\s*:\s*(\{.*\})?\s*$', st_n, re.IGNORECASE):
                                neb_disc_flagged = True
                                findings.append(
                                    AuditFinding(
                                        rule_id="ztna-mesh-cni-encryption-weak",
                                        severity="HIGH",
                                        standard="Zero-Trust Certificate Revocation / Nebula Mesh / Plan B Wave B3.4",
                                        location=f"{rel}:{bln}",
                                        summary="Nebula `pki.disconnect_invalid:` is implicit-null or flow-map (defaults to false).",
                                        remediation="Set `pki.disconnect_invalid: true` (`nebula_mesh_p384_overlay.yaml`).",
                                        matched_token="nebula-disconnect-invalid-disabled",
                                    )
                                )
                            if (
                                re.match(r'^["\']?inbound_action["\']?\s*:\s*(\{.*\})?\s*$', st_n, re.IGNORECASE)
                                and bln not in neb_in_act_flagged_lns
                            ):
                                neb_in_act_flagged_lns.add(bln)
                                findings.append(
                                    AuditFinding(
                                        rule_id="ztna-mesh-cni-encryption-weak",
                                        severity="CRITICAL",
                                        standard="Zero-Trust Mesh Default-Deny / Nebula / Plan B Wave B3.4",
                                        location=f"{rel}:{bln}",
                                        summary="Nebula `firewall.inbound_action:` is implicit-null or flow-map (fail-closed rejection).",
                                        remediation="Set `firewall.inbound_action: drop` (`nebula_mesh_p384_overlay.yaml`).",
                                        matched_token="nebula-firewall-inbound-allow",
                                    )
                                )
                            if (
                                ind_n == 0
                                and re.match(r'^["\']?cipher["\']?\s*:\s*(\{.*\})?\s*$', st_n, re.IGNORECASE)
                                and bln not in neb_cipher_flagged_lns
                            ):
                                neb_cipher_flagged_lns.add(bln)
                                findings.append(
                                    AuditFinding(
                                        rule_id="ztna-mesh-cni-encryption-weak",
                                        severity="HIGH",
                                        standard="CNSA 2.0 AEAD / Nebula Mesh / Plan B Wave B3.4",
                                        location=f"{rel}:{bln}",
                                        summary="Nebula top-level `cipher:` is implicit-null or flow-map.",
                                        remediation="Set `cipher: aes` or `chachapoly` (`nebula_mesh_p384_overlay.yaml`).",
                                        matched_token="nebula-weak-cipher",
                                    )
                                )

                            # Track `firewall:` (including inline `firewall: {inbound_action: allow, inbound: [...]}`)
                            if ind_n == 0:
                                _flush_neb_rule()
                                in_fw_inbound = False
                                in_fw_inbound_flow_list = False
                                m_fw_hdr = re.match(r'^["\']?firewall["\']?\s*:\s*(.*)$', st_n, re.IGNORECASE)
                                in_fw_sec = bool(m_fw_hdr)
                                fw_indent = 0 if in_fw_sec else -1
                                if m_fw_hdr and m_fw_hdr.group(1).strip().startswith("{"):
                                    fw_flow = m_fw_hdr.group(1).strip()
                                    m_fwa = re.search(r'["\']?inbound_action["\']?\s*:\s*["\']?([^,\}\s"\']+)["\']?', fw_flow, re.IGNORECASE)
                                    if m_fwa and m_fwa.group(1).strip().lower() not in ("drop", "reject") and bln not in neb_in_act_flagged_lns:
                                        neb_in_act_flagged_lns.add(bln)
                                        findings.append(
                                            AuditFinding(
                                                rule_id="ztna-mesh-cni-encryption-weak",
                                                severity="CRITICAL",
                                                standard="Zero-Trust Mesh Default-Deny / Nebula / Plan B Wave B3.4",
                                                location=f"{rel}:{bln}",
                                                summary=f"Nebula inline flow `firewall.inbound_action: {m_fwa.group(1)}` is permissive/invalid.",
                                                remediation="Enforce `firewall.inbound_action: drop` (`nebula_mesh_p384_overlay.yaml`).",
                                                matched_token="nebula-firewall-inbound-allow",
                                            )
                                        )
                                    m_fwi = re.search(r'["\']?inbound["\']?\s*:\s*(\[.*\])', fw_flow, re.IGNORECASE)
                                    if m_fwi:
                                        _scan_neb_inline_inbound(m_fwi.group(1), bln)
                                continue
                            if not in_fw_sec:
                                continue
                            # RT-B34-L2-H2: Handle multiline flow-list `inbound: [\n  {port: any, host: any}\n]`
                            if in_fw_inbound_flow_list:
                                if "{" in st_n and "}" in st_n:
                                    _scan_neb_inline_inbound(st_n, bln)
                                elif st_n.startswith("{"):
                                    _flush_neb_rule()
                                    cur_rule_ln = bln
                                    rule_item_indent = ind_n
                                    inner_fl = st_n[1:].strip().rstrip("}").strip()
                                    if inner_fl:
                                        for seg_eval in _split_top_commas_b34(inner_fl):
                                            seg_s = seg_eval.strip().rstrip(",}").strip()
                                            m_kv_n = re.match(r'^["\']?([A-Za-z0-9_-]+)["\']?\s*:\s*(.*)$', seg_s)
                                            if m_kv_n:
                                                rk = m_kv_n.group(1).lower()
                                                rv = m_kv_n.group(2).strip().rstrip(",}").strip()
                                                rv_c = rv.strip("\"'").strip().lower()
                                                if rk == "port" and rv_c in _NEB_WILD_PORTS:
                                                    cur_rule_port_any = True
                                                elif rk in ("host", "group") and rv_c in ("any", "*"):
                                                    cur_rule_src_any = True
                                                elif rk == "cidr" and rv_c in ("0.0.0.0/0", "::/0"):
                                                    cur_rule_src_any = True
                                                elif rk == "groups" and rv.startswith("[") and _groups_list_has_any(rv):
                                                    cur_rule_src_any = True
                                elif cur_rule_ln:
                                    if re.match(r"^[\}\],\s]+$", st_n):
                                        _flush_neb_rule()
                                    else:
                                        for seg_eval in _split_top_commas_b34(st_n.rstrip("}]").strip()):
                                            seg_s = seg_eval.strip().rstrip(",}").strip()
                                            m_kv_n = re.match(r'^["\']?([A-Za-z0-9_-]+)["\']?\s*:\s*(.*)$', seg_s)
                                            if m_kv_n:
                                                rk = m_kv_n.group(1).lower()
                                                rv = m_kv_n.group(2).strip().rstrip(",}").strip()
                                                rv_c = rv.strip("\"'").strip().lower()
                                                if rk == "port" and rv_c in _NEB_WILD_PORTS:
                                                    cur_rule_port_any = True
                                                elif rk in ("host", "group") and rv_c in ("any", "*"):
                                                    cur_rule_src_any = True
                                                elif rk == "cidr" and rv_c in ("0.0.0.0/0", "::/0"):
                                                    cur_rule_src_any = True
                                                elif rk == "groups" and rv.startswith("[") and _groups_list_has_any(rv):
                                                    cur_rule_src_any = True
                                        if "}" in st_n:
                                            _flush_neb_rule()
                                # Close multiline flow-list on unmatched `]`
                                if st_n.count("]") > st_n.count("["):
                                    _flush_neb_rule()
                                    in_fw_inbound_flow_list = False
                                continue
                            if in_fw_inbound and ind_n <= fw_in_indent and not st_n.startswith("-"):
                                _flush_neb_rule()
                                in_fw_inbound = False
                            if not in_fw_inbound:
                                m_inb_hdr = re.match(r'^["\']?inbound["\']?\s*:\s*(.*)$', st_n, re.IGNORECASE)
                                if ind_n > fw_indent and m_inb_hdr:
                                    inb_rhs = m_inb_hdr.group(1).strip()
                                    if inb_rhs.startswith("["):
                                        _scan_neb_inline_inbound(inb_rhs, bln)
                                        if inb_rhs.count("[") > inb_rhs.count("]"):
                                            in_fw_inbound_flow_list = True
                                            fw_in_indent = ind_n
                                    else:
                                        in_fw_inbound = True
                                        fw_in_indent = ind_n
                                continue

                            # Inside `firewall.inbound:`
                            # RT-B34-H2: Same-indent `groups:\n- any` has `ind_n >= rule_groups_indent` AND `ind_n > rule_item_indent`!
                            is_group_seq_item = (
                                in_rule_groups
                                and st_n.startswith("-")
                                and ind_n >= rule_groups_indent
                                and (rule_item_indent < 0 or ind_n > rule_item_indent)
                            )
                            if st_n.startswith("-") and not is_group_seq_item:
                                _flush_neb_rule()
                                cur_rule_ln = bln
                                rule_item_indent = ind_n
                                rest_item = st_n[1:].strip()
                                # Single-line flow-map `- {port: any, host: any}`
                                if rest_item.startswith("{") and "}" in rest_item:
                                    _check_neb_flow_map_obj(rest_item, bln)
                                    _flush_neb_rule()
                                    continue
                                # Multiline flow-map start `- {` or `- { port: any,`
                                st_eval = rest_item.lstrip("{").strip()
                                if not st_eval:
                                    continue
                            else:
                                st_eval = st_n

                            if is_group_seq_item:
                                g_val = st_n[1:].strip().rstrip(",}").strip().strip("\"'").strip().lower()
                                if g_val in ("any", "*"):
                                    cur_rule_src_any = True
                                continue
                            if in_rule_groups and ind_n < rule_groups_indent:
                                in_rule_groups = False

                            # Strip multiline flow-map punctuation (`,`, `{`, `}`) cleanly & bracket-aware comma split (RT-B34-H2 & L2-H2!)
                            st_eval_clean = st_eval.lstrip("{").rstrip("}").strip()
                            if not st_eval_clean:
                                continue
                            for seg_eval in _split_top_commas_b34(st_eval_clean):
                                seg_s = seg_eval.strip().rstrip(",}").strip()
                                m_kv_n = re.match(r'^["\']?([A-Za-z0-9_-]+)["\']?\s*:\s*(.*)$', seg_s)
                                if m_kv_n and cur_rule_ln:
                                    rk = m_kv_n.group(1).lower()
                                    rv = m_kv_n.group(2).strip().rstrip(",}").strip()
                                    rv_c = rv.strip("\"'").strip().lower()
                                    if rk == "port" and rv_c in _NEB_WILD_PORTS:
                                        cur_rule_port_any = True
                                    elif rk in ("host", "group") and rv_c in ("any", "*"):
                                        cur_rule_src_any = True
                                    elif rk == "cidr" and rv_c in ("0.0.0.0/0", "::/0"):
                                        cur_rule_src_any = True
                                    elif rk == "groups":
                                        if rv.startswith("["):
                                            if _groups_list_has_any(rv):
                                                cur_rule_src_any = True
                                        elif not rv:
                                            in_rule_groups = True
                                            rule_groups_indent = ind_n
                        _flush_neb_rule()

                        # In Nebula, omitted `pki.disconnect_invalid` defaults to false!
                        if not neb_disc_true and not neb_disc_flagged:
                            findings.append(
                                AuditFinding(
                                    rule_id="ztna-mesh-cni-encryption-weak",
                                    severity="HIGH",
                                    standard="Zero-Trust Certificate Revocation / Nebula Mesh / Plan B Wave B3.4",
                                    location=f"{rel}:{neb_pki_ln or d34_first_ln}",
                                    summary="Nebula mesh `pki` block omits `disconnect_invalid: true` (Nebula defaults to keeping revoked/expired hosts connected).",
                                    remediation="Explicitly set `pki.disconnect_invalid: true` (`nebula_mesh_p384_overlay.yaml`).",
                                    matched_token="nebula-disconnect-invalid-disabled",
                                )
                            )

            # ------------------------------------------------------------------
            # Plan B Round 4 — Wave B4.4: Keycloak OIDC ES384, CNCF Dex OIDC,
            # CNCF Argo CD GitOps Signature Policy & CNCF Flux CD OCI Verify
            # ------------------------------------------------------------------
            if path.suffix.lower() == ".json":
                _KC_APPROVED_ALGS = frozenset({"ES384", "ES512", "PS384", "PS512", "RS384", "RS512"})
                _KC_LOOPBACK_URI_RE = re.compile(
                    r"^http://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:/|$)",
                    re.IGNORECASE,
                )
                _KC_SENSITIVE_KEYS = frozenset({
                    "sslrequired",
                    "defaultsignaturealgorithm",
                    "accesstokenlifespan",
                    "revokerefreshtoken",
                    "refreshtokenmaxreuse",
                    "implicitflowenabled",
                    "directaccessgrantsenabled",
                    "pkce.code.challenge.method",
                    "access.token.lifespan",
                    "id.token.signed.response.alg",
                    "access.token.signed.response.alg",
                    "user.info.response.signature.alg",
                    "userinfo.signed.response.alg",
                    "redirecturis",
                    "publicclient",
                    "clients",
                    "attributes",
                    "standardflowenabled",
                })
                _KC_RAW_MARKER = bool(
                    re.search(r'"realm"\s*:', text, re.IGNORECASE)
                    and re.search(
                        r'"(?:sslRequired|defaultSignatureAlgorithm|accessTokenLifespan|revokeRefreshToken|implicitFlowEnabled|directAccessGrantsEnabled|pkce\.code\.challenge\.method|clients|bruteForceProtected|identityProviders)"\s*:',
                        text,
                        re.IGNORECASE,
                    )
                )
                if _KC_RAW_MARKER:
                    class _KcJsonObj(list):
                        """Sentinel pair-list distinguishing JSON objects `{}` from JSON arrays `[]` (RT-B44-C2/C3)."""

                    try:
                        kc_raw = json.loads(text, object_pairs_hook=_KcJsonObj)
                    except json.JSONDecodeError as kc_exc:
                        kc_raw = None
                        findings.append(
                            AuditFinding(
                                rule_id="idp-gitops-signing-policy-weak",
                                severity="CRITICAL",
                                standard="Keycloak OIDC Realm Policy / Plan B Wave B4.4",
                                location=f"{rel}:{kc_exc.lineno or 1}",
                                summary=f"Malformed JSON in Keycloak realm export (`{kc_exc.msg}`) — failing closed.",
                                remediation="Fix JSON syntax so all Keycloak OIDC signing & TLS controls can be verified (`keycloak_realm_es384_oidc.json`).",
                                matched_token="keycloak-ssl-required-none",
                            )
                        )
                    # RT-B44-C3: Support BOTH single-realm JSON objects AND multi-realm JSON export arrays!
                    kc_realms: List[Any] = []
                    if isinstance(kc_raw, _KcJsonObj):
                        kc_realms = [kc_raw]
                    elif isinstance(kc_raw, list):
                        kc_realms = [el for el in kc_raw if isinstance(el, _KcJsonObj)]

                    if kc_realms:
                        kc_ln_occ: Dict[str, List[int]] = {}
                        for k_li, k_ll in enumerate(all_lines, start=1):
                            for m_kk in re.finditer(r'"([A-Za-z0-9_.-]+)"\s*:', k_ll):
                                kc_ln_occ.setdefault(m_kk.group(1).lower(), []).append(k_li)
                        kc_ln_cur: Dict[str, int] = {}

                        def _kc_ln(kn: str) -> int:
                            lns_k = kc_ln_occ.get(kn.lower())
                            if not lns_k:
                                return 1
                            ci_k = kc_ln_cur.get(kn.lower(), 0)
                            kc_ln_cur[kn.lower()] = ci_k + 1
                            return lns_k[ci_k] if ci_k < len(lns_k) else lns_k[-1]

                        def _collect_kc_obj(pairs_obj: _KcJsonObj, ctx_label: str) -> Dict[str, List[Any]]:
                            """Collect ALL values per lowercase key and fail closed on duplicate/case-colliding security keys (RT-B44-C2)."""
                            grouped: Dict[str, List[Any]] = {}
                            raw_names: Dict[str, List[str]] = {}
                            for rk_j, rv_j in pairs_obj:
                                kl_j = str(rk_j).lower()
                                grouped.setdefault(kl_j, []).append(rv_j)
                                raw_names.setdefault(kl_j, []).append(str(rk_j))
                            for kl_j, vals_j in grouped.items():
                                if len(vals_j) > 1 and kl_j in _KC_SENSITIVE_KEYS:
                                    tok_dup = "keycloak-ssl-required-none" if kl_j == "sslrequired" else "keycloak-weak-signature-alg"
                                    findings.append(
                                        AuditFinding(
                                            rule_id="idp-gitops-signing-policy-weak",
                                            severity="CRITICAL",
                                            standard="RFC 8259 / Jackson Parser-Differential Defense / Keycloak OIDC / Plan B Wave B4.4",
                                            location=f"{rel}:{_kc_ln(kl_j)}",
                                            summary=f"Keycloak {ctx_label} contains duplicate/case-colliding security key `{raw_names[kl_j]}` (Jackson parser-differential bypass risk).",
                                            remediation="Remove duplicate/mixed-case keys and retain a single canonical hardened value (`keycloak_realm_es384_oidc.json`).",
                                            matched_token=tok_dup,
                                        )
                                    )
                            return grouped

                        for r_idx, realm_pairs in enumerate(kc_realms):
                            kc_grp = _collect_kc_obj(realm_pairs, f"realm[{r_idx}]")
                            realm_vals = kc_grp.get("realm", [])
                            if not any(isinstance(v, str) for v in realm_vals):
                                continue
                            if not any(
                                k in kc_grp
                                for k in (
                                    "sslrequired",
                                    "defaultsignaturealgorithm",
                                    "accesstokenlifespan",
                                    "revokerefreshtoken",
                                    "clients",
                                    "bruteforceprotected",
                                    "identityproviders",
                                )
                            ):
                                continue
                            realm_anchor_ln = _kc_ln("realm")

                            # 1. sslRequired — evaluate ALL occurrences (RT-B44-C2)
                            ssl_vals = kc_grp.get("sslrequired", [])
                            if not ssl_vals:
                                findings.append(
                                    AuditFinding(
                                        rule_id="idp-gitops-signing-policy-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / Keycloak OIDC / Plan B Wave B4.4",
                                        location=f"{rel}:{realm_anchor_ln}",
                                        summary='Keycloak realm omits `sslRequired: "all"` (defaults to `external`, permitting cleartext internal traffic).',
                                        remediation='Enforce `"sslRequired": "all"` (`keycloak_realm_es384_oidc.json`).',
                                        matched_token="keycloak-ssl-not-all",
                                    )
                                )
                            else:
                                for ssl_req in ssl_vals:
                                    ssl_req_l = ssl_req.strip().lower() if isinstance(ssl_req, str) else ""
                                    if ssl_req_l == "none":
                                        findings.append(
                                            AuditFinding(
                                                rule_id="idp-gitops-signing-policy-weak",
                                                severity="CRITICAL",
                                                standard="NSA PP-26-4956 Action 2 / Keycloak OIDC / Plan B Wave B4.4",
                                                location=f"{rel}:{_kc_ln('sslRequired')}",
                                                summary='Keycloak realm disables TLS enforcement (`sslRequired: "none"`), exposing tokens & credentials in cleartext.',
                                                remediation='Enforce `"sslRequired": "all"` (`keycloak_realm_es384_oidc.json`).',
                                                matched_token="keycloak-ssl-required-none",
                                            )
                                        )
                                    elif ssl_req_l != "all":
                                        findings.append(
                                            AuditFinding(
                                                rule_id="idp-gitops-signing-policy-weak",
                                                severity="HIGH",
                                                standard="NSA PP-26-4956 Action 2 / Keycloak OIDC / Plan B Wave B4.4",
                                                location=f"{rel}:{_kc_ln('sslRequired')}",
                                                summary=f'Keycloak realm sets weak `sslRequired: {ssl_req!r}` (must be `"all"`; `external` permits cleartext internal traffic).',
                                                remediation='Enforce `"sslRequired": "all"` (`keycloak_realm_es384_oidc.json`).',
                                                matched_token="keycloak-ssl-not-all",
                                            )
                                        )

                            # 2. defaultSignatureAlgorithm — evaluate ALL occurrences (omitted defaults to RS256!)
                            alg_vals = kc_grp.get("defaultsignaturealgorithm", [])
                            if not alg_vals:
                                findings.append(
                                    AuditFinding(
                                        rule_id="idp-gitops-signing-policy-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 3 / RFC 8725 / Keycloak OIDC / Plan B Wave B4.4",
                                        location=f"{rel}:{realm_anchor_ln}",
                                        summary='Keycloak realm omits `defaultSignatureAlgorithm` (defaults to RS256; must be ES384/PS384/RS384+).',
                                        remediation='Set `"defaultSignatureAlgorithm": "ES384"` (`keycloak_realm_es384_oidc.json`).',
                                        matched_token="keycloak-weak-signature-alg",
                                    )
                                )
                            else:
                                for def_alg in alg_vals:
                                    def_alg_u = def_alg.strip().upper() if isinstance(def_alg, str) else ""
                                    if def_alg_u not in _KC_APPROVED_ALGS:
                                        findings.append(
                                            AuditFinding(
                                                rule_id="idp-gitops-signing-policy-weak",
                                                severity="HIGH",
                                                standard="NSA PP-26-4956 Action 3 / RFC 8725 / Keycloak OIDC / Plan B Wave B4.4",
                                                location=f"{rel}:{_kc_ln('defaultSignatureAlgorithm')}",
                                                summary=f"Keycloak realm uses weak `defaultSignatureAlgorithm: {def_alg!r}` (must be ES384/PS384/RS384+).",
                                                remediation='Set `"defaultSignatureAlgorithm": "ES384"` (`keycloak_realm_es384_oidc.json`).',
                                                matched_token="keycloak-weak-signature-alg",
                                            )
                                        )

                            # 3. accessTokenLifespan (integer in 1..900s)
                            for atl in kc_grp.get("accesstokenlifespan", []):
                                if isinstance(atl, bool) or not isinstance(atl, int) or atl <= 0 or atl > 900:
                                    findings.append(
                                        AuditFinding(
                                            rule_id="idp-gitops-signing-policy-weak",
                                            severity="HIGH",
                                            standard="RFC 8725 / Zero-Trust Token TTL / Keycloak OIDC / Plan B Wave B4.4",
                                            location=f"{rel}:{_kc_ln('accessTokenLifespan')}",
                                            summary=f"Keycloak realm sets excessive/invalid `accessTokenLifespan: {atl!r}` (must be integer 1..900 seconds).",
                                            remediation='Set `"accessTokenLifespan": 300` (`keycloak_realm_es384_oidc.json`).',
                                            matched_token="keycloak-excessive-token-ttl",
                                        )
                                    )

                            # 4. revokeRefreshToken & refreshTokenMaxReuse (RT-B44-H5)
                            rrt_vals = kc_grp.get("revokerefreshtoken", [])
                            if not rrt_vals or any(v is not True for v in rrt_vals):
                                findings.append(
                                    AuditFinding(
                                        rule_id="idp-gitops-signing-policy-weak",
                                        severity="HIGH",
                                        standard="RFC 9700 OAuth 2.0 Security BCP / Keycloak OIDC / Plan B Wave B4.4",
                                        location=f"{rel}:{_kc_ln('revokeRefreshToken') if rrt_vals else realm_anchor_ln}",
                                        summary=f"Keycloak realm disables refresh-token rotation (`revokeRefreshToken: {rrt_vals[0] if rrt_vals else None!r}`).",
                                        remediation='Set `"revokeRefreshToken": true` and `"refreshTokenMaxReuse": 0` (`keycloak_realm_es384_oidc.json`).',
                                        matched_token="keycloak-refresh-rotation-disabled",
                                    )
                                )
                            for rmr in kc_grp.get("refreshtokenmaxreuse", []):
                                if isinstance(rmr, bool) or not isinstance(rmr, int) or rmr != 0:
                                    findings.append(
                                        AuditFinding(
                                            rule_id="idp-gitops-signing-policy-weak",
                                            severity="HIGH",
                                            standard="RFC 9700 OAuth 2.0 Refresh Token Replay / Keycloak OIDC / Plan B Wave B4.4",
                                            location=f"{rel}:{_kc_ln('refreshTokenMaxReuse')}",
                                            summary=f"Keycloak realm allows refresh token reuse (`refreshTokenMaxReuse: {rmr!r}`, must be `0`).",
                                            remediation='Set `"refreshTokenMaxReuse": 0` alongside `"revokeRefreshToken": true` (`keycloak_realm_es384_oidc.json`).',
                                            matched_token="keycloak-refresh-rotation-disabled",
                                        )
                                    )

                            # 5. Client-level OAuth 2.1 / PKCE / redirectUris / client TTL / JWS checks (RT-B44-H5 & RT-B44-M1)
                            for kc_clients in kc_grp.get("clients", []):
                                if not isinstance(kc_clients, list) or isinstance(kc_clients, _KcJsonObj):
                                    continue
                                for cl in kc_clients:
                                    if not isinstance(cl, _KcJsonObj):
                                        continue
                                    cl_grp = _collect_kc_obj(cl, f"realm[{r_idx}].client")
                                    cid = str(cl_grp["clientid"][0]) if cl_grp.get("clientid") else "unknown"
                                    if any(v is True for v in cl_grp.get("implicitflowenabled", [])):
                                        findings.append(
                                            AuditFinding(
                                                rule_id="idp-gitops-signing-policy-weak",
                                                severity="HIGH",
                                                standard="OAuth 2.1 / RFC 9700 / Keycloak Client / Plan B Wave B4.4",
                                                location=f"{rel}:{_kc_ln('implicitFlowEnabled')}",
                                                summary=f"Keycloak client `{cid}` enables deprecated OAuth Implicit Flow (`implicitFlowEnabled: true`).",
                                                remediation='Disable `"implicitFlowEnabled": false` and use Authorization Code + PKCE S256 (`keycloak_realm_es384_oidc.json`).',
                                                matched_token="keycloak-implicit-or-ropc-enabled",
                                            )
                                        )
                                    if any(v is True for v in cl_grp.get("directaccessgrantsenabled", [])):
                                        findings.append(
                                            AuditFinding(
                                                rule_id="idp-gitops-signing-policy-weak",
                                                severity="MEDIUM",
                                                standard="OAuth 2.1 / RFC 9700 / Keycloak Client / Plan B Wave B4.4",
                                                location=f"{rel}:{_kc_ln('directAccessGrantsEnabled')}",
                                                summary=f"Keycloak client `{cid}` enables legacy ROPC password grant (`directAccessGrantsEnabled: true`).",
                                                remediation='Set `"directAccessGrantsEnabled": false` (`keycloak_realm_es384_oidc.json`).',
                                                matched_token="keycloak-implicit-or-ropc-enabled",
                                            )
                                        )
                                    # RT-B44-H5 & RT-B44-L2-H3: Wildcard (`*`, `/*`, `https://*`, `https://*.dom/*`) or cleartext non-loopback redirectUris
                                    for ruris in cl_grp.get("redirecturis", []):
                                        if isinstance(ruris, list) and not isinstance(ruris, _KcJsonObj):
                                            for r_u in ruris:
                                                if not isinstance(r_u, str):
                                                    continue
                                                ru_s = r_u.strip()
                                                is_wild_uri = (
                                                    ru_s in ("*", "/*")
                                                    or bool(re.match(r"^https?://[^/]*\*", ru_s, re.IGNORECASE))
                                                )
                                                is_clear_uri = bool(
                                                    re.match(r"^http://", ru_s, re.IGNORECASE)
                                                    and not _KC_LOOPBACK_URI_RE.match(ru_s)
                                                )
                                                if is_wild_uri or is_clear_uri:
                                                    findings.append(
                                                        AuditFinding(
                                                            rule_id="idp-gitops-signing-policy-weak",
                                                            severity="HIGH",
                                                            standard="RFC 9700 §2.1 Exact Redirect URI / Keycloak Client / Plan B Wave B4.4",
                                                            location=f"{rel}:{_kc_ln('redirectUris')}",
                                                            summary=f"Keycloak client `{cid}` permits wildcard or cleartext `redirectUris` entry `{ru_s}`.",
                                                            remediation="Pin exact `https://` redirect URIs without wildcards (`keycloak_realm_es384_oidc.json`).",
                                                            matched_token="keycloak-implicit-or-ropc-enabled",
                                                        )
                                                    )
                                    is_public_cl = any(v is True for v in cl_grp.get("publicclient", []))
                                    std_flow_disabled = bool(cl_grp.get("standardflowenabled")) and all(v is False for v in cl_grp["standardflowenabled"])
                                    cl_attrs_list = [a for a in cl_grp.get("attributes", []) if isinstance(a, _KcJsonObj)]
                                    # RT-B44-L2-H3: Require EVERY attributes dict (never a case-colliding decoy!) to enforce PKCE S256
                                    cl_pkce_s256 = bool(cl_attrs_list) and len(cl_grp.get("attributes", [])) == 1
                                    for cl_attrs in cl_attrs_list:
                                        ca_grp = _collect_kc_obj(cl_attrs, f"realm[{r_idx}].client({cid}).attributes")
                                        pkce_vals = ca_grp.get("pkce.code.challenge.method", [])
                                        if not pkce_vals:
                                            cl_pkce_s256 = False
                                        for pkce_m in pkce_vals:
                                            pkce_l = pkce_m.strip().lower() if isinstance(pkce_m, str) else ""
                                            if pkce_l != "s256":
                                                cl_pkce_s256 = False
                                                findings.append(
                                                    AuditFinding(
                                                        rule_id="idp-gitops-signing-policy-weak",
                                                        severity="HIGH",
                                                        standard="RFC 7636 / OAuth 2.1 PKCE / Keycloak Client / Plan B Wave B4.4",
                                                        location=f"{rel}:{_kc_ln('pkce.code.challenge.method')}",
                                                        summary=f'Keycloak client `{cid}` configures invalid/insecure PKCE `pkce.code.challenge.method: {pkce_m!r}` (must be `"S256"`).',
                                                        remediation='Set `"pkce.code.challenge.method": "S256"` (`keycloak_realm_es384_oidc.json`).',
                                                        matched_token="keycloak-weak-pkce-plain",
                                                    )
                                                )
                                        # RT-B44-H5: Per-client `access.token.lifespan` string/int override!
                                        for cl_ttl_raw in ca_grp.get("access.token.lifespan", []):
                                            ttl_i: Optional[int] = None
                                            if isinstance(cl_ttl_raw, int) and not isinstance(cl_ttl_raw, bool):
                                                ttl_i = cl_ttl_raw
                                            elif isinstance(cl_ttl_raw, str) and cl_ttl_raw.strip().isdigit():
                                                ttl_i = int(cl_ttl_raw.strip())
                                            if ttl_i is None or ttl_i <= 0 or ttl_i > 900:
                                                findings.append(
                                                    AuditFinding(
                                                        rule_id="idp-gitops-signing-policy-weak",
                                                        severity="HIGH",
                                                        standard="RFC 8725 / Zero-Trust Token TTL / Keycloak Client / Plan B Wave B4.4",
                                                        location=f"{rel}:{_kc_ln('access.token.lifespan')}",
                                                        summary=f"Keycloak client `{cid}` overrides excessive/invalid `access.token.lifespan: {cl_ttl_raw!r}` (must be 1..900s).",
                                                        remediation='Set `"access.token.lifespan": "300"` or remove override (`keycloak_realm_es384_oidc.json`).',
                                                        matched_token="keycloak-excessive-token-ttl",
                                                    )
                                                )
                                        # RT-B44-M1: Check BOTH real upstream `user.info.response.signature.alg` AND legacy `userinfo.signed.response.alg`!
                                        for alg_attr in (
                                            "id.token.signed.response.alg",
                                            "access.token.signed.response.alg",
                                            "user.info.response.signature.alg",
                                            "userinfo.signed.response.alg",
                                        ):
                                            for av in ca_grp.get(alg_attr, []):
                                                av_u = av.strip().upper() if isinstance(av, str) else ""
                                                if av_u not in _KC_APPROVED_ALGS:
                                                    findings.append(
                                                        AuditFinding(
                                                            rule_id="idp-gitops-signing-policy-weak",
                                                            severity="HIGH",
                                                            standard="NSA PP-26-4956 Action 3 / RFC 8725 / Keycloak Client / Plan B Wave B4.4",
                                                            location=f"{rel}:{_kc_ln(alg_attr)}",
                                                            summary=f"Keycloak client `{cid}` configures weak/invalid `{alg_attr}: {av!r}` (must be ES384/PS384/RS384+).",
                                                            remediation=f'Set `"{alg_attr}": "ES384"` (`keycloak_realm_es384_oidc.json`).',
                                                            matched_token="keycloak-weak-signature-alg",
                                                        )
                                                    )
                                    # RT-B44-H5: Public client without PKCE S256!
                                    if is_public_cl and not std_flow_disabled and not cl_pkce_s256:
                                        findings.append(
                                            AuditFinding(
                                                rule_id="idp-gitops-signing-policy-weak",
                                                severity="HIGH",
                                                standard="OAuth 2.1 / RFC 7636 Mandatory PKCE / Keycloak Public Client / Plan B Wave B4.4",
                                                location=f"{rel}:{_kc_ln('publicClient')}",
                                                summary=f'Keycloak public client `{cid}` omits mandatory `attributes["pkce.code.challenge.method"]: "S256"`.',
                                                remediation='Add `"pkce.code.challenge.method": "S256"` to client `attributes` (`keycloak_realm_es384_oidc.json`).',
                                                matched_token="keycloak-weak-pkce-plain",
                                            )
                                        )

            if path.suffix.lower() in {".yml", ".yaml"}:
                _B44_LOOPBACK_HTTP_RE = re.compile(
                    r"^http://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:/|$)",
                    re.IGNORECASE,
                )

                def _parse_go_duration_secs(raw_dur: str) -> Optional[float]:
                    """Parse Go `time.ParseDuration` string (e.g. `15m`, `1h30m`, `720h`) into seconds (RT-B44-H7)."""
                    s_d = raw_dur.strip()
                    if not s_d:
                        return None
                    if s_d.startswith("-"):
                        return -1.0
                    pos_d = 0
                    total_s = 0.0
                    _UNITS = {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "ms": 1e-3, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}
                    for m_u in re.finditer(r"(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h|d)", s_d):
                        if m_u.start() != pos_d:
                            return None
                        total_s += float(m_u.group(1)) * _UNITS[m_u.group(2)]
                        pos_d = m_u.end()
                    return total_s if pos_d == len(s_d) and pos_d > 0 else None

                def _is_wildcard_oidc_pattern(raw_pat: str) -> bool:
                    """Detect Go RE2 wildcard/unpinned OIDC issuer & subject regexes fail-closed (RT-B44-L2-C1)."""
                    p_s = raw_pat.strip()
                    if not p_s:
                        return True
                    # Iteratively strip RE2 inline flags `(?i)`, anchors `^`/`$`, and balanced outer `(...)`
                    for _ in range(8):
                        prev_p = p_s
                        p_s = re.sub(r"^\(\?[imsU-]+\)", "", p_s).strip()
                        if p_s.startswith("^"):
                            p_s = p_s[1:].strip()
                        if p_s.endswith("$"):
                            p_s = p_s[:-1].strip()
                        if p_s.startswith("(") and p_s.endswith(")"):
                            # Verify parens balance cleanly as a single outer group
                            d_p = 0
                            wraps = True
                            for i_p, c_p in enumerate(p_s):
                                if c_p == "(":
                                    d_p += 1
                                elif c_p == ")":
                                    d_p -= 1
                                    if d_p == 0 and i_p < len(p_s) - 1:
                                        wraps = False
                                        break
                            if wraps and d_p == 0:
                                inner_p = p_s[1:-1].strip()
                                inner_p = re.sub(r"^\?(?:[imsU-]*:)", "", inner_p).strip()
                                p_s = inner_p
                        if p_s == prev_p:
                            break
                    p_l = p_s.lower()
                    if not p_l or p_l in (
                        "*", ".*", ".+", ".*?", ".+?",
                        "[\\s\\s]*", "[\\s\\s]+", "[^\\n]*", "[^\\n]+",
                        ".*@.*", ".+@.+", "[^@]+@.*", ".*@[^@]+",
                    ):
                        return True
                    # Reject scheme-only / wildcard-host URL regexes (e.g. `^https://.*$`, `https?://[^/]+/.*`, `https://*`)
                    if re.fullmatch(
                        r"https?\??://(?:\(?\.[\*\+]\??\)?|\*|\[[^\]]+\][\*\+]\??(?:/(?:\(?\.[\*\+]\??\)?|\*))?)+",
                        p_l,
                    ):
                        return True
                    return False

                for b44_doc in b14_docs:
                    # Strip YAML 1.2 block scalars (`|` / `>` / `|2-` / `>-2`) before auditing
                    b44_clean_doc: List[Tuple[int, str]] = []
                    bs_ind_44: Optional[int] = None
                    for bln, bact in b44_doc:
                        st_44 = bact.strip()
                        if bs_ind_44 is not None:
                            if not st_44:
                                continue
                            ci_44 = len(bact) - len(bact.lstrip(" \t"))
                            if ci_44 > bs_ind_44:
                                continue
                            bs_ind_44 = None
                        b44_clean_doc.append((bln, bact))
                        if re.match(r"^\s*[^:#]+:\s*[|>](?:[+-]\d*|\d+[+-]?)?\s*$", bact):
                            bs_ind_44 = len(bact) - len(bact.lstrip(" \t"))

                    if not b44_clean_doc:
                        continue
                    b44_joined = "\n".join(a for _, a in b44_clean_doc)
                    b44_evs = iter_yaml_key_path_events(b44_clean_doc)
                    d44_kind = ""
                    d44_api = ""
                    d44_meta_name = ""
                    d44_kind_ln = 0
                    for bln, ep, ev, _ii in b44_evs:
                        if ep == ("kind",):
                            d44_kind = ev.strip().strip("\"'").strip().lower()
                            d44_kind_ln = bln
                        elif ep == ("apiversion",):
                            d44_api = ev.strip().strip("\"'").strip().lower()
                        elif ep == ("metadata", "name"):
                            d44_meta_name = ev.strip().strip("\"'").strip().lower()
                    d44_first_ln = b44_clean_doc[0][0]

                    # 2. CNCF Dex OIDC Broker YAML
                    is_dex_doc = (
                        not d44_api
                        and not d44_kind
                        and bool(re.search(r'^\s*["\']?issuer["\']?\s*:', b44_joined, re.IGNORECASE | re.MULTILINE))
                        and bool(
                            re.search(
                                r'^\s*["\']?(?:web|oauth2|expiry|enablePasswordDB|staticClients|staticPasswords|connectors)["\']?\s*:',
                                b44_joined,
                                re.IGNORECASE | re.MULTILINE,
                            )
                        )
                    )
                    if is_dex_doc:
                        dex_has_https = False
                        dex_https_ln = 0
                        dex_tls_min_seen = False
                        dex_seen: set = set()
                        for bln, ep, ev, _ii in b44_evs:
                            ev_raw = ev.strip()
                            is_q_d = len(ev_raw) >= 2 and ev_raw[0] in ('"', "'") and ev_raw[-1] == ev_raw[0]
                            ev_clean = ev_raw.strip("\"'").strip()
                            ev_l = ev_clean.lower()
                            if ep == ("issuer",):
                                if re.match(r"^http://", ev_clean, re.IGNORECASE) and not _B44_LOOPBACK_HTTP_RE.match(ev_clean):
                                    findings.append(
                                        AuditFinding(
                                            rule_id="idp-gitops-signing-policy-weak",
                                            severity="CRITICAL",
                                            standard="NSA PP-26-4956 Action 2 / CNCF Dex OIDC / Plan B Wave B4.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"CNCF Dex configures cleartext `issuer: {ev_clean}` (must use `https://`).",
                                            remediation="Configure `issuer: https://...` with TLS 1.3 (`dex_oidc_es384_config.yaml`).",
                                            matched_token="dex-cleartext-http-issuer",
                                        )
                                    )
                            elif ep == ("web", "http") and ev_clean:
                                findings.append(
                                    AuditFinding(
                                        rule_id="idp-gitops-signing-policy-weak",
                                        severity="CRITICAL",
                                        standard="NSA PP-26-4956 Action 2 / CNCF Dex OIDC / Plan B Wave B4.4",
                                        location=f"{rel}:{bln}",
                                        summary=f"CNCF Dex exposes cleartext HTTP listener `web.http: {ev_clean}`.",
                                        remediation='Remove `web.http` and enforce `web.https` with `web.tlsMinVersion: "1.3"` (`dex_oidc_es384_config.yaml`).',
                                        matched_token="dex-cleartext-http-issuer",
                                    )
                                )
                            elif ep == ("web", "https") and ev_clean:
                                dex_has_https = True
                                dex_https_ln = bln
                            elif ep == ("web", "tlsminversion"):
                                dex_tls_min_seen = True
                                # RT-B44-H7 & RT-B44-M3: Upstream Dex requires quoted string `"1.3"` (rejects unquoted float `1.3` and `"TLS1.3"`!)
                                if (not is_q_d) or ev_clean != "1.3":
                                    dex_seen.add(("tlsmin", bln))
                                    findings.append(
                                        AuditFinding(
                                            rule_id="idp-gitops-signing-policy-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 Action 2 / CNCF Dex OIDC / Plan B Wave B4.4",
                                            location=f"{rel}:{bln}",
                                            summary=f'CNCF Dex configures legacy/invalid `web.tlsMinVersion: {ev_raw}` (upstream Dex requires quoted string `"1.3"`).',
                                            remediation='Set `web.tlsMinVersion: "1.3"` (`dex_oidc_es384_config.yaml`).',
                                            matched_token="dex-tls-legacy-version",
                                        )
                                    )
                            elif ep == ("oauth2", "responsetypes"):
                                rt_items = (
                                    [p.strip().strip("\"'").strip().lower() for p in ev_raw[1:-1].split(",") if p.strip()]
                                    if (ev_raw.startswith("[") and ev_raw.endswith("]"))
                                    else [ev_l]
                                )
                                # RT-B44-H6: Split compound space-separated OIDC responseTypes (`"id_token token"`, `"code token"`)!
                                for rt_i in rt_items:
                                    sub_rts = rt_i.split()
                                    if any(sr in ("token", "id_token") for sr in sub_rts) and ("implicit", bln) not in dex_seen:
                                        dex_seen.add(("implicit", bln))
                                        findings.append(
                                            AuditFinding(
                                                rule_id="idp-gitops-signing-policy-weak",
                                                severity="HIGH",
                                                standard="OAuth 2.1 / RFC 9700 / CNCF Dex OIDC / Plan B Wave B4.4",
                                                location=f"{rel}:{bln}",
                                                summary=f"CNCF Dex `oauth2.responseTypes` permits deprecated Implicit Flow (`{rt_i}`).",
                                                remediation='Restrict `oauth2.responseTypes` strictly to `["code"]` (`dex_oidc_es384_config.yaml`).',
                                                matched_token="dex-implicit-flow-enabled",
                                            )
                                        )
                            elif ep == ("enablepassworddb",):
                                if is_q_d or ev_l != "false":
                                    dex_seen.add(("pwdb", bln))
                                    findings.append(
                                        AuditFinding(
                                            rule_id="idp-gitops-signing-policy-weak",
                                            severity="HIGH",
                                            standard="Zero-Trust IdP / CNCF Dex OIDC / Plan B Wave B4.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"CNCF Dex enables or invalidates `enablePasswordDB: {ev_raw}` (must be unquoted `false`).",
                                            remediation="Set `enablePasswordDB: false` and federate via OIDC/SAML/LDAP (`dex_oidc_es384_config.yaml`).",
                                            matched_token="dex-static-password-db-enabled",
                                        )
                                    )
                            elif (
                                ep
                                and ep[0] == "staticpasswords"
                                and ev_clean
                                and not re.fullmatch(r"\[\s*\]", ev_clean)
                                and ev_l not in ("null", "~")
                                and ("staticpw", bln) not in dex_seen
                            ):
                                # RT-B44-H7: Hardcoded `staticPasswords:` entries flagged even if `enablePasswordDB: false`!
                                dex_seen.add(("staticpw", bln))
                                findings.append(
                                    AuditFinding(
                                        rule_id="idp-gitops-signing-policy-weak",
                                        severity="HIGH",
                                        standard="Zero-Trust IdP / CNCF Dex OIDC / Plan B Wave B4.4",
                                        location=f"{rel}:{bln}",
                                        summary="CNCF Dex config contains hardcoded `staticPasswords` entries.",
                                        remediation="Remove `staticPasswords` and federate via OIDC/SAML/LDAP (`dex_oidc_es384_config.yaml`).",
                                        matched_token="dex-static-password-db-enabled",
                                    )
                                )
                            elif ep == ("expiry", "idtokens"):
                                # RT-B44-H7: Excessive Dex `expiry.idTokens` (> 1h = 3600s)!
                                d_secs = _parse_go_duration_secs(ev_clean)
                                if d_secs is None or d_secs <= 0 or d_secs > 3600.0:
                                    findings.append(
                                        AuditFinding(
                                            rule_id="idp-gitops-signing-policy-weak",
                                            severity="HIGH",
                                            standard="RFC 8725 / Zero-Trust Token TTL / CNCF Dex OIDC / Plan B Wave B4.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"CNCF Dex configures excessive/invalid `expiry.idTokens: {ev_raw}` (must be <= 1h; non-revocable JWT TTL).",
                                            remediation='Set `expiry.idTokens: "15m"` (`dex_oidc_es384_config.yaml`).',
                                            matched_token="keycloak-excessive-token-ttl",
                                        )
                                    )
                        # RT-B44-H7: Scope bare `tlsMinVersion:` strictly to `web:` block so `connectors:` cannot shadow it!
                        in_dex_web = False
                        for bln, bact in b44_clean_doc:
                            if bact.strip() and not bact.startswith((" ", "\t")):
                                in_dex_web = bool(re.match(r'^["\']?web["\']?\s*:', bact, re.IGNORECASE))
                            if in_dex_web and re.match(r'^\s+["\']?tlsMinVersion["\']?\s*:\s*(\{.*\})?\s*$', bact, re.IGNORECASE) and ("tlsmin", bln) not in dex_seen:
                                dex_tls_min_seen = True
                                findings.append(
                                    AuditFinding(
                                        rule_id="idp-gitops-signing-policy-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / CNCF Dex OIDC / Plan B Wave B4.4",
                                        location=f"{rel}:{bln}",
                                        summary="CNCF Dex sets implicit-null or flow-map `web.tlsMinVersion:` (defaults to TLS 1.2).",
                                        remediation='Set `web.tlsMinVersion: "1.3"` (`dex_oidc_es384_config.yaml`).',
                                        matched_token="dex-tls-legacy-version",
                                    )
                                )
                            if re.match(r'^["\']?enablePasswordDB["\']?\s*:\s*(\{.*\})?\s*$', bact, re.IGNORECASE) and ("pwdb", bln) not in dex_seen:
                                findings.append(
                                    AuditFinding(
                                        rule_id="idp-gitops-signing-policy-weak",
                                        severity="HIGH",
                                        standard="Zero-Trust IdP / CNCF Dex OIDC / Plan B Wave B4.4",
                                        location=f"{rel}:{bln}",
                                        summary="CNCF Dex sets implicit-null or flow-map `enablePasswordDB:`.",
                                        remediation="Explicitly set `enablePasswordDB: false` (`dex_oidc_es384_config.yaml`).",
                                        matched_token="dex-static-password-db-enabled",
                                    )
                                )
                        if dex_has_https and not dex_tls_min_seen:
                            findings.append(
                                AuditFinding(
                                    rule_id="idp-gitops-signing-policy-weak",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / CNCF Dex OIDC / Plan B Wave B4.4",
                                    location=f"{rel}:{dex_https_ln or d44_first_ln}",
                                    summary='CNCF Dex configures `web.https` without `web.tlsMinVersion: "1.3"` (defaults to TLS 1.2).',
                                    remediation='Add `tlsMinVersion: "1.3"` under `web:` (`dex_oidc_es384_config.yaml`).',
                                    matched_token="dex-tls-legacy-version",
                                )
                            )

                    # 3. CNCF Argo CD ConfigMaps & AppProject YAML (RT-B44-H2, H3, H6)
                    is_argocd_cmd_params = d44_kind == "configmap" and (
                        d44_meta_name == "argocd-cmd-params-cm" or d44_meta_name.endswith("-argocd-cmd-params-cm")
                    )
                    is_argocd_core_cm = d44_kind == "configmap" and (
                        d44_meta_name == "argocd-cm" or d44_meta_name.endswith("-argocd-cm")
                    )
                    is_argocd_cm = is_argocd_cmd_params or is_argocd_core_cm or (
                        d44_kind == "configmap" and "argocd" in d44_meta_name
                    )
                    if is_argocd_cm:
                        ac_seen_srv_tls = False
                        ac_seen_repo_tls = False
                        ac_seen_admin_false = False
                        ac_seen_admin_flagged = False
                        ac_seen: set = set()
                        for bln, ep, ev, _ii in b44_evs:
                            if not ep or ep[0] != "data":
                                continue
                            ev_clean = ev.strip().strip("\"'").strip()
                            ev_l = ev_clean.lower()
                            sub_p = ep[1:]
                            if sub_p == ("server", "insecure"):
                                if ev_l not in ("false", "no", "off", "0"):
                                    ac_seen.add(("srv_insec", bln))
                                    findings.append(
                                        AuditFinding(
                                            rule_id="idp-gitops-signing-policy-weak",
                                            severity="CRITICAL",
                                            standard="NSA PP-26-4956 Action 2 / CNCF Argo CD / Plan B Wave B4.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"Argo CD ConfigMap enables cleartext API server (`server.insecure: {ev.strip()}`).",
                                            remediation='Enforce `server.insecure: "false"` and `server.tls.minversion: "1.3"` (`argocd_gitops_signature_policy.yaml`).',
                                            matched_token="argocd-server-insecure-cleartext",
                                        )
                                    )
                            elif sub_p in (
                                ("server", "tls", "minversion"),
                                ("reposerver", "tls", "minversion"),
                                ("dexserver", "tls", "minversion"),
                            ):
                                if sub_p == ("server", "tls", "minversion"):
                                    ac_seen_srv_tls = True
                                elif sub_p == ("reposerver", "tls", "minversion"):
                                    ac_seen_repo_tls = True
                                if ev_l not in ("1.3", "tls1.3", "tlsv1.3"):
                                    ac_seen.add(("tlsmin", bln))
                                    findings.append(
                                        AuditFinding(
                                            rule_id="idp-gitops-signing-policy-weak",
                                            severity="HIGH",
                                            standard="NSA PP-26-4956 Action 2 / CNCF Argo CD / Plan B Wave B4.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"Argo CD ConfigMap configures legacy/invalid `{'.'.join(sub_p)}: {ev.strip()}` (must be `\"1.3\"`).",
                                            remediation='Set `server.tls.minversion: "1.3"`, `reposerver.tls.minversion: "1.3"`, `dexserver.tls.minversion: "1.3"` (`argocd_gitops_signature_policy.yaml`).',
                                            matched_token="argocd-tls-legacy-version",
                                        )
                                    )
                            elif sub_p == ("accounts", "admin", "enabled"):
                                if ev_l in ("false", "no", "off", "0"):
                                    ac_seen_admin_false = True
                                else:
                                    ac_seen_admin_flagged = True
                                    ac_seen.add(("admin", bln))
                                    findings.append(
                                        AuditFinding(
                                            rule_id="idp-gitops-signing-policy-weak",
                                            severity="HIGH",
                                            standard="Zero-Trust GitOps / CNCF Argo CD / Plan B Wave B4.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"Argo CD ConfigMap leaves static `accounts.admin.enabled: {ev.strip()}` active.",
                                            remediation='Disable static admin via `accounts.admin.enabled: "false"` and use OIDC SSO (`argocd_gitops_signature_policy.yaml`).',
                                            matched_token="argocd-admin-account-enabled",
                                        )
                                    )
                            elif is_argocd_core_cm and sub_p == ("url",):
                                # RT-B44-H3: Cleartext non-loopback `argocd-cm` `data.url: http://...`!
                                if re.match(r"^http://", ev_clean, re.IGNORECASE) and not _B44_LOOPBACK_HTTP_RE.match(ev_clean):
                                    findings.append(
                                        AuditFinding(
                                            rule_id="idp-gitops-signing-policy-weak",
                                            severity="CRITICAL",
                                            standard="NSA PP-26-4956 Action 2 / CNCF Argo CD / Plan B Wave B4.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"Argo CD `argocd-cm` exposes cleartext `data.url: {ev_clean}`.",
                                            remediation='Set `url: "https://..."` (`argocd_gitops_signature_policy.yaml`).',
                                            matched_token="argocd-server-insecure-cleartext",
                                        )
                                    )
                        # RT-B44-H2: Catch `data:`-scoped bare implicit-null & empty flow-map keys in Argo CD ConfigMaps!
                        in_ac_data = False
                        for bln, bact in b44_clean_doc:
                            if bact.strip() and not bact.startswith((" ", "\t")):
                                in_ac_data = bool(re.match(r'^["\']?data["\']?\s*:', bact, re.IGNORECASE))
                            if not in_ac_data:
                                continue
                            if re.match(r'^\s+["\']?server\.insecure["\']?\s*:\s*(\{.*\})?\s*$', bact, re.IGNORECASE) and ("srv_insec", bln) not in ac_seen:
                                ac_seen.add(("srv_insec", bln))
                                findings.append(
                                    AuditFinding(
                                        rule_id="idp-gitops-signing-policy-weak",
                                        severity="CRITICAL",
                                        standard="NSA PP-26-4956 Action 2 / CNCF Argo CD / Plan B Wave B4.4",
                                        location=f"{rel}:{bln}",
                                        summary="Argo CD ConfigMap sets implicit-null or flow-map `server.insecure:` (fail-closed rejection).",
                                        remediation='Explicitly set `server.insecure: "false"` (`argocd_gitops_signature_policy.yaml`).',
                                        matched_token="argocd-server-insecure-cleartext",
                                    )
                                )
                            m_ac_tlsn = re.match(
                                r'^\s+["\']?(server|reposerver|dexserver)\.tls\.minversion["\']?\s*:\s*(\{.*\})?\s*$',
                                bact,
                                re.IGNORECASE,
                            )
                            if m_ac_tlsn and ("tlsmin", bln) not in ac_seen:
                                ac_seen.add(("tlsmin", bln))
                                if m_ac_tlsn.group(1).lower() == "server":
                                    ac_seen_srv_tls = True
                                elif m_ac_tlsn.group(1).lower() == "reposerver":
                                    ac_seen_repo_tls = True
                                findings.append(
                                    AuditFinding(
                                        rule_id="idp-gitops-signing-policy-weak",
                                        severity="HIGH",
                                        standard="NSA PP-26-4956 Action 2 / CNCF Argo CD / Plan B Wave B4.4",
                                        location=f"{rel}:{bln}",
                                        summary=f"Argo CD ConfigMap sets implicit-null or flow-map `{m_ac_tlsn.group(1)}.tls.minversion:` (defaults to TLS 1.2).",
                                        remediation='Explicitly set `"1.3"` (`argocd_gitops_signature_policy.yaml`).',
                                        matched_token="argocd-tls-legacy-version",
                                    )
                                )
                            if re.match(r'^\s+["\']?accounts\.admin\.enabled["\']?\s*:\s*(\{.*\})?\s*$', bact, re.IGNORECASE) and ("admin", bln) not in ac_seen:
                                ac_seen_admin_flagged = True
                                ac_seen.add(("admin", bln))
                                findings.append(
                                    AuditFinding(
                                        rule_id="idp-gitops-signing-policy-weak",
                                        severity="HIGH",
                                        standard="Zero-Trust GitOps / CNCF Argo CD / Plan B Wave B4.4",
                                        location=f"{rel}:{bln}",
                                        summary="Argo CD ConfigMap sets implicit-null or flow-map `accounts.admin.enabled:` (defaults to enabled).",
                                        remediation='Explicitly set `accounts.admin.enabled: "false"` (`argocd_gitops_signature_policy.yaml`).',
                                        matched_token="argocd-admin-account-enabled",
                                    )
                                )
                        if is_argocd_cmd_params and not ac_seen_srv_tls:
                            findings.append(
                                AuditFinding(
                                    rule_id="idp-gitops-signing-policy-weak",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / CNCF Argo CD / Plan B Wave B4.4",
                                    location=f"{rel}:{d44_kind_ln or d44_first_ln}",
                                    summary='Argo CD `argocd-cmd-params-cm` omits `server.tls.minversion: "1.3"` (defaults to TLS 1.2).',
                                    remediation='Add `server.tls.minversion: "1.3"` under `data:` (`argocd_gitops_signature_policy.yaml`).',
                                    matched_token="argocd-tls-legacy-version",
                                )
                            )
                        if is_argocd_cmd_params and not ac_seen_repo_tls:
                            findings.append(
                                AuditFinding(
                                    rule_id="idp-gitops-signing-policy-weak",
                                    severity="HIGH",
                                    standard="NSA PP-26-4956 Action 2 / CNCF Argo CD / Plan B Wave B4.4",
                                    location=f"{rel}:{d44_kind_ln or d44_first_ln}",
                                    summary='Argo CD `argocd-cmd-params-cm` omits `reposerver.tls.minversion: "1.3"` (defaults to TLS 1.2).',
                                    remediation='Add `reposerver.tls.minversion: "1.3"` under `data:` (`argocd_gitops_signature_policy.yaml`).',
                                    matched_token="argocd-tls-legacy-version",
                                )
                            )
                        # RT-B44-H3: In `argocd-cm`, omitted `accounts.admin.enabled` defaults to `"true"`!
                        if is_argocd_core_cm and not ac_seen_admin_false and not ac_seen_admin_flagged:
                            findings.append(
                                AuditFinding(
                                    rule_id="idp-gitops-signing-policy-weak",
                                    severity="HIGH",
                                    standard="Zero-Trust GitOps / CNCF Argo CD / Plan B Wave B4.4",
                                    location=f"{rel}:{d44_kind_ln or d44_first_ln}",
                                    summary='Argo CD `argocd-cm` omits `accounts.admin.enabled: "false"` (Argo CD defaults static admin account to enabled).',
                                    remediation='Add `accounts.admin.enabled: "false"` under `data:` (`argocd_gitops_signature_policy.yaml`).',
                                    matched_token="argocd-admin-account-enabled",
                                )
                            )

                    if "argoproj.io/" in d44_api and d44_kind == "appproject":
                        ap_has_sig_key = False
                        ap_wild_seen: set = set()
                        ap_dest_seen: set = set()
                        for bln, ep, ev, _ii in b44_evs:
                            if not ep or ep[0] == "metadata":
                                continue
                            ev_raw = ev.strip()
                            ev_clean = ev_raw.strip("\"'").strip()
                            if ep == ("spec", "sourcerepos"):
                                sr_items = (
                                    [p.strip().strip("\"'").strip() for p in ev_raw[1:-1].split(",") if p.strip()]
                                    if (ev_raw.startswith("[") and ev_raw.endswith("]"))
                                    else [ev_clean]
                                )
                                for sr_i in sr_items:
                                    if (sr_i == "*" or re.match(r"^(?:http|git)://", sr_i, re.IGNORECASE)) and bln not in ap_wild_seen:
                                        ap_wild_seen.add(bln)
                                        findings.append(
                                            AuditFinding(
                                                rule_id="idp-gitops-signing-policy-weak",
                                                severity="HIGH",
                                                standard="SLSA v1.0 / CNCF Argo CD AppProject / Plan B Wave B4.4",
                                                location=f"{rel}:{bln}",
                                                summary=f"Argo CD `AppProject` allows wildcard or cleartext `spec.sourceRepos` entry `{sr_i}`.",
                                                remediation="Pin explicit `https://` or `ssh://` repository URLs in `spec.sourceRepos` (`argocd_gitops_signature_policy.yaml`).",
                                                matched_token="argocd-wildcard-source-repo",
                                            )
                                        )
                            elif ep == ("spec", "destinations", "server") and ev_clean == "*" and bln not in ap_dest_seen:
                                # RT-B44-H6: Unrestricted wildcard cluster destination `server: "*"`!
                                ap_dest_seen.add(bln)
                                findings.append(
                                    AuditFinding(
                                        rule_id="idp-gitops-signing-policy-weak",
                                        severity="HIGH",
                                        standard="Zero-Trust GitOps / CNCF Argo CD AppProject / Plan B Wave B4.4",
                                        location=f"{rel}:{bln}",
                                        summary='Argo CD `AppProject` allows wildcard cluster destination `spec.destinations[].server: "*"`.',
                                        remediation="Restrict `spec.destinations` to explicit cluster URLs and namespaces (`argocd_gitops_signature_policy.yaml`).",
                                        matched_token="argocd-wildcard-source-repo",
                                    )
                                )
                            elif ep == ("spec", "signaturekeys", "keyid") and ev_clean:
                                ap_has_sig_key = True
                        if not ap_has_sig_key:
                            findings.append(
                                AuditFinding(
                                    rule_id="idp-gitops-signing-policy-weak",
                                    severity="HIGH",
                                    standard="SLSA v1.0 Source Integrity / CNCF Argo CD AppProject / Plan B Wave B4.4",
                                    location=f"{rel}:{d44_kind_ln or d44_first_ln}",
                                    summary="Argo CD `AppProject` omits `spec.signatureKeys` (unverified/unsigned Git commits permitted for cluster sync).",
                                    remediation="Pin trusted GPG/SSH signing key IDs under `spec.signatureKeys` (`argocd_gitops_signature_policy.yaml`).",
                                    matched_token="argocd-missing-signature-keys",
                                )
                            )

                    # 4. CNCF Flux CD `OCIRepository`, `GitRepository`, `HelmRepository` & `Bucket` YAML (RT-B44-C1, H4, L2-C1)
                    if "source.toolkit.fluxcd.io/" in d44_api and d44_kind in ("ocirepository", "gitrepository", "helmrepository", "bucket"):
                        fl_verify_provider = ""
                        fl_verify_mode = ""
                        fl_verify_has_secret = False
                        fl_insec_flagged_lns: set = set()
                        for bln, ep, ev, _ii in b44_evs:
                            if not ep or ep[0] == "metadata":
                                continue
                            ev_raw = ev.strip()
                            is_q_f = len(ev_raw) >= 2 and ev_raw[0] in ('"', "'") and ev_raw[-1] == ev_raw[0]
                            ev_clean = ev_raw.strip("\"'").strip()
                            ev_l = ev_clean.lower()
                            if ep == ("spec", "insecure"):
                                if is_q_f or ev_l != "false":
                                    fl_insec_flagged_lns.add(bln)
                                    findings.append(
                                        AuditFinding(
                                            rule_id="idp-gitops-signing-policy-weak",
                                            severity="CRITICAL",
                                            standard="NSA PP-26-4956 Action 2 / CNCF Flux CD / Plan B Wave B4.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"Flux CD `{d44_kind}` enables or invalidates `spec.insecure: {ev_raw}` (allows cleartext/unverified transport).",
                                            remediation="Set `spec.insecure: false` (`flux_notation_oci_verify_policy.yaml`).",
                                            matched_token="flux-oci-insecure-registry",
                                        )
                                    )
                            elif ep == ("spec", "url"):
                                if (d44_kind in ("ocirepository", "helmrepository", "bucket") and re.match(r"^http://", ev_clean, re.IGNORECASE)) or (
                                    d44_kind == "gitrepository" and re.match(r"^(?:http|git)://", ev_clean, re.IGNORECASE)
                                ):
                                    findings.append(
                                        AuditFinding(
                                            rule_id="idp-gitops-signing-policy-weak",
                                            severity="CRITICAL",
                                            standard="NSA PP-26-4956 Action 2 / CNCF Flux CD / Plan B Wave B4.4",
                                            location=f"{rel}:{bln}",
                                            summary=f"Flux CD `{d44_kind}` configures cleartext source URL `{ev_clean}`.",
                                            remediation="Use `oci://` (with `insecure: false`) or `https://`/`ssh://` (`flux_notation_oci_verify_policy.yaml`).",
                                            matched_token="flux-oci-insecure-registry",
                                        )
                                    )
                            elif ep == ("spec", "verify", "provider"):
                                fl_verify_provider = ev_l
                            elif ep == ("spec", "verify", "mode"):
                                fl_verify_mode = ev_l
                            elif ep == ("spec", "verify", "secretref", "name") and ev_clean:
                                fl_verify_has_secret = True

                        # RT-B44-L2-C1: Parse `spec.verify.matchOIDCIdentity` PER LIST ITEM (blocks split-entry issuer/subject bypass!)
                        fl_oidc_items: List[Tuple[str, str]] = []
                        if d44_kind == "ocirepository":
                            in_fl_meta_o = False
                            in_oidc_list = False
                            oidc_list_ind = -1
                            cur_oi_iss = ""
                            cur_oi_sub = ""
                            cur_oi_active = False

                            def _flush_oi() -> None:
                                nonlocal cur_oi_iss, cur_oi_sub, cur_oi_active
                                if cur_oi_active:
                                    fl_oidc_items.append((cur_oi_iss, cur_oi_sub))
                                cur_oi_iss = ""
                                cur_oi_sub = ""
                                cur_oi_active = False

                            for bln, bact in b44_clean_doc:
                                if not bact.strip():
                                    continue
                                ind_o = len(bact) - len(bact.lstrip(" "))
                                st_o = bact.lstrip(" ")
                                if ind_o == 0:
                                    _flush_oi()
                                    in_oidc_list = False
                                    in_fl_meta_o = bool(re.match(r'^["\']?metadata["\']?\s*:', st_o, re.IGNORECASE))
                                if in_fl_meta_o:
                                    continue
                                if not in_oidc_list:
                                    m_oh = re.match(r'^["\']?matchOIDCIdentity["\']?\s*:\s*(.*)$', st_o, re.IGNORECASE)
                                    if m_oh:
                                        oh_rhs = m_oh.group(1).strip()
                                        if oh_rhs.startswith("["):
                                            for m_obj_o in re.finditer(r"\{[^{}]*\}", oh_rhs):
                                                o_str = m_obj_o.group(0)
                                                mi_o = re.search(r'["\']?issuer["\']?\s*:\s*(?:"([^"]*)"|\'([^\']*)\'|([^,\}\s]+))', o_str, re.IGNORECASE)
                                                ms_o = re.search(r'["\']?subject["\']?\s*:\s*(?:"([^"]*)"|\'([^\']*)\'|([^,\}\s]+))', o_str, re.IGNORECASE)
                                                fl_oidc_items.append((
                                                    ((mi_o.group(1) or mi_o.group(2) or mi_o.group(3) or "").strip()) if mi_o else "",
                                                    ((ms_o.group(1) or ms_o.group(2) or ms_o.group(3) or "").strip()) if ms_o else "",
                                                ))
                                        else:
                                            in_oidc_list = True
                                            oidc_list_ind = ind_o
                                    continue
                                # Inside block `matchOIDCIdentity:` list
                                if ind_o <= oidc_list_ind and not st_o.startswith("-"):
                                    _flush_oi()
                                    in_oidc_list = False
                                    continue
                                if st_o.startswith("-"):
                                    _flush_oi()
                                    cur_oi_active = True
                                    rest_o = st_o[1:].strip()
                                    if rest_o.startswith("{") and "}" in rest_o:
                                        mi_o = re.search(r'["\']?issuer["\']?\s*:\s*(?:"([^"]*)"|\'([^\']*)\'|([^,\}\s]+))', rest_o, re.IGNORECASE)
                                        ms_o = re.search(r'["\']?subject["\']?\s*:\s*(?:"([^"]*)"|\'([^\']*)\'|([^,\}\s]+))', rest_o, re.IGNORECASE)
                                        cur_oi_iss = ((mi_o.group(1) or mi_o.group(2) or mi_o.group(3) or "").strip()) if mi_o else ""
                                        cur_oi_sub = ((ms_o.group(1) or ms_o.group(2) or ms_o.group(3) or "").strip()) if ms_o else ""
                                        _flush_oi()
                                        continue
                                    eval_o = rest_o
                                else:
                                    eval_o = st_o
                                m_okv = re.match(r'^["\']?(issuer|subject)["\']?\s*:\s*(.*)$', eval_o, re.IGNORECASE)
                                if m_okv and cur_oi_active:
                                    ov_c = m_okv.group(2).strip().rstrip(",}").strip().strip("\"'").strip()
                                    if m_okv.group(1).lower() == "issuer":
                                        cur_oi_iss = ov_c
                                    else:
                                        cur_oi_sub = ov_c
                            _flush_oi()

                        # Catch bare implicit-null / flow-map `insecure:` outside `metadata:`
                        in_fl_meta = False
                        for bln, bact in b44_clean_doc:
                            if bact.strip() and not bact.startswith((" ", "\t")):
                                in_fl_meta = bool(re.match(r'^["\']?metadata["\']?\s*:', bact, re.IGNORECASE))
                            if in_fl_meta:
                                continue
                            if re.match(r'^\s*["\']?insecure["\']?\s*:\s*(\{.*\})?\s*$', bact, re.IGNORECASE) and bln not in fl_insec_flagged_lns:
                                fl_insec_flagged_lns.add(bln)
                                findings.append(
                                    AuditFinding(
                                        rule_id="idp-gitops-signing-policy-weak",
                                        severity="CRITICAL",
                                        standard="NSA PP-26-4956 Action 2 / CNCF Flux CD / Plan B Wave B4.4",
                                        location=f"{rel}:{bln}",
                                        summary=f"Flux CD `{d44_kind}` sets implicit-null or flow-map `insecure:` (fail-closed rejection).",
                                        remediation="Explicitly set `spec.insecure: false` (`flux_notation_oci_verify_policy.yaml`).",
                                        matched_token="flux-oci-insecure-registry",
                                    )
                                )
                        # RT-B44-C1 & RT-B44-L2-C1: Enforce pinned trust root (`secretRef.name` OR per-item non-wildcard `matchOIDCIdentity`)!
                        if d44_kind == "ocirepository":
                            has_pinned_oidc = bool(fl_oidc_items) and all(
                                (not _is_wildcard_oidc_pattern(iss)) and (not _is_wildcard_oidc_pattern(sub))
                                for iss, sub in fl_oidc_items
                            )
                            oci_verify_pinned = (
                                (fl_verify_provider == "cosign" and (fl_verify_has_secret or has_pinned_oidc))
                                or (fl_verify_provider == "notation" and fl_verify_has_secret)
                            )
                            if not oci_verify_pinned:
                                findings.append(
                                    AuditFinding(
                                        rule_id="idp-gitops-signing-policy-weak",
                                        severity="CRITICAL" if fl_verify_provider in ("cosign", "notation") else "HIGH",
                                        standard="SLSA v1.0 / CNCF Flux CD Artifact Verification / Plan B Wave B4.4",
                                        location=f"{rel}:{d44_kind_ln or d44_first_ln}",
                                        summary="Flux CD `OCIRepository` lacks pinned cryptographic signature verification (requires `provider: cosign` + `secretRef.name` or non-wildcard `matchOIDCIdentity`, or `provider: notation` + `secretRef.name`).",
                                        remediation="Pin `spec.verify.secretRef.name` (or non-wildcard `matchOIDCIdentity` issuer & subject) (`flux_notation_oci_verify_policy.yaml`).",
                                        matched_token="flux-oci-missing-verify",
                                    )
                                )
                        elif d44_kind == "gitrepository":
                            git_verify_pinned = (
                                fl_verify_mode in ("head", "tag", "tagandhead") and fl_verify_has_secret
                            )
                            if not git_verify_pinned:
                                findings.append(
                                    AuditFinding(
                                        rule_id="idp-gitops-signing-policy-weak",
                                        severity="HIGH",
                                        standard="SLSA v1.0 / CNCF Flux CD Git Verification / Plan B Wave B4.4",
                                        location=f"{rel}:{d44_kind_ln or d44_first_ln}",
                                        summary="Flux CD `GitRepository` lacks pinned GPG commit verification (`spec.verify.mode` + `spec.verify.secretRef.name`).",
                                        remediation="Add `spec.verify.mode: HEAD` and `spec.verify.secretRef.name` (`flux_notation_oci_verify_policy.yaml`).",
                                        matched_token="flux-oci-missing-verify",
                                    )
                                )

    # REX-002, RT-B33-08, RT-B53-05, RT-B63-H4, Wave B1.4, Wave B2.4, Wave B3.4 & Wave B4.4 (RT-B44-H1): Non-suppressible CRITICAL tokens!
    _NON_SUPPRESSIBLE_TOKENS = frozenset({
        "azure-vpn-hardcoded-shared-key",
        "gcp-vpn-hardcoded-shared-secret",
        "hsm-key-extractable-enabled",
        "psbt-xprv-leak",
        "intoto-unsigned-envelopes-allowed",
        "etcd-client-cert-auth-disabled",
        "zk-fiat-shamir-unabsorbed-inputs",
        "zk-rollup-instant-verifier-upgrade",
        "consul-mtls-verify-disabled",
        "cloudflared-no-tls-verify-enabled",
        "nebula-firewall-inbound-allow",
        "keycloak-ssl-required-none",
        "dex-cleartext-http-issuer",
        "argocd-server-insecure-cleartext",
        "flux-oci-insecure-registry",
    })
    active_findings: List[AuditFinding] = []
    suppressed_findings: List[Dict[str, str]] = []
    for f in findings:
        if f.rule_id in NON_SUPPRESSIBLE_RULES or f.matched_token in _NON_SUPPRESSIBLE_TOKENS:
            active_findings.append(f)
            continue
        loc_file_raw, _, loc_line_s = f.location.rpartition(":")
        loc_file = loc_file_raw.replace("\\", "/")
        loc_line = int(loc_line_s) if loc_line_s.isdigit() else 0
        inl = inline_suppressions.get((loc_file, loc_line))
        if inl is not None and inl[0] == f.rule_id.lower():
            suppressed_findings.append(
                {
                    "rule_id": f.rule_id,
                    "location": f.location,
                    "mechanism": "inline",
                    "reason": inl[1],
                }
            )
            continue
        matched_pat = _match_cryptoshieldignore(loc_file, ignore_patterns) if ignore_patterns else None
        if matched_pat is not None:
            suppressed_findings.append(
                {
                    "rule_id": f.rule_id,
                    "location": f.location,
                    "mechanism": "cryptoshieldignore",
                    "reason": f"Matched .cryptoshieldignore pattern '{matched_pat}'",
                }
            )
            continue
        active_findings.append(f)

    return {
        "epistemic_tag": "OFFICIAL_POLICY",
        "target_directory": str(target_dir),
        "files_scanned": files_scanned,
        "rfc_10024_hybrid_detected": rfc10024_hybrid_found,
        "finding_count": len(active_findings),
        "suppressed_count": len(suppressed_findings),
        "suppressed_findings": suppressed_findings,
        "severity_counts": {
            sev: sum(1 for f in active_findings if f.severity == sev)
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "INFO")
        },
        "findings": [asdict(f) for f in active_findings],
    }
