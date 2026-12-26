"""SocrateAI Scientific Cryptography: Reproducible ECC Risk & Cryptanalysis Suite."""

from .curves import CURVE_CATALOG, CurveSpec, get_curve
from .nist_seeds import NIST_SEED_RECORDS, verify_all_nist_seeds, verify_nist_seed

__version__ = "2.27.0"

__all__ = [
    "__version__",
    "CURVE_CATALOG",
    "CurveSpec",
    "get_curve",
    "NIST_SEED_RECORDS",
    "verify_all_nist_seeds",
    "verify_nist_seed",
]
