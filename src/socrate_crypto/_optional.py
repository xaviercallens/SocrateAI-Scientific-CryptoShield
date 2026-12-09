"""Lazy loading of optional third-party dependencies.

The CLI, GUI, auditors and threat feed are stdlib-only. numpy is only needed by the numerical
simulation modules (attack_sim, leak_resilience_loop, mini_cirg timing/telemetry statistics and
lattice_reconciliation) and is shipped as the optional ``sim`` extra.
"""

from __future__ import annotations

from types import ModuleType

SIM_EXTRA_HINT = "pip install 'socrate-crypto[sim]'"


def require_numpy(feature: str) -> ModuleType:
    """Import numpy on first use, or raise an ImportError that names the feature and the extra."""
    try:
        import numpy
    except ImportError as exc:  # pragma: no cover - exercised only without numpy
        raise ImportError(f"{feature} requires numpy, which is not installed. Install it with: {SIM_EXTRA_HINT}") from exc
    return numpy
