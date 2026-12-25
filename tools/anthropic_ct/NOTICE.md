# Third-Party Attribution — `tools/anthropic_ct/`

The files in this directory are vendored from [`anthropics/crypto-notes`](https://github.com/anthropics/crypto-notes)
at commit `a9d52cd` (released December 22, 2026), which is dual-licensed under
**MIT** (`LICENSE-MIT`) or **CC0 1.0 Universal** (`LICENSE-CC0`):

- `listing.py` ← `tools/ct/listing.py`
- `float.py` ← `tools/ct/float/float.py` (import path adjusted to sibling directory)
- `float_plants.S` ← `tools/ct/float/plants.S`
- `cmov.py` ← `tools/ct/cmov/cmov.py` (import path adjusted to sibling directory)
- `cmov_plants.S` ← `tools/ct/cmov/plants.S`
- `sites.py` ← `tools/mutate/sites.py` (import path adjusted to sibling directory)
- `record.py` ← `tools/check/record.py`

## Scope & Anti-Verification-Facade Disclaimer

Static ELF scanning (`float.py`, `cmov.py`) verifies compiled machine code on the
tested target architecture and compiler flags (no variable-time floating-point
arithmetic, no memory-operand `cmov` instructions that may skip loads on false
conditions). It does **not** prove immunity against microarchitectural
data-dependent prefetchers (such as Apple M2 GoFetch DMP) or data-dependent
frequency scaling (such as AMD Zen 5 DVFS / Hertzbleed); empirical target-silicon
measurement (e.g., `dudect` / hardware cycle probes) remains mandatory for those
side-channel classes.
