"""Mutable Zeroizing Secret Buffer & Core-Dump Guard (Scenario #6 Hardening).

Provides POSIX core-dump suppression (`RLIMIT_CORE = (0, 0)`) and a context-managed
mutable `bytearray` container (`ZeroizingSecretBuf`) that avoids storing immutable
`str` copies, exposes read-only `memoryview` slices without creating immutable
`bytes` duplicates, performs constant-time comparisons, and explicitly overwrites
every byte with `0x00` on `.wipe()`, context exit, or finalization.
"""

from __future__ import annotations

import ctypes
import hmac
import os
import sys
from typing import Any, Union

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX platforms
    resource = None  # type: ignore[assignment]

SecretBytesLike = Union[bytes, bytearray, memoryview]

_PR_GET_DUMPABLE = 3
_PR_SET_DUMPABLE = 4


def _set_linux_nondumpable() -> bool:
    """Invoke Linux `prctl(PR_SET_DUMPABLE, 0)` to block ptrace & core dumps (best-effort)."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        libc = ctypes.CDLL(None)
        if libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
            return False
        return libc.prctl(_PR_GET_DUMPABLE, 0, 0, 0, 0) == 0
    except (OSError, AttributeError):
        return False


def disable_core_dumps() -> bool:
    """Disable POSIX core dumps (`RLIMIT_CORE = (0, 0)`) and Linux `PR_SET_DUMPABLE = 0`.

    Returns `True` when `RLIMIT_CORE` is confirmed at `(0, 0)` (and `PR_SET_DUMPABLE=0` attempted on Linux),
    or `False` on platforms/environments where `resource.setrlimit` is unavailable or denied.
    """
    if resource is None or not hasattr(resource, "RLIMIT_CORE"):
        return False
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
        _set_linux_nondumpable()
        return soft == 0 and hard == 0
    except (ValueError, OSError):
        return False


class ZeroizingSecretBuf:
    """Context-managed mutable `bytearray` wrapper with explicit in-place `0x00` zeroization."""

    __slots__ = ("_buf", "_wiped")

    def __init__(self, data: SecretBytesLike, *, take_ownership: bool = False) -> None:
        self._buf = bytearray()
        self._wiped = False
        if isinstance(data, str) or not isinstance(data, (bytes, bytearray, memoryview)):
            raise ValueError("ZeroizingSecretBuf requires bytes, bytearray, or memoryview (never str)")
        if take_ownership and isinstance(data, bytearray):
            self._buf = data
        else:
            self._buf = bytearray(data)

    @classmethod
    def from_bytes(cls, data: SecretBytesLike) -> ZeroizingSecretBuf:
        """Construct a zeroizing secret buffer from `bytes`, `bytearray`, or `memoryview`."""
        return cls(data)

    @classmethod
    def from_env(cls, var_name: str, *, clear_env: bool = False, min_bytes: int = 1) -> ZeroizingSecretBuf:
        """Load a secret from an environment variable directly into a mutable UTF-8 `bytearray`."""
        if not isinstance(var_name, str) or not var_name.strip():
            raise ValueError("var_name must be a non-empty environment variable name")
        val = os.environ.pop(var_name, None) if clear_env else os.environ.get(var_name)
        if val is None or not val:
            raise ValueError(f"Environment variable {var_name!r} is missing or empty")
        inst = cls.__new__(cls)
        inst._wiped = False
        inst._buf = bytearray(val, "utf-8")
        if len(inst._buf) < min_bytes:
            inst.wipe()
            raise ValueError(f"Environment variable {var_name} must contain >= {min_bytes} bytes")
        return inst

    @property
    def wiped(self) -> bool:
        """Return whether this secret buffer has already been zeroized."""
        return self._wiped

    def __len__(self) -> int:
        return len(self._buf)

    def view(self) -> memoryview:
        """Return a read-only `memoryview` directly over the mutable buffer (zero `bytes` copy)."""
        if self._wiped:
            raise ValueError("Secret buffer already wiped")
        return memoryview(self._buf).toreadonly()

    def ct_equals(self, other: Union[SecretBytesLike, ZeroizingSecretBuf]) -> bool:
        """Constant-time equality check via `hmac.compare_digest` on `memoryview` buffers."""
        if self._wiped:
            raise ValueError("Secret buffer already wiped")
        if isinstance(other, ZeroizingSecretBuf):
            if other._wiped:
                raise ValueError("Secret buffer already wiped")
            with self.view() as mv_self, other.view() as mv_other:
                return hmac.compare_digest(mv_self, mv_other)
        if isinstance(other, (bytes, bytearray, memoryview)):
            with self.view() as mv_self, memoryview(other) as mv_other:
                return hmac.compare_digest(mv_self, mv_other)
        raise ValueError("Comparison target must be bytes, bytearray, memoryview, or ZeroizingSecretBuf")

    def wipe(self) -> None:
        """Overwrite every byte of the underlying `bytearray` in place with `0x00`."""
        buf = self._buf
        for i in range(len(buf)):
            buf[i] = 0
        self._wiped = True

    def __enter__(self) -> ZeroizingSecretBuf:
        if self._wiped:
            raise ValueError("Secret buffer already wiped")
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.wipe()

    def __del__(self) -> None:
        try:
            if hasattr(self, "_buf") and not getattr(self, "_wiped", True):
                self.wipe()
        except Exception:
            pass

    def __repr__(self) -> str:
        return f"<ZeroizingSecretBuf len={len(self._buf)} wiped={self._wiped}>"
