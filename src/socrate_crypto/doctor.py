"""One-Command Environment Preflight Doctor (`socrate-crypto doctor` — REX-005).

Provides first-time open-source and SME adopters with a single read-only, zero-network-egress,
zero-PII preflight check verifying:
  1. Python runtime version (>= 3.11 required)
  2. Python `ssl` module TLS 1.3 capability (`ssl.HAS_TLSv1_3`)
  3. OpenSSL CLI version (>= 3.0 required) and native RFC 10024 ML-KEM / hybrid TLS group support (OpenSSL 3.5+)
  4. Docker & Docker Compose availability (optional — for 2-minute container stack)
  5. Rust `cargo`/`rustc` toolchain availability (optional — for building `runux-crypto-fw` from source)
  6. Local loopback TCP/UDP port availability (default: TCP 8484 Shield GUI, TCP 8443 TLS Shield, UDP 8500 IKEv2)
  7. Pinned ECDSA-P384 signed Threat-Intel Feed verification (`load_threat_feed(..., require_signed=True)`)
  8. Plan B Patch Kit (`manifest.json`) & SHA-256 sealed User REX backlog integrity
  9. Optional Lean 4 formal verifier availability (`lean --version`)

Security & Hygiene Invariants:
- Strictly read-only, zero network egress (loopback bind probe only, immediately closed).
- Never uses `shell=True`; every subprocess uses explicit argv, `stdin=DEVNULL`, UTF-8 replace decoding, 4s timeout, and 64 KiB output cap.
- Filters relative/empty entries from `PATH` to prevent CWD binary hijacking inside untrusted repositories.
- Sanitizes all detected strings to prevent leaking host home paths (`/home/<user>`, `/Users/<user>`, `/root`, `C:\\Users\\<user>`, dynamic `Path.home()`) or ANSI/C0/C1 control characters.
- Rejects symlinked `--repo-root`, `--feed`, or `--backlog` paths fail-closed via `reject_symlink_components`, and fails closed when explicitly specified paths do not exist.
- Strictly tagged `LOCAL_ENVIRONMENT_PREFLIGHT` to preserve workspace epistemic separation.
"""

from __future__ import annotations

import datetime as dt
import errno
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .threat_feed import (
    MAX_FEED_BYTES,
    load_threat_feed,
    read_regular_file_bounded,
    strict_json_loads,
)
from .user_rex import DEFAULT_REX_BACKLOG_PATH, load_rex_backlog, reject_symlink_components

DOCTOR_SCHEMA_VERSION = "1.0.0"
DOCTOR_EPISTEMIC_TAG = "LOCAL_ENVIRONMENT_PREFLIGHT"
DEFAULT_TCP_PORTS: Tuple[int, ...] = (8484, 8443)
DEFAULT_UDP_PORTS: Tuple[int, ...] = (8500,)
MAX_PORTS_PER_PROTO = 16
_SUBPROCESS_TIMEOUT_SEC = 4.0
_MAX_CMD_OUTPUT_CHARS = 65536

_ANSI_ESCAPE_RE = re.compile(r"(?:\x1b\[|\x9b)[0-9;]*[A-Za-z]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_HOST_HOME_PATH_RE = re.compile(
    r"(?:/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|/root(?=/|\b)|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)",
    re.IGNORECASE,
)
_OPENSSL_VER_RE = re.compile(r"\bOpenSSL\s+(\d+)\.(\d+)(?:\.(\d+))?", re.IGNORECASE)
_LIBRESSL_VER_RE = re.compile(r"\bLibreSSL\s+(\d+)\.(\d+)(?:\.(\d+))?", re.IGNORECASE)
_BORINGSSL_VER_RE = re.compile(r"\bBoringSSL\b", re.IGNORECASE)
_MLKEM_ALG_RE = re.compile(
    r"\b(?:ML-?KEM-?(?:512|768|1024)|X25519MLKEM768|SecP384r1MLKEM1024|SecP256r1MLKEM768)\b",
    re.IGNORECASE,
)


def _safe_home_dir() -> Optional[Path]:
    try:
        return Path.home()
    except (RuntimeError, OSError):
        return None


def sanitize_doctor_text(text: str, max_len: int = 240) -> str:
    """Strip ANSI/C1 escapes, control chars, and host home-directory paths from diagnostic text."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text or "")
    cleaned = _CTRL_CHARS_RE.sub("", cleaned)
    home = _safe_home_dir()
    if home is not None:
        home_s = str(home)
        if len(home_s) > 1:
            cleaned = cleaned.replace(home_s, "<HOME>")
    cleaned = _HOST_HOME_PATH_RE.sub("<HOME>", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def _validate_port_list(ports: Sequence[int], label: str) -> Tuple[int, ...]:
    if len(ports) > MAX_PORTS_PER_PROTO:
        raise ValueError(f"{label} exceeds maximum of {MAX_PORTS_PER_PROTO} ports")
    seen: List[int] = []
    for p in ports:
        if isinstance(p, bool) or not isinstance(p, int) or not (1 <= p <= 65535):
            raise ValueError(f"Invalid port in {label}: {p!r} (must be integer 1..65535)")
        if p not in seen:
            seen.append(p)
    return tuple(seen)


def parse_port_csv(raw: str, label: str = "ports") -> Tuple[int, ...]:
    """Parse a comma-separated port list like '8484,8443' strictly (empty string -> empty tuple)."""
    if not isinstance(raw, str):
        raise ValueError(f"{label} must be a comma-separated string")
    stripped = raw.strip()
    if not stripped:
        return ()
    parts = [tok.strip() for tok in stripped.split(",")]
    if len(parts) > MAX_PORTS_PER_PROTO:
        raise ValueError(f"{label} exceeds maximum of {MAX_PORTS_PER_PROTO} ports")
    parsed: List[int] = []
    for tok in parts:
        if not re.fullmatch(r"\d{1,5}", tok):
            raise ValueError(f"Invalid port token in {label}: {tok!r}")
        parsed.append(int(tok))
    return _validate_port_list(parsed, label)


def _run_probe_cmd(argv: Sequence[str], timeout: float = _SUBPROCESS_TIMEOUT_SEC) -> Tuple[int, str, str]:
    """Execute a read-only diagnostic command safely (no shell, DEVNULL stdin, UTF-8 replace, bounded timeout & output)."""
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    try:
        proc = subprocess.run(
            list(argv),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
            check=False,
        )
        return proc.returncode, (proc.stdout or "")[:_MAX_CMD_OUTPUT_CHARS], (proc.stderr or "")[:_MAX_CMD_OUTPUT_CHARS]
    except (OSError, subprocess.SubprocessError) as exc:
        return -1, "", str(exc)


def _find_binary(name: str, fallback_rel_under_home: Optional[str] = None) -> Tuple[Optional[str], str]:
    """Locate an executable strictly via absolute PATH directories (never relative/CWD) or optional user toolchain subdir."""
    raw_path = os.environ.get("PATH", "")
    safe_dirs = [d for d in raw_path.split(os.pathsep) if d and os.path.isabs(d)]
    if safe_dirs:
        on_path = shutil.which(name, path=os.pathsep.join(safe_dirs))
        if on_path and os.path.isabs(on_path):
            # Guard Windows implicit CWD lookup inside shutil.which (normalizing trailing separators & drive case)
            norm_safe = {os.path.normcase(os.path.normpath(d)) for d in safe_dirs}
            if sys.platform != "win32" or os.path.normcase(os.path.normpath(os.path.dirname(on_path))) in norm_safe:
                return on_path, "PATH"
    if fallback_rel_under_home:
        home = _safe_home_dir()
        if home is not None:
            candidate = home / fallback_rel_under_home
            try:
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    return str(candidate), f"~/{fallback_rel_under_home}"
            except OSError:
                pass
    return None, "missing"


def _probe_loopback_port(port: int, proto: str) -> Tuple[bool, str]:
    """Check whether `127.0.0.1:<port>` is free to bind (immediately closes socket; zero traffic sent)."""
    if proto == "tcp":
        sock_type = socket.SOCK_STREAM
    elif proto == "udp":
        sock_type = socket.SOCK_DGRAM
    else:
        raise ValueError(f"Unsupported protocol for port probe: {proto!r}")
    in_use_errnos = {errno.EADDRINUSE, 98, 48, 10048}
    perm_errnos = {errno.EACCES, 13, 10013}
    try:
        with socket.socket(socket.AF_INET, sock_type) as s:
            s.bind(("127.0.0.1", port))
            return True, "available"
    except OSError as exc:
        code = getattr(exc, "errno", None)
        if code in in_use_errnos:
            return False, "in_use"
        if code in perm_errnos:
            return False, "permission_denied"
        return False, "unavailable"


def _make_check(
    *,
    check_id: str,
    name: str,
    status: str,
    required: bool,
    detected: str,
    remediation: str,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if status not in ("PASS", "WARN", "FAIL"):
        raise ValueError(f"Invalid doctor check status: {status!r}")
    out: Dict[str, Any] = {
        "id": check_id,
        "name": name,
        "status": status,
        "required": required,
        "detected": sanitize_doctor_text(detected),
        "remediation": sanitize_doctor_text(remediation, max_len=360) if remediation else "",
    }
    if details is not None:
        out["details"] = details
    return out


def run_environment_doctor(
    *,
    repo_root: Optional[Path] = None,
    feed_path: Optional[Path] = None,
    backlog_path: Optional[Path] = None,
    tcp_ports: Sequence[int] = DEFAULT_TCP_PORTS,
    udp_ports: Sequence[int] = DEFAULT_UDP_PORTS,
    cmd_runner: Optional[Callable[[Sequence[str], float], Tuple[int, str, str]]] = None,
    port_prober: Optional[Callable[[int, str], Tuple[bool, str]]] = None,
    binary_finder: Optional[Callable[[str, Optional[str]], Tuple[Optional[str], str]]] = None,
) -> Dict[str, Any]:
    """Run all SocrateAI CryptoShield environment preflight checks and return a zero-PII structured report."""
    valid_tcp = _validate_port_list(tcp_ports, "tcp_ports")
    valid_udp = _validate_port_list(udp_ports, "udp_ports")

    root_dir = Path(repo_root) if repo_root is not None else Path(".")
    reject_symlink_components(root_dir)
    if repo_root is not None and not root_dir.is_dir():
        raise ValueError("Specified repo_root does not exist or is not a directory")
    if feed_path is not None:
        reject_symlink_components(Path(feed_path))
    if backlog_path is not None:
        reject_symlink_components(Path(backlog_path))

    run_cmd = cmd_runner or _run_probe_cmd
    probe_port = port_prober or _probe_loopback_port
    find_bin = binary_finder or _find_binary

    checks: List[Dict[str, Any]] = []

    # 1. Python runtime (>= 3.11 required)
    py_ver = sys.version_info
    py_str = f"{py_ver.major}.{py_ver.minor}.{py_ver.micro}"
    if (py_ver.major, py_ver.minor) >= (3, 11):
        checks.append(
            _make_check(
                check_id="python_runtime",
                name="Python Runtime (>= 3.11)",
                status="PASS",
                required=True,
                detected=f"Python {py_str}",
                remediation="",
            )
        )
    else:
        checks.append(
            _make_check(
                check_id="python_runtime",
                name="Python Runtime (>= 3.11)",
                status="FAIL",
                required=True,
                detected=f"Python {py_str} (unsupported)",
                remediation="Upgrade to Python 3.11+ (required for SocrateAI CryptoShield zero-dependency stdlib modules).",
            )
        )

    # 2. Python ssl module TLS 1.3 support
    py_ssl_ver = getattr(ssl, "OPENSSL_VERSION", "unknown")
    has_tls13 = bool(getattr(ssl, "HAS_TLSv1_3", False))
    checks.append(
        _make_check(
            check_id="python_ssl_tls13",
            name="Python SSL TLS 1.3 Support",
            status="PASS" if has_tls13 else "FAIL",
            required=True,
            detected=f"{py_ssl_ver} (HAS_TLSv1_3={has_tls13})",
            remediation="" if has_tls13 else "Rebuild or install Python linked against OpenSSL 3.0+ with TLS 1.3 enabled.",
        )
    )

    # 3. OpenSSL CLI & RFC 10024 ML-KEM support
    openssl_bin, _ = find_bin("openssl", None)
    if not openssl_bin:
        checks.append(
            _make_check(
                check_id="openssl_tls_and_mlkem",
                name="OpenSSL CLI & RFC 10024 ML-KEM Support",
                status="FAIL",
                required=True,
                detected="openssl binary not found on PATH",
                remediation="Install OpenSSL 3.5+ (or 3.0+ minimum) so X.509 PEM auditing and ECDSA-P384 threat-feed verification work.",
                details={"openssl_present": False, "mlkem_supported": False},
            )
        )
    else:
        rc_v, out_v, err_v = run_cmd([openssl_bin, "version"], _SUBPROCESS_TIMEOUT_SEC)
        ver_raw = (out_v or err_v).strip()
        ver_line = ver_raw.splitlines()[0].strip() if ver_raw else ""
        ossl_m = _OPENSSL_VER_RE.search(ver_line)
        libressl_m = _LIBRESSL_VER_RE.search(ver_line)
        boringssl_m = _BORINGSSL_VER_RE.search(ver_line)

        if rc_v != 0:
            checks.append(
                _make_check(
                    check_id="openssl_tls_and_mlkem",
                    name="OpenSSL CLI & RFC 10024 ML-KEM Support",
                    status="FAIL",
                    required=True,
                    detected=f"openssl version failed (rc={rc_v})",
                    remediation="Repair or reinstall OpenSSL 3.5+ (or 3.0+ minimum).",
                    details={"openssl_present": True, "mlkem_supported": False},
                )
            )
        elif ossl_m is not None and int(ossl_m.group(1)) < 3:
            checks.append(
                _make_check(
                    check_id="openssl_tls_and_mlkem",
                    name="OpenSSL CLI & RFC 10024 ML-KEM Support",
                    status="FAIL",
                    required=True,
                    detected=f"{ver_line} (< 3.0 EOL)",
                    remediation="Upgrade from EOL OpenSSL < 3.0 to OpenSSL 3.5+ for TLS 1.3 P-384 and RFC 10024 ML-KEM hybrid support.",
                    details={"openssl_present": True, "mlkem_supported": False},
                )
            )
        elif libressl_m is not None:
            rc_kem, out_kem, _ = run_cmd([openssl_bin, "list", "-kem-algorithms"], _SUBPROCESS_TIMEOUT_SEC)
            rc_grp, out_grp, _ = run_cmd([openssl_bin, "list", "-tls-groups"], _SUBPROCESS_TIMEOUT_SEC)
            mlkem_algs = sorted({
                m.group(0)
                for m in _MLKEM_ALG_RE.finditer((out_kem if rc_kem == 0 else "") + "\n" + (out_grp if rc_grp == 0 else ""))
            })
            checks.append(
                _make_check(
                    check_id="openssl_tls_and_mlkem",
                    name="OpenSSL CLI & RFC 10024 ML-KEM Support",
                    status="WARN",
                    required=True,
                    detected=f"{ver_line} (LibreSSL detected; native RFC 10024 ML-KEM={bool(mlkem_algs)})",
                    remediation="Install Homebrew/package OpenSSL 3.5+ (or use Docker) for full RFC 10024 X25519MLKEM768 / SecP384r1MLKEM1024 support.",
                    details={"openssl_present": True, "mlkem_supported": bool(mlkem_algs), "mlkem_algorithms": mlkem_algs[:12]},
                )
            )
        elif boringssl_m is not None:
            checks.append(
                _make_check(
                    check_id="openssl_tls_and_mlkem",
                    name="OpenSSL CLI & RFC 10024 ML-KEM Support",
                    status="WARN",
                    required=True,
                    detected=f"{ver_line} (BoringSSL CLI differs from standard OpenSSL flags)",
                    remediation="Install standard OpenSSL 3.5+ CLI (or use Docker) for full X.509/ECDSA-P384 CLI verification and RFC 10024 probing.",
                    details={"openssl_present": True, "mlkem_supported": False, "mlkem_algorithms": []},
                )
            )
        elif ossl_m is not None and int(ossl_m.group(1)) >= 3:
            rc_kem, out_kem, _ = run_cmd([openssl_bin, "list", "-kem-algorithms"], _SUBPROCESS_TIMEOUT_SEC)
            rc_grp, out_grp, _ = run_cmd([openssl_bin, "list", "-tls-groups"], _SUBPROCESS_TIMEOUT_SEC)
            mlkem_algs = sorted({
                m.group(0)
                for m in _MLKEM_ALG_RE.finditer((out_kem if rc_kem == 0 else "") + "\n" + (out_grp if rc_grp == 0 else ""))
            })
            if mlkem_algs:
                checks.append(
                    _make_check(
                        check_id="openssl_tls_and_mlkem",
                        name="OpenSSL CLI & RFC 10024 ML-KEM Support",
                        status="PASS",
                        required=True,
                        detected=f"{ver_line} | ML-KEM/Hybrid groups: {', '.join(mlkem_algs[:6])}",
                        remediation="",
                        details={"openssl_present": True, "mlkem_supported": True, "mlkem_algorithms": mlkem_algs[:12]},
                    )
                )
            else:
                checks.append(
                    _make_check(
                        check_id="openssl_tls_and_mlkem",
                        name="OpenSSL CLI & RFC 10024 ML-KEM Support",
                        status="WARN",
                        required=True,
                        detected=f"{ver_line} (TLS 1.3 P-384 ready; native ML-KEM requires OpenSSL 3.5+)",
                        remediation="Core P-384 TLS 1.3 & ECDSA-P384 audits work now. Upgrade to OpenSSL 3.5+ (or deploy the Docker stack) for native RFC 10024 X25519MLKEM768 / SecP384r1MLKEM1024.",
                        details={"openssl_present": True, "mlkem_supported": False, "mlkem_algorithms": []},
                    )
                )
        else:
            checks.append(
                _make_check(
                    check_id="openssl_tls_and_mlkem",
                    name="OpenSSL CLI & RFC 10024 ML-KEM Support",
                    status="FAIL",
                    required=True,
                    detected=f"Unrecognized or empty openssl version output: {ver_line or '<empty>'}",
                    remediation="Install standard OpenSSL 3.5+ (or 3.0+ minimum) and ensure `openssl version` reports a valid OpenSSL 3.x string.",
                    details={"openssl_present": True, "mlkem_supported": False},
                )
            )

    # 4. Docker & Docker Compose (optional — required only for containerized 2-minute stack)
    docker_bin, _ = find_bin("docker", None)
    if not docker_bin:
        checks.append(
            _make_check(
                check_id="docker_compose",
                name="Docker & Docker Compose (Optional)",
                status="WARN",
                required=False,
                detected="docker CLI not found",
                remediation="Install Docker Engine + Compose plugin for the 2-minute container stack, or run locally without Docker via: bash deploy/shield_quickstart.sh --scan-dir .",
                details={"docker_cli": False, "compose_plugin": False, "daemon_reachable": False},
            )
        )
    else:
        rc_dv, out_dv, _ = run_cmd([docker_bin, "--version"], _SUBPROCESS_TIMEOUT_SEC)
        rc_dc, out_dc, _ = run_cmd([docker_bin, "compose", "version"], _SUBPROCESS_TIMEOUT_SEC)
        rc_di, out_di, _ = run_cmd([docker_bin, "info", "--format", "{{.ServerVersion}}"], _SUBPROCESS_TIMEOUT_SEC)
        dv_line = out_dv.splitlines()[0].strip() if (rc_dv == 0 and out_dv.strip()) else "docker CLI error"
        compose_ok = rc_dc == 0
        daemon_ok = rc_di == 0 and bool(out_di.strip())
        if rc_dv == 0 and compose_ok and daemon_ok:
            dc_line = out_dc.splitlines()[0].strip() if out_dc.strip() else "compose ok"
            checks.append(
                _make_check(
                    check_id="docker_compose",
                    name="Docker & Docker Compose (Optional)",
                    status="PASS",
                    required=False,
                    detected=f"{dv_line} | {dc_line} | daemon {out_di.strip()}",
                    remediation="",
                    details={"docker_cli": True, "compose_plugin": True, "daemon_reachable": True},
                )
            )
        else:
            missing_parts = []
            if not compose_ok:
                missing_parts.append("docker compose plugin missing")
            if not daemon_ok:
                missing_parts.append("docker daemon unreachable/stopped")
            checks.append(
                _make_check(
                    check_id="docker_compose",
                    name="Docker & Docker Compose (Optional)",
                    status="WARN",
                    required=False,
                    detected=f"{dv_line} ({'; '.join(missing_parts) or 'incomplete'})",
                    remediation="Start the Docker daemon and install docker-compose-plugin for containerized mode, or use local zero-dependency GUI: bash deploy/shield_quickstart.sh --scan-dir .",
                    details={"docker_cli": rc_dv == 0, "compose_plugin": compose_ok, "daemon_reachable": daemon_ok},
                )
            )

    # 5. Rust toolchain (optional — for compiling `#![no_std]` runux-crypto-fw from source)
    cargo_bin, cargo_src = find_bin("cargo", ".cargo/bin/cargo")
    rustc_bin, _ = find_bin("rustc", ".cargo/bin/rustc")
    if cargo_bin and rustc_bin:
        rc_c, out_c, _ = run_cmd([cargo_bin, "--version"], _SUBPROCESS_TIMEOUT_SEC)
        rc_r, out_r, _ = run_cmd([rustc_bin, "--version"], _SUBPROCESS_TIMEOUT_SEC)
        if rc_c == 0 and rc_r == 0:
            c_ver = out_c.splitlines()[0].strip() if out_c.strip() else "cargo"
            r_ver = out_r.splitlines()[0].strip() if out_r.strip() else "rustc"
            checks.append(
                _make_check(
                    check_id="rust_toolchain",
                    name="Rust Toolchain for runux-crypto-fw (Optional)",
                    status="PASS",
                    required=False,
                    detected=f"{r_ver} | {c_ver} (source={cargo_src})",
                    remediation="",
                    details={"cargo_present": True, "rustc_present": True, "source": cargo_src},
                )
            )
        else:
            checks.append(
                _make_check(
                    check_id="rust_toolchain",
                    name="Rust Toolchain for runux-crypto-fw (Optional)",
                    status="WARN",
                    required=False,
                    detected="cargo/rustc found but returned non-zero version exit code",
                    remediation="Verify rustup toolchain (`rustup show`) or deploy the Docker Compose stack which builds runux-crypto-fw inside a multi-stage container.",
                    details={"cargo_present": rc_c == 0, "rustc_present": rc_r == 0},
                )
            )
    else:
        checks.append(
            _make_check(
                check_id="rust_toolchain",
                name="Rust Toolchain for runux-crypto-fw (Optional)",
                status="WARN",
                required=False,
                detected="cargo/rustc not found",
                remediation="Install Rust via https://rustup.rs to build runux-crypto-fw locally, or use Docker Compose (`sdk/docker/docker-compose.shield-gui.yml`).",
                details={"cargo_present": bool(cargo_bin), "rustc_present": bool(rustc_bin)},
            )
        )

    # 6. Local loopback TCP/UDP port availability
    port_results: Dict[str, str] = {}
    busy_ports: List[str] = []
    for tp in valid_tcp:
        ok, state = probe_port(tp, "tcp")
        key = f"tcp:{tp}"
        port_results[key] = state
        if not ok:
            busy_ports.append(f"{key} ({state})")
    for up in valid_udp:
        ok, state = probe_port(up, "udp")
        key = f"udp:{up}"
        port_results[key] = state
        if not ok:
            busy_ports.append(f"{key} ({state})")

    if not valid_tcp and not valid_udp:
        checks.append(
            _make_check(
                check_id="local_ports",
                name="Local Loopback Port Availability",
                status="PASS",
                required=False,
                detected="No local ports requested for probing",
                remediation="",
                details={"ports": {}},
            )
        )
    elif not busy_ports:
        checks.append(
            _make_check(
                check_id="local_ports",
                name="Local Loopback Port Availability",
                status="PASS",
                required=False,
                detected=f"All probed loopback ports available ({', '.join(port_results.keys())})",
                remediation="",
                details={"ports": port_results},
            )
        )
    else:
        checks.append(
            _make_check(
                check_id="local_ports",
                name="Local Loopback Port Availability",
                status="WARN",
                required=False,
                detected=f"Occupied/unavailable loopback ports: {', '.join(busy_ports)}",
                remediation="Pass an alternate port (e.g. `socrate-crypto shield-gui --port 8585` or set `SHIELD_GUI_PORT` / `RUNUX_TLS_PORT` in Docker Compose).",
                details={"ports": port_results},
            )
        )

    # 7. Pinned ECDSA-P384 Signed Threat-Intel Feed verification
    effective_feed = Path(feed_path) if feed_path is not None else (root_dir / "feeds" / "cryptoshield_threat_feed_v1.json")
    reject_symlink_components(effective_feed)
    if effective_feed.is_file():
        try:
            doc, ver = load_threat_feed(effective_feed, require_signed=True)
            entry_count = int(ver.get("entry_count", len(doc.get("entries", []))))
            sig_alg = str(doc.get("feed_sig_alg", "HMAC-SHA384" if ver.get("hmac_verified") else "verified"))
            checks.append(
                _make_check(
                    check_id="signed_threat_feed",
                    name="Pinned ECDSA-P384 Signed Threat-Intel Feed",
                    status="PASS",
                    required=True,
                    detected=f"Verified seq={doc['sequence_number']} ({entry_count} entries, alg={sig_alg})",
                    remediation="",
                    details={
                        "sequence_number": doc["sequence_number"],
                        "entry_count": entry_count,
                        "signature_authenticated": bool(ver.get("signature_authenticated")),
                    },
                )
            )
        except (ValueError, OSError, UnicodeDecodeError, RecursionError, TypeError) as exc:
            checks.append(
                _make_check(
                    check_id="signed_threat_feed",
                    name="Pinned ECDSA-P384 Signed Threat-Intel Feed",
                    status="FAIL",
                    required=True,
                    detected=f"Threat-feed verification failed: {exc}",
                    remediation="Restore feeds/cryptoshield_threat_feed_v1.json from a verified release or run `socrate-crypto threat-feed --verify --require-signed`.",
                )
            )
    elif feed_path is not None:
        checks.append(
            _make_check(
                check_id="signed_threat_feed",
                name="Pinned ECDSA-P384 Signed Threat-Intel Feed",
                status="FAIL",
                required=True,
                detected="Specified threat-feed file not found or not a regular file",
                remediation="Provide a valid regular JSON file to `--feed` or omit `--feed` to use the repository default.",
            )
        )
    else:
        checks.append(
            _make_check(
                check_id="signed_threat_feed",
                name="Pinned ECDSA-P384 Signed Threat-Intel Feed",
                status="WARN",
                required=False,
                detected="Default threat-feed JSON not present in current directory (built-in signed fallback still available)",
                remediation="Run from the repository root or pass `--feed /path/to/cryptoshield_threat_feed_v1.json`.",
            )
        )

    # 8. Plan B Patch Kit & User REX Backlog integrity
    manifest_p = root_dir / "patches" / "industry_plan_b" / "manifest.json"
    effective_backlog = Path(backlog_path) if backlog_path is not None else (root_dir / DEFAULT_REX_BACKLOG_PATH)
    reject_symlink_components(manifest_p)
    reject_symlink_components(effective_backlog)
    kit_notes: List[str] = []
    kit_errors: List[str] = []
    if manifest_p.is_file():
        try:
            m_data = strict_json_loads(read_regular_file_bounded(manifest_p, MAX_FEED_BYTES).decode("utf-8"))
            if not isinstance(m_data, dict):
                raise ValueError("manifest.json root must be a JSON object")
            k_ver = m_data.get("kit_version")
            f_cnt = m_data.get("file_count")
            if not isinstance(k_ver, str) or not k_ver.strip():
                raise ValueError("manifest.json missing non-empty string kit_version")
            if isinstance(f_cnt, bool) or not isinstance(f_cnt, int) or f_cnt <= 0:
                raise ValueError("manifest.json file_count must be a positive integer")
            kit_notes.append(f"Plan B kit {k_ver.strip()} ({f_cnt} templates)")
        except (ValueError, OSError, UnicodeDecodeError, RecursionError, TypeError) as exc:
            kit_errors.append(f"Plan B manifest invalid: {exc}")
    if effective_backlog.is_file():
        try:
            bl = load_rex_backlog(effective_backlog)
            kit_notes.append(f"REX backlog SHA-256 verified ({len(bl['items'])} items)")
        except (ValueError, OSError, UnicodeDecodeError, RecursionError, TypeError) as exc:
            kit_errors.append(f"REX backlog verification failed: {exc}")
    elif backlog_path is not None:
        kit_errors.append("Specified REX backlog file not found or not a regular file")

    if kit_errors:
        checks.append(
            _make_check(
                check_id="plan_b_kit_and_rex_backlog",
                name="Plan B Patch Kit & REX Backlog Integrity",
                status="FAIL",
                required=True,
                detected="; ".join(kit_errors),
                remediation="Regenerate Plan B templates (`socrate-crypto industry-patch-kit --out patches/industry_plan_b`) and verify `reports/user_rex_backlog.json`.",
            )
        )
    elif kit_notes:
        checks.append(
            _make_check(
                check_id="plan_b_kit_and_rex_backlog",
                name="Plan B Patch Kit & REX Backlog Integrity",
                status="PASS",
                required=False,
                detected=" | ".join(kit_notes),
                remediation="",
            )
        )
    else:
        checks.append(
            _make_check(
                check_id="plan_b_kit_and_rex_backlog",
                name="Plan B Patch Kit & REX Backlog Integrity",
                status="WARN",
                required=False,
                detected="Not running inside a cloned SocrateAI-Scientific-CryptoShield checkout (templates can still be generated on demand)",
                remediation="Run `socrate-crypto industry-patch-kit --out ./plan_b_patches` to materialize all 28 hardened Plan B templates.",
            )
        )

    # 9. Optional Lean 4 formal verifier
    lean_bin, lean_src = find_bin("lean", ".elan/bin/lean")
    if lean_bin:
        rc_l, out_l, _ = run_cmd([lean_bin, "--version"], _SUBPROCESS_TIMEOUT_SEC)
        l_line = out_l.splitlines()[0].strip() if (rc_l == 0 and out_l.strip()) else "lean detected"
        checks.append(
            _make_check(
                check_id="lean4_formal_verifier",
                name="Lean 4 Formal Proof Verifier (Optional)",
                status="PASS" if rc_l == 0 else "WARN",
                required=False,
                detected=f"{l_line} (source={lean_src})",
                remediation="" if rc_l == 0 else "Check elan/Lean 4 toolchain if you want to re-verify `lean/*.lean` proofs locally.",
            )
        )
    else:
        checks.append(
            _make_check(
                check_id="lean4_formal_verifier",
                name="Lean 4 Formal Proof Verifier (Optional)",
                status="WARN",
                required=False,
                detected="lean4 not installed (optional — only needed to re-check `lean/*.lean` formal proofs)",
                remediation="Optional: install elan/Lean 4.36.0 to independently re-check the 5 constructive proofs under `lean/`.",
            )
        )

    pass_count = sum(1 for c in checks if c["status"] == "PASS")
    warn_count = sum(1 for c in checks if c["status"] == "WARN")
    fail_count = sum(1 for c in checks if c["status"] == "FAIL")
    required_fail_count = sum(1 for c in checks if c["required"] and c["status"] == "FAIL")

    if required_fail_count > 0:
        overall_status = "FAIL"
    elif warn_count > 0 or fail_count > 0:
        overall_status = "WARN"
    else:
        overall_status = "READY"

    next_steps = [
        "Local Web GUI (zero pip deps): bash deploy/shield_quickstart.sh --scan-dir .",
        "Scan a repository (read-only dry-run): PYTHONPATH=src python3 -m socrate_crypto.cli industry-plan --dir /path/to/repo",
        "Run 10-scenario leak-resilience gate: PYTHONPATH=src python3 -m socrate_crypto.cli leak-audit --strict",
    ]

    return {
        "schema_version": DOCTOR_SCHEMA_VERSION,
        "tool": "SocrateAI-CryptoShield-Doctor",
        "epistemic_tag": DOCTOR_EPISTEMIC_TAG,
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platform": {
            "system": platform.system(),
            "machine": platform.machine(),
            "python": py_str,
        },
        "overall_status": overall_status,
        "ready_for_local_shield": required_fail_count == 0,
        "summary": {
            "total_checks": len(checks),
            "pass_count": pass_count,
            "warn_count": warn_count,
            "fail_count": fail_count,
            "required_fail_count": required_fail_count,
        },
        "checks": checks,
        "quick_next_steps": next_steps,
    }


def format_doctor_text(report: Dict[str, Any]) -> str:
    """Render a concise, copy-paste-friendly human-readable checklist from a doctor report."""
    s = report["summary"]
    lines: List[str] = [
        f"SocrateAI CryptoShield Doctor ({report['epistemic_tag']})",
        f"Overall Status: {report['overall_status']} "
        f"(PASS={s['pass_count']} WARN={s['warn_count']} FAIL={s['fail_count']} | "
        f"ready_for_local_shield={report['ready_for_local_shield']})",
        "-" * 72,
    ]
    for chk in report["checks"]:
        req_tag = "required" if chk["required"] else "optional"
        lines.append(f"[{chk['status']:4s}] {chk['name']} ({req_tag}): {chk['detected']}")
        if chk["remediation"]:
            lines.append(f"       -> Fix: {chk['remediation']}")
    lines.append("-" * 72)
    lines.append("Quick Next Steps:")
    for step in report.get("quick_next_steps", []):
        lines.append(f"  * {step}")
    return "\n".join(lines)
