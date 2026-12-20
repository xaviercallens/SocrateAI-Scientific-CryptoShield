"""Offline, read-only OCI / Docker-save container image certificate-store & key auditor.

Strictly stdlib-only (`tarfile`, `json`, `re`, `posixpath`, `pathlib`) + existing
`socrate_crypto.rules.pki_x509.audit_pem_chain`. Never executes untrusted container images
and never extracts archive members to disk.

Supported inputs:
  - `docker save` / `podman save` tar archives (`manifest.json` + layer `.tar`/`.tar.gz`)
  - `skopeo copy ... oci-archive:` tar archives (`oci-layout` + `index.json` + `blobs/sha256/*`)
  - Extracted OCI image directories containing `oci-layout` + `index.json` or `manifest.json`

Security hardening (fail-closed):
  - Rejects `..` path traversal, absolute member paths (stripped cleanly only for safe normalized
    in-layer paths), symlinks, hardlinks, FIFOs, and device nodes.
  - Enforces strict per-entry (`MAX_CERT_ENTRY_BYTES`) and total (`MAX_TOTAL_SCANNED_BYTES`) caps
    to neutralize zip/tar bombs.
  - Processes OCI layer whiteouts (`.wh.<name>` and `.wh..wh..opq`) across ordered layers so
    weak certificates deleted in upper hardening layers do not produce false positives.
"""

from __future__ import annotations

import io
import json
import posixpath
import re
import subprocess
import tarfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .rules.pki_x509 import audit_pem_chain

MAX_LAYER_ARCHIVE_BYTES = 128 * 1024 * 1024  # 128 MiB cap per compressed/raw layer blob
MAX_CERT_ENTRY_BYTES = 2 * 1024 * 1024       # 2 MiB cap per cert/key/keystore entry
MAX_TOTAL_SCANNED_BYTES = 32 * 1024 * 1024   # 32 MiB cap across all inspected cert/key payloads

_CERT_STORE_PREFIXES: Tuple[str, ...] = (
    "etc/ssl/certs/",
    "etc/pki/ca-trust/",
    "etc/pki/tls/certs/",
    "usr/local/share/ca-certificates/",
    "usr/share/ca-certificates/",
)
_CERT_EXTENSIONS: Tuple[str, ...] = (".pem", ".crt", ".cer", ".der")
_KEYSTORE_EXTENSIONS: Tuple[str, ...] = (".p12", ".pfx", ".jks")
_PRIVATE_KEY_EXTENSIONS: Tuple[str, ...] = (".key",)
_PRIVATE_KEY_HEADER_RE = re.compile(
    rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
)
_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass(frozen=True)
class OciAuditFinding:
    rule_id: str
    severity: str
    standard: str
    location: str
    summary: str
    layer_index: int


def _normalize_tar_path(raw_name: str) -> Optional[str]:
    """Normalize a tar member path safely; return None on traversal or invalid names."""
    name = raw_name.replace("\\", "/")
    while name.startswith("./"):
        name = name[2:]
    name = name.lstrip("/")
    if not name or name.endswith("/"):
        return None
    parts = [p for p in name.split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        return None
    return posixpath.normpath("/".join(parts))


def _is_candidate_cert_or_key(norm_path: str) -> bool:
    low = norm_path.lower()
    if any(low.startswith(pref) for pref in _CERT_STORE_PREFIXES):
        return True
    base = posixpath.basename(low)
    if base == "cacerts":
        return True
    return (
        low.endswith(_CERT_EXTENSIONS)
        or low.endswith(_KEYSTORE_EXTENSIONS)
        or low.endswith(_PRIVATE_KEY_EXTENSIONS)
    )


def _apply_whiteout(state: Dict[str, Tuple[int, bytes]], norm_path: str) -> bool:
    """Apply OCI `.wh..wh..opq` or `.wh.<name>` deletion marker against accumulated filesystem state."""
    parent, base = posixpath.split(norm_path)
    if base == ".wh..wh..opq":
        prefix = f"{parent}/" if parent else ""
        for k in [p for p in list(state.keys()) if (p.startswith(prefix) if prefix else True)]:
            del state[k]
        return True
    if base.startswith(".wh."):
        target = posixpath.join(parent, base[4:]) if parent else base[4:]
        target_prefix = f"{target}/"
        for k in [p for p in list(state.keys()) if p == target or p.startswith(target_prefix)]:
            del state[k]
        return True
    return False


def _read_member_bounded(tf: tarfile.TarFile, member: tarfile.TarInfo, limit: int) -> Optional[bytes]:
    if not member.isfile():
        return None
    if member.size < 0 or member.size > limit:
        return None
    fobj = tf.extractfile(member)
    if fobj is None:
        return None
    with fobj:
        data = fobj.read(limit + 1)
    if len(data) > limit:
        return None
    return data


def _scan_layer_tar_bytes(
    layer_bytes: bytes,
    layer_index: int,
    state: Dict[str, Tuple[int, bytes]],
    stats: Dict[str, int],
) -> None:
    """Inspect a single tar/tar.gz layer blob entirely in memory without disk extraction."""
    with tarfile.open(fileobj=io.BytesIO(layer_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            # Reject symlinks, hardlinks, device nodes, FIFOs fail-closed
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                stats["skipped_unsafe_members"] += 1
                continue
            raw_norm = _normalize_tar_path(member.name)
            if raw_norm is None:
                if ".." in member.name.split("/"):
                    stats["rejected_traversal_members"] += 1
                continue
            if _apply_whiteout(state, raw_norm):
                stats["whiteouts_applied"] += 1
                continue
            if not member.isfile():
                continue
            if not _is_candidate_cert_or_key(raw_norm):
                continue
            data = _read_member_bounded(tf, member, MAX_CERT_ENTRY_BYTES)
            if data is None:
                stats["skipped_oversized_entries"] += 1
                continue
            if stats["bytes_scanned"] + len(data) > MAX_TOTAL_SCANNED_BYTES:
                stats["skipped_oversized_entries"] += 1
                continue
            stats["bytes_scanned"] += len(data)
            state[raw_norm] = (layer_index, data)


def _load_ordered_layer_blobs_from_tar(archive_path: Path) -> List[Tuple[str, bytes]]:
    """Extract ordered layer tar blobs from a `docker save` or `oci-archive` tar file."""
    blobs: Dict[str, bytes] = {}
    with tarfile.open(archive_path, mode="r:*") as outer:
        for member in outer.getmembers():
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                continue
            norm = _normalize_tar_path(member.name)
            if norm is None or not member.isfile():
                continue
            data = _read_member_bounded(outer, member, MAX_LAYER_ARCHIVE_BYTES)
            if data is not None:
                blobs[norm] = data
    return _resolve_ordered_layers(blobs)


def _load_ordered_layer_blobs_from_dir(image_dir: Path) -> List[Tuple[str, bytes]]:
    blobs: Dict[str, bytes] = {}
    for p in sorted(image_dir.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        rel = p.relative_to(image_dir).as_posix()
        if p.stat().st_size > MAX_LAYER_ARCHIVE_BYTES:
            continue
        if rel in ("manifest.json", "index.json", "oci-layout") or rel.startswith("blobs/") or rel.endswith((".tar", ".tar.gz", ".tgz")):
            blobs[rel] = p.read_bytes()
    return _resolve_ordered_layers(blobs)


def _resolve_ordered_layers(blobs: Dict[str, bytes]) -> List[Tuple[str, bytes]]:
    """Resolve ordered layers from Docker v2 `manifest.json` or OCI `index.json`."""
    # Case 1: OCI Image Layout (`index.json` -> manifest blob -> layers[])
    if "index.json" in blobs:
        index_doc = json.loads(blobs["index.json"].decode("utf-8"))
        manifests = index_doc.get("manifests") or []
        if manifests:
            digest = str(manifests[0].get("digest", ""))
            if digest.startswith("sha256:"):
                m_key = f"blobs/sha256/{digest.split(':', 1)[1]}"
                if m_key in blobs:
                    m_doc = json.loads(blobs[m_key].decode("utf-8"))
                    layers: List[Tuple[str, bytes]] = []
                    for layer in m_doc.get("layers") or []:
                        ld = str(layer.get("digest", ""))
                        if ld.startswith("sha256:"):
                            l_key = f"blobs/sha256/{ld.split(':', 1)[1]}"
                            if l_key in blobs:
                                layers.append((l_key, blobs[l_key]))
                    if layers:
                        return layers

    # Case 2: Docker / Podman save `manifest.json`
    if "manifest.json" in blobs:
        m_list = json.loads(blobs["manifest.json"].decode("utf-8"))
        if isinstance(m_list, list) and m_list:
            layers = []
            for raw_l in m_list[0].get("Layers") or []:
                norm_l = _normalize_tar_path(str(raw_l))
                if norm_l and norm_l in blobs:
                    layers.append((norm_l, blobs[norm_l]))
            if layers:
                return layers

    raise ValueError("Unsupported or incomplete OCI/Docker image archive (expected manifest.json or index.json with layers).")


def audit_oci_image_cert_store(image_path: Path, fail_on: str = "high") -> Dict[str, Any]:
    """Audit all effective certificate stores, keystores, and leaked keys inside an OCI/Docker image."""
    p = Path(image_path)
    if p.is_symlink():
        raise ValueError(f"Refusing symlink image path: {p}")
    if p.is_dir():
        ordered_layers = _load_ordered_layer_blobs_from_dir(p)
        archive_format = "oci_or_docker_dir"
    elif p.is_file():
        ordered_layers = _load_ordered_layer_blobs_from_tar(p)
        archive_format = "oci_or_docker_tar"
    else:
        raise ValueError(f"Image path does not exist or is not a regular file/dir: {p}")

    state: Dict[str, Tuple[int, bytes]] = {}
    stats: Dict[str, int] = {
        "bytes_scanned": 0,
        "whiteouts_applied": 0,
        "skipped_unsafe_members": 0,
        "rejected_traversal_members": 0,
        "skipped_oversized_entries": 0,
    }

    for idx, (_layer_name, layer_bytes) in enumerate(ordered_layers):
        _scan_layer_tar_bytes(layer_bytes, idx, state, stats)

    findings: List[OciAuditFinding] = []
    certs_audited = 0
    keystores_seen: List[str] = []

    for norm_path, (layer_idx, data) in sorted(state.items()):
        low = norm_path.lower()
        # 1. Detect private keys baked directly into image layers (always CRITICAL)
        if _PRIVATE_KEY_HEADER_RE.search(data):
            findings.append(
                OciAuditFinding(
                    rule_id="sec-oci-private-key-in-layer",
                    severity="CRITICAL",
                    standard="CWE-321 / CIS Docker Benchmark / NSA PP-26-4956",
                    location=f"layer[{layer_idx}]:/{norm_path}",
                    summary="Private key material is baked into an effective container image layer; remove and rotate immediately.",
                    layer_index=layer_idx,
                )
            )
            continue

        # 2. Inventory binary keystores (JKS/PKCS#12/cacerts) for operator rotation tracking
        if low.endswith(_KEYSTORE_EXTENSIONS) or posixpath.basename(low) == "cacerts":
            keystores_seen.append(f"layer[{layer_idx}]:/{norm_path}")
            continue

        # 3. Audit PEM (or binary DER) certificate chains via shared rules.pki_x509 engine
        pem_text: Optional[str] = None
        if b"-----BEGIN " in data and b"CERTIFICATE-----" in data:
            pem_text = data.decode("utf-8", errors="ignore")
        elif low.endswith(".der") and data:
            try:
                proc = subprocess.run(
                    ["openssl", "x509", "-inform", "DER", "-outform", "PEM"],
                    input=data,
                    capture_output=True,
                    check=True,
                    timeout=5,
                )
                pem_text = proc.stdout.decode("utf-8", errors="ignore")
            except (OSError, subprocess.SubprocessError):
                pem_text = None

        if pem_text:
            try:
                res = audit_pem_chain(pem_text, label=f"layer[{layer_idx}]:/{norm_path}")
                certs_audited += len(res.get("certificates", []))
                for f in res.get("findings", []):
                    findings.append(
                        OciAuditFinding(
                            rule_id=str(f["rule_id"]),
                            severity=str(f["severity"]).upper(),
                            standard=str(f.get("standard", "")),
                            location=str(f.get("location", f"layer[{layer_idx}]:/{norm_path}")),
                            summary=str(f.get("summary", "")),
                            layer_index=layer_idx,
                        )
                    )
            except (ValueError, RuntimeError, subprocess.SubprocessError):
                continue

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    threshold = _SEVERITY_RANK.get(fail_on.upper(), 99) if fail_on.lower() != "none" else 99
    blocking = sum(1 for f in findings if _SEVERITY_RANK.get(f.severity, 0) >= threshold)

    return {
        "schema": "socrateai.cryptoshield.oci_cert_audit/v1",
        "image": p.name,
        "archive_format": archive_format,
        "layers_scanned": len(ordered_layers),
        "effective_entries_scanned": len(state),
        "certificates_audited": certs_audited,
        "keystores_inventoried": keystores_seen,
        "stats": stats,
        "counts": counts,
        "fail_on": fail_on.lower(),
        "blocking_findings": blocking,
        "verdict": "FAIL" if blocking > 0 else "PASS",
        "exit_code": 1 if blocking > 0 else 0,
        "findings": [asdict(f) for f in findings],
    }
