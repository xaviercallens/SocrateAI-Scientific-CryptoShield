#!/usr/bin/env python3
"""End-to-end availability check of `runux-crypto-fw` against a real OpenSSL client (W1-W4, W7).

The committed wire vectors are ClientHellos built or captured by the producer. This script instead
runs the daemon itself and drives it with the system's own `openssl s_client`, so the verdict comes
from a third-party TLS stack:

  openssl s_client  ->  runux-crypto-fw  ->  python ssl upstream (self-signed, TLS 1.3)

It asserts the availability property the fix for W4 rests on: under the shipped default
(`--mode monitor`) a client that the policy would reject still completes its handshake, and under
`--mode enforce` the same client is cut off. Both runs are reported with the `/metrics` counters.

    python3 scripts/verify_w1_w7_e2e.py [--binary PATH] [--json out.json]

Exit code 0 when monitor forwards and enforce drops, 1 otherwise, 2 when the toolchain is missing
(E5: a missing binary is never reported as a pass).
"""

from __future__ import annotations

import argparse
import json
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BIN = ROOT / "patches/wave3/runux_kernel/target/debug/runux-crypto-fw"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def self_signed(tmp: Path) -> tuple[Path, Path]:
    cert, key = tmp / "c.pem", tmp / "k.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True,
    )
    return cert, key


class Upstream(threading.Thread):
    """A minimal TLS 1.3 server standing in for the protected service."""

    daemon = True

    def __init__(self, port: int, cert: Path, key: Path) -> None:
        super().__init__()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(str(cert), str(key))
        self.ctx, self.port, self.stop = ctx, port, threading.Event()

    def run(self) -> None:
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", self.port))
        srv.listen(8)
        srv.settimeout(0.5)
        while not self.stop.is_set():
            try:
                raw, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with self.ctx.wrap_socket(raw, server_side=True) as tls:
                    tls.recv(1024)
                    tls.sendall(b"HTTP/1.0 200 OK\r\n\r\nok")
            except (ssl.SSLError, OSError):
                pass
            finally:
                raw.close()
        srv.close()


def handshake_succeeds(port: int, timeout: int = 12) -> tuple[bool, str]:
    """True when the system's openssl completes a TLS 1.3 handshake through the firewall."""
    proc = subprocess.run(
        ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3", "-brief"],
        input=b"", capture_output=True, timeout=timeout,
    )
    out = (proc.stdout + proc.stderr).decode(errors="replace")
    return ("Verification" in out and "Protocol" in out) or "CONNECTION ESTABLISHED" in out, out.strip()


def metrics(port: int) -> dict:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=3) as r:
            return json.loads(r.read().decode())
    except Exception:  # noqa: BLE001 - the health listener is optional evidence, not the assertion
        return {}


def run_mode(binary: Path, mode: str, up: int, tmp: Path) -> dict:
    listen, health = free_port(), free_port()
    proc = subprocess.Popen(
        [str(binary), "--tls-listen", f"127.0.0.1:{listen}", "--tls-upstream", f"127.0.0.1:{up}",
         "--health-listen", f"127.0.0.1:{health}", "--require-hybrid-pqc", "--mode", mode],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        time.sleep(1.5)
        if proc.poll() is not None:
            return {"mode": mode, "error": "daemon exited", "log": proc.stdout.read()[-2000:]}
        ok, out = handshake_succeeds(listen)
        time.sleep(0.4)
        return {"mode": mode, "handshake_completed": ok, "metrics": metrics(health),
                "openssl_tail": out.splitlines()[-3:] if out else []}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--binary", type=Path, default=DEFAULT_BIN)
    ap.add_argument("--json", type=Path)
    args = ap.parse_args()

    if not args.binary.is_file():
        print(f"not_run: {args.binary} is missing (cargo build --bin runux-crypto-fw)", file=sys.stderr)
        return 2
    if shutil.which("openssl") is None:
        print("not_run: openssl is not on PATH", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cert, key = self_signed(tmp)
        up = free_port()
        server = Upstream(up, cert, key)
        server.start()
        time.sleep(0.5)
        try:
            direct, _ = handshake_succeeds(up)
            results = [run_mode(args.binary, m, up, tmp) for m in ("monitor", "enforce")]
        finally:
            server.stop.set()
            server.join(timeout=3)

    by = {r["mode"]: r for r in results}
    ver = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip()
    summary = {
        "openssl": ver,
        "upstream_direct_handshake": direct,
        "monitor_forwards": bool(by.get("monitor", {}).get("handshake_completed")),
        "enforce_drops": by.get("enforce", {}).get("handshake_completed") is False,
        "results": results,
    }
    print(json.dumps(summary, indent=2))
    if args.json:
        args.json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if not direct:
        print("not_run: the upstream never completed a handshake on its own", file=sys.stderr)
        return 2
    return 0 if (summary["monitor_forwards"] and summary["enforce_drops"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
