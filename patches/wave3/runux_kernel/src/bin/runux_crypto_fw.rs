#![forbid(unsafe_code)]
#![deny(clippy::all)]
//! `runux-crypto-fw` — Zero-Unsafe Intelligent Cryptographic Firewall Daemon (Local & Low-Cost GCP VM).
//!
//! Enforces NSA PP-26-4956 Action 2/6, RFC 10024 hybrid PQC, RFC 8446 §D.4 HRR+CCS, and RFC 8784 PPK
//! policies at L4/L5 with ZERO TLS termination (never handles private keys or plaintext; < 4 MB RSS).
//!
//! Usage:
//!   runux-crypto-fw \
//!     --tls-listen 0.0.0.0:8443 --tls-upstream 127.0.0.1:9443 \
//!     --ike-listen 0.0.0.0:8500 --ike-upstream 127.0.0.1:9500 \
//!     --health-listen 0.0.0.0:8080 \
//!     [--quic-block-listen 0.0.0.0:8443] \
//!     [--require-hybrid-pqc | --allow-classical-p384-interim] \
//!     [--strict-client-groups] [--allow-ech] [--no-ppk-mandatory]

use runux_pp26_4956_crypto_guard::pp26_4956_ebpf_guard::{
    inspect_ikev2_packet, inspect_quic_packet, inspect_tls_handshake_message, FilterVerdict,
    MAX_HANDSHAKE_FRAGMENTS, MAX_REASSEMBLED_HANDSHAKE_LEN, TLS_HRR_RANDOM,
};
use std::env;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_TLS_RECORD_LEN: usize = 16_384;
const MAX_CONCURRENT_CONNS: usize = 256;
const MAX_IKE_INFLIGHT: usize = 64;
const MAX_HEALTH_CONNS: usize = 8;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const IKE_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(1);
const HEALTH_IO_TIMEOUT: Duration = Duration::from_secs(1);

/// RFC 8446 §D.4 Middlebox Compatibility dummy ChangeCipherSpec record (6 bytes exact).
const DUMMY_CCS_RECORD: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

#[derive(Debug, PartialEq, Eq)]
struct Config {
    tls_listen: Option<SocketAddr>,
    tls_upstream: Option<SocketAddr>,
    ike_listen: Option<SocketAddr>,
    ike_upstream: Option<SocketAddr>,
    quic_block_listen: Option<SocketAddr>,
    health_listen: Option<SocketAddr>,
    require_hybrid_pqc: bool,
    strict_client_groups: bool,
    ppk_mandatory: bool,
    allow_ech: bool,
}

struct Metrics {
    tls_allowed: AtomicU64,
    tls_dropped: AtomicU64,
    ike_allowed: AtomicU64,
    ike_dropped: AtomicU64,
    quic_dropped: AtomicU64,
    active_conns: AtomicUsize,
    ike_inflight: AtomicUsize,
    health_conns: AtomicUsize,
}

impl Metrics {
    fn new() -> Self {
        Self {
            tls_allowed: AtomicU64::new(0),
            tls_dropped: AtomicU64::new(0),
            ike_allowed: AtomicU64::new(0),
            ike_dropped: AtomicU64::new(0),
            quic_dropped: AtomicU64::new(0),
            active_conns: AtomicUsize::new(0),
            ike_inflight: AtomicUsize::new(0),
            health_conns: AtomicUsize::new(0),
        }
    }
}

struct ConnGuard(Arc<Metrics>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.active_conns.fetch_sub(1, Ordering::AcqRel);
    }
}

struct IkeInflightGuard(Arc<Metrics>);
impl Drop for IkeInflightGuard {
    fn drop(&mut self) {
        self.0.ike_inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

struct HealthConnGuard(Arc<Metrics>);
impl Drop for HealthConnGuard {
    fn drop(&mut self) {
        self.0.health_conns.fetch_sub(1, Ordering::AcqRel);
    }
}

fn unix_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn log_event(proto: &str, dir: &str, peer: SocketAddr, verdict: &str, reason: &str) {
    eprintln!(
        "{{\"ts\":{},\"proto\":\"{}\",\"dir\":\"{}\",\"peer\":\"{}\",\"verdict\":\"{}\",\"reason\":\"{}\"}}",
        unix_ts(), proto, dir, peer, verdict, reason
    );
}

fn is_dummy_ccs(rec: &[u8]) -> bool {
    rec == DUMMY_CCS_RECORD
}

fn is_hs_client_hello(hs: &[u8]) -> bool {
    !hs.is_empty() && hs[0] == 0x01
}

fn is_hs_server_hello(hs: &[u8]) -> bool {
    !hs.is_empty() && hs[0] == 0x02
}

fn is_hs_server_hrr(hs: &[u8]) -> bool {
    hs.len() >= 38 && hs[0] == 0x02 && hs[6..38] == TLS_HRR_RANDOM
}

fn has_unsolicited_client_bytes(client: &mut TcpStream) -> bool {
    if client.set_nonblocking(true).is_err() {
        return false;
    }
    let mut peek_byte = [0u8; 1];
    let has_pipelined = matches!(client.peek(&mut peek_byte), Ok(n) if n > 0);
    let _ = client.set_nonblocking(false);
    has_pipelined
}

/// Read exact bytes under a cumulative wall-clock deadline (defeats 1-byte/4s Slowloris).
fn read_exact_deadline(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "handshake deadline exceeded"));
        };
        if rem.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "handshake deadline exceeded"));
        }
        stream.set_read_timeout(Some(rem))?;
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF")),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_tls_record_deadline(stream: &mut TcpStream, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 5];
    read_exact_deadline(stream, &mut hdr, deadline)?;
    let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    if rec_len > MAX_TLS_RECORD_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "TLS record exceeds 16 KiB"));
    }
    let mut buf = vec![0u8; 5 + rec_len];
    buf[..5].copy_from_slice(&hdr);
    read_exact_deadline(stream, &mut buf[5..], deadline)?;
    Ok(buf)
}

/// Continue reassembling up to `MAX_HANDSHAKE_FRAGMENTS` (4) TLS `0x16` records into `(raw_wire, assembled_hs)`.
fn finish_tls_handshake_reassembly(
    first_rec: Vec<u8>,
    stream: &mut TcpStream,
    deadline: Instant,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut raw_wire = Vec::new();
    let mut assembled_hs = Vec::new();
    let mut expected_total_hs_len: Option<usize> = None;
    let mut current_rec = Some(first_rec);

    for _frag in 0..MAX_HANDSHAKE_FRAGMENTS {
        let rec = match current_rec.take() {
            Some(r) => r,
            None => read_tls_record_deadline(stream, deadline)?,
        };
        if rec[0] != 0x16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected TLS handshake record (0x16)",
            ));
        }
        let frag_payload = &rec[5..];
        if frag_payload.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty TLS handshake fragment",
            ));
        }
        if assembled_hs.len().saturating_add(frag_payload.len()) > MAX_REASSEMBLED_HANDSHAKE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reassembled TLS handshake exceeds 32 KiB",
            ));
        }
        raw_wire.extend_from_slice(&rec);
        assembled_hs.extend_from_slice(frag_payload);

        if expected_total_hs_len.is_none() && assembled_hs.len() >= 4 {
            let hs_len = ((usize::from(assembled_hs[1])) << 16)
                | ((usize::from(assembled_hs[2])) << 8)
                | usize::from(assembled_hs[3]);
            let total = 4usize.saturating_add(hs_len);
            if total > MAX_REASSEMBLED_HANDSHAKE_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "declared TLS handshake length exceeds 32 KiB",
                ));
            }
            expected_total_hs_len = Some(total);
        }

        if let Some(total) = expected_total_hs_len {
            if assembled_hs.len() > total {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "coalesced excess bytes overshoot TLS handshake boundary",
                ));
            }
            if assembled_hs.len() == total {
                return Ok((raw_wire, assembled_hs));
            }
        }
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "TLS handshake exceeded MAX_HANDSHAKE_FRAGMENTS (4)",
    ))
}

/// Read 1..=4 consecutive TLS `0x16` records forming one handshake message, preserving exact wire bytes.
fn read_tls_handshake_message_deadline(
    stream: &mut TcpStream,
    deadline: Instant,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let first = read_tls_record_deadline(stream, deadline)?;
    finish_tls_handshake_reassembly(first, stream, deadline)
}

/// Read next reassembled handshake message, transparently forwarding AT MOST ONE RFC 8446 §D.4 dummy CCS record.
fn read_handshake_allowing_one_ccs(
    src: &mut TcpStream,
    dst: &mut TcpStream,
    deadline: Instant,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let first = read_tls_record_deadline(src, deadline)?;
    if is_dummy_ccs(&first) {
        dst.write_all(&first)?;
        read_tls_handshake_message_deadline(src, deadline)
    } else {
        finish_tls_handshake_reassembly(first, src, deadline)
    }
}

fn handle_tls_client(
    mut client: TcpStream,
    peer: SocketAddr,
    upstream_addr: SocketAddr,
    cfg: &Config,
    metrics: Arc<Metrics>,
) {
    let _guard = ConnGuard(Arc::clone(&metrics));
    let deadline = Instant::now() + IO_TIMEOUT;
    let _ = client.set_write_timeout(Some(IO_TIMEOUT));

    // 1. Reassemble & inspect ClientHello BEFORE opening upstream socket (strict handshake direction check)
    let (ch_raw, ch_hs) = match read_tls_handshake_message_deadline(&mut client, deadline) {
        Ok(pair) => pair,
        Err(_) => {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client", peer, "DROP", "READ_CLIENT_HELLO_FAILED");
            return;
        }
    };
    if !is_hs_client_hello(&ch_hs) {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "client", peer, "DROP", "EXPECTED_CLIENT_HELLO");
        return;
    }
    let ch_dec = inspect_tls_handshake_message(
        &ch_hs,
        cfg.require_hybrid_pqc,
        cfg.strict_client_groups,
        cfg.allow_ech,
    );
    if ch_dec.verdict != FilterVerdict::Allow {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "client", peer, "DROP", &format!("{:?}", ch_dec.reason));
        return;
    }

    // Barrier #1: reject pipelined/coalesced trailing client bytes BEFORE connecting upstream (blocks 0-RTT/smuggling)
    if has_unsolicited_client_bytes(&mut client) {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "client", peer, "DROP", "UNEXPECTED_PIPELINED_CLIENT_BYTES");
        return;
    }

    // 2. Connect upstream within remaining deadline & forward verbatim ClientHello wire records
    let connect_timeout = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or(Duration::from_millis(1));
    let mut upstream = match TcpStream::connect_timeout(&upstream_addr, connect_timeout) {
        Ok(u) => u,
        Err(_) => {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "upstream", peer, "DROP", "UPSTREAM_CONNECT_FAILED");
            return;
        }
    };
    let _ = upstream.set_write_timeout(Some(IO_TIMEOUT));
    if upstream.write_all(&ch_raw).is_err() {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }

    // 3. Reassemble & inspect ServerHello (and optional RFC 8446 §4.1.4 / §D.4 HelloRetryRequest + dummy CCS!)
    let (sh_raw, sh_hs) = match read_tls_handshake_message_deadline(&mut upstream, deadline) {
        Ok(pair) => pair,
        Err(_) => {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "server", peer, "DROP", "READ_SERVER_HELLO_FAILED");
            return;
        }
    };
    if !is_hs_server_hello(&sh_hs) {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "server", peer, "DROP", "EXPECTED_SERVER_HELLO");
        return;
    }
    let sh_dec = inspect_tls_handshake_message(&sh_hs, cfg.require_hybrid_pqc, false, cfg.allow_ech);
    if sh_dec.verdict != FilterVerdict::Allow {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "server", peer, "DROP", &format!("{:?}", sh_dec.reason));
        return;
    }

    // Barrier #2: re-check BEFORE writing ServerHello to client (catches delayed TCP / 0-RTT smuggling with zero FP)
    if has_unsolicited_client_bytes(&mut client) {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "client", peer, "DROP", "UNEXPECTED_POST_SH_EARLY_BYTES");
        return;
    }

    if client.write_all(&sh_raw).is_err() {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }

    // If ServerHello was a HelloRetryRequest, inspect the second ClientHello + ServerHello
    // while transparently forwarding at most 1 RFC 8446 §D.4 dummy ChangeCipherSpec per direction.
    if is_hs_server_hrr(&sh_hs) {
        let (ch2_raw, ch2_hs) = match read_handshake_allowing_one_ccs(&mut client, &mut upstream, deadline) {
            Ok(pair) => pair,
            Err(_) => {
                metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
                log_event("tls", "client_hrr2", peer, "DROP", "READ_HRR_CLIENT_HELLO_FAILED");
                return;
            }
        };
        if !is_hs_client_hello(&ch2_hs) {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client_hrr2", peer, "DROP", "EXPECTED_HRR_CLIENT_HELLO");
            return;
        }
        let d2 = inspect_tls_handshake_message(
            &ch2_hs,
            cfg.require_hybrid_pqc,
            cfg.strict_client_groups,
            cfg.allow_ech,
        );
        if d2.verdict != FilterVerdict::Allow {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client_hrr2", peer, "DROP", &format!("{:?}", d2.reason));
            return;
        }
        if has_unsolicited_client_bytes(&mut client) {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client_hrr2", peer, "DROP", "UNEXPECTED_PIPELINED_CLIENT_BYTES");
            return;
        }
        if upstream.write_all(&ch2_raw).is_err() {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let (sh2_raw, sh2_hs) = match read_handshake_allowing_one_ccs(&mut upstream, &mut client, deadline) {
            Ok(pair) => pair,
            Err(_) => {
                metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
                log_event("tls", "server_hrr2", peer, "DROP", "READ_HRR_SERVER_HELLO_FAILED");
                return;
            }
        };
        // RFC 8446 §4.1.4: second ServerHello MUST be a real ServerHello (reject double HRR!)
        if !is_hs_server_hello(&sh2_hs) || is_hs_server_hrr(&sh2_hs) {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "server_hrr2", peer, "DROP", "UNEXPECTED_DOUBLE_HRR_OR_TYPE");
            return;
        }
        let ds2 = inspect_tls_handshake_message(&sh2_hs, cfg.require_hybrid_pqc, false, cfg.allow_ech);
        if ds2.verdict != FilterVerdict::Allow {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "server_hrr2", peer, "DROP", &format!("{:?}", ds2.reason));
            return;
        }
        if has_unsolicited_client_bytes(&mut client) {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client_hrr2", peer, "DROP", "UNEXPECTED_POST_SH_EARLY_BYTES");
            return;
        }
        if client.write_all(&sh2_raw).is_err() {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }

    metrics.tls_allowed.fetch_add(1, Ordering::Relaxed);
    log_event("tls", "handshake", peer, "ALLOW", "PP26_4956_COMPLIANT");

    // 4. Transparent zero-termination bidirectional stream relay
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(30)));
    let (Ok(mut c_read), Ok(mut u_write)) = (client.try_clone(), upstream.try_clone()) else {
        return;
    };
    let t = thread::spawn(move || {
        let _ = io::copy(&mut c_read, &mut u_write);
        let _ = u_write.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let _ = t.join();
}

fn run_tls_proxy(listener: TcpListener, upstream: SocketAddr, cfg: Arc<Config>, metrics: Arc<Metrics>) {
    let listen = listener.local_addr().unwrap_or(upstream);
    eprintln!("{{\"ts\":{},\"event\":\"tls_proxy_listening\",\"addr\":\"{}\"}}", unix_ts(), listen);
    for conn in listener.incoming() {
        let Ok((stream, peer)) = conn.map(|s| {
            let p = s.peer_addr().unwrap_or(listen);
            (s, p)
        }) else {
            continue;
        };
        if metrics.active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_CONNS {
            metrics.active_conns.fetch_sub(1, Ordering::AcqRel);
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client", peer, "DROP", "MAX_CONCURRENT_CONNS");
            continue;
        }
        let cfg_c = Arc::clone(&cfg);
        let met_c = Arc::clone(&metrics);
        thread::spawn(move || handle_tls_client(stream, peer, upstream, &cfg_c, met_c));
    }
}

fn ephemeral_bind_for_upstream(upstream: SocketAddr) -> SocketAddr {
    if upstream.is_ipv6() {
        if upstream.ip().is_loopback() {
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        }
    } else if upstream.ip().is_loopback() {
        SocketAddr::from(([127, 0, 0, 1], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0], 0))
    }
}

fn run_ike_proxy(sock: UdpSocket, upstream: SocketAddr, cfg: Arc<Config>, metrics: Arc<Metrics>) {
    let listen = sock.local_addr().unwrap_or(upstream);
    eprintln!("{{\"ts\":{},\"event\":\"ike_proxy_listening\",\"addr\":\"{}\"}}", unix_ts(), listen);
    let mut buf = [0u8; 4096];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let dec = inspect_ikev2_packet(&buf[..n], cfg.ppk_mandatory);
        if dec.verdict != FilterVerdict::Allow {
            metrics.ike_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("ikev2", "client", peer, "DROP", &format!("{:?}", dec.reason));
            continue;
        }
        if metrics.ike_inflight.fetch_add(1, Ordering::AcqRel) >= MAX_IKE_INFLIGHT {
            metrics.ike_inflight.fetch_sub(1, Ordering::AcqRel);
            metrics.ike_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("ikev2", "client", peer, "DROP", "MAX_IKE_INFLIGHT");
            continue;
        }
        metrics.ike_allowed.fetch_add(1, Ordering::Relaxed);
        log_event("ikev2", "client", peer, "ALLOW", "PP26_4956_RFC8784_OK");

        let Ok(reply_sock) = sock.try_clone() else {
            metrics.ike_inflight.fetch_sub(1, Ordering::AcqRel);
            continue;
        };
        let pkt = buf[..n].to_vec();
        let ppk_mandatory = cfg.ppk_mandatory;
        let met_c = Arc::clone(&metrics);
        thread::spawn(move || {
            let _guard = IkeInflightGuard(Arc::clone(&met_c));
            let bind_addr = ephemeral_bind_for_upstream(upstream);
            if let Ok(up) = UdpSocket::bind(bind_addr) {
                let _ = up.set_read_timeout(Some(IKE_UPSTREAM_TIMEOUT));
                let _ = up.set_write_timeout(Some(IKE_UPSTREAM_TIMEOUT));
                // Connected UDP socket enforces kernel-level peer-IP/port filtering on replies
                if up.connect(upstream).is_ok() && up.send(&pkt).is_ok() {
                    let mut resp = [0u8; 4096];
                    if let Ok(rn) = up.recv(&mut resp) {
                        let rdec = inspect_ikev2_packet(&resp[..rn], ppk_mandatory);
                        if rdec.verdict == FilterVerdict::Allow {
                            let _ = reply_sock.send_to(&resp[..rn], peer);
                        } else {
                            met_c.ike_dropped.fetch_add(1, Ordering::Relaxed);
                            log_event("ikev2", "server", peer, "DROP", &format!("{:?}", rdec.reason));
                        }
                    }
                }
            }
        });
    }
}

/// Fail-closed QUIC bypass blocker (Scenario #2): inspects incoming UDP datagrams and NEVER forwards.
fn run_quic_drop_listener(sock: UdpSocket, metrics: Arc<Metrics>) {
    let listen = sock.local_addr().map(|a| a.to_string()).unwrap_or_default();
    eprintln!("{{\"ts\":{},\"event\":\"quic_block_listening\",\"addr\":\"{}\"}}", unix_ts(), listen);
    let mut buf = [0u8; 4096];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let dec = inspect_quic_packet(&buf[..n]);
        if dec.verdict != FilterVerdict::Allow {
            metrics.quic_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("quic", "client", peer, "DROP", "QUIC_BYPASS_BLOCKED");
        }
    }
}

fn health_route_response(req_str: &str, cfg: &Config, metrics: &Metrics) -> (&'static str, String) {
    let first_line = req_str.lines().next().unwrap_or("").trim_end_matches('\r');
    if matches!(first_line, "GET /metrics HTTP/1.1" | "GET /metrics HTTP/1.0") {
        (
            "200 OK",
            format!(
                "{{\"tls_allowed\":{},\"tls_dropped\":{},\"ike_allowed\":{},\"ike_dropped\":{},\"quic_dropped\":{},\"active_conns\":{},\"ike_inflight\":{},\"require_hybrid_pqc\":{},\"strict_client_groups\":{},\"ppk_mandatory\":{},\"allow_ech\":{}}}",
                metrics.tls_allowed.load(Ordering::Relaxed),
                metrics.tls_dropped.load(Ordering::Relaxed),
                metrics.ike_allowed.load(Ordering::Relaxed),
                metrics.ike_dropped.load(Ordering::Relaxed),
                metrics.quic_dropped.load(Ordering::Relaxed),
                metrics.active_conns.load(Ordering::Relaxed),
                metrics.ike_inflight.load(Ordering::Relaxed),
                cfg.require_hybrid_pqc,
                cfg.strict_client_groups,
                cfg.ppk_mandatory,
                cfg.allow_ech,
            ),
        )
    } else if matches!(first_line, "GET /healthz HTTP/1.1" | "GET /healthz HTTP/1.0") {
        (
            "200 OK",
            "{\"status\":\"ok\",\"service\":\"runux-crypto-fw\"}".to_string(),
        )
    } else {
        ("404 Not Found", "{\"error\":\"not_found\"}".to_string())
    }
}

fn run_health_server(listener: TcpListener, cfg: Arc<Config>, metrics: Arc<Metrics>) {
    let listen = listener.local_addr().map(|a| a.to_string()).unwrap_or_default();
    eprintln!("{{\"ts\":{},\"event\":\"health_listening\",\"addr\":\"{}\"}}", unix_ts(), listen);
    for conn in listener.incoming().flatten() {
        // Bounded concurrent health workers defeat single-socket HoL blocking (LIVE-RT-M2)
        if metrics.health_conns.fetch_add(1, Ordering::AcqRel) >= MAX_HEALTH_CONNS {
            metrics.health_conns.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let cfg_c = Arc::clone(&cfg);
        let met_c = Arc::clone(&metrics);
        thread::spawn(move || {
            let _guard = HealthConnGuard(Arc::clone(&met_c));
            let mut s = conn;
            let _ = s.set_read_timeout(Some(HEALTH_IO_TIMEOUT));
            let _ = s.set_write_timeout(Some(HEALTH_IO_TIMEOUT));
            let mut req = [0u8; 512];
            let n = s.read(&mut req).unwrap_or(0);
            let req_str = core::str::from_utf8(&req[..n]).unwrap_or("");
            let (status, body) = health_route_response(req_str, &cfg_c, &met_c);
            let resp = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status,
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
        });
    }
}

fn parse_socket_arg(flag: &str, val: Option<&String>) -> Result<SocketAddr, String> {
    let raw = val.ok_or_else(|| format!("missing value for {flag}"))?;
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok(addr);
    }
    // Support DNS hostnames (e.g. host.docker.internal:9443 in Docker Compose) cleanly (W4-L1-C3)
    let mut resolved = raw
        .to_socket_addrs()
        .map_err(|_| format!("invalid socket address or unresolvable host for {flag}: {raw}"))?;
    let mut fallback: Option<SocketAddr> = None;
    for addr in &mut resolved {
        if addr.is_ipv4() {
            return Ok(addr);
        }
        if fallback.is_none() {
            fallback = Some(addr);
        }
    }
    fallback.ok_or_else(|| format!("no socket addresses resolved for {flag}: {raw}"))
}

fn parse_args_from(args: &[String]) -> Result<Config, String> {
    let mut cfg = Config {
        tls_listen: None,
        tls_upstream: None,
        ike_listen: None,
        ike_upstream: None,
        quic_block_listen: None,
        health_listen: None,
        require_hybrid_pqc: true,
        strict_client_groups: false,
        ppk_mandatory: true,
        allow_ech: false,
    };
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--tls-listen" => { i += 1; cfg.tls_listen = Some(parse_socket_arg("--tls-listen", args.get(i))?); }
            "--tls-upstream" => { i += 1; cfg.tls_upstream = Some(parse_socket_arg("--tls-upstream", args.get(i))?); }
            "--ike-listen" => { i += 1; cfg.ike_listen = Some(parse_socket_arg("--ike-listen", args.get(i))?); }
            "--ike-upstream" => { i += 1; cfg.ike_upstream = Some(parse_socket_arg("--ike-upstream", args.get(i))?); }
            "--quic-block-listen" => { i += 1; cfg.quic_block_listen = Some(parse_socket_arg("--quic-block-listen", args.get(i))?); }
            "--health-listen" => { i += 1; cfg.health_listen = Some(parse_socket_arg("--health-listen", args.get(i))?); }
            "--require-hybrid-pqc" => cfg.require_hybrid_pqc = true,
            "--allow-classical-p384-interim" => cfg.require_hybrid_pqc = false,
            "--strict-client-groups" => cfg.strict_client_groups = true,
            "--allow-ech" => cfg.allow_ech = true,
            "--no-ppk-mandatory" => cfg.ppk_mandatory = false,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    if cfg.tls_listen.is_some() != cfg.tls_upstream.is_some() {
        return Err("--tls-listen and --tls-upstream must be provided together".to_string());
    }
    if cfg.ike_listen.is_some() != cfg.ike_upstream.is_some() {
        return Err("--ike-listen and --ike-upstream must be provided together".to_string());
    }
    if cfg.tls_listen.is_none()
        && cfg.ike_listen.is_none()
        && cfg.quic_block_listen.is_none()
        && cfg.health_listen.is_none()
    {
        return Err(
            "at least one listener (--tls-listen/--ike-listen/--quic-block-listen/--health-listen) is required"
                .to_string(),
        );
    }
    Ok(cfg)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cfg = match parse_args_from(&args) {
        Ok(c) => Arc::new(c),
        Err(msg) => {
            eprintln!("Configuration error: {msg}");
            eprintln!("Usage: runux-crypto-fw --tls-listen IP:PORT --tls-upstream IP:PORT [--ike-listen IP:PORT --ike-upstream IP:PORT] [--quic-block-listen IP:PORT] [--health-listen IP:PORT]");
            std::process::exit(2);
        }
    };

    if !cfg.require_hybrid_pqc {
        eprintln!(
            "{{\"event\":\"hndl_warning\",\"reason\":\"ALLOW_CLASSICAL_P384_INTERIM_OPT_OUT\",\"warning\":\"P-384 standalone is NOT HNDL-safe; enable hybrid PQC ASAP\"}}"
        );
    }

    // Bind ALL sockets synchronously before spawning worker threads (fail-closed startup)
    let tls_bound = cfg.tls_listen.map(|l| match TcpListener::bind(l) {
        Ok(listener) => (listener, cfg.tls_upstream.expect("paired upstream")),
        Err(e) => {
            eprintln!("Fatal: failed to bind --tls-listen {l}: {e}");
            std::process::exit(1);
        }
    });
    let ike_bound = cfg.ike_listen.map(|l| match UdpSocket::bind(l) {
        Ok(sock) => (sock, cfg.ike_upstream.expect("paired upstream")),
        Err(e) => {
            eprintln!("Fatal: failed to bind --ike-listen {l}: {e}");
            std::process::exit(1);
        }
    });
    let quic_bound = cfg.quic_block_listen.map(|l| match UdpSocket::bind(l) {
        Ok(sock) => sock,
        Err(e) => {
            eprintln!("Fatal: failed to bind --quic-block-listen {l}: {e}");
            std::process::exit(1);
        }
    });
    let health_bound = cfg.health_listen.map(|h| match TcpListener::bind(h) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("Fatal: failed to bind --health-listen {h}: {e}");
            std::process::exit(1);
        }
    });

    let metrics = Arc::new(Metrics::new());
    let mut handles = Vec::new();

    if let Some((listener, upstream)) = tls_bound {
        let (c, m) = (Arc::clone(&cfg), Arc::clone(&metrics));
        handles.push(thread::spawn(move || run_tls_proxy(listener, upstream, c, m)));
    }
    if let Some((sock, upstream)) = ike_bound {
        let (c, m) = (Arc::clone(&cfg), Arc::clone(&metrics));
        handles.push(thread::spawn(move || run_ike_proxy(sock, upstream, c, m)));
    }
    if let Some(sock) = quic_bound {
        let m = Arc::clone(&metrics);
        handles.push(thread::spawn(move || run_quic_drop_listener(sock, m)));
    }
    if let Some(listener) = health_bound {
        let (c, m) = (Arc::clone(&cfg), Arc::clone(&metrics));
        handles.push(thread::spawn(move || run_health_server(listener, c, m)));
    }

    for h in handles {
        let _ = h.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runux_pp26_4956_crypto_guard::pp26_4956_ebpf_guard::{
        TLS_EXT_EARLY_DATA, TLS_EXT_ENCRYPTED_CLIENT_HELLO,
    };

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    fn is_tls_client_hello(rec: &[u8]) -> bool {
        rec.len() >= 6 && rec[0] == 0x16 && is_hs_client_hello(&rec[5..])
    }

    fn is_tls_server_hello(rec: &[u8]) -> bool {
        rec.len() >= 6 && rec[0] == 0x16 && is_hs_server_hello(&rec[5..])
    }

    fn is_server_hrr(rec: &[u8]) -> bool {
        rec.len() >= 43 && rec[0] == 0x16 && is_hs_server_hrr(&rec[5..])
    }

    fn build_hs_client_hello(group: u16, extra_exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]); // supported_versions=TLS1.3
        exts.extend_from_slice(&[0x00, 0x0A, 0x00, 0x04, 0x00, 0x02]);
        exts.extend_from_slice(&group.to_be_bytes());
        for &(etype, eval) in extra_exts {
            exts.extend_from_slice(&etype.to_be_bytes());
            exts.extend_from_slice(&(eval.len() as u16).to_be_bytes());
            exts.extend_from_slice(eval);
        }
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11u8; 32]);
        body.push(0x00); // sid_len=0
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x02]); // TLS_AES_256_GCM_SHA384
        body.extend_from_slice(&[0x01, 0x00]); // comp=0
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let hs_len = body.len();
        let mut hs = vec![
            0x01,
            ((hs_len >> 16) & 0xFF) as u8,
            ((hs_len >> 8) & 0xFF) as u8,
            (hs_len & 0xFF) as u8,
        ];
        hs.extend_from_slice(&body);
        hs
    }

    fn build_hs_server_hello(group: u16) -> Vec<u8> {
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]);
        exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x06]);
        exts.extend_from_slice(&group.to_be_bytes());
        exts.extend_from_slice(&[0x00, 0x02, 0xAB, 0xCD]);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x22u8; 32]);
        body.extend_from_slice(&[0x00, 0x13, 0x02, 0x00]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let hs_len = body.len();
        let mut hs = vec![
            0x02,
            ((hs_len >> 16) & 0xFF) as u8,
            ((hs_len >> 8) & 0xFF) as u8,
            (hs_len & 0xFF) as u8,
        ];
        hs.extend_from_slice(&body);
        hs
    }

    fn fragment_as_tls_records(hs: &[u8], chunk_sizes: &[usize]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut off = 0usize;
        for (idx, &sz) in chunk_sizes.iter().enumerate() {
            let end = if idx + 1 == chunk_sizes.len() {
                hs.len()
            } else {
                (off + sz).min(hs.len())
            };
            let frag = &hs[off..end];
            out.extend_from_slice(&[0x16, 0x03, 0x03]);
            out.extend_from_slice(&(frag.len() as u16).to_be_bytes());
            out.extend_from_slice(frag);
            off = end;
        }
        out
    }

    fn stream_pair_writing(payload: &[u8]) -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let data = payload.to_vec();
        let writer = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            let _ = s.write_all(&data);
            let _ = s.shutdown(Shutdown::Write);
            s
        });
        let (reader, _) = listener.accept().unwrap();
        let client_handle = writer.join().unwrap();
        (reader, client_handle)
    }

    #[test]
    fn parse_args_is_fail_closed() {
        assert!(parse_args_from(&s(&["bin"])).is_err());
        assert!(parse_args_from(&s(&["bin", "--unknown-flag"])).is_err());
        assert!(parse_args_from(&s(&["bin", "--tls-listen", "not-an-ip"])).is_err());
        assert!(parse_args_from(&s(&["bin", "--tls-listen", "127.0.0.1:8443"])).is_err());
        assert!(parse_args_from(&s(&["bin", "--ike-upstream", "127.0.0.1:9500"])).is_err());
        assert!(parse_args_from(&s(&["bin", "--quic-block-listen", "bad-ip"])).is_err());

        // Scenario #1: require_hybrid_pqc defaults to TRUE (fail-closed)
        let cfg_default = parse_args_from(&s(&[
            "bin",
            "--tls-listen", "127.0.0.1:8443",
            "--tls-upstream", "localhost:9443",
        ])).unwrap();
        assert!(cfg_default.require_hybrid_pqc);
        assert!(cfg_default.ppk_mandatory);
        assert!(!cfg_default.allow_ech);
        assert!(cfg_default.quic_block_listen.is_none());
        assert_eq!(cfg_default.tls_upstream.unwrap().port(), 9443);

        // Explicit --require-hybrid-pqc remains idempotent
        let cfg_explicit = parse_args_from(&s(&[
            "bin",
            "--tls-listen", "127.0.0.1:8443",
            "--tls-upstream", "127.0.0.1:9443",
            "--require-hybrid-pqc",
        ])).unwrap();
        assert!(cfg_explicit.require_hybrid_pqc);

        // Opt-out --allow-classical-p384-interim & --allow-ech & --quic-block-listen
        let cfg_optout = parse_args_from(&s(&[
            "bin",
            "--quic-block-listen", "127.0.0.1:8443",
            "--allow-classical-p384-interim",
            "--allow-ech",
        ])).unwrap();
        assert!(!cfg_optout.require_hybrid_pqc);
        assert!(cfg_optout.allow_ech);
        assert_eq!(cfg_optout.quic_block_listen.unwrap().port(), 8443);
    }

    #[test]
    fn dummy_ccs_hrr_and_health_routes_are_strict() {
        assert!(is_dummy_ccs(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]));
        assert!(!is_dummy_ccs(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x02]));
        assert!(!is_dummy_ccs(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x01]));

        let mut hrr = [0u8; 43];
        hrr[0] = 0x16; hrr[5] = 0x02;
        hrr[11..43].copy_from_slice(&TLS_HRR_RANDOM);
        assert!(is_tls_server_hello(&hrr));
        assert!(is_server_hrr(&hrr));
        assert!(!is_tls_client_hello(&hrr));

        let cfg = parse_args_from(&s(&["bin", "--health-listen", "127.0.0.1:8080"])).unwrap();
        let m = Metrics::new();
        m.quic_dropped.fetch_add(3, Ordering::Relaxed);
        assert_eq!(health_route_response("GET /healthz HTTP/1.1\r\n", &cfg, &m).0, "200 OK");
        let (st, body) = health_route_response("GET /metrics HTTP/1.0\r\n", &cfg, &m);
        assert_eq!(st, "200 OK");
        assert!(body.contains("\"quic_dropped\":3"));
        assert!(body.contains("\"allow_ech\":false"));
        assert!(body.contains("\"require_hybrid_pqc\":true"));
        assert!(body.contains("\"tls_allowed\":0"));
        assert!(body.contains("\"ppk_mandatory\":true"));
        assert_eq!(health_route_response("GET /metrics JUNK_NO_HTTP\r\n", &cfg, &m).0, "404 Not Found");
        assert_eq!(health_route_response("GET /secret HTTP/1.1\r\n", &cfg, &m).0, "404 Not Found");
        assert_eq!(health_route_response("POST /healthz HTTP/1.1\r\n", &cfg, &m).0, "404 Not Found");
    }

    #[test]
    fn multi_record_tls_handshake_reassembly_and_limits() {
        let pad = vec![0x00u8; 18_000];
        let hs = build_hs_client_hello(0x11ED, &[(0x0015, &pad)]);
        assert!(hs.len() > 16_384 && hs.len() < MAX_REASSEMBLED_HANDSHAKE_LEN);

        // Split across 2 records (10 KiB + rest) -> ALLOW
        let wire_2 = fragment_as_tls_records(&hs, &[10_000, hs.len() - 10_000]);
        let (mut r2, _w2) = stream_pair_writing(&wire_2);
        let (raw2, got2) = read_tls_handshake_message_deadline(&mut r2, Instant::now() + IO_TIMEOUT).unwrap();
        assert_eq!(raw2, wire_2);
        assert_eq!(got2, hs);
        assert_eq!(
            inspect_tls_handshake_message(&got2, true, true, false).verdict,
            FilterVerdict::Allow
        );

        // Split across 3 records (including 2-byte header split) -> ALLOW
        let wire_3 = fragment_as_tls_records(&hs, &[2, 9_000, hs.len() - 9_002]);
        let (mut r3, _w3) = stream_pair_writing(&wire_3);
        let (raw3, got3) = read_tls_handshake_message_deadline(&mut r3, Instant::now() + IO_TIMEOUT).unwrap();
        assert_eq!(raw3, wire_3);
        assert_eq!(got3, hs);

        // Split across 4 records (exact max MAX_HANDSHAKE_FRAGMENTS) -> ALLOW
        let wire_4 = fragment_as_tls_records(&hs, &[4, 5_000, 6_000, hs.len() - 11_004]);
        let (mut r4, _w4) = stream_pair_writing(&wire_4);
        assert!(read_tls_handshake_message_deadline(&mut r4, Instant::now() + IO_TIMEOUT).is_ok());

        // Split across 5 records (> MAX_HANDSHAKE_FRAGMENTS) -> DROP/Err
        let wire_5 = fragment_as_tls_records(&hs, &[4, 1_000, 2_000, 3_000, hs.len() - 6_004]);
        let (mut r5, _w5) = stream_pair_writing(&wire_5);
        assert!(read_tls_handshake_message_deadline(&mut r5, Instant::now() + IO_TIMEOUT).is_err());

        // Excess bytes overshooting 4 + hs_len -> DROP/Err
        let mut hs_smug = hs.clone();
        hs_smug.extend_from_slice(&[0xAA, 0xBB]);
        let wire_smug = fragment_as_tls_records(&hs_smug, &[10_000, hs_smug.len() - 10_000]);
        let (mut rs, _ws) = stream_pair_writing(&wire_smug);
        assert!(read_tls_handshake_message_deadline(&mut rs, Instant::now() + IO_TIMEOUT).is_err());

        // > 32 KiB total -> DROP/Err
        let huge_pad = vec![0u8; MAX_REASSEMBLED_HANDSHAKE_LEN];
        let hs_huge = build_hs_client_hello(0x11ED, &[(0x0015, &huge_pad)]);
        let wire_huge = fragment_as_tls_records(&hs_huge, &[12_000, 12_000, hs_huge.len() - 24_000]);
        let (mut rh, _wh) = stream_pair_writing(&wire_huge);
        assert!(read_tls_handshake_message_deadline(&mut rh, Instant::now() + IO_TIMEOUT).is_err());

        // 1 dummy CCS followed by 2-record reassembled ClientHello -> ALLOW & forwards CCS
        let mut ccs_then_ch = DUMMY_CCS_RECORD.to_vec();
        ccs_then_ch.extend_from_slice(&wire_2);
        let (mut r_ccs, _w_ccs) = stream_pair_writing(&ccs_then_ch);
        let sink_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sink_addr = sink_listener.local_addr().unwrap();
        let mut dst_writer = TcpStream::connect(sink_addr).unwrap();
        let (mut dst_reader, _) = sink_listener.accept().unwrap();
        let (raw_ccs_ch, hs_ccs_ch) =
            read_handshake_allowing_one_ccs(&mut r_ccs, &mut dst_writer, Instant::now() + IO_TIMEOUT)
                .unwrap();
        assert_eq!(raw_ccs_ch, wire_2);
        assert_eq!(hs_ccs_ch, hs);
        let mut ccs_got = [0u8; 6];
        dst_reader.read_exact(&mut ccs_got).unwrap();
        assert_eq!(ccs_got, DUMMY_CCS_RECORD);
    }

    #[test]
    fn handle_tls_client_enforces_pqc_ech_0rtt_smuggling_and_fragmentation() {
        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let sh = build_hs_server_hello(0x11ED);
        let sh_wire = fragment_as_tls_records(&sh, &[sh.len()]);
        let srv_handle = thread::spawn(move || {
            if let Ok((mut s, _)) = up_listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let mut ch_buf = vec![0u8; 20_000];
                let _ = s.read(&mut ch_buf);
                let _ = s.write_all(&sh_wire);
                let _ = s.write_all(b"\x17\x03\x03\x00\x04PING");
                let _ = s.shutdown(Shutdown::Write);
                // Drain the rest of the ClientHello until the proxy closes: dropping a socket with
                // unread bytes sends a TCP RST that can race the proxy's ServerHello read.
                let _ = io::copy(&mut s, &mut io::sink());
            }
        });

        let cfg = Config {
            tls_listen: None,
            tls_upstream: None,
            ike_listen: None,
            ike_upstream: None,
            quic_block_listen: None,
            health_listen: None,
            require_hybrid_pqc: true,
            strict_client_groups: true,
            ppk_mandatory: true,
            allow_ech: false,
        };
        let metrics = Arc::new(Metrics::new());

        // 1. Valid fragmented 2-record SecP384r1MLKEM1024 ClientHello -> ALLOW end-to-end
        let pad = vec![0x00u8; 17_000];
        let ch_ok = build_hs_client_hello(0x11ED, &[(0x0015, &pad)]);
        let ch_ok_wire = fragment_as_tls_records(&ch_ok, &[9_000, ch_ok.len() - 9_000]);
        let fe_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fe_addr = fe_listener.local_addr().unwrap();
        let c_thread = thread::spawn(move || {
            let mut c = TcpStream::connect(fe_addr).unwrap();
            c.write_all(&ch_ok_wire).unwrap();
            let mut resp = Vec::new();
            let _ = c.read_to_end(&mut resp);
            resp
        });
        let (fe_stream, peer) = fe_listener.accept().unwrap();
        handle_tls_client(fe_stream, peer, up_addr, &cfg, Arc::clone(&metrics));
        let got_resp = c_thread.join().unwrap();
        assert!(got_resp.ends_with(b"PING"));
        assert_eq!(metrics.tls_allowed.load(Ordering::Relaxed), 1);
        let _ = srv_handle.join();

        // 2. Smuggled early client bytes after ClientHello -> Barrier #1 DROP
        let mut ch_smug = fragment_as_tls_records(&build_hs_client_hello(0x11ED, &[]), &[1_000]);
        ch_smug.extend_from_slice(b"\x17\x03\x03\x00\x05SMUGG");
        let (s_smug, _keep) = stream_pair_writing(&ch_smug);
        handle_tls_client(s_smug, up_addr, up_addr, &cfg, Arc::clone(&metrics));
        assert_eq!(metrics.tls_dropped.load(Ordering::Relaxed), 1);

        // 3. ECH (0xFE0D) & 0-RTT early_data (0x002A) -> DROP
        let ch_ech = fragment_as_tls_records(
            &build_hs_client_hello(0x11ED, &[(TLS_EXT_ENCRYPTED_CLIENT_HELLO, &[1, 2])]),
            &[1_000],
        );
        let (s_ech, _k1) = stream_pair_writing(&ch_ech);
        handle_tls_client(s_ech, up_addr, up_addr, &cfg, Arc::clone(&metrics));
        assert_eq!(metrics.tls_dropped.load(Ordering::Relaxed), 2);

        let ch_0rtt = fragment_as_tls_records(
            &build_hs_client_hello(0x11ED, &[(TLS_EXT_EARLY_DATA, &[])]),
            &[1_000],
        );
        let (s_0rtt, _k2) = stream_pair_writing(&ch_0rtt);
        handle_tls_client(s_0rtt, up_addr, up_addr, &cfg, Arc::clone(&metrics));
        assert_eq!(metrics.tls_dropped.load(Ordering::Relaxed), 3);

        // 4. Barrier #2: delayed client smuggling bytes arriving AFTER CH & BEFORE ServerHello write -> DROP
        let up_b2_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_b2_addr = up_b2_listener.local_addr().unwrap();
        let sh2_wire = fragment_as_tls_records(&build_hs_server_hello(0x11ED), &[1_000]);
        let (tx_ready, rx_ready) = std::sync::mpsc::channel::<()>();
        let b2_srv = thread::spawn(move || {
            let (mut s, _) = up_b2_listener.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = s.read(&mut buf);
            // Wait until client sends delayed early bytes before returning ServerHello
            let _ = rx_ready.recv();
            let _ = s.write_all(&sh2_wire);
            let _ = s.shutdown(Shutdown::Write);
        });
        let ch_b2_wire = fragment_as_tls_records(&build_hs_client_hello(0x11ED, &[]), &[1_000]);
        let fe_b2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let fe_b2_addr = fe_b2.local_addr().unwrap();
        let b2_cli = thread::spawn(move || {
            let mut c = TcpStream::connect(fe_b2_addr).unwrap();
            c.write_all(&ch_b2_wire).unwrap();
            thread::sleep(Duration::from_millis(40));
            // Smuggle early app-data BEFORE ServerHello was ever sent back!
            let _ = c.write_all(b"\x17\x03\x03\x00\x05EARLY");
            let _ = tx_ready.send(());
            let mut resp = Vec::new();
            let _ = c.read_to_end(&mut resp);
            resp
        });
        let (fe_b2_stream, b2_peer) = fe_b2.accept().unwrap();
        handle_tls_client(fe_b2_stream, b2_peer, up_b2_addr, &cfg, Arc::clone(&metrics));
        let b2_resp = b2_cli.join().unwrap();
        assert!(b2_resp.is_empty(), "ServerHello must NOT be written to smuggling client");
        assert_eq!(metrics.tls_dropped.load(Ordering::Relaxed), 4);
        let _ = b2_srv.join();
    }
}
