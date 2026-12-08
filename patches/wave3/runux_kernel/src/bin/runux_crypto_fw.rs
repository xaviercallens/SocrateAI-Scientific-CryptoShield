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
//!     [--require-hybrid-pqc] [--strict-client-groups] [--no-ppk-mandatory]

use runux_pp26_4956_crypto_guard::pp26_4956_ebpf_guard::{
    inspect_ikev2_packet, inspect_tls_handshake, FilterVerdict, TLS_HRR_RANDOM,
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
    health_listen: Option<SocketAddr>,
    require_hybrid_pqc: bool,
    strict_client_groups: bool,
    ppk_mandatory: bool,
}

struct Metrics {
    tls_allowed: AtomicU64,
    tls_dropped: AtomicU64,
    ike_allowed: AtomicU64,
    ike_dropped: AtomicU64,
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

fn is_tls_client_hello(rec: &[u8]) -> bool {
    rec.len() >= 6 && rec[0] == 0x16 && rec[5] == 0x01
}

fn is_tls_server_hello(rec: &[u8]) -> bool {
    rec.len() >= 6 && rec[0] == 0x16 && rec[5] == 0x02
}

fn is_server_hrr(rec: &[u8]) -> bool {
    rec.len() >= 43 && rec[0] == 0x16 && rec[5] == 0x02 && rec[11..43] == TLS_HRR_RANDOM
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

/// Read next handshake record, transparently forwarding AT MOST ONE RFC 8446 §D.4 dummy CCS record.
fn read_handshake_allowing_one_ccs(
    src: &mut TcpStream,
    dst: &mut TcpStream,
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    let rec = read_tls_record_deadline(src, deadline)?;
    if is_dummy_ccs(&rec) {
        dst.write_all(&rec)?;
        read_tls_record_deadline(src, deadline)
    } else {
        Ok(rec)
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

    // 1. Inspect ClientHello BEFORE opening upstream socket (strict handshake direction check)
    let ch_rec = match read_tls_record_deadline(&mut client, deadline) {
        Ok(r) => r,
        Err(_) => {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client", peer, "DROP", "READ_CLIENT_HELLO_FAILED");
            return;
        }
    };
    if !is_tls_client_hello(&ch_rec) {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "client", peer, "DROP", "EXPECTED_CLIENT_HELLO");
        return;
    }
    let ch_dec = inspect_tls_handshake(&ch_rec, cfg.require_hybrid_pqc, cfg.strict_client_groups);
    if ch_dec.verdict != FilterVerdict::Allow {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "client", peer, "DROP", &format!("{:?}", ch_dec.reason));
        return;
    }

    // Reject pipelined/coalesced trailing client records before ServerHello (LIVE-RT-M1; blocks 0-RTT/smuggling)
    if client.set_nonblocking(true).is_ok() {
        let mut peek_byte = [0u8; 1];
        let has_pipelined = matches!(client.peek(&mut peek_byte), Ok(n) if n > 0);
        let _ = client.set_nonblocking(false);
        if has_pipelined {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client", peer, "DROP", "UNEXPECTED_PIPELINED_CLIENT_BYTES");
            return;
        }
    }

    // 2. Connect upstream within remaining deadline & forward ClientHello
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
    if upstream.write_all(&ch_rec).is_err() {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }

    // 3. Inspect ServerHello (and optional RFC 8446 §4.1.4 / §D.4 HelloRetryRequest + dummy CCS!)
    let sh_rec = match read_tls_record_deadline(&mut upstream, deadline) {
        Ok(r) => r,
        Err(_) => {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "server", peer, "DROP", "READ_SERVER_HELLO_FAILED");
            return;
        }
    };
    if !is_tls_server_hello(&sh_rec) {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "server", peer, "DROP", "EXPECTED_SERVER_HELLO");
        return;
    }
    let sh_dec = inspect_tls_handshake(&sh_rec, cfg.require_hybrid_pqc, false);
    if sh_dec.verdict != FilterVerdict::Allow {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        log_event("tls", "server", peer, "DROP", &format!("{:?}", sh_dec.reason));
        return;
    }
    if client.write_all(&sh_rec).is_err() {
        metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }

    // If ServerHello was a HelloRetryRequest, inspect the second ClientHello + ServerHello
    // while transparently forwarding at most 1 RFC 8446 §D.4 dummy ChangeCipherSpec per direction.
    if is_server_hrr(&sh_rec) {
        let ch2 = match read_handshake_allowing_one_ccs(&mut client, &mut upstream, deadline) {
            Ok(r) => r,
            Err(_) => {
                metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
                log_event("tls", "client_hrr2", peer, "DROP", "READ_HRR_CLIENT_HELLO_FAILED");
                return;
            }
        };
        if !is_tls_client_hello(&ch2) {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client_hrr2", peer, "DROP", "EXPECTED_HRR_CLIENT_HELLO");
            return;
        }
        let d2 = inspect_tls_handshake(&ch2, cfg.require_hybrid_pqc, cfg.strict_client_groups);
        if d2.verdict != FilterVerdict::Allow {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "client_hrr2", peer, "DROP", &format!("{:?}", d2.reason));
            return;
        }
        if upstream.write_all(&ch2).is_err() {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let sh2 = match read_handshake_allowing_one_ccs(&mut upstream, &mut client, deadline) {
            Ok(r) => r,
            Err(_) => {
                metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
                log_event("tls", "server_hrr2", peer, "DROP", "READ_HRR_SERVER_HELLO_FAILED");
                return;
            }
        };
        // RFC 8446 §4.1.4: second ServerHello MUST be a real ServerHello (reject double HRR!)
        if !is_tls_server_hello(&sh2) || is_server_hrr(&sh2) {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "server_hrr2", peer, "DROP", "UNEXPECTED_DOUBLE_HRR_OR_TYPE");
            return;
        }
        let ds2 = inspect_tls_handshake(&sh2, cfg.require_hybrid_pqc, false);
        if ds2.verdict != FilterVerdict::Allow {
            metrics.tls_dropped.fetch_add(1, Ordering::Relaxed);
            log_event("tls", "server_hrr2", peer, "DROP", &format!("{:?}", ds2.reason));
            return;
        }
        if client.write_all(&sh2).is_err() {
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

fn health_route_response(req_str: &str, cfg: &Config, metrics: &Metrics) -> (&'static str, String) {
    let first_line = req_str.lines().next().unwrap_or("").trim_end_matches('\r');
    if matches!(first_line, "GET /metrics HTTP/1.1" | "GET /metrics HTTP/1.0") {
        (
            "200 OK",
            format!(
                "{{\"tls_allowed\":{},\"tls_dropped\":{},\"ike_allowed\":{},\"ike_dropped\":{},\"active_conns\":{},\"ike_inflight\":{},\"require_hybrid_pqc\":{},\"strict_client_groups\":{},\"ppk_mandatory\":{}}}",
                metrics.tls_allowed.load(Ordering::Relaxed),
                metrics.tls_dropped.load(Ordering::Relaxed),
                metrics.ike_allowed.load(Ordering::Relaxed),
                metrics.ike_dropped.load(Ordering::Relaxed),
                metrics.active_conns.load(Ordering::Relaxed),
                metrics.ike_inflight.load(Ordering::Relaxed),
                cfg.require_hybrid_pqc,
                cfg.strict_client_groups,
                cfg.ppk_mandatory,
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
        health_listen: None,
        require_hybrid_pqc: false,
        strict_client_groups: false,
        ppk_mandatory: true,
    };
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--tls-listen" => { i += 1; cfg.tls_listen = Some(parse_socket_arg("--tls-listen", args.get(i))?); }
            "--tls-upstream" => { i += 1; cfg.tls_upstream = Some(parse_socket_arg("--tls-upstream", args.get(i))?); }
            "--ike-listen" => { i += 1; cfg.ike_listen = Some(parse_socket_arg("--ike-listen", args.get(i))?); }
            "--ike-upstream" => { i += 1; cfg.ike_upstream = Some(parse_socket_arg("--ike-upstream", args.get(i))?); }
            "--health-listen" => { i += 1; cfg.health_listen = Some(parse_socket_arg("--health-listen", args.get(i))?); }
            "--require-hybrid-pqc" => cfg.require_hybrid_pqc = true,
            "--strict-client-groups" => cfg.strict_client_groups = true,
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
    if cfg.tls_listen.is_none() && cfg.ike_listen.is_none() && cfg.health_listen.is_none() {
        return Err("at least one listener (--tls-listen/--ike-listen/--health-listen) is required".to_string());
    }
    Ok(cfg)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cfg = match parse_args_from(&args) {
        Ok(c) => Arc::new(c),
        Err(msg) => {
            eprintln!("Configuration error: {msg}");
            eprintln!("Usage: runux-crypto-fw --tls-listen IP:PORT --tls-upstream IP:PORT [--ike-listen IP:PORT --ike-upstream IP:PORT] [--health-listen IP:PORT]");
            std::process::exit(2);
        }
    };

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

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn parse_args_is_fail_closed() {
        assert!(parse_args_from(&s(&["bin"])).is_err());
        assert!(parse_args_from(&s(&["bin", "--unknown-flag"])).is_err());
        assert!(parse_args_from(&s(&["bin", "--tls-listen", "not-an-ip"])).is_err());
        assert!(parse_args_from(&s(&["bin", "--tls-listen", "127.0.0.1:8443"])).is_err());
        assert!(parse_args_from(&s(&["bin", "--ike-upstream", "127.0.0.1:9500"])).is_err());

        let cfg = parse_args_from(&s(&[
            "bin",
            "--tls-listen", "127.0.0.1:8443",
            "--tls-upstream", "localhost:9443",
            "--require-hybrid-pqc",
        ])).unwrap();
        assert!(cfg.require_hybrid_pqc);
        assert!(cfg.ppk_mandatory);
        assert_eq!(cfg.tls_upstream.unwrap().port(), 9443);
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
        assert_eq!(health_route_response("GET /healthz HTTP/1.1\r\n", &cfg, &m).0, "200 OK");
        assert_eq!(health_route_response("GET /metrics HTTP/1.0\r\n", &cfg, &m).0, "200 OK");
        assert_eq!(health_route_response("GET /metrics JUNK_NO_HTTP\r\n", &cfg, &m).0, "404 Not Found");
        assert_eq!(health_route_response("GET /secret HTTP/1.1\r\n", &cfg, &m).0, "404 Not Found");
        assert_eq!(health_route_response("POST /healthz HTTP/1.1\r\n", &cfg, &m).0, "404 Not Found");
    }
}
