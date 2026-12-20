//! Verified pure-`core` kernel primitives vendored verbatim from `xaviercallens/runux`
//! (`crates/kcore/src`, commit `7e60f35`, MIT license) plus CryptoShield bridge wrappers.
//!
//! All modules here are strictly `#![no_std]`, zero-`alloc`, zero-`unsafe`, and bounded.
//! The four vendored files (`bitmap.rs`, `logring.rs`, `queue.rs`, `udp.rs`) are kept
//! bit-for-bit identical to upstream so their SHA-256 digests remain verifiable against
//! `UPSTREAM_PROVENANCE.json`.

pub mod bitmap;
pub mod logring;
pub mod queue;
pub mod udp;

use crate::pp26_4956_ebpf_guard::{
    inspect_ikev2_packet, inspect_ikev2_udp_encap, inspect_quic_packet, DropReason,
    FilterDecision, FilterVerdict,
};
use bitmap::Bitmap;
use logring::LogRing;
use queue::Queue;

/// Upstream repository providing the vendored `kcore` primitives.
pub const UPSTREAM_REPO: &str = "xaviercallens/runux";
/// Exact upstream commit SHA of `xaviercallens/runux` for vendored `kcore` files.
pub const UPSTREAM_COMMIT: &str = "7e60f35";

/// Fixed-capacity, zero-allocation slot pool backed by RunuX `kcore::bitmap::Bitmap`.
///
/// Guarantees O(1) lowest-free slot allocation and rejects double-free and out-of-range releases.
pub struct BoundedSlotPool<const WORDS: usize> {
    map: Bitmap<WORDS>,
    capacity: usize,
}

impl<const WORDS: usize> BoundedSlotPool<WORDS> {
    /// Create a pool with `capacity` free slots (clamped to `Bitmap::<WORDS>::BITS`).
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = if capacity > Bitmap::<WORDS>::BITS {
            Bitmap::<WORDS>::BITS
        } else {
            capacity
        };
        let mut map = Bitmap::new();
        let mut i = 0;
        while i < cap {
            let _ = map.release(i);
            i += 1;
        }
        Self { map, capacity: cap }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline]
    pub fn free_count(&self) -> usize {
        self.map.free_count()
    }

    #[inline]
    pub fn used_count(&self) -> usize {
        self.capacity.saturating_sub(self.map.free_count())
    }

    /// Reserve the lowest free slot, or `None` when the pool is saturated.
    #[inline]
    pub fn acquire(&mut self) -> Option<usize> {
        let slot = self.map.alloc()?;
        if slot >= self.capacity {
            return None;
        }
        Some(slot)
    }

    /// Release a previously acquired slot. Returns `false` on double-free or out-of-range slot.
    #[inline]
    pub fn release(&mut self, slot: usize) -> bool {
        if slot >= self.capacity {
            return false;
        }
        self.map.release(slot)
    }
}

/// Fixed-capacity ESP SA slot table backed by RunuX `kcore::bitmap::Bitmap`.
///
/// Tracks active RFC 8784 SA slots with zero heap allocation and rejects duplicate SPIs.
pub struct EspSaSlotTable<const WORDS: usize> {
    slots: BoundedSlotPool<WORDS>,
    spis: [u32; WORDS],
}

impl<const WORDS: usize> EspSaSlotTable<WORDS> {
    /// Create a new table holding up to `WORDS` active SA SPIs (capped at `Bitmap::<WORDS>::BITS`).
    pub fn new() -> Self {
        Self {
            slots: BoundedSlotPool::with_capacity(WORDS),
            spis: [0u32; WORDS],
        }
    }

    /// Install an RFC 4303-compliant SPI (`>= 256`) and return its slot index.
    pub fn install_spi(&mut self, spi: u32) -> Option<usize> {
        if spi < 256 {
            return None;
        }
        let mut i = 0;
        while i < WORDS {
            if !self.slots.map.is_used(i) {
                i += 1;
                continue;
            }
            if self.spis[i] == spi {
                return None;
            }
            i += 1;
        }
        let slot = self.slots.acquire()?;
        self.spis[slot] = spi;
        Some(slot)
    }

    /// Remove an SA slot and zero its SPI entry. Returns `false` on double-remove or OOB slot.
    pub fn remove_slot(&mut self, slot: usize) -> bool {
        if slot >= WORDS {
            return false;
        }
        if !self.slots.release(slot) {
            return false;
        }
        self.spis[slot] = 0;
        true
    }

    #[inline]
    pub fn active_count(&self) -> usize {
        self.slots.used_count()
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.slots.capacity()
    }
}

impl<const WORDS: usize> Default for EspSaSlotTable<WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

/// Fixed-size, zero-allocation forensic telemetry ring backed by RunuX `kcore::logring::LogRing`.
///
/// Prevents log-flood OOM attacks by overwriting the oldest retained bytes once `N` bytes are full.
pub struct TelemetryRing<const N: usize> {
    ring: LogRing<N>,
    events_pushed: u64,
}

impl<const N: usize> TelemetryRing<N> {
    pub const fn new() -> Self {
        Self {
            ring: LogRing::new(),
            events_pushed: 0,
        }
    }

    #[inline]
    pub fn push_event(&mut self, line: &[u8]) {
        self.ring.push(line);
        self.ring.push(b"\n");
        self.events_pushed = self.events_pushed.saturating_add(1);
    }

    #[inline]
    pub fn contains(&self, needle: &[u8]) -> bool {
        self.ring.contains(needle)
    }

    #[inline]
    pub fn events_pushed(&self) -> u64 {
        self.events_pushed
    }

    #[inline]
    pub const fn capacity_bytes(&self) -> usize {
        N
    }
}

impl<const N: usize> Default for TelemetryRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Bounded non-blocking FIFO audit event queue backed by RunuX `kcore::queue::Queue`.
///
/// Packs compact 64-bit event codes `(proto_code << 32) | reason_code` without allocating.
/// When full, new entries are dropped and counted via `dropped_overflow()` rather than blocking.
pub struct AuditEventQueue<const N: usize> {
    queue: Queue<N>,
    len: usize,
    dropped_overflow: u64,
}

impl<const N: usize> AuditEventQueue<N> {
    pub const fn new() -> Self {
        Self {
            queue: Queue::new(),
            len: 0,
            dropped_overflow: 0,
        }
    }

    /// Enqueue a compact `(proto_code, reason_code)` audit record without blocking.
    #[inline]
    pub fn push_code(&mut self, proto_code: u32, reason_code: u32) -> bool {
        let packed = (u64::from(proto_code) << 32) | u64::from(reason_code);
        if self.queue.push(packed) {
            self.len += 1;
            true
        } else {
            self.dropped_overflow = self.dropped_overflow.saturating_add(1);
            false
        }
    }

    /// Dequeue the oldest audit record as `(proto_code, reason_code)`.
    #[inline]
    pub fn pop_code(&mut self) -> Option<(u32, u32)> {
        let packed = self.queue.pop()?;
        self.len = self.len.saturating_sub(1);
        Some(((packed >> 32) as u32, (packed & 0xFFFF_FFFF) as u32))
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn dropped_overflow(&self) -> u64 {
        self.dropped_overflow
    }

    #[inline]
    pub const fn capacity(&self) -> usize {
        N
    }
}

impl<const N: usize> Default for AuditEventQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Inspect a raw L2/L3/L4 Ethernet + IPv4 + UDP frame carrying an IKEv2 datagram.
///
/// Verifies Ethernet framing, non-fragmented IPv4 header, RFC 1071 IPv4 header checksum,
/// destination IP/port, and exact UDP length via RunuX `kcore::udp::parse` before invoking
/// the fail-closed PP-26-4956 / RFC 8784 inspector.
pub fn inspect_ethernet_ipv4_ikev2_frame(
    frame: &[u8],
    dst_ip: [u8; 4],
    dst_port: u16,
    udp_encap: bool,
    ppk_mandatory: bool,
) -> FilterDecision {
    let Some((_peer, payload)) = udp::parse(frame, dst_ip, dst_port) else {
        return FilterDecision {
            verdict: FilterVerdict::Drop,
            reason: DropReason::MalformedPacket,
        };
    };
    if udp_encap {
        inspect_ikev2_udp_encap(payload, ppk_mandatory)
    } else {
        inspect_ikev2_packet(payload, ppk_mandatory)
    }
}

/// Inspect a raw L2/L3/L4 Ethernet + IPv4 + UDP frame for uninspected QUIC bypass probes.
///
/// Rejects malformed, fragmented, or bad-checksum IPv4 frames fail-closed as `MalformedPacket`.
pub fn inspect_ethernet_ipv4_quic_frame(
    frame: &[u8],
    dst_ip: [u8; 4],
    dst_port: u16,
) -> FilterDecision {
    let Some((_peer, payload)) = udp::parse(frame, dst_ip, dst_port) else {
        return FilterDecision {
            verdict: FilterVerdict::Drop,
            reason: DropReason::MalformedPacket,
        };
    };
    inspect_quic_packet(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ike_sa_init(dh_group: u16, include_use_ppk: bool) -> [u8; 72] {
        // Minimal IKEv2 IKE_SA_INIT header (28B) + SA(12B) + KE(8B) + optional Notify(8B)
        let mut pkt = [0u8; 72];
        // Initiator SPI (non-zero)
        pkt[0..8].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        // Next payload = SA (33), version 2.0 (0x20), exchange = IKE_SA_INIT (34), flags = Initiator (0x08)
        pkt[16] = 33;
        pkt[17] = 0x20;
        pkt[18] = 34;
        pkt[19] = 0x08;
        let total_len: u32 = if include_use_ppk { 72 } else { 64 };
        pkt[24..28].copy_from_slice(&total_len.to_be_bytes());
        // SA payload at 28 (len 24): next = KE (34)
        pkt[28] = 34;
        pkt[30..32].copy_from_slice(&24u16.to_be_bytes());
        // Proposal at 32 (len 20): last(0), len 20, prop#1, proto IKE(1), spi_len 0, num_transforms 1
        pkt[34..36].copy_from_slice(&20u16.to_be_bytes());
        pkt[36] = 1;
        pkt[37] = 1;
        pkt[39] = 1;
        // Transform at 40 (len 12): last(0), len 12, type KE(4), id = dh_group
        pkt[42..44].copy_from_slice(&12u16.to_be_bytes());
        pkt[44] = 4;
        pkt[46..48].copy_from_slice(&dh_group.to_be_bytes());
        // KE payload at 52 (len 12): next = Notify(41) or None(0)
        pkt[52] = if include_use_ppk { 41 } else { 0 };
        pkt[54..56].copy_from_slice(&12u16.to_be_bytes());
        pkt[56..58].copy_from_slice(&dh_group.to_be_bytes());
        // Optional Notify payload at 64 (len 8): USE_PPK (16435)
        if include_use_ppk {
            pkt[64] = 0;
            pkt[66..68].copy_from_slice(&8u16.to_be_bytes());
            pkt[70..72].copy_from_slice(&16435u16.to_be_bytes());
        }
        pkt
    }

    #[test]
    fn slot_pool_enforces_capacity_and_rejects_double_release() {
        let mut pool: BoundedSlotPool<1> = BoundedSlotPool::with_capacity(3);
        assert_eq!(pool.capacity(), 3);
        assert_eq!(pool.acquire(), Some(0));
        assert_eq!(pool.acquire(), Some(1));
        assert_eq!(pool.acquire(), Some(2));
        assert_eq!(pool.acquire(), None);
        assert_eq!(pool.used_count(), 3);
        assert!(pool.release(1));
        assert!(!pool.release(1), "double release must fail");
        assert!(!pool.release(3), "out-of-capacity release must fail");
        assert_eq!(pool.acquire(), Some(1));
    }

    #[test]
    fn esp_sa_slot_table_rejects_reserved_and_duplicate_spis() {
        let mut table: EspSaSlotTable<4> = EspSaSlotTable::new();
        assert_eq!(table.install_spi(0), None);
        assert_eq!(table.install_spi(255), None);
        let s0 = table.install_spi(0x1000).unwrap();
        assert_eq!(table.install_spi(0x1000), None, "duplicate SPI must be rejected");
        assert_eq!(table.active_count(), 1);
        assert!(table.remove_slot(s0));
        assert!(!table.remove_slot(s0), "double remove must fail");
        assert_eq!(table.active_count(), 0);
        assert!(table.install_spi(0x1000).is_some(), "SPI reusable after removal");
    }

    #[test]
    fn telemetry_ring_retains_latest_events_across_wraparound() {
        let mut ring: TelemetryRing<32> = TelemetryRing::new();
        ring.push_event(b"DROP:OLD_EVENT_123456");
        ring.push_event(b"DROP:NEW_EVENT_999");
        assert_eq!(ring.events_pushed(), 2);
        assert!(ring.contains(b"NEW_EVENT_999"));
        assert!(!ring.contains(b"OLD_EVENT_123456"), "wrapped-over bytes must be evicted");
    }

    #[test]
    fn audit_event_queue_drops_newest_and_counts_overflow() {
        let mut q: AuditEventQueue<2> = AuditEventQueue::new();
        assert!(q.push_code(1, 5));
        assert!(q.push_code(2, 8));
        assert!(!q.push_code(3, 12));
        assert_eq!(q.dropped_overflow(), 1);
        assert_eq!(q.len(), 2);
        assert_eq!(q.pop_code(), Some((1, 5)));
        assert_eq!(q.pop_code(), Some((2, 8)));
        assert_eq!(q.pop_code(), None);
        assert!(q.is_empty());
    }

    #[test]
    fn ethernet_ipv4_ikev2_frame_verifies_checksum_and_policy() {
        let dst = udp::Peer { mac: [6; 6], ip: [10, 0, 2, 15], port: 500 };
        let src_mac = [2; 6];
        let src_ip = [10, 0, 2, 2];
        let mut frame = [0u8; 1514];

        // Compliant ECP-384 (group 20) + USE_PPK
        let ok_pkt = build_ike_sa_init(20, true);
        let n_ok = udp::build(&mut frame, src_mac, src_ip, 500, dst, &ok_pkt).unwrap();
        let d_ok = inspect_ethernet_ipv4_ikev2_frame(&frame[..n_ok], dst.ip, 500, false, true);
        assert_eq!(d_ok.verdict, FilterVerdict::Allow);

        // Corrupt IPv4 header checksum -> fail-closed MalformedPacket
        let mut bad_csum = frame;
        bad_csum[24] ^= 0x01;
        let d_csum = inspect_ethernet_ipv4_ikev2_frame(&bad_csum[..n_ok], dst.ip, 500, false, true);
        assert_eq!(d_csum.verdict, FilterVerdict::Drop);
        assert_eq!(d_csum.reason, DropReason::MalformedPacket);

        // IPv4 fragment flag set -> fail-closed MalformedPacket
        let mut frag = frame;
        frag[20] = 0x20; // MF bit
        let sum = udp::checksum(&[
            frag[14], frag[15], frag[16], frag[17], frag[18], frag[19], frag[20], frag[21],
            frag[22], frag[23], 0, 0, frag[26], frag[27], frag[28], frag[29], frag[30], frag[31],
            frag[32], frag[33],
        ]);
        frag[24..26].copy_from_slice(&sum.to_be_bytes());
        let d_frag = inspect_ethernet_ipv4_ikev2_frame(&frag[..n_ok], dst.ip, 500, false, true);
        assert_eq!(d_frag.verdict, FilterVerdict::Drop);
        assert_eq!(d_frag.reason, DropReason::MalformedPacket);

        // Forbidden DH group 22 with valid checksum -> Dropped for ForbiddenIkeDhGroup
        let g22 = build_ike_sa_init(22, true);
        let n_g22 = udp::build(&mut frame, src_mac, src_ip, 500, dst, &g22).unwrap();
        let d_g22 = inspect_ethernet_ipv4_ikev2_frame(&frame[..n_g22], dst.ip, 500, false, true);
        assert_eq!(d_g22.verdict, FilterVerdict::Drop);
        assert_eq!(d_g22.reason, DropReason::ForbiddenIkeDhGroup);

        // Missing USE_PPK with valid checksum -> Dropped for MissingRfc8784Ppk
        let n_noppk = udp::build(&mut frame, src_mac, src_ip, 500, dst, &build_ike_sa_init(20, false)[..64]).unwrap();
        let d_noppk = inspect_ethernet_ipv4_ikev2_frame(&frame[..n_noppk], dst.ip, 500, false, true);
        assert_eq!(d_noppk.verdict, FilterVerdict::Drop);
        assert_eq!(d_noppk.reason, DropReason::MissingRfc8784Ppk);
    }

    #[test]
    fn ethernet_ipv4_quic_frame_drops_bypass_probe() {
        let dst = udp::Peer { mac: [6; 6], ip: [10, 0, 2, 15], port: 8443 };
        let mut quic = [0u8; 1200];
        quic[0..6].copy_from_slice(&[0xC3, 0x00, 0x00, 0x00, 0x01, 0x08]);
        quic[6..14].copy_from_slice(&[0xAB; 8]);
        quic[16..18].copy_from_slice(&[0x44, 0x00]);
        let mut frame = [0u8; 1514];
        let n = udp::build(&mut frame, [2; 6], [10, 0, 2, 2], 49152, dst, &quic).unwrap();
        let d = inspect_ethernet_ipv4_quic_frame(&frame[..n], dst.ip, 8443);
        assert_eq!(d.verdict, FilterVerdict::Drop);
        assert_eq!(d.reason, DropReason::QuicUninspectedBypass);
    }
}
