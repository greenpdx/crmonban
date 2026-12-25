//! Threshold Random Walk scan detection (Jung, Paxson, Berger, Balakrishnan,
//! "Fast Portscan Detection Using Sequential Hypothesis Testing", IEEE S&P 2004).
//!
//! The window based detectors need a scan to pile up inside one window. TRW has
//! no window. It watches whether each source's *first contact* attempts succeed
//! or fail and runs a sequential likelihood ratio test per source.
//!
//! * A benign host mostly connects to services that exist, so its attempts mostly
//!   succeed (probability `theta0`, default 0.8).
//! * A scanner mostly probes things that are not there, so its attempts mostly
//!   fail (probability `theta1`, default 0.2).
//!
//! Each failure multiplies the likelihood ratio by `(1-theta1)/(1-theta0)` (4 with
//! the defaults) and each success by `theta1/theta0` (0.25). Crossing
//! `beta/alpha` (99) declares a scanner, crossing `(1-beta)/(1-alpha)` (0.0101)
//! declares the source benign and restarts the walk. With the defaults that is
//! about 4 more failures than successes, however slowly they arrive, so a scan of
//! one port per hour is caught as surely as a fast one.
//!
//! A benign verdict restarts the walk at zero rather than ending it. That way a
//! host can't build up credit with good connections and then scan.
//!
//! ## Outcomes from inbound packets only
//!
//! On the INPUT path Monban never sees the host's SYN-ACK or RST, so the outcome
//! is read from the client's next packet on the same 4-tuple.
//!
//! * The client sends an ACK or a RST: it got a SYN-ACK, the port is open. Success.
//!   (nmap `-sS` answers an open port with RST, so half-open scans count right.)
//! * Nothing but retransmitted SYNs before `outcome_timeout`: closed or filtered.
//!   Failure.
//!
//! This also works on the FORWARD path, where both directions are seen.
//!
//! Only first contacts count. A source's repeated connections to the same
//! (destination, port) are one contact, so a busy client of one service adds
//! one success, not thousands.
//!
//! Memory is bounded. Sources, pending attempts and per source contacts all have
//! caps, and when the source table is full it drops one-contact sources first,
//! which is what a spoofed SYN flood leaves behind.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

pub const DEFAULT_THETA0: f64 = 0.8;
pub const DEFAULT_THETA1: f64 = 0.2;
pub const DEFAULT_ALPHA: f64 = 0.01;
pub const DEFAULT_BETA: f64 = 0.99;
pub const DEFAULT_OUTCOME_TIMEOUT_SECS: u64 = 3;
pub const DEFAULT_IDLE_EXPIRY_SECS: u64 = 86_400;
pub const DEFAULT_MAX_SOURCES: usize = 100_000;
pub const DEFAULT_MAX_PENDING: usize = 200_000;
pub const DEFAULT_MAX_CONTACTS: usize = 256;
pub const DEFAULT_COOLDOWN_SECS: u64 = 600;

const NS: u64 = 1_000_000_000;
const CLEANUP_EVERY_NS: u64 = 60 * NS;
const PORT_SAMPLE: usize = 16;

/// TRW settings. The defaults are the paper's.
#[derive(Debug, Clone)]
pub struct TrwConfig {
    /// Chance a benign host's first contact succeeds.
    pub theta0: f64,
    /// Chance a scanner's first contact succeeds.
    pub theta1: f64,
    /// Target false positive rate.
    pub alpha: f64,
    /// Target detection rate.
    pub beta: f64,
    /// How long to wait for the client's ACK or RST before calling an attempt failed.
    pub outcome_timeout_secs: u64,
    /// Forget a source after this long with no packets.
    pub idle_expiry_secs: u64,
    pub max_sources: usize,
    pub max_pending: usize,
    /// Distinct (destination, port) contacts remembered per source.
    pub max_contacts: usize,
    /// Minimum gap between alerts for one source.
    pub cooldown_secs: u64,
}

impl Default for TrwConfig {
    fn default() -> Self {
        Self {
            theta0: DEFAULT_THETA0,
            theta1: DEFAULT_THETA1,
            alpha: DEFAULT_ALPHA,
            beta: DEFAULT_BETA,
            outcome_timeout_secs: DEFAULT_OUTCOME_TIMEOUT_SECS,
            idle_expiry_secs: DEFAULT_IDLE_EXPIRY_SECS,
            max_sources: DEFAULT_MAX_SOURCES,
            max_pending: DEFAULT_MAX_PENDING,
            max_contacts: DEFAULT_MAX_CONTACTS,
            cooldown_secs: DEFAULT_COOLDOWN_SECS,
        }
    }
}

/// A source the walk has declared a scanner.
#[derive(Debug, Clone)]
pub struct TrwHit {
    pub src: IpAddr,
    /// Destination of the attempt that tipped the walk.
    pub last_dst: IpAddr,
    pub failures: u32,
    pub successes: u32,
    /// Distinct (destination, port) pairs this source has tried.
    pub distinct_targets: usize,
    /// Destinations ports of recent failed attempts, newest last.
    pub failed_ports: Vec<u16>,
    /// When the walk that fired started, so slow scans show their real span.
    pub walk_start_ns: u64,
    pub detected_ns: u64,
}

impl TrwHit {
    pub fn span_secs(&self) -> u64 {
        self.detected_ns.saturating_sub(self.walk_start_ns) / NS
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct AttemptKey {
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
}

struct SourceState {
    log_ratio: f64,
    failures: u32,
    successes: u32,
    walk_start_ns: u64,
    last_seen_ns: u64,
    last_alert_ns: Option<u64>,
    contacted: HashSet<(IpAddr, u16)>,
    failed_ports: VecDeque<u16>,
    last_dst: IpAddr,
}

impl SourceState {
    fn new(now: u64, dst: IpAddr) -> Self {
        Self {
            log_ratio: 0.0,
            failures: 0,
            successes: 0,
            walk_start_ns: now,
            last_seen_ns: now,
            last_alert_ns: None,
            contacted: HashSet::new(),
            failed_ports: VecDeque::new(),
            last_dst: dst,
        }
    }

    fn restart_walk(&mut self, now: u64) {
        self.log_ratio = 0.0;
        self.failures = 0;
        self.successes = 0;
        self.walk_start_ns = now;
        self.failed_ports.clear();
    }
}

/// Per source sequential hypothesis test over first contact outcomes.
pub struct TrwTracker {
    cfg: TrwConfig,
    step_success: f64,
    step_failure: f64,
    upper: f64,
    lower: f64,
    sources: HashMap<IpAddr, SourceState>,
    /// Attempts waiting for an outcome, with their SYN time.
    pending: HashMap<AttemptKey, u64>,
    /// Same attempts in SYN time order, for timeouts. Stale entries are skipped.
    pending_order: VecDeque<(u64, AttemptKey)>,
    last_cleanup_ns: u64,
}

impl TrwTracker {
    pub fn new(cfg: TrwConfig) -> Self {
        let step_success = (cfg.theta1 / cfg.theta0).ln();
        let step_failure = ((1.0 - cfg.theta1) / (1.0 - cfg.theta0)).ln();
        let upper = (cfg.beta / cfg.alpha).ln();
        let lower = ((1.0 - cfg.beta) / (1.0 - cfg.alpha)).ln();
        Self {
            cfg,
            step_success,
            step_failure,
            upper,
            lower,
            sources: HashMap::new(),
            pending: HashMap::new(),
            pending_order: VecDeque::new(),
            last_cleanup_ns: 0,
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(TrwConfig::default())
    }

    /// Net failures (failures minus successes) needed to declare a scanner.
    pub fn failures_to_detect(&self) -> u32 {
        (self.upper / self.step_failure).ceil() as u32
    }

    pub fn tracked_sources(&self) -> usize {
        self.sources.len()
    }

    pub fn pending_attempts(&self) -> usize {
        self.pending.len()
    }

    /// Feed one inbound TCP packet. Returns any scanners found, which can
    /// include other sources whose attempts just timed out.
    ///
    /// `stealth` marks a lone-FIN / NULL / Xmas recon probe: a first contact
    /// that carries no SYN, so the SYN test below would miss it. Stealth scans
    /// are first contacts too — the scanner sends one crafted packet per port
    /// and never follows up, so each one times out as a failed contact and the
    /// walk convicts the source exactly as it does a SYN scan. Without this a
    /// stealth scan is invisible to the walk at any speed (the caller still
    /// raises a per-packet alert, but nothing bans it). A graceful teardown is
    /// FIN+ACK, which the caller does NOT flag as stealth, so ordinary
    /// connection closes are not counted.
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        src: IpAddr,
        dst: IpAddr,
        sport: u16,
        dport: u16,
        syn: bool,
        ack: bool,
        rst: bool,
        stealth: bool,
        now: u64,
    ) -> Vec<TrwHit> {
        let mut hits = self.expire(now);
        let key = AttemptKey { src, dst, sport, dport };

        if (syn && !ack) || stealth {
            if self.pending.contains_key(&key) {
                return hits; // retransmitted SYN, still waiting
            }
            if !self.sources.contains_key(&src) && !self.make_room() {
                return hits;
            }
            let max_contacts = self.cfg.max_contacts;
            let st = self.sources.entry(src).or_insert_with(|| SourceState::new(now, dst));
            st.last_seen_ns = now;
            if st.contacted.contains(&(dst, dport)) {
                return hits; // not a first contact
            }
            if st.contacted.len() >= max_contacts {
                st.contacted.clear();
            }
            st.contacted.insert((dst, dport));
            if self.pending.len() < self.cfg.max_pending {
                self.pending.insert(key, now);
                self.pending_order.push_back((now, key));
            }
        } else if ack || rst {
            if self.pending.remove(&key).is_some() {
                if let Some(hit) = self.record(src, dst, dport, true, now) {
                    hits.push(hit);
                }
            } else if let Some(st) = self.sources.get_mut(&src) {
                st.last_seen_ns = now;
            }
        }
        hits
    }

    /// Time out attempts that never got an ACK or RST. Call this from the
    /// periodic flush too, so a scan that stops sending still gets judged.
    pub fn expire(&mut self, now: u64) -> Vec<TrwHit> {
        let mut hits = Vec::new();
        let timeout = self.cfg.outcome_timeout_secs * NS;
        while let Some(&(t, key)) = self.pending_order.front() {
            if now.saturating_sub(t) < timeout {
                break;
            }
            self.pending_order.pop_front();
            // Only if this is still the live attempt, not one already resolved.
            if self.pending.get(&key) == Some(&t) {
                self.pending.remove(&key);
                if let Some(hit) = self.record(key.src, key.dst, key.dport, false, now) {
                    hits.push(hit);
                }
            }
        }
        if now.saturating_sub(self.last_cleanup_ns) >= CLEANUP_EVERY_NS {
            self.last_cleanup_ns = now;
            let idle = self.cfg.idle_expiry_secs * NS;
            self.sources.retain(|_, s| now.saturating_sub(s.last_seen_ns) < idle);
        }
        hits
    }

    fn record(&mut self, src: IpAddr, dst: IpAddr, dport: u16, success: bool, now: u64) -> Option<TrwHit> {
        let (upper, lower) = (self.upper, self.lower);
        let cooldown = self.cfg.cooldown_secs * NS;
        let st = self.sources.get_mut(&src)?;
        st.last_dst = dst;
        if success {
            st.successes += 1;
            st.log_ratio += self.step_success;
        } else {
            st.failures += 1;
            st.log_ratio += self.step_failure;
            if st.failed_ports.len() >= PORT_SAMPLE {
                st.failed_ports.pop_front();
            }
            st.failed_ports.push_back(dport);
        }

        if st.log_ratio <= lower {
            st.restart_walk(now); // benign for now, keep watching
            return None;
        }
        if st.log_ratio < upper {
            return None;
        }

        let hit = TrwHit {
            src,
            last_dst: dst,
            failures: st.failures,
            successes: st.successes,
            distinct_targets: st.contacted.len(),
            failed_ports: st.failed_ports.iter().copied().collect(),
            walk_start_ns: st.walk_start_ns,
            detected_ns: now,
        };
        let cooling = st.last_alert_ns.is_some_and(|t| now.saturating_sub(t) < cooldown);
        st.restart_walk(now);
        if cooling {
            return None;
        }
        st.last_alert_ns = Some(now);
        Some(hit)
    }

    /// Make room for a new source. Drops idle sources, then one-contact sources
    /// (what a spoofed flood leaves). Returns false if the table is still full.
    fn make_room(&mut self) -> bool {
        if self.sources.len() < self.cfg.max_sources {
            return true;
        }
        let newest = self.sources.values().map(|s| s.last_seen_ns).max().unwrap_or(0);
        let idle = 300 * NS;
        self.sources.retain(|_, s| newest.saturating_sub(s.last_seen_ns) < idle);
        if self.sources.len() >= self.cfg.max_sources {
            self.sources.retain(|_, s| s.contacted.len() > 1 || s.successes > 0);
        }
        self.sources.len() < self.cfg.max_sources
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    const OPEN: [u16; 3] = [22, 80, 443];

    fn ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, n))
    }

    /// One connection attempt. Open ports answer, so the client ACKs right away.
    fn attempt(t: &mut TrwTracker, src: IpAddr, dport: u16, sport: u16, now: u64, rst_on_open: bool) -> Vec<TrwHit> {
        let mut hits = t.observe(src, SERVER, sport, dport, true, false, false, false, now);
        if OPEN.contains(&dport) {
            let (ack, rst) = if rst_on_open { (false, true) } else { (true, false) };
            hits.extend(t.observe(src, SERVER, sport, dport, false, ack, rst, false, now + 1_000_000));
        }
        hits
    }

    /// One stealth probe (lone FIN / NULL / Xmas): a first contact with no SYN
    /// and no follow-up, so it always times out as a failed contact.
    fn stealth(t: &mut TrwTracker, src: IpAddr, dport: u16, sport: u16, now: u64) -> Vec<TrwHit> {
        t.observe(src, SERVER, sport, dport, false, false, false, true, now)
    }

    #[test]
    fn stealth_fin_scan_is_caught_like_a_syn_scan() {
        let mut t = TrwTracker::with_defaults();
        let src = ip(10);
        let mut hits = Vec::new();
        let mut now = NS;
        // One FIN probe per closed port, no response ever — the slow-scan shape.
        for (i, port) in [8001u16, 8002, 8003, 8004, 8005, 8006].iter().enumerate() {
            hits.extend(stealth(&mut t, src, *port, 40000 + i as u16, now));
            now += 60 * NS; // a minute apart
            hits.extend(t.expire(now));
        }
        assert_eq!(hits.len(), 1, "stealth scan convicted");
        assert!(hits[0].failures >= 4, "crossed on failed contacts");
    }

    #[test]
    fn thresholds_match_the_paper() {
        let t = TrwTracker::with_defaults();
        assert_eq!(t.failures_to_detect(), 4);
    }

    #[test]
    fn fast_syn_scan_is_caught_in_a_few_probes() {
        let mut t = TrwTracker::with_defaults();
        let src = ip(1);
        let mut hits = Vec::new();
        let mut now = NS;
        for port in 1000..1010u16 {
            hits.extend(attempt(&mut t, src, port, 40000, now, true));
            now += 10_000_000; // 10 ms apart
        }
        hits.extend(t.expire(now + 4 * NS));
        assert_eq!(hits.len(), 1, "one alert for one scan");
        assert!(hits[0].failures >= 4 && hits[0].failures <= 5);
    }

    #[test]
    fn slow_scan_one_probe_per_hour_is_caught() {
        let mut t = TrwTracker::with_defaults();
        let src = ip(2);
        let mut now = NS;
        let mut hits = Vec::new();
        for (i, port) in [3389u16, 5900, 1433, 3306, 8080, 6379].iter().enumerate() {
            hits.extend(attempt(&mut t, src, *port, 50000 + i as u16, now, false));
            now += 3600 * NS;
            hits.extend(t.expire(now));
        }
        assert_eq!(hits.len(), 1, "slow scan detected");
        assert!(hits[0].span_secs() >= 3 * 3600, "span covers hours, got {}", hits[0].span_secs());
    }

    #[test]
    fn nmap_half_open_scan_with_open_ports_still_caught() {
        let mut t = TrwTracker::with_defaults();
        let src = ip(3);
        let mut hits = Vec::new();
        let mut now = NS;
        // Scans 1..=1024, hits 22 and 80 and 443 along the way (answered with RST).
        for port in 1..=40u16 {
            hits.extend(attempt(&mut t, src, port, 61000, now, true));
            now += 1_000_000;
        }
        hits.extend(t.expire(now + 4 * NS));
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn busy_client_of_open_services_never_fires() {
        let mut t = TrwTracker::with_defaults();
        let src = ip(4);
        let mut now = NS;
        for i in 0..10_000u32 {
            let port = OPEN[(i % 3) as usize];
            assert!(attempt(&mut t, src, port, 30000 + (i % 20000) as u16, now, false).is_empty());
            now += 100_000_000;
        }
        assert!(t.expire(now + 10 * NS).is_empty());
    }

    #[test]
    fn a_few_dead_ports_among_good_ones_do_not_fire() {
        // An old app trying a retired port, a printer probe, and so on.
        let mut t = TrwTracker::with_defaults();
        let src = ip(5);
        let mut now = NS;
        let mut hits = Vec::new();
        for (i, port) in [443u16, 8443, 80, 22, 9100, 443].iter().enumerate() {
            hits.extend(attempt(&mut t, src, *port, 40000 + i as u16, now, false));
            now += 5 * NS;
            hits.extend(t.expire(now));
        }
        assert!(hits.is_empty());
    }

    #[test]
    fn credit_from_good_connections_does_not_hide_a_scan() {
        let mut t = TrwTracker::with_defaults();
        let src = ip(6);
        let mut now = NS;
        // Many good contacts to different servers first.
        for n in 0..50u8 {
            let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 1, n));
            t.observe(src, dst, 40000, 443, true, false, false, false, now);
            t.observe(src, dst, 40000, 443, false, true, false, false, now + 1_000_000);
            now += NS;
        }
        let mut hits = Vec::new();
        for port in 2000..2010u16 {
            hits.extend(attempt(&mut t, src, port, 41000, now, false));
            now += 100_000_000;
        }
        hits.extend(t.expire(now + 4 * NS));
        assert_eq!(hits.len(), 1, "benign history restarts the walk, it is not credit");
    }

    #[test]
    fn retransmitted_syn_counts_once() {
        let mut t = TrwTracker::with_defaults();
        let src = ip(7);
        // Three SYNs on one tuple to a dead port, then timeout. One failure only.
        for k in 0..3 {
            t.observe(src, SERVER, 45000, 7777, true, false, false, false, NS + k * NS);
        }
        t.expire(10 * NS);
        assert_eq!(t.sources[&src].failures, 1);
    }

    #[test]
    fn cooldown_stops_repeat_alerts() {
        let mut t = TrwTracker::with_defaults();
        let src = ip(8);
        let mut now = NS;
        let mut hits = Vec::new();
        for port in 1000..1040u16 {
            hits.extend(attempt(&mut t, src, port, 40000, now, false));
            now += NS;
        }
        hits.extend(t.expire(now + 4 * NS));
        assert_eq!(hits.len(), 1, "40 dead ports inside the cooldown give one alert");
        let mut later = now + (DEFAULT_COOLDOWN_SECS + 10) * NS;
        for port in 5000..5010u16 {
            hits.extend(attempt(&mut t, src, port, 40000, later, false));
            later += NS;
        }
        hits.extend(t.expire(later + 4 * NS));
        assert_eq!(hits.len(), 2, "alerts again after the cooldown");
    }

    #[test]
    fn spoofed_flood_cannot_fill_the_table() {
        let cfg = TrwConfig { max_sources: 1000, ..Default::default() };
        let mut t = TrwTracker::new(cfg);
        let mut now = NS;
        for i in 0..50_000u32 {
            let src = IpAddr::V4(Ipv4Addr::from(0xC6120000u32 + i));
            t.observe(src, SERVER, 1234, 80, true, false, false, false, now);
            now += 10_000;
        }
        // A real scanner shows up mid-flood and is still tracked and caught.
        let scanner = ip(9);
        let mut hits = Vec::new();
        for port in 3000..3010u16 {
            hits.extend(attempt(&mut t, scanner, port, 40000, now, false));
            now += 10_000_000;
        }
        hits.extend(t.expire(now + 4 * NS));
        assert!(t.tracked_sources() <= 1000);
        assert!(hits.iter().any(|h| h.src == scanner));
    }

    /// Monban's own soak generator: benign segments, plus a port scan, SYN
    /// flood or SSH brute force every tenth segment, each from its own source.
    /// TRW must flag every port scan source and nothing else. The flood and
    /// brute force hammer one port, which is one first contact, so they are
    /// left to the detectors made for them.
    ///
    /// The generator paces itself in real time (about 9 minutes for 60k
    /// packets), so this is ignored by default. Run it with
    /// `cargo test --lib trw -- --ignored`.
    #[test]
    #[ignore]
    fn soak_generator_flags_only_port_scanners() {
        use crate::testing::synthetic::ContinuousTrafficGenerator;
        let dst: IpAddr = "10.0.0.1".parse().unwrap();
        let mut generator = ContinuousTrafficGenerator::new(dst);
        let mut t = TrwTracker::with_defaults();
        let mut hits = Vec::new();
        let mut last = 0;
        for _ in 0..4_000 {
            let p = generator.next_packet();
            if let Some(tcp) = p.tcp() {
                last = p.timestamp_ns();
                hits.extend(t.observe(
                    p.src_ip(), p.dst_ip(), p.src_port(), p.dst_port(),
                    tcp.flags.syn, tcp.flags.ack, tcp.flags.rst,
                    crate::layer234::detector::is_stealth_probe(&tcp.flags), last,
                ));
            }
        }
        hits.extend(t.expire(last + 10 * NS));

        // The generator gives segment n the source 10.(n>>8).(n&255).1
        let seg_of = |ip: IpAddr| match ip {
            IpAddr::V4(v) => ((v.octets()[1] as u64) << 8) | v.octets()[2] as u64,
            _ => u64::MAX,
        };
        let is_scan = |seg: u64| seg % 10 == 0 && (seg / 10) % 3 == 0;
        let flagged: HashSet<u64> = hits.iter().map(|h| seg_of(h.src)).collect();
        let last_seg = generator.segment();
        let expected: HashSet<u64> = (1..last_seg).filter(|s| is_scan(*s)).collect();

        let false_pos: Vec<_> = flagged.iter().filter(|s| !is_scan(**s)).collect();
        assert!(false_pos.is_empty(), "flagged non-scan segments {false_pos:?}");
        let missed: Vec<_> = expected.difference(&flagged).collect();
        assert!(missed.is_empty(), "missed scan segments {missed:?}");
        assert!(!expected.is_empty());
    }
}
