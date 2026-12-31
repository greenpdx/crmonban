//! Pattern matching engine
//!
//! Uses Aho-Corasick for fast multi-pattern pre-filtering followed by
//! full rule verification including PCRE, byte tests, and flow checks.

// Packet-path hardening (audit fix 18): code on this path must not panic —
// a panic is at best a dropped packet (panic_guard) and at worst fail-open —
// so panicking constructs and unchecked indexing are compile errors here.
// Tests are exempt (cfg_attr); arithmetic overflow is covered by the release
// profile's overflow-checks plus the catch boundaries, not by a lint.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented
    )
)]

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::bytes::Regex;
use parking_lot::RwLock;

#[cfg(feature = "parallel")]
#[allow(unused_imports)]
use rayon::prelude::*;

use super::ast::*;
use super::{SignatureConfig, RuleStats};
use crate::core::{PacketAnalysis, DetectionEvent, DetectionType, Severity, Packet};
use crate::engine::pipeline::{PipelineConfig, PipelineStage, StageProcessor};

/// Result of a signature match
#[derive(Debug, Clone)]
pub struct MatchResult {
    /// Rule that matched
    pub rule_id: u32,
    /// Signature ID
    pub sid: u32,
    /// Alert message
    pub msg: String,
    /// Classification type
    pub classtype: Option<String>,
    /// Priority (1-4)
    pub priority: u8,
    /// Action to take
    pub action: Action,
    /// References
    pub references: Vec<Reference>,
    /// Match timestamp
    pub timestamp: Instant,
    /// Matched content positions
    pub content_matches: Vec<(usize, usize)>,
}

/// Flow state for signature matching
#[derive(Debug, Clone, Default)]
pub struct FlowState {
    /// Is established connection
    pub established: bool,
    /// Direction to server
    pub to_server: bool,
}

/// HTTP protocol context
#[derive(Debug, Clone, Default)]
pub struct HttpContext {
    /// HTTP URI
    pub uri: Option<Vec<u8>>,
    /// HTTP method
    pub method: Option<Vec<u8>>,
    /// HTTP headers
    pub headers: Option<Vec<u8>>,
    /// HTTP host
    pub host: Option<Vec<u8>>,
    /// HTTP user agent
    pub user_agent: Option<Vec<u8>>,
}

/// DNS protocol context
#[derive(Debug, Clone, Default)]
pub struct DnsContext {
    /// DNS query name
    pub query: Option<Vec<u8>>,
}

/// TLS protocol context
#[derive(Debug, Clone, Default)]
pub struct TlsContext {
    /// TLS SNI (Server Name Indication)
    pub sni: Option<Vec<u8>>,
    /// JA3 fingerprint hash
    pub ja3_hash: Option<String>,
}

/// SSH protocol context
#[derive(Debug, Clone, Default)]
pub struct SshContext {
    /// SSH version string
    pub version: Option<String>,
    /// HASSH fingerprint
    pub hassh: Option<String>,
}

/// SMTP protocol context
#[derive(Debug, Clone, Default)]
pub struct SmtpContext {
    /// MAIL FROM address
    pub mail_from: Option<Vec<u8>>,
    /// RCPT TO addresses
    pub rcpt_to: Option<Vec<Vec<u8>>>,
    /// HELO/EHLO hostname
    pub helo: Option<Vec<u8>>,
}

/// Protocol-specific parsed context for signature matching
#[derive(Debug, Clone)]
pub enum ProtocolContext {
    /// HTTP protocol data
    Http(HttpContext),
    /// DNS protocol data
    Dns(DnsContext),
    /// TLS protocol data
    Tls(TlsContext),
    /// SSH protocol data
    Ssh(SshContext),
    /// SMTP protocol data
    Smtp(SmtpContext),
    /// No protocol-specific data available
    None,
}

impl Default for ProtocolContext {
    fn default() -> Self {
        ProtocolContext::None
    }
}

impl ProtocolContext {
    /// Get HTTP URI if available
    pub fn http_uri(&self) -> Option<&[u8]> {
        match self {
            ProtocolContext::Http(h) => h.uri.as_deref(),
            _ => None,
        }
    }

    /// Get HTTP method if available
    pub fn http_method(&self) -> Option<&[u8]> {
        match self {
            ProtocolContext::Http(h) => h.method.as_deref(),
            _ => None,
        }
    }

    /// Get HTTP headers if available
    pub fn http_headers(&self) -> Option<&[u8]> {
        match self {
            ProtocolContext::Http(h) => h.headers.as_deref(),
            _ => None,
        }
    }

    /// Get HTTP host if available
    pub fn http_host(&self) -> Option<&[u8]> {
        match self {
            ProtocolContext::Http(h) => h.host.as_deref(),
            _ => None,
        }
    }

    /// Get HTTP user agent if available
    pub fn http_user_agent(&self) -> Option<&[u8]> {
        match self {
            ProtocolContext::Http(h) => h.user_agent.as_deref(),
            _ => None,
        }
    }

    /// Get DNS query if available
    pub fn dns_query(&self) -> Option<&[u8]> {
        match self {
            ProtocolContext::Dns(d) => d.query.as_deref(),
            _ => None,
        }
    }

    /// Get TLS SNI if available
    pub fn tls_sni(&self) -> Option<&[u8]> {
        match self {
            ProtocolContext::Tls(t) => t.sni.as_deref(),
            _ => None,
        }
    }

    /// Get JA3 hash if available
    pub fn ja3_hash(&self) -> Option<&str> {
        match self {
            ProtocolContext::Tls(t) => t.ja3_hash.as_deref(),
            _ => None,
        }
    }
}

/// Convert IpProtocol to signature Protocol
fn ip_protocol_to_sig_protocol(ip_proto: crate::core::IpProtocol) -> Protocol {
    use crate::core::IpProtocol;
    match ip_proto {
        IpProtocol::Tcp => Protocol::Tcp,
        IpProtocol::Udp => Protocol::Udp,
        IpProtocol::Icmp | IpProtocol::Icmpv6 => Protocol::Icmp,
        IpProtocol::Other(_) => Protocol::Ip,
    }
}

/// Pre-compiled pattern matcher using Aho-Corasick
pub struct PatternMatcher {
    /// Aho-Corasick automaton
    automaton: AhoCorasick,
    /// Pattern index to rule IDs mapping
    pattern_to_rules: Vec<Vec<u32>>,
    /// Number of patterns
    pattern_count: usize,
}

impl PatternMatcher {
    /// Build pattern matcher from rules
    pub fn build(rules: &[Rule], min_length: usize) -> Option<Self> {
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut pattern_to_rules: Vec<Vec<u32>> = Vec::new();
        let mut pattern_map: HashMap<Vec<u8>, usize> = HashMap::new();

        for rule in rules {
            if !rule.enabled {
                continue;
            }

            // Get fast pattern or longest content
            if let Some(fp) = rule.fast_pattern() {
                if fp.pattern.len() >= min_length {
                    let pattern = if fp.nocase {
                        fp.pattern.to_ascii_lowercase()
                    } else {
                        fp.pattern.clone()
                    };

                    if let Some(rules_for_pattern) =
                        pattern_map.get(&pattern).and_then(|&idx| pattern_to_rules.get_mut(idx))
                    {
                        rules_for_pattern.push(rule.id);
                    } else {
                        let idx = patterns.len();
                        pattern_map.insert(pattern.clone(), idx);
                        patterns.push(pattern);
                        pattern_to_rules.push(vec![rule.id]);
                    }
                }
            }
        }

        if patterns.is_empty() {
            return None;
        }

        let automaton = AhoCorasickBuilder::new()
            .match_kind(MatchKind::Standard)
            .ascii_case_insensitive(true)
            .build(&patterns)
            .ok()?;

        Some(Self {
            automaton,
            pattern_to_rules,
            pattern_count: patterns.len(),
        })
    }

    /// Find candidate rules for payload
    pub fn find_candidates(&self, payload: &[u8]) -> HashSet<u32> {
        let mut candidates = HashSet::new();

        for mat in self.automaton.find_iter(payload) {
            if let Some(rule_ids) = self.pattern_to_rules.get(mat.pattern().as_usize()) {
                candidates.extend(rule_ids.iter().copied());
            }
        }

        candidates
    }

    /// Get pattern count
    pub fn pattern_count(&self) -> usize {
        self.pattern_count
    }
}

/// Compiled PCRE pattern cache
struct PcreCache {
    patterns: HashMap<String, Regex>,
}

impl PcreCache {
    fn new() -> Self {
        Self {
            patterns: HashMap::new(),
        }
    }

    /// Check if pattern exists in cache
    #[inline]
    fn get(&self, key: &str) -> Option<&Regex> {
        self.patterns.get(key)
    }

    /// Compile and insert a new pattern
    fn compile_and_insert(&mut self, pattern: &str, flags: &str) -> Option<&Regex> {
        let key = format!("/{}/{}", pattern, flags);

        let mut regex_pattern = String::with_capacity(pattern.len() + 12);

        // Build regex flags prefix
        if flags.contains('i') {
            regex_pattern.push_str("(?i)");
        }
        if flags.contains('s') {
            regex_pattern.push_str("(?s)");
        }
        if flags.contains('m') {
            regex_pattern.push_str("(?m)");
        }

        regex_pattern.push_str(pattern);

        match Regex::new(&regex_pattern) {
            Ok(re) => {
                self.patterns.insert(key.clone(), re);
                self.patterns.get(&key)
            }
            Err(_) => None,
        }
    }

    /// Generate cache key
    #[inline]
    fn make_key(pattern: &str, flags: &str) -> String {
        format!("/{}/{}", pattern, flags)
    }
}

/// Threshold tracking state
struct ThresholdState {
    /// Count by tracker key
    counts: HashMap<String, ThresholdEntry>,
}

struct ThresholdEntry {
    count: u32,
    window_start: Instant,
    last_alert: Option<Instant>,
}

impl ThresholdState {
    fn new() -> Self {
        Self {
            counts: HashMap::new(),
        }
    }

    fn check_threshold(
        &mut self,
        sid: u32,
        spec: &ThresholdSpec,
        src_ip: Option<IpAddr>,
        dst_ip: Option<IpAddr>,
    ) -> bool {
        let key = match spec.track {
            TrackBy::BySrc => format!("{}:{:?}", sid, src_ip),
            TrackBy::ByDst => format!("{}:{:?}", sid, dst_ip),
            TrackBy::ByRule => format!("{}", sid),
            TrackBy::ByBoth => format!("{}:{:?}:{:?}", sid, src_ip, dst_ip),
        };

        let now = Instant::now();
        let window = Duration::from_secs(spec.seconds as u64);

        let entry = self.counts.entry(key).or_insert_with(|| ThresholdEntry {
            count: 0,
            window_start: now,
            last_alert: None,
        });

        // Reset window if expired
        if now.duration_since(entry.window_start) > window {
            entry.count = 0;
            entry.window_start = now;
        }

        entry.count += 1;

        match spec.threshold_type {
            ThresholdType::Limit => {
                // Alert on first N
                entry.count <= spec.count
            }
            ThresholdType::Threshold => {
                // Alert once per count
                entry.count >= spec.count && entry.count % spec.count == 0
            }
            ThresholdType::Both => {
                // Alert once when threshold reached
                if entry.count >= spec.count {
                    if entry.last_alert.map(|t| now.duration_since(t) > window).unwrap_or(true) {
                        entry.last_alert = Some(now);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
        }
    }

    fn cleanup_expired(&mut self, max_age: Duration) {
        let now = Instant::now();
        self.counts.retain(|_, entry| {
            now.duration_since(entry.window_start) < max_age
        });
    }
}

/// Flowbits state tracking
struct FlowbitsState {
    /// Bits by flow key (using u64 hash for speed)
    bits: HashMap<u64, HashSet<String>>,
}

impl FlowbitsState {
    fn new() -> Self {
        Self {
            bits: HashMap::new(),
        }
    }

    /// Generate flow key from Packet (much faster than String formatting)
    #[inline]
    fn flow_key_from_packet(packet: &Packet) -> u64 {
        use std::hash::{Hash, Hasher};
        use std::collections::hash_map::DefaultHasher;

        let mut hasher = DefaultHasher::new();
        packet.src_ip().hash(&mut hasher);
        packet.src_port().hash(&mut hasher);
        packet.dst_ip().hash(&mut hasher);
        packet.dst_port().hash(&mut hasher);
        hasher.finish()
    }

    #[inline]
    fn set_for_packet(&mut self, packet: &Packet, name: &str) {
        let key = Self::flow_key_from_packet(packet);
        self.bits.entry(key).or_default().insert(name.to_string());
    }

    #[inline]
    fn unset_for_packet(&mut self, packet: &Packet, name: &str) {
        let key = Self::flow_key_from_packet(packet);
        if let Some(bits) = self.bits.get_mut(&key) {
            bits.remove(name);
        }
    }

    #[inline]
    fn is_set_for_packet(&self, packet: &Packet, name: &str) -> bool {
        let key = Self::flow_key_from_packet(packet);
        self.bits.get(&key).map(|b| b.contains(name)).unwrap_or(false)
    }

    #[inline]
    fn toggle_for_packet(&mut self, packet: &Packet, name: &str) {
        let key = Self::flow_key_from_packet(packet);
        let bits = self.bits.entry(key).or_default();
        if bits.contains(name) {
            bits.remove(name);
        } else {
            bits.insert(name.to_string());
        }
    }
}

/// Main signature matching engine
pub struct SignatureEngine {
    /// Configuration
    config: SignatureConfig,
    /// Loaded rules by ID
    rules: HashMap<u32, Rule>,
    /// Rules by protocol
    rules_by_protocol: HashMap<Protocol, Vec<u32>>,
    /// Pre-filter pattern matcher (Aho-Corasick)
    prefilter: Option<PatternMatcher>,
    /// Hyperscan matcher (optional, for acceleration)
    #[cfg(feature = "hyperscan")]
    hyperscan_matcher: Option<super::HyperscanMatcher>,
    /// PCRE pattern cache
    pcre_cache: RwLock<PcreCache>,
    /// Threshold state
    threshold_state: RwLock<ThresholdState>,
    /// Flowbits state
    flowbits_state: RwLock<FlowbitsState>,
    /// Rule statistics
    stats: RuleStats,
    /// Variable substitution map
    variables: HashMap<String, String>,
    /// Rules the Aho-Corasick prefilter cannot cover (no content, only short
    /// patterns, or sticky-buffer contents for the packet's protocol context),
    /// cached per (protocol, context kind). Membership depends only on the
    /// rule set and those two keys, but it used to be recomputed by scanning
    /// EVERY rule's options on EVERY packet — with the ET set loaded that scan
    /// alone dwarfed the whole rest of the pipeline. Cleared on add_rule.
    non_prefilter_cache: RwLock<HashMap<(Protocol, CtxKind), Arc<Vec<u32>>>>,
}

/// The protocol-context kinds `get_non_prefilter_rules` distinguishes. Only
/// the kind matters for rule membership, never the context's contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CtxKind {
    Http,
    Dns,
    Tls,
    Other,
}

impl CtxKind {
    fn of(ctx: &ProtocolContext) -> Self {
        match ctx {
            ProtocolContext::Http(_) => CtxKind::Http,
            ProtocolContext::Dns(_) => CtxKind::Dns,
            ProtocolContext::Tls(_) => CtxKind::Tls,
            _ => CtxKind::Other,
        }
    }
}

impl SignatureEngine {
    /// Create new signature engine
    pub fn new(config: SignatureConfig) -> Self {
        Self {
            variables: config.variables.clone(),
            config,
            rules: HashMap::new(),
            rules_by_protocol: HashMap::new(),
            prefilter: None,
            #[cfg(feature = "hyperscan")]
            hyperscan_matcher: None,
            pcre_cache: RwLock::new(PcreCache::new()),
            threshold_state: RwLock::new(ThresholdState::new()),
            flowbits_state: RwLock::new(FlowbitsState::new()),
            stats: RuleStats::default(),
            non_prefilter_cache: RwLock::new(HashMap::new()),
        }
    }

    /// Load rules from the default Suricata rules directory
    ///
    /// Returns an initialized SignatureEngine with rules loaded and prefilter built.
    /// Default rules directory: /var/lib/crmonban/data/signatures/suricata/rules
    pub fn load_default_rules() -> Result<Self, String> {
        use super::RuleLoader;
        use std::path::PathBuf;

        let mut config = super::SignatureConfig::default();
        let rules_dir = PathBuf::from("/var/lib/crmonban/data/signatures/suricata/rules");
        if rules_dir.exists() {
            config.rule_dirs = vec![rules_dir];
        }

        let mut engine = Self::new(config.clone());
        let mut loader = RuleLoader::new(config);

        match loader.load_all() {
            Ok(ruleset) => {
                for (_, rule) in ruleset.rules {
                    engine.add_rule(rule);
                }
                engine.rebuild_prefilter();
                Ok(engine)
            }
            Err(e) => Err(format!("Failed to load rules: {}", e)),
        }
    }

    /// Load rules from the default directory, printing status to stdout
    ///
    /// Same as load_default_rules() but with verbose output for CLI/benchmark use.
    pub fn load_default_rules_verbose() -> Result<Self, String> {
        use super::RuleLoader;
        use std::path::PathBuf;

        let mut config = super::SignatureConfig::default();
        let rules_dir = PathBuf::from("/var/lib/crmonban/data/signatures/suricata/rules");
        if rules_dir.exists() {
            config.rule_dirs = vec![rules_dir.clone()];
            println!("Loading rules from: {:?}", rules_dir);
        }

        let mut engine = Self::new(config.clone());
        let mut loader = RuleLoader::new(config);

        match loader.load_all() {
            Ok(ruleset) => {
                println!("Loaded {} rules ({} enabled, {} with content patterns)",
                    ruleset.stats.total_rules,
                    ruleset.stats.total_rules - ruleset.stats.disabled,
                    ruleset.stats.with_content);
                for (_, rule) in ruleset.rules {
                    engine.add_rule(rule);
                }
                engine.rebuild_prefilter();
                println!("Prefilter patterns: {}", engine.prefilter_pattern_count());
                Ok(engine)
            }
            Err(e) => Err(format!("Failed to load rules: {}", e)),
        }
    }

    /// Load rules from a specified directory
    ///
    /// Returns Some(engine) on success, None if directory doesn't exist or loading fails.
    pub fn load_from_dir(rules_dir: &std::path::Path) -> Option<Self> {
        use super::RuleLoader;
        use tracing::{debug, warn};

        if !rules_dir.exists() {
            warn!("Rules directory does not exist: {:?}", rules_dir);
            return None;
        }

        debug!("Loading signatures from {:?}...", rules_dir);

        let mut config = super::SignatureConfig::default();
        config.rule_dirs = vec![rules_dir.to_path_buf()];

        let mut engine = Self::new(config.clone());
        let mut loader = RuleLoader::new(config);

        // Load classification.config for priority mapping
        let classification_path = rules_dir.join("classification.config");
        if classification_path.exists() {
            if let Err(e) = loader.load_classifications(&classification_path) {
                warn!("Failed to load classification.config: {}", e);
            }
        }

        match loader.load_all() {
            Ok(ruleset) => {
                debug!(
                    "Loaded {} rules ({} enabled, {} with content patterns)",
                    ruleset.stats.total_rules,
                    ruleset.stats.total_rules - ruleset.stats.disabled,
                    ruleset.stats.with_content
                );
                for (_, rule) in ruleset.rules {
                    engine.add_rule(rule);
                }
                engine.rebuild_prefilter();
                debug!("Prefilter patterns: {}", engine.prefilter_pattern_count());
                Some(engine)
            }
            Err(e) => {
                warn!("Failed to load rules: {}", e);
                None
            }
        }
    }

    /// Add a rule to the engine
    pub fn add_rule(&mut self, rule: Rule) {
        let id = rule.id;
        let protocol = rule.protocol;

        self.stats.add_rule(&rule);
        self.rules.insert(id, rule);
        self.rules_by_protocol
            .entry(protocol)
            .or_default()
            .push(id);
        // The rule set changed; the per-(protocol, context) membership sets
        // are recomputed on their next use.
        self.non_prefilter_cache.write().clear();
    }

    /// Rebuild the pre-filter after loading rules
    pub fn rebuild_prefilter(&mut self) {
        if self.config.prefilter_enabled {
            let rules: Vec<_> = self.rules.values().cloned().collect();
            self.prefilter = PatternMatcher::build(&rules, self.config.prefilter_min_length);
        }

        // Also rebuild hyperscan matcher if available
        #[cfg(feature = "hyperscan")]
        self.rebuild_hyperscan();
    }

    /// Build Hyperscan matcher for accelerated pattern matching
    #[cfg(feature = "hyperscan")]
    pub fn rebuild_hyperscan(&mut self) {
        use tracing::info;

        let rules: Vec<_> = self.rules.values().cloned().collect();
        match super::HyperscanMatcher::new(&rules) {
            Ok(matcher) => {
                info!(
                    "Hyperscan matcher built: {} patterns, {} rules",
                    matcher.pattern_count(),
                    matcher.rule_count()
                );
                self.hyperscan_matcher = Some(matcher);
            }
            Err(e) => {
                tracing::warn!("Failed to build Hyperscan matcher: {}", e);
                self.hyperscan_matcher = None;
            }
        }
    }

    /// Check if Hyperscan matcher is available
    #[cfg(feature = "hyperscan")]
    pub fn has_hyperscan(&self) -> bool {
        self.hyperscan_matcher.is_some()
    }

    /// Get Hyperscan pattern count
    #[cfg(feature = "hyperscan")]
    pub fn hyperscan_pattern_count(&self) -> usize {
        self.hyperscan_matcher.as_ref().map(|h| h.pattern_count()).unwrap_or(0)
    }

    /// Get statistics
    pub fn stats(&self) -> &RuleStats {
        &self.stats
    }

    /// Get rule count
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Enable/disable L3 address/port matching during verification. The
    /// integrated pipeline disables it (L2/L3 filtering is done upstream).
    pub fn set_match_addresses(&mut self, enabled: bool) {
        self.config.match_addresses = enabled;
    }

    /// Get prefilter pattern count
    pub fn prefilter_pattern_count(&self) -> usize {
        self.prefilter.as_ref().map(|p| p.pattern_count()).unwrap_or(0)
    }

    /// Match packet against all rules
    ///
    /// # Arguments
    /// * `packet` - The packet to match against
    /// * `proto_ctx` - Protocol-specific context (HTTP, DNS, TLS, etc.)
    /// * `flow_state` - Connection flow state (established, direction)
    #[inline]
    pub fn match_packet(
        &self,
        packet: &Packet,
        proto_ctx: &ProtocolContext,
        flow_state: &FlowState,
    ) -> Vec<MatchResult> {
        self.match_packet_with_stream(packet, proto_ctx, flow_state, None, None)
    }

    /// Match packet using Hyperscan-accelerated matching (if available)
    ///
    /// Falls back to standard AC matching if Hyperscan is not available.
    #[cfg(feature = "hyperscan")]
    #[inline]
    pub fn match_packet_hyperscan(
        &self,
        packet: &Packet,
        proto_ctx: &ProtocolContext,
        flow_state: &FlowState,
    ) -> Vec<MatchResult> {
        if let Some(ref hs) = self.hyperscan_matcher {
            // Hyperscan only PREFILTERS — the candidates go through the same full
            // verification as the AC path (protocol/port/flow/buffer-scoped
            // content/pcre), so the two paths agree and false positives from
            // content-only matching are eliminated.
            let payload = packet.payload();
            let candidates = hs.prefilter(payload);
            self.verify_candidates(&candidates, packet, proto_ctx, flow_state, payload)
        } else {
            self.match_packet(packet, proto_ctx, flow_state)
        }
    }

    /// Match packet against all rules, including stream data
    ///
    /// # Arguments
    /// * `packet` - The packet to match against
    /// * `proto_ctx` - Protocol-specific context (HTTP, DNS, TLS, etc.)
    /// * `flow_state` - Connection flow state (established, direction)
    /// * `fwd_stream` - Optional forward stream data (client to server)
    /// * `bwd_stream` - Optional backward stream data (server to client)
    #[inline]
    pub fn match_packet_with_stream(
        &self,
        packet: &Packet,
        proto_ctx: &ProtocolContext,
        flow_state: &FlowState,
        fwd_stream: Option<&[u8]>,
        bwd_stream: Option<&[u8]>,
    ) -> Vec<MatchResult> {
        // Select payload: stream data if present, else the packet payload.
        let packet_payload = packet.payload();
        let payload = if flow_state.to_server {
            fwd_stream.filter(|s| !s.is_empty()).unwrap_or(packet_payload)
        } else {
            bwd_stream.filter(|s| !s.is_empty()).unwrap_or(packet_payload)
        };
        let protocol = ip_protocol_to_sig_protocol(packet.protocol());

        // Aho-Corasick prefilter, plus rules the prefilter can't cover.
        let mut candidates = if let Some(ref prefilter) = self.prefilter {
            prefilter.find_candidates(payload)
        } else {
            self.get_protocol_rules(protocol)
        };
        candidates.extend(self.get_non_prefilter_rules(protocol, proto_ctx).iter().copied());

        self.verify_candidates(&candidates, packet, proto_ctx, flow_state, payload)
    }

    /// Verify a candidate rule set against the packet with the FULL rule
    /// conditions — protocol, ports/addresses, flow, flowbits, content in the
    /// correct (sticky) buffer, pcre, and threshold. Both the Aho-Corasick and
    /// the hyperscan paths funnel their prefiltered candidates through this, so
    /// the hyperscan DB only PREFILTERS and verification is identical and correct.
    fn verify_candidates(
        &self,
        candidates: &HashSet<u32>,
        packet: &Packet,
        proto_ctx: &ProtocolContext,
        flow_state: &FlowState,
        payload: &[u8],
    ) -> Vec<MatchResult> {
        use std::time::Instant;
        let protocol = ip_protocol_to_sig_protocol(packet.protocol());
        let src_ip = Some(packet.src_ip());
        let tcp_flags = packet.tcp_flags();
        let mut results = Vec::new();

        for rule_id in candidates {
            let rule = match self.rules.get(rule_id) {
                Some(r) if r.enabled => r,
                _ => continue,
            };
            if !self.check_protocol_direct(rule, protocol) {
                continue;
            }
            if !self.check_tcp_flags_direct(rule, tcp_flags) {
                continue;
            }
            // L2/L3 address/port matching ($HOME_NET/$EXTERNAL_NET/$HTTP_PORTS) is
            // off in the integrated pipeline (already enforced upstream by the
            // kernel firewall / IP filter / conntrack, so re-checking it here is
            // redundant and rejects rules whose direction doesn't match the
            // deployment's variables). On for standalone library use.
            if self.config.match_addresses
                && !self.check_addresses_direct(
                    rule,
                    src_ip,
                    Some(packet.dst_ip()),
                    Some(packet.src_port()),
                    Some(packet.dst_port()),
                )
            {
                continue;
            }
            if !self.check_flow_direct(rule, flow_state) {
                continue;
            }
            if !self.check_flowbits_prereqs_direct(rule, packet, flow_state) {
                continue;
            }
            let content_matches = match self.match_contents_direct(rule, payload, proto_ctx) {
                Some(m) => m,
                None => continue,
            };
            if !self.check_byte_ops_direct(rule, payload, &content_matches) {
                continue;
            }
            if !self.match_pcre_direct(rule, payload, proto_ctx) {
                continue;
            }
            if !self.check_threshold_direct(rule, src_ip) {
                continue;
            }
            self.update_flowbits_direct(rule, packet, flow_state);
            if rule.options.iter().any(|o| matches!(o, RuleOption::Noalert)) {
                continue;
            }
            results.push(MatchResult {
                rule_id: rule.id,
                sid: rule.sid,
                msg: rule.msg.clone(),
                classtype: rule.classtype.clone(),
                priority: rule.priority,
                action: rule.action,
                references: rule.references.clone(),
                timestamp: Instant::now(),
                content_matches,
            });
        }

        results
    }

    /// Get rule IDs for a protocol
    fn get_protocol_rules(&self, protocol: Protocol) -> HashSet<u32> {
        let mut rules = HashSet::new();

        // Add protocol-specific rules
        if let Some(ids) = self.rules_by_protocol.get(&protocol) {
            rules.extend(ids.iter().copied());
        }

        // Add "any" protocol rules
        if let Some(ids) = self.rules_by_protocol.get(&Protocol::Any) {
            rules.extend(ids.iter().copied());
        }

        // Add IP rules for TCP/UDP/ICMP
        if matches!(protocol, Protocol::Tcp | Protocol::Udp | Protocol::Icmp) {
            if let Some(ids) = self.rules_by_protocol.get(&Protocol::Ip) {
                rules.extend(ids.iter().copied());
            }
        }

        rules
    }

    /// Get rules that couldn't be added to prefilter but should be checked
    /// based on protocol context or rule characteristics
    /// The prefilter-exempt candidate set for this packet's protocol and
    /// context kind, from the cache; computed at most once per key per rule
    /// load. See `non_prefilter_cache`.
    fn get_non_prefilter_rules(&self, protocol: Protocol, proto_ctx: &ProtocolContext) -> Arc<Vec<u32>> {
        let key = (protocol, CtxKind::of(proto_ctx));
        if let Some(cached) = self.non_prefilter_cache.read().get(&key) {
            return Arc::clone(cached);
        }
        let computed = Arc::new(self.compute_non_prefilter_rules(key.0, key.1));
        Arc::clone(
            self.non_prefilter_cache
                .write()
                .entry(key)
                .or_insert(computed),
        )
    }

    fn compute_non_prefilter_rules(&self, protocol: Protocol, kind: CtxKind) -> Vec<u32> {
        let mut rules = Vec::new();
        let min_length = self.config.prefilter_min_length;

        for rule in self.rules.values() {
            if !rule.enabled {
                continue;
            }

            // Skip if protocol doesn't match
            if rule.protocol != Protocol::Any && rule.protocol != protocol {
                continue;
            }

            // Check if rule uses sticky buffers that match the protocol context
            let uses_sticky_buffer = rule.options.iter().any(|opt| {
                matches!(opt,
                    RuleOption::HttpUri |
                    RuleOption::HttpMethod |
                    RuleOption::HttpHeader |
                    RuleOption::HttpHost |
                    RuleOption::HttpUserAgent |
                    RuleOption::DnsQuery |
                    RuleOption::TlsSni
                )
            });

            // Check if rule has only short patterns (below prefilter threshold)
            let has_only_short_patterns = if let Some(fp) = rule.fast_pattern() {
                fp.pattern.len() < min_length
            } else {
                // No fast pattern - check all content patterns
                let content_patterns: Vec<_> = rule.options.iter()
                    .filter_map(|o| match o {
                        RuleOption::Content(cm) => Some(&cm.pattern),
                        _ => None,
                    })
                    .collect();

                if content_patterns.is_empty() {
                    true // No content patterns at all
                } else {
                    content_patterns.iter().all(|p| p.len() < min_length)
                }
            };

            // Include rule if:
            // 1. Uses sticky buffers AND matching context is available
            // 2. Has only short patterns (couldn't be in prefilter)
            // 3. Has no content patterns (protocol-only rule)
            let context_matches = match kind {
                CtxKind::Http => uses_sticky_buffer && rule.options.iter().any(|opt| {
                    matches!(opt,
                        RuleOption::HttpUri |
                        RuleOption::HttpMethod |
                        RuleOption::HttpHeader |
                        RuleOption::HttpHost |
                        RuleOption::HttpUserAgent
                    )
                }),
                CtxKind::Dns => uses_sticky_buffer && rule.options.iter().any(|opt| {
                    matches!(opt, RuleOption::DnsQuery)
                }),
                CtxKind::Tls => uses_sticky_buffer && rule.options.iter().any(|opt| {
                    matches!(opt, RuleOption::TlsSni)
                }),
                CtxKind::Other => false,
            };

            if context_matches || has_only_short_patterns {
                rules.push(rule.id);
            }
        }

        rules
    }

    fn ip_matches(&self, spec: &IpSpec, ip: Option<IpAddr>) -> bool {
        match spec {
            IpSpec::Any => true,
            IpSpec::Var(name) => {
                // Resolve variable and check
                if let Some(value) = self.variables.get(name) {
                    if value == "any" {
                        return true;
                    }
                    // TODO: Parse variable value and check
                }
                true // Default to match for unresolved vars
            }
            IpSpec::Single(spec_ip) => ip.map(|i| i == *spec_ip).unwrap_or(false),
            IpSpec::Cidr(net_ip, prefix) => {
                if let Some(check_ip) = ip {
                    match (net_ip, check_ip) {
                        (IpAddr::V4(net), IpAddr::V4(check)) => {
                            let mask = if *prefix >= 32 {
                                u32::MAX
                            } else {
                                u32::MAX << (32 - prefix)
                            };
                            (u32::from(*net) & mask) == (u32::from(check) & mask)
                        }
                        (IpAddr::V6(net), IpAddr::V6(check)) => {
                            let net_bits: u128 = (*net).into();
                            let check_bits: u128 = check.into();
                            let mask = if *prefix >= 128 {
                                u128::MAX
                            } else {
                                u128::MAX << (128 - prefix)
                            };
                            (net_bits & mask) == (check_bits & mask)
                        }
                        _ => false,
                    }
                } else {
                    false
                }
            }
            IpSpec::Range(start, end) => {
                ip.map(|i| i >= *start && i <= *end).unwrap_or(false)
            }
            IpSpec::List(specs) => specs.iter().any(|s| self.ip_matches(s, ip)),
            IpSpec::Negated(inner) => !self.ip_matches(inner, ip),
        }
    }

    fn port_matches(&self, spec: &PortSpec, port: Option<u16>) -> bool {
        match spec {
            PortSpec::Any => true,
            PortSpec::Var(name) => {
                // Resolve variable
                if let Some(value) = self.variables.get(name) {
                    if value == "any" {
                        return true;
                    }
                    // Parse port list from variable
                    if let Some(p) = port {
                        return value.split(',')
                            .any(|v| v.trim().parse::<u16>().map(|vp| vp == p).unwrap_or(false));
                    }
                }
                true
            }
            PortSpec::Single(spec_port) => port.map(|p| p == *spec_port).unwrap_or(false),
            PortSpec::Range(start, end) => {
                port.map(|p| p >= *start && p <= *end).unwrap_or(false)
            }
            PortSpec::List(specs) => specs.iter().any(|s| self.port_matches(s, port)),
            PortSpec::Negated(inner) => !self.port_matches(inner, port),
        }
    }

    /// Match content pattern (optimized - minimal allocations)
    #[inline]
    fn match_content(&self, cm: &ContentMatch, buffer: &[u8], start: usize) -> Option<usize> {
        // Calculate search range
        let search_start = if let Some(offset) = cm.offset {
            offset as usize
        } else if let Some(distance) = cm.distance {
            if distance >= 0 {
                start + distance as usize
            } else {
                start.saturating_sub((-distance) as usize)
            }
        } else {
            start
        };

        let search_end = if let Some(depth) = cm.depth {
            (search_start + depth as usize).min(buffer.len())
        } else if let Some(within) = cm.within {
            (start + within as usize).min(buffer.len())
        } else {
            buffer.len()
        };

        if search_start >= buffer.len() || search_end <= search_start {
            return None;
        }

        let search_range = buffer.get(search_start..search_end)?;
        let pattern = &cm.pattern;

        // Check if pattern can fit in search range
        if pattern.len() > search_range.len() {
            return None;
        }

        // Use optimized search based on case sensitivity
        if cm.nocase {
            // Case-insensitive search without allocation
            self.find_nocase(search_range, pattern).map(|i| search_start + i)
        } else {
            // Case-sensitive search using optimized byte search
            self.find_bytes(search_range, pattern).map(|i| search_start + i)
        }
    }

    /// Fast case-sensitive byte pattern search
    #[inline]
    fn find_bytes(&self, haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() {
            return Some(0);
        }
        if needle.len() > haystack.len() {
            return None;
        }

        // Use first byte to quickly scan
        let first = *needle.first()?;
        let last_start = haystack.len().checked_sub(needle.len())?;
        let mut pos = 0;

        while pos <= last_start {
            // Find first byte
            let tail = haystack.get(pos..).unwrap_or(&[]);
            if let Some(offset) = tail.iter().position(|&b| b == first) {
                let start = pos + offset;
                if let Some(window) = haystack.get(start..start + needle.len()) {
                    if window == needle {
                        return Some(start);
                    }
                }
                pos = start + 1;
            } else {
                break;
            }
        }
        None
    }

    /// Fast case-insensitive search without allocation
    #[inline]
    fn find_nocase(&self, haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() {
            return Some(0);
        }
        if needle.len() > haystack.len() {
            return None;
        }

        let first = *needle.first()?;
        let first_lower = first.to_ascii_lowercase();
        let first_upper = first.to_ascii_uppercase();
        let last_start = haystack.len().checked_sub(needle.len())?;
        let mut pos = 0;

        while pos <= last_start {
            // Find first byte (case-insensitive)
            let found = haystack.get(pos..).unwrap_or(&[]).iter().position(|&b| {
                b == first_lower || b == first_upper
            });

            if let Some(offset) = found {
                let start = pos + offset;
                if let Some(window) = haystack.get(start..start + needle.len()) {
                    // Check full pattern
                    let matches = window
                        .iter()
                        .zip(needle.iter())
                        .all(|(&h, &n)| h.to_ascii_lowercase() == n.to_ascii_lowercase());

                    if matches {
                        return Some(start);
                    }
                }
                pos = start + 1;
            } else {
                break;
            }
        }
        None
    }

    // =========================================================================
    // Direct helper methods using &Packet + &ProtocolContext + &FlowState
    // These replace PacketContext-based methods for the new API
    // TODO: Future optimization - analyze which fields are actually used per rule
    // and skip unused checks
    // =========================================================================

    /// Check protocol match (direct version)
    #[inline]
    fn check_protocol_direct(&self, rule: &Rule, protocol: Protocol) -> bool {
        if rule.protocol == Protocol::Any || rule.protocol == protocol {
            return true;
        }
        // App-layer rules (http, tls, ...) run over a transport; a packet only
        // carries its IP protocol here, so let an app-layer rule apply to its
        // transport — the port / flow / buffer-scoped content checks confirm the
        // application. Without this, every `alert http` rule (most of ET) would be
        // rejected against a TCP packet.
        match rule.protocol {
            Protocol::Http | Protocol::Tls | Protocol::Ssh | Protocol::Ftp | Protocol::Smtp => {
                protocol == Protocol::Tcp
            }
            Protocol::Dns => protocol == Protocol::Tcp || protocol == Protocol::Udp,
            _ => false,
        }
    }

    /// Check TCP flags match (direct version)
    ///
    /// Implements Suricata-style flags matching:
    /// - `flags:S` - SYN flag must be set
    /// - `flags:SA` - SYN and ACK must be set
    /// - `flags:S,12` - Only check SYN and ACK bits (mask), SYN must be set
    /// - `flags:0` - No flags set (NULL scan)
    /// - `flags:+S` - At least SYN must be set (match_all mode)
    /// - `flags:*SA` - At least one of SYN or ACK must be set (match_any mode)
    #[inline]
    fn check_tcp_flags_direct(
        &self,
        rule: &Rule,
        packet_flags: Option<crate::core::TcpFlags>,
    ) -> bool {
        // Find Flags option in rule
        for opt in &rule.options {
            if let RuleOption::Flags(rule_flags) = opt {
                // If packet is not TCP, flags check fails
                let pkt_flags = match packet_flags {
                    Some(f) => f,
                    None => return false,
                };

                // Check each specified flag
                // For each flag in the rule spec, if Some(true) it must be set,
                // if Some(false) it must NOT be set, if None it's not checked

                if rule_flags.match_any {
                    // At least one specified flag must match
                    let mut any_match = false;
                    if rule_flags.syn == Some(true) && pkt_flags.syn { any_match = true; }
                    if rule_flags.ack == Some(true) && pkt_flags.ack { any_match = true; }
                    if rule_flags.fin == Some(true) && pkt_flags.fin { any_match = true; }
                    if rule_flags.rst == Some(true) && pkt_flags.rst { any_match = true; }
                    if rule_flags.psh == Some(true) && pkt_flags.psh { any_match = true; }
                    if rule_flags.urg == Some(true) && pkt_flags.urg { any_match = true; }
                    if rule_flags.ece == Some(true) && pkt_flags.ece { any_match = true; }
                    if rule_flags.cwr == Some(true) && pkt_flags.cwr { any_match = true; }
                    if !any_match {
                        return false;
                    }
                } else {
                    // Default: all specified flags must match exactly
                    // SYN
                    if let Some(expected) = rule_flags.syn {
                        if pkt_flags.syn != expected {
                            return false;
                        }
                    }
                    // ACK
                    if let Some(expected) = rule_flags.ack {
                        if pkt_flags.ack != expected {
                            return false;
                        }
                    }
                    // FIN
                    if let Some(expected) = rule_flags.fin {
                        if pkt_flags.fin != expected {
                            return false;
                        }
                    }
                    // RST
                    if let Some(expected) = rule_flags.rst {
                        if pkt_flags.rst != expected {
                            return false;
                        }
                    }
                    // PSH
                    if let Some(expected) = rule_flags.psh {
                        if pkt_flags.psh != expected {
                            return false;
                        }
                    }
                    // URG
                    if let Some(expected) = rule_flags.urg {
                        if pkt_flags.urg != expected {
                            return false;
                        }
                    }
                    // ECE
                    if let Some(expected) = rule_flags.ece {
                        if pkt_flags.ece != expected {
                            return false;
                        }
                    }
                    // CWR
                    if let Some(expected) = rule_flags.cwr {
                        if pkt_flags.cwr != expected {
                            return false;
                        }
                    }
                }
            }
        }

        // No flags option or all flags matched
        true
    }

    /// Check IP/port addresses (direct version)
    #[inline]
    fn check_addresses_direct(
        &self,
        rule: &Rule,
        src_ip: Option<IpAddr>,
        dst_ip: Option<IpAddr>,
        src_port: Option<u16>,
        dst_port: Option<u16>,
    ) -> bool {
        // The arrow in a rule header is about the PACKET, not the flow: `->`
        // means the rule's left side is the packet's source and its right side
        // the packet's destination. Flow direction (client to server or back)
        // is a separate test, done by `flow:to_server` / `flow:to_client` in
        // `check_flow_direct`.
        //
        // This used to add `to_server` for `->`, which made every
        // `-> ... flow:to_client` rule (the usual shape of a rule on a server
        // response) impossible to match, and dropped plain `->` rules on any
        // packet the flow state called "to client".
        let forward = || {
            self.ip_matches(&rule.src_ip, src_ip)
                && self.ip_matches(&rule.dst_ip, dst_ip)
                && self.port_matches(&rule.src_port, src_port)
                && self.port_matches(&rule.dst_port, dst_port)
        };
        // Rule sides swapped against the packet.
        let reverse = || {
            self.ip_matches(&rule.src_ip, dst_ip)
                && self.ip_matches(&rule.dst_ip, src_ip)
                && self.port_matches(&rule.src_port, dst_port)
                && self.port_matches(&rule.dst_port, src_port)
        };

        match rule.direction {
            Direction::ToServer => forward(),         // ->
            Direction::ToClient => reverse(),         // <-
            Direction::Both => forward() || reverse(), // <>
        }
    }

    /// Check flow flags (direct version)
    #[inline]
    fn check_flow_direct(&self, rule: &Rule, flow_state: &FlowState) -> bool {
        if let Some(flags) = rule.flow_flags() {
            if flags.established && !flow_state.established {
                return false;
            }
            if flags.not_established && flow_state.established {
                return false;
            }
            // `from_client` is a synonym for `to_server`, and `from_server` for
            // `to_client`. The parser stores them in separate fields; they
            // were parsed but never tested, so rules written with the `from_`
            // spelling matched in both directions.
            if (flags.to_server || flags.from_client) && !flow_state.to_server {
                return false;
            }
            if (flags.to_client || flags.from_server) && flow_state.to_server {
                return false;
            }
        }
        true
    }

    /// Check flowbits prerequisites (direct version)
    #[inline]
    fn check_flowbits_prereqs_direct(&self, rule: &Rule, packet: &Packet, _flow_state: &FlowState) -> bool {
        let state = self.flowbits_state.read();

        for opt in &rule.options {
            if let RuleOption::Flowbits(op) = opt {
                match op {
                    FlowbitsOp::IsSet(name) => {
                        if !state.is_set_for_packet(packet, name) {
                            return false;
                        }
                    }
                    FlowbitsOp::IsNotSet(name) => {
                        if state.is_set_for_packet(packet, name) {
                            return false;
                        }
                    }
                    _ => {}
                }
            }
        }

        true
    }

    /// Match content patterns (direct version)
    #[inline]
    fn match_contents_direct(
        &self,
        rule: &Rule,
        payload: &[u8],
        proto_ctx: &ProtocolContext,
    ) -> Option<Vec<(usize, usize)>> {
        let mut matches = Vec::new();
        let mut last_match_end = 0;

        for opt in &rule.options {
            if let RuleOption::Content(cm) = opt {
                // Select buffer based on sticky buffers
                let buffer = self.select_buffer_direct(rule, payload, proto_ctx, opt);

                if let Some(pos) = self.match_content(cm, buffer, last_match_end) {
                    if cm.negated {
                        return None; // Negated content matched - rule fails
                    }
                    matches.push((pos, pos + cm.pattern.len()));
                    last_match_end = pos + cm.pattern.len();
                } else if !cm.negated {
                    return None; // Required content not found
                }
            }
        }

        Some(matches)
    }

    /// Evaluate the payload byte/size options: dsize, byte_test, byte_jump,
    /// isdataat. These parsed into the AST but were never evaluated, so a rule
    /// whose real constraint lives in them degraded to always-true once its
    /// other gates passed — ET SCADA sid 2008542 (dsize:4 + byte_test:4,>,399,0,
    /// no content) matched arbitrary established TCP traffic. Options are walked
    /// in rule order with a cursor, as Suricata does: each content match
    /// advances the cursor (positions precomputed by match_contents_direct),
    /// relative ops anchor on it, byte_jump moves it. Any out-of-bounds read or
    /// unparseable string number makes the rule NOT match — a parsed-but-
    /// unevaluatable constraint must never alert.
    fn check_byte_ops_direct(
        &self,
        rule: &Rule,
        payload: &[u8],
        content_matches: &[(usize, usize)],
    ) -> bool {
        // Cheap bail-out: most rules have none of these options.
        if !rule.options.iter().any(|o| {
            matches!(
                o,
                RuleOption::Dsize(_)
                    | RuleOption::ByteTest(_)
                    | RuleOption::ByteJump { .. }
                    | RuleOption::IsDataAt { .. }
            )
        }) {
            return true;
        }

        let mut anchor: usize = 0;
        let mut contents = content_matches.iter();
        for opt in &rule.options {
            match opt {
                RuleOption::Content(cm) => {
                    // Positions were recorded for non-negated contents only.
                    if !cm.negated {
                        if let Some((_, end)) = contents.next() {
                            anchor = *end;
                        }
                    }
                }
                RuleOption::Dsize(sm) => {
                    let len = payload.len() as u32;
                    let ok = match sm.operator {
                        CompareOp::Equal => len == sm.value,
                        CompareOp::NotEqual => len != sm.value,
                        CompareOp::LessThan => len < sm.value,
                        CompareOp::GreaterThan => len > sm.value,
                        CompareOp::LessOrEqual => len <= sm.value,
                        CompareOp::GreaterOrEqual => len >= sm.value,
                        // dsize:a<>b is exclusive on both ends
                        CompareOp::Range => {
                            sm.value2.map_or(false, |hi| len > sm.value && len < hi)
                        }
                    };
                    if !ok {
                        return false;
                    }
                }
                RuleOption::IsDataAt {
                    position,
                    relative,
                    negated,
                } => {
                    let base = if *relative { anchor } else { 0 };
                    let has_data = base
                        .checked_add(*position as usize)
                        .map_or(false, |p| p < payload.len());
                    if has_data == *negated {
                        return false;
                    }
                }
                RuleOption::ByteTest(bt) => {
                    let value = match Self::read_byte_value(
                        payload,
                        anchor,
                        bt.offset,
                        bt.relative,
                        bt.num_bytes,
                        bt.endian,
                        bt.string,
                        bt.base,
                    ) {
                        Some((v, _)) => v,
                        None => return false,
                    };
                    let ok = match bt.operator {
                        ByteTestOp::Equal => value == bt.value,
                        ByteTestOp::NotEqual => value != bt.value,
                        ByteTestOp::LessThan => value < bt.value,
                        ByteTestOp::GreaterThan => value > bt.value,
                        ByteTestOp::LessOrEqual => value <= bt.value,
                        ByteTestOp::GreaterOrEqual => value >= bt.value,
                        ByteTestOp::BitwiseAnd => (value & bt.value) != 0,
                        ByteTestOp::BitwiseOr => (value | bt.value) != 0,
                    };
                    if !ok {
                        return false;
                    }
                }
                RuleOption::ByteJump {
                    num_bytes,
                    offset,
                    relative,
                    multiplier,
                    post_offset,
                    endian,
                    string,
                    base,
                    from_beginning,
                    from_end: _,
                    align,
                } => {
                    let (value, read_end) = match Self::read_byte_value(
                        payload,
                        anchor,
                        *offset,
                        *relative,
                        *num_bytes,
                        *endian,
                        *string,
                        *base,
                    ) {
                        Some(r) => r,
                        None => return false,
                    };
                    let mut jump = (value as i64) * i64::from(multiplier.unwrap_or(1));
                    if *align {
                        jump = (jump + 3) & !3;
                    }
                    let from = if *from_beginning { 0 } else { read_end as i64 };
                    let target = from + jump + i64::from(post_offset.unwrap_or(0));
                    if target < 0 || target as usize > payload.len() {
                        return false;
                    }
                    anchor = target as usize;
                }
                _ => {}
            }
        }
        true
    }

    /// Read a byte_test/byte_jump operand from the payload. Returns the value
    /// and the position just past the bytes read, or None when the read falls
    /// outside the payload or a string-mode number does not parse.
    #[allow(clippy::too_many_arguments)]
    fn read_byte_value(
        payload: &[u8],
        anchor: usize,
        offset: i32,
        relative: bool,
        num_bytes: u8,
        endian: Endian,
        string: bool,
        base: Base,
    ) -> Option<(u64, usize)> {
        let base_pos = if relative { anchor as i64 } else { 0 };
        let start = base_pos + i64::from(offset);
        if start < 0 {
            return None;
        }
        let start = start as usize;
        let n = num_bytes as usize;
        if n == 0 || n > 10 || start.checked_add(n)? > payload.len() {
            return None;
        }
        let bytes = payload.get(start..start + n)?;
        let value = if string {
            let s = std::str::from_utf8(bytes).ok()?.trim();
            let radix = match base {
                Base::Dec => 10,
                Base::Hex => 16,
                Base::Oct => 8,
            };
            u64::from_str_radix(s.trim_start_matches("0x").trim_start_matches("0X"), radix).ok()?
        } else {
            if n > 8 {
                return None;
            }
            let mut v: u64 = 0;
            match endian {
                Endian::Big => {
                    for b in bytes {
                        v = (v << 8) | u64::from(*b);
                    }
                }
                Endian::Little => {
                    for b in bytes.iter().rev() {
                        v = (v << 8) | u64::from(*b);
                    }
                }
            }
            v
        };
        Some((value, start + n))
    }

    /// Select buffer for content matching (direct version using ProtocolContext)
    #[inline]
    fn select_buffer_direct<'a>(
        &self,
        rule: &Rule,
        payload: &'a [u8],
        proto_ctx: &'a ProtocolContext,
        current_opt: &RuleOption,
    ) -> &'a [u8] {
        // Find the most recent sticky buffer before this option
        let mut use_buffer: Option<&'a [u8]> = None;
        for opt in &rule.options {
            if std::ptr::eq(opt, current_opt) {
                break;
            }

            use_buffer = match opt {
                RuleOption::HttpUri => proto_ctx.http_uri(),
                RuleOption::HttpMethod => proto_ctx.http_method(),
                RuleOption::HttpHeader => proto_ctx.http_headers(),
                RuleOption::HttpHost => proto_ctx.http_host(),
                RuleOption::HttpUserAgent => proto_ctx.http_user_agent(),
                RuleOption::DnsQuery => proto_ctx.dns_query(),
                RuleOption::TlsSni => proto_ctx.tls_sni(),
                _ => continue,
            };
        }

        use_buffer.unwrap_or(payload)
    }

    /// Match PCRE patterns (direct version)
    #[inline]
    fn match_pcre_direct(&self, rule: &Rule, payload: &[u8], _proto_ctx: &ProtocolContext) -> bool {
        for opt in &rule.options {
            if let RuleOption::Pcre(pcre) = opt {
                let buffer = payload;
                let key = PcreCache::make_key(&pcre.pattern, &pcre.flags);

                // Try read lock first (fast path for cached patterns)
                let matched = {
                    let cache = self.pcre_cache.read();
                    if let Some(re) = cache.get(&key) {
                        Some(re.is_match(buffer))
                    } else {
                        None
                    }
                };

                let matched = match matched {
                    Some(m) => m,
                    None => {
                        // Cache miss - need write lock to compile
                        let mut cache = self.pcre_cache.write();
                        // Double-check after acquiring write lock
                        if let Some(re) = cache.get(&key) {
                            re.is_match(buffer)
                        } else if let Some(re) = cache.compile_and_insert(&pcre.pattern, &pcre.flags) {
                            re.is_match(buffer)
                        } else {
                            continue; // Compilation failed, skip this pattern
                        }
                    }
                };

                if pcre.negated {
                    if matched {
                        return false;
                    }
                } else if !matched {
                    return false;
                }
            }
        }
        true
    }

    /// Check threshold (direct version)
    #[inline]
    fn check_threshold_direct(&self, rule: &Rule, src_ip: Option<IpAddr>) -> bool {
        for opt in &rule.options {
            match opt {
                RuleOption::Threshold(spec) | RuleOption::DetectionFilter(spec) => {
                    let mut state = self.threshold_state.write();
                    // For direct version, we use src_ip for both src and dst tracking
                    // This matches common use case; rules can use track:by_src
                    if !state.check_threshold(rule.sid, spec, src_ip, src_ip) {
                        return false;
                    }
                }
                _ => {}
            }
        }
        true
    }

    /// Update flowbits state (direct version)
    #[inline]
    fn update_flowbits_direct(&self, rule: &Rule, packet: &Packet, _flow_state: &FlowState) {
        let mut state = self.flowbits_state.write();

        for opt in &rule.options {
            if let RuleOption::Flowbits(op) = opt {
                match op {
                    FlowbitsOp::Set(name) => state.set_for_packet(packet, name),
                    FlowbitsOp::Unset(name) => state.unset_for_packet(packet, name),
                    FlowbitsOp::Toggle(name) => state.toggle_for_packet(packet, name),
                    _ => {}
                }
            }
        }
    }

    /// Cleanup expired state
    pub fn cleanup(&self, max_age: Duration) {
        self.threshold_state.write().cleanup_expired(max_age);
    }

    /// Load rules from persistent storage
    pub fn load_from_storage(&mut self) -> std::io::Result<usize> {
        use super::storage::SignatureStorage;

        let mut storage = SignatureStorage::with_path(&self.config.storage_dir);

        // Initialize storage directory if needed
        storage.init()?;

        // Load all enabled signature sets
        let sets = storage.load_all_enabled()?;
        let mut total_loaded = 0;

        for set in sets {
            for rule in set.rules {
                self.add_rule(rule);
                total_loaded += 1;
            }
        }

        if total_loaded > 0 {
            self.rebuild_prefilter();
        }

        Ok(total_loaded)
    }

    /// Save current rules to persistent storage
    pub fn save_to_storage(&self, name: &str) -> std::io::Result<std::path::PathBuf> {
        use super::storage::{SignatureSet, SignatureStorage};

        let mut storage = SignatureStorage::with_path(&self.config.storage_dir);
        storage.init()?;

        let mut set = SignatureSet::new(name, "custom");
        for rule in self.rules.values() {
            set.add_rule(rule.clone());
        }

        storage.save_set(&set)
    }

    /// Get all current rules for export
    pub fn get_all_rules(&self) -> Vec<&Rule> {
        self.rules.values().collect()
    }

    /// Get the storage directory path
    pub fn storage_dir(&self) -> &std::path::Path {
        &self.config.storage_dir
    }

    /// Check if storage loading is enabled
    pub fn storage_enabled(&self) -> bool {
        self.config.load_from_storage
    }

    /// Convert MatchResult to DetectionEvent
    fn match_to_event(&self, m: &MatchResult, packet: &Packet) -> DetectionEvent {
        let severity = match m.priority {
            1 => Severity::Critical,
            2 => Severity::High,
            3 => Severity::Medium,
            _ => Severity::Low,
        };

        let detection_type = match m.classtype.as_deref() {
            Some("attempted-admin") | Some("attempted-user") | Some("successful-admin") => {
                DetectionType::Intrusion
            }
            Some("trojan-activity") | Some("attempted-recon") => DetectionType::Malware,
            Some("policy-violation") | Some("not-suspicious") => DetectionType::PolicyViolation,
            Some("web-application-attack") => DetectionType::WebAttack,
            Some("attempted-dos") => DetectionType::DoS,
            _ => DetectionType::Signature,
        };

        DetectionEvent::new(
            detection_type,
            severity,
            packet.src_ip(),
            packet.dst_ip(),
            format!("SID:{} {}", m.sid, m.msg),
        )
        .with_detector("signatures")
        .with_ports(packet.src_port(), packet.dst_port())
    }
}

impl StageProcessor<PipelineConfig, PipelineStage> for SignatureEngine {
    async fn process(&mut self, mut analysis: PacketAnalysis, _config: &PipelineConfig) -> PacketAnalysis {
        // Build flow state from analysis
        let flow_state = if let Some(ref flow) = analysis.flow {
            FlowState {
                established: flow.is_established(),
                to_server: analysis.packet.direction == crate::core::Direction::ToServer,
            }
        } else {
            FlowState::default()
        };

        // Build protocol context (for now, use None - ProtocolDetector would populate this)
        let proto_ctx = ProtocolContext::None;

        // Get reassembled stream data if available
        let (fwd_stream, bwd_stream) = if let Some(ref flow) = analysis.flow {
            (flow.fwd_stream(), flow.bwd_stream())
        } else {
            (None, None)
        };

        // Match packet against signatures
        let matches = self.match_packet_with_stream(
            &analysis.packet,
            &proto_ctx,
            &flow_state,
            fwd_stream,
            bwd_stream,
        );

        // Convert matches to events
        for m in &matches {
            let event = self.match_to_event(m, &analysis.packet);
            analysis.add_event(event);
        }

        analysis
    }

    async fn stage(&self) -> PipelineStage {
        PipelineStage::SignatureMatching
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Packet, IpProtocol, TcpFlags, Layer3, Layer4, Ipv4Info, TcpInfo, UdpInfo};
    use std::net::{IpAddr, Ipv4Addr};

    // =========================================================================
    // Helper functions for creating synthetic packets
    // =========================================================================

    /// Create a TCP packet with payload
    fn make_tcp_packet(
        src_ip: &str,
        dst_ip: &str,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Packet {
        let layer3 = Layer3::Ipv4(Ipv4Info {
            src_addr: src_ip.parse().unwrap(),
            dst_addr: dst_ip.parse().unwrap(),
            protocol: 6, // TCP
            ttl: 64,
            ..Default::default()
        });

        let layer4 = Layer4::Tcp(TcpInfo {
            src_port,
            dst_port,
            seq: 1000,
            ack: 0,
            flags: TcpFlags { syn: false, ack: true, ..Default::default() },
            window: 65535,
            payload: payload.to_vec(),
            ..Default::default()
        });

        Packet::from_layers(1, layer3, layer4, "lo".to_string())
    }

    /// Micro-profile of `match_packet` against a real ruleset. Ignored in CI
    /// (needs a rules directory); run by hand to measure matcher changes:
    ///
    /// ```sh
    /// CRMONBAN_RULES_DIR=/path/to/et/rules \
    ///   cargo test --release --lib profile_match_packet_with_ruleset -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore]
    fn profile_match_packet_with_ruleset() {
        let dir = match std::env::var("CRMONBAN_RULES_DIR") {
            Ok(d) => d,
            Err(_) => {
                eprintln!("set CRMONBAN_RULES_DIR to a Suricata rules directory");
                return;
            }
        };
        let engine = SignatureEngine::load_from_dir(std::path::Path::new(&dir))
            .expect("rules load");
        println!("rules loaded: {}", engine.rules.len());

        let http = make_tcp_packet(
            "198.18.66.10",
            "198.18.77.10",
            40000,
            80,
            b"GET /index.html?q=search+term HTTP/1.1\r\nHost: lab\r\nUser-Agent: curl/8.0\r\n\r\n",
        );
        let syn = make_tcp_packet("198.18.66.10", "198.18.77.10", 40001, 23, b"");
        let flow = FlowState { established: true, to_server: true };
        let http_ctx = ProtocolContext::Http(HttpContext {
            uri: Some(b"/index.html?q=search+term".to_vec()),
            method: Some(b"GET".to_vec()),
            headers: Some(b"Host: lab\r\nUser-Agent: curl/8.0".to_vec()),
            host: Some(b"lab".to_vec()),
            user_agent: Some(b"curl/8.0".to_vec()),
        });

        let non_pf = engine.get_non_prefilter_rules(Protocol::Tcp, &http_ctx);
        println!("non-prefilter candidates (tcp+http ctx): {}", non_pf.len());

        for (name, pkt, ctx) in [
            ("http+ctx", &http, &http_ctx),
            ("bare syn", &syn, &ProtocolContext::None),
        ] {
            // Warm the caches, then measure.
            for _ in 0..50 {
                let _ = engine.match_packet(pkt, ctx, &flow);
            }
            let n = 2000u32;
            let start = Instant::now();
            let mut matches = 0usize;
            for _ in 0..n {
                matches += engine.match_packet(pkt, ctx, &flow).len();
            }
            let per = start.elapsed().as_nanos() as f64 / f64::from(n) / 1000.0;
            println!("{name}: {per:.1} us/packet ({matches} matches over {n} calls)");
        }
    }

    /// Create a UDP packet with payload
    fn make_udp_packet(
        src_ip: &str,
        dst_ip: &str,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Packet {
        let layer3 = Layer3::Ipv4(Ipv4Info {
            src_addr: src_ip.parse().unwrap(),
            dst_addr: dst_ip.parse().unwrap(),
            protocol: 17, // UDP
            ttl: 64,
            ..Default::default()
        });

        let layer4 = Layer4::Udp(UdpInfo {
            src_port,
            dst_port,
            length: payload.len() as u16 + 8,
            payload: payload.to_vec(),
        });

        Packet::from_layers(1, layer3, layer4, "lo".to_string())
    }

    /// Create a simple rule for testing
    fn make_rule(
        sid: u32,
        protocol: Protocol,
        content: Option<&[u8]>,
        msg: &str,
    ) -> Rule {
        let mut rule = Rule {
            id: sid,
            sid,
            msg: msg.to_string(),
            protocol,
            action: Action::Alert,
            enabled: true,
            src_ip: IpSpec::Any,
            src_port: PortSpec::Any,
            dst_ip: IpSpec::Any,
            dst_port: PortSpec::Any,
            direction: Direction::Both,
            ..Default::default()
        };

        if let Some(pat) = content {
            rule.options.push(RuleOption::Content(ContentMatch {
                pattern: pat.to_vec(),
                ..Default::default()
            }));
        }

        rule
    }

    // =========================================================================
    // Original tests (preserved)
    // =========================================================================

    #[test]
    fn test_content_match() {
        let engine = SignatureEngine::new(SignatureConfig::default());
        let cm = ContentMatch {
            pattern: b"test".to_vec(),
            ..Default::default()
        };

        assert_eq!(engine.match_content(&cm, b"this is a test", 0), Some(10));
        assert_eq!(engine.match_content(&cm, b"no match here", 0), None);
    }

    #[test]
    fn test_content_match_nocase() {
        let engine = SignatureEngine::new(SignatureConfig::default());
        let cm = ContentMatch {
            pattern: b"TEST".to_vec(),
            nocase: true,
            ..Default::default()
        };

        assert!(engine.match_content(&cm, b"this is a test", 0).is_some());
    }

    #[test]
    fn test_content_match_offset() {
        let engine = SignatureEngine::new(SignatureConfig::default());
        let cm = ContentMatch {
            pattern: b"test".to_vec(),
            offset: Some(10),
            ..Default::default()
        };

        // "this is a test" - "test" starts at position 10
        assert!(engine.match_content(&cm, b"this is a test", 0).is_some());
        // "test at start" is only 13 chars, "test" at offset 10 would need 14 chars minimum
        assert!(engine.match_content(&cm, b"test at start", 0).is_none());
        // Buffer too short for offset
        assert!(engine.match_content(&cm, b"short", 0).is_none());
    }

    #[test]
    fn test_ip_match_cidr() {
        let engine = SignatureEngine::new(SignatureConfig::default());
        let spec = IpSpec::Cidr("192.168.1.0".parse().unwrap(), 24);

        assert!(engine.ip_matches(&spec, Some("192.168.1.100".parse().unwrap())));
        assert!(!engine.ip_matches(&spec, Some("192.168.2.1".parse().unwrap())));
    }

    #[test]
    fn test_port_match_range() {
        let engine = SignatureEngine::new(SignatureConfig::default());
        let spec = PortSpec::Range(80, 443);

        assert!(engine.port_matches(&spec, Some(80)));
        assert!(engine.port_matches(&spec, Some(443)));
        assert!(engine.port_matches(&spec, Some(100)));
        assert!(!engine.port_matches(&spec, Some(8080)));
    }

    // =========================================================================
    // New API tests: match_packet with synthetic sessions
    // =========================================================================

    #[test]
    fn test_match_packet_simple_content() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());
        let rule = make_rule(1001, Protocol::Tcp, Some(b"malware"), "Test malware detection");
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"GET /malware.exe HTTP/1.1");
        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState { established: true, to_server: true };

        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].sid, 1001);
    }

    #[test]
    fn test_match_packet_no_match() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());
        let rule = make_rule(1002, Protocol::Tcp, Some(b"malware"), "Test no match");
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"GET /index.html HTTP/1.1");
        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState { established: true, to_server: true };

        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert!(matches.is_empty());
    }

    #[test]
    fn test_match_packet_protocol_filter() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());
        // UDP-only rule
        let rule = make_rule(1003, Protocol::Udp, Some(b"test"), "UDP only rule");
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        // TCP packet should NOT match UDP rule
        let tcp_pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"test data");
        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        let matches = engine.match_packet(&tcp_pkt, &proto_ctx, &flow_state);
        assert!(matches.is_empty(), "TCP packet should not match UDP rule");

        // UDP packet SHOULD match
        let udp_pkt = make_udp_packet("10.0.0.1", "192.168.1.1", 12345, 53, b"test data");
        let matches = engine.match_packet(&udp_pkt, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);
    }

    #[test]
    fn test_match_packet_multiple_rules() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        // Add multiple rules that should match
        let rule1 = make_rule(2001, Protocol::Tcp, Some(b"GET"), "HTTP GET");
        let rule2 = make_rule(2002, Protocol::Tcp, Some(b"HTTP"), "HTTP Protocol");
        engine.add_rule(rule1);
        engine.add_rule(rule2);
        engine.rebuild_prefilter();

        let pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"GET /index.html HTTP/1.1");
        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState { established: true, to_server: true };

        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 2);
    }

    #[test]
    fn test_match_packet_http_context() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        // Rule that matches on HTTP URI
        let mut rule = Rule {
            id: 3001,
            sid: 3001,
            msg: "SQL injection attempt".to_string(),
            protocol: Protocol::Tcp,
            action: Action::Alert,
            enabled: true,
            src_ip: IpSpec::Any,
            src_port: PortSpec::Any,
            dst_ip: IpSpec::Any,
            dst_port: PortSpec::Any,
            direction: Direction::Both,
            ..Default::default()
        };
        rule.options.push(RuleOption::HttpUri);
        rule.options.push(RuleOption::Content(ContentMatch {
            pattern: b"UNION SELECT".to_vec(),
            nocase: true,
            ..Default::default()
        }));
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"");
        let proto_ctx = ProtocolContext::Http(HttpContext {
            uri: Some(b"/search?q=UNION SELECT * FROM users".to_vec()),
            method: Some(b"GET".to_vec()),
            ..Default::default()
        });
        let flow_state = FlowState { established: true, to_server: true };

        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].msg, "SQL injection attempt");
    }

    #[test]
    fn test_match_packet_dns_context() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        let mut rule = Rule {
            id: 3002,
            sid: 3002,
            msg: "Suspicious DNS query".to_string(),
            protocol: Protocol::Udp,
            action: Action::Alert,
            enabled: true,
            src_ip: IpSpec::Any,
            src_port: PortSpec::Any,
            dst_ip: IpSpec::Any,
            dst_port: PortSpec::Any,
            direction: Direction::Both,
            ..Default::default()
        };
        rule.options.push(RuleOption::DnsQuery);
        rule.options.push(RuleOption::Content(ContentMatch {
            pattern: b"malicious.com".to_vec(),
            nocase: true,
            ..Default::default()
        }));
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let pkt = make_udp_packet("10.0.0.1", "8.8.8.8", 12345, 53, b"");
        let proto_ctx = ProtocolContext::Dns(DnsContext {
            query: Some(b"evil.malicious.com".to_vec()),
        });
        let flow_state = FlowState::default();

        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);
    }

    #[test]
    fn test_match_packet_tls_context() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        let mut rule = Rule {
            id: 3003,
            sid: 3003,
            msg: "Suspicious TLS SNI".to_string(),
            protocol: Protocol::Tcp,
            action: Action::Alert,
            enabled: true,
            src_ip: IpSpec::Any,
            src_port: PortSpec::Any,
            dst_ip: IpSpec::Any,
            dst_port: PortSpec::Any,
            direction: Direction::Both,
            ..Default::default()
        };
        rule.options.push(RuleOption::TlsSni);
        rule.options.push(RuleOption::Content(ContentMatch {
            pattern: b"bad-site.com".to_vec(),
            nocase: true,
            ..Default::default()
        }));
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 443, b"");
        let proto_ctx = ProtocolContext::Tls(TlsContext {
            sni: Some(b"www.bad-site.com".to_vec()),
            ja3_hash: None,
        });
        let flow_state = FlowState { established: true, to_server: true };

        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);
    }

    #[test]
    fn test_match_packet_flow_state_established() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        // Rule requires established connection
        let mut rule = make_rule(4001, Protocol::Tcp, Some(b"test"), "Established only");
        rule.options.push(RuleOption::Flow(FlowFlags {
            established: true,
            ..Default::default()
        }));
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"test data");
        let proto_ctx = ProtocolContext::None;

        // Not established - should NOT match
        let flow_state = FlowState { established: false, to_server: true };
        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert!(matches.is_empty(), "Should not match when not established");

        // Established - SHOULD match
        let flow_state = FlowState { established: true, to_server: true };
        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);
    }

    #[test]
    fn test_match_packet_flow_direction_to_server() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        let mut rule = make_rule(4002, Protocol::Tcp, Some(b"test"), "To server only");
        rule.options.push(RuleOption::Flow(FlowFlags {
            to_server: true,
            ..Default::default()
        }));
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"test data");
        let proto_ctx = ProtocolContext::None;

        // To client - should NOT match
        let flow_state = FlowState { established: true, to_server: false };
        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert!(matches.is_empty());

        // To server - SHOULD match
        let flow_state = FlowState { established: true, to_server: true };
        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);
    }

    /// Parse rules from text, as they are written in rule files (which all use
    /// `->`; `make_rule` above builds `<>` rules).
    fn engine_from_text(rules: &[&str]) -> SignatureEngine {
        let mut engine = SignatureEngine::new(SignatureConfig::default());
        for r in rules {
            engine.add_rule(crate::signatures::parser::parse_rule(r).expect("rule parses"));
        }
        engine.rebuild_prefilter();
        engine
    }

    fn sids(matches: &[MatchResult]) -> Vec<u32> {
        let mut v: Vec<u32> = matches.iter().map(|m| m.sid).collect();
        v.sort_unstable();
        v
    }

    /// `->` with `flow:to_client` is the usual shape of a rule on a server
    /// response. It must match a server packet. It used to be impossible to
    /// match: `->` demanded to_server while the flow option demanded the
    /// opposite.
    #[test]
    fn arrow_rule_with_flow_to_client_matches_server_packet() {
        let engine = engine_from_text(&[
            r#"alert tcp any 80 -> any any (msg:"resp"; flow:established,to_client; content:"SRVTOKEN"; sid:7001; rev:1;)"#,
        ]);
        let ctx = ProtocolContext::None;

        // Server (port 80) to client.
        let pkt = make_tcp_packet("192.168.1.1", "10.0.0.1", 80, 40000, b"xx SRVTOKEN xx");
        let to_client = FlowState { established: true, to_server: false };
        assert_eq!(sids(&engine.match_packet(&pkt, &ctx, &to_client)), vec![7001]);

        // The flow option still gates: same packet labelled to_server.
        let to_server = FlowState { established: true, to_server: true };
        assert!(engine.match_packet(&pkt, &ctx, &to_server).is_empty());
    }

    /// `->` is one-way: the rule's left side must be the packet's source.
    #[test]
    fn arrow_rule_is_one_way_on_addresses_and_ports() {
        let engine = engine_from_text(&[
            r#"alert tcp any any -> any 80 (msg:"req"; content:"TOKEN"; sid:7002; rev:1;)"#,
        ]);
        let ctx = ProtocolContext::None;
        let state = FlowState { established: true, to_server: true };

        // Client to port 80: matches.
        let req = make_tcp_packet("10.0.0.1", "192.168.1.1", 40000, 80, b"TOKEN");
        assert_eq!(sids(&engine.match_packet(&req, &ctx, &state)), vec![7002]);

        // Reply from port 80: destination port is 40000, so no match.
        let resp = make_tcp_packet("192.168.1.1", "10.0.0.1", 80, 40000, b"TOKEN");
        assert!(engine.match_packet(&resp, &ctx, &state).is_empty());

        // A plain `->` rule does not depend on the flow direction label.
        let other = FlowState { established: true, to_server: false };
        assert_eq!(sids(&engine.match_packet(&req, &ctx, &other)), vec![7002]);
    }

    /// `flow:from_server` and `flow:from_client` gate direction like their
    /// `to_client` / `to_server` synonyms.
    #[test]
    fn flow_from_server_and_from_client_gate_direction() {
        let engine = engine_from_text(&[
            r#"alert tcp any any -> any any (msg:"fs"; flow:established,from_server; content:"TOKEN"; sid:7005; rev:1;)"#,
            r#"alert tcp any any -> any any (msg:"fc"; flow:established,from_client; content:"TOKEN"; sid:7006; rev:1;)"#,
        ]);
        let ctx = ProtocolContext::None;
        let pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 40000, 80, b"TOKEN");

        let to_server = FlowState { established: true, to_server: true };
        assert_eq!(sids(&engine.match_packet(&pkt, &ctx, &to_server)), vec![7006]);

        let to_client = FlowState { established: true, to_server: false };
        assert_eq!(sids(&engine.match_packet(&pkt, &ctx, &to_client)), vec![7005]);
    }

    /// `<>` matches either orientation, `<-` only the reversed one.
    #[test]
    fn bidirectional_and_reverse_arrows() {
        let engine = engine_from_text(&[
            r#"alert tcp any any <> any 80 (msg:"both"; content:"TOKEN"; sid:7003; rev:1;)"#,
            r#"alert tcp any any <- any 80 (msg:"rev"; content:"TOKEN"; sid:7004; rev:1;)"#,
        ]);
        let ctx = ProtocolContext::None;
        let state = FlowState { established: true, to_server: true };

        let req = make_tcp_packet("10.0.0.1", "192.168.1.1", 40000, 80, b"TOKEN");
        assert_eq!(sids(&engine.match_packet(&req, &ctx, &state)), vec![7003]);

        let resp = make_tcp_packet("192.168.1.1", "10.0.0.1", 80, 40000, b"TOKEN");
        assert_eq!(sids(&engine.match_packet(&resp, &ctx, &state)), vec![7003, 7004]);

        // Neither port is 80.
        let other = make_tcp_packet("10.0.0.1", "192.168.1.1", 40000, 8080, b"TOKEN");
        assert!(engine.match_packet(&other, &ctx, &state).is_empty());
    }

    #[test]
    fn test_match_packet_content_nocase() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        let mut rule = Rule {
            id: 5001,
            sid: 5001,
            msg: "Case insensitive match".to_string(),
            protocol: Protocol::Tcp,
            action: Action::Alert,
            enabled: true,
            src_ip: IpSpec::Any,
            src_port: PortSpec::Any,
            dst_ip: IpSpec::Any,
            dst_port: PortSpec::Any,
            direction: Direction::Both,
            ..Default::default()
        };
        rule.options.push(RuleOption::Content(ContentMatch {
            pattern: b"MALWARE".to_vec(),
            nocase: true,
            ..Default::default()
        }));
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"downloading malware.exe");
        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);
    }

    #[test]
    fn test_match_packet_content_depth() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        let mut rule = Rule {
            id: 5002,
            sid: 5002,
            msg: "Content with depth".to_string(),
            protocol: Protocol::Tcp,
            action: Action::Alert,
            enabled: true,
            src_ip: IpSpec::Any,
            src_port: PortSpec::Any,
            dst_ip: IpSpec::Any,
            dst_port: PortSpec::Any,
            direction: Direction::Both,
            ..Default::default()
        };
        rule.options.push(RuleOption::Content(ContentMatch {
            pattern: b"GET".to_vec(),
            depth: Some(10),
            ..Default::default()
        }));
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        // GET within first 10 bytes - should match
        let pkt1 = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"GET / HTTP/1.1");
        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();
        let matches = engine.match_packet(&pkt1, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);

        // GET beyond first 10 bytes - should NOT match
        let pkt2 = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"XXXXXXXXXX GET /");
        let matches = engine.match_packet(&pkt2, &proto_ctx, &flow_state);
        assert!(matches.is_empty());
    }

    #[test]
    fn test_match_packet_multiple_content_patterns() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        let mut rule = Rule {
            id: 5003,
            sid: 5003,
            msg: "Multiple content patterns".to_string(),
            protocol: Protocol::Tcp,
            action: Action::Alert,
            enabled: true,
            src_ip: IpSpec::Any,
            src_port: PortSpec::Any,
            dst_ip: IpSpec::Any,
            dst_port: PortSpec::Any,
            direction: Direction::Both,
            ..Default::default()
        };
        // Both patterns must match
        rule.options.push(RuleOption::Content(ContentMatch {
            pattern: b"GET".to_vec(),
            ..Default::default()
        }));
        rule.options.push(RuleOption::Content(ContentMatch {
            pattern: b"HTTP".to_vec(),
            ..Default::default()
        }));
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        // Both patterns present - should match
        let pkt1 = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"GET /index.html HTTP/1.1");
        let matches = engine.match_packet(&pkt1, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);

        // Only first pattern - should NOT match
        let pkt2 = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"GET /index.html");
        let matches = engine.match_packet(&pkt2, &proto_ctx, &flow_state);
        assert!(matches.is_empty());
    }

    #[test]
    fn test_match_packet_negated_content() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        let mut rule = Rule {
            id: 5004,
            sid: 5004,
            msg: "Negated content".to_string(),
            protocol: Protocol::Tcp,
            action: Action::Alert,
            enabled: true,
            src_ip: IpSpec::Any,
            src_port: PortSpec::Any,
            dst_ip: IpSpec::Any,
            dst_port: PortSpec::Any,
            direction: Direction::Both,
            ..Default::default()
        };
        rule.options.push(RuleOption::Content(ContentMatch {
            pattern: b"GET".to_vec(),
            ..Default::default()
        }));
        rule.options.push(RuleOption::Content(ContentMatch {
            pattern: b"safe".to_vec(),
            negated: true, // Must NOT contain "safe"
            ..Default::default()
        }));
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        // Contains "GET" but not "safe" - should match
        let pkt1 = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"GET /malware.exe");
        let matches = engine.match_packet(&pkt1, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);

        // Contains both "GET" and "safe" - should NOT match
        let pkt2 = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"GET /safe/file.txt");
        let matches = engine.match_packet(&pkt2, &proto_ctx, &flow_state);
        assert!(matches.is_empty());
    }

    #[test]
    fn test_match_packet_ip_address_filter() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        let mut rule = make_rule(6001, Protocol::Tcp, Some(b"test"), "Specific source IP");
        rule.src_ip = IpSpec::Cidr("10.0.0.0".parse().unwrap(), 8);
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        // Source IP in 10.0.0.0/8 - should match
        let pkt1 = make_tcp_packet("10.1.2.3", "192.168.1.1", 12345, 80, b"test data");
        let matches = engine.match_packet(&pkt1, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);

        // Source IP NOT in 10.0.0.0/8 - should NOT match
        let pkt2 = make_tcp_packet("192.168.1.100", "192.168.1.1", 12345, 80, b"test data");
        let matches = engine.match_packet(&pkt2, &proto_ctx, &flow_state);
        assert!(matches.is_empty());
    }

    #[test]
    fn test_match_packet_port_filter() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        let mut rule = make_rule(6002, Protocol::Tcp, Some(b"test"), "HTTP ports only");
        rule.dst_port = PortSpec::List(vec![
            PortSpec::Single(80),
            PortSpec::Single(8080),
            PortSpec::Single(443),
        ]);
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        // Port 80 - should match
        let pkt1 = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"test data");
        let matches = engine.match_packet(&pkt1, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);

        // Port 22 - should NOT match
        let pkt2 = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 22, b"test data");
        let matches = engine.match_packet(&pkt2, &proto_ctx, &flow_state);
        assert!(matches.is_empty());
    }

    #[test]
    fn test_dsize_and_byte_test_are_enforced() {
        // ET SCADA sid 2008542 shape: no content at all — dsize:4 and
        // byte_test:4,>,399,0 are the rule's ONLY payload constraints. They
        // were parsed but never evaluated, so the rule matched any traffic
        // that passed its other gates.
        let mut engine = SignatureEngine::new(SignatureConfig::default());
        let mut rule = make_rule(6010, Protocol::Tcp, None, "CitectSCADA shape");
        rule.dst_port = PortSpec::Single(20222);
        rule.options.push(RuleOption::Dsize(SizeMatch {
            operator: CompareOp::Equal,
            value: 4,
            value2: None,
        }));
        rule.options.push(RuleOption::ByteTest(ByteTest {
            num_bytes: 4,
            operator: ByteTestOp::GreaterThan,
            value: 399,
            offset: 0,
            relative: false,
            endian: Endian::Big,
            string: false,
            base: Base::Dec,
        }));
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        // 4 bytes, big-endian 400 (> 399): must match.
        let hit = make_tcp_packet("10.0.0.1", "10.0.0.2", 40000, 20222, &[0, 0, 1, 144]);
        assert_eq!(engine.match_packet(&hit, &proto_ctx, &flow_state).len(), 1);

        // 4 bytes, value 399: byte_test fails.
        let low = make_tcp_packet("10.0.0.1", "10.0.0.2", 40000, 20222, &[0, 0, 1, 143]);
        assert!(engine.match_packet(&low, &proto_ctx, &flow_state).is_empty());

        // Wrong size: dsize fails (this is ordinary HTTP-sized traffic).
        let big = make_tcp_packet("10.0.0.1", "10.0.0.2", 40000, 20222, b"GET / HTTP/1.1\r\n");
        assert!(engine.match_packet(&big, &proto_ctx, &flow_state).is_empty());

        // Too short for the read: never matches, never panics.
        let tiny = make_tcp_packet("10.0.0.1", "10.0.0.2", 40000, 20222, &[1, 2]);
        assert!(engine.match_packet(&tiny, &proto_ctx, &flow_state).is_empty());
    }

    #[test]
    fn test_byte_test_relative_to_content() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());
        let mut rule = make_rule(6011, Protocol::Tcp, Some(b"LEN:"), "relative byte_test");
        rule.options.push(RuleOption::ByteTest(ByteTest {
            num_bytes: 2,
            operator: ByteTestOp::Equal,
            value: 0x0102,
            offset: 0,
            relative: true,
            endian: Endian::Big,
            string: false,
            base: Base::Dec,
        }));
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        // Two bytes right after "LEN:" are 0x01 0x02: match.
        let hit = make_tcp_packet("10.0.0.1", "10.0.0.2", 40000, 80, b"xxLEN:\x01\x02rest");
        assert_eq!(engine.match_packet(&hit, &proto_ctx, &flow_state).len(), 1);

        // Different bytes after the anchor: no match.
        let miss = make_tcp_packet("10.0.0.1", "10.0.0.2", 40000, 80, b"xxLEN:\x02\x01rest");
        assert!(engine.match_packet(&miss, &proto_ctx, &flow_state).is_empty());
    }

    #[test]
    fn test_isdataat_negated() {
        // "content, then nothing further": isdataat:!2,relative
        let mut engine = SignatureEngine::new(SignatureConfig::default());
        let mut rule = make_rule(6012, Protocol::Tcp, Some(b"END"), "isdataat negated");
        rule.options.push(RuleOption::IsDataAt {
            position: 2,
            relative: true,
            negated: true,
        });
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        // Less than 3 bytes after "END": match.
        let hit = make_tcp_packet("10.0.0.1", "10.0.0.2", 40000, 80, b"dataEND\x00");
        assert_eq!(engine.match_packet(&hit, &proto_ctx, &flow_state).len(), 1);

        // Plenty of data after "END": the negated isdataat fails the rule.
        let miss = make_tcp_packet("10.0.0.1", "10.0.0.2", 40000, 80, b"dataENDmoredatahere");
        assert!(engine.match_packet(&miss, &proto_ctx, &flow_state).is_empty());
    }

    #[test]
    fn test_ip_list_rule_is_enforced_without_content() {
        // The Spamhaus/CINS/COMPROMISED shape: "alert ip [list] any -> any any"
        // with no content option at all — the address list IS the entire
        // signature. Address matching must therefore stay on in every
        // deployment: the engine pipeline once disabled it as "redundant", and
        // ~440 such reputation rules then matched every packet on the wire.
        let mut engine = SignatureEngine::new(SignatureConfig::default());
        let mut rule = make_rule(6003, Protocol::Tcp, None, "reputation list");
        rule.src_ip = IpSpec::List(vec![
            IpSpec::Cidr("203.0.113.0".parse().unwrap(), 24),
            IpSpec::Cidr("198.51.100.0".parse().unwrap(), 24),
        ]);
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        // Listed source: match.
        let bad = make_tcp_packet("203.0.113.7", "10.0.0.2", 40000, 443, b"");
        assert_eq!(engine.match_packet(&bad, &proto_ctx, &flow_state).len(), 1);

        // Unlisted source: no match.
        let ok = make_tcp_packet("198.18.66.10", "10.0.0.2", 40000, 443, b"");
        assert!(engine.match_packet(&ok, &proto_ctx, &flow_state).is_empty());
    }

    #[test]
    fn test_ipv4_list_never_matches_ipv6_source() {
        // An IPv6 source (fe80::... RAs in the lab) matched IPv4 reputation
        // lists while address matching was skipped; with it on, a family
        // mismatch must never match.
        let engine = SignatureEngine::new(SignatureConfig::default());
        let spec = IpSpec::List(vec![IpSpec::Cidr("203.0.113.0".parse().unwrap(), 24)]);
        let v6: IpAddr = "fe80::1266:6aff:fe06:ee91".parse().unwrap();
        assert!(!engine.ip_matches(&spec, Some(v6)));
    }

    #[test]
    fn test_match_packet_empty_payload() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        // Rule without content - should match based on protocol only
        let rule = make_rule(7001, Protocol::Tcp, None, "TCP packet no content");
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"");
        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);
    }

    #[test]
    fn test_match_packet_large_payload() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        let rule = make_rule(7002, Protocol::Tcp, Some(b"END_MARKER"), "Large payload test");
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        // Create large payload with marker at the end
        let mut payload = vec![b'X'; 10000];
        payload.extend_from_slice(b"END_MARKER");

        let pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, &payload);
        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);
    }

    #[test]
    fn test_match_packet_binary_content() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        // Binary pattern (shellcode-like)
        let binary_pattern = vec![0x90, 0x90, 0x90, 0x90]; // NOP sled
        let mut rule = Rule {
            id: 7003,
            sid: 7003,
            msg: "NOP sled detected".to_string(),
            protocol: Protocol::Tcp,
            action: Action::Alert,
            enabled: true,
            src_ip: IpSpec::Any,
            src_port: PortSpec::Any,
            dst_ip: IpSpec::Any,
            dst_port: PortSpec::Any,
            direction: Direction::Both,
            ..Default::default()
        };
        rule.options.push(RuleOption::Content(ContentMatch {
            pattern: binary_pattern.clone(),
            ..Default::default()
        }));
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        // Payload with NOP sled
        let payload: Vec<u8> = vec![0x00, 0x01, 0x90, 0x90, 0x90, 0x90, 0xCC];
        let pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, &payload);
        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);
    }

    #[test]
    fn test_match_packet_disabled_rule() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        let mut rule = make_rule(8001, Protocol::Tcp, Some(b"test"), "Disabled rule");
        rule.enabled = false;
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"test data");
        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert!(matches.is_empty(), "Disabled rule should not match");
    }

    #[test]
    fn test_match_packet_noalert_rule() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        let mut rule = make_rule(8002, Protocol::Tcp, Some(b"test"), "Noalert rule");
        rule.options.push(RuleOption::Noalert);
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"test data");
        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert!(matches.is_empty(), "Noalert rule should not generate alert");
    }

    #[test]
    fn test_match_packet_protocol_any() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        let rule = make_rule(9001, Protocol::Any, Some(b"test"), "Any protocol");
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        // TCP should match
        let tcp_pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"test data");
        let matches = engine.match_packet(&tcp_pkt, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);

        // UDP should also match
        let udp_pkt = make_udp_packet("10.0.0.1", "192.168.1.1", 12345, 53, b"test data");
        let matches = engine.match_packet(&udp_pkt, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);
    }

    #[test]
    fn test_match_result_fields() {
        let mut engine = SignatureEngine::new(SignatureConfig::default());

        let mut rule = Rule {
            id: 10001,
            sid: 10001,
            msg: "Test alert message".to_string(),
            protocol: Protocol::Tcp,
            action: Action::Alert,
            enabled: true,
            priority: 2,
            classtype: Some("attempted-admin".to_string()),
            src_ip: IpSpec::Any,
            src_port: PortSpec::Any,
            dst_ip: IpSpec::Any,
            dst_port: PortSpec::Any,
            direction: Direction::Both,
            ..Default::default()
        };
        rule.options.push(RuleOption::Content(ContentMatch {
            pattern: b"admin".to_vec(),
            ..Default::default()
        }));
        engine.add_rule(rule);
        engine.rebuild_prefilter();

        let pkt = make_tcp_packet("10.0.0.1", "192.168.1.1", 12345, 80, b"GET /admin/login");
        let proto_ctx = ProtocolContext::None;
        let flow_state = FlowState::default();

        let matches = engine.match_packet(&pkt, &proto_ctx, &flow_state);
        assert_eq!(matches.len(), 1);

        let result = &matches[0];
        assert_eq!(result.sid, 10001);
        assert_eq!(result.msg, "Test alert message");
        assert_eq!(result.priority, 2);
        assert_eq!(result.classtype, Some("attempted-admin".to_string()));
        assert_eq!(result.action, Action::Alert);
    }

    // =========================================================================
    // Rule loading from filesystem tests
    // =========================================================================

    #[test]
    fn test_load_default_rules() {
        use std::path::Path;

        let rules_dir = Path::new("/var/lib/crmonban/data/signatures/suricata/rules");

        // Skip test if rules directory doesn't exist (CI environment)
        if !rules_dir.exists() {
            eprintln!("Skipping test_load_default_rules: rules directory not found");
            return;
        }

        // Load rules from default directory
        let result = SignatureEngine::load_default_rules();
        assert!(result.is_ok(), "Failed to load rules: {:?}", result.err());

        let engine = result.unwrap();

        // Verify rules were loaded
        let stats = engine.stats();
        assert!(stats.total_rules > 0, "No rules loaded from {:?}", rules_dir);

        // Verify prefilter was built
        assert!(engine.prefilter_pattern_count() > 0, "Prefilter not built");

        eprintln!(
            "Loaded {} rules ({} disabled, {} prefilter patterns)",
            stats.total_rules,
            stats.disabled,
            engine.prefilter_pattern_count()
        );
    }

    #[test]
    fn test_load_default_rules_verbose() {
        use std::path::Path;

        let rules_dir = Path::new("/var/lib/crmonban/data/signatures/suricata/rules");

        // Skip test if rules directory doesn't exist
        if !rules_dir.exists() {
            eprintln!("Skipping test_load_default_rules_verbose: rules directory not found");
            return;
        }

        let result = SignatureEngine::load_default_rules_verbose();
        assert!(result.is_ok(), "Failed to load rules: {:?}", result.err());

        let engine = result.unwrap();
        assert!(engine.stats().total_rules > 0, "No rules loaded");
    }

    #[test]
    fn test_load_rules_from_custom_directory() {
        use std::path::PathBuf;
        use crate::signatures::RuleLoader;

        let rules_dir = PathBuf::from("/var/lib/crmonban/data/signatures/suricata/rules");

        // Skip test if rules directory doesn't exist
        if !rules_dir.exists() {
            eprintln!("Skipping test_load_rules_from_custom_directory: rules directory not found");
            return;
        }

        let mut config = SignatureConfig::default();
        config.rule_dirs = vec![rules_dir.clone()];

        let mut loader = RuleLoader::new(config.clone());
        let ruleset = loader.load_all();
        assert!(ruleset.is_ok(), "Failed to load ruleset: {:?}", ruleset.err());

        let ruleset = ruleset.unwrap();
        assert!(ruleset.stats.total_rules > 0, "No rules in ruleset");

        // Build engine from loaded rules
        let mut engine = SignatureEngine::new(config);
        for (_, rule) in ruleset.rules {
            engine.add_rule(rule);
        }
        engine.rebuild_prefilter();

        eprintln!(
            "Custom load: {} rules, {} with content, {} disabled",
            ruleset.stats.total_rules,
            ruleset.stats.with_content,
            ruleset.stats.disabled
        );
    }

    #[test]
    fn test_load_nonexistent_directory() {
        use std::path::PathBuf;
        use crate::signatures::RuleLoader;

        let mut config = SignatureConfig::default();
        config.rule_dirs = vec![PathBuf::from("/nonexistent/rules/directory")];

        let mut loader = RuleLoader::new(config);
        let result = loader.load_all();

        // Should succeed but load no rules (directory doesn't exist)
        assert!(result.is_ok());
        let ruleset = result.unwrap();
        assert_eq!(ruleset.stats.total_rules, 0, "Should load 0 rules from nonexistent dir");
    }
}
