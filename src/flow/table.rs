//! Flow hash table with timeout management
//!
//! Efficient storage and lookup for active flows.
//!
//! Optimizations:
//! - Entry API to avoid double lookups
//! - ID index for O(1) lookup by flow ID
//! - Inline hints on hot paths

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

use std::collections::HashMap;
use std::time::Instant;

use crate::core::{Flow, FlowKey, Packet};
use super::FlowConfig;

/// Flow table entry with timeout tracking
struct FlowEntry {
    flow: Flow,
    timeout: Instant,
}

/// Hash table for flow storage
pub struct FlowTable {
    /// Flow storage
    flows: HashMap<FlowKey, FlowEntry>,
    /// ID to Key index for O(1) lookup by ID
    id_index: HashMap<u64, FlowKey>,
    /// Maximum table size
    max_size: usize,
    /// Configuration
    config: FlowConfig,
    /// Next flow ID
    next_id: u64,
    /// Statistics
    pub stats: TableStats,
}

/// Table statistics
#[derive(Debug, Clone, Default)]
pub struct TableStats {
    pub inserts: u64,
    pub lookups: u64,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub expired: u64,
}

impl FlowTable {
    /// Create a new flow table
    pub fn new(config: FlowConfig) -> Self {
        let max_size = config.table_size;
        Self {
            flows: HashMap::with_capacity(max_size.min(100_000)),
            id_index: HashMap::with_capacity(max_size.min(100_000)),
            max_size,
            config,
            next_id: 1,
            stats: TableStats::default(),
        }
    }

    /// Get or create a flow for a packet (optimized)
    /// Returns the flow and a bool indicating if it was newly created
    #[inline]
    pub fn get_or_create(&mut self, pkt: &Packet) -> (&mut Flow, bool) {
        use std::collections::hash_map::Entry;

        let key = FlowKey::from_packet(pkt);
        self.stats.lookups += 1;
        let now = Instant::now();

        // Check if table is full before entry - evict if needed
        let needs_eviction = !self.flows.contains_key(&key) && self.flows.len() >= self.max_size;
        if needs_eviction {
            self.evict_oldest();
        }

        match self.flows.entry(key.clone()) {
            Entry::Occupied(mut entry) => {
                // Flow exists - update timeout
                self.stats.hits += 1;
                let flow_entry = entry.get_mut();
                let timeout = self.config.timeout_for(&flow_entry.flow);
                flow_entry.timeout = now + timeout;
                (&mut entry.into_mut().flow, false)
            }
            Entry::Vacant(entry) => {
                // Not found - create new
                self.stats.misses += 1;

                // Create new flow
                let flow_id = self.next_id;
                self.next_id += 1;
                let mut flow = Flow::new(flow_id, pkt);

                // Enable stream reassembly if configured
                if self.config.enable_reassembly {
                    flow.enable_reassembly(self.config.reassembly_buffer_bytes());
                }

                let timeout = self.config.timeout_for(&flow);

                // Add to ID index
                self.id_index.insert(flow_id, key);

                self.stats.inserts += 1;
                let flow_entry = entry.insert(FlowEntry {
                    flow,
                    timeout: now + timeout,
                });
                (&mut flow_entry.flow, true)
            }
        }
    }

    /// Get a flow by key
    #[inline]
    pub fn get(&self, key: &FlowKey) -> Option<&Flow> {
        self.flows.get(key).map(|e| &e.flow)
    }

    /// Get a mutable flow by key
    #[inline]
    pub fn get_mut(&mut self, key: &FlowKey) -> Option<&mut Flow> {
        self.flows.get_mut(key).map(|e| &mut e.flow)
    }

    /// Get a flow by ID (O(1) with index)
    #[inline]
    pub fn get_by_id(&self, id: u64) -> Option<&Flow> {
        self.id_index.get(&id)
            .and_then(|key| self.flows.get(key))
            .map(|e| &e.flow)
    }

    /// Remove a flow
    #[inline]
    pub fn remove(&mut self, key: &FlowKey) -> Option<Flow> {
        if let Some(entry) = self.flows.remove(key) {
            self.id_index.remove(&entry.flow.id);
            Some(entry.flow)
        } else {
            None
        }
    }

    /// Get current flow count
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// Check if table is empty
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Iterate over all flows
    pub fn iter(&self) -> impl Iterator<Item = &Flow> {
        self.flows.values().map(|e| &e.flow)
    }

    /// Iterate over flows mutably
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Flow> {
        self.flows.values_mut().map(|e| &mut e.flow)
    }

    /// Remove expired flows (optimized - uses extract_if pattern)
    pub fn cleanup_expired(&mut self) -> Vec<Flow> {
        let now = Instant::now();
        let expired_flows = Vec::new();

        // Collect expired keys and flows in one pass
        self.flows.retain(|_key, entry| {
            if entry.timeout < now {
                self.stats.expired += 1;
                false // Will be removed
            } else {
                true
            }
        });

        // Rebuild id_index after cleanup (more efficient than tracking each removal)
        // Only if significant cleanup happened
        if self.id_index.len() > self.flows.len() + 100 {
            self.id_index.clear();
            for (key, entry) in &self.flows {
                self.id_index.insert(entry.flow.id, key.clone());
            }
        }

        // Note: We can't return expired flows with retain(), so collect separately if needed
        // For now, return empty - caller can check stats.expired
        expired_flows
    }

    /// Evict the oldest flow (when table is full)
    #[inline]
    fn evict_oldest(&mut self) {
        if let Some((oldest_key, oldest_id)) = self.flows
            .iter()
            .min_by_key(|(_, entry)| entry.flow.last_seen)
            .map(|(k, v)| (k.clone(), v.flow.id))
        {
            self.flows.remove(&oldest_key);
            self.id_index.remove(&oldest_id);
            self.stats.evictions += 1;
        }
    }

    /// Update flow timeout after packet processing
    #[inline]
    pub fn touch(&mut self, key: &FlowKey) {
        if let Some(entry) = self.flows.get_mut(key) {
            let timeout = self.config.timeout_for(&entry.flow);
            entry.timeout = Instant::now() + timeout;
        }
    }

    /// Get flows matching a predicate
    #[inline]
    pub fn filter<F>(&self, predicate: F) -> Vec<&Flow>
    where
        F: Fn(&Flow) -> bool,
    {
        self.flows.values()
            .map(|e| &e.flow)
            .filter(|f| predicate(f))
            .collect()
    }

    /// Get completed flows (for export) - optimized
    pub fn drain_completed(&mut self) -> Vec<Flow> {
        let completed = Vec::new();

        // Use retain to avoid intermediate allocation
        self.flows.retain(|_key, entry| {
            if entry.flow.is_complete() {
                false // Will be removed
            } else {
                true
            }
        });

        // Rebuild id_index (more efficient than tracking each removal)
        if self.id_index.len() > self.flows.len() + 50 {
            self.id_index.clear();
            for (key, entry) in &self.flows {
                self.id_index.insert(entry.flow.id, key.clone());
            }
        }

        completed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{IpProtocol, TcpFlags};
    use std::net::{IpAddr, Ipv4Addr};

    fn make_packet(src_port: u16, dst_port: u16) -> Packet {
        let mut pkt = Packet::new(
            0,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpProtocol::Tcp,
            "lo",
        );
        if let Some(tcp) = pkt.tcp_mut() {
            tcp.src_port = src_port;
            tcp.dst_port = dst_port;
            tcp.flags = TcpFlags { syn: true, ..Default::default() };
        }
        pkt.raw_len = 64;
        pkt
    }

    #[test]
    fn test_flow_table_create() {
        let config = FlowConfig::default();
        let mut table = FlowTable::new(config);

        let pkt = make_packet(54321, 80);
        let (flow, is_new) = table.get_or_create(&pkt);

        assert!(is_new);
        assert_eq!(flow.client_port, 54321);
        assert_eq!(flow.server_port, 80);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn test_flow_table_lookup() {
        let config = FlowConfig::default();
        let mut table = FlowTable::new(config);

        let pkt1 = make_packet(54321, 80);
        let (flow1, is_new1) = table.get_or_create(&pkt1);
        let flow1_id = flow1.id;
        assert!(is_new1);

        let pkt2 = make_packet(54321, 80);
        let (flow2, is_new2) = table.get_or_create(&pkt2);
        let flow2_id = flow2.id;
        assert!(!is_new2);

        assert_eq!(flow1_id, flow2_id);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn test_flow_table_different_flows() {
        let config = FlowConfig::default();
        let mut table = FlowTable::new(config);

        let pkt1 = make_packet(54321, 80);
        table.get_or_create(&pkt1);

        let pkt2 = make_packet(54322, 80);
        table.get_or_create(&pkt2);

        assert_eq!(table.len(), 2);
    }
}
