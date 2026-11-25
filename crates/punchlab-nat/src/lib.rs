//! Pure NAT logic: no sockets, no packets, no clocks.
//!
//! This crate answers two questions for a NAT with one public IPv4 address:
//!
//! * **Outbound:** a host inside is sending from `internal` to `remote`.
//!   Which public port should the packet appear to come from?
//! * **Inbound:** a packet from `remote` arrived at public port `p`.
//!   Which internal host (if any) should receive it?
//!
//! The answers depend on three independent knobs from RFC 4787
//! (<https://www.rfc-editor.org/rfc/rfc4787>):
//!
//! * [`MappingBehavior`] (section 4.1): which outgoing flows share a public port.
//! * [`PortAllocation`] (section 4.2): *which* port number a new mapping gets.
//!   This is where "predictable" symmetric NATs live: port-preserving and
//!   sequential allocators make the next port guessable.
//! * [`FilteringBehavior`] (section 5): which inbound packets are let through.
//!
//! Two extras model state a real NAT carries beyond its own rules:
//! [`Nat::add_forward`] (a static port forward) and [`Nat::occupy`]
//! (a mapping some other subscriber already holds, as on a busy CGNAT).
//!
//! Time is passed in by the caller as a [`Duration`] since some fixed start,
//! so tests can drive a fake clock and nothing here ever sleeps.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

/// How a NAT decides whether two outgoing flows share one public port.
/// See RFC 4787 section 4.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingBehavior {
    /// Same internal ip:port -> same public port, no matter the destination.
    /// ("Easy" NAT. Hole punching usually works.)
    EndpointIndependent,
    /// New public port for each different destination *IP*.
    AddressDependent,
    /// New public port for each different destination *IP and port*.
    /// (Symmetric NAT. The hard case.)
    AddressAndPortDependent,
}

/// Which inbound packets a NAT forwards to an existing mapping.
/// See RFC 4787 section 5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilteringBehavior {
    /// Anyone may send to the public port once the mapping exists.
    EndpointIndependent,
    /// Only remote IPs the internal host has sent to.
    AddressDependent,
    /// Only the exact remote ip:port pairs the internal host has sent to.
    AddressAndPortDependent,
}

/// What a port-preserving allocator does when the internal port is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fallback {
    /// Next free port in the range, counting up by one.
    Sequential,
    /// A random free port in the range.
    Random,
}

/// When a port-preserving allocator may reuse a public port that is
/// already in use. RFC 4787 section 4.2.1 calls reuse "port overloading".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overload {
    /// Never: a public port belongs to exactly one mapping, so a second
    /// destination from the same internal port gets the fallback.
    None,
    /// Reuse only for the *same* internal endpoint. One internal port keeps
    /// its number for every destination; another host can't share it.
    Endpoint,
    /// Reuse whenever the exact (public port, remote ip:port) pair is unused,
    /// even by another internal host, like Linux conntrack. Two hosts on
    /// port 41641 then share public 41641 until they talk to the same remote,
    /// and only that flow falls back. Requires address-and-port-dependent
    /// mapping and filtering, so the remote alone picks the inbound target.
    Tuple,
}

/// How a NAT picks the public port for a *new* mapping. RFC 4787 section 4.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortAllocation {
    /// Reuse the internal port number if possible; [`Overload`] says when
    /// a port already in use still counts as possible.
    Preserve { overload: Overload, fallback: Fallback },
    /// Hand out ports in order: start, start+step, start+2*step, ...
    Sequential { step: u16 },
    /// Pick a random free port from the range.
    Random,
}

/// Everything that defines how one NAT behaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatConfig {
    pub mapping: MappingBehavior,
    pub filtering: FilteringBehavior,
    pub ports: PortAllocation,
    /// Inclusive range used by the sequential and random allocators and by
    /// the preserve allocator's fallback. Preserved ports may lie outside it.
    pub port_range: (u16, u16),
    /// A mapping with no traffic for this long is removed. RFC 4787 REQ-5
    /// says this MUST NOT be less than 2 minutes, but tests use shorter ones.
    pub timeout: Duration,
    /// Whether inbound packets keep a mapping alive (RFC 4787 REQ-6 makes
    /// outbound refresh mandatory and inbound refresh optional).
    pub inbound_refresh: bool,
    /// Seed for the random allocator, so runs are reproducible.
    pub seed: u64,
}

impl Default for NatConfig {
    fn default() -> Self {
        NatConfig {
            mapping: MappingBehavior::EndpointIndependent,
            filtering: FilteringBehavior::EndpointIndependent,
            ports: PortAllocation::Sequential { step: 1 },
            port_range: (1024, 65535),
            timeout: Duration::from_secs(120),
            inbound_refresh: false,
            seed: 1,
        }
    }
}

/// Identifies one mapping. Two outgoing flows with equal keys reuse the same
/// public port; different keys get their own mapping.
///
/// `None` means "this part of the remote address doesn't matter".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MappingKey {
    pub internal: SocketAddrV4,
    pub remote_ip: Option<Ipv4Addr>,
    pub remote_port: Option<u16>,
}

/// Build the key that decides which flows share a mapping.
pub fn mapping_key(
    behavior: MappingBehavior,
    internal: SocketAddrV4,
    remote: SocketAddrV4,
) -> MappingKey {
    match behavior {
        MappingBehavior::EndpointIndependent => MappingKey {
            internal,
            remote_ip: None,
            remote_port: None,
        },
        MappingBehavior::AddressDependent => MappingKey {
            internal,
            remote_ip: Some(*remote.ip()),
            remote_port: None,
        },
        MappingBehavior::AddressAndPortDependent => MappingKey {
            internal,
            remote_ip: Some(*remote.ip()),
            remote_port: Some(remote.port()),
        },
    }
}

#[derive(Debug)]
struct Mapping {
    public_port: u16,
    last_active: Duration,
    /// Never times out (see [`Nat::occupy`]).
    pinned: bool,
    /// Remote endpoints this mapping has sent to, with the last send time.
    /// Filtering decisions are made against this set.
    sent_to: HashMap<SocketAddrV4, Duration>,
}

/// A read-only view of one mapping, for logging and debugging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingInfo {
    pub key: MappingKey,
    pub public: SocketAddrV4,
}

/// A NAT with one public IP.
pub struct Nat {
    config: NatConfig,
    public_ip: Ipv4Addr,
    mappings: HashMap<MappingKey, Mapping>,
    /// Which mappings use each public port. Invariant: inbound packets to a
    /// port always have at most one possible destination, because every key
    /// listed under one port either has the same `internal` endpoint or (with
    /// [`Overload::Tuple`]) a different remote endpoint.
    by_port: HashMap<u16, Vec<MappingKey>>,
    /// Static port forwards: public port -> internal endpoint.
    forwards: HashMap<u16, SocketAddrV4>,
    /// Cursor for the sequential allocator (and sequential fallback).
    next_seq: u32,
    rng: u64,
    created: u64,
}

impl Nat {
    pub fn new(config: NatConfig, public_ip: Ipv4Addr) -> Self {
        assert!(config.port_range.0 <= config.port_range.1, "empty port range");
        assert!(config.port_range.0 > 0, "port 0 is not a valid public port");
        if let PortAllocation::Preserve { overload: Overload::Tuple, .. } = config.ports {
            assert!(
                config.mapping == MappingBehavior::AddressAndPortDependent
                    && config.filtering == FilteringBehavior::AddressAndPortDependent,
                "tuple overloading needs APDM mapping and APDF filtering"
            );
        }
        let next_seq = config.port_range.0 as u32;
        // xorshift must not start at zero.
        let rng = config.seed | 1;
        Nat {
            config,
            public_ip,
            mappings: HashMap::new(),
            by_port: HashMap::new(),
            forwards: HashMap::new(),
            next_seq,
            rng,
            created: 0,
        }
    }

    pub fn config(&self) -> &NatConfig {
        &self.config
    }

    pub fn public_ip(&self) -> Ipv4Addr {
        self.public_ip
    }

    /// A packet is leaving from `internal` to `remote` at time `now`.
    /// Returns the public address it should appear to come from, creating a
    /// mapping if needed, or `None` if the port pool is exhausted.
    pub fn translate_outbound(
        &mut self,
        internal: SocketAddrV4,
        remote: SocketAddrV4,
        now: Duration,
    ) -> Option<SocketAddrV4> {
        let key = mapping_key(self.config.mapping, internal, remote);
        let timeout = self.config.timeout;

        if let Some(m) = self.mappings.get_mut(&key)
            && (m.pinned || is_live(m.last_active, now, timeout)) {
                m.last_active = now;
                m.sent_to.insert(remote, now);
                return Some(SocketAddrV4::new(self.public_ip, m.public_port));
            }

        // Creating a mapping is rare, so a full sweep here is cheap and keeps
        // dead mappings from holding on to ports.
        self.expire(now);

        let port = self.allocate(&key)?;
        self.insert_mapping(key, port, remote, now, false);
        Some(SocketAddrV4::new(self.public_ip, port))
    }

    fn insert_mapping(&mut self, key: MappingKey, port: u16, remote: SocketAddrV4, now: Duration, pinned: bool) {
        let mut sent_to = HashMap::new();
        sent_to.insert(remote, now);
        self.mappings.insert(
            key,
            Mapping {
                public_port: port,
                last_active: now,
                pinned,
                sent_to,
            },
        );
        self.by_port.entry(port).or_default().push(key);
        self.created += 1;
    }

    /// Forward everything arriving at `public_port` to `internal`, like a
    /// router's port-forwarding rule. Packets to it bypass filtering. As on
    /// a real router, the first inbound packet from a remote also creates a
    /// mapping on `public_port`, so replies to that remote keep the port.
    /// New *outbound* flows still get ports from the allocator (a preserving
    /// allocator may pick `public_port` for `internal`; no one else gets it).
    pub fn add_forward(&mut self, public_port: u16, internal: SocketAddrV4) {
        self.forwards.insert(public_port, internal);
    }

    /// Start with a mapping that another host already holds: `internal`
    /// sent to `remote` and was given `public_port`. It never times out.
    /// This models contention on a shared NAT (e.g. a neighbor's app on the
    /// same port talking to the same servers) without simulating that host.
    /// Returns `false`, changing nothing, if the mapping would break this
    /// NAT's own rules (the port is forwarded elsewhere, or taken in a way
    /// its overload mode doesn't allow).
    pub fn occupy(&mut self, internal: SocketAddrV4, remote: SocketAddrV4, public_port: u16) -> bool {
        let key = mapping_key(self.config.mapping, internal, remote);
        let overload = match self.config.ports {
            PortAllocation::Preserve { overload, .. } => overload,
            _ => Overload::None,
        };
        if public_port == 0 || self.mappings.contains_key(&key) || !self.port_free(public_port, &key, overload) {
            return false;
        }
        self.insert_mapping(key, public_port, remote, Duration::ZERO, true);
        true
    }

    /// A packet from `remote` arrived at our public port `public_port`.
    /// Returns the internal endpoint to deliver it to, or `None` to drop it.
    pub fn translate_inbound(
        &mut self,
        remote: SocketAddrV4,
        public_port: u16,
        now: Duration,
    ) -> Option<SocketAddrV4> {
        let timeout = self.config.timeout;
        let filtering = self.config.filtering;
        let keys = self.by_port.get(&public_port).map(Vec::as_slice).unwrap_or_default();

        for key in keys {
            let m = self.mappings.get_mut(key).expect("by_port and mappings agree");
            let pinned = m.pinned;
            if !pinned && !is_live(m.last_active, now, timeout) {
                continue;
            }
            let live = |t: &Duration| pinned || is_live(*t, now, timeout);
            let allowed = match filtering {
                FilteringBehavior::EndpointIndependent => true,
                FilteringBehavior::AddressDependent => m
                    .sent_to
                    .iter()
                    .any(|(r, t)| r.ip() == remote.ip() && live(t)),
                FilteringBehavior::AddressAndPortDependent => {
                    m.sent_to.get(&remote).is_some_and(live)
                }
            };
            if allowed {
                if self.config.inbound_refresh {
                    m.last_active = now;
                }
                return Some(key.internal);
            }
        }

        // A port forward lets the packet in anyway, and (like conntrack)
        // remembers the flow so replies leave from the same public port.
        let target = *self.forwards.get(&public_port)?;
        self.expire(now);
        let key = mapping_key(self.config.mapping, target, remote);
        match self.mappings.get_mut(&key) {
            Some(m) if m.public_port == public_port => {
                m.last_active = now;
                m.sent_to.insert(remote, now);
            }
            // Under EIM/ADM this flow's key may already own another public
            // port. One key can't have two ports, so deliver untracked.
            Some(_) => {}
            None => self.insert_mapping(key, public_port, remote, now, false),
        }
        Some(target)
    }

    /// Remove every mapping (and filter entry) that has timed out.
    pub fn expire(&mut self, now: Duration) {
        let timeout = self.config.timeout;
        let by_port = &mut self.by_port;
        self.mappings.retain(|key, m| {
            if m.pinned {
                true
            } else if is_live(m.last_active, now, timeout) {
                m.sent_to.retain(|_, t| is_live(*t, now, timeout));
                true
            } else {
                if let Some(keys) = by_port.get_mut(&m.public_port) {
                    keys.retain(|k| k != key);
                    if keys.is_empty() {
                        by_port.remove(&m.public_port);
                    }
                }
                false
            }
        });
    }

    /// How many mappings have been created since the NAT started.
    pub fn mappings_created(&self) -> u64 {
        self.created
    }

    /// All current mappings, for logging and tests.
    pub fn mappings(&self) -> Vec<MappingInfo> {
        let mut v: Vec<_> = self
            .mappings
            .iter()
            .map(|(k, m)| MappingInfo {
                key: *k,
                public: SocketAddrV4::new(self.public_ip, m.public_port),
            })
            .collect();
        v.sort_by_key(|i| i.public.port());
        v
    }

    fn allocate(&mut self, key: &MappingKey) -> Option<u16> {
        match self.config.ports {
            PortAllocation::Preserve { overload, fallback } => {
                let want = key.internal.port();
                if want != 0 && self.port_free(want, key, overload) {
                    return Some(want);
                }
                match fallback {
                    Fallback::Sequential => self.alloc_sequential(1),
                    Fallback::Random => self.alloc_random(),
                }
            }
            PortAllocation::Sequential { step } => self.alloc_sequential(step.max(1)),
            PortAllocation::Random => self.alloc_random(),
        }
    }

    /// Can a new mapping `key` use `port`? Never if the port is forwarded to
    /// someone else. Otherwise yes if nobody uses it, or if every current
    /// user is compatible under `overload`.
    fn port_free(&self, port: u16, key: &MappingKey, overload: Overload) -> bool {
        if self.forwards.get(&port).is_some_and(|t| *t != key.internal) {
            return false;
        }
        let Some(keys) = self.by_port.get(&port) else { return true };
        match overload {
            Overload::None => false,
            Overload::Endpoint => keys.iter().all(|k| k.internal == key.internal),
            Overload::Tuple => keys
                .iter()
                .all(|k| (k.remote_ip, k.remote_port) != (key.remote_ip, key.remote_port)),
        }
    }

    /// Unused and not reserved by a forward: fair game for the allocators.
    fn unused(&self, port: u16) -> bool {
        !self.by_port.contains_key(&port) && !self.forwards.contains_key(&port)
    }

    fn range_len(&self) -> u32 {
        let (lo, hi) = self.config.port_range;
        hi as u32 - lo as u32 + 1
    }

    /// Wrap any u32 into the configured port range.
    fn wrap(&self, p: u32) -> u16 {
        let lo = self.config.port_range.0 as u32;
        (lo + (p - lo) % self.range_len()) as u16
    }

    fn alloc_sequential(&mut self, step: u16) -> Option<u16> {
        // Walk the cursor forward by `step`. A step that isn't coprime with the
        // range size can't visit every port, so finish with a linear scan.
        for _ in 0..self.range_len() {
            let cand = self.wrap(self.next_seq);
            self.next_seq = self.wrap(self.next_seq + step as u32) as u32;
            if self.unused(cand) {
                return Some(cand);
            }
        }
        self.linear_scan(self.next_seq)
    }

    fn alloc_random(&mut self) -> Option<u16> {
        for _ in 0..64 {
            let r = self.next_rand() as u32;
            let cand = self.wrap(self.config.port_range.0 as u32 + r % self.range_len());
            if self.unused(cand) {
                return Some(cand);
            }
        }
        let start = self.config.port_range.0 as u32 + self.next_rand() as u32 % self.range_len();
        self.linear_scan(start)
    }

    fn linear_scan(&self, start: u32) -> Option<u16> {
        (0..self.range_len())
            .map(|i| self.wrap(start + i))
            .find(|p| self.unused(*p))
    }

    /// xorshift64: tiny, deterministic, good enough for picking ports.
    fn next_rand(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        x
    }
}

fn is_live(last: Duration, now: Duration, timeout: Duration) -> bool {
    now.saturating_sub(last) < timeout
}

#[cfg(test)]
mod tests {
    use super::*;

    // Small helper so tests read like "10.0.0.2:5000".
    fn addr(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    const PUBLIC: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
    const T0: Duration = Duration::ZERO;

    fn nat(mapping: MappingBehavior, filtering: FilteringBehavior, ports: PortAllocation) -> Nat {
        Nat::new(
            NatConfig {
                mapping,
                filtering,
                ports,
                port_range: (40000, 40099),
                ..NatConfig::default()
            },
            PUBLIC,
        )
    }

    fn mapping_only(mapping: MappingBehavior) -> Nat {
        nat(
            mapping,
            FilteringBehavior::EndpointIndependent,
            PortAllocation::Sequential { step: 1 },
        )
    }

    use FilteringBehavior as F;
    use MappingBehavior as M;

    // ---- Mapping behavior (RFC 4787 section 4.1, REQ-1) ----

    #[test]
    fn same_flow_reuses_mapping() {
        let mut nat = mapping_only(M::AddressAndPortDependent);
        let a = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), T0);
        let b = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), T0);
        assert_eq!(a, b);
        assert_eq!(*a.unwrap().ip(), PUBLIC);
    }

    #[test]
    fn endpoint_independent_shares_port_across_destinations() {
        let mut nat = mapping_only(M::EndpointIndependent);
        let to_stun = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), T0);
        let to_peer = nat.translate_outbound(addr("10.0.0.2:5000"), addr("192.0.2.9:6000"), T0);
        assert_eq!(to_stun, to_peer, "EIM: the peer must see the same port STUN saw");
    }

    #[test]
    fn address_dependent_splits_on_ip_only() {
        let mut nat = mapping_only(M::AddressDependent);
        let p1 = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), T0);
        let p2 = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:9999"), T0);
        let p3 = nat.translate_outbound(addr("10.0.0.2:5000"), addr("192.0.2.9:3478"), T0);
        assert_eq!(p1, p2, "same remote IP, different port -> same mapping");
        assert_ne!(p1, p3, "different remote IP -> new mapping");
    }

    #[test]
    fn address_and_port_dependent_splits_on_port() {
        let mut nat = mapping_only(M::AddressAndPortDependent);
        let p1 = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), T0);
        let p2 = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:9999"), T0);
        assert_ne!(p1, p2, "symmetric NAT: different remote port -> new mapping");
    }

    #[test]
    fn different_internal_hosts_never_share() {
        let mut nat = mapping_only(M::EndpointIndependent);
        let a = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), T0);
        let b = nat.translate_outbound(addr("10.0.0.3:5000"), addr("198.51.100.7:3478"), T0);
        assert_ne!(a, b);
    }

    // ---- Port allocation (RFC 4787 section 4.2) ----

    fn preserve(overload: bool) -> PortAllocation {
        preserve_with(if overload { Overload::Endpoint } else { Overload::None })
    }

    fn preserve_with(overload: Overload) -> PortAllocation {
        PortAllocation::Preserve {
            overload,
            fallback: Fallback::Sequential,
        }
    }

    #[test]
    fn preserve_keeps_internal_port() {
        let mut nat = nat(M::AddressAndPortDependent, F::EndpointIndependent, preserve(true));
        let p = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), T0);
        assert_eq!(p, Some(SocketAddrV4::new(PUBLIC, 5000)));
    }

    #[test]
    fn preserve_overload_reuses_port_for_every_destination() {
        // The "predictable symmetric" NAT: a new mapping per destination,
        // but every one of them has the same, guessable port.
        let mut nat = nat(M::AddressAndPortDependent, F::AddressAndPortDependent, preserve(true));
        let a = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), T0);
        let b = nat.translate_outbound(addr("10.0.0.2:5000"), addr("192.0.2.9:6000"), T0);
        assert_eq!(a.unwrap().port(), 5000);
        assert_eq!(b.unwrap().port(), 5000);
        assert_eq!(nat.mappings().len(), 2, "still two separate mappings");
    }

    #[test]
    fn preserve_without_overload_falls_back_for_second_destination() {
        let mut nat = nat(M::AddressAndPortDependent, F::EndpointIndependent, preserve(false));
        let a = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), T0);
        let b = nat.translate_outbound(addr("10.0.0.2:5000"), addr("192.0.2.9:6000"), T0);
        assert_eq!(a.unwrap().port(), 5000);
        assert_eq!(b.unwrap().port(), 40000, "sequential fallback from range start");
    }

    #[test]
    fn preserve_conflict_between_hosts_always_falls_back() {
        // Even with overload, two *different* internal hosts can't share a
        // public port: inbound packets would have no single destination.
        let mut nat = nat(M::AddressAndPortDependent, F::EndpointIndependent, preserve(true));
        let a = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), T0);
        let b = nat.translate_outbound(addr("10.0.0.3:5000"), addr("192.0.2.9:6000"), T0);
        assert_eq!(a.unwrap().port(), 5000);
        assert_ne!(b.unwrap().port(), 5000);
    }

    #[test]
    fn sequential_step_is_predictable() {
        let mut nat = nat(
            M::AddressAndPortDependent,
            F::EndpointIndependent,
            PortAllocation::Sequential { step: 2 },
        );
        let ports: Vec<u16> = (0..4)
            .map(|i| {
                let remote = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 3478 + i);
                nat.translate_outbound(addr("10.0.0.2:5000"), remote, T0).unwrap().port()
            })
            .collect();
        assert_eq!(ports, vec![40000, 40002, 40004, 40006]);
    }

    #[test]
    fn random_ports_stay_in_range_and_are_unique() {
        let mut nat = nat(M::AddressAndPortDependent, F::EndpointIndependent, PortAllocation::Random);
        let mut seen = std::collections::HashSet::new();
        for i in 0..100 {
            let remote = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 1000 + i);
            let p = nat.translate_outbound(addr("10.0.0.2:5000"), remote, T0).unwrap().port();
            assert!((40000..=40099).contains(&p));
            assert!(seen.insert(p), "port {p} handed out twice");
        }
    }

    #[test]
    fn exhausted_pool_returns_none() {
        let mut nat = nat(M::AddressAndPortDependent, F::EndpointIndependent, PortAllocation::Random);
        for i in 0..100 {
            let remote = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 1000 + i);
            assert!(nat.translate_outbound(addr("10.0.0.2:5000"), remote, T0).is_some());
        }
        let one_more = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:9"), T0);
        assert_eq!(one_more, None);
    }

    // ---- Filtering (RFC 4787 section 5, REQ-8) ----

    fn filter_nat(filtering: FilteringBehavior) -> (Nat, u16) {
        let mut nat = nat(M::EndpointIndependent, filtering, PortAllocation::Sequential { step: 1 });
        let p = nat
            .translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), T0)
            .unwrap()
            .port();
        (nat, p)
    }

    #[test]
    fn endpoint_independent_filtering_accepts_anyone() {
        let (mut nat, p) = filter_nat(F::EndpointIndependent);
        let got = nat.translate_inbound(addr("192.0.2.9:6000"), p, T0);
        assert_eq!(got, Some(addr("10.0.0.2:5000")));
    }

    #[test]
    fn address_dependent_filtering_checks_ip_only() {
        let (mut nat, p) = filter_nat(F::AddressDependent);
        assert!(nat.translate_inbound(addr("198.51.100.7:9999"), p, T0).is_some());
        assert!(nat.translate_inbound(addr("192.0.2.9:3478"), p, T0).is_none());
    }

    #[test]
    fn address_and_port_dependent_filtering_checks_both() {
        let (mut nat, p) = filter_nat(F::AddressAndPortDependent);
        assert!(nat.translate_inbound(addr("198.51.100.7:3478"), p, T0).is_some());
        assert!(nat.translate_inbound(addr("198.51.100.7:9999"), p, T0).is_none());
    }

    #[test]
    fn unknown_port_is_dropped() {
        let (mut nat, p) = filter_nat(F::EndpointIndependent);
        assert!(nat.translate_inbound(addr("198.51.100.7:3478"), p + 1, T0).is_none());
    }

    #[test]
    fn overloaded_port_filters_per_destination() {
        // Two APDM mappings share port 5000. The peer we punched toward gets
        // in; a stranger doesn't, even though the port is "open".
        let mut nat = nat(M::AddressAndPortDependent, F::AddressAndPortDependent, preserve(true));
        nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), T0);
        nat.translate_outbound(addr("10.0.0.2:5000"), addr("192.0.2.9:6000"), T0);
        assert!(nat.translate_inbound(addr("192.0.2.9:6000"), 5000, T0).is_some());
        assert!(nat.translate_inbound(addr("192.0.2.66:6000"), 5000, T0).is_none());
    }

    // ---- Tuple overloading, occupied ports, forwards ----

    const STUN1: &str = "198.51.100.2:3478";
    const STUN2: &str = "198.51.100.3:3478";
    const PEER: &str = "198.51.100.12:41641";

    fn tuple_nat() -> Nat {
        nat(M::AddressAndPortDependent, F::AddressAndPortDependent, preserve_with(Overload::Tuple))
    }

    #[test]
    fn tuple_overload_lets_two_hosts_share_a_port() {
        let mut nat = tuple_nat();
        let a = nat.translate_outbound(addr("10.0.0.2:41641"), addr(STUN1), T0).unwrap();
        let b = nat.translate_outbound(addr("10.0.0.3:41641"), addr(STUN2), T0).unwrap();
        assert_eq!((a.port(), b.port()), (41641, 41641));
        // The remote alone decides who gets an inbound packet.
        assert_eq!(nat.translate_inbound(addr(STUN1), 41641, T0), Some(addr("10.0.0.2:41641")));
        assert_eq!(nat.translate_inbound(addr(STUN2), 41641, T0), Some(addr("10.0.0.3:41641")));
    }

    #[test]
    fn tuple_overload_falls_back_only_for_the_contended_remote() {
        let mut nat = tuple_nat();
        nat.translate_outbound(addr("10.0.0.3:41641"), addr(STUN1), T0);
        let clash = nat.translate_outbound(addr("10.0.0.2:41641"), addr(STUN1), T0).unwrap();
        let fresh = nat.translate_outbound(addr("10.0.0.2:41641"), addr(PEER), T0).unwrap();
        assert_ne!(clash.port(), 41641, "same remote, same port: must fall back");
        assert_eq!(fresh.port(), 41641, "a remote nobody uses gets the preserved port");
    }

    #[test]
    #[should_panic(expected = "tuple overloading")]
    fn tuple_overload_needs_apdm_and_apdf() {
        nat(M::AddressAndPortDependent, F::EndpointIndependent, preserve_with(Overload::Tuple));
    }

    #[test]
    fn occupied_port_is_pinned_and_blocks_only_its_tuple() {
        // A neighbor's app on :41641 already talks to both STUN servers. Our
        // host sees fallback ports from STUN (looks like a hard NAT), but its
        // peer gets 41641: exactly the case Tailscale's local-port guess wins.
        let mut nat = tuple_nat();
        for r in [STUN1, STUN2] {
            assert!(nat.occupy(addr("10.0.0.99:41641"), addr(r), 41641));
        }
        let later = secs(10_000);
        let s1 = nat.translate_outbound(addr("10.0.0.2:41641"), addr(STUN1), later).unwrap();
        let s2 = nat.translate_outbound(addr("10.0.0.2:41641"), addr(STUN2), later).unwrap();
        let peer = nat.translate_outbound(addr("10.0.0.2:41641"), addr(PEER), later).unwrap();
        assert!(s1.port() != 41641 && s2.port() != 41641 && s1 != s2);
        assert_eq!(peer.port(), 41641);
        assert_eq!(nat.translate_inbound(addr(STUN1), 41641, later), Some(addr("10.0.0.99:41641")));
    }

    #[test]
    fn occupy_rejects_states_the_nat_could_not_reach() {
        let mut nat = nat(M::AddressAndPortDependent, F::AddressAndPortDependent, preserve(false));
        assert!(nat.occupy(addr("10.0.0.99:41641"), addr(STUN1), 41641));
        assert!(!nat.occupy(addr("10.0.0.99:41641"), addr(STUN1), 41641), "duplicate");
        assert!(!nat.occupy(addr("10.0.0.98:41641"), addr(STUN2), 41641), "no overloading here");
        nat.add_forward(5000, addr("10.0.0.2:5000"));
        assert!(!nat.occupy(addr("10.0.0.99:5000"), addr(STUN1), 5000), "forwarded elsewhere");
    }

    fn forward_nat() -> Nat {
        let mut nat = nat(M::AddressAndPortDependent, F::AddressAndPortDependent, PortAllocation::Sequential { step: 1 });
        nat.add_forward(41641, addr("10.0.0.2:41641"));
        nat
    }

    #[test]
    fn port_forward_admits_strangers_and_replies_keep_the_port() {
        let mut nat = forward_nat();
        let stun = nat.translate_outbound(addr("10.0.0.2:41641"), addr(STUN1), T0).unwrap();
        assert_eq!(stun.port(), 40000, "outbound flows still use the allocator");
        assert_eq!(nat.translate_inbound(addr(PEER), 41641, T0), Some(addr("10.0.0.2:41641")));
        let reply = nat.translate_outbound(addr("10.0.0.2:41641"), addr(PEER), T0).unwrap();
        assert_eq!(reply.port(), 41641, "conntrack-like: the reply leaves from the forwarded port");
        assert!(nat.translate_inbound(addr(PEER), 41642, T0).is_none());
    }

    #[test]
    fn forwarded_port_is_never_given_to_others() {
        let mut nat = Nat::new(
            NatConfig {
                ports: PortAllocation::Sequential { step: 1 },
                port_range: (41641, 41642),
                ..NatConfig::default()
            },
            PUBLIC,
        );
        nat.add_forward(41641, addr("10.0.0.2:41641"));
        let a = nat.translate_outbound(addr("10.0.0.3:5000"), addr(STUN1), T0).unwrap();
        assert_eq!(a.port(), 41642);
        assert!(nat.translate_outbound(addr("10.0.0.3:5001"), addr(STUN1), T0).is_none());
    }

    // ---- Timeouts (RFC 4787 REQ-5, REQ-6) ----

    fn timeout_nat(inbound_refresh: bool) -> Nat {
        Nat::new(
            NatConfig {
                mapping: M::EndpointIndependent,
                filtering: F::EndpointIndependent,
                timeout: secs(30),
                inbound_refresh,
                port_range: (40000, 40099),
                ..NatConfig::default()
            },
            PUBLIC,
        )
    }

    #[test]
    fn idle_mapping_expires() {
        let mut nat = timeout_nat(false);
        let a = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), T0);
        assert!(nat.translate_inbound(addr("198.51.100.7:3478"), a.unwrap().port(), secs(29)).is_some());
        assert!(nat.translate_inbound(addr("198.51.100.7:3478"), a.unwrap().port(), secs(31)).is_none());
        let b = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), secs(31));
        assert_ne!(a, b, "a fresh mapping gets the next sequential port");
    }

    #[test]
    fn outbound_traffic_refreshes_mapping() {
        let mut nat = timeout_nat(false);
        let a = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), T0);
        let b = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), secs(20));
        let c = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), secs(40));
        assert_eq!(a, b);
        assert_eq!(b, c);
    }

    #[test]
    fn inbound_refresh_is_configurable() {
        for (refresh, alive_at_40) in [(false, false), (true, true)] {
            let mut nat = timeout_nat(refresh);
            let p = nat
                .translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"), T0)
                .unwrap()
                .port();
            nat.translate_inbound(addr("198.51.100.7:3478"), p, secs(20));
            let got = nat.translate_inbound(addr("198.51.100.7:3478"), p, secs(40));
            assert_eq!(got.is_some(), alive_at_40, "inbound_refresh = {refresh}");
        }
    }

    #[test]
    fn expired_ports_are_reused() {
        let mut nat = Nat::new(
            NatConfig {
                port_range: (40000, 40000),
                timeout: secs(30),
                ..NatConfig::default()
            },
            PUBLIC,
        );
        assert!(nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:1"), T0).is_some());
        assert!(nat.translate_outbound(addr("10.0.0.3:5000"), addr("198.51.100.7:1"), secs(1)).is_none());
        assert!(nat.translate_outbound(addr("10.0.0.3:5000"), addr("198.51.100.7:1"), secs(31)).is_some());
    }
}
