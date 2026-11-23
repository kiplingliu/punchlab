//! Pure NAT logic: no sockets, no packets.
//!
//! The only question this crate answers is: "a host inside the NAT is sending
//! to some remote address — which public address/port should the NAT use?"
//! Everything here can be tested with plain `cargo test`.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};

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

/// Identifies one mapping. Two outgoing flows with equal keys reuse the same
/// public port; different keys get different public ports.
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

/// A NAT with one public IP. For now it hands out ports sequentially
/// starting at 40000; other port allocators come later (plan step 5).
pub struct Nat {
    behavior: MappingBehavior,
    public_ip: Ipv4Addr,
    next_port: u16,
    mappings: HashMap<MappingKey, u16>,
}

impl Nat {
    pub fn new(behavior: MappingBehavior, public_ip: Ipv4Addr) -> Self {
        Nat {
            behavior,
            public_ip,
            next_port: 40000,
            mappings: HashMap::new(),
        }
    }

    /// A packet is leaving from `internal` to `remote`. Return the public
    /// address it should appear to come from, creating a mapping if needed.
    pub fn translate_outbound(
        &mut self,
        internal: SocketAddrV4,
        remote: SocketAddrV4,
    ) -> SocketAddrV4 {
        let key = mapping_key(self.behavior, internal, remote);
        let port = *self.mappings.entry(key).or_insert_with(|| {
            let p = self.next_port;
            self.next_port += 1;
            p
        });
        SocketAddrV4::new(self.public_ip, port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Small helper so tests read like "10.0.0.2:5000".
    fn addr(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    const PUBLIC: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

    #[test]
    fn same_flow_reuses_mapping() {
        let mut nat = Nat::new(MappingBehavior::AddressAndPortDependent, PUBLIC);
        let a = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"));
        let b = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"));
        assert_eq!(a, b);
        assert_eq!(*a.ip(), PUBLIC);
    }

    #[test]
    fn endpoint_independent_shares_port_across_destinations() {
        let mut nat = Nat::new(MappingBehavior::EndpointIndependent, PUBLIC);
        let to_stun = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"));
        let to_peer = nat.translate_outbound(addr("10.0.0.2:5000"), addr("192.0.2.9:6000"));
        assert_eq!(
            to_stun, to_peer,
            "EIM: the peer must see the same port STUN saw"
        );
    }

    #[test]
    fn address_dependent_splits_on_ip_only() {
        let mut nat = Nat::new(MappingBehavior::AddressDependent, PUBLIC);
        let p1 = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"));
        let p2 = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:9999"));
        let p3 = nat.translate_outbound(addr("10.0.0.2:5000"), addr("192.0.2.9:3478"));
        assert_eq!(p1, p2, "same remote IP, different port -> same mapping");
        assert_ne!(p1, p3, "different remote IP -> new mapping");
    }

    #[test]
    fn address_and_port_dependent_splits_on_port() {
        let mut nat = Nat::new(MappingBehavior::AddressAndPortDependent, PUBLIC);
        let p1 = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"));
        let p2 = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:9999"));
        assert_ne!(
            p1, p2,
            "symmetric NAT: different remote port -> new mapping"
        );
    }

    #[test]
    fn different_internal_hosts_never_share() {
        let mut nat = Nat::new(MappingBehavior::EndpointIndependent, PUBLIC);
        let a = nat.translate_outbound(addr("10.0.0.2:5000"), addr("198.51.100.7:3478"));
        let b = nat.translate_outbound(addr("10.0.0.3:5000"), addr("198.51.100.7:3478"));
        assert_ne!(a, b);
    }
}
