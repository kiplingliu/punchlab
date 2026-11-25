//! NAT behavior discovery (RFC 5780 section 4) plus a port-allocation test.
//!
//! Runs from a host behind the NAT under test and reports what an outside
//! observer can actually see. `expected` says what a profile *should* look
//! like from outside, so the two can be compared.

use crate::stun::{self, Change};
use crate::topology::RouterSpec;
use anyhow::{Context, Result, anyhow};
use punchlab_nat::{FilteringBehavior, MappingBehavior, NatConfig, Overload, PortAllocation};
use serde::Serialize;
use std::net::{SocketAddrV4, UdpSocket};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Behavior {
    pub mapping: String,
    pub filtering: String,
    pub ports: String,
}

impl std::fmt::Display for Behavior {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:<5} {:<5} {}", self.mapping, self.filtering, self.ports)
    }
}

fn mapping_name(m: MappingBehavior) -> &'static str {
    match m {
        MappingBehavior::EndpointIndependent => "eim",
        MappingBehavior::AddressDependent => "adm",
        MappingBehavior::AddressAndPortDependent => "apdm",
    }
}

fn filtering_name(f: FilteringBehavior) -> &'static str {
    match f {
        FilteringBehavior::EndpointIndependent => "eif",
        FilteringBehavior::AddressDependent => "adf",
        FilteringBehavior::AddressAndPortDependent => "apdf",
    }
}

/// What the probe should observe for a profile, or `None` when we can't say
/// in advance (kernel NAT).
pub fn expected(spec: &RouterSpec) -> Option<Behavior> {
    let RouterSpec::Userspace(u) = spec else { return None };
    Some(expected_userspace(&u.nat))
}

fn expected_userspace(c: &NatConfig) -> Behavior {
    // A preserving NAT that overloads shows every destination the same port
    // (with tuple overloading: as long as nobody else uses that tuple, true
    // for the probe's fresh port), which is what endpoint-independent
    // mapping looks like.
    let mapping = match c.ports {
        PortAllocation::Preserve { overload: Overload::Endpoint | Overload::Tuple, .. } => {
            MappingBehavior::EndpointIndependent
        }
        _ => c.mapping,
    };
    Behavior {
        mapping: mapping_name(mapping).into(),
        filtering: filtering_name(c.filtering).into(),
        ports: match c.ports {
            PortAllocation::Preserve { .. } => "preserve".into(),
            PortAllocation::Sequential { step } => format!("sequential+{step}"),
            PortAllocation::Random => "random".into(),
        },
    }
}

/// Run the tests against the STUN server at `stun` (which must support
/// RFC 5780) from the calling thread's network namespace.
pub fn probe(stun: SocketAddrV4) -> Result<Behavior> {
    let wait = Duration::from_millis(1000);
    let fresh = || UdpSocket::bind("0.0.0.0:0").context("bind");

    // Mapping: does the public address change with the destination?
    let s = fresh()?;
    let r1 = stun::binding(&s, stun, Change::NONE, wait)?
        .ok_or_else(|| anyhow!("no STUN response at all (is UDP blocked?)"))?;
    let other = r1.other.ok_or_else(|| anyhow!("STUN server has no OTHER-ADDRESS"))?;
    let alt_ip_same_port = SocketAddrV4::new(*other.ip(), stun.port());
    let x2 = stun::binding(&s, alt_ip_same_port, Change::NONE, wait)?
        .ok_or_else(|| anyhow!("no response from {alt_ip_same_port}"))?
        .mapped;
    let mapping = if x2 == r1.mapped {
        "eim"
    } else {
        let x3 = stun::binding(&s, other, Change::NONE, wait)?
            .ok_or_else(|| anyhow!("no response from {other}"))?
            .mapped;
        if x3 == x2 { "adm" } else { "apdm" }
    };

    // Filtering: which unsolicited replies get through? A fresh socket, so
    // the mapping test above hasn't opened anything.
    let f = fresh()?;
    let filtering = if stun::binding(&f, stun, Change::BOTH, wait)?.is_some() {
        "eif"
    } else if stun::binding(&f, stun, Change::PORT, wait)?.is_some() {
        "adf"
    } else {
        "apdf"
    };

    // Port allocation: preserved? Otherwise, look at the stride between
    // mappings of several fresh sockets.
    let p = fresh()?;
    let local_port = p.local_addr()?.port();
    let mapped = stun::binding(&p, stun, Change::NONE, wait)?
        .ok_or_else(|| anyhow!("no STUN response"))?
        .mapped;
    let ports = if mapped.port() == local_port {
        "preserve".to_string()
    } else {
        let mut seen = Vec::new();
        for _ in 0..5 {
            let s = fresh()?;
            if let Some(r) = stun::binding(&s, stun, Change::NONE, wait)? {
                seen.push(r.mapped.port() as i32);
            }
        }
        let deltas: Vec<i32> = seen.windows(2).map(|w| w[1] - w[0]).collect();
        match deltas.first() {
            Some(&d) if d != 0 && d.abs() <= 64 && deltas.iter().all(|x| *x == d) => {
                format!("sequential{d:+}")
            }
            _ => "random".to_string(),
        }
    };

    Ok(Behavior {
        mapping: mapping.into(),
        filtering: filtering.into(),
        ports,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use punchlab_nat::Fallback;

    #[test]
    fn overloading_preserve_looks_endpoint_independent() {
        let c = NatConfig {
            mapping: MappingBehavior::AddressAndPortDependent,
            ports: PortAllocation::Preserve {
                overload: Overload::Endpoint,
                fallback: Fallback::Sequential,
            },
            ..NatConfig::default()
        };
        assert_eq!(expected_userspace(&c).mapping, "eim");
        let strict = NatConfig {
            ports: PortAllocation::Preserve {
                overload: Overload::None,
                fallback: Fallback::Sequential,
            },
            ..c
        };
        assert_eq!(expected_userspace(&strict).mapping, "apdm");
    }
}
