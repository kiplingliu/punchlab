//! Builds the virtual network for one experiment:
//!
//! ```text
//!   host1 (10.0.1.2) ── lan0 [router1 NAT] wan0 (198.51.100.11) ──┐
//!                                                                 ├─ br0 [wan] 198.51.100.1  signal
//!   host2 (10.0.2.2) ── lan0 [router2 NAT] wan0 (198.51.100.12) ──┘          198.51.100.2  STUN
//!                                                                            198.51.100.3  STUN (alt)
//!                                                                            198.51.100.4  app services
//! ```
//!
//! Every box is its own network namespace. Namespace names start with a
//! prefix so several topologies can exist side by side (parallel trials).

use crate::ns::NetNs;
use crate::router::{NatHandle, NatStats, TUN_NAME};
use anyhow::{Context, Result};
use punchlab_nat::{Nat, NatConfig};
use std::fs::File;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;

pub const SIGNAL_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
pub const STUN_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
pub const STUN_ALT_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 3);
/// Where app-specific servers (`[[app.service]]`) listen.
pub const SERVICE_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 4);
pub const STUN_PORT: u16 = 3478;
pub const STUN_ALT_PORT: u16 = 3479;
pub const SIGNAL_PORT: u16 = 7000;

pub fn stun_addr() -> SocketAddrV4 {
    SocketAddrV4::new(STUN_IP, STUN_PORT)
}
pub fn stun_alt_addr() -> SocketAddrV4 {
    SocketAddrV4::new(STUN_ALT_IP, STUN_PORT)
}
pub fn signal_addr() -> SocketAddrV4 {
    SocketAddrV4::new(SIGNAL_IP, SIGNAL_PORT)
}

/// Like any real home router, drop unsolicited traffic from the WAN to the
/// router itself. Besides realism this matters for kernel NAT: an unsolicited
/// hole-punching packet that is *accepted* locally gets a confirmed conntrack
/// entry, and the router's own outbound packet for the same 5-tuple then
/// clashes with it and is silently given a different source port.
const INPUT_FIREWALL: &str = "chain input { type filter hook input priority filter; policy accept;\n\
       iifname \"wan0\" ct state new drop\n\
     }";

/// What kind of NAT a router runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouterSpec {
    /// PunchLab's own NAT, configured per RFC 4787.
    Userspace(UserspaceSpec),
    /// The Linux kernel's nftables masquerade, for comparison.
    Kernel(Masquerade),
}

/// PunchLab's own NAT: its rules plus state that depends on the LAN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserspaceSpec {
    pub nat: NatConfig,
    /// Public ports forwarded to the same port on the site's host.
    pub forwards: Vec<u16>,
    /// Mappings held by a neighbor ([`NEIGHBOR_HOST`]) from the start.
    pub occupied: Vec<Occupied>,
}

/// One pre-existing mapping: the neighbor's `port` talked to `remote` and
/// was given public `port`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Occupied {
    pub port: u16,
    pub remote: SocketAddrV4,
}

/// Last octet of the fictitious neighbor behind each NAT that holds the
/// `occupied` mappings (10.0.i.99). Nothing runs there; packets for it die.
pub const NEIGHBOR_HOST: u8 = 99;

impl From<NatConfig> for UserspaceSpec {
    fn from(nat: NatConfig) -> Self {
        UserspaceSpec { nat, forwards: Vec::new(), occupied: Vec::new() }
    }
}

impl UserspaceSpec {
    /// Build the NAT for a site whose host is `host_ip`. Fails if an
    /// `occupied` entry contradicts the NAT's own rules.
    pub fn build(&self, public_ip: Ipv4Addr, host_ip: Ipv4Addr) -> Result<Nat> {
        let mut nat = Nat::new(self.nat.clone(), public_ip);
        for &port in &self.forwards {
            nat.add_forward(port, SocketAddrV4::new(host_ip, port));
        }
        let o = host_ip.octets();
        let neighbor = Ipv4Addr::new(o[0], o[1], o[2], NEIGHBOR_HOST);
        for occ in &self.occupied {
            if !nat.occupy(SocketAddrV4::new(neighbor, occ.port), occ.remote, occ.port) {
                anyhow::bail!(
                    "occupied port {} toward {} is impossible on this NAT (forwarded, or taken in a way its overload mode forbids)",
                    occ.port,
                    occ.remote
                );
            }
        }
        Ok(nat)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Masquerade {
    Default,
    Random,
    FullyRandom,
    Persistent,
}

pub struct Host {
    pub ns: NetNs,
    pub ip: Ipv4Addr,
}

pub struct Router {
    pub ns: NetNs,
    pub public_ip: Ipv4Addr,
    nat: Option<NatHandle>,
}

pub struct Topology {
    // Field order matters for Drop: NAT threads stop (in Drop::drop) before
    // the namespaces are deleted.
    pub hosts: Vec<Host>,
    pub routers: Vec<Router>,
    pub wan: NetNs,
}

impl Topology {
    /// Build a WAN with one router + host per spec. If `log_dir` is given,
    /// each userspace NAT writes its mapping log to `nat-<i>.log` there.
    pub fn build(prefix: &str, specs: &[RouterSpec], log_dir: Option<&Path>) -> Result<Self> {
        let wan = NetNs::create(&format!("{prefix}-wan"))?;
        wan.ip(&[
            "link add name br0 type bridge",
            "link set br0 up",
            &format!("addr add {SIGNAL_IP}/24 dev br0"),
            &format!("addr add {STUN_IP}/24 dev br0"),
            &format!("addr add {STUN_ALT_IP}/24 dev br0"),
            &format!("addr add {SERVICE_IP}/24 dev br0"),
        ])?;

        let mut topo = Topology {
            hosts: Vec::new(),
            routers: Vec::new(),
            wan,
        };
        for (i, spec) in specs.iter().enumerate() {
            let idx = i + 1;
            let log = match log_dir {
                Some(d) => Some(File::create(d.join(format!("nat-{idx}.log")))?),
                None => None,
            };
            let (router, host) = topo
                .add_site(prefix, idx, spec, log)
                .with_context(|| format!("building site {idx} ({spec:?})"))?;
            topo.routers.push(router);
            topo.hosts.push(host);
        }
        Ok(topo)
    }

    fn add_site(&self, prefix: &str, idx: usize, spec: &RouterSpec, log: Option<File>) -> Result<(Router, Host)> {
        let r = NetNs::create(&format!("{prefix}-r{idx}"))?;
        let h = NetNs::create(&format!("{prefix}-h{idx}"))?;
        let public_ip = Ipv4Addr::new(198, 51, 100, 10 + idx as u8);
        let lan_net = Ipv4Addr::new(10, 0, idx as u8, 0);
        let gw = Ipv4Addr::new(10, 0, idx as u8, 1);
        let host_ip = Ipv4Addr::new(10, 0, idx as u8, 2);

        self.wan.ip(&[
            &format!("link add name w{idx} type veth peer name wan0 netns {}", r.name),
            &format!("link set w{idx} master br0"),
            &format!("link set w{idx} up"),
        ])?;
        r.ip(&[
            &format!("link add name lan0 type veth peer name eth0 netns {}", h.name),
            &format!("addr add {public_ip}/24 dev wan0"),
            &format!("addr add {gw}/24 dev lan0"),
            "link set wan0 up",
            "link set lan0 up",
        ])?;
        h.ip(&[
            &format!("addr add {host_ip}/24 dev eth0"),
            "link set eth0 up",
            &format!("route add default via {gw}"),
        ])?;
        r.sysctl(&["net.ipv4.ip_forward=1"])?;

        let nat = match spec {
            RouterSpec::Userspace(spec) => {
                let nat = spec.build(public_ip, host_ip)?;
                let handle = NatHandle::start(r.handle()?, nat, (lan_net, 24), log)?;
                // Send UDP arriving from either side into the TUN instead of
                // forwarding it. The `local` table moves from priority 0 to
                // 100 so that even packets addressed to our own public IP go
                // to the NAT rather than the router's own stack.
                //
                // Matching only `ipproto udp` matters: the kernel answers ARP
                // only if a FIB lookup (with no protocol) says the target IP
                // is local, so a catch-all rule here would silence ARP.
                r.ip(&[
                    &format!("link set {TUN_NAME} up"),
                    &format!("route add default dev {TUN_NAME} table 100"),
                    "rule add pref 10 iif lan0 ipproto udp lookup 100",
                    "rule add pref 11 iif wan0 ipproto udp lookup 100",
                    "rule add pref 100 lookup local",
                    "rule del pref 0",
                ])?;
                // Packets the NAT writes back carry our own public IP as
                // source (accept_local) and arrive on an interface that isn't
                // their reverse path (rp_filter off).
                r.sysctl(&[
                    "net.ipv4.conf.all.rp_filter=0",
                    "net.ipv4.conf.default.rp_filter=0",
                    "net.ipv4.conf.lan0.rp_filter=0",
                    "net.ipv4.conf.wan0.rp_filter=0",
                    &format!("net.ipv4.conf.{TUN_NAME}.rp_filter=0"),
                    &format!("net.ipv4.conf.{TUN_NAME}.accept_local=1"),
                ])?;
                // UDP belongs to our NAT: keep conntrack away from it, or the
                // kernel may "fix" tuple clashes by rewriting our ports. Other
                // protocols (TCP for signaling, control planes, relays) go
                // through ordinary kernel masquerade.
                r.nft(&format!(
                    "table ip punchlab {{\n\
                       chain raw_pre {{ type filter hook prerouting priority raw; meta l4proto udp notrack; }}\n\
                       chain raw_out {{ type filter hook output priority raw; meta l4proto udp notrack; }}\n\
                       chain post {{ type nat hook postrouting priority srcnat; policy accept;\n\
                         oifname \"wan0\" meta l4proto != udp masquerade\n\
                       }}\n\
                       {INPUT_FIREWALL}\n\
                     }}\n"
                ))?;
                Some(handle)
            }
            RouterSpec::Kernel(mode) => {
                let flags = match mode {
                    Masquerade::Default => "",
                    Masquerade::Random => " random",
                    Masquerade::FullyRandom => " fully-random",
                    Masquerade::Persistent => " persistent",
                };
                r.nft(&format!(
                    "table ip punchlab {{\n\
                       chain post {{ type nat hook postrouting priority srcnat; policy accept;\n\
                         oifname \"wan0\" masquerade{flags}\n\
                       }}\n\
                       {INPUT_FIREWALL}\n\
                     }}\n"
                ))?;
                None
            }
        };

        Ok((
            Router { ns: r, public_ip, nat },
            Host { ns: h, ip: host_ip },
        ))
    }

    /// Stop all NAT threads and return their counters (index = site - 1).
    pub fn stop_nats(&mut self) -> Vec<Option<NatStats>> {
        self.routers
            .iter_mut()
            .map(|r| r.nat.as_mut().and_then(|n| n.stop()))
            .collect()
    }
}

impl Drop for Topology {
    fn drop(&mut self) {
        self.stop_nats();
    }
}
