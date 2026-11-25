//! The userspace NAT: a thread that reads packets from a TUN device inside a
//! router namespace, translates them with [`punchlab_nat::Nat`], and writes
//! them back.
//!
//! Routing in the router namespace (set up by `topology`) sends everything
//! that arrives on `lan0` or `wan0` into `tun0` instead of forwarding it, so
//! this loop sees both directions on one file descriptor.

use crate::ns::NsHandle;
use crate::packet;
use anyhow::{Context, Result};
use punchlab_nat::Nat;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Instant;

pub const TUN_NAME: &str = "tun0";

/// Open (creating if needed) a TUN device in the calling thread's netns.
pub fn open_tun(name: &str) -> Result<File> {
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    #[repr(C)]
    struct IfReq {
        name: [u8; libc::IFNAMSIZ],
        flags: libc::c_short,
        _pad: [u8; 22],
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .context("open /dev/net/tun")?;
    let mut req = IfReq {
        name: [0; libc::IFNAMSIZ],
        flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short,
        _pad: [0; 22],
    };
    req.name[..name.len()].copy_from_slice(name.as_bytes());
    if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut req) } < 0 {
        return Err(std::io::Error::last_os_error()).context("TUNSETIFF");
    }
    Ok(file)
}

/// Counters reported when a NAT thread stops.
#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct NatStats {
    pub outbound: u64,
    pub inbound: u64,
    pub dropped_inbound: u64,
    pub dropped_other: u64,
    pub mappings_created: u64,
}

pub struct NatHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<NatStats>>>,
}

impl NatHandle {
    /// Start a NAT thread in the namespace `ns`. Returns once `tun0` exists,
    /// so the caller can bring it up and route into it.
    pub fn start(
        ns: NsHandle,
        nat: Nat,
        lan: (Ipv4Addr, u8),
        mut log: Option<File>,
    ) -> Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let thread = ns.spawn("nat", move || {
            let tun = match open_tun(TUN_NAME) {
                Ok(t) => {
                    tx.send(Ok(())).ok();
                    t
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    tx.send(Err(e)).ok();
                    anyhow::bail!(msg);
                }
            };
            if let Some(log) = log.as_mut() {
                writeln!(log, "# public {}  config {:?}", nat.public_ip(), nat.config()).ok();
                for m in nat.mappings() {
                    writeln!(log, "# occupied {}:{} -> {}:{} as {}", m.key.internal.ip(), m.key.internal.port(),
                        m.key.remote_ip.map_or("*".into(), |i| i.to_string()),
                        m.key.remote_port.map_or("*".into(), |p| p.to_string()), m.public).ok();
                }
            }
            nat_loop(tun, nat, lan, &stop2, log)
        });
        rx.recv().context("NAT thread died")??;
        Ok(NatHandle {
            stop,
            thread: Some(thread),
        })
    }

    pub fn stop(&mut self) -> Option<NatStats> {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take()?.join().ok()?.ok()
    }
}

impl Drop for NatHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn in_subnet(ip: Ipv4Addr, (net, prefix): (Ipv4Addr, u8)) -> bool {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    u32::from(ip) & mask == u32::from(net) & mask
}

fn nat_loop(
    mut tun: File,
    mut nat: Nat,
    lan: (Ipv4Addr, u8),
    stop: &AtomicBool,
    mut log: Option<File>,
) -> Result<NatStats> {
    let public_ip = nat.public_ip();
    let start = Instant::now();
    let mut stats = NatStats::default();
    let mut buf = vec![0u8; 65536];
    let mut pfd = libc::pollfd {
        fd: tun.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    macro_rules! log {
        ($($arg:tt)*) => {
            if let Some(l) = log.as_mut() {
                let t = start.elapsed().as_secs_f64();
                let _ = write!(l, "{t:9.3} ");
                let _ = writeln!(l, $($arg)*);
            }
        };
    }

    while !stop.load(Ordering::Relaxed) {
        // Wake up regularly to notice `stop`.
        if unsafe { libc::poll(&mut pfd, 1, 100) } <= 0 {
            continue;
        }
        let n = match tun.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("read tun"),
        };
        let pkt = &mut buf[..n];
        let Some(udp) = packet::parse_udp(pkt) else {
            stats.dropped_other += 1;
            continue;
        };
        let now = start.elapsed();

        if in_subnet(*udp.src.ip(), lan) {
            if *udp.dst.ip() == public_ip || in_subnet(*udp.dst.ip(), lan) {
                // Hairpinning is out of scope.
                stats.dropped_other += 1;
                continue;
            }
            let before = nat.mappings_created();
            let Some(public) = nat.translate_outbound(udp.src, udp.dst, now) else {
                log!("exhausted {} -> {}", udp.src, udp.dst);
                stats.dropped_other += 1;
                continue;
            };
            if nat.mappings_created() > before {
                stats.mappings_created += 1;
                log!("map  {} -> {} as {}", udp.src, udp.dst, public);
            }
            packet::rewrite(pkt, &udp, public, udp.dst);
            stats.outbound += 1;
        } else if *udp.dst.ip() == public_ip {
            match nat.translate_inbound(udp.src, udp.dst.port(), now) {
                Some(internal) => {
                    packet::rewrite(pkt, &udp, udp.src, internal);
                    stats.inbound += 1;
                }
                None => {
                    log!("drop {} -> {}", udp.src, udp.dst);
                    stats.dropped_inbound += 1;
                    continue;
                }
            }
        } else {
            stats.dropped_other += 1;
            continue;
        }

        if let Err(e) = tun.write_all(pkt) {
            log!("write error: {e}");
        }
    }
    log!("stats {stats:?}");
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnet_matching() {
        let lan = (Ipv4Addr::new(10, 0, 1, 0), 24);
        assert!(in_subnet(Ipv4Addr::new(10, 0, 1, 2), lan));
        assert!(!in_subnet(Ipv4Addr::new(10, 0, 2, 2), lan));
        assert!(in_subnet(Ipv4Addr::new(8, 8, 8, 8), (Ipv4Addr::UNSPECIFIED, 0)));
    }
}
