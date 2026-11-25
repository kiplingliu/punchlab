//! PunchLab: test peer-to-peer hole punching across emulated NATs.
//!
//! * [`ns`]: rootless sandbox and network namespaces
//! * [`topology`]: the virtual network (hosts, routers, WAN)
//! * [`router`]: the userspace NAT (TUN + [`punchlab_nat`])
//! * [`stun`], [`signal`]: services on the WAN
//! * [`peer`]: the reference hole-punching peer
//! * [`probe`]: RFC 5780 NAT behavior discovery
//! * [`runner`]: the matrix runner and reports
//! * [`config`]: the TOML config file

pub mod config;
pub mod ns;
pub mod packet;
pub mod peer;
pub mod probe;
pub mod router;
pub mod runner;
pub mod signal;
pub mod stun;
pub mod topology;
