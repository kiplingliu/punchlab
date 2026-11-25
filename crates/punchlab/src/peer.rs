//! The reference peer: a minimal, library-independent hole puncher.
//!
//! 1. Learn our public address from STUN (and, with `predict`, from the
//!    alternate STUN IP too, which reveals whether our NAT's mapping varies by
//!    destination and by how much).
//! 2. Swap addresses with the other peer through the signaling server.
//! 3. Both sides spray PUNCH packets at every candidate address of the other.
//!    Any PUNCH that gets through is answered with an ACK; receiving an ACK
//!    means both directions work. A PUNCH from an address we didn't know is
//!    added as a candidate ("peer-reflexive", as in ICE), so only *one* side
//!    has to guess right.
//! 4. If nothing gets through in time, fall back to relaying via the
//!    signaling server.
//!
//! The peer is configured entirely through the `PUNCHLAB_*` environment
//! variables that the runner sets, and prints one JSON line as its result.
//! It is a normal app under test: the runner treats it like any other.

use crate::stun::{self, Change};
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// How far beyond the last observed port to guess, for sequential NATs.
const PREDICT_WINDOW: i32 = 24;
/// Mapping deltas larger than this are treated as "not a stride".
const MAX_STRIDE: i32 = 16;
/// Time reserved at the end for the relay fallback.
const RELAY_BUDGET: Duration = Duration::from_millis(2000);
const ROUND_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Strategy {
    /// Only try the address STUN reported.
    Basic,
    /// Also guess the ports a predictable symmetric NAT will use.
    Predict,
}

impl std::fmt::Display for Strategy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Strategy::Basic => "basic",
            Strategy::Predict => "predict",
        })
    }
}

/// Everything the peer needs, read from the environment.
#[derive(Debug, Clone)]
pub struct PeerEnv {
    pub stun: SocketAddrV4,
    pub stun_alt: SocketAddrV4,
    pub signal: SocketAddrV4,
    pub session: String,
    pub id: String,
    pub strategy: Strategy,
    pub timeout: Duration,
    pub port: u16,
}

impl PeerEnv {
    pub fn from_env() -> Result<Self> {
        fn var(k: &str) -> Result<String> {
            std::env::var(k).with_context(|| format!("missing env var {k}"))
        }
        fn addr(k: &str) -> Result<SocketAddrV4> {
            var(k)?.parse().with_context(|| format!("bad address in {k}"))
        }
        Ok(PeerEnv {
            stun: addr("PUNCHLAB_STUN")?,
            stun_alt: addr("PUNCHLAB_STUN_ALT")?,
            signal: addr("PUNCHLAB_SIGNAL")?,
            session: var("PUNCHLAB_SESSION")?,
            id: var("PUNCHLAB_ROLE")?,
            strategy: match std::env::var("PUNCHLAB_STRATEGY").as_deref() {
                Ok("predict") => Strategy::Predict,
                _ => Strategy::Basic,
            },
            timeout: Duration::from_millis(var("PUNCHLAB_TIMEOUT_MS")?.parse()?),
            port: std::env::var("PUNCHLAB_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(0),
        })
    }
}

/// What a peer tells the other peer about itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub local: SocketAddrV4,
    pub mapped: SocketAddrV4,
    pub mapped_alt: Option<SocketAddrV4>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CandidateKind {
    Mapped,
    MappedAlt,
    PreserveGuess,
    StrideGuess,
    Reflexive,
}

/// The final JSON line. `connected`, `direct` and `time_ms` are the app
/// contract; the rest is extra detail for analysis.
#[derive(Debug, Serialize)]
pub struct Report {
    pub connected: bool,
    pub direct: bool,
    pub time_ms: u64,
    pub strategy: Strategy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote: Option<SocketAddrV4>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_kind: Option<CandidateKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapped: Option<SocketAddrV4>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapped_alt: Option<SocketAddrV4>,
    pub candidates: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Which addresses to try for the other peer, in order.
pub fn candidates(strategy: Strategy, peer: &PeerInfo) -> Vec<(SocketAddrV4, CandidateKind)> {
    let mut c = vec![(peer.mapped, CandidateKind::Mapped)];
    if strategy == Strategy::Predict
        && let Some(alt) = peer.mapped_alt.filter(|a| *a != peer.mapped) {
            c.push((alt, CandidateKind::MappedAlt));
            // The peer's mapping changes per destination: it will open a new
            // one toward us, and we must guess its port.
            let ip = *peer.mapped.ip();
            // Port-preserving NATs reuse the local port when they can.
            c.push((SocketAddrV4::new(ip, peer.local.port()), CandidateKind::PreserveGuess));
            // Sequential NATs continue from the last port in steps of `delta`.
            let delta = alt.port() as i32 - peer.mapped.port() as i32;
            let stride = if delta != 0 && delta.abs() <= MAX_STRIDE { delta } else { 1 };
            for k in 1..=PREDICT_WINDOW {
                let p = alt.port() as i32 + k * stride;
                if (1..=65535).contains(&p) {
                    c.push((SocketAddrV4::new(ip, p as u16), CandidateKind::StrideGuess));
                }
            }
        }
    let mut seen = std::collections::HashSet::new();
    c.retain(|(a, _)| seen.insert(*a));
    c
}

/// Run the peer and print its report. Returns whether it connected.
pub fn run(env: &PeerEnv) -> bool {
    let start = Instant::now();
    let mut report = Report {
        connected: false,
        direct: false,
        time_ms: 0,
        strategy: env.strategy,
        remote: None,
        remote_kind: None,
        mapped: None,
        mapped_alt: None,
        candidates: 0,
        error: None,
    };
    if let Err(e) = attempt(env, start, &mut report) {
        eprintln!("peer {}: {e:#}", env.id);
        report.error = Some(format!("{e:#}"));
    }
    // `attempt` records the moment of connection; otherwise report how long
    // we tried.
    if !report.connected {
        report.time_ms = start.elapsed().as_millis() as u64;
    }
    println!("{}", serde_json::to_string(&report).unwrap());
    report.connected
}

fn local_ip_toward(dst: SocketAddrV4) -> Result<std::net::Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0")?;
    s.connect(dst)?;
    match s.local_addr()? {
        SocketAddr::V4(a) => Ok(*a.ip()),
        _ => bail!("no IPv4 route"),
    }
}

fn attempt(env: &PeerEnv, start: Instant, report: &mut Report) -> Result<()> {
    let deadline = start + env.timeout;
    let direct_deadline = (deadline - RELAY_BUDGET).max(start + Duration::from_secs(1));
    let sock = UdpSocket::bind(("0.0.0.0", env.port))?;
    let local = SocketAddrV4::new(local_ip_toward(env.stun)?, sock.local_addr()?.port());

    // 1. STUN
    let mapped = stun::binding(&sock, env.stun, Change::NONE, Duration::from_secs(2))?
        .ok_or_else(|| anyhow!("no STUN response from {}", env.stun))?
        .mapped;
    report.mapped = Some(mapped);
    let mapped_alt = match env.strategy {
        Strategy::Predict => stun::binding(&sock, env.stun_alt, Change::NONE, Duration::from_secs(2))?.map(|r| r.mapped),
        Strategy::Basic => None,
    };
    report.mapped_alt = mapped_alt;
    eprintln!("peer {}: local {local} mapped {mapped} alt {mapped_alt:?}", env.id);

    // 2. Signaling
    let mut tcp = TcpStream::connect_timeout(&env.signal.into(), Duration::from_secs(3)).context("connect to signal server")?;
    let me = PeerInfo { local, mapped, mapped_alt };
    writeln!(tcp, "{}", json!({"type": "hello", "session": env.session, "id": env.id, "info": me}))?;
    let lines = spawn_line_reader(tcp.try_clone()?);
    let peer: PeerInfo = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let msg = lines.recv_timeout(left).map_err(|_| anyhow!("timed out waiting for the other peer"))?;
        if msg["type"] == "peer" {
            break serde_json::from_value(msg["info"].clone())?;
        }
    };
    eprintln!("peer {}: other peer {peer:?}", env.id);

    // 3. Punch
    let mut cands = candidates(env.strategy, &peer);
    report.candidates = cands.len();
    let punch = format!("PUNCHLAB PUNCH {} {}", env.session, env.id).into_bytes();
    let ack = format!("PUNCHLAB ACK {} {}", env.session, env.id).into_bytes();
    let from_peer = |data: &[u8], kind: &str| -> bool {
        let s = String::from_utf8_lossy(data);
        let mut f = s.split(' ');
        f.next() == Some("PUNCHLAB") && f.next() == Some(kind) && f.next() == Some(&env.session) && f.next() != Some(&env.id)
    };
    sock.set_read_timeout(Some(Duration::from_millis(10)))?;
    let mut buf = [0u8; 1500];
    let mut next_round = Instant::now();
    let mut remote = None;
    while remote.is_none() && Instant::now() < direct_deadline {
        if Instant::now() >= next_round {
            for (c, _) in &cands {
                let _ = sock.send_to(&punch, c);
            }
            next_round += ROUND_INTERVAL;
        }
        let Ok((n, SocketAddr::V4(src))) = sock.recv_from(&mut buf) else {
            continue;
        };
        if from_peer(&buf[..n], "PUNCH") {
            let _ = sock.send_to(&ack, src);
            if !cands.iter().any(|(a, _)| *a == src) {
                eprintln!("peer {}: reflexive candidate {src}", env.id);
                cands.insert(0, (src, CandidateKind::Reflexive));
            }
        } else if from_peer(&buf[..n], "ACK") {
            remote = Some(src);
        }
    }

    if let Some(remote) = remote {
        report.connected = true;
        report.direct = true;
        report.remote = Some(remote);
        report.remote_kind = cands.iter().find(|(a, _)| *a == remote).map(|(_, k)| *k);
        report.time_ms = start.elapsed().as_millis() as u64;
        // Keep confirming for a moment so the other side gets its ACK too.
        let linger = Instant::now() + Duration::from_millis(1000);
        while Instant::now() < linger {
            let _ = sock.send_to(&ack, remote);
            if let Ok((n, SocketAddr::V4(src))) = sock.recv_from(&mut buf)
                && from_peer(&buf[..n], "PUNCH") {
                    let _ = sock.send_to(&ack, src);
                }
            std::thread::sleep(Duration::from_millis(40));
        }
        return Ok(());
    }

    // 4. Relay fallback through the signaling server.
    eprintln!("peer {}: direct failed, trying relay", env.id);
    writeln!(tcp, "{}", json!({"type": "relay", "data": "ping"}))?;
    while let Ok(msg) = lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        match msg["data"].as_str() {
            Some("ping") => {
                writeln!(tcp, "{}", json!({"type": "relay", "data": "pong"}))?;
                report.connected = true;
                report.time_ms = start.elapsed().as_millis() as u64;
                break;
            }
            Some("pong") => {
                report.connected = true;
                report.time_ms = start.elapsed().as_millis() as u64;
                break;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Read JSON lines on a background thread so the main loop can use timeouts.
fn spawn_line_reader(stream: TcpStream) -> mpsc::Receiver<Value> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stream).lines() {
            let Ok(line) = line else { break };
            if let Ok(v) = serde_json::from_str(&line)
                && tx.send(v).is_err() {
                    break;
                }
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    #[test]
    fn basic_only_tries_mapped() {
        let info = PeerInfo {
            local: a("10.0.1.2:5000"),
            mapped: a("198.51.100.11:40000"),
            mapped_alt: Some(a("198.51.100.11:40001")),
        };
        assert_eq!(candidates(Strategy::Basic, &info).len(), 1);
    }

    #[test]
    fn predict_skips_guessing_for_stable_mappings() {
        let info = PeerInfo {
            local: a("10.0.1.2:5000"),
            mapped: a("198.51.100.11:5000"),
            mapped_alt: Some(a("198.51.100.11:5000")),
        };
        assert_eq!(candidates(Strategy::Predict, &info), vec![(info.mapped, CandidateKind::Mapped)]);
    }

    #[test]
    fn predict_follows_the_stride() {
        let info = PeerInfo {
            local: a("10.0.1.2:5000"),
            mapped: a("198.51.100.11:40000"),
            mapped_alt: Some(a("198.51.100.11:40002")),
        };
        let c = candidates(Strategy::Predict, &info);
        assert_eq!(c[0].0, a("198.51.100.11:40000"));
        assert_eq!(c[1].0, a("198.51.100.11:40002"));
        assert_eq!(c[2], (a("198.51.100.11:5000"), CandidateKind::PreserveGuess));
        assert_eq!(c[3].0, a("198.51.100.11:40004"));
        assert_eq!(c[4].0, a("198.51.100.11:40006"));
        assert_eq!(c.len(), 3 + PREDICT_WINDOW as usize);
    }
}
