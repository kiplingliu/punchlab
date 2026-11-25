//! A small STUN implementation: RFC 5389 Binding plus the RFC 5780
//! extensions (CHANGE-REQUEST, RESPONSE-ORIGIN, OTHER-ADDRESS) needed for NAT
//! behavior discovery.
//!
//! The server listens on two IPs x two ports. A request with CHANGE-REQUEST
//! is answered from the socket with the other IP and/or port, which is how a
//! client tests what its NAT's filter lets through.

use anyhow::{Context, Result};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MAGIC: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_CHANGE_REQUEST: u16 = 0x0003;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_SOFTWARE: u16 = 0x8022;
const ATTR_RESPONSE_ORIGIN: u16 = 0x802b;
const ATTR_OTHER_ADDRESS: u16 = 0x802c;
const CHANGE_IP: u32 = 0x4;
const CHANGE_PORT: u32 = 0x2;

pub type TxId = [u8; 12];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Change {
    pub ip: bool,
    pub port: bool,
}

impl Change {
    pub const NONE: Change = Change { ip: false, port: false };
    pub const PORT: Change = Change { ip: false, port: true };
    pub const BOTH: Change = Change { ip: true, port: true };
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub txid: TxId,
    pub change: Change,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub txid: TxId,
    pub mapped: SocketAddrV4,
    pub origin: Option<SocketAddrV4>,
    pub other: Option<SocketAddrV4>,
}

/// Does this datagram look like STUN? (RFC 5389 section 6.)
pub fn is_stun(buf: &[u8]) -> bool {
    buf.len() >= 20 && buf[0] & 0xc0 == 0 && u32::from_be_bytes(buf[4..8].try_into().unwrap()) == MAGIC
}

fn header(kind: u16, txid: &TxId, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(20 + body.len());
    m.extend_from_slice(&kind.to_be_bytes());
    m.extend_from_slice(&(body.len() as u16).to_be_bytes());
    m.extend_from_slice(&MAGIC.to_be_bytes());
    m.extend_from_slice(txid);
    m.extend_from_slice(body);
    m
}

fn attr(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn addr_value(a: SocketAddrV4, xor: bool) -> [u8; 8] {
    let (mut port, mut ip) = (a.port(), u32::from(*a.ip()));
    if xor {
        port ^= (MAGIC >> 16) as u16;
        ip ^= MAGIC;
    }
    let mut v = [0u8; 8];
    v[1] = 0x01; // IPv4
    v[2..4].copy_from_slice(&port.to_be_bytes());
    v[4..8].copy_from_slice(&ip.to_be_bytes());
    v
}

fn parse_addr(v: &[u8], xor: bool) -> Option<SocketAddrV4> {
    if v.len() < 8 || v[1] != 0x01 {
        return None;
    }
    let mut port = u16::from_be_bytes([v[2], v[3]]);
    let mut ip = u32::from_be_bytes(v[4..8].try_into().unwrap());
    if xor {
        port ^= (MAGIC >> 16) as u16;
        ip ^= MAGIC;
    }
    Some(SocketAddrV4::new(Ipv4Addr::from(ip), port))
}

/// Iterate over (type, value) attribute pairs of a STUN message.
fn attrs(buf: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let body = &buf[20..(20 + len).min(buf.len())];
    let mut i = 0;
    std::iter::from_fn(move || {
        if i + 4 > body.len() {
            return None;
        }
        let kind = u16::from_be_bytes([body[i], body[i + 1]]);
        let l = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        let v = body.get(i + 4..i + 4 + l)?;
        i += 4 + l.div_ceil(4) * 4;
        Some((kind, v))
    })
}

fn txid_of(buf: &[u8]) -> TxId {
    buf[8..20].try_into().unwrap()
}

pub fn encode_request(txid: &TxId, change: Change) -> Vec<u8> {
    let mut body = Vec::new();
    if change != Change::NONE {
        let flags = if change.ip { CHANGE_IP } else { 0 } | if change.port { CHANGE_PORT } else { 0 };
        attr(&mut body, ATTR_CHANGE_REQUEST, &flags.to_be_bytes());
    }
    header(BINDING_REQUEST, txid, &body)
}

pub fn decode_request(buf: &[u8]) -> Option<Request> {
    if !is_stun(buf) || u16::from_be_bytes([buf[0], buf[1]]) != BINDING_REQUEST {
        return None;
    }
    let mut change = Change::NONE;
    for (kind, v) in attrs(buf) {
        if kind == ATTR_CHANGE_REQUEST && v.len() == 4 {
            let flags = u32::from_be_bytes(v.try_into().unwrap());
            change = Change {
                ip: flags & CHANGE_IP != 0,
                port: flags & CHANGE_PORT != 0,
            };
        }
    }
    Some(Request { txid: txid_of(buf), change })
}

pub fn encode_response(txid: &TxId, mapped: SocketAddrV4, origin: SocketAddrV4, other: SocketAddrV4) -> Vec<u8> {
    let mut body = Vec::new();
    attr(&mut body, ATTR_XOR_MAPPED_ADDRESS, &addr_value(mapped, true));
    attr(&mut body, ATTR_MAPPED_ADDRESS, &addr_value(mapped, false));
    attr(&mut body, ATTR_RESPONSE_ORIGIN, &addr_value(origin, false));
    attr(&mut body, ATTR_OTHER_ADDRESS, &addr_value(other, false));
    attr(&mut body, ATTR_SOFTWARE, b"punchlab");
    header(BINDING_SUCCESS, txid, &body)
}

pub fn decode_response(buf: &[u8]) -> Option<Response> {
    if !is_stun(buf) || u16::from_be_bytes([buf[0], buf[1]]) != BINDING_SUCCESS {
        return None;
    }
    let (mut xor, mut plain, mut origin, mut other) = (None, None, None, None);
    for (kind, v) in attrs(buf) {
        match kind {
            ATTR_XOR_MAPPED_ADDRESS => xor = parse_addr(v, true),
            ATTR_MAPPED_ADDRESS => plain = parse_addr(v, false),
            ATTR_RESPONSE_ORIGIN => origin = parse_addr(v, false),
            ATTR_OTHER_ADDRESS => other = parse_addr(v, false),
            _ => {}
        }
    }
    Some(Response {
        txid: txid_of(buf),
        mapped: xor.or(plain)?,
        origin,
        other,
    })
}

pub fn random_txid() -> TxId {
    let mut t = [0u8; 12];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut t)).is_err() {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        t.copy_from_slice(&n.to_le_bytes()[..12]);
    }
    t
}

/// Send a Binding request from `sock` and wait for the matching response,
/// retransmitting every 250 ms. Datagrams that aren't our response are
/// ignored. Returns `Ok(None)` on timeout.
pub fn binding(sock: &UdpSocket, server: SocketAddrV4, change: Change, timeout: Duration) -> Result<Option<Response>> {
    let txid = random_txid();
    let req = encode_request(&txid, change);
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 1500];
    let old_timeout = sock.read_timeout()?;
    let result = (|| {
        while Instant::now() < deadline {
            sock.send_to(&req, server)?;
            let resend_at = (Instant::now() + Duration::from_millis(250)).min(deadline);
            while let Some(left) = resend_at.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) {
                sock.set_read_timeout(Some(left))?;
                match sock.recv_from(&mut buf) {
                    Ok((n, _)) => {
                        if let Some(resp) = decode_response(&buf[..n])
                            && resp.txid == txid {
                                return Ok(Some(resp));
                            }
                    }
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(None)
    })();
    sock.set_read_timeout(old_timeout)?;
    result
}

/// A running STUN server (four sockets). Stops on drop.
pub struct StunServer {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl StunServer {
    /// Bind the four sockets in the calling thread's netns and serve them.
    pub fn start(ip1: Ipv4Addr, ip2: Ipv4Addr, port1: u16, port2: u16) -> Result<Self> {
        // Index = ip_bit * 2 + port_bit, so a change request just flips bits.
        let addrs = [
            SocketAddrV4::new(ip1, port1),
            SocketAddrV4::new(ip1, port2),
            SocketAddrV4::new(ip2, port1),
            SocketAddrV4::new(ip2, port2),
        ];
        let mut socks = Vec::new();
        for a in addrs {
            let s = UdpSocket::bind(a).with_context(|| format!("bind STUN {a}"))?;
            s.set_read_timeout(Some(Duration::from_millis(100)))?;
            socks.push(s);
        }
        let socks: Arc<Vec<UdpSocket>> = Arc::new(socks);
        let stop = Arc::new(AtomicBool::new(false));
        let threads = (0..4)
            .map(|i| {
                let socks = socks.clone();
                let stop = stop.clone();
                std::thread::Builder::new()
                    .name(format!("stun{i}"))
                    .spawn(move || serve(i, &socks, &addrs, &stop))
                    .unwrap()
            })
            .collect();
        Ok(StunServer { stop, threads })
    }
}

impl Drop for StunServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

fn serve(i: usize, socks: &[UdpSocket], addrs: &[SocketAddrV4; 4], stop: &AtomicBool) {
    let mut buf = [0u8; 1500];
    while !stop.load(Ordering::Relaxed) {
        let (n, from) = match socks[i].recv_from(&mut buf) {
            Ok(x) => x,
            Err(_) => continue,
        };
        let (Some(req), SocketAddr::V4(from)) = (decode_request(&buf[..n]), from) else {
            continue;
        };
        let j = i ^ if req.change.ip { 2 } else { 0 } ^ if req.change.port { 1 } else { 0 };
        let resp = encode_response(&req.txid, from, addrs[j], addrs[j ^ 3]);
        let _ = socks[j].send_to(&resp, from);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrip() {
        let tx = random_txid();
        for change in [Change::NONE, Change::PORT, Change::BOTH] {
            let r = decode_request(&encode_request(&tx, change)).unwrap();
            assert_eq!(r, Request { txid: tx, change });
        }
    }

    #[test]
    fn response_roundtrip() {
        let tx = random_txid();
        let a = |s: &str| s.parse::<SocketAddrV4>().unwrap();
        let m = encode_response(&tx, a("198.51.100.11:40000"), a("198.51.100.2:3478"), a("198.51.100.3:3479"));
        let r = decode_response(&m).unwrap();
        assert_eq!(r.mapped, a("198.51.100.11:40000"));
        assert_eq!(r.origin, Some(a("198.51.100.2:3478")));
        assert_eq!(r.other, Some(a("198.51.100.3:3479")));
        assert!(decode_request(&m).is_none());
    }

    #[test]
    fn server_answers_on_loopback() {
        let lo = Ipv4Addr::LOCALHOST;
        // Two distinct loopback IPs work on Linux without configuration.
        let lo2 = Ipv4Addr::new(127, 0, 0, 2);
        let base = 20000 + (std::process::id() % 20000) as u16;
        let _srv = StunServer::start(lo, lo2, base, base + 1).unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = SocketAddrV4::new(lo, base);
        let r = binding(&sock, server, Change::NONE, Duration::from_secs(1)).unwrap().unwrap();
        assert_eq!(SocketAddr::V4(r.mapped), sock.local_addr().unwrap());
        assert_eq!(r.origin, Some(server));
        assert_eq!(r.other, Some(SocketAddrV4::new(lo2, base + 1)));
        let r = binding(&sock, server, Change::BOTH, Duration::from_secs(1)).unwrap().unwrap();
        assert_eq!(r.origin, Some(SocketAddrV4::new(lo2, base + 1)));
    }
}
