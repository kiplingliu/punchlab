//! Just enough IPv4/UDP parsing and rewriting for a NAT.

use std::net::{Ipv4Addr, SocketAddrV4};

/// The addresses of a UDP-in-IPv4 packet, plus where its parts start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpInfo {
    pub src: SocketAddrV4,
    pub dst: SocketAddrV4,
    ihl: usize,
    udp_len: usize,
}

const PROTO_UDP: u8 = 17;

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

/// Parse an unfragmented UDP/IPv4 packet. Anything else returns `None`.
pub fn parse_udp(p: &[u8]) -> Option<UdpInfo> {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return None;
    }
    let ihl = (p[0] & 0x0f) as usize * 4;
    let total = be16(&p[2..4]) as usize;
    if ihl < 20 || total > p.len() || total < ihl + 8 || p[9] != PROTO_UDP {
        return None;
    }
    // Fragments (MF set or non-zero offset) only carry ports in the first
    // piece; a NAT would need reassembly to handle them. Out of scope.
    if be16(&p[6..8]) & 0x3fff != 0 {
        return None;
    }
    let udp = &p[ihl..total];
    let udp_len = be16(&udp[4..6]) as usize;
    if udp_len < 8 || udp_len > udp.len() {
        return None;
    }
    let ip = |o: usize| Ipv4Addr::new(p[o], p[o + 1], p[o + 2], p[o + 3]);
    Some(UdpInfo {
        src: SocketAddrV4::new(ip(12), be16(&udp[0..2])),
        dst: SocketAddrV4::new(ip(16), be16(&udp[2..4])),
        ihl,
        udp_len,
    })
}

/// Overwrite the source and destination of a packet previously parsed into
/// `info`, and fix both checksums.
pub fn rewrite(p: &mut [u8], info: &UdpInfo, src: SocketAddrV4, dst: SocketAddrV4) {
    p[12..16].copy_from_slice(&src.ip().octets());
    p[16..20].copy_from_slice(&dst.ip().octets());
    let ihl = info.ihl;
    p[ihl..ihl + 2].copy_from_slice(&src.port().to_be_bytes());
    p[ihl + 2..ihl + 4].copy_from_slice(&dst.port().to_be_bytes());

    p[10..12].fill(0);
    let c = !fold(sum(&p[..ihl]));
    p[10..12].copy_from_slice(&c.to_be_bytes());

    // A zero UDP checksum means "not computed" in IPv4; keep it that way.
    if be16(&p[ihl + 6..ihl + 8]) != 0 {
        p[ihl + 6..ihl + 8].fill(0);
        let c = udp_checksum(*src.ip(), *dst.ip(), &p[ihl..ihl + info.udp_len]);
        p[ihl + 6..ihl + 8].copy_from_slice(&c.to_be_bytes());
    }
}

fn sum(data: &[u8]) -> u32 {
    let mut s = 0u32;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 { be16(chunk) } else { (chunk[0] as u16) << 8 };
        s += word as u32;
    }
    s
}

fn fold(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

fn udp_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp: &[u8]) -> u16 {
    let mut s = sum(&src.octets()) + sum(&dst.octets());
    s += PROTO_UDP as u32 + udp.len() as u32;
    s += sum(udp);
    match !fold(s) {
        0 => 0xffff, // RFC 768: a computed zero is sent as all ones
        c => c,
    }
}

/// Build a UDP/IPv4 packet. Used by tests and handy for debugging.
pub fn build_udp(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total = 20 + udp_len;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = PROTO_UDP;
    p[20 + 4..20 + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    p[20 + 6] = 1; // non-zero so `rewrite` computes a real checksum
    p[28..].copy_from_slice(payload);
    let info = parse_udp(&p).unwrap();
    rewrite(&mut p, &info, src, dst);
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    fn checksums_ok(p: &[u8]) -> bool {
        let info = parse_udp(p).unwrap();
        let ip_ok = fold(sum(&p[..info.ihl])) == 0xffff;
        let udp = &p[info.ihl..info.ihl + info.udp_len];
        let mut s = sum(&p[12..20]) + PROTO_UDP as u32 + udp.len() as u32 + sum(udp);
        s = fold(s) as u32;
        ip_ok && s == 0xffff
    }

    #[test]
    fn parse_and_rewrite_roundtrip() {
        let mut p = build_udp(addr("10.0.1.2:5000"), addr("198.51.100.2:3478"), b"hello!!");
        assert!(checksums_ok(&p));
        let info = parse_udp(&p).unwrap();
        assert_eq!(info.src, addr("10.0.1.2:5000"));
        assert_eq!(info.dst, addr("198.51.100.2:3478"));

        rewrite(&mut p, &info, addr("198.51.100.11:40000"), info.dst);
        assert!(checksums_ok(&p));
        assert_eq!(parse_udp(&p).unwrap().src, addr("198.51.100.11:40000"));
        assert_eq!(&p[28..], b"hello!!");
    }

    #[test]
    fn odd_length_payload_checksums() {
        let p = build_udp(addr("1.2.3.4:1"), addr("5.6.7.8:2"), b"abc");
        assert!(checksums_ok(&p));
    }

    #[test]
    fn rejects_non_udp_and_fragments() {
        let mut p = build_udp(addr("1.2.3.4:1"), addr("5.6.7.8:2"), b"x");
        p[6] = 0x20; // MF
        assert!(parse_udp(&p).is_none());
        let mut p = build_udp(addr("1.2.3.4:1"), addr("5.6.7.8:2"), b"x");
        p[9] = 1; // ICMP
        assert!(parse_udp(&p).is_none());
        assert!(parse_udp(&[0x45; 10]).is_none());
    }

    #[test]
    fn zero_udp_checksum_is_preserved() {
        let mut p = build_udp(addr("1.2.3.4:1"), addr("5.6.7.8:2"), b"x");
        p[26..28].fill(0);
        let info = parse_udp(&p).unwrap();
        rewrite(&mut p, &info, addr("9.9.9.9:9"), info.dst);
        assert_eq!(&p[26..28], &[0, 0]);
    }
}
