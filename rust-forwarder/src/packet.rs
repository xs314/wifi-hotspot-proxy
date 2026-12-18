//! Validated IPv4 TCP/UDP packets for the isolated forwarding experiments.
use anyhow::{Result, ensure};
use std::net::{Ipv4Addr, SocketAddrV4};
pub const SYN: u8 = 2;
pub const ACK: u8 = 16;
pub const RST: u8 = 4;

#[derive(Clone, Copy, Debug)]
pub struct Tcp {
    pub source: SocketAddrV4,
    pub destination: SocketAddrV4,
    pub sequence: u32,
    pub flags: u8,
    ip_header: usize,
    total: usize,
}
impl Tcp {
    pub fn reset_reply(&self, data: &[u8]) -> Result<Option<Vec<u8>>> {
        if self.flags & RST != 0 {
            return Ok(None);
        }
        ensure!(data.len() >= self.total, "truncated reset source");
        let mut raw = vec![0; 40];
        raw[0] = 0x45;
        raw[3] = 40;
        raw[8] = 64;
        raw[9] = 6;
        raw[32] = 0x50;
        if self.flags & ACK != 0 {
            raw[24..28].copy_from_slice(&data[self.ip_header + 8..self.ip_header + 12]);
            raw[33] = RST;
        } else {
            let header = usize::from(data[self.ip_header + 12] >> 4) * 4;
            let consumed = (self.total - self.ip_header - header) as u32
                + u32::from(self.flags & SYN != 0)
                + u32::from(self.flags & 1 != 0);
            raw[28..32].copy_from_slice(&self.sequence.wrapping_add(consumed).to_be_bytes());
            raw[33] = RST | ACK;
        }
        let view = Self::parse(&raw)?;
        view.translate(&mut raw, self.destination, self.source)?;
        Ok(Some(raw))
    }
    pub fn parse(data: &[u8]) -> Result<Self> {
        ensure!(
            data.len() >= 40 && data[0] >> 4 == 4,
            "short/non-IPv4 TCP packet"
        );
        let ihl = usize::from(data[0] & 15) * 4;
        let total = usize::from(u16::from_be_bytes([data[2], data[3]]));
        ensure!(
            ihl >= 20 && total >= ihl + 20 && total <= data.len(),
            "invalid IP length"
        );
        ensure!(
            u16::from_be_bytes([data[6], data[7]]) & 0x3fff == 0,
            "IPv4 fragmentation unsupported"
        );
        ensure!(data[9] == 6, "not TCP");
        let thl = usize::from(data[ihl + 12] >> 4) * 4;
        ensure!(thl >= 20 && ihl + thl <= total, "invalid TCP length");
        Ok(Self {
            source: SocketAddrV4::new(
                Ipv4Addr::from(<[u8; 4]>::try_from(&data[12..16])?),
                u16::from_be_bytes([data[ihl], data[ihl + 1]]),
            ),
            destination: SocketAddrV4::new(
                Ipv4Addr::from(<[u8; 4]>::try_from(&data[16..20])?),
                u16::from_be_bytes([data[ihl + 2], data[ihl + 3]]),
            ),
            sequence: u32::from_be_bytes(data[ihl + 4..ihl + 8].try_into()?),
            flags: data[ihl + 13],
            ip_header: ihl,
            total,
        })
    }
    pub fn initial_syn(&self) -> bool {
        self.flags & SYN != 0 && self.flags & (ACK | RST | 1) == 0
    }
    pub fn translate(
        &self,
        data: &mut [u8],
        source: SocketAddrV4,
        destination: SocketAddrV4,
    ) -> Result<usize> {
        ensure!(data.len() >= self.total, "packet changed after parsing");
        data[12..16].copy_from_slice(&source.ip().octets());
        data[16..20].copy_from_slice(&destination.ip().octets());
        data[self.ip_header..self.ip_header + 2].copy_from_slice(&source.port().to_be_bytes());
        data[self.ip_header + 2..self.ip_header + 4]
            .copy_from_slice(&destination.port().to_be_bytes());
        data[10..12].fill(0);
        let ip_sum = checksum(&data[..self.ip_header]);
        data[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        data[self.ip_header + 16..self.ip_header + 18].fill(0);
        let tcp_len = (self.total - self.ip_header) as u16;
        let sum = word_sum(&data[12..20])
            + 6
            + u64::from(tcp_len)
            + word_sum(&data[self.ip_header..self.total]);
        data[self.ip_header + 16..self.ip_header + 18].copy_from_slice(&finish(sum).to_be_bytes());
        Ok(self.total)
    }
}
fn word_sum(data: &[u8]) -> u64 {
    let (chunks, remainder) = data.as_chunks::<2>();
    let sum: u64 = chunks
        .iter()
        .map(|pair| u64::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum();
    sum + remainder.first().map_or(0, |value| u64::from(*value) << 8)
}
fn finish(mut sum: u64) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
pub fn checksum(data: &[u8]) -> u16 {
    finish(word_sum(data))
}

pub struct Udp<'a> {
    pub source: SocketAddrV4,
    pub destination: SocketAddrV4,
    pub payload: &'a [u8],
}
impl<'a> Udp<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        ensure!(
            data.len() >= 28 && data[0] >> 4 == 4,
            "short/non-IPv4 UDP packet"
        );
        let ihl = usize::from(data[0] & 15) * 4;
        let total = usize::from(u16::from_be_bytes([data[2], data[3]]));
        ensure!(
            ihl >= 20 && total >= ihl + 8 && total <= data.len(),
            "invalid UDP IP length"
        );
        ensure!(
            data[9] == 17 && u16::from_be_bytes([data[6], data[7]]) & 0x3fff == 0,
            "non-UDP or fragmented UDP"
        );
        let length = usize::from(u16::from_be_bytes([data[ihl + 4], data[ihl + 5]]));
        ensure!(
            length >= 8 && ihl + length == total,
            "invalid UDP datagram length"
        );
        Ok(Self {
            source: SocketAddrV4::new(
                Ipv4Addr::from(<[u8; 4]>::try_from(&data[12..16])?),
                u16::from_be_bytes([data[ihl], data[ihl + 1]]),
            ),
            destination: SocketAddrV4::new(
                Ipv4Addr::from(<[u8; 4]>::try_from(&data[16..20])?),
                u16::from_be_bytes([data[ihl + 2], data[ihl + 3]]),
            ),
            payload: &data[ihl + 8..total],
        })
    }
}
pub fn udp_reply(
    source: SocketAddrV4,
    destination: SocketAddrV4,
    payload: &[u8],
) -> Result<Vec<u8>> {
    ensure!(payload.len() <= 65507, "UDP payload too large");
    let mut raw = vec![0; 28 + payload.len()];
    raw[0] = 0x45;
    let total = raw.len() as u16;
    raw[2..4].copy_from_slice(&total.to_be_bytes());
    raw[8] = 64;
    raw[9] = 17;
    raw[12..16].copy_from_slice(&source.ip().octets());
    raw[16..20].copy_from_slice(&destination.ip().octets());
    raw[20..22].copy_from_slice(&source.port().to_be_bytes());
    raw[22..24].copy_from_slice(&destination.port().to_be_bytes());
    let udp_len = (8 + payload.len()) as u16;
    raw[24..26].copy_from_slice(&udp_len.to_be_bytes());
    raw[28..].copy_from_slice(payload);
    let sum = finish(word_sum(&raw[12..20]) + 17 + u64::from(udp_len) + word_sum(&raw[20..]));
    raw[26..28].copy_from_slice(&(if sum == 0 { 0xffff } else { sum }).to_be_bytes());
    let ip_sum = checksum(&raw[..20]);
    raw[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    Ok(raw)
}

#[cfg(test)]
pub(crate) fn test_packet(
    source: SocketAddrV4,
    destination: SocketAddrV4,
    sequence: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut raw = vec![0; 40 + payload.len()];
    raw[0] = 0x45;
    let len = raw.len() as u16;
    raw[2..4].copy_from_slice(&len.to_be_bytes());
    raw[6] = 0x40;
    raw[8] = 64;
    raw[9] = 6;
    raw[32] = 0x50;
    raw[33] = flags;
    raw[24..28].copy_from_slice(&sequence.to_be_bytes());
    raw[34..36].copy_from_slice(&65535u16.to_be_bytes());
    raw[40..].copy_from_slice(payload);
    let view = Tcp::parse(&raw).unwrap();
    view.translate(&mut raw, source, destination).unwrap();
    raw
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reset_for_old_stream_preserves_direction_and_uses_ack_sequence() {
        let mut packet = test_packet(
            "192.168.137.47:40000".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
            12,
            ACK,
            b"data",
        );
        packet[28..32].copy_from_slice(&567u32.to_be_bytes());
        let view = Tcp::parse(&packet).unwrap();
        let reset = view.reset_reply(&packet).unwrap().unwrap();
        let parsed = Tcp::parse(&reset).unwrap();
        assert_eq!(parsed.source, view.destination);
        assert_eq!(parsed.destination, view.source);
        assert_eq!(parsed.flags, RST);
        assert_eq!(parsed.sequence, 567);
        assert_eq!(checksum(&reset[..20]), 0);
        assert!(parsed.reset_reply(&reset).unwrap().is_none());
    }
    #[test]
    fn translation_preserves_payload_and_checksums() {
        let source = "192.168.137.47:45000".parse().unwrap();
        let destination = "198.19.255.254:18080".parse().unwrap();
        let mut raw = test_packet(source, destination, 42, SYN, b"odd payload");
        let view = Tcp::parse(&raw).unwrap();
        view.translate(
            &mut raw,
            "192.168.137.47:20000".parse().unwrap(),
            "192.168.137.1:17891".parse().unwrap(),
        )
        .unwrap();
        let changed = Tcp::parse(&raw).unwrap();
        assert_eq!(changed.sequence, 42);
        assert_eq!(changed.source.port(), 20000);
        assert_eq!(changed.destination.port(), 17891);
        assert_eq!(&raw[40..], b"odd payload");
        assert_eq!(checksum(&raw[..20]), 0);
        let mut pseudo = raw[12..20].to_vec();
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&((raw.len() - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&raw[20..]);
        assert_eq!(checksum(&pseudo), 0);
    }
    #[test]
    fn malformed_lengths_and_fragments_are_rejected() {
        let raw = test_packet(
            "192.168.137.47:45000".parse().unwrap(),
            "198.19.255.254:18080".parse().unwrap(),
            42,
            SYN,
            b"",
        );
        for size in 0..raw.len() {
            assert!(Tcp::parse(&raw[..size]).is_err());
        }
        for (offset, value) in [(0, 0x44), (6, 0x20), (9, 17), (32, 0x10), (32, 0xf0)] {
            let mut bad = raw.clone();
            bad[offset] = value;
            assert!(Tcp::parse(&bad).is_err());
        }
    }

    #[test]
    fn udp_round_trip_preserves_endpoints_payload_and_checksums() {
        let source = "198.19.255.254:18081".parse().unwrap();
        let destination = "192.168.137.47:45000".parse().unwrap();
        for payload in [b"".as_slice(), b"odd payload", &[0; 65507]] {
            let raw = udp_reply(source, destination, payload).unwrap();
            let packet = Udp::parse(&raw).unwrap();
            assert_eq!(packet.source, source);
            assert_eq!(packet.destination, destination);
            assert_eq!(packet.payload, payload);
            assert_eq!(checksum(&raw[..20]), 0);
            let mut pseudo = raw[12..20].to_vec();
            pseudo.extend_from_slice(&[0, 17]);
            pseudo.extend_from_slice(&raw[24..26]);
            pseudo.extend_from_slice(&raw[20..]);
            assert_eq!(checksum(&pseudo), 0);
            assert_ne!(&raw[26..28], &[0, 0]);
        }
        assert!(udp_reply(source, destination, &[0; 65508]).is_err());

        // A computed zero checksum must be encoded as 0xffff (RFC 768).
        let initial = udp_reply(source, destination, &[0, 0]).unwrap();
        let balancing_word = [initial[26], initial[27]];
        let raw = udp_reply(source, destination, &balancing_word).unwrap();
        assert_eq!(&raw[26..28], &[0xff, 0xff]);
    }

    #[test]
    fn udp_options_and_capture_padding_do_not_enter_payload() {
        let raw = udp_reply(
            "198.19.255.254:18081".parse().unwrap(),
            "192.168.137.47:45000".parse().unwrap(),
            b"payload",
        )
        .unwrap();
        let mut options = raw[..20].to_vec();
        options.extend_from_slice(&[1, 1, 0, 0]);
        options.extend_from_slice(&raw[20..]);
        options[0] = 0x46;
        let length = options.len() as u16;
        options[2..4].copy_from_slice(&length.to_be_bytes());
        options.extend_from_slice(b"capture padding");
        let packet = Udp::parse(&options).unwrap();
        assert_eq!(packet.payload, b"payload");
        assert_eq!(packet.source.port(), 18081);
        assert_eq!(packet.destination.port(), 45000);
    }

    #[test]
    fn malformed_udp_lengths_and_fragments_are_rejected_without_panics() {
        let raw = udp_reply(
            "192.168.137.47:45000".parse().unwrap(),
            "198.19.255.254:18081".parse().unwrap(),
            b"payload",
        )
        .unwrap();
        for size in 0..raw.len() {
            assert!(Udp::parse(&raw[..size]).is_err());
        }
        for (offset, value) in [
            (0, 0x44),
            (0, 0x4f),
            (0, 0x65),
            (2, 0xff),
            (3, 0),
            (6, 0x20),
            (7, 1),
            (9, 6),
            (24, 0xff),
            (25, 0),
            (25, 7),
            (25, 16),
        ] {
            let mut bad = raw.clone();
            bad[offset] = value;
            assert!(Udp::parse(&bad).is_err(), "offset={offset}, value={value}");
        }
        // Exercise every header-byte value: malformed metadata must never index
        // outside the supplied capture buffer, including options and lengths.
        for offset in 0..28 {
            for value in 0..=255 {
                let mut candidate = raw.clone();
                candidate[offset] = value;
                let _ = Udp::parse(&candidate);
            }
        }
    }
}
