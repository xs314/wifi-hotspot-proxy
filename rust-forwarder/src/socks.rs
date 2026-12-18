//! RFC 1928 codecs and a cancellation-safe owned UDP association.

use anyhow::{Context, Result, bail, ensure};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Address {
    Ip(SocketAddr),
    Domain(String, u16),
}
impl Address {
    pub fn authority(&self) -> String {
        match self {
            Self::Ip(address) => address.to_string(),
            Self::Domain(host, port) => format!("{host}:{port}"),
        }
    }
}
pub fn encode_target(address: &Address, output: &mut Vec<u8>) -> Result<()> {
    match address {
        Address::Ip(address) => encode_address(*address, output),
        Address::Domain(host, port) => {
            ensure!(
                !host.is_empty()
                    && host.len() <= 255
                    && host.is_ascii()
                    && !host
                        .bytes()
                        .any(|c| c.is_ascii_control() || c.is_ascii_whitespace()),
                "invalid SOCKS domain"
            );
            output.extend_from_slice(&[3, host.len() as u8]);
            output.extend_from_slice(host.as_bytes());
            output.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

pub fn encode_address(address: SocketAddr, output: &mut Vec<u8>) {
    match address.ip() {
        IpAddr::V4(ip) => {
            output.push(1);
            output.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            output.push(4);
            output.extend_from_slice(&ip.octets());
        }
    }
    output.extend_from_slice(&address.port().to_be_bytes());
}

pub fn decode_address(data: &[u8]) -> Result<(Address, usize)> {
    let kind = *data.first().context("missing SOCKS address type")?;
    let (address, offset) = match kind {
        1 => {
            ensure!(data.len() >= 7, "truncated IPv4 address");
            (
                Address::Ip(SocketAddr::new(
                    Ipv4Addr::from(<[u8; 4]>::try_from(&data[1..5])?).into(),
                    u16::from_be_bytes([data[5], data[6]]),
                )),
                7,
            )
        }
        4 => {
            ensure!(data.len() >= 19, "truncated IPv6 address");
            (
                Address::Ip(SocketAddr::new(
                    Ipv6Addr::from(<[u8; 16]>::try_from(&data[1..17])?).into(),
                    u16::from_be_bytes([data[17], data[18]]),
                )),
                19,
            )
        }
        3 => {
            let length = usize::from(*data.get(1).context("missing domain length")?);
            ensure!(
                length > 0 && data.len() >= length + 4,
                "truncated or empty domain"
            );
            let host = std::str::from_utf8(&data[2..length + 2])?;
            ensure!(
                host.is_ascii() && !host.contains(['\r', '\n', '\0']),
                "invalid domain"
            );
            (
                Address::Domain(
                    host.to_owned(),
                    u16::from_be_bytes([data[length + 2], data[length + 3]]),
                ),
                length + 4,
            )
        }
        _ => bail!("unsupported SOCKS address type {kind}"),
    };
    Ok((address, offset))
}

pub fn encode_udp(target: SocketAddr, payload: &[u8]) -> Result<Vec<u8>> {
    let header = if target.is_ipv4() { 10 } else { 22 };
    ensure!(
        payload.len() + header <= 65507,
        "SOCKS UDP datagram exceeds IPv4 transport limit"
    );
    let mut frame = Vec::with_capacity(payload.len() + header);
    frame.extend_from_slice(&[0, 0, 0]);
    encode_address(target, &mut frame);
    frame.extend_from_slice(payload);
    Ok(frame)
}

pub fn decode_udp(frame: &[u8]) -> Result<(SocketAddr, &[u8])> {
    ensure!(
        frame.len() >= 4 && frame[..3] == [0, 0, 0],
        "invalid or fragmented SOCKS UDP frame"
    );
    let (source, offset) = decode_address(&frame[3..])?;
    match source {
        Address::Ip(source) => Ok((source, &frame[3 + offset..])),
        Address::Domain(..) => bail!("SOCKS UDP reply requires a numeric source address"),
    }
}

pub struct Association {
    pub control: TcpStream,
    pub udp: UdpSocket,
}

impl Association {
    pub async fn connect(proxy: SocketAddr) -> Result<Self> {
        let mut control = TcpStream::connect(proxy)
            .await
            .context("SOCKS control connect")?;
        control.set_nodelay(true)?;
        control.write_all(&[5, 1, 0]).await?;
        let mut greeting = [0; 2];
        control.read_exact(&mut greeting).await?;
        ensure!(greeting == [5, 0], "SOCKS no-auth negotiation refused");
        control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let mut header = [0; 4];
        control.read_exact(&mut header).await?;
        ensure!(
            header[..3] == [5, 0, 0],
            "UDP ASSOCIATE refused: {:?}",
            header
        );
        let mut address = vec![header[3]];
        let tail = match header[3] {
            1 => 6,
            4 => 18,
            3 => {
                let size = control.read_u8().await?;
                address.push(size);
                usize::from(size) + 2
            }
            _ => bail!("invalid SOCKS bind address"),
        };
        let old_len = address.len();
        address.resize(old_len + tail, 0);
        control.read_exact(&mut address[old_len..]).await?;
        let (bind, _) = decode_address(&address)?;
        let mut relay = match bind {
            Address::Ip(value) => value,
            Address::Domain(host, port) => tokio::net::lookup_host((host.as_str(), port))
                .await?
                .find(|value| value.is_ipv4() == proxy.is_ipv4())
                .context("no matching relay address family")?,
        };
        ensure!(relay.port() != 0, "UDP relay returned port zero");
        if relay.ip().is_unspecified() {
            relay.set_ip(proxy.ip());
        }
        let local = if relay.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let udp = UdpSocket::bind(local).await?;
        udp.connect(relay).await?;
        Ok(Self { control, udp })
    }
}

pub fn dns_query(ident: u16) -> Vec<u8> {
    let mut query = vec![];
    for value in [ident, 0x100, 1, 0, 0, 0] {
        query.extend_from_slice(&value.to_be_bytes());
    }
    query.extend_from_slice(b"\x07example\x03com\0\0\x01\0\x01");
    query
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v4_v6_roundtrip() {
        for target in ["1.1.1.1:3478", "[2001:db8::1]:443"] {
            let target = target.parse().unwrap();
            let wire = encode_udp(target, b"payload").unwrap();
            assert_eq!(decode_udp(&wire).unwrap(), (target, b"payload".as_slice()));
            for length in 0..wire.len() - 7 {
                assert!(decode_udp(&wire[..length]).is_err());
            }
        }
    }
    #[test]
    fn reject_fragments_bad_types_and_oversize() {
        assert!(decode_udp(&[0, 0, 1, 1, 1, 1, 1, 1, 0, 53]).is_err());
        assert!(decode_udp(&[0, 0, 0, 99]).is_err());
        assert!(encode_udp("1.1.1.1:53".parse().unwrap(), &vec![0; 65507]).is_err());
        assert!(decode_address(&[3, 0, 0, 53]).is_err());
    }
    #[test]
    fn domain_bind_address_is_parsed() {
        assert_eq!(
            decode_address(b"\x03\x03abc\0\x35").unwrap(),
            (Address::Domain("abc".into(), 53), 7)
        );
    }
}
