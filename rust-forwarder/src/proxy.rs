//! Select the upstream protocol once; no fallback after a failed proxy handshake.
use crate::{
    settings::{ProxyMode, Settings},
    socks::{Address, decode_address, encode_target},
};
use anyhow::{Result, ensure};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub async fn connect(settings: &Settings, target: SocketAddr) -> Result<TcpStream> {
    connect_target(settings, &Address::Ip(target)).await
}
pub async fn connect_target(settings: &Settings, target: &Address) -> Result<TcpStream> {
    settings.validate()?;
    timeout(Duration::from_secs(8), connect_inner(settings, target)).await?
}
async fn connect_inner(settings: &Settings, target: &Address) -> Result<TcpStream> {
    let mut stream = if matches!(settings.proxy_mode, ProxyMode::None | ProxyMode::Direct) {
        crate::direct::connect_with(target, settings.into()).await?
    } else {
        TcpStream::connect(settings.proxy_endpoint).await?
    };
    stream.set_nodelay(true)?;
    match settings.proxy_mode {
        ProxyMode::None | ProxyMode::Direct => {}
        ProxyMode::Socks5 => {
            stream.write_all(&[5, 1, 0]).await?;
            let mut greeting = [0; 2];
            stream.read_exact(&mut greeting).await?;
            ensure!(greeting == [5, 0], "SOCKS5 no-auth negotiation refused");
            let mut request = vec![5, 1, 0];
            encode_target(target, &mut request)?;
            stream.write_all(&request).await?;
            let mut header = [0; 4];
            stream.read_exact(&mut header).await?;
            ensure!(
                header[..3] == [5, 0, 0],
                "SOCKS5 CONNECT refused: {:?}",
                header
            );
            let mut address = vec![header[3]];
            let length = match header[3] {
                1 => 6,
                4 => 18,
                3 => {
                    let n = stream.read_u8().await?;
                    address.push(n);
                    usize::from(n) + 2
                }
                _ => anyhow::bail!("invalid SOCKS bind address"),
            };
            let offset = address.len();
            address.resize(offset + length, 0);
            stream.read_exact(&mut address[offset..]).await?;
            let _ = decode_address(&address)?;
        }
        ProxyMode::Http => {
            let authority = target.authority();
            let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            stream.write_all(request.as_bytes()).await?;
            // Read only through the terminator so coalesced tunnel data remains in the socket.
            let mut response = Vec::new();
            loop {
                ensure!(response.len() < 32768, "HTTP CONNECT headers exceed 32 KiB");
                response.push(stream.read_u8().await?);
                if response.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let first = response.split(|byte| *byte == b'\n').next().unwrap();
            ensure!(
                first.starts_with(b"HTTP/1.0 ") || first.starts_with(b"HTTP/1.1 "),
                "malformed HTTP CONNECT response"
            );
            ensure!(
                first.len() >= 13
                    && first[9..12].iter().all(u8::is_ascii_digit)
                    && matches!(first[12], b' ' | b'\r'),
                "invalid HTTP status code"
            );
            let code = std::str::from_utf8(&first[9..12])?.parse::<u16>()?;
            ensure!(
                (200..300).contains(&code),
                "HTTP CONNECT refused with {code}"
            );
        }
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    #[tokio::test]
    async fn http_split_header_retains_tunnel_data_and_refusal_is_an_error() {
        for refused in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut header = vec![];
                while !header.ends_with(b"\r\n\r\n") {
                    header.push(stream.read_u8().await.unwrap());
                }
                assert!(header.starts_with(b"CONNECT [2001:db8::1]:443"));
                if refused {
                    stream
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nX: 200\r\n\r\n")
                        .await
                        .unwrap();
                } else {
                    stream.write_all(b"HTTP/1.1 200 Connec").await.unwrap();
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    stream.write_all(b"ted\r\n\r\nbanner").await.unwrap();
                }
            });
            let settings = Settings {
                proxy_mode: ProxyMode::Http,
                proxy_endpoint: endpoint,
                ..Default::default()
            };
            let result = connect(&settings, "[2001:db8::1]:443".parse().unwrap()).await;
            if refused {
                assert!(result.is_err());
            } else {
                let mut stream = result.unwrap();
                let mut payload = [0; 6];
                stream.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"banner");
            }
            server.await.unwrap();
        }
    }
    #[tokio::test]
    async fn socks_connect_handles_variable_bind_address_and_preserves_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..4], &[5, 1, 0, 1]);
            stream
                .write_all(b"\x05\0\0\x03\x03abc\0\x35hello")
                .await
                .unwrap();
        });
        let settings = Settings {
            proxy_mode: ProxyMode::Socks5,
            proxy_endpoint: endpoint,
            ..Default::default()
        };
        let mut stream = connect(&settings, "1.1.1.1:443".parse().unwrap())
            .await
            .unwrap();
        let mut hello = [0; 5];
        stream.read_exact(&mut hello).await.unwrap();
        assert_eq!(&hello, b"hello");
        server.await.unwrap();
    }
    #[tokio::test]
    async fn none_mode_connects_without_sending_proxy_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let mut stream = connect(&Settings::default(), target).await.unwrap();
        stream.write_all(b"direct").await.unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut data = [0; 6];
        peer.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"direct");
    }
}
