//! Exercise the gateway's recovered-domain connector without enabling capture.
use hotspot_forwarder::{
    dns::Resolver,
    gateway::{connect_outbound, udp_supported},
    server::Server,
    settings::{ProxyMode, Settings},
    socks::{self, Address, Association},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::{Duration, timeout},
};

fn resolver() -> Resolver {
    // A TCP proxy test must not need a locally resolvable destination or DNS service.
    Resolver::new(vec!["127.0.0.1:9".parse().unwrap()], None).unwrap()
}

#[tokio::test]
async fn mapped_domain_and_port_reach_http_upstream_and_payload_survives() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let settings = Settings {
            proxy_mode: ProxyMode::Http,
            proxy_endpoint: listener.local_addr().unwrap(),
            ..Default::default()
        };
        let upstream = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                header.push(peer.read_u8().await.unwrap());
            }
            assert!(header.starts_with(b"CONNECT only-at-upstream.invalid:985 HTTP/1.1\r\n"));
            peer.write_all(b"HTTP/1.1 200 Connected\r\n\r\nIPv6-compatible")
                .await
                .unwrap();
            let mut data = Vec::new();
            peer.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"payload");
        });
        let dns = resolver();
        let fake = dns.fake("only-at-upstream.invalid").unwrap();
        let mut stream = connect_outbound(&dns, &settings, (fake, 985).into())
            .await
            .unwrap();
        let mut banner = [0; 15];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"IPv6-compatible");
        stream.write_all(b"payload").await.unwrap();
        stream.shutdown().await.unwrap();
        upstream.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mapped_domain_and_port_reach_socks_upstream_without_local_dns() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let settings = Settings {
            proxy_mode: ProxyMode::Socks5,
            proxy_endpoint: listener.local_addr().unwrap(),
            ..Default::default()
        };
        let upstream = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            peer.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            peer.write_all(&[5, 0]).await.unwrap();
            let mut header = [0; 4];
            peer.read_exact(&mut header).await.unwrap();
            assert_eq!(header, [5, 1, 0, 3]);
            let n = peer.read_u8().await.unwrap();
            let mut frame = vec![3, n];
            let start = frame.len();
            frame.resize(start + n as usize + 2, 0);
            peer.read_exact(&mut frame[start..]).await.unwrap();
            assert_eq!(
                socks::decode_address(&frame).unwrap().0,
                Address::Domain("only-at-upstream.invalid".into(), 443)
            );
            peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            peer.write_all(b"response").await.unwrap();
        });
        let dns = resolver();
        let fake = dns.fake("only-at-upstream.invalid").unwrap();
        let mut stream = connect_outbound(&dns, &settings, (fake, 443).into())
            .await
            .unwrap();
        let mut banner = [0; 8];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"response");
        upstream.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_refusal_does_not_fall_back_to_direct() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for mode in [ProxyMode::Http, ProxyMode::Socks5] {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let settings = Settings {
            proxy_mode: mode,
            proxy_endpoint: proxy.local_addr().unwrap(),
            ..Default::default()
        };
        let refused = tokio::spawn(async move {
            let (mut peer, _) = proxy.accept().await.unwrap();
            if mode == ProxyMode::Http {
                let mut data = Vec::new();
                while !data.ends_with(b"\r\n\r\n") {
                    data.push(peer.read_u8().await.unwrap());
                }
                peer.write_all(b"HTTP/1.1 403 Refused\r\n\r\n")
                    .await
                    .unwrap();
            } else {
                let mut greeting = [0; 3];
                peer.read_exact(&mut greeting).await.unwrap();
                peer.write_all(&[5, 255]).await.unwrap();
            }
        });
        assert!(
            connect_outbound(&resolver(), &settings, backend.local_addr().unwrap())
                .await
                .is_err()
        );
        refused.await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), backend.accept())
                .await
                .is_err()
        );
    }
    assert!(!udp_supported(ProxyMode::Http));
    assert!(!udp_supported(ProxyMode::None));
    assert!(udp_supported(ProxyMode::Socks5));
}

async fn unused_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn socks_udp_bridge_uses_upstream_and_releases_associations() {
    timeout(Duration::from_secs(5), async {
        let mut upstream = Server::start(Settings {
            local_proxy_listen: format!("127.0.0.1:{}", unused_port().await)
                .parse()
                .unwrap(),
            ..Default::default()
        })
        .await
        .unwrap();
        let mut bridge = Server::start(Settings {
            proxy_mode: ProxyMode::Socks5,
            proxy_endpoint: upstream.address,
            local_proxy_listen: format!("127.0.0.1:{}", unused_port().await)
                .parse()
                .unwrap(),
            ..Default::default()
        })
        .await
        .unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let mut bytes = [0; 64];
            let (n, peer) = target.recv_from(&mut bytes).await.unwrap();
            target.send_to(&bytes[..n], peer).await.unwrap();
        });
        let association = Association::connect(bridge.address).await.unwrap();
        association
            .udp
            .send(&socks::encode_udp(address, b"media").unwrap())
            .await
            .unwrap();
        let mut frame = [0; 128];
        let n = association.udp.recv(&mut frame).await.unwrap();
        assert_eq!(
            socks::decode_udp(&frame[..n]).unwrap(),
            (address, b"media".as_slice())
        );
        assert_eq!(upstream.stats.snapshot().udp_sent, 1);
        drop(association);
        echo.await.unwrap();
        bridge.shutdown().await.unwrap();
        upstream.shutdown().await.unwrap();
        assert_eq!(bridge.stats.snapshot().active_udp, 0);
        assert_eq!(upstream.stats.snapshot().active_udp, 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_mode_refuses_udp_associate_without_direct_socket() {
    let mut server = Server::start(Settings {
        proxy_mode: ProxyMode::Http,
        local_proxy_listen: format!("127.0.0.1:{}", unused_port().await)
            .parse()
            .unwrap(),
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(Association::connect(server.address).await.is_err());
    server.shutdown().await.unwrap();
    assert_eq!(server.stats.snapshot().active_udp, 0);
    assert_eq!(server.stats.snapshot().udp_sent, 0);
}
