use hotspot_forwarder::{
    direct,
    dns::{Resolver, query, response},
};
use std::net::{Ipv4Addr, SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::{Duration, timeout},
};
#[tokio::test]
async fn ipv4_dns_request_yields_fake_and_connects_ipv6_only_target() {
    timeout(Duration::from_secs(5), async {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_address = upstream.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            for _ in 0..2 {
                let mut buffer = [0; 512];
                let (n, peer) = upstream.recv_from(&mut buffer).await.unwrap();
                let request = &buffer[..n];
                let mut reply = response(request, None, 0).unwrap();
                if request[n - 3] == 28 {
                    reply[7] = 1;
                    reply.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                    reply.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
                }
                upstream.send_to(&reply, peer).await.unwrap();
            }
        });
        let resolver = Resolver::new(vec![dns_address], None).unwrap();
        let reply = resolver
            .answer(&query("only-v6.test", 1, 0x1234).unwrap())
            .await
            .unwrap();
        let fake = Ipv4Addr::from(<[u8; 4]>::try_from(&reply[reply.len() - 4..]).unwrap());
        assert_eq!(fake.octets()[0..2], [198, 18]);
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut payload = [0; 5];
            peer.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"hello");
            peer.write_all(b"IPv6 success").await.unwrap();
        });
        let targets = resolver
            .targets(SocketAddr::new(fake.into(), port))
            .await
            .unwrap();
        assert!(targets[0].is_ipv6());
        let mut stream = direct::connect_resolved(targets, Default::default())
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut data = [0; 12];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"IPv6 success");
        server.await.unwrap();
        responder.await.unwrap();
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn concurrent_queries_for_one_name_share_upstream_and_failure_is_short_cached() {
    for success in [true, false] {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            for _ in 0..2 {
                let mut buffer = [0; 512];
                let (n, peer) = upstream.recv_from(&mut buffer).await.unwrap();
                let q = &buffer[..n];
                tokio::time::sleep(Duration::from_millis(10)).await;
                let reply = response(
                    q,
                    if success && q[n - 3] == 1 {
                        Some("203.0.113.9".parse().unwrap())
                    } else {
                        None
                    },
                    0,
                )
                .unwrap();
                upstream.send_to(&reply, peer).await.unwrap();
            }
            let mut buffer = [0; 512];
            assert!(
                timeout(Duration::from_millis(150), upstream.recv_from(&mut buffer))
                    .await
                    .is_err(),
                "duplicate DNS upstream request"
            );
        });
        let resolver = Resolver::new(vec![address], None).unwrap();
        let mut queries = tokio::task::JoinSet::new();
        for _ in 0..12 {
            let resolver = resolver.clone();
            queries.spawn(async move { resolver.lookup("coalesce.test").await.is_ok() });
        }
        while let Some(result) = queries.join_next().await {
            assert_eq!(result.unwrap(), success);
        }
        responder.await.unwrap();
        let stats = resolver.snapshot();
        assert_eq!(stats.attempts, 2);
        assert!(stats.cache_hits >= 11);
    }
}
#[cfg(windows)]
#[test]
fn capture_filters_exclude_host_and_other_phone() {
    use hotspot_forwarder::{
        gateway::{Config, filters},
        settings::Settings,
        windivert::{Address, Api},
    };
    // Filter evaluation does not open/install a driver.
    let dll = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../vendor/WinDivert-2.2.2-A/x64/WinDivert.dll");
    if !dll.exists() {
        return;
    }
    let mut config = Config {
        owner_pid: None,
        all_clients: false,
        client: "192.168.137.47".parse().unwrap(),
        gateway: "192.168.137.1".parse().unwrap(),
        if_index: 22,
        seconds: 60,
        fake_only: true,
        settings: Settings::default(),
        dll: dll.clone(),
        stop_file: "unused".into(),
        status_file: "unused".into(),
        identities_file: "unused".into(),
    };
    let api = Api::load(&dll).unwrap();
    config.fake_only = false;
    for (rule, layer) in filters(&config).iter().zip([1, 0, 0]) {
        api.validate(rule, layer)
            .unwrap_or_else(|e| panic!("{rule}: {e}"));
    }
    config.fake_only = true;
    let rules = filters(&config);
    for (rule, layer) in rules.iter().zip([1, 0, 0]) {
        api.validate(rule, layer).unwrap();
    }
    config.all_clients = true;
    let multi = filters(&config);
    for (rule, layer) in multi.iter().zip([1, 0, 0]) {
        api.validate(rule, layer).unwrap();
    }
    config.gateway = "10.42.0.2".parse().unwrap();
    let alternate = filters(&config);
    for (rule, layer) in alternate.iter().zip([1, 0, 0]) {
        api.validate(rule, layer).unwrap();
    }
    for (source, target, expected) in [
        ("192.168.137.47:40000", "198.18.0.1:443", true),
        ("192.168.137.47:40000", "1.1.1.1:443", false),
        ("192.168.137.48:40000", "198.18.0.1:443", false),
        ("192.0.2.25:40000", "198.18.0.1:443", false),
        ("10.42.0.1:40000", "198.18.0.1:443", false),
        ("10.42.0.2:40000", "198.18.0.1:443", false),
        ("10.42.0.255:40000", "198.18.0.1:443", false),
    ] {
        let source: std::net::SocketAddrV4 = source.parse().unwrap();
        let target: std::net::SocketAddrV4 = target.parse().unwrap();
        let mut packet = vec![0; 40];
        packet[0] = 0x45;
        packet[3] = 40;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&source.ip().octets());
        packet[16..20].copy_from_slice(&target.ip().octets());
        packet[20..22].copy_from_slice(&source.port().to_be_bytes());
        packet[22..24].copy_from_slice(&target.port().to_be_bytes());
        packet[32] = 0x50;
        packet[33] = 2;
        assert_eq!(
            api.evaluates(&rules[0], &packet, &Address::default())
                .unwrap(),
            expected
        );
        assert_eq!(
            api.evaluates(&multi[0], &packet, &Address::default())
                .unwrap(),
            source.ip().octets()[0..3] == [192, 168, 137]
                && target.ip().octets()[0..2] == [198, 18]
        );
        assert_eq!(
            api.evaluates(&alternate[0], &packet, &Address::default())
                .unwrap(),
            source.ip().octets() == [10, 42, 0, 1]
        );
    }
}
