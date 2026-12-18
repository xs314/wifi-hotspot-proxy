use hotspot_forwarder::{
    server::Server,
    settings::Settings,
    socks::{Association, decode_udp, encode_udp},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Duration, timeout},
};
fn config(port: u16) -> Settings {
    Settings {
        local_proxy_listen: format!("127.0.0.1:{port}").parse().unwrap(),
        ..Default::default()
    }
}
async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}
#[tokio::test]
async fn http_connect_ipv4_ingress_to_ipv6_preserves_payload_and_shutdown() {
    timeout(Duration::from_secs(5), async {
        let backend = TcpListener::bind("[::1]:0").await.unwrap();
        let address = backend.local_addr().unwrap();
        let target = tokio::spawn(async move {
            let (mut stream, _) = backend.accept().await.unwrap();
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"payload");
            stream.write_all(b"response").await.unwrap();
        });
        let mut service = Server::start(config(free_port().await)).await.unwrap();
        let mut client = TcpStream::connect(service.address).await.unwrap();
        client
            .write_all(
                format!("CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\npayload").as_bytes(),
            )
            .await
            .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"HTTP/1.1 200"));
        client.shutdown().await.unwrap();
        let mut data = Vec::new();
        client.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"response");
        target.await.unwrap();
        service.shutdown().await.unwrap();
        assert_eq!(service.stats.snapshot().active_tcp, 0);
        assert!(TcpListener::bind(service.address).await.is_ok());
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn udp_association_reuses_source_across_destinations_and_closes() {
    timeout(Duration::from_secs(5), async {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let targets = [first.local_addr().unwrap(), second.local_addr().unwrap()];
        let echo = tokio::spawn(async move {
            let mut peers = Vec::new();
            for socket in [first, second] {
                let mut data = [0; 64];
                let (n, peer) = socket.recv_from(&mut data).await.unwrap();
                peers.push(peer);
                socket.send_to(&data[..n], peer).await.unwrap();
            }
            assert_eq!(peers[0], peers[1]);
        });
        let mut service = Server::start(config(free_port().await)).await.unwrap();
        let association = Association::connect(service.address).await.unwrap();
        for target in targets {
            association
                .udp
                .send(&encode_udp(target, b"media").unwrap())
                .await
                .unwrap();
            let mut frame = [0; 128];
            let n = association.udp.recv(&mut frame).await.unwrap();
            assert_eq!(
                decode_udp(&frame[..n]).unwrap(),
                (target, b"media".as_slice())
            );
        }
        echo.await.unwrap();
        drop(association);
        service.shutdown().await.unwrap();
        let stats = service.stats.snapshot();
        assert_eq!(stats.active_tcp, 0);
        assert_eq!(stats.active_udp, 0);
        assert_eq!(stats.udp_received, 2);
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn stop_cancels_incomplete_protocol_handshake() {
    let mut service = Server::start(config(free_port().await)).await.unwrap();
    let mut client = TcpStream::connect(service.address).await.unwrap();
    client.write_all(&[5]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    timeout(Duration::from_secs(1), service.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(service.stats.snapshot().active_tcp, 0);
}
