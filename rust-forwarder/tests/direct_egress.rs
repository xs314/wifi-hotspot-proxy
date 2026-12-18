use hotspot_forwarder::{direct, socks::Address};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    time::{Duration, timeout},
};

#[tokio::test]
async fn ipv4_client_transfers_one_mib_to_ipv6_backend_without_proxy() {
    timeout(Duration::from_secs(10), async {
        let backend = TcpListener::bind("[::1]:0").await.unwrap();
        let port = backend.local_addr().unwrap().port();
        let data = vec![0x5a; 1024 * 1024];
        let expected = data.clone();
        let server = tokio::spawn(async move {
            let (mut peer, address) = backend.accept().await.unwrap();
            assert!(address.is_ipv6());
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected);
            peer.write_all(b"complete").await.unwrap();
            peer.shutdown().await.unwrap();
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut incoming, address) = listener.accept().await.unwrap();
        assert!(address.is_ipv4());
        let forward = tokio::spawn(async move {
            let mut outgoing = direct::connect(&Address::Domain("localhost".into(), port))
                .await
                .unwrap();
            assert!(outgoing.peer_addr().unwrap().is_ipv6());
            copy_bidirectional(&mut incoming, &mut outgoing)
                .await
                .unwrap()
        });
        client.write_all(&data).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"complete");
        assert_eq!(forward.await.unwrap(), (1048576, 8));
        server.await.unwrap();
    })
    .await
    .unwrap();
}
