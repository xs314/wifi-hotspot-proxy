use hotspot_forwarder::{
    hub::{Config, UdpHub},
    lab::{self, MockOptions, MockServer},
};
use std::{collections::HashSet, net::SocketAddr, time::Duration};
use tokio::{
    net::TcpListener,
    sync::mpsc,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;

fn addr(value: &str) -> SocketAddr {
    value.parse().unwrap()
}

#[tokio::test]
async fn source_endpoint_is_shared_across_targets_but_isolates_phones() {
    let mut server = MockServer::start(MockOptions {
        change_source_port: true,
        ..Default::default()
    })
    .await
    .unwrap();
    let (tx, mut rx) = mpsc::channel(32);
    let hub = UdpHub::new(Config::local(server.address), tx).unwrap();
    let mut expected = HashSet::new();
    for phone in ["192.0.2.1:45000", "192.0.2.2:45000"] {
        for target in ["203.0.113.1:3478", "203.0.113.2:22000"] {
            let (client, target) = (addr(phone), addr(target));
            let mut source = target;
            source.set_port(target.port() + 1);
            let payload = format!("{phone}/{target}").into_bytes();
            expected.insert((client, source, payload.clone()));
            hub.submit(client, target, payload).unwrap();
        }
    }
    let mut actual = HashSet::new();
    for _ in 0..4 {
        let reply = timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        actual.insert((reply.client, reply.source, reply.payload));
    }
    assert_eq!(actual, expected);
    assert_eq!(server.opened(), 2);
    assert_eq!(hub.snapshot().active_endpoints, 2);
    hub.shutdown().await;
    server.shutdown().await.unwrap();
    assert_eq!(hub.snapshot().active_endpoints, 0);
    assert_eq!(hub.snapshot().active_tasks, 0);
    assert_eq!(server.errors(), 0);
}

#[tokio::test]
async fn packet_byte_and_endpoint_quotas_are_explicit_and_release_on_stop() {
    let (tx, _rx) = mpsc::channel(1);
    let mut config = Config::local(addr("127.0.0.1:9"));
    config.max_endpoints = 1;
    config.queue_packets = 1;
    config.queue_bytes = 4;
    let hub = UdpHub::new(config, tx).unwrap();
    hub.submit(
        addr("192.0.2.1:45000"),
        addr("203.0.113.1:3478"),
        vec![0; 4],
    )
    .unwrap();
    assert!(
        hub.submit(addr("192.0.2.1:45000"), addr("203.0.113.2:3478"), vec![0])
            .is_err()
    );
    assert!(
        hub.submit(addr("192.0.2.2:45000"), addr("203.0.113.1:3478"), vec![0])
            .is_err()
    );
    assert_eq!(hub.snapshot().queued_bytes, 4);
    assert_eq!(hub.snapshot().queue_full, 1);
    assert_eq!(hub.snapshot().endpoint_full, 1);
    hub.shutdown().await;
    assert_eq!(hub.snapshot().active_tasks, 0);
    assert_eq!(hub.snapshot().queued_bytes, 0);
    assert!(
        hub.submit(addr("192.0.2.1:45000"), addr("203.0.113.1:3478"), vec![0])
            .is_err()
    );
}

#[tokio::test]
async fn stop_cancels_incomplete_handshake_without_waiting_for_network_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let token = stop.clone();
    let server = tokio::spawn(async move {
        let (_control, _) = listener.accept().await.unwrap();
        token.cancelled().await;
    });
    let (tx, _rx) = mpsc::channel(1);
    let mut config = Config::local(proxy);
    config.connect_timeout = Duration::from_secs(30);
    let hub = UdpHub::new(config, tx).unwrap();
    hub.submit(addr("192.0.2.1:45000"), addr("203.0.113.1:3478"), vec![0])
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    timeout(Duration::from_secs(1), hub.shutdown())
        .await
        .unwrap();
    stop.cancel();
    server.await.unwrap();
    assert_eq!(hub.snapshot().active_endpoints, 0);
    assert_eq!(hub.snapshot().active_tasks, 0);
}

#[tokio::test]
async fn one_way_media_is_not_paced_by_reply_timeouts() {
    let mut server = MockServer::start(MockOptions {
        sink: true,
        ..Default::default()
    })
    .await
    .unwrap();
    let (tx, _rx) = mpsc::channel(1);
    let hub = UdpHub::new(Config::local(server.address), tx).unwrap();
    let mut timer = tokio::time::interval(Duration::from_millis(1));
    for sequence in 0u32..400 {
        timer.tick().await;
        hub.submit(
            addr("192.0.2.1:45000"),
            addr("203.0.113.1:3478"),
            sequence.to_be_bytes().to_vec(),
        )
        .unwrap();
    }
    timeout(Duration::from_secs(3), async {
        while server.received() < 400 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(hub.snapshot().sent, 400);
    assert_eq!(hub.snapshot().queue_full, 0);
    hub.shutdown().await;
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn idle_endpoint_returns_its_admission_slot() {
    let mut server = MockServer::start(MockOptions::default()).await.unwrap();
    let (tx, mut rx) = mpsc::channel(8);
    let mut config = Config::local(server.address);
    config.max_endpoints = 1;
    config.idle = Duration::from_millis(60);
    let hub = UdpHub::new(config, tx).unwrap();
    hub.submit(addr("192.0.2.1:45000"), addr("203.0.113.1:3478"), vec![1])
        .unwrap();
    timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(3), async {
        while hub.snapshot().active_endpoints > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    hub.submit(addr("192.0.2.2:45000"), addr("203.0.113.1:3478"), vec![2])
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        vec![2]
    );
    hub.shutdown().await;
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn closed_control_connection_reconnects_without_new_destination_slots() {
    let mut server = MockServer::start(MockOptions {
        close_after: Some(1),
        close_delay: Duration::from_millis(30),
        ..Default::default()
    })
    .await
    .unwrap();
    let (tx, mut rx) = mpsc::channel(8);
    let hub = UdpHub::new(Config::local(server.address), tx).unwrap();
    hub.submit(addr("192.0.2.1:45000"), addr("203.0.113.1:3478"), vec![1])
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        vec![1]
    );
    timeout(Duration::from_secs(3), async {
        while hub.snapshot().reconnects == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    hub.submit(addr("192.0.2.1:45000"), addr("203.0.113.2:22000"), vec![2])
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap()
            .payload,
        vec![2]
    );
    assert_eq!(hub.snapshot().active_endpoints, 1);
    assert_eq!(hub.snapshot().sessions_created, 1);
    hub.shutdown().await;
    server.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lab_tracks_identity_latency_and_complete_shutdown() {
    let started = Instant::now();
    let report = lab::run(1, 200, 4, 64).await.unwrap();
    assert!(started.elapsed() >= Duration::from_secs(1));
    assert_eq!(report.offered, 200);
    assert_eq!(report.unique_replies, 200);
    assert_eq!(report.missing_replies, 0);
    assert_eq!(report.admission_errors, 0);
    assert_eq!(report.invalid_replies, 0);
    assert_eq!(report.duplicate_replies, 0);
    assert_eq!(report.mock_associations, 4);
    assert_eq!(report.after_shutdown.active_endpoints, 0);
    assert_eq!(report.after_shutdown.active_tasks, 0);
}
