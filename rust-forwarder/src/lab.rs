//! Loopback-only SOCKS server and deterministic traffic generator.
//! Encoded TEST-NET destination addresses are echoed, never contacted.

use crate::{
    hub::{Config, Snapshot, UdpHub},
    socks::{decode_udp, encode_address, encode_udp},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinHandle,
    time::{Instant, timeout},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

#[derive(Clone, Copy, Default)]
pub struct MockOptions {
    pub stun_binding: bool,
    pub sink: bool,
    pub change_source_port: bool,
    pub close_after: Option<usize>,
    pub close_delay: Duration,
    pub response_delay: Duration,
}

#[derive(Default)]
struct ServerCounters {
    received: AtomicU64,
    opened: AtomicU64,
    active: AtomicU64,
    errors: AtomicU64,
}

pub struct MockServer {
    pub address: SocketAddr,
    stop: CancellationToken,
    listener: Option<JoinHandle<()>>,
    tasks: TaskTracker,
    stats: Arc<ServerCounters>,
}

impl MockServer {
    pub async fn start(options: MockOptions) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let stop = CancellationToken::new();
        let tasks = TaskTracker::new();
        let stats = Arc::new(ServerCounters::default());
        let (token, tracker, counters) = (stop.clone(), tasks.clone(), stats.clone());
        let task = tokio::spawn(async move {
            loop {
                let result =
                    tokio::select! {_=token.cancelled()=>break,result=listener.accept()=>result};
                let Ok((control, _)) = result else { break };
                let (token, counters) = (token.clone(), counters.clone());
                tracker.spawn(async move {
                    counters.opened.fetch_add(1, Ordering::Relaxed);
                    counters.active.fetch_add(1, Ordering::Relaxed);
                    if mock_connection(control, token.clone(), options, counters.clone())
                        .await
                        .is_err()
                        && !token.is_cancelled()
                    {
                        counters.errors.fetch_add(1, Ordering::Relaxed);
                    }
                    counters.active.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });
        Ok(Self {
            address,
            stop,
            listener: Some(task),
            tasks,
            stats,
        })
    }
    pub fn received(&self) -> u64 {
        self.stats.received.load(Ordering::Relaxed)
    }
    pub fn opened(&self) -> u64 {
        self.stats.opened.load(Ordering::Relaxed)
    }
    pub fn errors(&self) -> u64 {
        self.stats.errors.load(Ordering::Relaxed)
    }
    pub async fn shutdown(&mut self) -> Result<()> {
        self.stop.cancel();
        if let Some(task) = self.listener.take() {
            task.await?;
        }
        self.tasks.close();
        timeout(Duration::from_secs(3), self.tasks.wait())
            .await
            .context("mock shutdown timeout")?;
        ensure!(
            self.stats.active.load(Ordering::Relaxed) == 0,
            "mock tasks remained active"
        );
        Ok(())
    }
}
impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

async fn mock_connection(
    mut control: TcpStream,
    stop: CancellationToken,
    options: MockOptions,
    stats: Arc<ServerCounters>,
) -> Result<()> {
    let handshake = async {
        let mut greeting = [0; 3];
        control.read_exact(&mut greeting).await?;
        ensure!(greeting == [5, 1, 0], "invalid mock greeting");
        control.write_all(&[5, 0]).await?;
        let mut request = [0; 10];
        control.read_exact(&mut request).await?;
        ensure!(
            request == [5, 3, 0, 1, 0, 0, 0, 0, 0, 0],
            "invalid UDP ASSOCIATE request"
        );
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let mut reply = vec![5, 0, 0];
        encode_address(udp.local_addr()?, &mut reply);
        control.write_all(&reply).await?;
        Ok::<_, anyhow::Error>(udp)
    };
    let udp = tokio::select! {_=stop.cancelled()=>return Ok(()),result=timeout(Duration::from_secs(3),handshake)=>result??};
    let mut bytes = vec![0; 65535];
    let mut control_byte = [0; 1];
    let mut received = 0;
    loop {
        tokio::select! {
            _=stop.cancelled()=>return Ok(()),
            _=control.read(&mut control_byte)=>return Ok(()),
            result=udp.recv_from(&mut bytes)=> {
                let (size,peer)=result?;let (mut source,payload)=decode_udp(&bytes[..size])?;
                stats.received.fetch_add(1,Ordering::Relaxed);received+=1;
                if !options.sink {
                    if options.change_source_port {source.set_port(source.port()+1);}
                    if !options.response_delay.is_zero() {
                        tokio::select! {_=stop.cancelled()=>return Ok(()),_=tokio::time::sleep(options.response_delay)=>{}}
                    }
                    let binding;
                    let payload=if options.stun_binding {
                        binding=crate::stun::binding_response(payload,"203.0.113.123:40000".parse()?)?;
                        binding.as_slice()
                    }else{payload};
                    let reply=encode_udp(source,payload)?;udp.send_to(&reply,peer).await?;
                }
                if options.close_after.is_some_and(|limit|received>=limit) {
                    tokio::select! {_=stop.cancelled()=>{},_=tokio::time::sleep(options.close_delay)=>{}}
                    return Ok(());
                }
            }
        }
    }
}

#[derive(Serialize)]
pub struct Report {
    pub passed: bool,
    pub scope: &'static str,
    pub seconds: u64,
    pub requested_pps: u32,
    pub send_seconds: f64,
    pub measured_seconds: f64,
    pub endpoints: usize,
    pub payload_bytes: usize,
    pub offered: u64,
    pub admission_errors: u64,
    pub unique_replies: u64,
    pub missing_replies: u64,
    pub duplicate_replies: u64,
    pub invalid_replies: u64,
    pub payload_mbps: f64,
    pub latency_p50_us: u64,
    pub latency_p95_us: u64,
    pub latency_p99_us: u64,
    pub mock_associations: u64,
    pub mock_errors: u64,
    pub shutdown_ms: f64,
    pub before_shutdown: Snapshot,
    pub after_shutdown: Snapshot,
}

pub async fn run(seconds: u64, pps: u32, endpoints: usize, payload_bytes: usize) -> Result<Report> {
    ensure!(
        (1..=300).contains(&seconds) && (1..=100000).contains(&pps),
        "invalid lab duration/rate"
    );
    ensure!(
        (1..=128).contains(&endpoints) && (16..=1400).contains(&payload_bytes),
        "invalid endpoint/payload size"
    );
    ensure!(
        seconds * u64::from(pps) <= 3_000_000,
        "lab packet limit exceeded"
    );
    let mut server = MockServer::start(MockOptions::default()).await?;
    let (reply_tx, mut reply_rx) = mpsc::channel(4096);
    let hub = UdpHub::new(Config::local(server.address), reply_tx)?;
    let total = seconds * u64::from(pps);
    let receiver_stop = CancellationToken::new();
    let token = receiver_stop.clone();
    let unique = Arc::new(AtomicU64::new(0));
    let received_count = unique.clone();
    let started = Instant::now();
    let receiver = tokio::spawn(async move {
        let mut seen = vec![false; total as usize];
        let mut latencies = Vec::with_capacity(total as usize);
        let (mut duplicates, mut invalid) = (0, 0);
        loop {
            let reply = tokio::select! {_=token.cancelled()=>break,reply=reply_rx.recv()=>reply};
            let Some(reply) = reply else { break };
            if reply.payload.len() != payload_bytes
                || reply.payload[16..].iter().any(|value| *value != 0xa5)
            {
                invalid += 1;
                continue;
            }
            let sequence =
                u64::from_be_bytes(reply.payload[..8].try_into().expect("checked length"));
            if sequence >= total {
                invalid += 1;
                continue;
            }
            let endpoint = sequence as usize % endpoints;
            let client: SocketAddr = format!("192.0.2.1:{}", 40000 + endpoint)
                .parse()
                .expect("literal");
            let target: SocketAddr =
                format!("203.0.113.1:{}", 3478 + ((sequence / endpoints as u64) % 2))
                    .parse()
                    .expect("literal");
            if reply.client != client || reply.source != target {
                invalid += 1;
                continue;
            }
            if seen[sequence as usize] {
                duplicates += 1;
                continue;
            }
            seen[sequence as usize] = true;
            let sent = u64::from_be_bytes(reply.payload[8..16].try_into().expect("checked length"));
            let elapsed = started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
            latencies.push(elapsed.saturating_sub(sent) / 1000);
            received_count.fetch_add(1, Ordering::Relaxed);
        }
        (latencies, duplicates, invalid)
    });
    let mut tick = tokio::time::interval(Duration::from_millis(1));
    let (mut offered, mut admission_errors) = (0, 0);
    while offered < total {
        tick.tick().await;
        let due = ((started.elapsed().as_secs_f64() * f64::from(pps)) as u64).min(total);
        let burst = (due - offered).min(128);
        for _ in 0..burst {
            let sequence = offered;
            let endpoint = sequence as usize % endpoints;
            let client = format!("192.0.2.1:{}", 40000 + endpoint).parse()?;
            let target =
                format!("203.0.113.1:{}", 3478 + ((sequence / endpoints as u64) % 2)).parse()?;
            let mut payload = vec![0xa5; payload_bytes];
            payload[..8].copy_from_slice(&sequence.to_be_bytes());
            payload[8..16].copy_from_slice(&(started.elapsed().as_nanos() as u64).to_be_bytes());
            if hub.submit(client, target, payload).is_err() {
                admission_errors += 1;
            }
            offered += 1;
        }
    }
    let send_seconds = started.elapsed().as_secs_f64();
    let drain = Instant::now() + Duration::from_secs(3);
    while unique.load(Ordering::Relaxed) < offered - admission_errors && Instant::now() < drain {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    receiver_stop.cancel();
    let (mut latencies, duplicates, invalid) = receiver.await?;
    let measured_seconds = started.elapsed().as_secs_f64();
    let before_shutdown = hub.snapshot();
    let shutdown = Instant::now();
    hub.shutdown().await;
    server.shutdown().await?;
    let shutdown_ms = shutdown.elapsed().as_secs_f64() * 1000.0;
    latencies.sort_unstable();
    let percentile = |percent: usize| {
        latencies
            .get(latencies.len().saturating_sub(1) * percent / 100)
            .copied()
            .unwrap_or(0)
    };
    let unique_replies = unique.load(Ordering::Relaxed);
    let after_shutdown = hub.snapshot();
    let passed = unique_replies == offered
        && admission_errors == 0
        && invalid == 0
        && duplicates == 0
        && server.errors() == 0
        && before_shutdown.queue_full == 0
        && before_shutdown.endpoint_full == 0
        && before_shutdown.reply_full == 0
        && before_shutdown.protocol_errors == 0
        && before_shutdown.connect_errors == 0
        && before_shutdown.send_errors == 0
        && after_shutdown.active_endpoints == 0
        && after_shutdown.active_tasks == 0;
    Ok(Report {
        passed,
        scope: "loopback SOCKS5 UDP lab only; no WinDivert capture or hotspot routing",
        seconds,
        requested_pps: pps,
        send_seconds,
        measured_seconds,
        endpoints,
        payload_bytes,
        offered,
        admission_errors,
        unique_replies,
        missing_replies: offered - unique_replies,
        duplicate_replies: duplicates,
        invalid_replies: invalid,
        payload_mbps: unique_replies as f64 * payload_bytes as f64 * 8.0 / measured_seconds / 1e6,
        latency_p50_us: percentile(50),
        latency_p95_us: percentile(95),
        latency_p99_us: percentile(99),
        mock_associations: server.opened(),
        mock_errors: server.errors(),
        shutdown_ms,
        before_shutdown,
        after_shutdown,
    })
}
