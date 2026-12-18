//! Explicit single-client capture at a reserved benchmark address.
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
};

pub const TARGET: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 254);
pub struct Config {
    pub client: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub if_index: u32,
    pub relay_port: u16,
    pub backend_port: u16,
    pub seconds: u64,
    pub dll: PathBuf,
    pub stop_file: Option<PathBuf>,
    pub report: Option<PathBuf>,
    pub udp_stun: bool,
}
pub fn filters(config: &Config) -> (String, String) {
    (
        format!(
            "ip and tcp and ip.SrcAddr == {} and ip.DstAddr == {} and tcp.DstPort == {}",
            config.client, TARGET, config.backend_port
        ),
        format!(
            "outbound and ip and tcp and ip.SrcAddr == {} and tcp.SrcPort == {} and ip.DstAddr == {}",
            config.gateway, config.relay_port, config.client
        ),
    )
}
pub fn udp_stun_filter(config: &Config) -> String {
    format!(
        "ip and udp and ip.SrcAddr == {} and ip.DstAddr == {} and udp.DstPort == 18081",
        config.client, TARGET
    )
}

#[cfg(windows)]
mod native {
    use super::*;
    use crate::{
        flows::{Key, Table},
        hub::UdpHub,
        lab::{MockOptions, MockServer},
        packet::{Tcp, Udp, udp_reply},
        tcp,
        windivert::{Address, Api, Handle},
    };
    use std::{
        net::SocketAddr,
        sync::{
            Arc, Mutex,
            atomic::{AtomicU64, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };
    use tokio::{
        net::TcpListener,
        sync::{OwnedSemaphorePermit, Semaphore, mpsc},
        time::{MissedTickBehavior, timeout},
    };
    use tokio_util::{sync::CancellationToken, task::TaskTracker};
    #[derive(Default)]
    struct Packets {
        forward: AtomicU64,
        reverse: AtomicU64,
        rejected: AtomicU64,
        driver_errors: AtomicU64,
        relay_rejected: AtomicU64,
        udp_forward: AtomicU64,
        udp_reverse: AtomicU64,
    }
    #[derive(Serialize)]
    struct PacketSnapshot {
        forward: u64,
        reverse: u64,
        rejected: u64,
        driver_errors: u64,
        relay_rejected: u64,
        udp_forward: u64,
        udp_reverse: u64,
    }
    impl Packets {
        fn snapshot(&self) -> PacketSnapshot {
            PacketSnapshot {
                forward: self.forward.load(Ordering::Relaxed),
                reverse: self.reverse.load(Ordering::Relaxed),
                rejected: self.rejected.load(Ordering::Relaxed),
                driver_errors: self.driver_errors.load(Ordering::Relaxed),
                relay_rejected: self.relay_rejected.load(Ordering::Relaxed),
                udp_forward: self.udp_forward.load(Ordering::Relaxed),
                udp_reverse: self.udp_reverse.load(Ordering::Relaxed),
            }
        }
    }
    #[derive(Serialize)]
    struct Report<'a> {
        event: &'a str,
        implementation: &'static str,
        scope: &'static str,
        client: Ipv4Addr,
        target: SocketAddrV4,
        backend: SocketAddrV4,
        reason: &'a str,
        packets: PacketSnapshot,
        flows: crate::flows::Snapshot,
        relay: tcp::Snapshot,
        active_tasks: usize,
        handles_closed: bool,
        udp: Option<crate::hub::Snapshot>,
        stun_mock_errors: Option<u64>,
    }
    struct FlowGuard {
        table: Arc<Mutex<Table>>,
        alias: u16,
        _permit: OwnedSemaphorePermit,
    }
    impl Drop for FlowGuard {
        fn drop(&mut self) {
            self.table
                .lock()
                .expect("flow map poisoned")
                .close(self.alias, Instant::now());
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn capture(
        handle: Arc<Handle>,
        sender: Arc<Handle>,
        table: Arc<Mutex<Table>>,
        stats: Arc<Packets>,
        stop: CancellationToken,
        client: Ipv4Addr,
        gateway: Ipv4Addr,
        if_index: u32,
        relay_port: u16,
        backend_port: u16,
        forward: bool,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let mut buffer = vec![0; 65535];
            while !stop.is_cancelled() {
                let mut address = Address::default();
                let length = match handle.recv(&mut buffer, &mut address) {
                    Ok(size) => size,
                    Err(error) => {
                        if !stop.is_cancelled() {
                            stats.driver_errors.fetch_add(1, Ordering::Relaxed);
                            eprintln!("capture receive error: {error}");
                            stop.cancel();
                        }
                        break;
                    }
                };
                if stop.is_cancelled() {
                    break;
                }
                let translated = (|| -> Result<usize> {
                    let packet = Tcp::parse(&buffer[..length])?;
                    if forward {
                        ensure!(
                            *packet.source.ip() == client
                                && packet.destination == SocketAddrV4::new(TARGET, backend_port),
                            "packet outside exact benchmark scope"
                        );
                        let alias = table
                            .lock()
                            .expect("flow map poisoned")
                            .incoming(packet, Instant::now())?;
                        packet.translate(
                            &mut buffer,
                            SocketAddrV4::new(client, alias),
                            SocketAddrV4::new(gateway, relay_port),
                        )
                    } else {
                        ensure!(
                            packet.source == SocketAddrV4::new(gateway, relay_port)
                                && *packet.destination.ip() == client,
                            "return packet outside relay scope"
                        );
                        let key = table
                            .lock()
                            .expect("flow map poisoned")
                            .reverse(packet.destination.port(), client)?;
                        packet.translate(&mut buffer, key.target, key.client)
                    }
                })();
                match translated {
                    Ok(size) => {
                        let outgoing = Address::injection(if_index, !forward);
                        let result = if forward {
                            sender.send(&buffer[..size], &outgoing)
                        } else {
                            handle.send(&buffer[..size], &outgoing)
                        };
                        if let Err(error) = result {
                            stats.driver_errors.fetch_add(1, Ordering::Relaxed);
                            eprintln!("capture send error: {error}");
                            stop.cancel();
                            break;
                        }
                        if forward {
                            stats.forward.fetch_add(1, Ordering::Relaxed);
                        } else {
                            stats.reverse.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(error) => {
                        let rejected = stats.rejected.fetch_add(1, Ordering::Relaxed) + 1;
                        if rejected <= 5 || rejected.is_multiple_of(100) {
                            eprintln!("benchmark packet rejected ({rejected}): {error}");
                        }
                    }
                }
            }
        })
    }

    pub async fn run(config: Config) -> Result<()> {
        ensure!(
            config.client != config.gateway
                && !config.client.is_unspecified()
                && !config.client.is_loopback()
                && !config.client.is_multicast()
                && !config.client.is_broadcast(),
            "invalid client"
        );
        ensure!(
            config.if_index > 0
                && config.relay_port > 0
                && config.backend_port > 0
                && config.relay_port != config.backend_port,
            "invalid interface/ports"
        );
        ensure!(
            (1..=3600).contains(&config.seconds),
            "test duration must be 1..3600 seconds"
        );
        let backend = SocketAddrV4::new(config.gateway, config.backend_port);
        let probe = timeout(
            Duration::from_secs(3),
            tokio::net::TcpStream::connect(backend),
        )
        .await??;
        drop(probe);
        let listener =
            TcpListener::bind(SocketAddrV4::new(config.gateway, config.relay_port)).await?;
        let api = Api::load(&config.dll)?;
        let (forward_filter, return_filter) = filters(&config);
        api.validate(&forward_filter, 1)?;
        api.validate(&return_filter, 0)?;
        let stop = CancellationToken::new();
        let table = Arc::new(Mutex::new(Table::new(256)));
        let packets = Arc::new(Packets::default());
        let relay_stats = Arc::new(tcp::Counters::default());
        let tasks = TaskTracker::new();
        let admission = Arc::new(Semaphore::new(256));
        let mut stun_server = if config.udp_stun {
            Some(
                MockServer::start(MockOptions {
                    stun_binding: true,
                    ..Default::default()
                })
                .await?,
            )
        } else {
            None
        };
        let (reply_tx, mut reply_rx) = mpsc::channel(128);
        let udp_hub = stun_server
            .as_ref()
            .map(|mock| UdpHub::new(crate::hub::Config::local(mock.address), reply_tx))
            .transpose()?;
        // Open every handle before spawning receivers so partial startup cannot strand a receiver.
        let sender = api.open("false", 0, -200, 8)?;
        let returns = api.open(&return_filter, 0, 0, 0)?;
        let forward = api.open(&forward_filter, 1, 0, 0)?;
        let udp_handle = if config.udp_stun {
            Some(api.open(&udp_stun_filter(&config), 1, 0, 0)?)
        } else {
            None
        };
        let mut threads = vec![
            capture(
                returns.clone(),
                sender.clone(),
                table.clone(),
                packets.clone(),
                stop.clone(),
                config.client,
                config.gateway,
                config.if_index,
                config.relay_port,
                config.backend_port,
                false,
            ),
            capture(
                forward.clone(),
                sender.clone(),
                table.clone(),
                packets.clone(),
                stop.clone(),
                config.client,
                config.gateway,
                config.if_index,
                config.relay_port,
                config.backend_port,
                true,
            ),
        ];
        let udp_deliver = if let (Some(handle), Some(hub)) = (&udp_handle, &udp_hub) {
            let (handle, hub, stats, token) =
                (handle.clone(), hub.clone(), packets.clone(), stop.clone());
            let (client, runtime) = (config.client, tokio::runtime::Handle::current());
            threads.push(thread::spawn(move || {
                // UdpHub's TaskTracker spawns async endpoint actors on this runtime.
                let _context = runtime.enter();
                let mut buffer = vec![0; 65535];
                while !token.is_cancelled() {
                    let mut address = Address::default();
                    let size = match handle.recv(&mut buffer, &mut address) {
                        Ok(size) => size,
                        Err(error) => {
                            if !token.is_cancelled() {
                                stats.driver_errors.fetch_add(1, Ordering::Relaxed);
                                eprintln!("UDP capture error: {error}");
                                token.cancel();
                            }
                            break;
                        }
                    };
                    if token.is_cancelled() {
                        break;
                    }
                    let result = (|| -> Result<()> {
                        let packet = Udp::parse(&buffer[..size])?;
                        ensure!(
                            *packet.source.ip() == client
                                && *packet.destination.ip() == TARGET
                                && packet.destination.port() == 18081,
                            "outside UDP/STUN benchmark scope"
                        );
                        hub.submit(
                            packet.source.into(),
                            packet.destination.into(),
                            packet.payload.to_vec(),
                        )
                    })();
                    if result.is_ok() {
                        stats.udp_forward.fetch_add(1, Ordering::Relaxed);
                    } else {
                        stats.rejected.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
            let (sender, stats, token) = (sender.clone(), packets.clone(), stop.clone());
            let (client, if_index) = (config.client, config.if_index);
            Some(tokio::spawn(async move {
                loop {
                    let reply =
                        tokio::select! { _=token.cancelled()=>break, reply=reply_rx.recv()=>reply };
                    let Some(reply) = reply else {
                        break;
                    };
                    let (SocketAddr::V4(source), SocketAddr::V4(peer)) =
                        (reply.source, reply.client)
                    else {
                        continue;
                    };
                    if source != SocketAddrV4::new(TARGET, 18081) || *peer.ip() != client {
                        stats.rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let raw = match udp_reply(source, peer, &reply.payload) {
                        Ok(raw) => raw,
                        Err(_) => {
                            stats.rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    };
                    let handle = sender.clone();
                    let sent = tokio::task::spawn_blocking(move || {
                        handle.send(&raw, &Address::udp_injection(if_index))
                    })
                    .await;
                    if matches!(sent, Ok(Ok(()))) {
                        stats.udp_reverse.fetch_add(1, Ordering::Relaxed);
                    } else {
                        stats.driver_errors.fetch_add(1, Ordering::Relaxed);
                        token.cancel();
                        break;
                    }
                }
            }))
        } else {
            None
        };
        println!(
            "{}",
            serde_json::json!({"event":"ready","implementation":"rust","scope":"benchmark-only","client":config.client,
            "target":SocketAddrV4::new(TARGET,config.backend_port),"backend":backend,"relay_port":config.relay_port,"seconds":config.seconds,
            "forward_filter":forward_filter,"return_filter":return_filter,"udp_stun":config.udp_stun})
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(config.seconds);
        let mut sweep = tokio::time::interval(Duration::from_millis(500));
        let mut report_tick = tokio::time::interval(Duration::from_secs(5));
        let mut stop_tick = tokio::time::interval(Duration::from_millis(200));
        sweep.set_missed_tick_behavior(MissedTickBehavior::Skip);
        report_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        stop_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let signal = tokio::signal::ctrl_c();
        tokio::pin!(signal);
        let reason = loop {
            tokio::select! {
                _=stop.cancelled()=>break "capture-error",
                _=&mut signal=>break "ctrl-c",
                _=tokio::time::sleep_until(deadline)=>break "duration",
                _=stop_tick.tick()=>{if config.stop_file.as_ref().is_some_and(|path|path.exists()){break "stop-file";}},
                _=sweep.tick()=>{table.lock().expect("flow map poisoned").sweep(Instant::now());},
                _=report_tick.tick()=>{println!("{}",serde_json::json!({"event":"stats","packets":packets.snapshot(),"flows":table.lock().expect("flow map poisoned").snapshot(),"relay":relay_stats.snapshot(),"active_tasks":tasks.len(),"udp":udp_hub.as_ref().map(UdpHub::snapshot)}));},
                accepted=listener.accept()=> {
                    let (stream,peer)=match accepted {Ok(value)=>value,Err(error)=>{eprintln!("relay accept: {error}");break "accept-error";}};
                    let accepted=(||->Result<(u16,Key)>{let SocketAddr::V4(peer)=peer else {anyhow::bail!("unexpected IPv6 peer")};table.lock().expect("flow map poisoned").accept(peer)})();
                    let (alias,_key)=match accepted {Ok(value)=>value,Err(_)=>{packets.relay_rejected.fetch_add(1,Ordering::Relaxed);continue;}};
                    let permit=match admission.clone().try_acquire_owned(){Ok(permit)=>permit,Err(_)=>{table.lock().expect("flow map poisoned").close(alias,Instant::now());packets.relay_rejected.fetch_add(1,Ordering::Relaxed);continue;}};
                    let guard=FlowGuard {table:table.clone(),alias,_permit:permit};let (token,stats)=(stop.clone(),relay_stats.clone());
                    tasks.spawn(async move {let _guard=guard;let outcome=tcp::relay(stream,backend.into(),token,stats).await;
                        if let tcp::Outcome::Error(error)=outcome {eprintln!("benchmark relay error: {error}");}});
                }
            }
        };
        // The filter handles stay valid until their blocking receive threads have exited.
        stop.cancel();
        forward.shutdown_recv();
        returns.shutdown_recv();
        sender.shutdown_recv();
        if let Some(handle) = &udp_handle {
            handle.shutdown_recv();
        }
        drop(listener);
        tasks.close();
        tasks.wait().await;
        if let Some(hub) = &udp_hub {
            hub.shutdown().await;
        }
        if let Some(task) = udp_deliver {
            task.await?;
        }
        if let Some(mock) = &mut stun_server {
            mock.shutdown().await?;
        }
        let joined = tokio::task::spawn_blocking(move || {
            let mut okay = true;
            for thread in threads {
                okay &= thread.join().is_ok();
            }
            okay
        })
        .await;
        drop(forward);
        drop(returns);
        drop(sender);
        drop(api);
        drop(udp_handle);
        table.lock().expect("flow map poisoned").clear();
        let report = Report {
            event: "stopped",
            implementation: "rust",
            scope: if config.udp_stun {
                "isolated TCP benchmark and UDP/STUN mock; no mihomo or remote proxy node"
            } else {
                "isolated TCP benchmark with local Node backend; no mihomo or remote proxy node"
            },
            client: config.client,
            target: SocketAddrV4::new(TARGET, config.backend_port),
            backend,
            reason,
            packets: packets.snapshot(),
            flows: table.lock().expect("flow map poisoned").snapshot(),
            relay: relay_stats.snapshot(),
            active_tasks: tasks.len(),
            handles_closed: true,
            udp: udp_hub.as_ref().map(UdpHub::snapshot),
            stun_mock_errors: stun_server.as_ref().map(MockServer::errors),
        };
        let json = serde_json::to_string_pretty(&report)?;
        if let Some(path) = config.report {
            std::fs::write(path, &json)?;
        }
        println!("{}", serde_json::to_string(&report)?);
        ensure!(joined.is_ok_and(|value| value), "capture receiver panicked");
        ensure!(
            report.packets.driver_errors == 0 && reason != "accept-error",
            "capture/accept failed"
        );
        Ok(())
    }
}
#[cfg(windows)]
pub use native::run;
#[cfg(not(windows))]
pub async fn run(_config: Config) -> Result<()> {
    anyhow::bail!("WinDivert benchmark requires Windows")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn real_dll_filter_only_matches_test_target_and_client() {
        use crate::{
            packet::{SYN, test_packet, udp_reply},
            windivert::{Address, Api},
        };
        let config = Config {
            client: "192.168.137.47".parse().unwrap(),
            gateway: "192.168.137.1".parse().unwrap(),
            if_index: 22,
            relay_port: 17891,
            backend_port: 18080,
            seconds: 60,
            dll: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../vendor/WinDivert-2.2.2-A/x64/WinDivert.dll"),
            stop_file: None,
            report: None,
            udp_stun: false,
        };
        if !config.dll.is_file() {
            return;
        }
        let api = Api::load(&config.dll).unwrap();
        let (forward, reverse) = filters(&config);
        api.validate(&forward, 1).unwrap();
        api.validate(&reverse, 0).unwrap();
        for (client, target, expected) in [
            ("192.168.137.47:45000", "198.19.255.254:18080", true),
            ("192.168.137.47:45000", "1.1.1.1:443", false),
            ("192.168.137.48:45000", "198.19.255.254:18080", false),
            ("192.0.2.25:45000", "198.19.255.254:18080", false),
        ] {
            let packet = test_packet(
                client.parse().unwrap(),
                target.parse().unwrap(),
                42,
                SYN,
                b"",
            );
            assert_eq!(
                api.evaluates(&forward, &packet, &Address::default())
                    .unwrap(),
                expected
            );
        }
        let reply = test_packet(
            "192.168.137.1:17891".parse().unwrap(),
            "192.168.137.47:20000".parse().unwrap(),
            42,
            SYN,
            b"",
        );
        assert!(
            api.evaluates(&reverse, &reply, &Address::injection(22, true))
                .unwrap()
        );
        assert!(
            !api.evaluates(&reverse, &reply, &Address::injection(22, false))
                .unwrap()
        );
        // These helpers evaluate filters without opening the capture driver.
        let udp_filter = udp_stun_filter(&config);
        api.validate(&udp_filter, 1).unwrap();
        for (client, target, expected) in [
            ("192.168.137.47:45000", "198.19.255.254:18081", true),
            ("192.168.137.47:45000", "198.19.255.254:18080", false),
            ("192.168.137.47:45000", "1.1.1.1:443", false),
            ("192.168.137.48:45000", "198.19.255.254:18081", false),
            ("192.0.2.25:45000", "198.19.255.254:18081", false),
        ] {
            let packet =
                udp_reply(client.parse().unwrap(), target.parse().unwrap(), b"STUN").unwrap();
            assert_eq!(
                api.evaluates(&udp_filter, &packet, &Address::default())
                    .unwrap(),
                expected
            );
        }
        let tcp = test_packet(
            "192.168.137.47:45000".parse().unwrap(),
            "198.19.255.254:18081".parse().unwrap(),
            42,
            SYN,
            b"",
        );
        assert!(
            !api.evaluates(&udp_filter, &tcp, &Address::default())
                .unwrap()
        );
    }
}
