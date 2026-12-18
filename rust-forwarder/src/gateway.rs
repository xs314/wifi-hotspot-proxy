//! IPv4 hotspot -> direct/SOCKS5/HTTP egress, with managed DNS identities.
use crate::{
    direct,
    dns::Resolver,
    flows::Table,
    hub::{Reply, UdpHub},
    packet::{Tcp, Udp, udp_reply},
    settings::{ProxyMode, Settings},
};
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{Semaphore, mpsc},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
pub struct Config {
    pub owner_pid: Option<u32>,
    pub all_clients: bool,
    pub client: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub if_index: u32,
    pub seconds: u64,
    pub fake_only: bool,
    pub settings: Settings,
    pub dll: PathBuf,
    pub stop_file: PathBuf,
    pub status_file: PathBuf,
    pub identities_file: PathBuf,
}
#[derive(Default)]
pub struct Counters {
    tcp_packets: AtomicU64,
    udp_packets: AtomicU64,
    dns_queries: AtomicU64,
    ipv6_connections: AtomicU64,
    active_tcp: AtomicU64,
    up: AtomicU64,
    down: AtomicU64,
    rejected: AtomicU64,
    driver_errors: AtomicU64,
    tcp_resets: AtomicU64,
    stale_streams: AtomicU64,
    connection_failures: AtomicU64,
    resolution_failures: AtomicU64,
    relay_failures: AtomicU64,
    packet_failures: AtomicU64,
    upstream_connections: AtomicU64,
    udp_unsupported: AtomicU64,
}
#[derive(Serialize)]
pub struct Snapshot {
    pub tcp_packets: u64,
    pub udp_packets: u64,
    pub dns_queries: u64,
    pub ipv6_connections: u64,
    pub active_tcp: u64,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub rejected: u64,
    pub driver_errors: u64,
    pub tcp_resets: u64,
    pub stale_streams: u64,
    pub connection_failures: u64,
    pub resolution_failures: u64,
    pub relay_failures: u64,
    pub packet_failures: u64,
    pub upstream_connections: u64,
    pub udp_unsupported: u64,
}
impl Counters {
    fn snapshot(&self) -> Snapshot {
        let n = |v: &AtomicU64| v.load(Ordering::Relaxed);
        Snapshot {
            tcp_packets: n(&self.tcp_packets),
            udp_packets: n(&self.udp_packets),
            dns_queries: n(&self.dns_queries),
            ipv6_connections: n(&self.ipv6_connections),
            active_tcp: n(&self.active_tcp),
            up_bytes: n(&self.up),
            down_bytes: n(&self.down),
            rejected: n(&self.rejected),
            driver_errors: n(&self.driver_errors),
            tcp_resets: n(&self.tcp_resets),
            stale_streams: n(&self.stale_streams),
            connection_failures: n(&self.connection_failures),
            resolution_failures: n(&self.resolution_failures),
            relay_failures: n(&self.relay_failures),
            packet_failures: n(&self.packet_failures),
            upstream_connections: n(&self.upstream_connections),
            udp_unsupported: n(&self.udp_unsupported),
        }
    }
}
pub async fn connect_outbound(
    resolver: &Resolver,
    settings: &Settings,
    target: SocketAddr,
) -> Result<tokio::net::TcpStream> {
    match settings.proxy_mode {
        ProxyMode::Direct => {
            let targets = resolver.targets(target).await?;
            direct::connect_resolved(targets, settings.into()).await
        }
        ProxyMode::Socks5 | ProxyMode::Http => {
            let target = resolver.proxy_target(target)?;
            crate::proxy::connect_target(settings, &target).await
        }
        ProxyMode::None => anyhow::bail!("None disables phone capture"),
    }
}
pub fn udp_supported(mode: ProxyMode) -> bool {
    matches!(mode, ProxyMode::Direct | ProxyMode::Socks5)
}

// UDP has no connection handshake to race. Probe the local routing table
// without sending application data, and never infer a remote proxy's routes
// from this machine's IPv6 connectivity.
#[cfg(any(windows, test))]
fn udp_target(
    targets: &[SocketAddr],
    settings: &Settings,
    has_route: impl FnOnce(SocketAddr) -> bool,
) -> Option<SocketAddr> {
    use crate::settings::IpPreference;
    let first = *targets.first()?;
    let preferred = match settings.ip_preference {
        IpPreference::PreferIpv4 => targets.iter().find(|a| a.is_ipv4()),
        IpPreference::PreferIpv6 => targets.iter().find(|a| a.is_ipv6()),
        IpPreference::System => None,
    }
    .copied()
    .unwrap_or(first);
    if settings.proxy_mode == ProxyMode::Direct
        && let Some(other) = targets.iter().find(|a| a.is_ipv4() != preferred.is_ipv4())
        && !has_route(preferred)
    {
        return Some(*other);
    }
    Some(preferred)
}
pub fn public_filter() -> &'static str {
    "ip.DstAddr > 0.255.255.255 and ip.DstAddr < 224.0.0.0 and (ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) and (ip.DstAddr < 100.64.0.0 or ip.DstAddr > 100.127.255.255) and (ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255) and (ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255) and (ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) and (ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255)"
}
pub fn filters(config: &Config) -> [String; 3] {
    let target = if config.fake_only {
        "(ip.DstAddr >= 198.18.0.0 and ip.DstAddr <= 198.19.255.255)"
    } else {
        public_filter()
    };
    let source = if config.all_clients {
        let b = config.gateway.octets();
        format!(
            "(ip.SrcAddr >= {}.{}.{}.1 and ip.SrcAddr <= {}.{}.{}.254 and ip.SrcAddr != {})",
            b[0], b[1], b[2], b[0], b[1], b[2], config.gateway
        )
    } else {
        format!("ip.SrcAddr == {}", config.client)
    };
    let destination = source.replace("ip.SrcAddr", "ip.DstAddr");
    [
        format!(
            "ip and {} and ((tcp and (({}) or tcp.DstPort == 53)) or (udp and (({}) or udp.DstPort == 53)))",
            source, target, target
        ),
        format!(
            "inbound and ip and {} and ip.DstAddr == {} and ((udp and udp.DstPort == 53) or (tcp and tcp.DstPort == 53))",
            source, config.gateway
        ),
        format!(
            "outbound and ip and tcp and ip.SrcAddr == {} and tcp.SrcPort == {} and {}",
            config.gateway, config.settings.relay_port, destination
        ),
    ]
}
fn in_scope(ip: Ipv4Addr, client: Ipv4Addr, gateway: Ipv4Addr, all: bool) -> bool {
    let b = ip.octets();
    (all || ip == client)
        && b[..3] == gateway.octets()[..3]
        && (1..=254).contains(&b[3])
        && ip != gateway
}
fn udp_source(
    map: &HashMap<(SocketAddr, SocketAddr), SocketAddrV4>,
    client: SocketAddr,
    remote: SocketAddr,
) -> Option<SocketAddrV4> {
    if let Some(source) = map.get(&(client, remote)) {
        return Some(*source);
    }
    let mut originals = map
        .iter()
        .filter(|((peer, target), _)| *peer == client && target.ip() == remote.ip())
        .map(|(_, original)| *original.ip());
    if let Some(ip) = originals.next() {
        if originals.all(|other| other == ip) {
            return Some(SocketAddrV4::new(ip, remote.port()));
        }
        return None;
    }
    if let SocketAddr::V4(remote) = remote {
        Some(remote)
    } else {
        None
    }
}
#[cfg(windows)]
mod native {
    use super::*;
    use crate::windivert::{Address, Api, Handle};
    struct Frame {
        source: SocketAddrV4,
        target: SocketAddrV4,
        payload: Vec<u8>,
    }
    struct FlowGuard {
        table: Arc<Mutex<Table>>,
        alias: u16,
        stats: Arc<Counters>,
    }
    impl Drop for FlowGuard {
        fn drop(&mut self) {
            self.table
                .lock()
                .expect("flows poisoned")
                .close(self.alias, Instant::now());
            self.stats.active_tcp.fetch_sub(1, Ordering::Relaxed);
        }
    }
    struct Capture {
        all_clients: bool,
        table: Arc<Mutex<Table>>,
        stats: Arc<Counters>,
        stop: CancellationToken,
        sender: Arc<Handle>,
        tx: mpsc::Sender<Frame>,
        client: Ipv4Addr,
        gateway: Ipv4Addr,
        index: u32,
        relay: u16,
    }
    fn capture(
        handle: Arc<Handle>,
        shared: Arc<Capture>,
        reverse: bool,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let mut buffer = vec![0; 65535];
            while !shared.stop.is_cancelled() {
                let mut address = Address::default();
                let n = match handle.recv(&mut buffer, &mut address) {
                    Ok(n) => n,
                    Err(_) => {
                        if !shared.stop.is_cancelled() {
                            shared.stats.driver_errors.fetch_add(1, Ordering::Relaxed);
                            shared.stop.cancel();
                        }
                        break;
                    }
                };
                if shared.stop.is_cancelled() {
                    break;
                }
                let packet = &mut buffer[..n];
                let result = (|| -> Result<()> {
                    if packet.get(9) == Some(&17) && !reverse {
                        let udp = Udp::parse(packet)?;
                        ensure!(
                            in_scope(
                                *udp.source.ip(),
                                shared.client,
                                shared.gateway,
                                shared.all_clients
                            ),
                            "UDP client mismatch"
                        );
                        if shared
                            .tx
                            .try_send(Frame {
                                source: udp.source,
                                target: udp.destination,
                                payload: udp.payload.to_vec(),
                            })
                            .is_err()
                        {
                            shared.stats.rejected.fetch_add(1, Ordering::Relaxed);
                        } else {
                            shared.stats.udp_packets.fetch_add(1, Ordering::Relaxed);
                        }
                        return Ok(());
                    }
                    let tcp = Tcp::parse(packet)?;
                    if reverse {
                        ensure!(
                            tcp.source == SocketAddrV4::new(shared.gateway, shared.relay)
                                && in_scope(
                                    *tcp.destination.ip(),
                                    shared.client,
                                    shared.gateway,
                                    shared.all_clients
                                ),
                            "return scope mismatch"
                        );
                        let key = shared
                            .table
                            .lock()
                            .expect("flows poisoned")
                            .reverse(tcp.destination.port(), *tcp.destination.ip())?;
                        tcp.translate(packet, key.target, key.client)?;
                        handle.send(packet, &Address::injection(shared.index, true))?;
                    } else {
                        ensure!(
                            in_scope(
                                *tcp.source.ip(),
                                shared.client,
                                shared.gateway,
                                shared.all_clients
                            ),
                            "TCP client mismatch"
                        );
                        let alias = shared
                            .table
                            .lock()
                            .expect("flows poisoned")
                            .incoming(tcp, Instant::now())?;
                        tcp.translate(
                            packet,
                            SocketAddrV4::new(*tcp.source.ip(), alias),
                            SocketAddrV4::new(shared.gateway, shared.relay),
                        )?;
                        shared
                            .sender
                            .send(packet, &Address::injection(shared.index, false))?;
                    }
                    shared.stats.tcp_packets.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                })();
                if let Err(error) = result {
                    if error.downcast_ref::<std::io::Error>().is_some() {
                        shared.stats.driver_errors.fetch_add(1, Ordering::Relaxed);
                        shared.stop.cancel();
                        break;
                    }
                    if !reverse
                        && let Ok(tcp) = Tcp::parse(packet)
                        && !tcp.initial_syn()
                        && let Ok(Some(reset)) = tcp.reset_reply(packet)
                    {
                        let _ = shared
                            .sender
                            .send(&reset, &Address::injection(shared.index, true));
                        shared.stats.stale_streams.fetch_add(1, Ordering::Relaxed);
                    } else {
                        shared.stats.packet_failures.fetch_add(1, Ordering::Relaxed);
                    }
                    let count = shared.stats.rejected.fetch_add(1, Ordering::Relaxed) + 1;
                    if count <= 5 {
                        eprintln!("gateway packet rejected: {error}");
                    }
                }
            }
        })
    }
    type ReverseUdp = Arc<Mutex<HashMap<(SocketAddr, SocketAddr), SocketAddrV4>>>;
    struct CaptureGuard {
        stop: CancellationToken,
        handles: Vec<Arc<Handle>>,
    }
    impl Drop for CaptureGuard {
        fn drop(&mut self) {
            self.stop.cancel();
            for handle in &self.handles {
                handle.shutdown_recv();
            }
        }
    }
    pub async fn run(config: Config) -> Result<()> {
        use crate::runtime::{Owner, StatusFile};
        let owner = config.owner_pid.map(Owner::open).transpose()?;
        let mut status = StatusFile::new(config.status_file.clone());
        ensure!(
            config.gateway.is_private()
                && (1..=254).contains(&config.gateway.octets()[3])
                && config.if_index > 0
                && config.seconds <= 3600
                && (config.all_clients
                    || in_scope(config.client, config.client, config.gateway, false)),
            "invalid gateway scope"
        );
        ensure!(
            config.settings.proxy_mode != ProxyMode::None,
            "select DIRECT, SOCKS5 or HTTP before starting phone capture"
        );
        config.settings.validate()?;
        let dns = Resolver::from_upstreams(
            config.settings.dns_servers.clone(),
            Some(&config.identities_file),
        )?;
        // Resolve through the selected servers before opening any capture handle.
        dns.lookup("example.com").await?;
        if matches!(
            config.settings.proxy_mode,
            ProxyMode::Http | ProxyMode::Socks5
        ) {
            // Fail before capture if the selected upstream cannot complete its protocol.
            let stream = crate::proxy::connect_target(
                &config.settings,
                &crate::socks::Address::Domain("example.com".into(), 443),
            )
            .await?;
            drop(stream);
            if config.settings.proxy_mode == ProxyMode::Socks5 {
                let association = tokio::time::timeout(
                    Duration::from_secs(8),
                    crate::socks::Association::connect(config.settings.proxy_endpoint),
                )
                .await??;
                drop(association);
            }
        }
        let listener = TcpListener::bind(SocketAddrV4::new(
            config.gateway,
            config.settings.relay_port,
        ))
        .await?;
        let mut udp_server = if udp_supported(config.settings.proxy_mode) {
            Some(crate::server::Server::start_gateway_bridge(config.settings.clone()).await?)
        } else {
            None
        };
        let stop = CancellationToken::new();
        let table = Arc::new(Mutex::new(Table::new(config.settings.max_connections)));
        let stats = Arc::new(Counters::default());
        let tasks = TaskTracker::new();
        let admission = Arc::new(Semaphore::new(config.settings.max_connections));
        let dns_slots = Arc::new(Semaphore::new(32));
        let (frames_tx, mut frames_rx) = mpsc::channel::<Frame>(128);
        let (reply_tx, mut replies) = mpsc::channel::<Reply>(128);
        let mut hub_config = crate::hub::Config::local(
            udp_server
                .as_ref()
                .map_or(config.settings.proxy_endpoint, |server| server.address),
        );
        hub_config.max_endpoints = config.settings.max_udp_associations;
        hub_config.idle = Duration::from_secs(config.settings.udp_idle_seconds);
        let hub = UdpHub::new(hub_config, reply_tx)?;
        let reverse_udp: ReverseUdp = Arc::new(Mutex::new(HashMap::new()));
        let routes = Arc::new(Mutex::new(HashMap::new()));
        let udp_settings = Arc::new(config.settings.clone());
        ensure!(
            !config.stop_file.exists() && !owner.as_ref().is_some_and(Owner::exited),
            "gateway start cancelled before capture"
        );
        let api = Api::load(&config.dll)?;
        let expressions = filters(&config);
        for (expression, layer) in expressions.iter().zip([1, 0, 0]) {
            api.validate(expression, layer)?;
        }
        let sender = api.open("false", 0, -200, 8)?;
        let returns = api.open(&expressions[2], 0, 0, 0)?;
        let gateway_dns = api.open(&expressions[1], 0, 0, 0)?;
        let forward = api.open(&expressions[0], 1, 0, 0)?;
        let _capture_guard = CaptureGuard {
            stop: stop.clone(),
            handles: vec![forward.clone(), returns.clone(), gateway_dns.clone()],
        };
        let shared = Arc::new(Capture {
            all_clients: config.all_clients,
            table: table.clone(),
            stats: stats.clone(),
            stop: stop.clone(),
            sender: sender.clone(),
            tx: frames_tx,
            client: config.client,
            gateway: config.gateway,
            index: config.if_index,
            relay: config.settings.relay_port,
        });
        let threads = vec![
            capture(returns.clone(), shared.clone(), true),
            capture(gateway_dns.clone(), shared.clone(), false),
            capture(forward.clone(), shared, false),
        ];
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        let started = Instant::now();
        let mut last_sweep = Instant::now();
        println!(
            "{}",
            serde_json::json!({"event":"ready","client":config.client,"fake_only":config.fake_only,"dns_servers":config.settings.dns_servers,"egress_mode":config.settings.proxy_mode,"udp_supported":udp_supported(config.settings.proxy_mode)})
        );
        let reason = loop {
            tokio::select! {
                _=stop.cancelled()=>break "driver-error",
                _=tokio::signal::ctrl_c()=>break "signal",
                _=tick.tick()=>{
                    if config.stop_file.exists(){break "stop-file";}
                    if owner.as_ref().is_some_and(Owner::exited){break "owner-exited";}
                    if udp_server.as_ref().is_some_and(crate::server::Server::is_stopped){break "bridge-error";}
                    if config.seconds>0&&started.elapsed().as_secs()>=config.seconds{break "duration";}
                    table.lock().expect("flows poisoned").sweep(Instant::now());
                    let report=serde_json::json!({"running":true,"client":if config.all_clients{"全部热点设备".to_owned()}else{config.client.to_string()},"all_clients":config.all_clients,"pid":std::process::id(),"scope":if config.fake_only{"fake-ip-only"}else{"public-ipv4"},"egress_mode":config.settings.proxy_mode,"udp_supported":udp_supported(config.settings.proxy_mode),"stats":stats.snapshot(),"flows":table.lock().expect("flows poisoned").snapshot(),"udp":hub.snapshot(),"dns_servers":config.settings.dns_servers,"dns":dns.snapshot()});
                    status.publish(&report)?;
                    if last_sweep.elapsed()>Duration::from_secs(5){let active=hub.active_clients();reverse_udp.lock().expect("UDP reverse poisoned").retain(|(client,_),_|active.contains(client));last_sweep=Instant::now();}
                }
                frame=frames_rx.recv()=>{let Some(frame)=frame else{break "capture-ended"};
                    if frame.target.port()==53 {
                        stats.dns_queries.fetch_add(1,Ordering::Relaxed);let Ok(permit)=dns_slots.clone().try_acquire_owned() else{stats.rejected.fetch_add(1,Ordering::Relaxed);continue;};
                        let (dns,sender,token,stats)=(dns.clone(),sender.clone(),stop.clone(),stats.clone());let index=config.if_index;
                        tasks.spawn(async move{let _permit=permit;let result=tokio::select!{_=token.cancelled()=>return,value=dns.answer(&frame.payload)=>value};
                            if let Ok(reply)=result {if let Ok(packet)=udp_reply(frame.target,frame.source,&reply){let sent=tokio::task::spawn_blocking(move||sender.send(&packet,&Address::udp_injection(index))).await;if !matches!(sent,Ok(Ok(()))){stats.driver_errors.fetch_add(1,Ordering::Relaxed);}}}else{stats.rejected.fetch_add(1,Ordering::Relaxed);}
                        });
                    }else {
                        if !udp_supported(config.settings.proxy_mode){stats.udp_unsupported.fetch_add(1,Ordering::Relaxed);continue;}
                        if config.settings.block_quic&&frame.target.port()==443 {stats.rejected.fetch_add(1,Ordering::Relaxed);continue;}
                        let (dns,hub,mappings,stats,token)=(dns.clone(),hub.clone(),reverse_udp.clone(),stats.clone(),stop.clone());
                        let routes=routes.clone();
                        let settings=udp_settings.clone();
                        // Bounded admission also covers DNS resolution for newly seen UDP destinations.
                        let Ok(permit)=dns_slots.clone().try_acquire_owned()else{stats.rejected.fetch_add(1,Ordering::Relaxed);continue;};
                        tasks.spawn(async move {let _permit=permit;let targets=tokio::select!{_=token.cancelled()=>return,targets=dns.targets(frame.target.into())=>targets};
                            let target=targets.ok().and_then(|targets|udp_target(&targets,&settings,|address|{
                                let mut cache=routes.lock().expect("UDP route cache poisoned");
                                if let Some(&(at,usable))=cache.get(&address.ip())
                                    && Instant::now().duration_since(at)<Duration::from_secs(15) {return usable;}
                                let bind=if address.is_ipv6(){"[::]:0"}else{"0.0.0.0:0"};
                                let usable=std::net::UdpSocket::bind(bind).and_then(|s|s.connect(address)).is_ok();
                                if cache.len()>=2048 {cache.clear();}
                                cache.insert(address.ip(),(Instant::now(),usable));
                                usable
                            }));
                            let Some(target)=target else {stats.rejected.fetch_add(1,Ordering::Relaxed);return;};
                            let mut map=mappings.lock().expect("UDP reverse poisoned");
                            let key=(frame.source.into(),target);
                            if map.len()>=65536 && !map.contains_key(&key) {stats.rejected.fetch_add(1,Ordering::Relaxed);return;}
                            map.insert(key,frame.target);
                            drop(map);
                            if hub.submit(frame.source.into(),target,frame.payload).is_err(){stats.rejected.fetch_add(1,Ordering::Relaxed);}
                        });
                    }
                }
                reply=replies.recv()=>{if let Some(reply)=reply {let SocketAddr::V4(client)=reply.client else{continue};let source=reverse_udp.lock().expect("UDP reverse poisoned").get(&(reply.client,reply.source)).copied();
                    let source=source.or_else(||udp_source(&reverse_udp.lock().expect("UDP reverse poisoned"),reply.client,reply.source));if let Some(source)=source {let packet=udp_reply(source,client,&reply.payload)?;let sender=sender.clone();let index=config.if_index;let sent=tokio::task::spawn_blocking(move||sender.send(&packet,&Address::udp_injection(index))).await;if !matches!(sent,Ok(Ok(()))){stats.driver_errors.fetch_add(1,Ordering::Relaxed);}}
                }}
                accepted=listener.accept()=>{let (mut client,peer)=accepted?;let SocketAddr::V4(peer)=peer else{continue};let accepted=table.lock().expect("flows poisoned").accept(peer);let Ok((alias,key))=accepted else{stats.rejected.fetch_add(1,Ordering::Relaxed);continue};
                    let Ok(permit)=admission.clone().try_acquire_owned()else{table.lock().expect("flows poisoned").close(alias,Instant::now());continue};
                    stats.active_tcp.fetch_add(1,Ordering::Relaxed);let guard=FlowGuard{table:table.clone(),alias,stats:stats.clone()};let (dns,stats,token,settings)=(dns.clone(),stats.clone(),stop.clone(),config.settings.clone());
                    tasks.spawn(async move{let _guard=guard;let _permit=permit;let mut stage="dns";let operation=async{
                        if key.target.port()==53 {
                            stats.dns_queries.fetch_add(1,Ordering::Relaxed);
                            let request=tokio::time::timeout(Duration::from_secs(10), async {
                                let length=client.read_u16().await? as usize;
                                ensure!((12..=4096).contains(&length),"invalid DNS TCP query length");
                                let mut request=vec![0;length];
                                client.read_exact(&mut request).await?;
                                Ok::<_,anyhow::Error>(request)
                            }).await??;
                            let response=dns.answer(&request).await?;
                            client.write_all(&(response.len() as u16).to_be_bytes()).await?;
                            client.write_all(&response).await?;
                            return Ok::<(),anyhow::Error>(());
                        }
                        stage="connect";let mut outgoing=connect_outbound(&dns,&settings,key.target.into()).await?;stage="relay";
                        if settings.proxy_mode==ProxyMode::Direct {if outgoing.peer_addr()?.is_ipv6(){stats.ipv6_connections.fetch_add(1,Ordering::Relaxed);}}
                        else {stats.upstream_connections.fetch_add(1,Ordering::Relaxed);}
                        let (up,down)=tokio::io::copy_bidirectional_with_sizes(&mut client,&mut outgoing,65536,65536).await?;stats.up.fetch_add(up,Ordering::Relaxed);stats.down.fetch_add(down,Ordering::Relaxed);Ok(())};
                        let outcome=tokio::select!{_=token.cancelled()=>return,result=operation=>result};if let Err(error)=outcome{use crate::diagnostics::{classify,Fault};let fault=classify(&error,stage);match fault{Fault::PeerReset=>{stats.tcp_resets.fetch_add(1,Ordering::Relaxed);},Fault::Resolution=>{stats.resolution_failures.fetch_add(1,Ordering::Relaxed);},Fault::Connection|Fault::Timeout=>{stats.connection_failures.fetch_add(1,Ordering::Relaxed);},Fault::Relay=>{stats.relay_failures.fetch_add(1,Ordering::Relaxed);}}let n=stats.rejected.fetch_add(1,Ordering::Relaxed)+1;if n<=20{eprintln!("gateway TCP {} -> {} [{fault:?}]: {error}",key.client,key.target);}}
                    });
                }
            }
        };
        stop.cancel();
        for handle in [&forward, &returns, &gateway_dns] {
            handle.shutdown_recv();
        }
        drop(listener);
        tasks.close();
        tasks.wait().await;
        hub.shutdown().await;
        if let Some(server) = &mut udp_server {
            server.shutdown().await?;
        }
        tokio::task::spawn_blocking(move || {
            for thread in threads {
                let _ = thread.join();
            }
        })
        .await?;
        drop(forward);
        drop(returns);
        drop(gateway_dns);
        drop(sender);
        table.lock().expect("flows poisoned").clear();
        status.finish(&serde_json::json!({"running":false,"reason":reason,"stats":stats.snapshot(),"udp":hub.snapshot(),"flows":table.lock().expect("flows poisoned").snapshot(),"dns":dns.snapshot()}))?;
        ensure!(reason != "driver-error", "capture driver failed");
        ensure!(
            reason != "bridge-error",
            "gateway UDP bridge stopped unexpectedly"
        );
        Ok(())
    }
}
#[cfg(windows)]
pub use native::run;
#[cfg(not(windows))]
pub async fn run(_: Config) -> Result<()> {
    anyhow::bail!("gateway requires Windows")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn udp_honors_preference_and_does_not_probe_on_behalf_of_a_proxy() {
        let v4 = "192.0.2.1:443".parse().unwrap();
        let v6 = "[2001:db8::1]:443".parse().unwrap();
        let mut settings = Settings::default();
        assert_eq!(udp_target(&[v6, v4], &settings, |_| false), Some(v4));
        assert_eq!(udp_target(&[v4, v6], &settings, |_| true), Some(v6));
        settings.ip_preference = crate::settings::IpPreference::PreferIpv4;
        assert_eq!(udp_target(&[v6, v4], &settings, |_| true), Some(v4));
        settings.proxy_mode = ProxyMode::Socks5;
        assert_eq!(
            udp_target(&[v6, v4], &settings, |_| panic!("unexpected route probe")),
            Some(v4)
        );
        assert_eq!(udp_target(&[v6], &settings, |_| false), Some(v6));
    }
    #[test]
    fn nonstandard_gateway_excludes_only_network_broadcast_and_gateway() {
        let gateway = Ipv4Addr::new(10, 42, 0, 2);
        let client = Ipv4Addr::new(10, 42, 0, 1);
        for host in 0..=255 {
            let ip = Ipv4Addr::new(10, 42, 0, host);
            assert_eq!(
                in_scope(ip, client, gateway, true),
                !matches!(host, 0 | 2 | 255)
            );
            assert_eq!(in_scope(ip, client, gateway, false), host == 1);
        }
        assert!(!in_scope(
            Ipv4Addr::new(10, 42, 1, 1),
            client,
            gateway,
            true
        ));
    }
    #[test]
    fn udp_changed_reply_port_keeps_original_fake_ip() {
        let client = "192.168.137.47:40000".parse().unwrap();
        let real = "[2001:db8::1]:3478".parse().unwrap();
        let original: SocketAddrV4 = "198.18.0.1:3478".parse().unwrap();
        let mut map = HashMap::new();
        map.insert((client, real), original);
        assert_eq!(
            udp_source(&map, client, "[2001:db8::1]:50000".parse().unwrap()),
            Some("198.18.0.1:50000".parse().unwrap())
        );
        assert!(udp_source(&map, "192.168.137.48:40000".parse().unwrap(), real).is_none());
    }
}
