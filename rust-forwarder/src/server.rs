//! Local SOCKS5 (TCP/UDP) and HTTP proxy, with bounded asynchronous sessions.
use crate::{
    direct, http, proxy,
    settings::{ProxyMode, Settings},
    socks::{self, Address},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
    time::{Instant, timeout},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

#[derive(Default)]
pub struct Counters {
    accepted: AtomicU64,
    active: AtomicU64,
    rejected: AtomicU64,
    errors: AtomicU64,
    up: AtomicU64,
    down: AtomicU64,
    ipv6: AtomicU64,
    udp_active: AtomicU64,
    udp_sent: AtomicU64,
    udp_received: AtomicU64,
    udp_dropped: AtomicU64,
}
#[derive(Serialize)]
pub struct Snapshot {
    pub accepted: u64,
    pub active_tcp: u64,
    pub rejected: u64,
    pub errors: u64,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub ipv6_connections: u64,
    pub active_udp: u64,
    pub udp_sent: u64,
    pub udp_received: u64,
    pub udp_dropped: u64,
}
impl Counters {
    pub fn snapshot(&self) -> Snapshot {
        let get = |n: &AtomicU64| n.load(Ordering::Relaxed);
        Snapshot {
            accepted: get(&self.accepted),
            active_tcp: get(&self.active),
            rejected: get(&self.rejected),
            errors: get(&self.errors),
            up_bytes: get(&self.up),
            down_bytes: get(&self.down),
            ipv6_connections: get(&self.ipv6),
            active_udp: get(&self.udp_active),
            udp_sent: get(&self.udp_sent),
            udp_received: get(&self.udp_received),
            udp_dropped: get(&self.udp_dropped),
        }
    }
}
struct Active {
    stats: Arc<Counters>,
    udp: bool,
    _permit: OwnedSemaphorePermit,
}
impl Drop for Active {
    fn drop(&mut self) {
        if self.udp {
            self.stats.udp_active.fetch_sub(1, Ordering::Relaxed);
        } else {
            self.stats.active.fetch_sub(1, Ordering::Relaxed);
        }
    }
}
pub struct Server {
    pub address: SocketAddr,
    pub stats: Arc<Counters>,
    pub settings: Arc<RwLock<Settings>>,
    stop: CancellationToken,
    task: Option<JoinHandle<()>>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}
impl Server {
    pub async fn start(settings: Settings) -> Result<Self> {
        let address = settings.local_proxy_listen;
        Self::bind(settings, address).await
    }

    // The gateway passes the assigned address directly to its UDP hub. Keep
    // port zero internal so a saved proxy endpoint must still be explicit.
    pub(crate) async fn start_gateway_bridge(settings: Settings) -> Result<Self> {
        Self::bind(settings, (Ipv4Addr::LOCALHOST, 0).into()).await
    }

    async fn bind(mut settings: Settings, listen: SocketAddr) -> Result<Self> {
        settings.validate()?;
        ensure!(
            settings.proxy_mode != ProxyMode::None,
            "None disables the proxy service"
        );
        let listener = TcpListener::bind(listen)
            .await
            .context("bind local proxy")?;
        let address = listener.local_addr()?;
        settings.local_proxy_listen = address;
        settings.validate()?;
        let admission = Arc::new(Semaphore::new(settings.max_connections));
        let udp_admission = Arc::new(Semaphore::new(settings.max_udp_associations));
        let settings = Arc::new(RwLock::new(settings));
        let stats = Arc::new(Counters::default());
        let stop = CancellationToken::new();
        let (config, counters, token) = (settings.clone(), stats.clone(), stop.clone());
        let task = tokio::spawn(async move {
            let tasks = TaskTracker::new();
            loop {
                let accepted =
                    tokio::select! {_=token.cancelled()=>break,value=listener.accept()=>value};
                let (client, peer) = match accepted {
                    Ok(connection) => connection,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(error) => {
                        eprintln!("local proxy accept failed: {error}");
                        break;
                    }
                };
                if !peer.ip().is_loopback() {
                    counters.rejected.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let Ok(permit) = admission.clone().try_acquire_owned() else {
                    counters.rejected.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                counters.accepted.fetch_add(1, Ordering::Relaxed);
                counters.active.fetch_add(1, Ordering::Relaxed);
                let (config, stats, stop, udp_slots) = (
                    config.clone(),
                    counters.clone(),
                    token.clone(),
                    udp_admission.clone(),
                );
                tasks.spawn(async move {
                    let _active=Active {stats:stats.clone(),udp:false,_permit:permit};
                    let options=config.read().expect("proxy settings poisoned").clone();
                    let result=tokio::select!{_=stop.cancelled()=>Ok(()),value=session(client,options,stats.clone(),udp_slots,stop.clone())=>value};
                    if result.is_err(){stats.errors.fetch_add(1,Ordering::Relaxed);}
                });
            }
            token.cancel();
            drop(listener);
            tasks.close();
            tasks.wait().await;
        });
        Ok(Self {
            address,
            stats,
            settings,
            stop,
            task: Some(task),
        })
    }
    pub fn is_stopped(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }
    pub async fn shutdown(&mut self) -> Result<()> {
        self.stop.cancel();
        if let Some(task) = self.task.take() {
            task.await?;
        }
        Ok(())
    }
}

pub fn parse_authority(authority: &str, default_port: Option<u16>) -> Result<Address> {
    ensure!(
        authority.is_ascii()
            && !authority.is_empty()
            && !authority
                .bytes()
                .any(|c| c.is_ascii_whitespace() || c.is_ascii_control())
            && !authority.contains(['@', '/', '\\', '?', '#']),
        "invalid target authority"
    );
    if let Ok(address) = authority.parse::<SocketAddr>() {
        ensure!(address.port() > 0, "target port zero");
        return Ok(Address::Ip(address));
    }
    let (host, port) = if let Some((host, port)) = authority.rsplit_once(':') {
        ensure!(!host.contains(':'), "IPv6 targets need brackets and a port");
        (host, port.parse::<u16>()?)
    } else {
        (authority, default_port.context("target port required")?)
    };
    ensure!(
        !host.is_empty() && host.len() <= 254 && port > 0,
        "invalid domain target"
    );
    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(Address::Ip(SocketAddr::new(ip, port)))
    } else {
        Ok(Address::Domain(host.into(), port))
    }
}
async fn read_target(stream: &mut TcpStream, kind: u8) -> Result<Address> {
    let mut bytes = vec![kind];
    let length = match kind {
        1 => 6,
        4 => 18,
        3 => {
            let n = stream.read_u8().await?;
            bytes.push(n);
            usize::from(n) + 2
        }
        _ => anyhow::bail!("invalid SOCKS address type"),
    };
    let start = bytes.len();
    bytes.resize(start + length, 0);
    stream.read_exact(&mut bytes[start..]).await?;
    Ok(socks::decode_address(&bytes)?.0)
}
async fn socks_reply(stream: &mut TcpStream, code: u8, address: SocketAddr) -> Result<()> {
    let mut bytes = vec![5, code, 0];
    socks::encode_address(address, &mut bytes);
    stream.write_all(&bytes).await?;
    Ok(())
}
async fn tunnel(
    mut client: TcpStream,
    mut outgoing: TcpStream,
    trailing: &[u8],
    stats: Arc<Counters>,
    stop: CancellationToken,
) -> Result<()> {
    client.set_nodelay(true)?;
    outgoing.set_nodelay(true)?;
    if outgoing.peer_addr()?.is_ipv6() {
        stats.ipv6.fetch_add(1, Ordering::Relaxed);
    }
    outgoing.write_all(trailing).await?;
    stats.up.fetch_add(trailing.len() as u64, Ordering::Relaxed);
    // No fixed connection lifetime: long-lived chat/calls must not inherit the benchmark's limit.
    let copied = tokio::select! {_=stop.cancelled()=>return Ok(()),result=tokio::io::copy_bidirectional_with_sizes(&mut client,&mut outgoing,65536,65536)=>result};
    if let Ok((up, down)) = copied {
        stats.up.fetch_add(up, Ordering::Relaxed);
        stats.down.fetch_add(down, Ordering::Relaxed);
    }
    copied?;
    Ok(())
}
async fn session(
    mut client: TcpStream,
    settings: Settings,
    stats: Arc<Counters>,
    udp_slots: Arc<Semaphore>,
    stop: CancellationToken,
) -> Result<()> {
    let first = timeout(Duration::from_secs(10), client.read_u8()).await??;
    if first == 5 {
        let request = timeout(Duration::from_secs(10), async {
            let n = client.read_u8().await?;
            ensure!(n > 0, "empty SOCKS greeting");
            let mut methods = vec![0; n as usize];
            client.read_exact(&mut methods).await?;
            let method = if methods.contains(&0) { 0 } else { 255 };
            client.write_all(&[5, method]).await?;
            ensure!(method == 0, "no supported authentication");
            let mut header = [0; 4];
            client.read_exact(&mut header).await?;
            ensure!(header[0] == 5 && header[2] == 0, "bad SOCKS request");
            Ok::<_, anyhow::Error>((header[1], read_target(&mut client, header[3]).await?))
        })
        .await??;
        match request.0 {
            1 => {
                let outgoing = match proxy::connect_target(&settings, &request.1).await {
                    Ok(stream) => stream,
                    Err(error) => {
                        socks_reply(&mut client, 5, "0.0.0.0:0".parse()?).await?;
                        return Err(error);
                    }
                };
                socks_reply(&mut client, 0, outgoing.local_addr()?).await?;
                tunnel(client, outgoing, &[], stats, stop).await
            }
            3 => {
                if settings.proxy_mode == ProxyMode::Http {
                    socks_reply(&mut client, 7, "0.0.0.0:0".parse()?).await?;
                    return Ok(());
                }
                let permit = match udp_slots.try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        stats.rejected.fetch_add(1, Ordering::Relaxed);
                        socks_reply(&mut client, 1, "0.0.0.0:0".parse()?).await?;
                        return Ok(());
                    }
                };
                stats.udp_active.fetch_add(1, Ordering::Relaxed);
                let _active = Active {
                    stats: stats.clone(),
                    udp: true,
                    _permit: permit,
                };
                udp_association(client, settings, stats, stop).await
            }
            _ => {
                socks_reply(&mut client, 7, "0.0.0.0:0".parse()?).await?;
                Ok(())
            }
        }
    } else {
        let head = timeout(
            Duration::from_secs(10),
            http::read_head(&mut client, vec![first]),
        )
        .await??;
        let (target, forward_head) = if head.method == "CONNECT" {
            (parse_authority(&head.target, None)?, None)
        } else {
            let url = head
                .target
                .strip_prefix("http://")
                .context("HTTP proxy expects absolute http URL or CONNECT")?;
            let boundary = url.find(['/', '?']).unwrap_or(url.len());
            let target = parse_authority(&url[..boundary], Some(80))?;
            let path = if boundary == url.len() {
                "/".to_owned()
            } else if url.as_bytes()[boundary] == b'?' {
                format!("/{}", &url[boundary..])
            } else {
                url[boundary..].to_owned()
            };
            let mut rewritten = format!("{} {path} HTTP/1.1\r\n", head.method);
            for (key, value) in &head.headers {
                if !key.eq_ignore_ascii_case("proxy-connection")
                    && !key.eq_ignore_ascii_case("proxy-authorization")
                    && !key.eq_ignore_ascii_case("connection")
                {
                    rewritten.push_str(&format!("{key}: {value}\r\n"));
                }
            }
            rewritten.push_str("Connection: close\r\n\r\n");
            (target, Some(rewritten))
        };
        let mut outgoing = match proxy::connect_target(&settings, &target).await {
            Ok(stream) => stream,
            Err(error) => {
                http::reply(&mut client, 502, b"Target connection failed", "text/plain").await?;
                return Err(error);
            }
        };
        if let Some(rewritten) = forward_head {
            outgoing.write_all(rewritten.as_bytes()).await?;
        } else {
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
        }
        tunnel(client, outgoing, &head.trailing, stats, stop).await
    }
}

fn direct_udp_socket(ip: IpAddr) -> Result<UdpSocket> {
    let socket = socket2::Socket::new(
        if ip.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        },
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if ip.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::new(ip, 0).into())?;
    Ok(UdpSocket::from_std(socket.into())?)
}
async fn receive(
    socket: &Option<UdpSocket>,
    buffer: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buffer).await,
        None => std::future::pending().await,
    }
}
async fn deliver(
    socket: &UdpSocket,
    peer: SocketAddr,
    source: SocketAddr,
    payload: &[u8],
    stats: &Counters,
) -> Result<()> {
    let frame = match socks::encode_udp(source, payload) {
        Ok(frame) => frame,
        Err(_) => {
            stats.udp_dropped.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
    };
    socket.send_to(&frame, peer).await?;
    stats.udp_received.fetch_add(1, Ordering::Relaxed);
    stats
        .down
        .fetch_add(payload.len() as u64, Ordering::Relaxed);
    Ok(())
}
async fn udp_association(
    mut control: TcpStream,
    settings: Settings,
    stats: Arc<Counters>,
    stop: CancellationToken,
) -> Result<()> {
    let client_ip = control.peer_addr()?.ip();
    let local = UdpSocket::bind(SocketAddr::new(control.local_addr()?.ip(), 0)).await?;
    let mut upstream = if settings.proxy_mode == ProxyMode::Socks5 {
        Some(
            timeout(
                Duration::from_secs(8),
                socks::Association::connect(settings.proxy_endpoint),
            )
            .await??,
        )
    } else {
        None
    };
    let (v4, v6) = if upstream.is_none() {
        let v4 = if settings.egress_adapter.is_none() || settings.source_ipv4.is_some() {
            Some(direct_udp_socket(
                settings.source_ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED).into(),
            )?)
        } else {
            None
        };
        let v6 = if settings.egress_adapter.is_none() || settings.source_ipv6.is_some() {
            direct_udp_socket(settings.source_ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED).into()).ok()
        } else {
            None
        };
        (v4, v6)
    } else {
        (None, None)
    };
    socks_reply(&mut control, 0, local.local_addr()?).await?;
    let (mut upstream_control, upstream_udp) = match upstream.take() {
        Some(association) => (Some(association.control), Some(association.udp)),
        None => (None, None),
    };
    let mut peer = None;
    let mut deadline = Instant::now() + Duration::from_secs(settings.udp_idle_seconds);
    let (mut incoming, mut bytes4, mut bytes6, mut proxied) = (
        vec![0; 65535],
        vec![0; 65535],
        vec![0; 65535],
        vec![0; 65535],
    );
    let mut lifetime = [0; 1];
    loop {
        tokio::select! {
            _=stop.cancelled()=>break,
            _=tokio::time::sleep_until(deadline)=>break,
            read=control.read(&mut lifetime)=>{if read?==0 {break;}}
            read=async {if let Some(control)=&mut upstream_control {control.read(&mut [0u8;1]).await}else{std::future::pending().await}}=>{if read?==0 {break;}}
            received=local.recv_from(&mut incoming)=>{
                let (n,source)=received?;
                if source.ip()!=client_ip || peer.is_some_and(|peer|peer!=source){stats.udp_dropped.fetch_add(1,Ordering::Relaxed);continue;}
                peer=Some(source);
                let parsed=(||->Result<(Address,&[u8])>{ensure!(n>=4&&incoming[..3]==[0,0,0],"UDP fragment/invalid frame");let (target,size)=socks::decode_address(&incoming[3..n])?;Ok((target,&incoming[3+size..n]))})();
                let (target,payload)=match parsed {Ok(value)=>value,Err(_)=>{stats.udp_dropped.fetch_add(1,Ordering::Relaxed);continue}};
                let port=match &target {Address::Ip(address)=>address.port(),Address::Domain(_,port)=>*port};
                if settings.block_quic && port==443 {stats.udp_dropped.fetch_add(1,Ordering::Relaxed);continue;}
                let sent=if let Some(upstream)=&upstream_udp {
                    let mut frame=vec![0,0,0];socks::encode_target(&target,&mut frame)?;frame.extend_from_slice(payload);
                    timeout(Duration::from_secs(3),upstream.send(&frame)).await.is_ok_and(|value|value.is_ok())
                }else{
                    let addresses=tokio::select!{_=stop.cancelled()=>break,value=timeout(Duration::from_secs(8),direct::resolve(&target,settings.ip_preference))=>value};
                    let addresses=match addresses {Ok(Ok(value))=>value,_=>{stats.udp_dropped.fetch_add(1,Ordering::Relaxed);continue}};
                    let mut sent=false;
                    for address in addresses {
                        let socket=if address.is_ipv4(){&v4}else{&v6};
                        if let Some(socket)=socket && socket.send_to(payload,address).await.is_ok(){sent=true;break;}
                    }sent
                };
                if sent {stats.udp_sent.fetch_add(1,Ordering::Relaxed);stats.up.fetch_add(payload.len() as u64,Ordering::Relaxed);deadline=Instant::now()+Duration::from_secs(settings.udp_idle_seconds);}
                else {stats.udp_dropped.fetch_add(1,Ordering::Relaxed);}
            }
            received=receive(&v4,&mut bytes4)=>{let (n,source)=received?;if let Some(peer)=peer {deliver(&local,peer,source,&bytes4[..n],&stats).await?;deadline=Instant::now()+Duration::from_secs(settings.udp_idle_seconds);}}
            received=receive(&v6,&mut bytes6)=>{let (n,source)=received?;if let Some(peer)=peer {deliver(&local,peer,source,&bytes6[..n],&stats).await?;deadline=Instant::now()+Duration::from_secs(settings.udp_idle_seconds);}}
            received=async {if let Some(upstream)=&upstream_udp {upstream.recv(&mut proxied).await}else{std::future::pending().await}}=>{
                let n=received?;if let Some(peer)=peer {match socks::decode_udp(&proxied[..n]) {Ok((source,payload))=>{deliver(&local,peer,source,payload,&stats).await?;deadline=Instant::now()+Duration::from_secs(settings.udp_idle_seconds);},Err(_)=>{stats.udp_dropped.fetch_add(1,Ordering::Relaxed);}}}
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn gateway_bridges_can_coexist_without_a_fixed_port() {
        let mut first = Server::start_gateway_bridge(Settings::default())
            .await
            .unwrap();
        let mut second = Server::start_gateway_bridge(Settings::default())
            .await
            .unwrap();
        assert_ne!(first.address, second.address);
        for server in [&mut first, &mut second] {
            assert_eq!(server.address.ip(), Ipv4Addr::LOCALHOST);
            assert_ne!(server.address.port(), 0);
            assert_eq!(
                server.settings.read().unwrap().local_proxy_listen,
                server.address
            );
            server.shutdown().await.unwrap();
        }
    }
}
