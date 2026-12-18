//! Built-in TCP direct egress. Resolves domains on Windows; no proxy listener.
//! Staggered connection attempts cover address fallback, not all of RFC 8305.
use crate::settings::{IpPreference, Settings};
use crate::socks::Address;
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::HashSet,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    net::{TcpSocket, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};

const CONNECT_BUDGET: Duration = Duration::from_secs(8);
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);
const MAX_ADDRESSES: usize = 16;
static DNS_ADMISSION: OnceLock<Arc<Semaphore>> = OnceLock::new();

pub async fn connect(target: &Address) -> Result<TcpStream> {
    connect_with(target, Options::default()).await
}

#[derive(Clone, Copy, Default)]
pub struct Options {
    pub preference: IpPreference,
    pub source_ipv4: Option<Ipv4Addr>,
    pub source_ipv6: Option<Ipv6Addr>,
    pub require_source: bool,
}
impl From<&Settings> for Options {
    fn from(settings: &Settings) -> Self {
        Self {
            preference: settings.ip_preference,
            source_ipv4: settings.source_ipv4,
            source_ipv6: settings.source_ipv6,
            require_source: settings.egress_adapter.is_some(),
        }
    }
}
pub async fn connect_with(target: &Address, options: Options) -> Result<TcpStream> {
    timeout(CONNECT_BUDGET, connect_inner(target, options))
        .await
        .context("direct DNS/connect exceeded eight seconds")?
}

pub async fn resolve(target: &Address, preference: IpPreference) -> Result<Vec<SocketAddr>> {
    let addresses = match target {
        Address::Ip(address) => vec![*address],
        Address::Domain(host, port) => {
            ensure!(
                !host.is_empty()
                    && host.len() <= 254
                    && host.is_ascii()
                    && !host
                        .bytes()
                        .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
                    && *port > 0,
                "invalid direct domain/port; use ASCII or IDNA hostname"
            );
            let permit = DNS_ADMISSION
                .get_or_init(|| Arc::new(Semaphore::new(16)))
                .clone()
                .acquire_owned()
                .await?;
            let (host, port) = (host.clone(), *port);
            tokio::task::spawn_blocking(move || {
                // Windows DNS can outlive the caller's timeout. Keep its slot
                // until the OS call returns, bounding outstanding OS lookups.
                let _permit = permit;
                (host.as_str(), port)
                    .to_socket_addrs()
                    .map(|addresses| addresses.take(64).collect::<Vec<_>>())
            })
            .await
            .context("direct DNS worker failed")?
            .context("direct system DNS lookup failed")?
        }
    };
    let addresses = interleave(addresses, preference);
    ensure!(
        !addresses.is_empty(),
        "direct target has no usable IP address"
    );
    Ok(addresses)
}
async fn connect_inner(target: &Address, options: Options) -> Result<TcpStream> {
    let mut addresses = resolve(target, options.preference).await?;
    if options.require_source {
        addresses.retain(|address| {
            if address.is_ipv4() {
                options.source_ipv4.is_some()
            } else {
                options.source_ipv6.is_some()
            }
        });
    }
    let stream = connect_candidates(addresses, options).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}
pub async fn connect_resolved(addresses: Vec<SocketAddr>, options: Options) -> Result<TcpStream> {
    let addresses = interleave(addresses, options.preference);
    timeout(CONNECT_BUDGET, connect_candidates(addresses, options))
        .await
        .context("direct resolved connect timed out")?
}

fn interleave(addresses: Vec<SocketAddr>, preference: IpPreference) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let usable: Vec<_> = addresses
        .into_iter()
        .filter(|address| {
            address.port() > 0
                && !address.ip().is_unspecified()
                && !address.ip().is_multicast()
                && seen.insert(*address)
        })
        .collect();
    let first_is_v6 = match preference {
        IpPreference::PreferIpv6 => true,
        IpPreference::PreferIpv4 => false,
        IpPreference::System => usable.first().is_some_and(SocketAddr::is_ipv6),
    };
    let (first, second): (Vec<_>, Vec<_>) = usable
        .into_iter()
        .partition(|address| address.is_ipv6() == first_is_v6);
    let (mut first, mut second) = (first.into_iter(), second.into_iter());
    let mut ordered = Vec::new();
    while ordered.len() < MAX_ADDRESSES {
        let a = first.next();
        let b = second.next();
        if a.is_none() && b.is_none() {
            break;
        }
        ordered.extend(a);
        if ordered.len() < MAX_ADDRESSES {
            ordered.extend(b);
        }
    }
    ordered
}

async fn dial(address: SocketAddr, options: Options) -> std::io::Result<TcpStream> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    let source = if address.is_ipv4() {
        options.source_ipv4.map(std::net::IpAddr::V4)
    } else {
        options.source_ipv6.map(std::net::IpAddr::V6)
    };
    if let Some(source) = source {
        socket.bind(SocketAddr::new(source, 0))?;
    }
    socket.connect(address).await
}
async fn connect_candidates(addresses: Vec<SocketAddr>, options: Options) -> Result<TcpStream> {
    let mut candidates = addresses.into_iter();
    let mut attempts = JoinSet::new();
    let first = candidates.next().context("no direct candidates")?;
    attempts.spawn(dial(first, options));
    let mut next = candidates.next();
    let mut launch_at = Instant::now() + ATTEMPT_DELAY;
    let mut last_error = None;
    loop {
        tokio::select! {
            result=attempts.join_next(), if !attempts.is_empty()=>{
                match result.context("direct attempt tracker ended")? {
                    Ok(Ok(stream))=>{
                        // Await cancelled attempts so their sockets are released before return.
                        attempts.shutdown().await;
                        return Ok(stream);
                    }
                    Ok(Err(error))=>last_error=Some(error.to_string()),
                    Err(error)=>last_error=Some(error.to_string()),
                }
                // A refused address should not delay the next candidate.
                if let Some(address)=next.take() {
                    attempts.spawn(dial(address, options));
                    next=candidates.next();
                    launch_at=Instant::now()+ATTEMPT_DELAY;
                }
            }
            _=sleep_until(launch_at), if next.is_some()=>{
                attempts.spawn(dial(next.take().expect("candidate available"), options));
                next=candidates.next();
                launch_at=Instant::now()+ATTEMPT_DELAY;
            }
            else=>bail!("all direct addresses failed: {}",last_error.unwrap_or_default()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn preference_overrides_system_order_and_interleaves_families() {
        let v4: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let v6: SocketAddr = "[::1]:443".parse().unwrap();
        assert_eq!(
            interleave(vec![v4, v6, v4], IpPreference::PreferIpv6),
            vec![v6, v4]
        );
        assert_eq!(
            interleave(vec![v6, v4], IpPreference::PreferIpv4),
            vec![v4, v6]
        );
    }

    #[tokio::test]
    async fn direct_domain_uses_system_resolution_and_ipv6() {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let stream = connect(&Address::Domain(
            "localhost".into(),
            listener.local_addr().unwrap().port(),
        ))
        .await
        .unwrap();
        assert!(stream.peer_addr().unwrap().is_ipv6());
    }

    #[tokio::test]
    async fn refused_first_address_falls_back_to_ipv6() {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let reachable = listener.local_addr().unwrap();
        let refused = SocketAddr::from(([127, 0, 0, 1], reachable.port()));
        let stream = timeout(
            Duration::from_secs(2),
            connect_candidates(vec![refused, reachable], Options::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), reachable);
    }

    #[tokio::test]
    async fn invalid_targets_are_rejected_before_dialing() {
        for target in [
            Address::Domain(String::new(), 443),
            Address::Domain("bad host".into(), 443),
            Address::Domain("localhost\r\n".into(), 443),
            Address::Domain("localhost".into(), 0),
            Address::Ip("0.0.0.0:443".parse().unwrap()),
            Address::Ip("[ff02::1]:443".parse().unwrap()),
        ] {
            assert!(connect(&target).await.is_err());
        }
    }
}
