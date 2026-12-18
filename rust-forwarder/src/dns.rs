//! Bounded DNS wire handling and stable fake IPv4 identities for a direct gateway.
//! DNS is transported to explicitly configured resolvers, not the host DNS cache.
use crate::dns_transport::{self, FailureKind, Upstream};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU16, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;
static IDS: AtomicU16 = AtomicU16::new(0x6700);
const MAX_NAMES: usize = 16384;
fn word(bytes: &[u8], at: usize) -> Result<u16> {
    ensure!(at + 2 <= bytes.len(), "truncated DNS field");
    Ok(u16::from_be_bytes([bytes[at], bytes[at + 1]]))
}
fn name(bytes: &[u8], offset: &mut usize) -> Result<String> {
    let mut at = *offset;
    let mut end = None;
    let mut labels = Vec::new();
    let mut visited = 0;
    loop {
        visited += 1;
        ensure!(
            visited <= 128 && at < bytes.len(),
            "invalid DNS compression"
        );
        let n = bytes[at] as usize;
        if n & 0xc0 == 0xc0 {
            let pointer = (word(bytes, at)? & 0x3fff) as usize;
            end.get_or_insert(at + 2);
            at = pointer;
            continue;
        }
        ensure!(n <= 63, "invalid DNS label");
        at += 1;
        if n == 0 {
            break;
        }
        ensure!(at + n <= bytes.len(), "truncated DNS name");
        let label = std::str::from_utf8(&bytes[at..at + n])?;
        ensure!(
            label.is_ascii()
                && !label
                    .bytes()
                    .any(|c| c.is_ascii_control() || c.is_ascii_whitespace()),
            "invalid DNS hostname"
        );
        labels.push(label.to_ascii_lowercase());
        at += n;
    }
    *offset = end.unwrap_or(at);
    let result = labels.join(".");
    ensure!(result.len() <= 253, "DNS hostname too long");
    Ok(result)
}
fn put_name(host: &str, bytes: &mut Vec<u8>) -> Result<()> {
    ensure!(!host.is_empty() && host.len() <= 253, "invalid DNS host");
    for label in host.trim_end_matches('.').split('.') {
        ensure!(
            !label.is_empty() && label.len() <= 63 && label.is_ascii(),
            "invalid DNS label"
        );
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    Ok(())
}
pub fn query(host: &str, kind: u16, id: u16) -> Result<Vec<u8>> {
    let mut bytes = vec![0; 12];
    bytes[..2].copy_from_slice(&id.to_be_bytes());
    bytes[2] = 1;
    bytes[5] = 1;
    put_name(host, &mut bytes)?;
    bytes.extend_from_slice(&kind.to_be_bytes());
    bytes.extend_from_slice(&[0, 1]);
    Ok(bytes)
}
#[derive(Clone, Debug)]
pub struct Question {
    pub host: String,
    pub kind: u16,
    end: usize,
}
pub fn question(bytes: &[u8]) -> Result<Question> {
    ensure!(
        bytes.len() >= 12 && bytes[2] & 0xf8 == 0 && word(bytes, 4)? == 1,
        "unsupported DNS request"
    );
    let mut end = 12;
    let host = name(bytes, &mut end)?;
    let kind = word(bytes, end)?;
    ensure!(word(bytes, end + 2)? == 1, "unsupported DNS class");
    Ok(Question {
        host,
        kind,
        end: end + 4,
    })
}
pub fn response(request: &[u8], fake: Option<Ipv4Addr>, rcode: u8) -> Result<Vec<u8>> {
    let q = question(request)?;
    let mut bytes = request[..q.end].to_vec();
    bytes[2] = 0x80 | (request[2] & 1);
    bytes[3] = 0x80 | (rcode & 15);
    bytes[6..12].fill(0);
    if let Some(ip) = fake {
        ensure!(q.kind == 1, "fake answer requires A question");
        bytes[7] = 1;
        bytes.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        bytes.extend_from_slice(&ip.octets());
    }
    Ok(bytes)
}
fn addresses(bytes: &[u8], host: &str, kind: u16, id: u16) -> Result<Vec<IpAddr>> {
    ensure!(
        bytes.len() >= 12
            && word(bytes, 0)? == id
            && bytes[2] & 0x80 != 0
            && bytes[2] & 0x78 == 0
            && word(bytes, 4)? == 1,
        "invalid DNS reply"
    );
    ensure!(
        bytes[3] & 15 == 0 || bytes[3] & 15 == 3,
        "DNS resolver returned failure"
    );
    let mut at = 12;
    ensure!(
        name(bytes, &mut at)? == host.trim_end_matches('.').to_ascii_lowercase(),
        "DNS question mismatch"
    );
    ensure!(
        word(bytes, at)? == kind && word(bytes, at + 2)? == 1,
        "DNS type mismatch"
    );
    at += 4;
    let count = word(bytes, 6)?;
    ensure!(count <= 256, "too many DNS answers");
    let mut result = Vec::new();
    for _ in 0..count {
        name(bytes, &mut at)?;
        let typ = word(bytes, at)?;
        let class = word(bytes, at + 2)?;
        let length = word(bytes, at + 8)? as usize;
        at += 10;
        ensure!(at + length <= bytes.len(), "truncated DNS answer");
        if class == 1 && typ == kind && typ == 1 && length == 4 {
            result.push(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[at..at + 4])?).into());
        }
        if class == 1 && typ == kind && typ == 28 && length == 16 {
            result.push(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[at..at + 16])?).into());
        }
        at += length;
    }
    Ok(result)
}
#[derive(Serialize, Deserialize, Default)]
struct Identities {
    names: Vec<String>,
}
impl Identities {
    fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
        let bytes = serde_json::to_vec(self)?;
        let result = std::fs::write(&temporary, bytes)
            .and_then(|()| crate::settings::replace_file(&temporary, path));
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        Ok(result?)
    }
}
struct Cached {
    ips: Vec<IpAddr>,
    at: Instant,
    ttl: Duration,
    failed: bool,
}
struct State {
    identities: Identities,
    indices: HashMap<String, usize>,
    cache: HashMap<String, Cached>,
}
#[derive(Default)]
struct Metrics {
    lookups: AtomicU64,
    cache_hits: AtomicU64,
    attempts: AtomicU64,
    successes: AtomicU64,
    failures: AtomicU64,
    timeouts: AtomicU64,
    tls_failures: AtomicU64,
    last_latency_ms: AtomicU64,
    last_success_ms: AtomicU64,
    last_error: Mutex<Option<DnsFailure>>,
}
#[derive(Clone, Serialize)]
pub struct DnsFailure {
    pub kind: FailureKind,
    pub endpoint: String,
    pub detail: String,
    pub at_unix_ms: u64,
}
#[derive(Serialize)]
pub struct DnsSnapshot {
    pub lookups: u64,
    pub cache_hits: u64,
    pub attempts: u64,
    pub successes: u64,
    pub failures: u64,
    pub timeouts: u64,
    pub tls_failures: u64,
    pub last_latency_ms: u64,
    pub last_success_unix_ms: u64,
    pub last_error: Option<DnsFailure>,
}
fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}
#[derive(Clone)]
pub struct Resolver {
    servers: Vec<Upstream>,
    client: reqwest::Client,
    metrics: Arc<Metrics>,
    state: Arc<Mutex<State>>,
    slots: Arc<Semaphore>,
    persistence: Option<PathBuf>,
    inflight: Arc<Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>>,
}
impl Resolver {
    pub fn new(servers: Vec<SocketAddr>, path: Option<&Path>) -> Result<Self> {
        Self::from_upstreams(
            servers
                .into_iter()
                .map(|server| server.to_string())
                .collect(),
            path,
        )
    }
    pub fn from_upstreams(servers: Vec<String>, path: Option<&Path>) -> Result<Self> {
        ensure!(
            !servers.is_empty() && servers.len() <= 4,
            "invalid DNS servers"
        );
        let identities: Identities = match path.map(std::fs::read).transpose() {
            Ok(Some(bytes)) => serde_json::from_slice(&bytes)?,
            Ok(None) => Identities::default(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Identities::default(),
            Err(e) => return Err(e.into()),
        };
        ensure!(
            identities.names.len() <= MAX_NAMES,
            "fake DNS identity limit"
        );
        let mut indices = HashMap::with_capacity(identities.names.len());
        for (index, host) in identities.names.iter().enumerate() {
            ensure!(
                indices.insert(host.clone(), index).is_none(),
                "duplicate DNS identity"
            );
        }
        Ok(Self {
            servers: servers
                .iter()
                .map(|value| Upstream::parse(value))
                .collect::<Result<Vec<_>>>()?,
            client: dns_transport::http_client()?,
            metrics: Arc::new(Metrics::default()),
            state: Arc::new(Mutex::new(State {
                identities,
                indices,
                cache: HashMap::new(),
            })),
            slots: Arc::new(Semaphore::new(32)),
            persistence: path.map(Path::to_path_buf),
            inflight: Arc::new(Mutex::new(HashMap::new())),
        })
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        let state = self.state.lock().expect("DNS state poisoned");
        state.identities.save(path)
    }
    pub fn fake(&self, host: &str) -> Result<Ipv4Addr> {
        let mut state = self.state.lock().expect("DNS state poisoned");
        let index = if let Some(&index) = state.indices.get(host) {
            index
        } else {
            ensure!(
                state.identities.names.len() < MAX_NAMES,
                "fake DNS names exhausted"
            );
            state.identities.names.push(host.to_owned());
            // Never return an address until its identity is durable. On error
            // a retry must attempt persistence again, not hit a phantom mapping.
            if let Some(path) = &self.persistence
                && let Err(error) = state.identities.save(path)
            {
                state.identities.names.pop();
                return Err(error);
            }
            let index = state.identities.names.len() - 1;
            state.indices.insert(host.to_owned(), index);
            index
        };
        Ok(Ipv4Addr::from(
            u32::from(Ipv4Addr::new(198, 18, 0, 1)) + index as u32,
        ))
    }
    pub fn domain(&self, ip: Ipv4Addr) -> Option<String> {
        let index = u32::from(ip).checked_sub(u32::from(Ipv4Addr::new(198, 18, 0, 1)))?;
        self.state
            .lock()
            .ok()?
            .identities
            .names
            .get(index as usize)
            .cloned()
    }
    pub fn snapshot(&self) -> DnsSnapshot {
        let n = |v: &AtomicU64| v.load(Ordering::Relaxed);
        let m = &self.metrics;
        DnsSnapshot {
            lookups: n(&m.lookups),
            cache_hits: n(&m.cache_hits),
            attempts: n(&m.attempts),
            successes: n(&m.successes),
            failures: n(&m.failures),
            timeouts: n(&m.timeouts),
            tls_failures: n(&m.tls_failures),
            last_latency_ms: n(&m.last_latency_ms),
            last_success_unix_ms: n(&m.last_success_ms),
            last_error: m
                .last_error
                .lock()
                .expect("DNS diagnostics poisoned")
                .clone(),
        }
    }
    async fn exchange(&self, host: &str, kind: u16) -> Result<Vec<IpAddr>> {
        for server in &self.servers {
            let id = if matches!(server, Upstream::Doh(_)) {
                0
            } else {
                IDS.fetch_add(1, Ordering::Relaxed)
            };
            let request = query(host, kind, id)?;
            self.metrics.attempts.fetch_add(1, Ordering::Relaxed);
            let started = Instant::now();
            let result = match dns_transport::exchange(server, &self.client, &request).await {
                Ok(bytes) => {
                    addresses(&bytes, host, kind, id).map_err(|_| dns_transport::TransportError {
                        kind: FailureKind::InvalidResponse,
                        detail: "DNS response identity, question or wire format is invalid".into(),
                    })
                }
                Err(error) => Err(error),
            };
            self.metrics
                .last_latency_ms
                .store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
            match result {
                Ok(ips) => {
                    self.metrics.successes.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .last_success_ms
                        .store(unix_ms(), Ordering::Relaxed);
                    return Ok(ips);
                }
                Err(error) => {
                    self.metrics.failures.fetch_add(1, Ordering::Relaxed);
                    if matches!(error.kind, FailureKind::Timeout) {
                        self.metrics.timeouts.fetch_add(1, Ordering::Relaxed);
                    }
                    if matches!(error.kind, FailureKind::Tls) {
                        self.metrics.tls_failures.fetch_add(1, Ordering::Relaxed);
                    }
                    *self
                        .metrics
                        .last_error
                        .lock()
                        .expect("DNS diagnostics poisoned") = Some(DnsFailure {
                        kind: error.kind,
                        endpoint: server.label(),
                        detail: error.detail,
                        at_unix_ms: unix_ms(),
                    });
                }
            }
        }
        anyhow::bail!("configured DNS resolvers failed; see DNS diagnostics")
    }
    pub async fn lookup(&self, host: &str) -> Result<Vec<IpAddr>> {
        self.metrics.lookups.fetch_add(1, Ordering::Relaxed);
        if let Some(cached) = self.cached(host) {
            return cached;
        }
        let gate = {
            let mut gates = self.inflight.lock().expect("DNS inflight map poisoned");
            if let Some(gate) = gates.get(host).and_then(Weak::upgrade) {
                gate
            } else {
                if gates.len() >= MAX_NAMES {
                    gates.retain(|_, gate| gate.strong_count() > 0);
                    ensure!(gates.len() < MAX_NAMES, "DNS pending name limit");
                }
                let gate = Arc::new(tokio::sync::Mutex::new(()));
                gates.insert(host.to_owned(), Arc::downgrade(&gate));
                gate
            }
        };
        let _lookup = gate.lock().await;
        if let Some(cached) = self.cached(host) {
            return cached;
        }
        let _permit = self.slots.acquire().await?;
        let (v4, v6) = tokio::join!(self.exchange(host, 1), self.exchange(host, 28));
        let mut ips = v6.unwrap_or_default();
        ips.extend(v4.unwrap_or_default());
        ips.retain(|ip| !ip.is_unspecified() && !ip.is_multicast());
        let failed = ips.is_empty();
        let mut state = self.state.lock().expect("DNS state poisoned");
        if state.cache.len() >= MAX_NAMES {
            state.cache.retain(|_, v| v.at.elapsed() < v.ttl);
            ensure!(state.cache.len() < MAX_NAMES, "DNS cache limit");
        }
        state.cache.insert(
            host.to_owned(),
            Cached {
                ips: ips.clone(),
                at: Instant::now(),
                ttl: if failed {
                    Duration::from_secs(3)
                } else {
                    Duration::from_secs(60)
                },
                failed,
            },
        );
        ensure!(!failed, "DNS lookup failed or returned no usable addresses");
        Ok(ips)
    }
    fn cached(&self, host: &str) -> Option<Result<Vec<IpAddr>>> {
        let state = self.state.lock().expect("DNS state poisoned");
        let item = state
            .cache
            .get(host)
            .filter(|item| item.at.elapsed() < item.ttl)?;
        self.metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
        Some(if item.failed {
            Err(anyhow::anyhow!(
                "DNS lookup failed or returned no usable addresses (short negative cache)"
            ))
        } else {
            Ok(item.ips.clone())
        })
    }
    pub async fn answer(&self, request: &[u8]) -> Result<Vec<u8>> {
        let q = question(request)?;
        if matches!(q.kind, 28 | 64 | 65) {
            return response(request, None, 0);
        }
        if q.kind != 1 {
            return response(request, None, 0);
        }
        if self.lookup(&q.host).await.is_err() {
            return response(request, None, 2);
        }
        let ip = if self.persistence.is_some() {
            let resolver = self.clone();
            tokio::task::spawn_blocking(move || resolver.fake(&q.host)).await?
        } else {
            self.fake(&q.host)
        };
        match ip {
            Ok(ip) => response(request, Some(ip), 0),
            Err(_) => response(request, None, 2),
        }
    }
    pub async fn targets(&self, target: SocketAddr) -> Result<Vec<SocketAddr>> {
        if let IpAddr::V4(ip) = target.ip()
            && let Some(host) = self.domain(ip)
        {
            return Ok(self
                .lookup(&host)
                .await?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, target.port()))
                .collect());
        }
        ensure!(
            !target.ip().is_ipv4() || !is_fake(target.ip()),
            "unknown fake IP; refresh client DNS"
        );
        Ok(vec![target])
    }
    /// CONNECT carries the recovered hostname to an upstream proxy for its rule matching.
    pub fn proxy_target(&self, target: SocketAddr) -> Result<crate::socks::Address> {
        if let IpAddr::V4(ip) = target.ip()
            && let Some(host) = self.domain(ip)
        {
            return Ok(crate::socks::Address::Domain(host, target.port()));
        }
        ensure!(!is_fake(target.ip()), "unknown fake IP; refresh client DNS");
        Ok(crate::socks::Address::Ip(target))
    }
}
pub fn is_fake(ip: IpAddr) -> bool {
    matches!(ip,IpAddr::V4(ip) if ip.octets()[0]==198&&(ip.octets()[1]==18||ip.octets()[1]==19))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_persistence_does_not_publish_an_uncommitted_mapping() {
        let dir = std::env::temp_dir().join(format!(
            "dns-failure-{}-{}",
            std::process::id(),
            IDS.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("identities.json");
        let servers = vec!["127.0.0.1:53".parse().unwrap()];
        let resolver = Resolver::new(servers.clone(), Some(&path)).unwrap();
        std::fs::create_dir(&path).unwrap();
        for _ in 0..2 {
            assert!(resolver.fake("pending.test").is_err());
        }
        assert!(resolver.domain("198.18.0.1".parse().unwrap()).is_none());
        std::fs::remove_dir(&path).unwrap();
        let ip = resolver.fake("pending.test").unwrap();
        assert_eq!(ip, Ipv4Addr::new(198, 18, 0, 1));
        let restored = Resolver::new(servers, Some(&path)).unwrap();
        assert_eq!(restored.fake("pending.test").unwrap(), ip);
        assert_eq!(
            restored.fake("next.test").unwrap(),
            Ipv4Addr::new(198, 18, 0, 2)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn stable_identity_survives_reload() {
        let resolver = Resolver::new(vec!["127.0.0.1:53".parse().unwrap()], None).unwrap();
        let ip = resolver.fake("ipv6.test").unwrap();
        assert_eq!(resolver.fake("ipv6.test").unwrap(), ip);
        assert_eq!(resolver.domain(ip).as_deref(), Some("ipv6.test"));
        assert!(resolver.domain("198.19.0.1".parse().unwrap()).is_none());
        let dir = std::env::temp_dir().join(format!(
            "hotspot-dns-test-{}-{}",
            std::process::id(),
            IDS.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("identities.json");
        resolver.save(&path).unwrap();
        let restored = Resolver::new(vec!["127.0.0.1:53".parse().unwrap()], Some(&path)).unwrap();
        assert_eq!(restored.domain(ip).as_deref(), Some("ipv6.test"));
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn wire_roundtrip_and_bounds() {
        let bytes = query("v6.example", 1, 42).unwrap();
        let reply = response(&bytes, Some("198.18.0.1".parse().unwrap()), 0).unwrap();
        assert_eq!(
            addresses(&reply, "v6.example", 1, 42).unwrap(),
            vec![IpAddr::V4("198.18.0.1".parse().unwrap())]
        );
        for end in 0..bytes.len() {
            assert!(question(&bytes[..end]).is_err());
        }
        let mut cycle = vec![0; 18];
        cycle[5] = 1;
        cycle[12] = 0xc0;
        cycle[13] = 12;
        assert!(question(&cycle).is_err());
    }
}
