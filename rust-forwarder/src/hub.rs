//! Ordinary UDP is keyed by the client source endpoint, never by destination.
//! DNS will have a separate dispatcher when capture is integrated.

use crate::socks::{Association, decode_udp, encode_udp};
use anyhow::{Result, bail, ensure};
use serde::Serialize;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    time::{Instant, timeout},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

#[derive(Clone)]
pub struct Config {
    pub proxy: SocketAddr,
    pub max_endpoints: usize,
    pub queue_packets: usize,
    pub queue_bytes: usize,
    pub idle: Duration,
    pub connect_timeout: Duration,
}

impl Config {
    pub fn local(proxy: SocketAddr) -> Self {
        Self {
            proxy,
            max_endpoints: 128,
            queue_packets: 64,
            queue_bytes: 262144,
            idle: Duration::from_secs(60),
            connect_timeout: Duration::from_secs(3),
        }
    }
}

pub struct Reply {
    pub client: SocketAddr,
    pub source: SocketAddr,
    pub payload: Vec<u8>,
}
struct Datagram {
    target: SocketAddr,
    payload: Vec<u8>,
    _budget: OwnedSemaphorePermit,
}
struct Entry {
    generation: u64,
    tx: mpsc::Sender<Datagram>,
    budget: Arc<Semaphore>,
}

#[derive(Default)]
struct Counters {
    accepted: AtomicU64,
    queue_full: AtomicU64,
    endpoint_full: AtomicU64,
    sent: AtomicU64,
    received: AtomicU64,
    reply_full: AtomicU64,
    protocol_errors: AtomicU64,
    connect_errors: AtomicU64,
    send_errors: AtomicU64,
    created: AtomicU64,
    reconnects: AtomicU64,
}

#[derive(Debug, Serialize)]
pub struct Snapshot {
    pub active_endpoints: usize,
    pub active_tasks: usize,
    pub queued_bytes: usize,
    pub accepted: u64,
    pub queue_full: u64,
    pub endpoint_full: u64,
    pub sent: u64,
    pub received: u64,
    pub reply_full: u64,
    pub protocol_errors: u64,
    pub connect_errors: u64,
    pub send_errors: u64,
    pub sessions_created: u64,
    pub reconnects: u64,
}

struct Inner {
    config: Config,
    entries: Mutex<HashMap<SocketAddr, Entry>>,
    generation: AtomicU64,
    stats: Arc<Counters>,
    replies: mpsc::Sender<Reply>,
    stop: CancellationToken,
    tasks: TaskTracker,
}
impl Drop for Inner {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

#[derive(Clone)]
pub struct UdpHub {
    inner: Arc<Inner>,
}

impl UdpHub {
    pub fn new(config: Config, replies: mpsc::Sender<Reply>) -> Result<Self> {
        ensure!(
            config.max_endpoints > 0 && config.queue_packets > 0 && config.queue_bytes > 0,
            "endpoint and queue limits must be positive"
        );
        ensure!(
            config.idle > Duration::ZERO && config.connect_timeout > Duration::ZERO,
            "timeouts must be positive"
        );
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                entries: Mutex::new(HashMap::new()),
                generation: AtomicU64::new(1),
                stats: Arc::new(Counters::default()),
                replies,
                stop: CancellationToken::new(),
                tasks: TaskTracker::new(),
            }),
        })
    }

    pub fn submit(&self, client: SocketAddr, target: SocketAddr, payload: Vec<u8>) -> Result<()> {
        ensure!(!self.inner.stop.is_cancelled(), "hub is stopped");
        ensure!(
            payload.len() <= 65485,
            "payload exceeds safe SOCKS datagram bound"
        );
        let mut entries = self.inner.entries.lock().expect("endpoint map poisoned");
        ensure!(!self.inner.stop.is_cancelled(), "hub is stopped");
        // A finished actor can race its final map cleanup. Only replace the matching generation.
        if entries
            .get(&client)
            .is_some_and(|entry| entry.tx.is_closed())
        {
            entries.remove(&client);
        }
        if !entries.contains_key(&client) {
            if entries.len() >= self.inner.config.max_endpoints {
                self.inner
                    .stats
                    .endpoint_full
                    .fetch_add(1, Ordering::Relaxed);
                bail!("active UDP endpoint limit reached");
            }
            let (tx, rx) = mpsc::channel(self.inner.config.queue_packets);
            let generation = self.inner.generation.fetch_add(1, Ordering::Relaxed);
            entries.insert(
                client,
                Entry {
                    generation,
                    tx,
                    budget: Arc::new(Semaphore::new(self.inner.config.queue_bytes)),
                },
            );
            self.inner.stats.created.fetch_add(1, Ordering::Relaxed);
            self.inner.tasks.spawn(endpoint(
                Arc::downgrade(&self.inner),
                self.inner.config.clone(),
                self.inner.stats.clone(),
                self.inner.replies.clone(),
                self.inner.stop.clone(),
                client,
                generation,
                rx,
            ));
        }
        let entry = entries.get(&client).expect("inserted endpoint");
        // Charge zero-length UDP packets too; packet count also has its own bound.
        let budget = match entry
            .budget
            .clone()
            .try_acquire_many_owned(payload.len().max(1) as u32)
        {
            Ok(value) => value,
            Err(_) => {
                self.inner.stats.queue_full.fetch_add(1, Ordering::Relaxed);
                bail!("UDP byte budget full");
            }
        };
        if entry
            .tx
            .try_send(Datagram {
                target,
                payload,
                _budget: budget,
            })
            .is_err()
        {
            self.inner.stats.queue_full.fetch_add(1, Ordering::Relaxed);
            bail!("UDP packet queue full or closed");
        }
        self.inner.stats.accepted.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn snapshot(&self) -> Snapshot {
        let entries = self.inner.entries.lock().expect("endpoint map poisoned");
        let s = &self.inner.stats;
        Snapshot {
            active_endpoints: entries.len(),
            active_tasks: self.inner.tasks.len(),
            queued_bytes: entries
                .values()
                .map(|entry| self.inner.config.queue_bytes - entry.budget.available_permits())
                .sum(),
            accepted: s.accepted.load(Ordering::Relaxed),
            queue_full: s.queue_full.load(Ordering::Relaxed),
            endpoint_full: s.endpoint_full.load(Ordering::Relaxed),
            sent: s.sent.load(Ordering::Relaxed),
            received: s.received.load(Ordering::Relaxed),
            reply_full: s.reply_full.load(Ordering::Relaxed),
            protocol_errors: s.protocol_errors.load(Ordering::Relaxed),
            connect_errors: s.connect_errors.load(Ordering::Relaxed),
            send_errors: s.send_errors.load(Ordering::Relaxed),
            sessions_created: s.created.load(Ordering::Relaxed),
            reconnects: s.reconnects.load(Ordering::Relaxed),
        }
    }
    pub fn active_clients(&self) -> std::collections::HashSet<SocketAddr> {
        self.inner
            .entries
            .lock()
            .expect("endpoint map poisoned")
            .keys()
            .copied()
            .collect()
    }

    pub async fn shutdown(&self) {
        // Admission and spawning must finish before closing/waiting on the tracker.
        {
            let _guard = self.inner.entries.lock().expect("endpoint map poisoned");
            self.inner.stop.cancel();
        }
        self.inner.tasks.close();
        self.inner.tasks.wait().await;
        self.inner
            .entries
            .lock()
            .expect("endpoint map poisoned")
            .clear();
    }
}

#[allow(clippy::too_many_arguments)]
async fn endpoint(
    inner: Weak<Inner>,
    config: Config,
    stats: Arc<Counters>,
    replies: mpsc::Sender<Reply>,
    stop: CancellationToken,
    client: SocketAddr,
    generation: u64,
    mut rx: mpsc::Receiver<Datagram>,
) {
    let mut last = Instant::now();
    let mut buffer = vec![0; 65535];
    let mut connected_before = false;
    'actor: loop {
        if stop.is_cancelled() || last.elapsed() >= config.idle {
            break;
        }
        let result = tokio::select! {
            _=stop.cancelled()=>break,
            result=timeout(config.connect_timeout,Association::connect(config.proxy))=>result,
        };
        let mut association = match result {
            Ok(Ok(value)) => value,
            _ => {
                stats.connect_errors.fetch_add(1, Ordering::Relaxed);
                tokio::select! { _=stop.cancelled()=>break, _=tokio::time::sleep(Duration::from_millis(100))=>{} }
                continue;
            }
        };
        if connected_before {
            stats.reconnects.fetch_add(1, Ordering::Relaxed);
        }
        connected_before = true;
        let mut control_byte = [0; 1];
        loop {
            // No fixed sleep or wait-for-response pacing on the send path.
            tokio::select! {
                _=stop.cancelled()=>break 'actor,
                _=tokio::time::sleep_until(last+config.idle)=>break 'actor,
                _=association.control.read(&mut control_byte)=>break,
                next=rx.recv()=> {
                    let Some(next)=next else {break 'actor};
                    match encode_udp(next.target,&next.payload) {
                        Ok(frame)=> {
                            let send=tokio::select! {
                                _=stop.cancelled()=>break 'actor,
                                value=timeout(config.connect_timeout,association.udp.send(&frame))=>value,
                            };
                            match send {
                                Ok(Ok(size)) if size==frame.len()=> {stats.sent.fetch_add(1,Ordering::Relaxed);last=Instant::now();}
                                _=> {stats.send_errors.fetch_add(1,Ordering::Relaxed);break;}
                            }
                        }
                        Err(_)=> {stats.protocol_errors.fetch_add(1,Ordering::Relaxed);}
                    }
                    // next drops here: its byte budget is released after this send attempt.
                }
                result=association.udp.recv(&mut buffer)=> {
                    let size=match result {Ok(value)=>value,Err(_)=>break};
                    match decode_udp(&buffer[..size]) {
                        Ok((source,payload))=> {
                            last=Instant::now();stats.received.fetch_add(1,Ordering::Relaxed);
                            match replies.try_send(Reply {client,source,payload:payload.to_vec()}) {
                                Ok(())=>{},
                                Err(mpsc::error::TrySendError::Full(_))=> {stats.reply_full.fetch_add(1,Ordering::Relaxed);}
                                Err(mpsc::error::TrySendError::Closed(_))=>break 'actor,
                            }
                        }
                        Err(_)=> {stats.protocol_errors.fetch_add(1,Ordering::Relaxed);}
                    }
                }
            }
        }
    }
    if let Some(inner) = inner.upgrade() {
        let mut entries = inner.entries.lock().expect("endpoint map poisoned");
        if entries
            .get(&client)
            .is_some_and(|entry| entry.generation == generation)
        {
            entries.remove(&client);
        }
    }
}
