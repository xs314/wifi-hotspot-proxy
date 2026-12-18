use serde::Serialize;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub struct Counters {
    started: AtomicU64,
    completed: AtomicU64,
    cancelled: AtomicU64,
    resets: AtomicU64,
    errors: AtomicU64,
    up: AtomicU64,
    down: AtomicU64,
}
#[derive(Serialize)]
pub struct Snapshot {
    pub started: u64,
    pub completed: u64,
    pub cancelled: u64,
    pub resets: u64,
    pub errors: u64,
    pub up_bytes: u64,
    pub down_bytes: u64,
}
impl Counters {
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            started: self.started.load(Ordering::Relaxed),
            completed: self.completed.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
            resets: self.resets.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            up_bytes: self.up.load(Ordering::Relaxed),
            down_bytes: self.down.load(Ordering::Relaxed),
        }
    }
}
struct Counted {
    inner: TcpStream,
    stats: Arc<Counters>,
    upstream: bool,
}
impl AsyncRead for Counted {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for Counted {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(count)) = &result {
            let counter = if this.upstream {
                &this.stats.up
            } else {
                &this.stats.down
            };
            counter.fetch_add(*count as u64, Ordering::Relaxed);
        }
        result
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
#[derive(Debug)]
pub enum Outcome {
    Completed,
    Cancelled,
    Reset(String),
    Error(String),
}

pub async fn relay(
    client: TcpStream,
    backend: SocketAddr,
    stop: CancellationToken,
    stats: Arc<Counters>,
) -> Outcome {
    stats.started.fetch_add(1, Ordering::Relaxed);
    let outcome = relay_inner(client, backend, stop, stats.clone()).await;
    match &outcome {
        Outcome::Completed => {
            stats.completed.fetch_add(1, Ordering::Relaxed);
        }
        Outcome::Cancelled => {
            stats.cancelled.fetch_add(1, Ordering::Relaxed);
        }
        Outcome::Reset(_) => {
            stats.resets.fetch_add(1, Ordering::Relaxed);
        }
        Outcome::Error(_) => {
            stats.errors.fetch_add(1, Ordering::Relaxed);
        }
    }
    outcome
}
async fn relay_inner(
    client: TcpStream,
    backend: SocketAddr,
    stop: CancellationToken,
    stats: Arc<Counters>,
) -> Outcome {
    let upstream = tokio::select! {
        _=stop.cancelled()=>return Outcome::Cancelled,
        result=timeout(Duration::from_secs(5),TcpStream::connect(backend))=>match result {
            Ok(Ok(stream))=>stream,Ok(Err(error))=>return Outcome::Error(format!("backend connect: {error}")),
            Err(_)=>return Outcome::Error("backend connect timed out".into()),
        },
    };
    if let Err(error) = client
        .set_nodelay(true)
        .and_then(|_| upstream.set_nodelay(true))
    {
        return Outcome::Error(error.to_string());
    }
    let mut client = Counted {
        inner: client,
        stats: stats.clone(),
        upstream: false,
    };
    let mut upstream = Counted {
        inner: upstream,
        stats,
        upstream: true,
    };
    let result = tokio::select! {
        _=stop.cancelled()=>return Outcome::Cancelled,
        result=timeout(Duration::from_secs(300),tokio::io::copy_bidirectional_with_sizes(&mut client,&mut upstream,65536,65536))=>result,
    };
    match result {
        Ok(Ok(_)) => Outcome::Completed,
        Ok(Err(error))
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ) =>
        {
            Outcome::Reset(error.to_string())
        }
        Ok(Err(error)) => Outcome::Error(error.to_string()),
        Err(_) => Outcome::Error("benchmark stream exceeded five minutes".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    #[tokio::test]
    async fn half_close_delivers_complete_response_and_counts_bytes() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = backend.local_addr().unwrap();
        let payload = vec![0x5a; 1024 * 1024];
        let expected = payload.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = backend.accept().await.unwrap();
            let mut data = vec![];
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, expected);
            stream.write_all(b"complete").await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        let stats = Arc::new(Counters::default());
        let task = tokio::spawn(relay(
            accepted,
            address,
            CancellationToken::new(),
            stats.clone(),
        ));
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = vec![];
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"complete");
        assert!(matches!(task.await.unwrap(), Outcome::Completed));
        server.await.unwrap();
        let report = stats.snapshot();
        assert_eq!(report.up_bytes, 1048576);
        assert_eq!(report.down_bytes, 8);
    }
    #[tokio::test]
    async fn cancellation_closes_idle_streams() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = backend.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        let token = CancellationToken::new();
        let task = tokio::spawn(relay(
            accepted,
            address,
            token.clone(),
            Arc::new(Counters::default()),
        ));
        let (_peer, _) = backend.accept().await.unwrap();
        token.cancel();
        assert!(matches!(
            timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap(),
            Outcome::Cancelled
        ));
    }
}
