//! DNS transports. HTTPS is strict: no redirects, ambient proxy or implicit plaintext fallback.
use anyhow::{Result, ensure};
use std::{fmt, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};
#[derive(Clone, Debug)]
pub enum Upstream {
    Plain(SocketAddr),
    Doh(reqwest::Url),
}
impl Upstream {
    pub fn parse(value: &str) -> Result<Self> {
        if let Ok(address) = value.parse::<SocketAddr>() {
            ensure!(
                address.port() > 0
                    && !address.ip().is_unspecified()
                    && !address.ip().is_multicast(),
                "invalid DNS socket address"
            );
            return Ok(Self::Plain(address));
        }
        let url = reqwest::Url::parse(value)?;
        ensure!(
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
                && url.query().is_none(),
            "DNS endpoint must be IP:port or an HTTPS DoH URL without credentials, query or fragment"
        );
        ensure!(url.port_or_known_default() != Some(0), "invalid DoH port");
        Ok(Self::Doh(url))
    }
    pub fn label(&self) -> String {
        match self {
            Self::Plain(address) => address.to_string(),
            Self::Doh(url) => url.to_string(),
        }
    }
}
#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    Timeout,
    Tls,
    Connection,
    HttpStatus,
    ContentType,
    ResponseTooLarge,
    InvalidResponse,
}
#[derive(Debug)]
pub struct TransportError {
    pub kind: FailureKind,
    pub detail: String,
}
impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.detail)
    }
}
impl std::error::Error for TransportError {}
fn error(kind: FailureKind, detail: impl Into<String>) -> TransportError {
    TransportError {
        kind,
        detail: detail.into(),
    }
}
pub fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(5))
        .pool_idle_timeout(Duration::from_secs(60))
        .pool_max_idle_per_host(2)
        .build()?)
}
fn classify_http(error_value: reqwest::Error) -> TransportError {
    if error_value.is_timeout() {
        return error(FailureKind::Timeout, "DoH request exceeded its deadline");
    }
    let mut description = error_value.to_string();
    let mut source = std::error::Error::source(&error_value);
    while let Some(value) = source {
        description.push(' ');
        description.push_str(&value.to_string());
        source = value.source();
    }
    let text = description.to_ascii_lowercase();
    if [
        "certificate",
        "cert_",
        "cert e",
        "sec_e",
        "issuer",
        "trust",
        "tls",
    ]
    .iter()
    .any(|term| text.contains(term))
    {
        error(
            FailureKind::Tls,
            "TLS handshake or certificate verification failed",
        )
    } else {
        error(FailureKind::Connection, "DoH connection failed")
    }
}
pub async fn exchange(
    upstream: &Upstream,
    client: &reqwest::Client,
    request: &[u8],
) -> std::result::Result<Vec<u8>, TransportError> {
    match upstream {
        Upstream::Plain(server) => {
            let result = tokio::time::timeout(Duration::from_secs(2), async {
                let socket = UdpSocket::bind(if server.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                })
                .await?;
                socket.connect(server).await?;
                socket.send(request).await?;
                let mut bytes = vec![0; 4096];
                let size = socket.recv(&mut bytes).await?;
                bytes.truncate(size);
                if size >= 4 && bytes[2] & 2 != 0 {
                    let mut tcp = TcpStream::connect(server).await?;
                    tcp.write_all(&(request.len() as u16).to_be_bytes()).await?;
                    tcp.write_all(request).await?;
                    let size = tcp.read_u16().await? as usize;
                    if size > 16384 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "DNS TCP response exceeds limit",
                        ));
                    }
                    bytes.resize(size, 0);
                    tcp.read_exact(&mut bytes).await?;
                }
                Ok::<_, std::io::Error>(bytes)
            })
            .await;
            match result {
                Ok(Ok(bytes)) => Ok(bytes),
                Ok(Err(_)) => Err(error(
                    FailureKind::Connection,
                    "DNS UDP/TCP exchange failed",
                )),
                Err(_) => Err(error(FailureKind::Timeout, "DNS UDP/TCP deadline exceeded")),
            }
        }
        Upstream::Doh(url) => {
            let mut response = client
                .post(url.clone())
                .header(reqwest::header::ACCEPT, "application/dns-message")
                .header(reqwest::header::CONTENT_TYPE, "application/dns-message")
                .body(request.to_vec())
                .send()
                .await
                .map_err(classify_http)?;
            if response.status() != reqwest::StatusCode::OK {
                return Err(error(
                    FailureKind::HttpStatus,
                    format!("DoH returned HTTP {}", response.status().as_u16()),
                ));
            }
            let kind = response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            if !kind.eq_ignore_ascii_case("application/dns-message") {
                return Err(error(
                    FailureKind::ContentType,
                    "DoH did not return application/dns-message",
                ));
            }
            if response.content_length().is_some_and(|size| size > 16384) {
                return Err(error(
                    FailureKind::ResponseTooLarge,
                    "DoH response exceeds 16 KiB",
                ));
            }
            let mut bytes = Vec::with_capacity(512);
            while let Some(chunk) = response.chunk().await.map_err(classify_http)? {
                if bytes.len() + chunk.len() > 16384 {
                    return Err(error(
                        FailureKind::ResponseTooLarge,
                        "DoH response exceeds 16 KiB",
                    ));
                }
                bytes.extend_from_slice(&chunk);
            }
            if bytes.len() < 12 {
                return Err(error(
                    FailureKind::InvalidResponse,
                    "DoH response is shorter than a DNS header",
                ));
            }
            Ok(bytes)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn endpoints_reject_insecure_or_credential_bearing_urls() {
        for value in [
            "http://localhost/dns-query",
            "https://u:p@host/dns-query",
            "https://host/dns-query?key=secret",
            "https://host/dns-query#fragment",
            "0.0.0.0:53",
            "https://host:0/dns-query",
        ] {
            assert!(Upstream::parse(value).is_err(), "{value}");
        }
        assert!(Upstream::parse("https://dns.alidns.com/dns-query").is_ok());
        assert!(Upstream::parse("223.5.5.5:53").is_ok());
    }
}
