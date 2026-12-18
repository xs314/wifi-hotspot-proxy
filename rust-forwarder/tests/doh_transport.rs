//! All TLS fixtures are loopback and trust is scoped to a single HTTP client.
use hotspot_forwarder::{
    dns::{query, response},
    dns_transport::{self, FailureKind, Upstream},
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
};

async fn fixture(
    case: &'static str,
    certificate_name: &str,
) -> (Upstream, reqwest::Certificate, tokio::task::JoinHandle<()>) {
    let identity = rcgen::generate_simple_self_signed(vec![certificate_name.to_owned()]).unwrap();
    let trusted = reqwest::Certificate::from_der(identity.cert.der().as_ref()).unwrap();
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert.der().clone()], key.into())
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let Ok(mut stream) = acceptor.accept(stream).await else {
            return;
        };
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            match stream.read_u8().await {
                Ok(byte) => head.push(byte),
                Err(_) => return,
            };
            assert!(head.len() < 32768);
        }
        let header = String::from_utf8(head).unwrap();
        assert!(header.starts_with("POST /dns-query HTTP/1.1\r\n"));
        assert!(
            header
                .to_ascii_lowercase()
                .contains("content-type: application/dns-message")
        );
        let size = header
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .map(|value| value.trim().parse::<usize>().unwrap())
            })
            .unwrap();
        let mut request = vec![0; size];
        stream.read_exact(&mut request).await.unwrap();
        let (status, kind, bytes) = match case {
            "redirect" => (
                "302 Found\r\nLocation: http://127.0.0.1:1/forbidden",
                "application/dns-message",
                vec![0; 12],
            ),
            "type" => ("200 OK", "text/html", vec![0; 12]),
            "large" => ("200 OK", "application/dns-message", vec![0; 16385]),
            "short" => ("200 OK", "application/dns-message", vec![0; 3]),
            _ => (
                "200 OK",
                "application/dns-message",
                response(&request, Some("203.0.113.7".parse().unwrap()), 0).unwrap(),
            ),
        };
        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bytes.len()
        );
        let _ = stream.write_all(header.as_bytes()).await;
        let _ = stream.write_all(&bytes).await;
        let _ = stream.shutdown().await;
    });
    (
        Upstream::parse(&format!("https://localhost:{port}/dns-query")).unwrap(),
        trusted,
        task,
    )
}
fn client(cert: Option<reqwest::Certificate>) -> reqwest::Client {
    let builder = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3));
    match cert {
        Some(cert) => builder.add_root_certificate(cert),
        None => builder,
    }
    .build()
    .unwrap()
}
#[tokio::test]
async fn trusted_doh_post_returns_dns_wire_without_installing_certificates() {
    let (upstream, cert, task) = fixture("ok", "localhost").await;
    let request = query("example.test", 1, 0).unwrap();
    let bytes = dns_transport::exchange(&upstream, &client(Some(cert)), &request)
        .await
        .unwrap();
    assert_eq!(&bytes[..2], &[0, 0]);
    assert_eq!(&bytes[bytes.len() - 4..], &[203, 0, 113, 7]);
    task.await.unwrap();
}
#[tokio::test]
async fn untrusted_certificate_is_rejected() {
    let (upstream, _, task) = fixture("ok", "localhost").await;
    let result = dns_transport::exchange(
        &upstream,
        &client(None),
        &query("example.test", 1, 0).unwrap(),
    )
    .await;
    assert!(result.is_err());
    task.await.unwrap();
}
#[tokio::test]
async fn wrong_hostname_is_rejected_even_when_certificate_is_trusted() {
    let (upstream, cert, task) = fixture("ok", "wrong.example").await;
    let result = dns_transport::exchange(
        &upstream,
        &client(Some(cert)),
        &query("example.test", 1, 0).unwrap(),
    )
    .await;
    assert!(result.is_err());
    task.await.unwrap();
}
#[tokio::test]
async fn redirects_wrong_media_types_oversize_and_short_bodies_are_rejected() {
    for (case, expected) in [
        ("redirect", FailureKind::HttpStatus),
        ("type", FailureKind::ContentType),
        ("large", FailureKind::ResponseTooLarge),
        ("short", FailureKind::InvalidResponse),
    ] {
        let (upstream, cert, task) = fixture(case, "localhost").await;
        let result = dns_transport::exchange(
            &upstream,
            &client(Some(cert)),
            &query("example.test", 1, 0).unwrap(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            std::mem::discriminant(&result.kind),
            std::mem::discriminant(&expected)
        );
        task.await.unwrap();
    }
}
