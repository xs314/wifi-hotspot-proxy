//! Bounded HTTP/1 head reader shared by the loopback API and proxy.
use anyhow::{Result, ensure};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

pub struct Head {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub trailing: Vec<u8>,
}
impl Head {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}
pub async fn read_head(stream: &mut TcpStream, mut data: Vec<u8>) -> Result<Head> {
    let end = loop {
        if let Some(index) = data.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            break index + 4;
        }
        ensure!(data.len() < 32768, "HTTP head too large");
        let mut buffer = [0; 4096];
        let size = stream.read(&mut buffer).await?;
        ensure!(size > 0, "HTTP head truncated");
        data.extend_from_slice(&buffer[..size]);
    };
    ensure!(end <= 32768, "HTTP head too large");
    let text = std::str::from_utf8(&data[..end])?;
    let mut lines = text.split("\r\n");
    let words: Vec<_> = lines
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    ensure!(
        words.len() == 3 && matches!(words[2], "HTTP/1.0" | "HTTP/1.1"),
        "invalid HTTP request line"
    );
    let (method, target) = (words[0].to_owned(), words[1].to_owned());
    let mut headers = Vec::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (key, value) = line
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("invalid HTTP header"))?;
        ensure!(
            !key.is_empty() && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'),
            "invalid HTTP header name"
        );
        let value = value.trim();
        ensure!(
            !value.bytes().any(|c| c.is_ascii_control() && c != b'\t'),
            "invalid HTTP header value"
        );
        if matches!(
            key.to_ascii_lowercase().as_str(),
            "content-length" | "transfer-encoding" | "host"
        ) {
            ensure!(
                !headers
                    .iter()
                    .any(|(previous, _): &(String, String)| previous.eq_ignore_ascii_case(key)),
                "duplicate framing header"
            );
        }
        headers.push((key.to_owned(), value.to_owned()));
    }
    Ok(Head {
        method,
        target,
        headers,
        trailing: data[end..].to_vec(),
    })
}
pub async fn body(stream: &mut TcpStream, head: &mut Head) -> Result<Vec<u8>> {
    ensure!(
        head.header("transfer-encoding").is_none(),
        "chunked API requests unsupported"
    );
    let size = head
        .header("content-length")
        .unwrap_or("0")
        .parse::<usize>()?;
    ensure!(
        size <= 65536 && head.trailing.len() <= size,
        "invalid API body length"
    );
    let mut bytes = std::mem::take(&mut head.trailing);
    let received = bytes.len();
    bytes.resize(size, 0);
    stream.read_exact(&mut bytes[received..]).await?;
    Ok(bytes)
}
pub async fn reply(stream: &mut TcpStream, status: u16, body: &[u8], kind: &str) -> Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Error",
    };
    stream.write_all(format!("HTTP/1.1 {status} {reason}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",body.len()).as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await?;
    Ok(())
}
