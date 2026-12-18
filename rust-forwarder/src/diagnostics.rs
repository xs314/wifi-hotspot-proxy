//! Categories distinguish ordinary peer resets from actionable connection failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Fault {
    PeerReset,
    Timeout,
    Resolution,
    Connection,
    Relay,
}
pub fn classify(error: &anyhow::Error, stage: &str) -> Fault {
    if error
        .downcast_ref::<tokio::time::error::Elapsed>()
        .is_some()
    {
        return Fault::Timeout;
    }
    if let Some(io) = error.downcast_ref::<std::io::Error>() {
        match io.kind() {
            std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe => return Fault::PeerReset,
            std::io::ErrorKind::TimedOut => return Fault::Timeout,
            _ => {}
        }
    }
    match stage {
        "dns" => Fault::Resolution,
        "connect" => Fault::Connection,
        _ => Fault::Relay,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reset_timeout_and_dns_are_separate() {
        assert_eq!(
            classify(
                &std::io::Error::from(std::io::ErrorKind::ConnectionReset).into(),
                "relay"
            ),
            Fault::PeerReset
        );
        assert_eq!(
            classify(
                &std::io::Error::from(std::io::ErrorKind::TimedOut).into(),
                "connect"
            ),
            Fault::Timeout
        );
        assert_eq!(
            classify(&anyhow::anyhow!("resolver failed"), "dns"),
            Fault::Resolution
        );
        assert_eq!(
            classify(&anyhow::anyhow!("bad route"), "connect"),
            Fault::Connection
        );
    }
}
