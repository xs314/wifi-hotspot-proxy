//! Saved application settings, independent of Windows system proxy configuration.
use anyhow::{Result, ensure};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    None,
    Direct,
    Socks5,
    Http,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum IpPreference {
    #[default]
    PreferIpv6,
    PreferIpv4,
    System,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub version: u32,
    pub proxy_mode: ProxyMode,
    pub proxy_endpoint: SocketAddr,
    pub block_quic: bool,
    pub gateway: Ipv4Addr,
    pub relay_port: u16,
    pub mihomo_dns: SocketAddr,
    pub dns_servers: Vec<String>,
    pub ip_preference: IpPreference,
    pub service_enabled: bool,
    pub local_proxy_listen: SocketAddr,
    pub api_listen: SocketAddr,
    pub max_connections: usize,
    pub max_udp_associations: usize,
    pub udp_idle_seconds: u64,
    pub egress_adapter: Option<String>,
    pub hotspot_uplink: Option<String>,
    pub hotspot_wifi: Option<String>,
    #[serde(skip)]
    pub source_ipv4: Option<Ipv4Addr>,
    #[serde(skip)]
    pub source_ipv6: Option<std::net::Ipv6Addr>,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            version: 2,
            proxy_mode: ProxyMode::Direct,
            proxy_endpoint: "127.0.0.1:7890".parse().unwrap(),
            block_quic: false,
            gateway: Ipv4Addr::new(192, 168, 137, 1),
            relay_port: 17891,
            mihomo_dns: "127.0.0.1:1053".parse().unwrap(),
            dns_servers: vec!["223.5.5.5:53".into(), "119.29.29.29:53".into()],
            ip_preference: IpPreference::PreferIpv6,
            service_enabled: true,
            local_proxy_listen: "127.0.0.1:17890".parse().unwrap(),
            api_listen: "127.0.0.1:17892".parse().unwrap(),
            max_connections: 1024,
            max_udp_associations: 512,
            udp_idle_seconds: 120,
            egress_adapter: None,
            hotspot_uplink: None,
            hotspot_wifi: None,
            source_ipv4: None,
            source_ipv6: None,
        }
    }
}
impl Settings {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.dns_servers.is_empty() && self.dns_servers.len() <= 4,
            "invalid DNS servers"
        );
        for server in &self.dns_servers {
            crate::dns_transport::Upstream::parse(server)?;
        }
        ensure!(self.version == 2, "unsupported settings version");
        ensure!(
            self.proxy_endpoint.port() > 0
                && !self.proxy_endpoint.ip().is_unspecified()
                && !self.proxy_endpoint.ip().is_multicast(),
            "invalid proxy endpoint"
        );
        ensure!(
            self.mihomo_dns.port() > 0 && !self.mihomo_dns.ip().is_unspecified(),
            "invalid DNS endpoint"
        );
        ensure!(
            self.relay_port > 0 && self.relay_port != self.proxy_endpoint.port(),
            "relay/proxy ports must differ"
        );
        ensure!(
            !self.gateway.is_unspecified()
                && !self.gateway.is_loopback()
                && !self.gateway.is_multicast()
                && !self.gateway.is_broadcast(),
            "invalid hotspot gateway"
        );
        ensure!(
            self.api_listen.ip().is_loopback() && self.api_listen.port() > 0,
            "management API must bind to loopback"
        );
        ensure!(
            self.local_proxy_listen.ip().is_loopback() && self.local_proxy_listen.port() > 0,
            "this release supports a loopback proxy listener; hotspot capture is separate"
        );
        ensure!(
            self.local_proxy_listen.port() != self.api_listen.port()
                && self.local_proxy_listen != self.proxy_endpoint,
            "listener ports conflict"
        );
        ensure!(
            self.local_proxy_listen.port() != self.relay_port,
            "local proxy and capture relay ports conflict"
        );
        ensure!(
            (1..=8192).contains(&self.max_connections)
                && (1..=4096).contains(&self.max_udp_associations)
                && (15..=3600).contains(&self.udp_idle_seconds),
            "invalid capacity or idle timeout"
        );
        for guid in [
            &self.egress_adapter,
            &self.hotspot_uplink,
            &self.hotspot_wifi,
        ]
        .into_iter()
        .flatten()
        {
            ensure!(
                guid.len() <= 38
                    && guid
                        .chars()
                        .all(|c| c.is_ascii_hexdigit() || "{}-".contains(c)),
                "invalid adapter identifier"
            );
        }
        Ok(())
    }
    pub fn load(path: &Path) -> Result<Self> {
        let mut settings: Self = match fs::read(path) {
            // Windows PowerShell 5.1 writes a BOM with -Encoding UTF8.
            Ok(data) => {
                serde_json::from_slice(data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&data))?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(error) => return Err(error.into()),
        };
        if settings.version == 1 {
            settings.version = 2;
        }
        settings.validate()?;
        Ok(settings)
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let temp = parent.join(format!(".rust-settings-{}-{nonce}.tmp", std::process::id()));
        let result = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp)?;
            file.write_all(&serde_json::to_vec_pretty(self)?)?;
            file.sync_all()?;
            drop(file);
            replace_file(&temp, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
}
#[cfg(windows)]
pub(crate) fn replace_file(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
    }
    let from: Vec<_> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let to: Vec<_> = to.as_os_str().encode_wide().chain(Some(0)).collect();
    // COPY_ALLOWED also supports profile directories redirected across volumes.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 1 | 2 | 8) } == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}
#[cfg(not(windows))]
pub(crate) fn replace_file(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::rename(from, to)
}
pub fn default_path() -> PathBuf {
    profile_dir().join("settings.json")
}
pub fn profile_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("HotspotProxy")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn saved_modes_roundtrip_and_failed_update_preserves_old_file() {
        let root = std::env::temp_dir().join(format!(
            "hotspot-settings-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = root.join("settings.json");
        assert_eq!(Settings::load(&path).unwrap().proxy_mode, ProxyMode::Direct);
        assert_eq!(
            Settings::load(&path).unwrap().ip_preference,
            IpPreference::PreferIpv6
        );
        assert!(!path.exists());
        for mode in [
            ProxyMode::Direct,
            ProxyMode::Socks5,
            ProxyMode::Http,
            ProxyMode::None,
        ] {
            let settings = Settings {
                proxy_mode: mode,
                ..Default::default()
            };
            settings.save(&path).unwrap();
            assert_eq!(Settings::load(&path).unwrap().proxy_mode, mode);
        }
        let doh = Settings {
            dns_servers: vec!["https://dns.alidns.com/dns-query".into()],
            ..Default::default()
        };
        doh.save(&path).unwrap();
        assert_eq!(Settings::load(&path).unwrap().dns_servers, doh.dns_servers);
        let previous = fs::read(&path).unwrap();
        let invalid = Settings {
            relay_port: 7890,
            ..Default::default()
        };
        assert!(invalid.save(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), previous);
        fs::write(&path, b"{\"typo\": true}").unwrap();
        assert!(Settings::load(&path).is_err());
        fs::write(&path, "\u{feff}{\"version\":1,\"proxy_mode\":\"none\"}").unwrap();
        let migrated = Settings::load(&path).unwrap();
        assert_eq!(migrated.version, 2);
        assert_eq!(migrated.proxy_mode, ProxyMode::None);
        fs::remove_dir_all(root).unwrap();
    }
}
