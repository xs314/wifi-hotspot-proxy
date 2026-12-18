use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use hotspot_forwarder::settings::{self, ProxyMode, Settings};
use hotspot_forwarder::{
    bench, lab,
    socks::{Association, decode_udp, dns_query},
    windivert,
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

#[derive(Parser)]
#[command(
    version,
    about = "Hotspot Proxy local service, diagnostics and Windows phone gateway"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Probe configured DNS/DoH without capture or changing Windows DNS.
    DnsProbe {
        #[arg(long, default_value = "ipv6.icanhazip.com")]
        host: String,
        #[arg(long, value_delimiter = ',')]
        servers: Option<Vec<String>>,
        #[arg(long)]
        settings: Option<PathBuf>,
    },
    /// Forward selected hotspot traffic using the configured egress mode.
    Gateway {
        #[arg(long)]
        owner_pid: Option<u32>,
        #[arg(long)]
        all_clients: bool,
        /// Experimental public IPv4 capture; compatibility mode is the default.
        #[arg(long)]
        full_capture: bool,
        #[arg(long)]
        client: Option<Ipv4Addr>,
        #[arg(long, default_value = "192.168.137.1")]
        gateway: Ipv4Addr,
        #[arg(long)]
        if_index: u32,
        #[arg(long, default_value_t = 180)]
        seconds: u64,
        #[arg(long)]
        fake_only: bool,
        #[arg(long)]
        settings: Option<PathBuf>,
        #[arg(long)]
        dll: PathBuf,
        #[arg(long)]
        stop_file: PathBuf,
        #[arg(long)]
        status_file: PathBuf,
        #[arg(long)]
        identities_file: Option<PathBuf>,
    },
    /// Encode Wi-Fi credentials from stdin; outputs a QR module matrix only.
    WifiQr,
    /// Run the local mixed proxy; no transparent hotspot capture.
    Serve {
        #[arg(long)]
        owner_pid: Option<u32>,
        #[arg(long)]
        settings: Option<PathBuf>,
        #[arg(long)]
        stop_file: PathBuf,
        #[arg(long)]
        status_file: PathBuf,
    },
    /// Show or save application preferences; does not activate capture.
    Config {
        #[arg(long)]
        path: Option<PathBuf>,
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Validate the configured TCP proxy protocol with a CONNECT handshake only.
    ProxyProbe {
        #[arg(long)]
        settings: Option<PathBuf>,
        #[arg(long, default_value = "1.1.1.1:443")]
        target: SocketAddr,
    },
    /// Resolve a domain/IP and connect directly; no listener or hotspot capture.
    DirectProbe {
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 443)]
        port: u16,
    },
    /// Capture only one client's TCP traffic to 198.19.255.254 at the benchmark port.
    Bench {
        #[arg(long)]
        udp_stun: bool,
        #[arg(long)]
        client: Ipv4Addr,
        #[arg(long, default_value = "192.168.137.1")]
        gateway: Ipv4Addr,
        #[arg(long)]
        if_index: u32,
        #[arg(long, default_value_t = 17891)]
        relay_port: u16,
        #[arg(long, default_value_t = 18080)]
        backend_port: u16,
        #[arg(long, default_value_t = 600)]
        seconds: u64,
        #[arg(long)]
        dll: Option<PathBuf>,
        #[arg(long)]
        stop_file: Option<PathBuf>,
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// Load the WinDivert DLL and validate filter syntax; never opens/installs its driver.
    Check {
        #[arg(long)]
        dll: Option<PathBuf>,
    },
    /// One real SOCKS5 UDP DNS query through the existing local proxy.
    UdpProbe {
        #[arg(long, default_value = "127.0.0.1:7890")]
        proxy: SocketAddr,
    },
    /// Loopback-only UDP stability test with a mock SOCKS5 server.
    Lab {
        #[arg(long, default_value_t = 10)]
        seconds: u64,
        #[arg(long, default_value_t = 1000)]
        pps: u32,
        #[arg(long, default_value_t = 8)]
        endpoints: usize,
        #[arg(long, default_value_t = 256)]
        payload: usize,
        #[arg(long)]
        json: Option<PathBuf>,
    },
}
#[derive(Subcommand)]
enum ConfigAction {
    Show,
    Set {
        #[arg(long, value_delimiter = ',')]
        dns_servers: Option<Vec<String>>,
        #[arg(long)]
        listen: Option<SocketAddr>,
        #[arg(long, value_enum)]
        ip_preference: Option<settings::IpPreference>,
        #[arg(long, value_enum)]
        mode: Option<ProxyMode>,
        #[arg(long)]
        endpoint: Option<SocketAddr>,
        #[arg(long)]
        block_quic: Option<bool>,
    },
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::DnsProbe {
            host,
            servers,
            settings: path,
        } => {
            let settings = Settings::load(&path.unwrap_or_else(settings::default_path))?;
            let servers = servers.unwrap_or(settings.dns_servers);
            let resolver = hotspot_forwarder::dns::Resolver::from_upstreams(servers.clone(), None)?;
            let result =
                tokio::time::timeout(Duration::from_secs(25), resolver.lookup(&host)).await;
            match result {
                Ok(Ok(addresses)) => println!(
                    "{}",
                    serde_json::json!({"ok":true,"host":host,"servers":servers,"addresses":addresses,"dns":resolver.snapshot(),"hotspot_capture":false})
                ),
                failure => {
                    let error = match failure {
                        Ok(Err(error)) => error.to_string(),
                        Err(_) => "DNS probe deadline exceeded".into(),
                        _ => unreachable!(),
                    };
                    println!(
                        "{}",
                        serde_json::json!({"ok":false,"host":host,"servers":servers,"error":error,"dns":resolver.snapshot(),"hotspot_capture":false})
                    );
                    anyhow::bail!("DNS probe failed");
                }
            }
        }
        Command::Gateway {
            owner_pid,
            all_clients,
            full_capture,
            client,
            gateway,
            if_index,
            seconds,
            fake_only,
            settings: path,
            dll,
            stop_file,
            status_file,
            identities_file,
        } => {
            ensure!(
                all_clients || client.is_some(),
                "specify --client or --all-clients"
            );
            let client = client.unwrap_or(Ipv4Addr::UNSPECIFIED);
            ensure!(!(fake_only && full_capture), "choose one capture policy");
            let fake_only = !full_capture;
            let settings = Settings::load(&path.unwrap_or_else(settings::default_path))?;
            hotspot_forwarder::gateway::run(hotspot_forwarder::gateway::Config {
                owner_pid,
                all_clients,
                client,
                gateway,
                if_index,
                seconds,
                fake_only,
                settings,
                dll,
                stop_file,
                status_file,
                identities_file: identities_file
                    .unwrap_or_else(|| settings::profile_dir().join("gateway-identities.json")),
            })
            .await?;
        }
        Command::WifiQr => {
            use std::io::Read;
            let mut input = String::new();
            std::io::stdin().take(4096).read_to_string(&mut input)?;
            let credentials =
                serde_json::from_str(&input).map_err(|_| anyhow::anyhow!("invalid Wi-Fi input"))?;
            println!(
                "{}",
                serde_json::to_string(&hotspot_forwarder::wifi::encode(credentials)?)?
            );
        }
        Command::Serve {
            owner_pid,
            settings: path,
            stop_file,
            status_file,
        } => {
            let path = path.unwrap_or_else(settings::default_path);
            let config = Settings::load(&path)?;
            ensure!(config.service_enabled, "local service disabled in settings");
            if let Some(parent) = status_file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            use hotspot_forwarder::runtime::{Owner, StatusFile};
            let owner = owner_pid.map(Owner::open).transpose()?;
            let mut status = StatusFile::new(status_file);
            let mut server = hotspot_forwarder::server::Server::start(config.clone()).await?;
            let mut tick = tokio::time::interval(Duration::from_millis(500));
            loop {
                tokio::select! {_=tokio::signal::ctrl_c()=>break,_=tick.tick()=>{
                    if stop_file.exists() || owner.as_ref().is_some_and(Owner::exited){break;}
                    ensure!(!server.is_stopped(), "local proxy listener stopped unexpectedly");
                    let state=serde_json::json!({"pid":std::process::id(),"running":true,"listen":server.address,"mode":config.proxy_mode,
                        "ip_preference":config.ip_preference,"transparent_capture":false,"stats":server.stats.snapshot()});
                    status.publish(&state)?;
                }}
            }
            server.shutdown().await?;
            status.finish(&serde_json::json!({"pid":std::process::id(),"running":false,"transparent_capture":false,"stats":server.stats.snapshot()}))?;
        }
        Command::Config { path, action } => {
            let path = path.unwrap_or_else(settings::default_path);
            let mut settings = Settings::load(&path)?;
            if let ConfigAction::Set {
                dns_servers,
                listen,
                ip_preference,
                mode,
                endpoint,
                block_quic,
            } = action
            {
                if let Some(servers) = dns_servers {
                    settings.dns_servers = servers;
                }
                if let Some(address) = listen {
                    settings.local_proxy_listen = address;
                }
                if let Some(preference) = ip_preference {
                    settings.ip_preference = preference;
                }
                if let Some(mode) = mode {
                    settings.proxy_mode = mode;
                }
                if let Some(endpoint) = endpoint {
                    settings.proxy_endpoint = endpoint;
                }
                if let Some(block) = block_quic {
                    settings.block_quic = block;
                }
                settings.save(&path)?;
            }
            println!(
                "{}",
                serde_json::json!({"path":path,"settings":settings,"capture_activated":false,"rule_owner":if settings.proxy_mode==ProxyMode::Direct {"builtin-direct"}else{"upstream"},"udp_proxy_supported":matches!(settings.proxy_mode,ProxyMode::Direct|ProxyMode::Socks5)})
            );
        }
        Command::ProxyProbe {
            settings: path,
            target,
        } => {
            let path = path.unwrap_or_else(settings::default_path);
            let settings = Settings::load(&path)?;
            let stream = hotspot_forwarder::proxy::connect(&settings, target).await?;
            drop(stream);
            println!(
                "{}",
                serde_json::json!({"proxy_mode":settings.proxy_mode,"target":target,"tcp_connection_and_handshake":"passed","application_data_tested":false,"hotspot_capture":false})
            );
        }
        Command::DirectProbe { host, port } => {
            let target = match host.parse::<std::net::IpAddr>() {
                Ok(ip) => hotspot_forwarder::socks::Address::Ip(SocketAddr::new(ip, port)),
                Err(_) => hotspot_forwarder::socks::Address::Domain(host.clone(), port),
            };
            let stream = hotspot_forwarder::direct::connect(&target).await?;
            let peer = stream.peer_addr()?;
            drop(stream);
            println!(
                "{}",
                serde_json::json!({"egress":"builtin-direct","host":host,"port":port,
                "peer":peer,"ipv6":peer.is_ipv6(),"tcp_connected":true,
                "application_data_tested":false,"hotspot_capture":false})
            );
        }
        Command::Bench {
            udp_stun,
            client,
            gateway,
            if_index,
            relay_port,
            backend_port,
            seconds,
            dll,
            stop_file,
            report,
        } => {
            let dll = dll.unwrap_or_else(windivert::default_dll);
            bench::run(bench::Config {
                client,
                gateway,
                if_index,
                relay_port,
                backend_port,
                seconds,
                dll,
                stop_file,
                report,
                udp_stun,
            })
            .await?;
        }
        Command::Check { dll } => {
            let dll = dll.unwrap_or_else(windivert::default_dll);
            windivert::check(&dll)?;
            println!(
                "PASS: DLL ABI/filter helpers validated; driver was not opened; hotspot unchanged"
            );
        }
        Command::UdpProbe { proxy } => {
            let association =
                tokio::time::timeout(Duration::from_secs(5), Association::connect(proxy)).await??;
            let target = "1.1.1.1:53".parse()?;
            let query = dns_query(0x5253);
            let frame = hotspot_forwarder::socks::encode_udp(target, &query)?;
            association.udp.send(&frame).await?;
            let mut bytes = [0; 65535];
            let size =
                tokio::time::timeout(Duration::from_secs(5), association.udp.recv(&mut bytes))
                    .await??;
            let (source, response) = decode_udp(&bytes[..size])?;
            ensure!(
                source == target
                    && response.len() >= 12
                    && response[..2] == query[..2]
                    && response[2] & 0x80 != 0,
                "invalid DNS probe reply"
            );
            println!(
                "PASS: actual SOCKS5 UDP DNS reply from {source}, {} bytes; no capture",
                response.len()
            );
            drop(association);
        }
        Command::Lab {
            seconds,
            pps,
            endpoints,
            payload,
            json,
        } => {
            let report = lab::run(seconds, pps, endpoints, payload).await?;
            let text = serde_json::to_string_pretty(&report)?;
            if let Some(path) = json {
                std::fs::write(path, &text)?;
            }
            println!("{text}");
            ensure!(
                report.passed,
                "lab detected packet errors or incomplete cleanup"
            );
        }
    }
    Ok(())
}
