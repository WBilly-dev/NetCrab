use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{net::TcpStream, sync::Semaphore, task::JoinSet, time::timeout};

use crate::{
    enrich,
    fingerprint::DeviceType,
    network::NetworkInfo,
    os::OsType,
    ports::{self, OpenPort},
};

const PROBE_PORTS: [u16; 8] = [80, 443, 445, 135, 139, 22, 53, 8080];
const PROBE_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_CONCURRENCY: usize = 256;
const MAX_HOSTS: u64 = 1024;

#[derive(Debug, Clone)]
pub struct Device {
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    pub rtt: Option<Duration>,
    pub ports: Vec<OpenPort>,
    pub is_gateway: bool,
    pub is_self: bool,
    pub device_type: DeviceType,
    pub os: OsType,
}

/// IPs a sondear. Si la red es enorme, se limita al /24 donde estamos.
fn subnet_hosts(info: &NetworkInfo) -> Vec<Ipv4Addr> {
    let (base, size): (u32, u64) = if info.host_count > MAX_HOSTS {
        (u32::from(info.ip) & 0xFFFF_FF00, 256)
    } else {
        (
            u32::from(info.network),
            1u64 << (32 - info.prefix_len as u32),
        )
    };
    (1..size.saturating_sub(1))
        .map(|i| Ipv4Addr::from(base + i as u32))
        .collect()
}

/// Devuelve la latencia si el host responde (conexión aceptada o rechazada).
async fn probe(ip: Ipv4Addr) -> Option<Duration> {
    for port in PROBE_PORTS {
        let start = Instant::now();
        let addr = SocketAddr::new(IpAddr::V4(ip), port);
        match timeout(PROBE_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(_)) => return Some(start.elapsed()),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                return Some(start.elapsed());
            }
            _ => {}
        }
    }
    None
}

pub async fn scan(info: &NetworkInfo) -> Vec<Device> {
    let hosts = subnet_hosts(info);
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENCY));
    let mut set = JoinSet::new();

    for ip in hosts.iter().copied() {
        let semaphore = semaphore.clone();
        set.spawn(async move {
            let _permit = semaphore.acquire().await;
            (ip, probe(ip).await)
        });
    }

    let mut rtts: HashMap<Ipv4Addr, Duration> = HashMap::new();
    while let Some(res) = set.join_next().await {
        if let Ok((ip, Some(rtt))) = res {
            rtts.insert(ip, rtt);
        }
    }

    // Leemos ARP después del barrido, cuando la caché ya está poblada
    let arp = tokio::task::spawn_blocking(read_arp_table)
        .await
        .unwrap_or_default();

    let mut ips: BTreeSet<Ipv4Addr> = rtts.keys().copied().collect();
    ips.extend(arp.keys().copied().filter(|ip| hosts.contains(ip)));
    ips.insert(info.ip);

    let devices: Vec<Device> = ips
        .into_iter()
        .map(|ip| Device {
            ip,
            mac: if ip == info.ip {
                info.mac.clone()
            } else {
                arp.get(&ip).cloned()
            },
            vendor: None,
            hostname: None,
            rtt: rtts.get(&ip).copied(),
            ports: Vec::new(),
            is_gateway: Some(ip) == info.gateway,
            is_self: ip == info.ip,
            device_type: DeviceType::Unknown,
            os: OsType::Unknown,
        })
        .collect();

    let devices = enrich_all(devices).await;
    let mut devices = scan_ports_all(devices).await;

    for device in &mut devices {
        device.device_type = crate::fingerprint::identify(device);
    }
    for device in &mut devices {
        device.os = crate::os_fingerprint::detect(device);
    }

    devices
}

/// Resuelve fabricante y nombre de todos los dispositivos en paralelo.
async fn enrich_all(mut devices: Vec<Device>) -> Vec<Device> {
    let mut set = JoinSet::new();

    for (i, d) in devices.iter().enumerate() {
        let ip = d.ip;
        let mac = d.mac.clone();
        set.spawn(async move {
            let vendor = mac.as_deref().and_then(enrich::vendor_for);
            let hostname = enrich::hostname_for(ip).await;
            (i, vendor, hostname)
        });
    }

    while let Some(res) = set.join_next().await {
        if let Ok((i, vendor, hostname)) = res {
            devices[i].vendor = vendor;
            devices[i].hostname = hostname;
        }
    }
    devices
}

/// Escanea los puertos de todos los dispositivos compartiendo un límite global de conexiones.
async fn scan_ports_all(mut devices: Vec<Device>) -> Vec<Device> {
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENCY));
    let mut set = JoinSet::new();

    for (i, d) in devices.iter().enumerate() {
        let ip = d.ip;
        let semaphore = semaphore.clone();
        set.spawn(async move { (i, ports::scan_host(ip, semaphore).await) });
    }

    while let Some(res) = set.join_next().await {
        if let Ok((i, open)) = res {
            devices[i].ports = open;
        }
    }
    devices
}

/// Parsea `arp -a` (Windows y macOS/Linux) a un mapa IP -> MAC.
fn read_arp_table() -> HashMap<Ipv4Addr, String> {
    let mut map = HashMap::new();
    let Ok(out) = Command::new("arp").arg("-a").output() else {
        return map;
    };
    let text = String::from_utf8_lossy(&out.stdout);

    for line in text.lines() {
        let mut ip = None;
        let mut mac = None;
        for tok in line.split_whitespace() {
            let tok = tok.trim_matches(['(', ')']);
            if ip.is_none() {
                if let Ok(v) = tok.parse::<Ipv4Addr>() {
                    ip = Some(v);
                    continue;
                }
            }
            if mac.is_none() && is_mac(tok) {
                mac = Some(normalize_mac(tok));
            }
        }
        if let (Some(ip), Some(mac)) = (ip, mac) {
            if mac != "00:00:00:00:00:00" && mac != "FF:FF:FF:FF:FF:FF" && !ip.is_multicast() {
                map.insert(ip, mac);
            }
        }
    }
    map
}

fn is_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split(|c: char| c == ':' || c == '-').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 2 && u8::from_str_radix(p, 16).is_ok())
}

fn normalize_mac(s: &str) -> String {
    s.split(|c: char| c == ':' || c == '-')
        .map(|p| format!("{:0>2}", p.to_uppercase()))
        .collect::<Vec<_>>()
        .join(":")
}
