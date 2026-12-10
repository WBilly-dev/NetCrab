use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, mpsc::Sender},
    time::{Duration, Instant},
};

use tokio::{net::TcpStream, sync::Semaphore, task::JoinSet, time::timeout};

#[cfg(not(target_os = "windows"))]
use r_lanlib::{
    network, packet,
    scanners::{
        ScanMessage, Scanner,
        arp_scanner::{ARPScanner, ARPScannerArgs},
    },
    targets::ips::IPTargets,
};

use crate::enrich;
use crate::enrich::VendorInfo;
use crate::network::Subnet;
use crate::{
    events::{ScanEvent, ScanPhase},
    fingerprint::{self, DeviceType},
    network::NetworkInfo,
    os::OsType,
    os_fingerprint,
    ports::{self, OpenPort},
};

const PROBE_PORTS: [u16; 8] = [80, 443, 445, 135, 139, 22, 53, 8080];
const PROBE_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_CONCURRENCY: usize = 256;
const MAX_HOSTS_PER_SUBNET: u64 = 1024;

#[derive(Debug, Clone)]
pub struct Device {
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
    pub vendor: Option<VendorInfo>,
    pub hostname: Option<String>,
    pub rtt: Option<Duration>,
    pub ports: Vec<OpenPort>,
    pub is_gateway: bool,
    pub is_self: bool,
    pub device_type: DeviceType,
    pub os: OsType,
    pub subnet: Ipv4Addr, // ← NUEVO: dirección de red a la que pertenece
}

impl Device {
    pub fn vendor_name(&self) -> Option<&str> {
        self.vendor.as_ref().map(|v| v.company.as_str())
    }
    pub fn vendor_country(&self) -> Option<&str> {
        self.vendor.as_ref().and_then(|v| v.country.as_deref())
    }
}

// ────────────────────────────────────────────────────────────────────────
// Hosts a sondear por subnet (con tope por seguridad)
// ────────────────────────────────────────────────────────────────────────

fn subnet_hosts(subnet: &Subnet) -> Vec<Ipv4Addr> {
    let raw_size = 1u64 << (32 - subnet.prefix_len as u32);
    let size = raw_size.min(MAX_HOSTS_PER_SUBNET + 2);
    let base = u32::from(subnet.network);
    (1..size.saturating_sub(1))
        .map(|i| Ipv4Addr::from(base + i as u32))
        .collect()
}

async fn probe(ip: Ipv4Addr) -> Option<Duration> {
    for port in PROBE_PORTS {
        let start = Instant::now();
        let addr = SocketAddr::new(IpAddr::V4(ip), port);
        match timeout(PROBE_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(_)) => return Some(start.elapsed()),
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                return Some(start.elapsed());
            }
            _ => {}
        }
    }
    None
}

// ────────────────────────────────────────────────────────────────────────
// scan() — multi-subnet
// ────────────────────────────────────────────────────────────────────────

pub async fn scan(info: &NetworkInfo, tx: Sender<ScanEvent>) {
    let started = Instant::now();
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENCY));

    // Construir la lista completa de (host, subnet) para todas las subnets
    let mut all_hosts: Vec<(Ipv4Addr, Ipv4Addr)> = Vec::new();
    for subnet in &info.subnets {
        for ip in subnet_hosts(subnet) {
            all_hosts.push((ip, subnet.network));
        }
    }

    let total = all_hosts.len();
    let _ = tx.send(ScanEvent::Phase {
        phase: ScanPhase::Discovery,
        total,
    });

    let mut set = JoinSet::new();
    for (ip, subnet) in all_hosts {
        let semaphore = semaphore.clone();
        set.spawn(async move {
            let _permit = semaphore.acquire().await;
            (ip, subnet, probe(ip).await)
        });
    }

    let mut known: HashMap<Ipv4Addr, Device> = HashMap::new();
    let mut done = 0;
    while let Some(res) = set.join_next().await {
        done += 1;
        if let Ok((ip, subnet, Some(rtt))) = res {
            let d = new_device(info, ip, subnet, None, Some(rtt));
            known.insert(ip, d.clone());
            let _ = tx.send(ScanEvent::DeviceFound(d));
        }
        if done % 8 == 0 || done == total {
            let _ = tx.send(ScanEvent::Progress { done });
        }
    }

    // Este equipo siempre figura, en la subnet primaria
    if let Some(primary) = info.subnets.iter().find(|s| s.is_primary) {
        if !known.contains_key(&info.ip) {
            let d = new_device(info, info.ip, primary.network, None, None);
            known.insert(info.ip, d.clone());
            let _ = tx.send(ScanEvent::DeviceFound(d));
        }
    }

    // ── ARP: solo en la subnet primaria (ARP no cruza routers) ─────────
    if let Some(primary) = info.subnets.iter().find(|s| s.is_primary) {
        let primary_hosts: HashSet<Ipv4Addr> = subnet_hosts(primary).into_iter().collect();
        let info_for_arp = info.clone();
        let arp_map = tokio::task::spawn_blocking(move || scan_arp(&info_for_arp))
            .await
            .unwrap_or_default();

        for (ip, mac) in &arp_map {
            if !primary_hosts.contains(ip) {
                continue;
            }
            match known.get_mut(ip) {
                Some(d) => {
                    if d.mac.is_none() {
                        d.mac = Some(mac.clone());
                        let _ = tx.send(ScanEvent::DeviceUpdated(d.clone()));
                    }
                }
                None => {
                    let d = new_device(info, *ip, primary.network, Some(mac.clone()), None);
                    known.insert(*ip, d.clone());
                    let _ = tx.send(ScanEvent::DeviceFound(d));
                }
            }
        }
    }

    // ── Fase 2: análisis por dispositivo ───────────────────────────────
    let devices: Vec<Device> = known.into_values().collect();
    let total = devices.len();
    let _ = tx.send(ScanEvent::Phase {
        phase: ScanPhase::Analysis,
        total,
    });

    let mut set = JoinSet::new();
    for mut d in devices {
        let semaphore = semaphore.clone();
        set.spawn(async move {
            d.vendor = d.mac.as_deref().and_then(enrich::vendor_for);
            let (hostname, open) = tokio::join!(
                enrich::hostname_for(d.ip),
                ports::scan_host(d.ip, semaphore)
            );
            d.hostname = hostname;
            d.ports = open;
            classify(&mut d);
            d
        });
    }

    let mut done = 0;
    while let Some(res) = set.join_next().await {
        done += 1;
        if let Ok(d) = res {
            let _ = tx.send(ScanEvent::DeviceUpdated(d));
        }
        let _ = tx.send(ScanEvent::Progress { done });
    }

    let _ = tx.send(ScanEvent::Finished {
        elapsed: started.elapsed(),
    });
}

// ────────────────────────────────────────────────────────────────────────
// ARP: activo en Unix, tabla del sistema en Windows
// (siempre sobre la subnet primaria, porque ARP no cruza routers)
// ────────────────────────────────────────────────────────────────────────

#[cfg(not(target_os = "windows"))]
fn scan_arp(info: &NetworkInfo) -> HashMap<Ipv4Addr, String> {
    scan_arp_active(info)
}

#[cfg(target_os = "windows")]
fn scan_arp(_info: &NetworkInfo) -> HashMap<Ipv4Addr, String> {
    read_arp_table()
}

#[cfg(not(target_os = "windows"))]
fn scan_arp_active(info: &NetworkInfo) -> HashMap<Ipv4Addr, String> {
    let interface = match network::get_default_interface() {
        Some(i) => i,
        None => return HashMap::new(),
    };

    let wire = match packet::wire::default(&interface) {
        Ok(w) => w,
        Err(_) => return HashMap::new(),
    };

    let cidr = format!("{}/{}", info.network, info.prefix_len);
    let ip_targets = match IPTargets::new(vec![cidr]) {
        Ok(t) => t,
        Err(_) => return HashMap::new(),
    };

    let (tx, rx) = std::sync::mpsc::channel::<ScanMessage>();

    let scanner = ARPScanner::new(ARPScannerArgs {
        interface: &interface,
        packet_reader: wire.0,
        packet_sender: wire.1,
        targets: ip_targets,
        source_port: 54321,
        include_vendor: false,
        include_host_names: false,
        idle_timeout: Duration::from_millis(5000),
        notifier: tx,
    });

    let handle = scanner.scan();

    let mut map = HashMap::new();
    while let Ok(msg) = rx.recv() {
        match msg {
            ScanMessage::Done => break,
            ScanMessage::ARPScanDevice(device) => {
                map.insert(device.ip, device.mac.to_string());
            }
            _ => {}
        }
    }

    let _ = handle.join();
    map
}

#[cfg(target_os = "windows")]
fn read_arp_table() -> HashMap<Ipv4Addr, String> {
    let mut map = HashMap::new();
    let Ok(out) = std::process::Command::new("arp").arg("-a").output() else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    let text = String::from_utf8_lossy(&out.stdout);

    for line in text.lines() {
        let mut ip: Option<Ipv4Addr> = None;
        let mut mac: Option<String> = None;
        for tok in line.split_whitespace() {
            let tok = tok.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']'));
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
            if !matches!(mac.as_str(), "00:00:00:00:00:00" | "FF:FF:FF:FF:FF:FF")
                && !ip.is_multicast()
            {
                map.insert(ip, mac);
            }
        }
    }
    map
}

#[cfg(target_os = "windows")]
fn is_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split(|c: char| c == ':' || c == '-').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 2 && u8::from_str_radix(p, 16).is_ok())
}

#[cfg(target_os = "windows")]
fn normalize_mac(s: &str) -> String {
    s.split(|c: char| c == ':' || c == '-')
        .map(|p| format!("{:0>2}", p.to_uppercase()))
        .collect::<Vec<_>>()
        .join(":")
}

// ────────────────────────────────────────────────────────────────────────
// Constructor y clasificación
// ────────────────────────────────────────────────────────────────────────

fn new_device(
    info: &NetworkInfo,
    ip: Ipv4Addr,
    subnet: Ipv4Addr,
    mac: Option<String>,
    rtt: Option<Duration>,
) -> Device {
    let is_self = ip == info.ip;
    let is_gateway = info
        .subnets
        .iter()
        .any(|s| s.network == subnet && s.gateway == Some(ip));

    Device {
        ip,
        mac: if is_self { info.mac.clone() } else { mac },
        vendor: None,
        hostname: None,
        rtt,
        ports: Vec::new(),
        is_gateway,
        is_self,
        device_type: DeviceType::Unknown,
        os: OsType::Unknown,
        subnet,
    }
}

fn classify(d: &mut Device) {
    d.device_type = fingerprint::identify(d);
    d.os = os_fingerprint::detect(d);
}

pub fn scan_to_vec(info: &NetworkInfo) -> color_eyre::Result<Vec<Device>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(scan(info, tx));

    let mut map = BTreeMap::new();
    for ev in rx.try_iter() {
        if let ScanEvent::DeviceFound(d) | ScanEvent::DeviceUpdated(d) = ev {
            map.insert(d.ip, d);
        }
    }
    Ok(map.into_values().collect())
}
