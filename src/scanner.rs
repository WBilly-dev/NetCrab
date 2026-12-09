use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, mpsc::Sender},
    time::{Duration, Instant},
};

use crate::discovery::capture_passive;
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
const MAX_HOSTS: u64 = 1024;

macro_rules! dbg_log {
    ($($arg:tt)*) => {
        if std::env::var_os("NETCRAB_DEBUG").is_some() {
            eprintln!($($arg)*);
        }
    };
}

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
}

impl Device {
    pub fn vendor_name(&self) -> Option<&str> {
        self.vendor.as_ref().map(|v| v.company.as_str())
    }
    pub fn vendor_country(&self) -> Option<&str> {
        self.vendor.as_ref().and_then(|v| v.country.as_deref())
    }
    // pub fn vendor_address(&self) -> Option<&str> {
    //     self.vendor.as_ref().and_then(|v| v.address.as_deref())
    // }
    // pub fn vendor_block(&self) -> Option<&str> {
    //     self.vendor.as_ref().and_then(|v| v.block_size.as_deref())
    // }
    // pub fn is_random_mac(&self) -> bool {
    //     self.vendor.as_ref().is_some_and(|v| v.is_private)
    // }
}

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

pub async fn scan(info: &NetworkInfo, tx: Sender<ScanEvent>) {
    let started = Instant::now();
    let hosts = subnet_hosts(info);
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENCY));

    dbg_log!(
        "[SCAN] red={} prefix={} hosts={} gateway={:?}",
        info.network,
        info.prefix_len,
        hosts.len(),
        info.gateway
    );

    // ── Fase 1: descubrimiento TCP ──────────────────────────────────────
    let total = hosts.len();
    let _ = tx.send(ScanEvent::Phase {
        phase: ScanPhase::Discovery,
        total,
    });

    let mut set = JoinSet::new();
    for ip in hosts.iter().copied() {
        let semaphore = semaphore.clone();
        set.spawn(async move {
            let _permit = semaphore.acquire().await;
            (ip, probe(ip).await)
        });
    }

    let mut known: HashMap<Ipv4Addr, Device> = HashMap::new();
    let mut done = 0;
    while let Some(res) = set.join_next().await {
        done += 1;
        if let Ok((ip, Some(rtt))) = res {
            let d = new_device(info, ip, None, Some(rtt));
            known.insert(ip, d.clone());
            let _ = tx.send(ScanEvent::DeviceFound(d));
        }
        if done % 8 == 0 || done == total {
            let _ = tx.send(ScanEvent::Progress { done });
        }
    }

    if !known.contains_key(&info.ip) {
        let d = new_device(info, info.ip, None, None);
        known.insert(info.ip, d.clone());
        let _ = tx.send(ScanEvent::DeviceFound(d));
    }
    dbg_log!("[SCAN] discovery: {} hosts vivos", known.len());

    // ── Paso intermedio: MACs (r-lanlib en Unix, arp -a en Windows) ─────
    let info_clone = info.clone();
    let arp_map = tokio::task::spawn_blocking(move || scan_arp(&info_clone))
        .await
        .unwrap_or_default();
    dbg_log!("[SCAN] mapa ARP: {} entradas", arp_map.len());

    let iface_name = info.interface.clone(); // ajusta si network::detect da otro nombre
    let passive =
        tokio::task::spawn_blocking(move || capture_passive(&iface_name, Duration::from_secs(5)))
            .await
            .unwrap_or_default();

    dbg_log!("[PASSIVE] {} assets por MAC", passive.by_mac.len());

    // Fusionar los datos pasivos con los devices conocidos
    for (mac, asset) in &passive.by_mac {
        // Intentar mapear MAC → IP vía el asset
        for ip in &asset.ipv4 {
            let ip = Ipv4Addr::from(ip.octets());
            if let Some(d) = known.get_mut(&ip) {
                if d.mac.is_none() {
                    d.mac = Some(mac.to_string());
                }
                if d.hostname.is_none() {
                    if let Some(h) = &asset.hostname {
                        d.hostname = Some(h.clone());
                    }
                }
                // vendor_banner puede dar pistas de fabricante/OS
                if d.vendor.is_none() {
                    if let Some(vb) = &asset.vendor_banner {
                        d.vendor = Some(crate::enrich::VendorInfo {
                            company: vb.clone(),
                            country: None,
                            address: None,
                            is_private: false,
                            block_size: None,
                        });
                    }
                }
            }
        }
    }
    let host_set: HashSet<Ipv4Addr> = hosts.iter().copied().collect();
    for (ip, mac) in &arp_map {
        if !host_set.contains(ip) {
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
                let d = new_device(info, *ip, Some(mac.clone()), None);
                known.insert(*ip, d.clone());
                let _ = tx.send(ScanEvent::DeviceFound(d));
            }
        }
    }

    // ── Fase 2: análisis por dispositivo ────────────────────────────────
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
            dbg_log!(
                "[SCAN] {} mac={:?} vendor={:?} host={:?} ports={}",
                d.ip,
                d.mac,
                d.vendor,
                d.hostname,
                d.ports.len()
            );
            let _ = tx.send(ScanEvent::DeviceUpdated(d));
        }
        let _ = tx.send(ScanEvent::Progress { done });
    }

    let _ = tx.send(ScanEvent::Finished {
        elapsed: started.elapsed(),
    });
}

// ────────────────────────────────────────────────────────────────────────
// Obtención de MACs: activa en Unix, tabla del sistema en Windows
// ────────────────────────────────────────────────────────────────────────

/// Wrapper que elige la implementación según el SO.
#[cfg(not(target_os = "windows"))]
fn scan_arp(info: &NetworkInfo) -> HashMap<Ipv4Addr, String> {
    scan_arp_active(info)
}

#[cfg(target_os = "windows")]
fn scan_arp(_info: &NetworkInfo) -> HashMap<Ipv4Addr, String> {
    read_arp_table()
}

/// Escaneo ARP activo con `r-lanlib`. Requiere privilegios de root.
#[cfg(not(target_os = "windows"))]
fn scan_arp_active(info: &NetworkInfo) -> HashMap<Ipv4Addr, String> {
    let interface = match network::get_default_interface() {
        Some(i) => i,
        None => {
            dbg_log!("[ARP] no se pudo obtener la interfaz por defecto");
            return HashMap::new();
        }
    };

    let wire = match packet::wire::default(&interface) {
        Ok(w) => w,
        Err(e) => {
            dbg_log!("[ARP] no se pudo crear el packet wire: {}", e);
            return HashMap::new();
        }
    };

    let cidr = format!("{}/{}", info.network, info.prefix_len);
    let ip_targets = match IPTargets::new(vec![cidr]) {
        Ok(t) => t,
        Err(e) => {
            dbg_log!("[ARP] IPTargets::new falló: {}", e);
            return HashMap::new();
        }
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
    dbg_log!("[ARP] escaneo activo -> {} dispositivos", map.len());
    map
}

/// Windows: leer la tabla ARP del sistema con `arp -a`.
/// (En Windows no hay la restricción de privacidad de macOS 27.)
#[cfg(target_os = "windows")]
fn read_arp_table() -> HashMap<Ipv4Addr, String> {
    let mut map = HashMap::new();
    let out = match std::process::Command::new("arp").arg("-a").output() {
        Ok(o) => o,
        Err(e) => {
            dbg_log!("[ARP] no se pudo ejecutar arp: {}", e);
            return map;
        }
    };
    if !out.status.success() {
        dbg_log!("[ARP] arp -a falló con status {:?}", out.status);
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
    dbg_log!("[ARP] arp -a -> {} entradas", map.len());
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

fn new_device(
    info: &NetworkInfo,
    ip: Ipv4Addr,
    mac: Option<String>,
    rtt: Option<Duration>,
) -> Device {
    let is_self = ip == info.ip;
    Device {
        ip,
        mac: if is_self { info.mac.clone() } else { mac },
        vendor: None,
        hostname: None,
        rtt,
        ports: Vec::new(),
        is_gateway: Some(ip) == info.gateway,
        is_self,
        device_type: DeviceType::Unknown,
        os: OsType::Unknown,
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
