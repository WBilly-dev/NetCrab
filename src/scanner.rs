use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, mpsc::Sender},
    time::{Duration, Instant},
};

use tokio::{net::TcpStream, sync::Semaphore, task::JoinSet, time::timeout};

use r_lanlib::{
    network, packet,
    scanners::{
        ScanMessage, Scanner,
        arp_scanner::{ARPScanner, ARPScannerArgs},
    },
    targets::ips::IPTargets,
};

use crate::{
    enrich,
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

/// Log de depuración condicional (se activa con `NETCRAB_DEBUG=1`).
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

    // Este equipo siempre figura, responda o no a los sondeos
    if !known.contains_key(&info.ip) {
        let d = new_device(info, info.ip, None, None);
        known.insert(info.ip, d.clone());
        let _ = tx.send(ScanEvent::DeviceFound(d));
    }
    dbg_log!("[SCAN] discovery: {} hosts vivos", known.len());

    // ── Paso intermedio: escaneo ARP activo (r-lanlib) ──────────────────
    let info_clone = info.clone();
    let arp_map = tokio::task::spawn_blocking(move || scan_arp_active(&info_clone))
        .await
        .unwrap_or_default();
    dbg_log!("[SCAN] mapa ARP: {} entradas", arp_map.len());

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

/// Escaneo ARP activo con `r-lanlib`. Requiere privilegios de root.
fn scan_arp_active(info: &NetworkInfo) -> HashMap<Ipv4Addr, String> {
    // 1. Interfaz de red por defecto (devuelve Option, no Result)
    let interface = match network::get_default_interface() {
        Some(i) => i,
        None => {
            dbg_log!("[ARP] no se pudo obtener la interfaz por defecto");
            return HashMap::new();
        }
    };

    // 2. Wire de paquetes crudos
    let wire = match packet::wire::default(&interface) {
        Ok(w) => w,
        Err(e) => {
            dbg_log!("[ARP] no se pudo crear el packet wire: {}", e);
            return HashMap::new();
        }
    };

    // 3. Objetivo: la subred completa en formato CIDR
    //    IPTargets::new devuelve Result<Arc<IPTargets>, RLanLibError>
    let cidr = format!("{}/{}", info.network, info.prefix_len);
    let ip_targets = match IPTargets::new(vec![cidr]) {
        Ok(t) => t,
        Err(e) => {
            dbg_log!("[ARP] IPTargets::new falló: {}", e);
            return HashMap::new();
        }
    };

    // 4. Canal para recibir resultados en tiempo real
    let (tx, rx) = std::sync::mpsc::channel::<ScanMessage>();

    // 5. Configurar el escáner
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

    // 6. Lanzar el escaneo (corre en un hilo interno)
    let handle = scanner.scan();

    // 7. Recolectar resultados hasta que termine
    let mut map = HashMap::new();
    while let Ok(msg) = rx.recv() {
        match msg {
            ScanMessage::Done => break,
            ScanMessage::ARPScanDevice(device) => {
                map.insert(device.ip, device.mac.to_string());
            }
            // SYNScanDevice, Info y cualquier futura variante: ignoradas
            _ => {}
        }
    }

    // 8. Esperar a que el hilo del escáner termine limpiamente
    let _ = handle.join();

    dbg_log!("[ARP] escaneo activo -> {} dispositivos", map.len());
    map
}
/// Único punto donde se construye un `Device` nuevo.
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

/// Se ejecuta cuando el dispositivo ya tiene fabricante, nombre y puertos.
fn classify(d: &mut Device) {
    d.device_type = fingerprint::identify(d);
    d.os = os_fingerprint::detect(d);
}

/// Versión bloqueante para el comando `netcrab scan`: devuelve el estado final.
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
