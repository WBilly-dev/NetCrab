use std::net::Ipv4Addr;
use std::process::Command;

use color_eyre::{Result, eyre::eyre};

use crate::config;

const MAX_TOTAL_HOSTS: u64 = 4096;

#[derive(Debug, Clone)]
pub struct NetworkInfo {
    pub interface: String,
    pub mac: Option<String>,
    pub ip: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub prefix_len: u8,
    pub network: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub host_count: u64,
    pub subnets: Vec<Subnet>,
}

#[derive(Debug, Clone)]
pub struct Subnet {
    pub name: String,
    pub network: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
    pub is_primary: bool,
}

impl Subnet {
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.network, self.prefix_len)
    }

    pub fn host_count(&self) -> u64 {
        subnet_size(self.prefix_len)
    }
}

fn subnet_size(prefix: u8) -> u64 {
    (1u64 << (32 - prefix as u32)).saturating_sub(2)
}

fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

// ────────────────────────────────────────────────────────────────────────
// MAC real (con placeholders de netdev y fallback por plataforma)
// ────────────────────────────────────────────────────────────────────────

fn is_valid_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return false;
    }
    if !parts
        .iter()
        .all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
    {
        return false;
    }
    !matches!(
        s,
        "02:00:00:00:00:00" | "00:00:00:00:00:00" | "FF:FF:FF:FF:FF:FF"
    )
}

fn real_mac(iface: &netdev::Interface) -> Option<String> {
    if let Some(m) = iface.mac_addr {
        let s = m.to_string().to_uppercase();
        if is_valid_mac(&s) {
            return Some(s);
        }
    }
    mac_from_platform(&iface.name)
}

#[cfg(target_os = "macos")]
fn mac_from_platform(iface: &str) -> Option<String> {
    if let Ok(out) = Command::new("/sbin/ifconfig").arg(iface).output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some(rest) = line.trim().strip_prefix("ether ") {
                    let mac = rest.trim().to_uppercase();
                    if is_valid_mac(&mac) {
                        return Some(mac);
                    }
                }
            }
        }
    }
    if let Ok(out) = Command::new("/usr/sbin/networksetup")
        .args(["-getmacaddress", iface])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for tok in text.split_whitespace() {
                let mac = tok.trim().to_uppercase();
                if is_valid_mac(&mac) {
                    return Some(mac);
                }
            }
        }
    }
    None
}

#[cfg(not(target_os = "macos"))]
fn mac_from_platform(_: &str) -> Option<String> {
    None
}

// ────────────────────────────────────────────────────────────────────────
// Detección principal
// ────────────────────────────────────────────────────────────────────────

pub fn detect() -> Result<NetworkInfo> {
    let iface = netdev::get_default_interface()
        .map_err(|e| eyre!("No se pudo detectar la interfaz activa: {e}"))?;

    let net = iface
        .ipv4
        .first()
        .ok_or_else(|| eyre!("La interfaz activa no tiene dirección IPv4"))?;

    let gateway = iface.gateway.as_ref().and_then(|g| g.ipv4.first().copied());

    let prefix_len = net.prefix_len();
    let host_count = (1u64 << (32 - prefix_len as u32)).saturating_sub(2);

    // ── Subred primaria (auto-detectada) ────────────────────────────────
    let primary = Subnet {
        name: iface
            .friendly_name
            .clone()
            .unwrap_or_else(|| iface.name.clone()),
        network: net.network(),
        prefix_len,
        gateway,
        is_primary: true,
    };

    let mut subnets = vec![primary.clone()];
    let mut total_hosts: u64 = subnet_size(prefix_len);

    // ── Subredes explícitas del config ──────────────────────────────────
    let cfg = config::load();
    for sc in &cfg.subnets {
        if !sc.enabled {
            continue;
        }
        let Some((ip, prefix)) = sc.parse_cidr() else {
            eprintln!("[config] cidr inválido: {} ({})", sc.cidr, sc.name);
            continue;
        };
        let network = Ipv4Addr::from(u32::from(ip) & prefix_mask(prefix));

        if subnets
            .iter()
            .any(|s| s.network == network && s.prefix_len == prefix)
        {
            continue;
        }
        let size = subnet_size(prefix);
        if total_hosts + size > MAX_TOTAL_HOSTS {
            eprintln!(
                "[config] '{}' excede el límite de {} hosts, se omite",
                sc.name, MAX_TOTAL_HOSTS
            );
            continue;
        }
        total_hosts += size;
        subnets.push(Subnet {
            name: sc.name.clone(),
            network,
            prefix_len: prefix,
            gateway: sc.gateway,
            is_primary: false,
        });
        eprintln!(
            "[config] + subnet '{}' ({} → {} hosts)",
            sc.name,
            network,
            size
        );
    }

    // ── Rangos automáticos del config (from → to) ───────────────────────
    for rc in &cfg.ranges {
        if !rc.enabled {
            continue;
        }
        let cidrs = config::range_to_cidrs(rc.from, rc.to);
        if cidrs.is_empty() {
            eprintln!("[config] rango inválido: {} → {}", rc.from, rc.to);
            continue;
        }
        eprintln!(
            "[config] rango '{}' ({} → {}) expandido a {} CIDR(s)",
            rc.name,
            rc.from,
            rc.to,
            cidrs.len()
        );

        for (network, prefix) in cidrs {
            if subnets
                .iter()
                .any(|s| s.network == network && s.prefix_len == prefix)
            {
                continue;
            }
            let size = subnet_size(prefix);
            if total_hosts + size > MAX_TOTAL_HOSTS {
                eprintln!(
                    "[config] rango '{}' alcanzó el límite de {} hosts, se trunca en {}",
                    rc.name, MAX_TOTAL_HOSTS, network
                );
                break;
            }
            total_hosts += size;
            let name = format!("{}-{}", rc.name, network);
            subnets.push(Subnet {
                name,
                network,
                prefix_len: prefix,
                gateway: None,
                is_primary: false,
            });
            eprintln!(
                "[config]   + {} ({} hosts)",
                network, size
            );
        }
    }

    eprintln!(
        "[network] {} subnet(s), {} hosts totales",
        subnets.len(),
        total_hosts
    );

    Ok(NetworkInfo {
        interface: iface
            .friendly_name
            .clone()
            .unwrap_or_else(|| iface.name.clone()),
        mac: real_mac(&iface),
        ip: net.addr(),
        netmask: net.netmask(),
        prefix_len,
        network: net.network(),
        gateway,
        host_count,
        subnets,
    })
}