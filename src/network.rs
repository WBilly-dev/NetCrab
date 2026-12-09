use std::net::Ipv4Addr;
// use std::process::Command;

use color_eyre::{Result, eyre::eyre};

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
}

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
    })
}