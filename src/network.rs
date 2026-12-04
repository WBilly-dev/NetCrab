use std::net::Ipv4Addr;

use color_eyre::{eyre::eyre, Result};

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

pub fn detect() -> Result<NetworkInfo> {
    let iface = netdev::get_default_interface()
        .map_err(|e| eyre!("No se pudo detectar la interfaz activa: {e}"))?;

    let net = iface
        .ipv4
        .first()
        .ok_or_else(|| eyre!("La interfaz activa no tiene dirección IPv4"))?;

    let gateway = iface
        .gateway
        .as_ref()
        .and_then(|g| g.ipv4.first().copied());

    let prefix_len = net.prefix_len();
    let host_count = (1u64 << (32 - prefix_len as u32)).saturating_sub(2);

    Ok(NetworkInfo {
        // En Windows `name` es un GUID; `friendly_name` es "Wi-Fi", "Ethernet", etc.
        interface: iface.friendly_name.clone().unwrap_or_else(|| iface.name.clone()),
        mac: iface.mac_addr.map(|m| m.to_string()),
        ip: net.addr(),
        netmask: net.netmask(),
        prefix_len,
        network: net.network(),
        gateway,
        host_count,
    })
}