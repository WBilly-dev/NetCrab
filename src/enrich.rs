use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

use tokio::time::timeout;

/// Fabricante a partir de la MAC. Devuelve etiqueta especial si la MAC es aleatoria.
pub fn vendor_for(mac: &str) -> Option<String> {
    if is_locally_administered(mac) {
        return Some("MAC privada (aleatoria)".to_string());
    }
    oui_data::lookup(mac).map(|entry| entry.organization().to_string())
}

/// El bit 1 del primer byte indica una MAC asignada localmente (aleatoria).
fn is_locally_administered(mac: &str) -> bool {
    mac.get(..2)
        .and_then(|b| u8::from_str_radix(b, 16).ok())
        .is_some_and(|b| b & 0b10 != 0)
}

/// Nombre de host por DNS inverso, con timeout para no bloquear el escaneo.
pub async fn hostname_for(ip: Ipv4Addr) -> Option<String> {
    let task = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&IpAddr::V4(ip)));

    match timeout(Duration::from_millis(1500), task).await {
        Ok(Ok(Ok(name))) if name != ip.to_string() => {
            // "iphone-ana.lan" -> "iphone-ana"
            Some(name.split('.').next().unwrap_or(&name).to_string())
        }
        _ => None,
    }
}