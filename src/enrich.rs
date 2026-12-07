use std::{
    net::{IpAddr, Ipv4Addr},
    process::Stdio,
    time::Duration,
};
use std::sync::LazyLock;
use mac_oui::Oui;

static OUI: LazyLock<Oui> =
    LazyLock::new(|| Oui::default().expect("no se pudo cargar la base de datos OUI"));


use tokio::{process::Command, time::timeout};

pub fn vendor_for(mac: &str) -> Option<String> {
    if is_locally_administered(mac) {
        return Some("MAC privada (aleatoria)".to_string());
    }
    OUI.lookup_by_mac(mac)
        .ok()
        .flatten()
        .map(|entry| entry.company_name.clone())
}

fn is_locally_administered(mac: &str) -> bool {
    mac.get(..2)
        .and_then(|b| u8::from_str_radix(b, 16).ok())
        .is_some_and(|b| b & 0b10 != 0)
}

pub async fn hostname_for(ip: Ipv4Addr) -> Option<String> {
    if let Some(h) = reverse_dns(ip).await {
        return Some(short_name(&h));
    }
    if let Some(h) = reverse_platform(ip).await {
        return Some(short_name(&h));
    }
    None
}

async fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    let task = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&IpAddr::V4(ip)));
    match timeout(Duration::from_millis(1000), task).await {
        Ok(Ok(Ok(name))) if !name.is_empty() && name != ip.to_string() => Some(name),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
async fn reverse_platform(ip: Ipv4Addr) -> Option<String> {
    let out = timeout(
        Duration::from_millis(800),
        Command::new("/usr/bin/dscacheutil")
            .args(["-q", "host", "-a", "ip_address", &ip.to_string()])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;

    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("name: ") {
            let name = rest.trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
async fn reverse_platform(ip: Ipv4Addr) -> Option<String> {
    let out = timeout(
        Duration::from_millis(800),
        Command::new("avahi-resolve")
            .args(["--address", &ip.to_string()])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;

    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace().nth(1).map(|s| s.to_string())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
async fn reverse_platform(_ip: Ipv4Addr) -> Option<String> {
    None
}

fn short_name(full: &str) -> String {
    let trimmed = full.trim_end_matches('.');
    trimmed.split('.').next().unwrap_or(trimmed).to_string()
}