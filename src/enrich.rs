use mac_oui::Oui;
use std::sync::LazyLock;
use std::{
    net::{IpAddr, Ipv4Addr},
    process::Stdio,
    time::Duration,
};
use tokio::{process::Command, time::timeout};
static OUI: LazyLock<Oui> =
    LazyLock::new(|| Oui::default().expect("no se pudo cargar la base de datos OUI"));

#[derive(Debug, Clone)]
pub struct VendorInfo {
    /// Nombre del fabricante (o "MAC privada (aleatoria)")
    pub company: String,
    /// Código ISO 3166-1 alfa-2 del país del fabricante ("US", "CN", ...)
    pub country: Option<String>,
    /// Dirección física registrada en el IEEE
    pub address: Option<String>,
    /// true si la MAC es aleatoria o está asignada localmente
    pub is_private: bool,
    /// "MA-L" (24 bits), "MA-M" (28 bits) o "MA-S" (36 bits)
    pub block_size: Option<String>,
}

pub fn vendor_for(mac: &str) -> Option<VendorInfo> {
    let locally_admin = is_locally_administered(mac);

    match OUI.lookup_by_mac(mac).ok().flatten() {
        Some(entry) => {
            let company = if entry.company_name.eq_ignore_ascii_case("private") {
                "MAC privada (aleatoria)".to_string()
            } else {
                entry.company_name.clone()
            };

            let is_private =
                locally_admin || entry.is_private || company == "MAC privada (aleatoria)";

            Some(VendorInfo {
                company,
                country: filter_private(&entry.country_code),
                address: filter_private(&entry.company_address),
                is_private,
                block_size: Some(block_size_label(&entry.assignment_block_size)),
            })
        }
        None if locally_admin => Some(VendorInfo {
            company: "MAC privada (aleatoria)".to_string(),
            country: None,
            address: None,
            is_private: true,
            block_size: None,
        }),
        None => None,
    }
}

fn filter_private(s: &str) -> Option<String> {
    if s.is_empty() || s.eq_ignore_ascii_case("private") {
        None
    } else {
        Some(s.to_string())
    }
}

fn block_size_label(size: &impl std::fmt::Debug) -> String {
    match format!("{:?}", size).as_str() {
        "MaL" | "Ma-L" | "MAL" => "MA-L (24 bits)".to_string(),
        "MaM" | "Ma-M" | "MAM" => "MA-M (28 bits)".to_string(),
        "MaS" | "Ma-S" | "MAS" => "MA-S (36 bits)".to_string(),
        other => other.to_string(),
    }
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
