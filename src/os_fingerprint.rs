use crate::{fingerprint::DeviceType, os::OsType, scanner::Device};

pub fn detect(device: &Device) -> OsType {
    let hostname = device
        .hostname
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let vendor = device.vendor_name().unwrap_or("").to_ascii_lowercase();
    let has = |p: u16| device.ports.iter().any(|x| x.port == p);

    // Shortcut: `identify` ya determinó el tipo; propagamos al SO directamente
    match device.device_type {
        DeviceType::Mac => return OsType::MacOS,
        DeviceType::WindowsPc => return OsType::Windows,
        DeviceType::LinuxServer => return OsType::Linux,
        DeviceType::Phone => {
            if vendor.contains("apple") || hostname.contains("iphone") || hostname.contains("ipad")
            {
                return OsType::IOS;
            }
            if hostname.contains("android")
                || vendor.contains("samsung")
                || vendor.contains("xiaomi")
                || vendor.contains("google")
            {
                return OsType::Android;
            }
            return OsType::Unknown;
        }
        _ => {}
    }

    // 1. Hostname: la señal más fiable cuando existe
    if hostname.contains("iphone") || hostname.contains("ipad") {
        return OsType::IOS;
    }
    if ["macbook", "imac", "mac-mini", "mac-studio"]
        .iter()
        .any(|k| hostname.contains(k))
    {
        return OsType::MacOS;
    }
    if ["android", "pixel", "galaxy"]
        .iter()
        .any(|k| hostname.contains(k))
    {
        return OsType::Android;
    }
    if hostname.starts_with("desktop-") || hostname.starts_with("laptop-") {
        return OsType::Windows;
    }

    // 2. Equipos de red: antes que Linux, porque suelen tener SSH
    if matches!(
        device.device_type,
        DeviceType::Router | DeviceType::Camera | DeviceType::IoT
    ) {
        return OsType::Embedded;
    }

    // 3. Puertos muy específicos de Windows
    if has(135) || has(3389) || (has(139) && has(445)) {
        return OsType::Windows;
    }

    // 4. Apple sin pista en el nombre
    if vendor.contains("apple") {
        return if has(22) || has(548) || has(5900) {
            OsType::MacOS
        } else {
            OsType::IOS
        };
    }

    // 5. SSH sin SMB: probablemente Linux
    if has(22) && !has(445) {
        return OsType::Linux;
    }

    OsType::Unknown
}
