use crate::scanner::Device;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceType {
    Router,
    Printer,
    Camera,
    Nas,
    Phone,
    Mac,
    WindowsPc,
    LinuxServer,
    IoT,
    Unknown,
}

impl DeviceType {
    pub fn label(&self) -> &'static str {
        match self {
            DeviceType::Router => "Router",
            DeviceType::Printer => "Impresora",
            DeviceType::Camera => "Camara",
            DeviceType::Nas => "NAS",
            DeviceType::Phone => "Telefono",
            DeviceType::Mac => "Mac",
            DeviceType::WindowsPc => "Windows",
            DeviceType::LinuxServer => "Linux",
            DeviceType::IoT => "IoT",
            DeviceType::Unknown => "Desconocido",
        }
    }
}

pub fn identify(device: &Device) -> DeviceType {
    let ports: Vec<u16> = device.ports.iter().map(|p| p.port).collect();
    let host = device
        .hostname
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let vendor = device.vendor.as_deref().unwrap_or("").to_ascii_lowercase();

    // ── Equipo propio: el SO es conocido en tiempo de compilación ──
    if device.is_self {
        #[cfg(target_os = "macos")]
        return DeviceType::Mac;
        #[cfg(target_os = "windows")]
        return DeviceType::WindowsPc;
        #[cfg(target_os = "linux")]
        return DeviceType::LinuxServer;
    }

    // ── Router ──
    if device.is_gateway {
        return DeviceType::Router;
    }
    if vendor.contains("ubiquiti")
        || vendor.contains("tp-link")
        || vendor.contains("mikrotik")
        || vendor.contains("cisco")
    {
        if ports.contains(&80) || ports.contains(&443) || ports.contains(&53) {
            return DeviceType::Router;
        }
    }

    // ── Apple: distinguir Mac de iPhone/iPad ──
    if vendor.contains("apple") {
        // iPhone / iPad / iPod: hostname o puerto de sync de iTunes
        if ["iphone", "ipad", "ipod"].iter().any(|k| host.contains(k)) || ports.contains(&62078) {
            return DeviceType::Phone;
        }
        // Apple TV / HomePod / Apple Watch
        if ["appletv", "apple-tv", "homepod", "watch"]
            .iter()
            .any(|k| host.contains(k))
        {
            return DeviceType::IoT;
        }
        // MacBook / iMac / Mac mini / Mac Studio / Mac Pro
        if [
            "macbook",
            "imac",
            "mac-mini",
            "macmini",
            "mac-studio",
            "macstudio",
            "mac-pro",
            "macpro",
        ]
        .iter()
        .any(|k| host.contains(k))
        {
            return DeviceType::Mac;
        }
        // Puertos típicos de macOS: SSH, ARD, Screen Sharing, AirPlay, Home Sharing
        if ports.contains(&22)
            || ports.contains(&548)
            || ports.contains(&5900)
            || ports.contains(&5000)
            || ports.contains(&7000)
            || ports.contains(&88)
        {
            return DeviceType::Mac;
        }
        // Sin pistas: no arriesgamos, Unknown
        return DeviceType::Unknown;
    }

    // ── iPhone / iPad / Android con hostname pero sin vendor (MAC aleatoria) ──
    if host.contains("iphone") || host.contains("ipad") || host.contains("android") {
        return DeviceType::Phone;
    }

    // ── Cámara IP ──
    if ports.contains(&554) {
        return DeviceType::Camera;
    }

    // ── Impresora ──
    if ports.contains(&9100) {
        return DeviceType::Printer;
    }

    // ── NAS ──
    if ports.contains(&445)
        && (ports.contains(&80)
            || ports.contains(&443)
            || ports.contains(&5000)
            || ports.contains(&5001))
    {
        return DeviceType::Nas;
    }

    // ── Windows ──
    if ports.contains(&445) || ports.contains(&135) || ports.contains(&139) {
        return DeviceType::WindowsPc;
    }

    // ── Linux ──
    if ports.contains(&22) && !ports.contains(&445) {
        return DeviceType::LinuxServer;
    }

    // ── IoT ──
    if ports.contains(&1883) {
        return DeviceType::IoT;
    }

    DeviceType::Unknown
}
