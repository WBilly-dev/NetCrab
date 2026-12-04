use crate::scanner::Device;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceType {
    Router,
    // Switch,
    Printer,
    Camera,
    Nas,
    Phone,
    WindowsPc,
    LinuxServer,
    IoT,
    Unknown,
}

impl DeviceType {
    pub fn label(&self) -> &'static str {
        match self {
            DeviceType::Router => "Router",
            // DeviceType::Switch => "Switch",
            DeviceType::Printer => "Impresora",
            DeviceType::Camera => "Camara",
            DeviceType::Nas => "NAS",
            DeviceType::Phone => "Telefono",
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

    let vendor = device
        .vendor
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    //
    // Router
    //
    if device.is_gateway {
        return DeviceType::Router;
    }

    if vendor.contains("ubiquiti")
        || vendor.contains("tp-link")
        || vendor.contains("mikrotik")
        || vendor.contains("cisco")
    {
        if ports.contains(&80)
            || ports.contains(&443)
            || ports.contains(&53)
        {
            return DeviceType::Router;
        }
    }

    //
    // Cámara IP
    //
    if ports.contains(&554) {
        return DeviceType::Camera;
    }

    //
    // Impresora
    //
    if ports.contains(&9100) {
        return DeviceType::Printer;
    }

    //
    // NAS
    //
    if ports.contains(&445)
        && (ports.contains(&80)
            || ports.contains(&443)
            || ports.contains(&5000)
            || ports.contains(&5001))
    {
        return DeviceType::Nas;
    }

    //
    // Windows
    //
    if ports.contains(&445)
        || ports.contains(&135)
        || ports.contains(&139)
    {
        return DeviceType::WindowsPc;
    }

    //
    // Linux
    //
    if ports.contains(&22)
        && !ports.contains(&445)
    {
        return DeviceType::LinuxServer;
    }

    //
    // Teléfono
    //
    if vendor.contains("apple")
        || host.contains("iphone")
        || host.contains("android")
    {
        return DeviceType::Phone;
    }

    //
    // IoT
    //
    if ports.contains(&1883) {
        return DeviceType::IoT;
    }

    DeviceType::Unknown
}