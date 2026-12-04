use crate::{
    os::OsType,
    scanner::Device,
};

pub fn detect(device: &Device) -> OsType {
    let hostname = device
        .hostname
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    let vendor = device
        .vendor
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    let ports: Vec<u16> =
        device.ports.iter().map(|p| p.port).collect();

    //
    // Apple
    //

    if hostname.contains("iphone") {
        return OsType::IOS;
    }

    if hostname.contains("ipad") {
        return OsType::IOS;
    }

    if vendor.contains("apple") {
        if hostname.contains("mac")
            || hostname.contains("macbook")
        {
            return OsType::MacOS;
        }

        return OsType::IOS;
    }

    //
    // Windows
    //

    if ports.contains(&445)
        || ports.contains(&135)
        || ports.contains(&139)
    {
        return OsType::Windows;
    }

    //
    // Linux
    //

    if ports.contains(&22)
        && !ports.contains(&445)
    {
        return OsType::Linux;
    }

    //
    // Android
    //

    if hostname.contains("android")
        || hostname.contains("pixel")
        || hostname.contains("samsung")
    {
        return OsType::Android;
    }

    //
    // Embedded
    //

    if device.device_type.label() == "Router"
        || device.device_type.label() == "Camara"
        || device.device_type.label() == "IoT"
    {
        return OsType::Embedded;
    }

    OsType::Unknown
}