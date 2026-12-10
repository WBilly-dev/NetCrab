//! Exportadores de la topología a distintos formatos.

use std::fmt::Write as _;

use crate::{fingerprint::DeviceType, network::NetworkInfo, scanner::Device};

// ─── DOT (Graphviz) ────────────────────────────────────────────────────

pub fn to_dot(devices: &[Device], info: &NetworkInfo) -> String {
    let mut s = String::new();

    let title = format!(
        "NetCrab · Develop by Billy.Studio · {}/{} · {} dispositivos",
        info.network,
        info.prefix_len,
        devices.len()
    );

    writeln!(s, "digraph NetCrab {{").unwrap();
    writeln!(s, "  rankdir=TB;").unwrap();
    writeln!(
        s,
        "  graph [fontname=\"Helvetica\", bgcolor=\"#1e1e1e\", fontcolor=\"#ffffff\", label=\"{}\", labelloc=t, fontsize=18, ranksep=0.8, nodesep=0.4];",
        dot_escape(&title)
    )
    .unwrap();
    writeln!(
        s,
        "  node [fontname=\"Helvetica\", style=\"filled,rounded\", fontcolor=\"#ffffff\", color=\"#333333\", penwidth=1, fontsize=10];"
    )
    .unwrap();
    writeln!(
        s,
        "  edge [color=\"#666666\", arrowhead=none, style=dashed];"
    )
    .unwrap();
    writeln!(s).unwrap();

    // Gateway como raíz
    let gw_ip = info.gateway.map(|g| g.to_string());
    let gw_device = gw_ip
        .as_ref()
        .and_then(|ip| devices.iter().find(|d| d.ip.to_string() == *ip));

    if let Some(gw) = gw_device {
        let label = node_label(gw);
        writeln!(
            s,
            "  \"{ip}\" [label={label}, fillcolor=\"#4A90D9\", shape=hexagon, fontsize=12, penwidth=2];",
            ip = gw.ip,
            label = label,
        )
        .unwrap();
    } else if let Some(ip) = &gw_ip {
        writeln!(
            s,
            "  \"{ip}\" [label=\"Gateway\\n{ip}\", fillcolor=\"#4A90D9\", shape=hexagon, fontsize=12, penwidth=2];",
        )
        .unwrap();
    }
    writeln!(s).unwrap();

    // Clusters por categoría
    let groups: &[(&str, &str, &[DeviceType])] = &[
        (
            "infra",
            "Infraestructura",
            &[DeviceType::Router, DeviceType::Nas, DeviceType::Printer],
        ),
        (
            "iot",
            "IoT / Cámaras",
            &[DeviceType::Camera, DeviceType::IoT],
        ),
        (
            "equipos",
            "Equipos",
            &[
                DeviceType::Mac,
                DeviceType::WindowsPc,
                DeviceType::LinuxServer,
                DeviceType::Phone,
            ],
        ),
        ("otros", "Desconocidos", &[DeviceType::Unknown]),
    ];

    for (id, label, types) in groups {
        let members: Vec<&Device> = devices
            .iter()
            .filter(|d| types.contains(&d.device_type) && !d.is_gateway)
            .collect();

        if members.is_empty() {
            continue;
        }

        writeln!(s, "  subgraph cluster_{id} {{").unwrap();
        writeln!(s, "    label=\"{label}\";").unwrap();
        writeln!(s, "    style=\"rounded,dashed\";").unwrap();
        writeln!(s, "    color=\"#555555\";").unwrap();
        writeln!(s, "    fontcolor=\"#cccccc\";").unwrap();
        writeln!(s, "    fontsize=12;").unwrap();

        for d in &members {
            let label = node_label(d);
            let color = device_color(d);
            let shape = device_shape(d);
            writeln!(
                s,
                "    \"{ip}\" [label={label}, fillcolor=\"{color}\", shape={shape}];",
                ip = d.ip,
                label = label,
                color = color,
                shape = shape,
            )
            .unwrap();
        }

        writeln!(s, "  }}").unwrap();
        writeln!(s).unwrap();
    }

    // Edges desde el gateway
    if let Some(gw_ip) = &gw_ip {
        for d in devices.iter().filter(|d| !d.is_gateway) {
            writeln!(s, "  \"{gw}\" -> \"{ip}\";", gw = gw_ip, ip = d.ip).unwrap();
        }
    }

    writeln!(s, "}}").unwrap();
    s
}

fn node_label(d: &Device) -> String {
    let mut parts: Vec<String> = Vec::new();

    if let Some(h) = &d.hostname {
        parts.push(h.clone());
    }
    parts.push(d.ip.to_string());

    let mut kind = d.device_type.label().to_string();
    if d.is_self {
        kind.push_str(" · Este equipo");
    }
    parts.push(kind);

    if let Some(v) = d.vendor_name() {
        parts.push(v.to_string());
    }
    if let Some(m) = &d.mac {
        parts.push(m.clone());
    }
    if !d.ports.is_empty() {
        let ports: Vec<String> = d.ports.iter().take(4).map(|p| p.port.to_string()).collect();
        let extra = d.ports.len().saturating_sub(4);
        let port_str = if extra > 0 {
            format!("{} +{}", ports.join(","), extra)
        } else {
            ports.join(",")
        };
        parts.push(format!("puertos: {port_str}"));
    }

    let escaped: Vec<String> = parts.iter().map(|p| dot_escape(p)).collect();
    format!("\"{}\"", escaped.join("\\n"))
}

fn device_color(d: &Device) -> &'static str {
    if d.is_self {
        return "#2ECC71";
    }
    match d.device_type {
        DeviceType::Router => "#4A90D9",
        DeviceType::Nas => "#F39C12",
        DeviceType::Printer => "#E67E22",
        DeviceType::Camera => "#9B59B6",
        DeviceType::IoT => "#8E44AD",
        DeviceType::Mac => "#3498DB",
        DeviceType::WindowsPc => "#1ABC9C",
        DeviceType::LinuxServer => "#16A085",
        DeviceType::Phone => "#00BCD4",
        DeviceType::Unknown => "#7F8C8D",
    }
}

fn device_shape(d: &Device) -> &'static str {
    match d.device_type {
        DeviceType::Router => "hexagon",
        DeviceType::Nas => "cylinder",
        DeviceType::Printer => "box3d",
        DeviceType::Camera => "box",
        DeviceType::IoT => "ellipse",
        DeviceType::Mac => "box",
        DeviceType::WindowsPc => "box",
        DeviceType::LinuxServer => "box",
        DeviceType::Phone => "box",
        DeviceType::Unknown => "box",
    }
}

fn dot_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

// ─── JSON ──────────────────────────────────────────────────────────────

pub fn to_json(devices: &[Device], info: &NetworkInfo) -> String {
    use serde_json::json;

    let devices_json: Vec<serde_json::Value> = devices
        .iter()
        .map(|d| {
            json!({
                            "ip": d.ip.to_string(),
                            "subnet": d.subnet.to_string(),
                            "mac": d.mac,
                            "vendor": d.vendor.as_ref().map(|v| serde_json::json!({
                "company": v.company,
                "country": v.country,
                "address": v.address,
                "is_private": v.is_private,
                "block_size": v.block_size,
            })),
                            "hostname": d.hostname,
                            "rtt_ms": d.rtt.map(|r| r.as_millis() as u64),
                            "ports": d.ports.iter().map(|p| json!({
                                "port": p.port,
                                "service": p.service,
                                "banner": p.banner,
                            })).collect::<Vec<_>>(),
                            "is_gateway": d.is_gateway,
                            "is_self": d.is_self,
                            "device_type": d.device_type.label(),
                            "os": d.os.label(),
                        })
        })
        .collect();

    let network = json!({
        "interface": info.interface,
        "ip": info.ip.to_string(),
        "mac": info.mac,
        "prefix_len": info.prefix_len,
        "netmask": info.netmask.to_string(),
        "network": info.network.to_string(),
        "gateway": info.gateway.map(|g| g.to_string()),
        "host_count": info.host_count,
    });

    serde_json::to_string_pretty(&json!({
        "network": network,
        "devices": devices_json,
    }))
    .unwrap_or_else(|_| "{}".to_string())
}

// ─── CSV ───────────────────────────────────────────────────────────────

pub fn to_csv(devices: &[Device]) -> String {
    let mut s = String::new();
    writeln!(
        s,
        "ip,mac,vendor,hostname,device_type,os,ports,is_gateway,is_self,rtt_ms"
    )
    .unwrap();

    for d in devices {
        let ports: String = d
            .ports
            .iter()
            .map(|p| p.port.to_string())
            .collect::<Vec<_>>()
            .join(";");
        let rtt = d.rtt.map(|r| r.as_millis().to_string()).unwrap_or_default();

        writeln!(
            s,
            "{},{},{},{},{},{},{},{},{},{}",
            d.ip,
            csv_escape(d.mac.as_deref().unwrap_or("")),
            csv_escape(d.vendor_name().unwrap_or("")),
            csv_escape(d.hostname.as_deref().unwrap_or("")),
            d.device_type.label(),
            d.os.label(),
            ports,
            d.is_gateway,
            d.is_self,
            rtt,
        )
        .unwrap();
    }
    s
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

// ─── Texto (tabla alineada) ────────────────────────────────────────────

// pub fn to_text(devices: &[Device]) -> String {
//     let mut s = String::new();

//     writeln!(
//         s,
//         "{:<16} {:<18} {:<20} {:<14} {:<14} {}",
//         "IP", "MAC", "Vendor", "Tipo", "OS", "Hostname"
//     )
//     .unwrap();
//     writeln!(s, "{}", "─".repeat(110)).unwrap();

//     for d in devices {
//         let marker = if d.is_gateway {
//             "◆ "
//         } else if d.is_self {
//             "★ "
//         } else {
//             "  "
//         };

//         writeln!(
//             s,
//             "{marker}{:<14} {:<18} {:<20} {:<14} {:<14} {}",
//             d.ip.to_string(),
//             d.mac.as_deref().unwrap_or("—"),
//             d.vendor.as_deref().unwrap_or("—"),
//             d.device_type.label(),
//             d.os.label(),
//             d.hostname.as_deref().unwrap_or("—"),
//         )
//         .unwrap();
//     }

//     writeln!(s).unwrap();
//     writeln!(s, "Total: {} dispositivos", devices.len()).unwrap();
//     s
// }
