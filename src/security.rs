use std::net::Ipv4Addr;

use crate::scanner::Device;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::High => "ALTA",
            Severity::Medium => "MEDIA",
            Severity::Low => "BAJA",
            Severity::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Alert {
    pub severity: Severity,
    pub ip: Ipv4Addr,
    pub title: String,
    pub detail: String,
}

pub fn analyze(devices: &[Device]) -> Vec<Alert> {
    let mut alerts = Vec::new();

    for d in devices {
        let has = |port: u16| d.ports.iter().any(|p| p.port == port);

        for p in &d.ports {
            let finding: Option<(Severity, &str, String)> = match p.port {
                23 => Some((
                    Severity::High,
                    "Telnet expuesto",
                    "Telnet envía usuario y contraseña en texto plano. Desactívalo y usa SSH.".to_string(),
                )),
                3389 => Some((
                    Severity::High,
                    "Escritorio remoto (RDP) accesible",
                    "Objetivo frecuente de fuerza bruta. Restríngelo con VPN, activa NLA y usa contraseñas fuertes.".to_string(),
                )),
                5900 => Some((
                    Severity::High,
                    "VNC accesible",
                    "VNC suele tener cifrado débil o contraseñas cortas. Túnel por SSH/VPN o desactívalo.".to_string(),
                )),
                3306 | 5432 | 6379 | 27017 => Some((
                    Severity::High,
                    "Base de datos accesible en la red",
                    format!(
                        "{} acepta conexiones desde la red local. Limítalo a localhost o IPs concretas y exige autenticación.",
                        p.service
                    ),
                )),
                21 => Some((
                    Severity::Medium,
                    "FTP sin cifrar",
                    "FTP transmite credenciales y datos en claro. Sustitúyelo por SFTP o FTPS.".to_string(),
                )),
                554 => Some((
                    Severity::Medium,
                    "Streaming de video (RTSP) abierto",
                    "Típico de cámaras IP. Cambia las credenciales por defecto y aíslalas en una VLAN.".to_string(),
                )),
                1883 => Some((
                    Severity::Medium,
                    "MQTT sin cifrar",
                    "Un broker MQTT abierto permite leer y publicar mensajes de dispositivos IoT. Activa TLS y autenticación.".to_string(),
                )),
                445 => Some((
                    Severity::Low,
                    "SMB abierto",
                    "Comparte archivos. Verifica que SMBv1 esté deshabilitado, sin acceso de invitado y que no sea alcanzable desde Internet.".to_string(),
                )),
                135 | 139 => Some((
                    Severity::Low,
                    "Servicios de Windows expuestos (RPC/NetBIOS)",
                    "Revela información del equipo a la red. Bloquéalos con el firewall si no los necesitas.".to_string(),
                )),
                9100 => Some((
                    Severity::Low,
                    "Puerto de impresión directo",
                    "Cualquiera en la red puede enviar trabajos a la impresora. Restringe el acceso si es posible.".to_string(),
                )),
                22 => Some((
                    Severity::Info,
                    "SSH disponible",
                    "Comprueba que use claves en vez de contraseñas y que esté actualizado.".to_string(),
                )),
                _ => None,
            };

            if let Some((severity, title, mut detail)) = finding {
                if let Some(b) = &p.banner {
                    detail.push_str(&format!(" [banner: {b}]"));
                }
                alerts.push(Alert {
                    severity,
                    ip: d.ip,
                    title: title.to_string(),
                    detail,
                });
            }
        }

        if d.is_gateway && has(80) && !has(443) {
            alerts.push(Alert {
                severity: Severity::Medium,
                ip: d.ip,
                title: "Panel del router sin cifrado (HTTP)".to_string(),
                detail: "La administración viaja en claro por la red. Usa HTTPS si tu router lo permite y cambia las credenciales por defecto.".to_string(),
            });
        }

        if d.ports.len() >= 8 && !d.is_self {
            alerts.push(Alert {
                severity: Severity::Medium,
                ip: d.ip,
                title: "Superficie de ataque amplia".to_string(),
                detail: format!(
                    "{} puertos abiertos. Cierra los servicios que no necesites.",
                    d.ports.len()
                ),
            });
        }
    }

    alerts.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.ip.cmp(&b.ip)));
    alerts
}
