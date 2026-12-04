use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};

const CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
const BANNER_TIMEOUT: Duration = Duration::from_millis(600);

pub const PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (25, "SMTP"),
    (53, "DNS"),
    (80, "HTTP"),
    (110, "POP3"),
    (135, "MS-RPC"),
    (139, "NetBIOS"),
    (143, "IMAP"),
    (443, "HTTPS"),
    (445, "SMB"),
    (554, "RTSP"),
    (1883, "MQTT"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (5900, "VNC"),
    (6379, "Redis"),
    (8000, "HTTP-alt"),
    (8080, "HTTP-alt"),
    (8443, "HTTPS-alt"),
    (9100, "Impresora"),
    (27017, "MongoDB"),
];

#[derive(Debug, Clone)]
pub struct OpenPort {
    pub port: u16,
    pub service: &'static str,
    pub banner: Option<String>,
}

pub async fn scan_host(ip: Ipv4Addr, semaphore: Arc<Semaphore>) -> Vec<OpenPort> {
    let mut set = JoinSet::new();

    for &(port, service) in PORTS {
        let semaphore = semaphore.clone();
        set.spawn(async move {
            let _permit = semaphore.acquire().await.ok()?;
            probe_port(ip, port, service).await
        });
    }

    let mut open = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(p)) = res {
            open.push(p);
        }
    }
    open.sort_by_key(|p| p.port);
    open
}

async fn probe_port(ip: Ipv4Addr, port: u16, service: &'static str) -> Option<OpenPort> {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let mut stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let banner = grab_banner(&mut stream, port).await;

    Some(OpenPort {
        port,
        service,
        banner,
    })
}

async fn grab_banner(stream: &mut TcpStream, port: u16) -> Option<String> {
    let is_http = matches!(port, 80 | 8000 | 8080);

    if is_http {
        stream
            .write_all(b"HEAD / HTTP/1.0\r\nHost: netcrab\r\nUser-Agent: netcrab\r\n\r\n")
            .await
            .ok()?;
    } else if !matches!(port, 21 | 22 | 23 | 25 | 110 | 143 | 5900) {
        // Servicios cifrados o binarios: no hay banner legible
        return None;
    }

    let mut buf = [0u8; 256];
    let n = timeout(BANNER_TIMEOUT, stream.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    if n == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[..n]);

    let raw = if is_http {
        text.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("server")
                .then(|| v.trim().to_string())
        })?
    } else {
        text.lines().next()?.to_string()
    };

    // Telnet envía bytes de negociación no imprimibles: los filtramos
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(60)
        .collect();
    let clean = clean.trim().to_string();
    (!clean.is_empty()).then_some(clean)
}
