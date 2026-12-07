mod app;
mod enrich;
mod events;
mod fingerprint;
mod network;
mod os;
mod os_fingerprint;
mod ports;
mod scanner;
mod score;
mod security;
mod ui;

use clap::{Parser, Subcommand};
use color_eyre::Result;
use std::env;

#[derive(Parser)]
#[command(
    name = "netcrab",
    version,
    about = "Analizador de red para la terminal"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Abre la interfaz interactiva (por defecto)
    Tui,
    /// Escanea la red y muestra el resultado en texto plano
    Scan,
}

fn main() -> Result<()> {
           if unsafe { libc::geteuid() } != 0 {
        let self_path = env::current_exe().expect("No se pudo obtener la ruta del ejecutable");
        let status = std::process::Command::new("sudo")
            .arg(self_path)
            .args(env::args().skip(1))
            .status()
            .expect("Fallo al ejecutar sudo");

        std::process::exit(status.code().unwrap_or(1));
    }
    color_eyre::install()?;
    let cli = Cli::parse();

    match cli.command.unwrap_or(Command::Tui) {
        Command::Tui => app::run(),
        Command::Scan => {
            let info = network::detect()?;
            println!("Interfaz : {}", info.interface);
            println!("IP       : {}/{}", info.ip, info.prefix_len);
            println!("Máscara  : {}", info.netmask);
            println!("Red      : {}/{}", info.network, info.prefix_len);
            match info.gateway {
                Some(gw) => println!("Gateway  : {gw}"),
                None => println!("Gateway  : no detectado"),
            }
            println!("Hosts    : {}", info.host_count);
            println!("\nEscaneando…");

            let devices = scanner::scan_to_vec(&info)?;

            println!(
                "\n{:<16} {:<20} {:<18} {:<26} {:>8}  {}",
                "IP", "Nombre", "MAC", "Fabricante", "Latencia", "Nota"
            );
            for d in &devices {
                let rtt = d
                    .rtt
                    .map_or("—".to_string(), |r| format!("{} ms", r.as_millis()));
                let note = if d.is_gateway {
                    "Gateway"
                } else if d.is_self {
                    "Este equipo"
                } else {
                    ""
                };
                println!(
                    "{:<16} {:<20} {:<18} {:<26} {:>8}  {}",
                    d.ip,
                    d.hostname.as_deref().unwrap_or("—"),
                    d.mac.as_deref().unwrap_or("—"),
                    d.vendor.as_deref().unwrap_or("—"),
                    rtt,
                    note
                );
            }
            println!("\n{} dispositivos encontrados", devices.len());

            println!("\nPuertos abiertos:");
            for d in devices.iter().filter(|d| !d.ports.is_empty()) {
                let list: Vec<String> = d
                    .ports
                    .iter()
                    .map(|p| format!("{}/{}", p.port, p.service))
                    .collect();
                println!("  {:<16} {}", d.ip, list.join(", "));
            }

            let alerts = security::analyze(&devices);
            println!("\nAlertas ({}):", alerts.len());
            for a in &alerts {
                println!(
                    "  [{:<5}] {:<15} {} — {}",
                    a.severity.label(),
                    a.ip,
                    a.title,
                    a.detail
                );
            }
            Ok(())
        }
    }
}
