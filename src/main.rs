mod app;
mod network;
mod scanner;
mod ui;

use clap::{Parser, Subcommand};
use color_eyre::Result;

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
            println!("Hosts    : {}", info.host_count);
            println!("\nEscaneando…");

            let rt = tokio::runtime::Runtime::new()?;
            let devices = rt.block_on(scanner::scan(&info));

            println!("\n{:<16} {:<18} {:>8}  {}", "IP", "MAC", "Latencia", "Nota");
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
                    "{:<16} {:<18} {:>8}  {}",
                    d.ip,
                    d.mac.as_deref().unwrap_or("—"),
                    rtt,
                    note
                );
            }
            println!("\n{} dispositivos encontrados", devices.len());
            Ok(())
        }
    }
}
