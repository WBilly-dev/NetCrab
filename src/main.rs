mod app;
mod ui;

use clap::{Parser, Subcommand};
use color_eyre::Result;

#[derive(Parser)]
#[command(name = "netcrab", version, about = "Analizador de red para la terminal")]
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
            println!("El escaneo aún no está implementado");
            Ok(())
        }
    }
}