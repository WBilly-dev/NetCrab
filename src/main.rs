mod app;
mod enrich;
mod events;
mod exports;
mod fingerprint;
mod network;
mod os;
mod os_fingerprint;
mod ports;
mod scanner;
mod score;
mod security;
mod ui;

use clap::{Parser, Subcommand, ValueEnum};
use color_eyre::Result;
use std::env;
use std::path::{Path, PathBuf};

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
    /// Escanea la red y muestra el resultado
    Scan {
        /// Formato de salida
        #[arg(long, value_enum, default_value = "text")]
        format: ScanFormat,
        /// Archivo de salida (por defecto: stdout)
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// Exporta la topología de la red a un archivo
    Export {
        /// Formato de salida
        #[arg(long, value_enum, default_value = "dot")]
        format: ExportFormat,
        /// Archivo de salida
        #[arg(long, short, default_value = "netcrab-topology.dot")]
        out: PathBuf,
    },
}

#[derive(ValueEnum, Clone, Copy)]
enum ScanFormat {
    Text,
    Json,
    Csv,
}

#[derive(ValueEnum, Clone, Copy)]
enum ExportFormat {
    Dot,
    Json,
    Csv,
}

fn main() -> Result<()> {
    maybe_reexec_with_sudo()?;
    color_eyre::install()?;

    let cli = Cli::parse();

    match cli.command.unwrap_or(Command::Tui) {
        Command::Tui => app::run(),

        Command::Scan { format, out } => {
            let info = network::detect()?;
            let devices = scanner::scan_to_vec(&info)?;

            match format {
                ScanFormat::Text => run_scan_text(&info, &devices, out.as_deref()),
                ScanFormat::Json => {
                    let content = exports::to_json(&devices, &info);
                    write_or_print(out.as_deref(), &content)
                }
                ScanFormat::Csv => {
                    let content = exports::to_csv(&devices);
                    write_or_print(out.as_deref(), &content)
                }
            }
        }

        Command::Export { format, out } => {
            let info = network::detect()?;
            let devices = scanner::scan_to_vec(&info)?;

            let content = match format {
                ExportFormat::Dot => exports::to_dot(&devices, &info),
                ExportFormat::Json => exports::to_json(&devices, &info),
                ExportFormat::Csv => exports::to_csv(&devices),
            };

            std::fs::write(&out, &content)?;
            eprintln!("✓ Exportado: {}", out.display());
            Ok(())
        }
    }
}

/// Salida `scan --format=text` (la de siempre, tabla completa).
/// Si se pasa `--out`, se escribe al archivo en lugar de a stdout.
fn run_scan_text(
    info: &network::NetworkInfo,
    devices: &[scanner::Device],
    out: Option<&Path>,
) -> Result<()> {
    use std::fmt::Write as _;
    let mut s = String::new();

    writeln!(s, "Interfaz : {}", info.interface).unwrap();
    writeln!(s, "IP       : {}/{}", info.ip, info.prefix_len).unwrap();
    writeln!(s, "Máscara  : {}", info.netmask).unwrap();
    writeln!(s, "Red      : {}/{}", info.network, info.prefix_len).unwrap();
    match info.gateway {
        Some(gw) => writeln!(s, "Gateway  : {gw}").unwrap(),
        None => writeln!(s, "Gateway  : no detectado").unwrap(),
    }
    writeln!(s, "Hosts    : {}", info.host_count).unwrap();

    writeln!(
        s,
        "\n{:<16} {:<20} {:<18} {:<26} {:>8}  {}",
        "IP", "Nombre", "MAC", "Fabricante", "Latencia", "Nota"
    )
    .unwrap();
    for d in devices {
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
        writeln!(
            s,
            "{:<16} {:<20} {:<18} {:<26} {:>8}  {}",
            d.ip,
            d.hostname.as_deref().unwrap_or("—"),
            d.mac.as_deref().unwrap_or("—"),
            d.vendor.as_deref().unwrap_or("—"),
            rtt,
            note
        )
        .unwrap();
    }
    writeln!(s, "\n{} dispositivos encontrados", devices.len()).unwrap();

    writeln!(s, "\nPuertos abiertos:").unwrap();
    for d in devices.iter().filter(|d| !d.ports.is_empty()) {
        let list: Vec<String> = d
            .ports
            .iter()
            .map(|p| format!("{}/{}", p.port, p.service))
            .collect();
        writeln!(s, "  {:<16} {}", d.ip, list.join(", ")).unwrap();
    }

    let alerts = security::analyze(devices);
    writeln!(s, "\nAlertas ({}):", alerts.len()).unwrap();
    for a in &alerts {
        writeln!(
            s,
            "  [{:<5}] {:<15} {} — {}",
            a.severity.label(),
            a.ip,
            a.title,
            a.detail
        )
        .unwrap();
    }

    write_or_print(out, &s)
}

fn write_or_print(path: Option<&Path>, content: &str) -> Result<()> {
    match path {
        Some(p) => {
            std::fs::write(p, content)?;
            eprintln!("✓ Escrito: {}", p.display());
        }
        None => print!("{content}"),
    }
    Ok(())
}

/// Re-ejecuta el binario con sudo si no somos root.
/// Salta para --help / --version para no pedir contraseña sin motivo.
// ────────────────────────────────────────────────────────────────────────
// Re-ejecución con privilegios elevados
// ────────────────────────────────────────────────────────────────────────

/// En Unix: si no somos root, re-lanzamos con `sudo`.
#[cfg(unix)]
fn maybe_reexec_with_sudo() -> Result<()> {
    let args: Vec<String> = env::args().collect();

    // No pedir sudo para --help / --version
    if args
        .iter()
        .skip(1)
        .any(|a| matches!(a.as_str(), "-h" | "--help" | "-V" | "--version"))
    {
        return Ok(());
    }

    if unsafe { libc::geteuid() } == 0 {
        return Ok(());
    }

    let self_path = env::current_exe()?;
    let status = std::process::Command::new("sudo")
        .arg(self_path)
        .args(&args[1..])
        .status()?;
    std::process::exit(status.code().unwrap_or(1));
}

/// En Windows: si no somos administrador, re-lanzamos pidiendo elevación UAC.
#[cfg(windows)]
fn maybe_reexec_with_sudo() -> Result<()> {
    let args: Vec<String> = env::args().collect();

    // No pedir elevación para --help / --version
    if args
        .iter()
        .skip(1)
        .any(|a| matches!(a.as_str(), "-h" | "--help" | "-V" | "--version"))
    {
        return Ok(());
    }

    if is_elevated::is_elevated() {
        return Ok(());
    }

    let self_path = env::current_exe()?;
    let status = runas::Command::new(self_path)
        .args(&args[1..])
        .status()?;
    std::process::exit(status.code().unwrap_or(1));
}

/// En cualquier otro SO, no hacemos nada.
#[cfg(not(any(unix, windows)))]
fn maybe_reexec_with_sudo() -> Result<()> {
    Ok(())
}