mod app;
mod bandwidth;
mod config;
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
// mod discovery;

use clap::{Parser, Subcommand, ValueEnum};
use color_eyre::Result;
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
        #[arg(long, value_enum, default_value = "text")]
        format: ScanFormat,
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// Exporta la topología de la red a un archivo
    Export {
        #[arg(long, value_enum, default_value = "dot")]
        format: ExportFormat,
        #[arg(long, short, default_value = "netcrab-topology.dot")]
        out: PathBuf,
    },
    Config {
        /// Abre el archivo en el editor por defecto tras crearlo
        #[arg(long)]
        edit: bool,
        /// Solo imprime la ruta del archivo, sin crearlo ni abrirlo
        #[arg(long)]
        path: bool,
        /// Imprime el contenido actual del archivo
        #[arg(long)]
        show: bool,
        /// Sobrescribe el archivo con la plantilla original
        #[arg(long)]
        reset: bool,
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
    // En Unix (macOS/Linux) elevamos porque r-lanlib necesita paquetes crudos.
    // En Windows no: `arp -a` funciona sin admin.
    #[cfg(unix)]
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
            fix_ownership_if_sudo(&out);
            eprintln!("✓ Exportado: {}", out.display());
            Ok(())
        }
        Command::Config {
            edit,
            path,
            show,
            reset,
        } => {
            if path {
                match config::config_path() {
                    Some(p) => println!("{}", p.display()),
                    None => {
                        eprintln!("✗ No se pudo determinar la ruta de config (HOME/APPDATA)");
                        std::process::exit(1);
                    }
                }
                return Ok(());
            }

            if show {
                let Some(p) = config::config_path() else {
                    eprintln!("✗ Sin ruta de config");
                    return Ok(());
                };
                if !p.exists() {
                    eprintln!("✗ No existe todavía. Ejecuta `netcrab config` para crearlo.");
                    return Ok(());
                }
                match std::fs::read_to_string(&p) {
                    Ok(s) => print!("{s}"),
                    Err(e) => eprintln!("✗ Error leyendo {}: {e}", p.display()),
                }
                return Ok(());
            }

            let result = if reset {
                config::reset_config_file().map(|p| (p, true))
            } else {
                config::ensure_config_file()
            };

            match result {
                Ok((p, created)) => {
                    if created {
                        println!("✓ Configuración creada: {}", p.display());
                    } else {
                        println!("• Configuración ya existe: {}", p.display());
                    }

                    if edit {
                        if let Err(e) = config::open_in_editor(&p) {
                            eprintln!("✗ No se pudo abrir el editor: {e}");
                            eprintln!("  Edita manualmente: {}", p.display());
                        } else {
                            println!(
                                "✓ Archivo cerrado. Ejecuta `netcrab scan` para usar los cambios."
                            );
                        }
                    } else if !created {
                        println!("  Para editarlo: netcrab config --edit");
                    } else {
                        println!("  Para editarlo: netcrab config --edit");
                    }
                }
                Err(e) => {
                    eprintln!("✗ Error creando config: {e}");
                    std::process::exit(1);
                }
            }
            Ok(())
        }
    }
}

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
            d.vendor_name().unwrap_or("—"),
            rtt,
            note
        )
        .unwrap();
        writeln!(
            s,
            "{:<16} {:<20} {:<18} {:<20} {:<6} {:>8}  {}",
            "IP", "Nombre", "MAC", "Fabricante", "País", "Latencia", "Nota"
        )
        .unwrap();
        // ...
        writeln!(
            s,
            "{:<16} {:<20} {:<18} {:<20} {:<6} {:>8}  {}",
            d.ip,
            d.hostname.as_deref().unwrap_or("—"),
            d.mac.as_deref().unwrap_or("—"),
            d.vendor_name().unwrap_or("—"),
            d.vendor_country().unwrap_or("—"),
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
            fix_ownership_if_sudo(p);
            eprintln!("✓ Escrito: {}", p.display());
        }
        None => print!("{content}"),
    }
    Ok(())
}

// ────────────────────────────────────────────────────────────────────────
// Re-ejecución con privilegios elevados (solo Unix)
// ────────────────────────────────────────────────────────────────────────

#[cfg(unix)]
fn maybe_reexec_with_sudo() -> Result<()> {
    use std::env;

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

// ────────────────────────────────────────────────────────────────────────
// Corregir ownership de archivos creados como root
// ────────────────────────────────────────────────────────────────────────

/// Si el proceso corre como root por `sudo`, los archivos creados quedan
/// con owner=root. Esto los devuelve al usuario original (`SUDO_USER`).
#[cfg(unix)]
fn fix_ownership_if_sudo(path: &Path) {
    use std::env;
    use std::ffi::CString;

    let Some(sudo_user) = env::var_os("SUDO_USER") else {
        return;
    };
    let user = sudo_user.to_string_lossy().to_string();

    // Obtener uid/gid del usuario original vía `id -u` / `id -g`
    let uid = std::process::Command::new("id")
        .args(["-u", &user])
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u32>()
                .ok()
        });
    let gid = std::process::Command::new("id")
        .args(["-g", &user])
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u32>()
                .ok()
        });

    let (Some(uid), Some(gid)) = (uid, gid) else {
        return;
    };

    let Ok(path_c) = CString::new(path.as_os_str().as_encoded_bytes()) else {
        return;
    };
    unsafe {
        let _ = libc::chown(path_c.as_ptr(), uid, gid);
    }
}

#[cfg(not(unix))]
fn fix_ownership_if_sudo(_path: &Path) {}
