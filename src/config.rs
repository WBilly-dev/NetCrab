use std::net::Ipv4Addr;
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub subnets: Vec<SubnetConfig>,
    #[serde(default)]
    pub ranges: Vec<RangeConfig>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct SubnetConfig {
    pub name: String,
    pub cidr: String,
    #[serde(default)]
    pub gateway: Option<Ipv4Addr>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

#[derive(Debug, Deserialize, Clone)]
pub struct RangeConfig {
    pub name: String,
    pub from: Ipv4Addr,
    pub to: Ipv4Addr,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

impl SubnetConfig {
    pub fn parse_cidr(&self) -> Option<(Ipv4Addr, u8)> {
        let (ip_s, prefix_s) = self.cidr.split_once('/')?;
        let ip: Ipv4Addr = ip_s.parse().ok()?;
        let prefix: u8 = prefix_s.parse().ok()?;
        if prefix > 32 {
            return None;
        }
        Some((ip, prefix))
    }
}

pub fn config_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .map(|p| PathBuf::from(p).join("netcrab").join("config.toml"))
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
        base.map(|p| p.join("netcrab").join("config.toml"))
    }
}

pub fn load() -> Config {
    let Some(path) = config_path() else {
        return Config::default();
    };
    if !path.exists() {
        return Config::default();
    }
    match std::fs::read_to_string(&path) {
        Ok(text) => match toml::from_str(&text) {
            Ok(cfg) => cfg,
            Err(e) => {
                eprintln!("[config] error parseando {}: {e}", path.display());
                Config::default()
            }
        },
        Err(e) => {
            eprintln!("[config] error leyendo {}: {e}", path.display());
            Config::default()
        }
    }
}

/// Descompone un rango [from, to] en el mínimo conjunto de CIDRs que lo cubre.
/// Ejemplo: 192.168.2.0 → 192.168.7.255 = [(192.168.2.0, 23), (192.168.4.0, 22)]
pub fn range_to_cidrs(from: Ipv4Addr, to: Ipv4Addr) -> Vec<(Ipv4Addr, u8)> {
    let start = u32::from(from);
    let end = u32::from(to);
    if start > end {
        return vec![];
    }

    let mut result = Vec::new();
    let mut current = start;

    while current <= end {
        let max_by_alignment = if current == 0 {
            32
        } else {
            current.trailing_zeros()
        };

        let remaining = (end - current) as u64 + 1;
        let max_by_size = 63 - remaining.leading_zeros();

        let free_bits = max_by_alignment.min(max_by_size).min(32);
        let prefix = 32 - free_bits;

        result.push((Ipv4Addr::from(current), prefix as u8));

        let size = 1u64 << free_bits;
        let next = current as u64 + size;
        if next > end as u64 {
            break;
        }
        current = next as u32;
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_2_to_7() {
        let from: Ipv4Addr = "192.168.2.0".parse().unwrap();
        let to: Ipv4Addr = "192.168.7.255".parse().unwrap();
        let cidrs = range_to_cidrs(from, to);
        assert_eq!(cidrs.len(), 2);
        assert_eq!(cidrs[0], ("192.168.2.0".parse().unwrap(), 23));
        assert_eq!(cidrs[1], ("192.168.4.0".parse().unwrap(), 22));
    }

    #[test]
    fn range_single_slash24() {
        let from: Ipv4Addr = "192.168.6.0".parse().unwrap();
        let to: Ipv4Addr = "192.168.6.255".parse().unwrap();
        let cidrs = range_to_cidrs(from, to);
        assert_eq!(cidrs.len(), 1);
        assert_eq!(cidrs[0], ("192.168.6.0".parse().unwrap(), 24));
    }

    #[test]
    fn range_single_ip() {
        let from: Ipv4Addr = "192.168.6.5".parse().unwrap();
        let to: Ipv4Addr = "192.168.6.5".parse().unwrap();
        let cidrs = range_to_cidrs(from, to);
        assert_eq!(cidrs.len(), 1);
        assert_eq!(cidrs[0], ("192.168.6.5".parse().unwrap(), 32));
    }

    #[test]
    fn range_invalid() {
        let from: Ipv4Addr = "192.168.7.0".parse().unwrap();
        let to: Ipv4Addr = "192.168.2.0".parse().unwrap();
        assert!(range_to_cidrs(from, to).is_empty());
    }
}


/// Plantilla comentada del config, con ejemplos listos para descomentar.
pub const TEMPLATE: &str = r#"# NetCrab — configuración de subredes
#
# Este archivo define qué rangos de IP escanear además de la subred
# auto-detectada (donde está conectado tu equipo).
#
# Formatos soportados:
#   [[subnets]]  → una subred explícita con CIDR y gateway opcional
#   [[ranges]]   → un rango "from → to" que se expande automáticamente
#                  al mínimo conjunto de CIDRs que lo cubre
#
# Después de editar, guarda y ejecuta: netcrab scan

# ── Ejemplo 1: rango amplio (VLANs 2.x a 7.x) ─────────────────────────
# Descomenta y ajusta a tu red. Una sola línea cubre 6 subredes.
#
# [[ranges]]
# name = "Departamentos"
# from = "192.168.2.0"
# to = "192.168.7.255"

# ── Ejemplo 2: subred suelta con gateway explícito ─────────────────────
# El gateway se marca como `is_gateway` en la UI y se resalta en azul.
#
# [[subnets]]
# name = "VLAN-Servers"
# cidr = "192.168.10.0/24"
# gateway = "192.168.10.1"

# ── Ejemplo 3: subred sin gateway (se detecta por puertos típicos) ─────
#
# [[subnets]]
# name = "VLAN-Guest"
# cidr = "192.168.30.0/24"
"#;

/// Crea la carpeta padre y el archivo con la plantilla si no existe.
/// Devuelve `Ok(true)` si lo creó, `Ok(false)` si ya existía.
pub fn ensure_config_file() -> std::io::Result<(PathBuf, bool)> {
    let path = config_path().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no se pudo determinar la ruta de configuración \
             (¿HOME/APPDATA no definidos?)",
        )
    })?;

    if path.exists() {
        return Ok((path, false));
    }

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, TEMPLATE)?;
    Ok((path, true))
}

/// Sobrescribe el archivo con la plantilla original.
pub fn reset_config_file() -> std::io::Result<PathBuf> {
    let path = config_path().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "sin ruta de config")
    })?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, TEMPLATE)?;
    Ok(path)
}

/// Abre el archivo en el editor por defecto del sistema.
/// Bloquea hasta que el editor se cierra.
pub fn open_in_editor(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(windows)]
    let cmd = "notepad";
    #[cfg(target_os = "macos")]
    let cmd = "open";
    #[cfg(all(unix, not(target_os = "macos")))]
    let cmd = std::env::var("EDITOR").unwrap_or_else(|_| "xdg-open".to_string());

    let status = std::process::Command::new(&cmd).arg(path).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "{cmd} terminó con código {:?}",
            status.code()
        )))
    }
}