**Rapid installation HomeBrew:**
`brew install wbilly-dev/netcrab/netcrab`

# 🦀 NetCrab

> **The crab that audits your network from the terminal.**

NetCrab is a **Rust-powered** local network analyzer and security auditor. It discovers every device on your LAN, identifies what they are, which OS they run, which ports they expose and what security risks they present — all from a fast terminal UI, no cloud dependencies.

> **Crafted by [Billy.Studio](https://github.com/WBilly-dev)**

## Highlights

- 🔍 **Parallel TCP + active ARP scanning** (works even on macOS 27 where ARP tables are hidden)
- 🏷️ **Vendor lookup** via full IEEE OUI database
- 🖥️ **Device & OS fingerprinting** (Router, NAS, Printer, Camera, Mac, Windows, Linux, Mobile, IoT…)
- 🔎 **Port scan with banner grabbing** (24 common ports)
- 🛡️ **Security audit** with severity-based alerts and a global score (0–100)
- 🎨 **TUI** with Devices, Alerts, Bandwidth and Topology tabs
- 📤 **Export to Graphviz (PNG), JSON, CSV or plain text**
- ⌨️ **Keyboard-first**: `r` rescan · `e` export JSON · `i` export PNG · `1-4` tabs

## Quick start

```bash
git clone https://github.com/billy-studio/netcrab.git
cd netcrab
cargo build --release
sudo ./target/release/netcrab
```

# 🦀 NetCrab

> **El cangrejo que audita tu red desde la terminal.**

NetCrab es una herramienta de análisis y auditoría de redes locales escrita en **Rust**. Descubre todos los dispositivos conectados a tu red, identifica qué son, qué sistema operativo corren, qué puertos exponen y qué riesgos de seguridad presentan — todo desde una interfaz de terminal (TUI) fluida y sin depender de servicios en la nube.

> **Desarrollado por [Billy.Studio](https://github.com/WBilly-dev)**

---

## Características

### Descubrimiento de red

- **Escaneo TCP paralelo** sobre toda la subred (hasta 256 conexiones concurrentes)
- **Escaneo ARP activo** con `r-lanlib` para obtener las MACs reales de cada dispositivo, incluso en macOS moderno donde la tabla ARP está bloqueada por privacidad
- Detección automática de la interfaz, IP, máscara, gateway y red CIDR

### Identificación de dispositivos

- **Fabricante** a partir de la OUI de la MAC (base completa de la IEEE vía `mac_oui`)
- **Tipo de dispositivo** por fingerprinting (Router, NAS, Impresora, Cámara, Mac, Windows, Linux, Móvil, IoT…)
- **Sistema operativo** inferido por hostname, puertos y fabricante
- **Hostname** por DNS inverso con fallback a mDNS/DirectoryService

### Análisis de puertos

- Escaneo de **24 puertos comunes** (SSH, RDP, VNC, SMB, bases de datos, impresoras, MQTT, RTSP…)
- **Banner grabbing** para HTTP, SSH, FTP, SMTP, IMAP, POP3 y Telnet

### Auditoría de seguridad

- **Alertas categorizadas** por severidad (Alta · Media · Baja · Info)
- **Detección de configuraciones inseguras**: Telnet expuesto, RDP abierto, bases de datos accesibles, SMB sin cifrar, paneles de router sobre HTTP, superficie de ataque amplia…
- **Puntuación global de seguridad** de la red (0–100) con rating cualitativo

### Interfaz TUI

- Cuatro pestañas: **Dispositivos**, **Alertas**, **Ancho de banda** (próximamente), **Topología**
- Panel de detalles por dispositivo con IP, MAC, fabricante, hostname, latencia, SO y puertos abiertos
- Colores semánticos: gateway en azul, equipo propio en verde, severidad de alertas por color
- Progreso de escaneo en vivo con spinner y barra de progreso

### Exportación

- **Graphviz DOT** → genera una imagen `.png` de la topología ejecutando `dot -Tpng` por debajo
- **JSON** → estructura completa de red + dispositivos, lista para integrar con otras herramientas
- **CSV** → tabla plana para análisis en hojas de cálculo
- **Texto** → reporte completo con alertas y puertos, ideal para logs o pipelines

---

## Instalación

### Requisitos

- **Rust** ≥ 1.88 (edition 2024)
- **macOS** o **Linux** (Windows en progreso)
- **Permisos de root** (`sudo`) para el escaneo ARP activo
- Opcional: **Graphviz** para generar imágenes de topología

```bash
# Clonar el repositorio
git clone https://github.com/billy-studio/netcrab.git
cd netcrab

# Compilar en modo release
cargo build --release

# (opcional) Instalar Graphviz para exportar a PNG
brew install graphviz      # macOS
sudo apt install graphviz  # Debian/Ubuntu
```
