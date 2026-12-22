<div align="center">

# 🦀 NetCrab

> **The crab that audits your network from the terminal.**

NetCrab is a **Rust-powered** local network analyzer and security auditor.
It discovers every device on your LAN, identifies what they are, which OS
they run, which ports they expose and what security risks they present —
all from a fast terminal UI, no cloud dependencies.

[![Crates.io](https://img.shields.io/crates/v/netcrab-tui.svg)](https://crates.io/crates/netcrab-tui)
[![Release](https://img.shields.io/github/v/release/WBilly-dev/NetCrab)](https://github.com/WBilly-dev/NetCrab/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**Crafted by [Billy.Studio](https://github.com/WBilly-dev)**

</div>

---

<div align="center">

![NetCrab TUI demo](assets/netcrab-demo.gif)

</div>

## 🚀 Rapid installation

**Homebrew (macOS / Linux):**
```bash
brew install wbilly-dev/netcrab/netcrab-tui
```

**Windows (PowerShell):**
```bash
irm https://github.com/WBilly-dev/NetCrab/releases/latest/download/netcrab-tui-installer.ps1 | iex
```
**Cargo (any platform):**
```bash
cargo install netcrab-tui
```

Manual: grab the .msi (Windows) or .tar.gz (macOS/Linux) from the
latest release.

## Quick start

```bash
# 1. Create the optional config file (only if you want to scan multiple VLANs)
netcrab config --edit

# 2. Launch the interactive TUI (default when no subcommand)
sudo netcrab

# Or run a one-shot scan
sudo netcrab scan
```

Note: NetCrab needs elevated privileges for the active ARP scan
(root on macOS/Linux, UAC on Windows). The binary re-executes itself
automatically via sudo/runas when you run it as a normal user.

## Command-line reference
netcrab / netcrab tui

Opens the interactive terminal UI. This is the default subcommand when none
is given.

```bash
sudo netcrab
```

Key	Action
q / Esc	Quit
r	Re-scan the network
e	Export current scan to netcrab-scan.json
1	Devices tab
2	Alerts tab
3	Bandwidth tab
← / → / Tab	Cycle tabs
↑ / ↓ / j / k	Move selection

netcrab scan

One-shot scan, prints to stdout and exits. Useful for scripts and CI.

```bash
sudo netcrab scan                              # human-readable text
sudo netcrab scan --format json                # JSON to stdout
sudo netcrab scan --format json --out scan.json
sudo netcrab scan --format csv  --out scan.csv
sudo netcrab scan --out report.txt
```


Flag	Values	Default	Description
--format	text, json, csv	text	Output format
--out, -o	<path>	stdout	Write output to a file

netcrab export

Same data as scan, but always writes to a file and adds the topology
output format (Graphviz DOT).

```bash
sudo netcrab export                              # → netcrab-topology.dot
sudo netcrab export --format dot --out net.dot
sudo netcrab export --format json --out net.json
sudo netcrab export --format csv  --out net.csv
```

Flag	Values	Default	Description
--format	dot, json, csv	dot	Output format
--out, -o	<path>	netcrab-topology.dot	Output file

The .dot file can be rendered with Graphviz:

```bash
dot -Tpng netcrab-topology.dot -o netcrab-topology.png
```

netcrab config

Manage the configuration file (subnets, VLAN ranges, profiles).

```bash
netcrab config                # create config.toml with a commented template
netcrab config --edit         # create (if missing) and open in your editor
netcrab config --path         # print the config file path
netcrab config --show         # print the current config
netcrab config --reset        # overwrite with the original template
```

The config file lives at:

Windows: %APPDATA%\netcrab\config.toml
macOS/Linux: ~/.config/netcrab/config.toml

## Configuration (multi-VLAN scanning)
By default, NetCrab only scans the subnet you are currently connected to
(auto-detected). To scan additional VLANs or IP ranges, create the config:

```bash
netcrab config --edit
```

And add one or more ranges:

```bash
# Escanea 192.168.2.x a 192.168.7.x (6 subredes en una sola línea)
[[ranges]]
name = "Departamentos"
from = "192.168.2.0"
to = "192.168.7.255"

# Servidores en una subred suelta con gateway explícito
[[subnets]]
name = "Servers"
cidr = "192.168.10.0/24"
gateway = "192.168.10.1"
```

How ranges work: a from/to range is automatically expanded to the
minimum set of CIDRs that covers it. For example,
192.168.2.0 → 192.168.7.255 becomes
192.168.2.0/23 + 192.168.4.0/22 (2 CIDRs, 1536 hosts) instead of 6
separate /24 entries.

Safety limit: at most 4096 hosts are scanned in total, even if your
config asks for more. This prevents accidental /8 scans.

Note on ARP: the active ARP scan (MAC discovery) only works on the
primary subnet — the one you are connected to. Remote VLANs will show
IPs, ports and hostnames, but no MAC addresses (ARP does not cross routers
by design).

## Features

Network discovery
Parallel TCP scanning with up to 256 concurrent connections

Active ARP scan via r-lanlib (macOS) or arp -a (Windows) for
real MAC addresses — works even on macOS 27 where the ARP table is
hidden by privacy restrictions

Auto-detection of interface, IP, netmask, gateway and CIDR

Multi-subnet scanning: combine the auto-detected subnet with
arbitrary ranges from config.toml

Device identification
Vendor from MAC OUI (full IEEE database via mac_oui)

Device type via fingerprinting (Router, NAS, Printer, Camera,
Mac, Windows, Linux, Mobile, IoT…)

Operating system inferred from hostname, ports and vendor

Hostname via reverse DNS with fallback to mDNS/DirectoryService

Port analysis
24 common ports scanned (SSH, RDP, VNC, SMB, databases, printers,
MQTT, RTSP…)

Banner grabbing for HTTP, SSH, FTP, SMTP, IMAP, POP3 and Telnet

Security audit
Severity-based alerts (High · Medium · Low · Info)

Detection of insecure configurations: exposed Telnet, open RDP,
reachable databases, unencrypted SMB, router panels over HTTP,
broad attack surface…

Global security score (0–100) with qualitative rating

Terminal UI
Three tabs: Devices, Alerts, Bandwidth

Per-device detail panel: IP, MAC, vendor, hostname, latency, OS,
open ports

Semantic colors: gateway in blue, self in green, alerts colored by
severity

Live scan progress with spinner and progress bar

Bandwidth monitoring per interface, refreshed every second,
with 60-second sparklines

Export
Graphviz DOT → render to PNG with dot -Tpng

JSON → full network structure, ready for integration

CSV → flat table for spreadsheets

Text → complete report with alerts and ports, ideal for logs

## Platform notes

Platform	Privileges	Notes
macOS	sudo (auto-elevated)	Active ARP requires root
Linux	sudo (auto-elevated)	Active ARP requires CAP_NET_RAW
Windows	UAC (auto-elevated)	Uses arp -a + TCP probes; no Npcap required

When you run netcrab as a normal user, the binary re-executes itself
with elevated privileges. You will see a sudo password prompt (macOS/Linux)
or a UAC dialog (Windows).


## Build from source
```bash
git clone https://github.com/WBilly-dev/NetCrab.git
cd NetCrab
cargo build --release
sudo ./target/release/netcrab
```

## Requirements

Rust ≥ 1.88 (edition 2024)
Optional: Graphviz for PNG topology export (brew install graphviz)

## License
MIT. See LICENSE.