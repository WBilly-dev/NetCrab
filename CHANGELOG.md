## [0.3.0] - 2026-12-10

### Added
- Multi-subnet scanning via `config.toml` (`[[ranges]]` and `[[subnets]]`)
- `netcrab config` subcommand (create, edit, show, path, reset)
- Bandwidth tab with per-interface rates and 60s sparklines (`sysinfo`)
- Vendor info enrichment: country, address, block size (`mac_oui` full DB)
- Windows support: `arp -a` fallback, UAC auto-elevation (no Npcap required)
- Auto-elevation via `sudo` (Unix) or `runas` (Windows)

### Changed
- `Device.vendor` is now `Option<VendorInfo>` instead of `Option<String>`
- `config.toml` schema (subnets/ranges at top level)

### Removed
- Topology tab (was placeholder)
- PNG export via Graphviz (may return in a future release)
- `capture_passive` / `flowscope` integration (parked)