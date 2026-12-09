use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant, SystemTime},
};

use flowscope::{
    DatagramParser,
    FlowSide,
    MacAddr, // ← aquí, en la raíz
    Timestamp,
    arp,
    asset::{Asset, Inventory},
    mdns::MdnsParser,
    netbios_ns::NbnsParser,
    ssdp::SsdpParser,
};

// --- Abstracción de la fuente de captura ---

#[cfg(target_os = "windows")]
mod capture_win {
    use super::*;
    use winptap::{CaptureConfig, CaptureDevice, InterfaceIdentity, LinkType, PacketReceiver};

    pub struct PacketSource {
        receiver: PacketReceiver,
        stop_flag: bool,
    }

    impl PacketSource {
        pub fn open(iface_name: &str) -> Option<Self> {
            // 1. Una sola llamada, guardada en un binding que vive hasta el final
            let interfaces = netdev::get_interfaces();

            // 2. Referencia al interface que nos interesa (vive lo que `interfaces`)
            let interface = interfaces.iter().find(|i| i.name == iface_name)?;

            // 3. Identities con referencias a `interfaces`, que sigue vivo
            let identities: Vec<InterfaceIdentity> = interfaces
                .iter()
                .map(|i| InterfaceIdentity {
                    name: i.name.as_str(),
                    description: i.description.as_deref(),
                    mac_address: i.mac_addr.map(|m| m.octets()),
                })
                .collect();

            // 4. Los devices también en un binding, para no tomar referencia
            //    a un temporal
            let devices = CaptureDevice::list().ok()?;

            let device = CaptureDevice::for_interface(
                InterfaceIdentity {
                    name: interface.name.as_str(),
                    description: interface.description.as_deref(),
                    mac_address: interface.mac_addr.map(|m| m.octets()),
                },
                &identities,
                &devices,
            )
            .ok()?;

            let config = CaptureConfig::builder()
                .device(device)
                .link_type(LinkType::Ethernet)
                .build()
                .ok()?;

            let receiver = PacketReceiver::open(config).ok()?;
            Some(Self {
                receiver,
                stop_flag: false,
            })
        }

        pub fn next_packet(&mut self) -> Option<Vec<u8>> {
            if self.stop_flag {
                return None;
            }
            match self.receiver.next_packet() {
                Ok(Some(pkt)) => Some(pkt.data().to_vec()), // ← .to_vec()
                Ok(None) => None,
                Err(_) => {
                    self.stop_flag = true;
                    None
                }
            }
        }

        pub fn stop(&mut self) {
            let _ = self.receiver.stop();
            self.stop_flag = true;
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod capture_unix {
    use super::*;

    pub struct PacketSource {
        cap: pcap::Capture<pcap::Active>,
    }

    impl PacketSource {
        pub fn open(iface_name: &str) -> Option<Self> {
            let device = pcap::Device::list()
                .ok()?
                .into_iter()
                .find(|d| d.name == iface_name)?;

            let cap = pcap::Capture::from_device(device)
                .ok()?
                .promisc(true)
                .snaplen(65535)
                .timeout(200)
                .open()
                .ok()?;

            // Filtro BPF: ARP + mDNS + SSDP + NetBIOS-NS
            let filter = "arp or (udp and (port 5353 or port 1900 or port 137))";
            let mut cap = cap;
            if cap.filter(filter, true).is_err() {
                return None;
            }
            Some(Self { cap })
        }

        pub fn next_packet(&mut self) -> Option<Vec<u8>> {
            match self.cap.next_packet() {
                Ok(pkt) => Some(pkt.data.to_vec()), // ← .to_vec()
                Err(pcap::Error::TimeoutExpired) => None,
                Err(_) => None,
            }
        }

        pub fn stop(&mut self) {}
    }
}

#[cfg(target_os = "windows")]
use capture_win::PacketSource;

#[cfg(not(target_os = "windows"))]
use capture_unix::PacketSource;

// --- Descubrimiento pasivo ---

#[derive(Debug, Clone, Default)]
pub struct PassiveAssets {
    pub by_mac: HashMap<MacAddr, Asset>,
}

/// Captura pasiva durante `duration` en la interfaz dada.
/// No envía tráfico: solo escucha ARP, mDNS, SSDP y NetBIOS-NS.
/// Requiere root/admin.
pub fn capture_passive(iface_name: &str, duration: Duration) -> PassiveAssets {
    let mut out = PassiveAssets::default();

    let mut source = match PacketSource::open(iface_name) {
        Some(s) => s,
        None => {
            eprintln!("[PASSIVE] no se pudo abrir captura en {}", iface_name);
            return out;
        }
    };

    let mut inventory = Inventory::new(8192);
    let deadline = Instant::now() + duration;

    let mut mdns_parser = MdnsParser::new();
    let mut ssdp_parser = SsdpParser::new();
    let mut nbns_parser = NbnsParser::new();

    while Instant::now() < deadline {
        let frame = match source.next_packet() {
            Some(f) => f, // Vec<u8>
            None => continue,
        };

        let ts = Timestamp::from_system_time(SystemTime::now());

        // 1. ARP
        if frame.len() >= 14 && u16::from_be_bytes([frame[12], frame[13]]) == arp::ARP_ETHERTYPE {
            if let Some(msg) = arp::parse_frame(&frame) {
                // ← &frame
                let update = Asset::from_arp(&msg);
                inventory.absorb(update);
            }
            continue;
        }

        // 2. IPv4 + UDP
        if frame.len() < 14 + 20 + 8 {
            continue;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        if ethertype != 0x0800 {
            continue;
        }
        let ip_off = 14;
        let ihl = (frame[ip_off] & 0x0F) as usize * 4;
        if frame[ip_off + 9] != 17 {
            continue;
        }
        let udp_off = ip_off + ihl;
        let dst_port = u16::from_be_bytes([frame[udp_off + 2], frame[udp_off + 3]]);
        let src_port = u16::from_be_bytes([frame[udp_off + 0], frame[udp_off + 1]]);
        let payload_off = udp_off + 8;
        if frame.len() <= payload_off {
            continue;
        }
        let payload = &frame[payload_off..]; // &[u8]

        let port = dst_port.max(src_port);
        match port {
            5353 => {
                let mut msgs = Vec::new();
                mdns_parser.parse(payload, FlowSide::Initiator, ts, &mut msgs);
                for msg in msgs {
                    if let flowscope::dns::DnsMessage::Response(resp) = msg {
                        if let Some(src_mac) = ethernet_src_mac(&frame) {
                            // ← &frame
                            if let Some(asset) = Asset::from_mdns(&resp, src_mac) {
                                inventory.absorb(asset);
                            }
                        }
                    }
                }
            }
            1900 => {
                let mut msgs = Vec::new();
                ssdp_parser.parse(payload, FlowSide::Initiator, ts, &mut msgs);
                for msg in msgs {
                    if let Some(src_mac) = ethernet_src_mac(&frame) {
                        // ← &frame
                        let asset = Asset::from_ssdp(&msg, src_mac);
                        inventory.absorb(asset);
                    }
                }
            }
            137 => {
                let mut msgs = Vec::new();
                nbns_parser.parse(payload, FlowSide::Initiator, ts, &mut msgs);
                for _msg in msgs {
                    if let Some(src_mac) = ethernet_src_mac(&frame) {
                        // ← &frame
                        let mut asset = Asset::new(src_mac);
                        asset.capabilities |= flowscope::asset::AssetCapabilities::HOST;
                        inventory.absorb(asset);
                    }
                }
            }
            _ => {}
        }
    }

    source.stop();

    for (mac, asset) in inventory.iter() {
        out.by_mac.insert(*mac, asset.clone());
    }

    eprintln!("[PASSIVE] {} assets por MAC", out.by_mac.len());
    out
}

fn ethernet_src_mac(frame: &[u8]) -> Option<MacAddr> {
    if frame.len() < 6 {
        return None;
    }
    Some(MacAddr::new([
        frame[0], frame[1], frame[2], frame[3], frame[4], frame[5],
    ]))
}
