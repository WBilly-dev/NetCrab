use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};
use sysinfo::Networks;

const HISTORY_LEN: usize = 60;

#[derive(Debug, Clone)]
pub struct IfaceSample {
    pub name: String,
    pub rx_rate: f64, // B/s
    pub tx_rate: f64, // B/s
    pub rx_total: u64,
    pub tx_total: u64,
}

#[derive(Debug, Clone, Default)]
pub struct BandwidthSnapshot {
    pub interfaces: Vec<IfaceSample>,
    pub rx_history: VecDeque<u64>, // últimos N samples (B/s)
    pub tx_history: VecDeque<u64>,
    pub last_update: Option<Instant>,
}

pub struct BandwidthMonitor {
    networks: Networks,
    last_refresh: Instant,
    snapshot: BandwidthSnapshot,
}

impl BandwidthMonitor {
    pub fn new() -> Self {
        let mut networks = Networks::new_with_refreshed_list();
        // Primer refresh para tener una base
        std::thread::sleep(Duration::from_millis(200));
        networks.refresh(true);
        Self {
            networks,
            last_refresh: Instant::now(),
            snapshot: BandwidthSnapshot::default(),
        }
    }

    /// Refresca y devuelve una nueva foto. Llamar ~1 vez por segundo.
    pub fn tick(&mut self) -> BandwidthSnapshot {
        let now = Instant::now();
        let dt = now
            .duration_since(self.last_refresh)
            .as_secs_f64()
            .max(0.001);
        self.last_refresh = now;
        self.networks.refresh(true);

        let mut interfaces = Vec::new();
        let mut total_rx = 0u64;
        let mut total_tx = 0u64;

        for (name, data) in &self.networks {
            let name_s = name.clone();
            // Ignorar loopback y túneles
            if name_s.starts_with("lo")
                || name_s.starts_with("utun")
                || name_s.starts_with("awdl")
                || name_s.starts_with("llw")
            {
                continue;
            }
            let rx_rate = data.received() as f64 / dt;
            let tx_rate = data.transmitted() as f64 / dt;
            total_rx += rx_rate as u64;
            total_tx += tx_rate as u64;

            interfaces.push(IfaceSample {
                name: name_s,
                rx_rate,
                tx_rate,
                rx_total: data.total_received(),
                tx_total: data.total_transmitted(),
            });
        }

        // Historial global (suma de interfaces)
        push_history(&mut self.snapshot.rx_history, total_rx);
        push_history(&mut self.snapshot.tx_history, total_tx);

        self.snapshot.interfaces = interfaces;
        self.snapshot.last_update = Some(now);
        self.snapshot.clone()
    }
}

fn push_history(buf: &mut VecDeque<u64>, v: u64) {
    if buf.len() >= HISTORY_LEN {
        buf.pop_front();
    }
    buf.push_back(v);
}

/// Formatea bytes a una unidad legible: "1.2 MB/s", "340 KB/s", "12 B/s".
pub fn fmt_rate(bytes_per_sec: f64) -> String {
    let b = bytes_per_sec;
    if b >= 1_000_000_000.0 {
        format!("{:.2} GB/s", b / 1_000_000_000.0)
    } else if b >= 1_000_000.0 {
        format!("{:.2} MB/s", b / 1_000_000.0)
    } else if b >= 1_000.0 {
        format!("{:.1} KB/s", b / 1_000.0)
    } else {
        format!("{:.0} B/s", b)
    }
}
