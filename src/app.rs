use std::{
    sync::mpsc::{self, Receiver, TryRecvError},
    thread,
    time::{Duration, Instant},
};

use color_eyre::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::{DefaultTerminal, widgets::ListState};

use crate::bandwidth::{BandwidthMonitor, BandwidthSnapshot};
use crate::{
    events::{ScanEvent, ScanPhase},
    network::{self, NetworkInfo},
    scanner::{self, Device},
    score::{self, SecurityScore},
    security::{self, Alert},
    ui,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Devices,
    Alerts,
    Bandwidth,
    Topology,
}

impl Tab {
    pub const ALL: [Tab; 4] = [Tab::Devices, Tab::Alerts, Tab::Bandwidth, Tab::Topology];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Devices => "Dispositivos",
            Tab::Alerts => "Alertas",
            Tab::Bandwidth => "Ancho de banda",
            Tab::Topology => "Topología",
        }
    }

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|t| *t == self).unwrap()
    }
}

pub struct App {
    pub tab: Tab,
    pub running: bool,
    pub network: Result<NetworkInfo, String>,
    pub devices: Vec<Device>,
    pub alerts: Vec<Alert>,
    pub score: SecurityScore,
    pub alert_state: ListState,
    pub device_state: ListState,
    pub scanning: bool,
    pub scan_time: Option<Duration>,
    pub phase: ScanPhase,
    pub progress: (usize, usize),
    pub status: Option<(String, Instant)>,
    pub spinner_frame: usize,
    rx: Option<Receiver<ScanEvent>>,
    pub bandwidth: BandwidthSnapshot,
    bandwidth_monitor: BandwidthMonitor,
    pub bandwidth_iface_state: ListState,
    pub last_bandwidth_tick: Option<Instant>,
}

pub fn run() -> Result<()> {
    let network = network::detect().map_err(|e| e.to_string());
    let mut app = App {
        tab: Tab::Devices,
        running: true,
        network,
        devices: Vec::new(),
        alerts: Vec::new(),
        score: SecurityScore {
            value: 100,
            rating: "Excelente",
        },
        alert_state: ListState::default(),
        device_state: ListState::default(),
        scanning: false,
        scan_time: None,
        phase: ScanPhase::Discovery,
        progress: (0, 0),
        status: None,
        spinner_frame: 0,
        rx: None,
        bandwidth: BandwidthSnapshot::default(),
        bandwidth_monitor: BandwidthMonitor::new(),
        bandwidth_iface_state: ListState::default(),
        last_bandwidth_tick: None,
    };
    app.start_scan();

    // ── Montaje manual del terminal (evita ratatui::init()) ──
    use crossterm::{
        execute,
        terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
    };
    use ratatui::{Terminal, backend::CrosstermBackend};
    use std::io;

    enable_raw_mode().map_err(|e| color_eyre::eyre::eyre!("enable_raw_mode falló: {e}"))?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)
        .map_err(|e| color_eyre::eyre::eyre!("EnterAlternateScreen falló: {e}"))?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal =
        Terminal::new(backend).map_err(|e| color_eyre::eyre::eyre!("Terminal::new falló: {e}"))?;

    let result = app.run(&mut terminal);

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    result
}

impl App {
    fn run(&mut self, terminal: &mut DefaultTerminal) -> Result<()> {
        while self.running {
            // Refresh del ancho de banda cada 1s
            let now = Instant::now();
            if self
                .last_bandwidth_tick
                .map_or(true, |t| now.duration_since(t) >= Duration::from_secs(1))
            {
                self.bandwidth = self.bandwidth_monitor.tick();
                self.last_bandwidth_tick = Some(now);
            }

            // Spinner animado durante escaneo
            if self.scanning {
                self.spinner_frame = self.spinner_frame.wrapping_add(1);
            }

            // Auto-limpiar el mensaje de status tras 5s
            if let Some((_, when)) = &self.status {
                if when.elapsed() > Duration::from_secs(5) {
                    self.status = None;
                }
            }

            terminal.draw(|frame| ui::draw(frame, self))?;

            if event::poll(Duration::from_millis(100))? {
                if let Event::Key(key) = event::read()? {
                    if key.kind == KeyEventKind::Press {
                        self.on_key(key.code);
                    }
                }
            }
            self.poll_events();
        }
        Ok(())
    }

    fn start_scan(&mut self) {
        if self.scanning {
            return;
        }
        let Some(info) = self.network.as_ref().ok().cloned() else {
            return;
        };
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.scanning = true;

        // Estado limpio: la lista se irá llenando en vivo
        self.devices.clear();
        self.status = None;
        self.alerts.clear();
        self.score = score::calculate(&self.alerts);
        self.device_state.select(None);
        self.alert_state.select(None);
        self.phase = ScanPhase::Discovery;
        self.progress = (0, 0);

        thread::spawn(move || {
            let rt = match tokio::runtime::Runtime::new() {
                Ok(rt) => rt,
                Err(_) => {
                    let _ = tx.send(ScanEvent::Finished {
                        elapsed: Duration::ZERO,
                    });
                    return;
                }
            };
            rt.block_on(scanner::scan(&info, tx));
        });
    }

    /// Vacía el canal y aplica todos los eventos pendientes.
    fn poll_events(&mut self) {
        let mut events = Vec::new();
        let mut disconnected = false;

        if let Some(rx) = &self.rx {
            loop {
                match rx.try_recv() {
                    Ok(ev) => events.push(ev),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }

        let mut dirty = false;
        for ev in events {
            match ev {
                ScanEvent::Phase { phase, total } => {
                    self.phase = phase;
                    self.progress = (0, total);
                }
                ScanEvent::Progress { done } => self.progress.0 = done,
                ScanEvent::DeviceFound(d) | ScanEvent::DeviceUpdated(d) => {
                    self.upsert(d);
                    dirty = true;
                }
                ScanEvent::Finished { elapsed } => {
                    self.scan_time = Some(elapsed);
                    self.scanning = false;
                    self.rx = None;
                    dirty = true;
                }
            }
        }

        // El hilo murió sin enviar Finished (por ejemplo, un pánico)
        if disconnected && self.scanning {
            self.scanning = false;
            self.rx = None;
        }

        if dirty {
            self.refresh_analysis();
        }
    }

    /// Inserta o reemplaza un dispositivo manteniendo la lista ordenada por IP
    /// y la selección sobre el mismo dispositivo.
    fn upsert(&mut self, d: Device) {
        let selected_ip = self.selected_device().map(|x| x.ip);

        match self.devices.binary_search_by_key(&d.ip, |x| x.ip) {
            Ok(i) => self.devices[i] = d,
            Err(i) => self.devices.insert(i, d),
        }

        match selected_ip {
            Some(ip) => {
                if let Some(i) = self.devices.iter().position(|x| x.ip == ip) {
                    self.device_state.select(Some(i));
                }
            }
            None => self.device_state.select(Some(0)),
        }
    }

    fn refresh_analysis(&mut self) {
        self.alerts = security::analyze(&self.devices);
        self.score = score::calculate(&self.alerts);

        if self.alerts.is_empty() {
            self.alert_state.select(None);
        } else if self.alert_state.selected().is_none() {
            self.alert_state.select(Some(0));
        }
    }

    fn export_json(&mut self) {
        let Ok(info) = &self.network else {
            self.status = Some(("✗ Sin información de red".into(), Instant::now()));
            return;
        };
        if self.devices.is_empty() {
            self.status = Some(("✗ Sin dispositivos que exportar".into(), Instant::now()));
            return;
        }

        let content = crate::exports::to_json(&self.devices, info);
        let path = "netcrab-scan.json";

        match std::fs::write(path, &content) {
            Ok(_) => {
                fix_ownership(path);
                self.status = Some((format!("✓ JSON exportado: {path}"), Instant::now()));
            }
            Err(e) => {
                self.status = Some((format!("✗ Error escribiendo JSON: {e}"), Instant::now()));
            }
        }
    }

    fn export_png(&mut self) {
        let Ok(info) = &self.network else {
            self.status = Some(("✗ Sin información de red".into(), Instant::now()));
            return;
        };
        if self.devices.is_empty() {
            self.status = Some(("✗ Sin dispositivos que exportar".into(), Instant::now()));
            return;
        }

        let dot_path = "netcrab-topology.dot";
        let png_path = "netcrab-topology.png";

        // 1) Escribir el .dot (fuente, por si el usuario quiere inspeccionarlo)
        let dot_content = crate::exports::to_dot(&self.devices, info);
        if let Err(e) = std::fs::write(dot_path, &dot_content) {
            self.status = Some((format!("✗ Error escribiendo .dot: {e}"), Instant::now()));
            return;
        }
        fix_ownership(dot_path);

        // 2) Ejecutar `dot -Tpng` para generar el PNG
        let output = std::process::Command::new(dot_binary())
            .args(["-Tpng", dot_path, "-o", png_path])
            .output();

        match output {
            Ok(out) if out.status.success() => {
                fix_ownership(png_path);
                self.status = Some((format!("✓ PNG exportado: {png_path}"), Instant::now()));
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr);
                let first = err.lines().next().unwrap_or("error desconocido");
                self.status = Some((format!("✗ dot falló: {first}"), Instant::now()));
            }
            Err(_) => {
                self.status = Some((
                    "✗ 'dot' no encontrado · brew install graphviz".into(),
                    Instant::now(),
                ));
            }
        }
    }

    fn open_png(&mut self) {
        let path = "netcrab-topology.png";
        if !std::path::Path::new(path).exists() {
            self.status = Some((
                "✗ Primero pulsa 'i' para generar el PNG".into(),
                Instant::now(),
            ));
            return;
        }
        match std::process::Command::new("open").arg(path).status() {
            Ok(s) if s.success() => {
                self.status = Some((format!("✓ Abriendo {path}"), Instant::now()));
            }
            _ => {
                self.status = Some((format!("✗ No se pudo abrir {path}"), Instant::now()));
            }
        }
    }
    /// Progreso global 0.0..=1.0: descubrimiento = primera mitad, análisis = segunda.
    pub fn progress_ratio(&self) -> f64 {
        let (done, total) = self.progress;
        let r = if total == 0 {
            0.0
        } else {
            (done as f64 / total as f64).min(1.0)
        };
        match self.phase {
            ScanPhase::Discovery => r * 0.5,
            ScanPhase::Analysis => 0.5 + r * 0.5,
        }
    }

    fn on_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Char('q') | KeyCode::Esc => self.running = false,
            KeyCode::Char('r') => self.start_scan(),
            KeyCode::Char('e') => self.export_json(),
            KeyCode::Char('i') => self.export_png(),
            // en on_key
            KeyCode::Char('o') => self.open_png(),
            KeyCode::Char('4') => self.tab = Tab::Topology,
            KeyCode::Down | KeyCode::Char('j') => match self.tab {
                Tab::Devices => self.device_state.select_next(),
                Tab::Alerts => self.alert_state.select_next(),
                _ => {}
            },
            KeyCode::Up | KeyCode::Char('k') => match self.tab {
                Tab::Devices => self.device_state.select_previous(),
                Tab::Alerts => self.alert_state.select_previous(),
                _ => {}
            },
            KeyCode::Char('1') => self.tab = Tab::Devices,
            KeyCode::Char('2') => self.tab = Tab::Alerts,
            KeyCode::Char('3') => self.tab = Tab::Bandwidth,
            KeyCode::Right | KeyCode::Tab => self.shift_tab(1),
            KeyCode::Left => self.shift_tab(Tab::ALL.len() - 1),
            _ => {}
        }
    }

    fn shift_tab(&mut self, by: usize) {
        let next = (self.tab.index() + by) % Tab::ALL.len();
        self.tab = Tab::ALL[next];
    }

    pub fn selected_device(&self) -> Option<&Device> {
        self.device_state
            .selected()
            .and_then(|i| self.devices.get(i))
    }
}

/// Como el binario corre con `sudo`, los archivos quedan a nombre de root.
/// Esto los devuelve al usuario original (variable `SUDO_USER`).
fn fix_ownership(path: &str) {
    if let (Ok(user), Ok(gid)) = (std::env::var("SUDO_USER"), std::env::var("SUDO_GID")) {
        let _ = std::process::Command::new("chown")
            .args([format!("{user}:{gid}"), path.to_string()])
            .output();
    }
}

/// Devuelve la ruta al binario `dot` de Graphviz, con fallback a las rutas
/// típicas de Homebrew. Se cachea para no repetir la búsqueda.
fn dot_binary() -> &'static str {
    use std::sync::OnceLock;
    static DOT: OnceLock<&'static str> = OnceLock::new();
    DOT.get_or_init(|| {
        for path in &[
            "dot",
            "/opt/homebrew/bin/dot",
            "/usr/local/bin/dot",
            "/usr/bin/dot",
        ] {
            if std::process::Command::new(path)
                .arg("-V")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
            {
                return *path;
            }
        }
        "dot"
    })
}
