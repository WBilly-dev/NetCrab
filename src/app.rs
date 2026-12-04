use std::{
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

use color_eyre::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::{DefaultTerminal, widgets::ListState};

use crate::{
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
}

impl Tab {
    pub const ALL: [Tab; 3] = [Tab::Devices, Tab::Alerts, Tab::Bandwidth];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Devices => "Dispositivos",
            Tab::Alerts => "Alertas",
            Tab::Bandwidth => "Ancho de banda",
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
    rx: Option<Receiver<(Vec<Device>, Duration)>>,
    pub spinner_frame: usize,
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
        device_state: {
            let mut state = ListState::default();
            state.select(Some(0));
            state
        },
        scanning: false,
        scan_time: None,
        rx: None,
        spinner_frame: 0,
    };
    app.start_scan();

    let mut terminal = ratatui::init();
    let result = app.run(&mut terminal);
    ratatui::restore();
    result
}

impl App {
    fn run(&mut self, terminal: &mut DefaultTerminal) -> Result<()> {
        while self.running {
            if self.scanning {
                self.spinner_frame = (self.spinner_frame + 3) % 10;
            }
            terminal.draw(|frame| ui::draw(frame, self))?;

            if event::poll(Duration::from_millis(200))? {
                if let Event::Key(key) = event::read()? {
                    if key.kind == KeyEventKind::Press {
                        self.on_key(key.code);
                    }
                }
            }
            self.poll_scan();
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

        thread::spawn(move || {
            let started = Instant::now();
            let devices = match tokio::runtime::Runtime::new() {
                Ok(rt) => rt.block_on(scanner::scan(&info)),
                Err(_) => Vec::new(),
            };
            let _ = tx.send((devices, started.elapsed()));
        });
    }

    fn poll_scan(&mut self) {
        let result = self.rx.as_ref().and_then(|rx| rx.try_recv().ok());
        if let Some((devices, elapsed)) = result {
            self.alerts = security::analyze(&devices);
            self.score = score::calculate(&self.alerts);
            self.alert_state.select(if self.alerts.is_empty() {
                None
            } else {
                Some(0)
            });
            self.devices = devices;
            self.device_state.select(if self.devices.is_empty() {
                None
            } else {
                Some(0)
            });
            self.scan_time = Some(elapsed);
            self.scanning = false;
            self.rx = None;
        }
    }

    fn on_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Char('q') | KeyCode::Esc => self.running = false,
            KeyCode::Char('r') => self.start_scan(),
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
