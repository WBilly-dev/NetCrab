use std::time::Duration;

use color_eyre::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::DefaultTerminal;

use crate::ui;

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
}

pub fn run() -> Result<()> {
    let mut terminal = ratatui::init();
    let result = App { tab: Tab::Devices, running: true }.run(&mut terminal);
    ratatui::restore();
    result
}

impl App {
    fn run(&mut self, terminal: &mut DefaultTerminal) -> Result<()> {
        while self.running {
            terminal.draw(|frame| ui::draw(frame, self))?;

            if event::poll(Duration::from_millis(200))? {
                if let Event::Key(key) = event::read()? {
                    // En Windows cada tecla genera Press y Release: filtramos
                    if key.kind == KeyEventKind::Press {
                        self.on_key(key.code);
                    }
                }
            }
        }
        Ok(())
    }

    fn on_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Char('q') | KeyCode::Esc => self.running = false,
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
}