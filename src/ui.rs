use ratatui::{
    layout::{Constraint, Layout},
    style::{Color, Modifier, Style},
    text::Line,
    widgets::{Block, Paragraph, Row, Table, Tabs},
    Frame,
};

use crate::app::{App, Tab};

pub fn draw(frame: &mut Frame, app: &App) {
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(frame.area());

    let titles: Vec<Line> = Tab::ALL.iter().map(|t| Line::from(t.title())).collect();
    let tabs = Tabs::new(titles)
        .select(app.tab.index())
        .block(Block::bordered().title(" NetCrab ---> Develop by Billy "))
        .highlight_style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD));
    frame.render_widget(tabs, header);

    match app.tab {
        Tab::Devices => draw_devices(frame, body),
        Tab::Alerts => draw_placeholder(frame, body, " Alertas ", "Sin alertas por ahora."),
        Tab::Bandwidth => {
            draw_placeholder(frame, body, " Ancho de banda ", "Próximamente: consumo por proceso.")
        }
    }

    let help = Paragraph::new(" q salir · ←/→ o Tab cambiar pestaña · 1-3 ir a pestaña")
        .style(Style::new().fg(Color::DarkGray));
    frame.render_widget(help, footer);
}

fn draw_devices(frame: &mut Frame, area: ratatui::layout::Rect) {
    let header = Row::new(["IP", "MAC", "Fabricante", "Estado"])
        .style(Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD));

    // Datos de ejemplo: los reemplazaremos con el escaneo real
    let rows = [
        Row::new(["192.168.1.1", "AA:BB:CC:00:11:22", "TP-Link", "Gateway"]),
        Row::new(["192.168.1.12", "AA:BB:CC:33:44:55", "Apple", "Activo"]),
        Row::new(["192.168.1.25", "AA:BB:CC:66:77:88", "Desconocido", "Activo"]),
    ];

    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Length(19),
            Constraint::Min(14),
            Constraint::Length(10),
        ],
    )
    .header(header)
    .block(Block::bordered().title(" Dispositivos en la red "));

    frame.render_widget(table, area);
}

fn draw_placeholder(frame: &mut Frame, area: ratatui::layout::Rect, title: &str, text: &str) {
    let p = Paragraph::new(text).block(Block::bordered().title(title));
    frame.render_widget(p, area);
}