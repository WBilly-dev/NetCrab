use ratatui::{
    Frame,
    layout::{Constraint, Layout},
    style::{Color, Modifier, Style},
    text::Line,
    widgets::{Block, Paragraph, Row, Table, Tabs},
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
        Tab::Devices => draw_devices(frame, app, body),
        Tab::Alerts => draw_placeholder(frame, body, " Alertas ", "Sin alertas por ahora."),
        Tab::Bandwidth => draw_placeholder(
            frame,
            body,
            " Ancho de banda ",
            "Próximamente: consumo por proceso.",
        ),
    }

    let help =
        Paragraph::new(" q salir · r reescanear · ←/→ o Tab cambiar pestaña · 1-3 ir a pestaña")
            .style(Style::new().fg(Color::DarkGray));
    frame.render_widget(help, footer);
}

fn draw_devices(frame: &mut Frame, app: &App, area: ratatui::layout::Rect) {
    let [info_area, table_area] =
        Layout::vertical([Constraint::Length(5), Constraint::Min(0)]).areas(area);

    let lines = match &app.network {
        Ok(n) => vec![
            Line::from(format!(
                "Interfaz: {}  ·  MAC: {}",
                n.interface,
                n.mac.as_deref().unwrap_or("desconocida")
            )),
            Line::from(format!(
                "IP: {}/{}  ·  Máscara: {}",
                n.ip, n.prefix_len, n.netmask
            )),
            Line::from(format!(
                "Red: {}/{}  ·  Gateway: {}  ·  Hosts posibles: {}",
                n.network,
                n.prefix_len,
                n.gateway
                    .map_or("no detectado".to_string(), |g| g.to_string()),
                n.host_count
            )),
        ],
        Err(e) => vec![Line::from(e.clone()).style(Style::new().fg(Color::Red))],
    };
    let info = Paragraph::new(lines).block(Block::bordered().title(" Red actual "));
    frame.render_widget(info, info_area);

    let header = Row::new(["IP", "MAC", "Latencia", "Estado"])
        .style(Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD));

    let rows: Vec<Row> = app
        .devices
        .iter()
        .map(|d| {
            let mut tags = Vec::new();
            if d.is_gateway {
                tags.push("Gateway");
            }
            if d.is_self {
                tags.push("Este equipo");
            }
            let status = if tags.is_empty() {
                "Activo".to_string()
            } else {
                tags.join(", ")
            };

            let style = if d.is_gateway {
                Style::new().fg(Color::Cyan)
            } else if d.is_self {
                Style::new().fg(Color::Green)
            } else {
                Style::new()
            };

            Row::new([
                d.ip.to_string(),
                d.mac.clone().unwrap_or_else(|| "—".into()),
                d.rtt
                    .map_or("—".to_string(), |r| format!("{} ms", r.as_millis())),
                status,
            ])
            .style(style)
        })
        .collect();

    let title = if app.scanning {
        " Escaneando la red… ".to_string()
    } else {
        match app.scan_time {
            Some(t) => format!(
                " Dispositivos ({}) · {:.1}s ",
                app.devices.len(),
                t.as_secs_f32()
            ),
            None => " Dispositivos ".to_string(),
        }
    };

    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Length(19),
            Constraint::Length(10),
            Constraint::Min(14),
        ],
    )
    .header(header)
    .block(Block::bordered().title(title));

    frame.render_widget(table, table_area);
}
fn draw_placeholder(frame: &mut Frame, area: ratatui::layout::Rect, title: &str, text: &str) {
    let p = Paragraph::new(text).block(Block::bordered().title(title));
    frame.render_widget(p, area);
}
