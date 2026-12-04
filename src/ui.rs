use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, List, ListItem, Paragraph, Row, Table, Tabs},
};

use crate::{
    app::{App, Tab},
    scanner::Device,
    security::Severity,
};

pub fn draw(frame: &mut Frame, app: &mut App) {
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(frame.area());

    let titles: Vec<Line> = Tab::ALL
        .iter()
        .map(|t| {
            if *t == Tab::Alerts && !app.alerts.is_empty() {
                Line::from(format!("{} ({})", t.title(), app.alerts.len()))
            } else {
                Line::from(t.title())
            }
        })
        .collect();
    let tabs = Tabs::new(titles)
        .select(app.tab.index())
        .block(Block::bordered().title(" NetCrab "))
        .highlight_style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD));
    frame.render_widget(tabs, header);

    match app.tab {
        Tab::Devices => draw_devices(frame, app, body),
        Tab::Alerts => draw_alerts(frame, app, body),
        Tab::Bandwidth => draw_placeholder(
            frame,
            body,
            " Ancho de banda ",
            "Próximamente: consumo por proceso.",
        ),
    }

    let help = Paragraph::new(
        " q salir · r reescanear · ←/→ o Tab pestañas · 1-3 ir a pestaña · ↑/↓ mover en Alertas",
    )
    .style(Style::new().fg(Color::DarkGray));
    frame.render_widget(help, footer);
}

fn severity_style(sev: Severity) -> Style {
    match sev {
        Severity::High => Style::new().fg(Color::Red),
        Severity::Medium => Style::new().fg(Color::Yellow),
        Severity::Low => Style::new().fg(Color::Cyan),
        Severity::Info => Style::new().fg(Color::Gray),
    }
}

fn ports_summary(d: &Device) -> String {
    if d.ports.is_empty() {
        return "—".to_string();
    }
    let shown: Vec<String> = d.ports.iter().take(4).map(|p| p.port.to_string()).collect();
    let extra = d.ports.len().saturating_sub(4);
    if extra > 0 {
        format!("{} +{}", shown.join(","), extra)
    } else {
        shown.join(",")
    }
}

fn draw_devices(frame: &mut Frame, app: &App, area: Rect) {
    let [info_area, table_area] =
        Layout::vertical([Constraint::Length(6), Constraint::Min(0)]).areas(area);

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
            Line::from(vec![
                Span::raw(format!(
                    "Seguridad: {} ({}) ",
                    app.score.value, app.score.rating
                )),
                score_bar(app.score.value)[0].clone(),
                score_bar(app.score.value)[1].clone(),
            ]),
        ],
        Err(e) => vec![Line::from(e.clone()).style(Style::new().fg(Color::Red))],
    };
    let info = Paragraph::new(lines).block(Block::bordered().title(" Red actual "));
    frame.render_widget(info, info_area);

    let header = Row::new([
        "IP",
        "TIPO",
        "SO",
        "Nombre",
        "MAC",
        "Fabricante",
        "Latencia",
        "Puertos",
        "Estado",
    ])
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
                d.device_type.label().to_string(),
                d.os.label().to_string(),
                d.hostname.clone().unwrap_or_else(|| "—".into()),
                d.mac.clone().unwrap_or_else(|| "—".into()),
                d.vendor.clone().unwrap_or_else(|| "—".into()),
                d.rtt
                    .map_or("—".to_string(), |r| format!("{} ms", r.as_millis())),
                ports_summary(d),
                status,
            ])
            .style(style)
        })
        .collect();

    let title = if app.scanning {
        format!(" {} Escaneando la red... ", spinner(app.spinner_frame))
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
            Constraint::Length(15),
            Constraint::Length(12),
            Constraint::Length(16),
            Constraint::Length(17),
            Constraint::Min(16),
            Constraint::Length(9),
            Constraint::Length(14),
            Constraint::Length(12),
        ],
    )
    .header(header)
    .block(Block::bordered().title(title));

    frame.render_widget(table, table_area);
}

fn draw_alerts(frame: &mut Frame, app: &mut App, area: Rect) {
    let title = format!(" Alertas de seguridad ({}) ", app.alerts.len());

    if app.alerts.is_empty() {
        let msg = if app.scanning {
            "Analizando la red…"
        } else {
            "Sin hallazgos. Pulsa r para reescanear."
        };
        draw_placeholder(frame, area, &title, msg);
        return;
    }

    let items: Vec<ListItem> = app
        .alerts
        .iter()
        .map(|a| {
            let style = severity_style(a.severity);
            let head = Line::from(vec![
                Span::styled(
                    format!(" {:<6}", a.severity.label()),
                    style.add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(" {:<16}", a.ip.to_string())),
                Span::styled(a.title.clone(), Style::new().add_modifier(Modifier::BOLD)),
            ]);
            let detail = Line::from(Span::styled(
                format!("        {}", a.detail),
                Style::new().fg(Color::Gray),
            ));
            ListItem::new(vec![head, detail])
        })
        .collect();

    let list = List::new(items)
        .block(Block::bordered().title(title))
        .highlight_style(Style::new().bg(Color::Rgb(45, 50, 60)))
        .highlight_symbol("▶");

    frame.render_stateful_widget(list, area, &mut app.alert_state);
}

fn draw_placeholder(frame: &mut Frame, area: Rect, title: &str, text: &str) {
    let p = Paragraph::new(text).block(Block::bordered().title(title.to_string()));
    frame.render_widget(p, area);
}

fn score_bar(score: u8) -> Vec<Span<'static>> {
    let filled = (score / 5) as usize;

    let color = match score {
        90..=100 => Color::Green,
        75..=89 => Color::LightGreen,
        60..=74 => Color::Yellow,
        40..=59 => Color::LightRed,
        _ => Color::Red,
    };

    vec![
        Span::styled("█".repeat(filled), Style::default().fg(color)),
        Span::styled(
            "░".repeat(20 - filled),
            Style::default().fg(Color::DarkGray),
        ),
    ]
}

fn spinner(frame: usize) -> &'static str {
    const FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

    FRAMES[frame % FRAMES.len()]
}
