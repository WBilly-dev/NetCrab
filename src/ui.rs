use crate::{
    app::{App, Tab},
    // scanner::Device,
    security::Severity,
};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, LineGauge, List, ListItem, Paragraph, Tabs},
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
        .block(Block::bordered().title(" NetCrab ---> Develop by Billy.Studio"))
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
        "q salir · r reescanear · ←/→ pestañas · ↑/↓ seleccionar dispositivo/alerta",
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

// fn ports_summary(d: &Device) -> String {
//     if d.ports.is_empty() {
//         return "—".to_string();
//     }
//     let shown: Vec<String> = d.ports.iter().take(4).map(|p| p.port.to_string()).collect();
//     let extra = d.ports.len().saturating_sub(4);
//     if extra > 0 {
//         format!("{} +{}", shown.join(","), extra)
//     } else {
//         shown.join(",")
//     }
// }

fn draw_devices(frame: &mut Frame, app: &mut App, area: Rect) {
    let gauge_h = if app.scanning { 1 } else { 0 };
    let [info_area, gauge_area, content_area] = Layout::vertical([
        Constraint::Length(6),
        Constraint::Length(gauge_h),
        Constraint::Min(0),
    ])
    .areas(area);

    let lines = match &app.network {
        Ok(n) => {
            let mut score_line = vec![Span::raw(format!(
                "Seguridad: {} ({}) ",
                app.score.value, app.score.rating
            ))];
            score_line.extend(score_bar(app.score.value));

            vec![
                Line::from(format!(
                    "Interfaz: {} · MAC: {}",
                    n.interface,
                    n.mac.as_deref().unwrap_or("desconocida")
                )),
                Line::from(format!(
                    "IP: {}/{} · Máscara: {}",
                    n.ip, n.prefix_len, n.netmask
                )),
                Line::from(format!(
                    "Red: {}/{} · Gateway: {} · Hosts posibles: {}",
                    n.network,
                    n.prefix_len,
                    n.gateway
                        .map_or("no detectado".to_string(), |g| g.to_string()),
                    n.host_count
                )),
                Line::from(score_line),
            ]
        }
        Err(e) => vec![Line::from(e.clone()).style(Style::new().fg(Color::Red))],
    };

    frame.render_widget(
        Paragraph::new(lines).block(Block::bordered().title(" Red actual ")),
        info_area,
    );

    if app.scanning {
        let label = format!(
            "{} {}/{} ",
            app.phase.label(),
            app.progress.0,
            app.progress.1
        );
        let gauge = LineGauge::default()
            .filled_style(Style::new().fg(Color::Cyan))
            .unfilled_style(Style::new().fg(Color::DarkGray))
            .ratio(app.progress_ratio())
            .label(label);
        frame.render_widget(gauge, gauge_area);
    }

    let [list_area, details_area] =
        Layout::horizontal([Constraint::Percentage(35), Constraint::Percentage(65)])
            .areas(content_area);

    draw_device_list(frame, app, list_area);
    draw_device_details(frame, app, details_area);
}

fn draw_device_list(frame: &mut Frame, app: &mut App, area: Rect) {
    let title = if app.scanning {
        format!(
            " {} {} ({}) ",
            spinner(app.spinner_frame),
            app.phase.label(),
            app.devices.len()
        )
    } else {
        match app.scan_time {
            Some(t) => format!(
                " Dispositivos ({}) · {:.1}s ",
                app.devices.len(),
                t.as_secs_f32()
            ),
            None => format!(" Dispositivos ({}) ", app.devices.len()),
        }
    };

    let items: Vec<ListItem> = app
        .devices
        .iter()
        .map(|d| {
            let ip_style = if d.is_gateway {
                Style::new().fg(Color::Blue).add_modifier(Modifier::BOLD)
            } else if d.is_self {
                Style::new().fg(Color::Green).add_modifier(Modifier::BOLD)
            } else {
                Style::new()
            };
            let type_style = if d.is_self {
                Style::new().fg(Color::Green).add_modifier(Modifier::BOLD)
            } else if d.is_gateway {
                Style::new().fg(Color::Blue).add_modifier(Modifier::BOLD)
            } else {
                Style::new()
            };
            ListItem::new(Line::from(vec![
                Span::styled(d.ip.to_string(), ip_style),
                Span::raw(" ["),
                Span::styled(d.device_type.label().to_string(), type_style),
                Span::raw("]"),
            ]))
        })
        .collect();

    let list = List::new(items)
        .block(Block::bordered().title(title))
        .highlight_symbol("▶ ")
        .highlight_style(Style::new().bg(Color::Rgb(45, 50, 60)));

    frame.render_stateful_widget(list, area, &mut app.device_state);
}
fn draw_device_details(frame: &mut Frame, app: &App, area: Rect) {
    let Some(index) = app.device_state.selected() else {
        draw_placeholder(frame, area, " Detalles ", "No hay dispositivos");
        return;
    };

    let Some(device) = app.devices.get(index) else {
        return;
    };

    let ports = if device.ports.is_empty() {
        "—".to_string()
    } else {
        device
            .ports
            .iter()
            .map(|p| format!("{} ({})", p.port, p.service))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let rtt = device
        .rtt
        .map(|r| format!("{} ms", r.as_millis()))
        .unwrap_or_else(|| "—".to_string());

    let lines = vec![
        Line::from(format!("IP: {}", device.ip)),
        Line::from(format!("Tipo: {}", device.device_type.label())),
        Line::from(format!("Sistema operativo: {}", device.os.label())),
        Line::from(format!(
            "Hostname: {}",
            device.hostname.as_deref().unwrap_or("—")
        )),
        Line::from(format!(
            "Fabricante: {}",
            device.vendor.as_deref().unwrap_or("—")
        )),
        Line::from(format!("MAC: {}", device.mac.as_deref().unwrap_or("—"))),
        Line::from(format!("Latencia: {}", rtt)),
        Line::from(""),
        Line::from("Puertos abiertos:"),
        Line::from(ports),
    ];

    frame.render_widget(
        Paragraph::new(lines).block(Block::bordered().title(" Detalles ")),
        area,
    );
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
