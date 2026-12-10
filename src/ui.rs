use crate::bandwidth::fmt_rate;
use crate::{
    app::{App, Tab},
    fingerprint::DeviceType,
    scanner::Device,
    // scanner::Device,
    security::Severity,
};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, LineGauge, List, ListItem, Paragraph, Row, Sparkline, Table, Tabs},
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
        .block(Block::bordered().title(" NetCrab ---> Develop by Billy.Studio "))
        .highlight_style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD));
    frame.render_widget(tabs, header);

    match app.tab {
        Tab::Devices => draw_devices(frame, app, body),
        Tab::Alerts => draw_alerts(frame, app, body),
        Tab::Bandwidth => draw_bandwidth(frame, app, body),
        Tab::Topology => draw_topology(frame, app, body),
    }

    let (footer_text, footer_style) = if let Some((msg, _)) = &app.status {
        let color = if msg.starts_with('✓') {
            Color::Green
        } else if msg.starts_with('✗') {
            Color::Red
        } else {
            Color::Yellow
        };
        (
            msg.clone(),
            Style::new().fg(color).add_modifier(Modifier::BOLD),
        )
    } else {
        (
        "q salir · r reescanear · 1-4 pestañas · ←/→ pestañas · ↑/↓ seleccionar · e JSON · i PNG"
            .to_string(),
        Style::new().fg(Color::DarkGray),
    )
    };

    let help = Paragraph::new(footer_text).style(footer_style);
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

fn draw_placeholder(frame: &mut Frame, area: Rect, title: &str, text: &str) {
    let p = Paragraph::new(text).block(Block::bordered().title(title.to_string()));
    frame.render_widget(p, area);
}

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
            let mut spans = vec![
                Span::styled(d.ip.to_string(), ip_style),
                Span::raw(" ["),
                Span::styled(d.device_type.label().to_string(), type_style),
                Span::raw("]"),
            ];

            if let Some(host) = d.hostname.as_deref().filter(|h| !h.is_empty()) {
                spans.push(Span::raw(" "));
                spans.push(Span::styled(
                    format!("({host})"),
                    Style::new().fg(Color::DarkGray),
                ));
            }
            ListItem::new(Line::from(spans))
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

    let vendor_lines = match device.vendor.as_ref() {
        Some(v) => vec![
            Line::from(format!("Fabricante: {}", v.company)),
            Line::from(format!("País: {}", v.country.as_deref().unwrap_or("—"))),
            Line::from(format!(
                "Bloque MAC: {}",
                v.block_size.as_deref().unwrap_or("—")
            )),
            Line::from(format!(
                "MAC aleatoria: {}",
                if v.is_private { "Sí" } else { "No" }
            )),
            Line::from(format!(
                "Dirección: {}",
                v.address.as_deref().unwrap_or("—")
            )),
        ],
        None => vec![Line::from("Fabricante: —")],
    };

    let vlan = app
        .network
        .as_ref()
        .ok()
        .and_then(|i| i.subnets.iter().find(|s| s.network == device.subnet))
        .map(|s| s.name.as_str())
        .unwrap_or("—");

    let mut lines = vec![
        Line::from(format!("IP: {}", device.ip)),
        Line::from(format!("VLAN: {}", vlan)),
        Line::from(format!("Tipo: {}", device.device_type.label())),
        Line::from(format!("Sistema operativo: {}", device.os.label())),
        Line::from(format!(
            "Hostname: {}",
            device.hostname.as_deref().unwrap_or("—")
        )),
    ];
    lines.extend(vendor_lines);
    lines.push(Line::from(format!(
        "MAC: {}",
        device.mac.as_deref().unwrap_or("—")
    )));
    lines.push(Line::from(format!("Latencia: {}", rtt)));
    lines.push(Line::from(""));
    lines.push(Line::from("Puertos abiertos:"));
    lines.push(Line::from(ports));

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

fn draw_topology(frame: &mut Frame, app: &App, area: Rect) {
    // Cabecera con resumen de la red
    let [header, grid] = Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).areas(area);

    let gateway_str = app
        .network
        .as_ref()
        .ok()
        .and_then(|n| n.gateway)
        .map(|g| g.to_string())
        .unwrap_or_else(|| "—".to_string());

    let counts = (
        app.devices
            .iter()
            .filter(|d| {
                matches!(
                    d.device_type,
                    DeviceType::Router | DeviceType::Nas | DeviceType::Printer
                )
            })
            .count(),
        app.devices
            .iter()
            .filter(|d| matches!(d.device_type, DeviceType::Camera | DeviceType::IoT))
            .count(),
        app.devices
            .iter()
            .filter(|d| {
                matches!(
                    d.device_type,
                    DeviceType::Mac
                        | DeviceType::WindowsPc
                        | DeviceType::LinuxServer
                        | DeviceType::Phone
                )
            })
            .count(),
        app.devices
            .iter()
            .filter(|d| matches!(d.device_type, DeviceType::Unknown))
            .count(),
    );

    let header_text = format!(
        "Gateway: {}  │  {} dispositivos  │  {} infra · {} IoT · {} equipos · {} desconocidos",
        gateway_str,
        app.devices.len(),
        counts.0,
        counts.1,
        counts.2,
        counts.3
    );
    frame.render_widget(
        Paragraph::new(header_text)
            .style(Style::new().fg(Color::Cyan))
            .block(Block::bordered().title(" Topología lógica ")),
        header,
    );

    // Grid 2x2
    let [top, bottom] =
        Layout::vertical([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(grid);
    let [tl, tr] =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(top);
    let [bl, br] =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(bottom);

    draw_topology_group(
        frame,
        app,
        tl,
        " Infraestructura (Router · NAS · Impresora) ",
        |d| {
            matches!(
                d.device_type,
                DeviceType::Router | DeviceType::Nas | DeviceType::Printer
            )
        },
    );
    draw_topology_group(frame, app, tr, " IoT · Cámaras ", |d| {
        matches!(d.device_type, DeviceType::Camera | DeviceType::IoT)
    });
    draw_topology_group(
        frame,
        app,
        bl,
        " Equipos (Mac · Windows · Linux · Móvil) ",
        |d| {
            matches!(
                d.device_type,
                DeviceType::Mac
                    | DeviceType::WindowsPc
                    | DeviceType::LinuxServer
                    | DeviceType::Phone
            )
        },
    );
    draw_topology_group(frame, app, br, " Desconocidos ", |d| {
        matches!(d.device_type, DeviceType::Unknown)
    });
}

fn draw_topology_group<F>(frame: &mut Frame, app: &App, area: Rect, title: &str, filter: F)
where
    F: Fn(&Device) -> bool,
{
    let matching: Vec<&Device> = app.devices.iter().filter(|d| filter(d)).collect();

    let lines: Vec<Line> = matching
        .iter()
        .map(|d| {
            // Colores: gateway azul, self verde, resto según tipo
            let style = if d.is_gateway {
                Style::new().fg(Color::Blue).add_modifier(Modifier::BOLD)
            } else if d.is_self {
                Style::new().fg(Color::Green).add_modifier(Modifier::BOLD)
            } else {
                match d.device_type {
                    DeviceType::Camera | DeviceType::IoT => Style::new().fg(Color::Magenta),
                    DeviceType::Nas | DeviceType::Printer => Style::new().fg(Color::Yellow),
                    DeviceType::Phone => Style::new().fg(Color::LightCyan),
                    _ => Style::new().fg(Color::White),
                }
            };

            let marker = if d.is_self {
                "★"
            } else if d.is_gateway {
                "◆"
            } else {
                "●"
            };

            // Etiqueta: hostname si existe, si no el tipo, si no "?"
            let label = d
                .hostname
                .as_deref()
                .or(Some(d.device_type.label()))
                .unwrap_or("?");

            Line::from(vec![
                Span::styled(format!("{} ", marker), style),
                Span::styled(format!("{:<15}", d.ip.to_string()), style),
                Span::styled(
                    format!("{:<10}", d.device_type.label()),
                    Style::new().fg(Color::DarkGray),
                ),
                Span::styled(label.to_string(), style),
            ])
        })
        .collect();

    let block = Block::bordered().title(title);

    if lines.is_empty() {
        frame.render_widget(
            Paragraph::new("(vacío)")
                .style(Style::new().fg(Color::DarkGray))
                .block(block),
            area,
        );
    } else {
        frame.render_widget(Paragraph::new(lines).block(block), area);
    }
}

fn draw_bandwidth(frame: &mut Frame, app: &mut App, area: Rect) {
    let [top, bottom] = Layout::vertical([Constraint::Length(12), Constraint::Min(0)]).areas(area);

    // Tabla de interfaces
    let rows: Vec<Row> = app
        .bandwidth
        .interfaces
        .iter()
        .map(|i| {
            Row::new(vec![
                i.name.clone(),
                fmt_rate(i.rx_rate),
                fmt_rate(i.tx_rate),
                format!("{}", i.rx_total),
                format!("{}", i.tx_total),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(20),
            Constraint::Length(14),
            Constraint::Length(14),
            Constraint::Length(14),
            Constraint::Length(14),
        ],
    )
    .header(Row::new(vec![
        "Interfaz",
        "↓ Ahora",
        "↑ Ahora",
        "↓ Total",
        "↑ Total",
    ]))
    .block(Block::bordered().title(" Ancho de banda "));
    frame.render_widget(table, top);

    // Sparklines de historial (últimos 60 s)
    let [rx_area, tx_area] =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(bottom);
    let rx: Vec<u64> = app.bandwidth.rx_history.iter().copied().collect();
    let tx: Vec<u64> = app.bandwidth.tx_history.iter().copied().collect();
    let rx_spark = Sparkline::default()
        .block(Block::bordered().title(" ↓ Descarga (60 s) "))
        .data(&rx)
        .style(Style::new().fg(Color::Cyan));
    let tx_spark = Sparkline::default()
        .block(Block::bordered().title(" ↑ Subida (60 s) "))
        .data(&tx)
        .style(Style::new().fg(Color::Green));
    frame.render_widget(rx_spark, rx_area);
    frame.render_widget(tx_spark, tx_area);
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
