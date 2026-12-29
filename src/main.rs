mod audit;

use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use nwt::{send_request, user_home_dir, DaemonRequest, EthInterface, WifiNetwork};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph},
    Terminal,
};
use std::{
    env,
    io::{self, BufRead, Write},
};

#[derive(Clone, Copy, PartialEq)]
enum NetMedium {
    Wlan,
    Eth,
}

enum LyStep {
    SelectMedium,
    SelectTarget,
    EnterPassword,
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();

    match args.first().map(|s| s.as_str()) {
        Some("sh") => run_nwt_shell().await,
        Some("connect") => run_ly_connect_tui(),
        Some("disconnect") => {
            cmd_disconnect();
            Ok(())
        }
        Some("status") => {
            cmd_status();
            Ok(())
        }
        _ => {
            println!("All commands available on nwt sh.");
            Ok(())
        }
    }
}

fn cmd_status() {
    match send_request(&DaemonRequest::Status) {
        Ok(r) => println!("{}", r.message),
        Err(e) => eprintln!("{e}"),
    }
}

fn cmd_disconnect() {
    match send_request(&DaemonRequest::Disconnect) {
        Ok(r) => println!("{}", r.message),
        Err(e) => eprintln!("{e}"),
    }
}

fn cmd_cleardata() {
    print!("Erase all saved networks and passwords? [y/N]: ");
    let _ = io::stdout().flush();
    let mut ans = String::new();
    if io::stdin().lock().read_line(&mut ans).is_ok() {
        if matches!(ans.trim().to_lowercase().as_str(), "y" | "yes" | "s" | "si") {
            match send_request(&DaemonRequest::ClearData {
                user_home: user_home_dir(),
            }) {
                Ok(r) => println!("{}", r.message),
                Err(e) => eprintln!("{e}"),
            }
        } else {
            println!("Cancelled.");
        }
    }
}

async fn run_nwt_shell() -> io::Result<()> {
    println!("nwt shell — type 'help' for network & audit commands.");
    let stdin = io::stdin();

    loop {
        print!("nwt> ");
        io::stdout().flush()?;

        let mut line = String::new();
        if stdin.lock().read_line(&mut line)? == 0 {
            println!();
            break;
        }

        let parts: Vec<&str> = line.trim().split_whitespace().collect();
        match parts.as_slice() {
            [] => continue,
            ["status"] => cmd_status(),
            ["connect"] => {
                if let Err(e) = run_ly_connect_tui() {
                    eprintln!("TUI error: {e}");
                }
            }
            ["disconnect"] => cmd_disconnect(),
            ["cleardata"] => cmd_cleardata(),
            ["scan"] => match send_request(&DaemonRequest::ScanWifi) {
                Ok(r) => {
                    println!("SSID                 BSSID               SIG   FREQ       SEC");
                    println!("------------------------------------------------------------------");
                    for w in r.wifi_list.unwrap_or_default() {
                        println!(
                            "{:<20} {:<19} {:>3}%  {:<10} {}",
                            w.ssid, w.bssid, w.signal, w.freq, w.security
                        );
                    }
                }
                Err(e) => eprintln!("{e}"),
            },
            ["devices"] | ["arp"] => audit::lan_devices(),
            ["routes"] => audit::show_routes(),
            ["traffic"] => audit::traffic_stats(),
            ["dns", domain] => audit::check_dns(domain),
            ["ports", target] => audit::scan_ports(target).await,
            ["help"] => {
                println!("Connection commands:");
                println!("  status           Show active interfaces & IPs");
                println!("  connect          Minimal ly-style TUI to connect (wlan / eth)");
                println!("  disconnect       Disconnect active network");
                println!("  cleardata        Erase saved Wi-Fi profiles");
                println!("Audit & diagnostic commands:");
                println!("  scan             Detailed Wi-Fi scan (BSSID, signal, freq, security)");
                println!("  devices | arp    List LAN devices from ARP table");
                println!("  ports <host>     Fast async TCP port scan on local host");
                println!("  dns <domain>     Measure DNS lookup time & IPs");
                println!("  routes           Show clean routing table");
                println!("  traffic          Show RX/TX byte & packet counters");
                println!("  exit             Leave nwt sh");
            }
            ["exit"] | ["quit"] => break,
            _ => println!("Unknown command. Type 'help'."),
        }
    }
    Ok(())
}

fn centered_box(width: u16, height: u16, area: Rect) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Fill(1),
            Constraint::Length(height),
            Constraint::Fill(1),
        ])
        .split(area);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Fill(1),
            Constraint::Length(width),
            Constraint::Fill(1),
        ])
        .split(v[1])[1]
}

fn signal_bars(sig: u8) -> &'static str {
    match sig {
        75..=100 => "▂▄▆█",
        50..=74 => "▂▄▆_",
        25..=49 => "▂▄__",
        _ => "▂___",
    }
}

fn run_ly_connect_tui() -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut step = LyStep::SelectMedium;
    let mut medium = NetMedium::Wlan;
    let mut list_state = ListState::default();
    list_state.select(Some(0));
    let mut password = String::new();
    let mut result_msg: Option<String> = None;

    let mut wlan_items: Vec<WifiNetwork> = Vec::new();
    let mut eth_items: Vec<EthInterface> = Vec::new();

    loop {
        terminal.draw(|f| {
            let box_area = centered_box(52, 13, f.area());
            let block = Block::default()
                .title(" nwt connect ")
                .title_alignment(Alignment::Center)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Gray));
            let inner = block.inner(box_area);
            f.render_widget(block, box_area);

            match step {
                LyStep::SelectMedium => {
                    let text = match medium {
                        NetMedium::Wlan => "\n   interface:  <  wlan  >\n\n   [←/→] switch   [Enter] ok   [Esc] quit",
                        NetMedium::Eth => "\n   interface:  <   eth  >\n\n   [←/→] switch   [Enter] ok   [Esc] quit",
                    };
                    f.render_widget(Paragraph::new(text).alignment(Alignment::Center), inner);
                }
                LyStep::SelectTarget => {
                    let items: Vec<ListItem> = if medium == NetMedium::Wlan {
                        if wlan_items.is_empty() {
                            vec![ListItem::new("  No Wi-Fi networks found (is nwtd running?)")]
                        } else {
                            wlan_items
                                .iter()
                                .map(|w| {
                                    ListItem::new(format!(
                                        "{:<18} [{:<6}] {}",
                                        w.ssid,
                                        w.security,
                                        signal_bars(w.signal)
                                    ))
                                })
                                .collect()
                        }
                    } else if eth_items.is_empty() {
                        vec![ListItem::new("  No Ethernet interfaces found")]
                    } else {
                        eth_items
                            .iter()
                            .map(|e| {
                                let state = if e.carrier { "LINK UP" } else { "NO CABLE" };
                                ListItem::new(format!("{:<14} [{} - {}]", e.name, state, e.speed))
                            })
                            .collect()
                    };

                    let list = List::new(items)
                        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
                        .highlight_symbol("> ");
                    f.render_stateful_widget(list, inner, &mut list_state);
                }
                LyStep::EnterPassword => {
                    let masked = "*".repeat(password.len());
                    let ssid = wlan_items
                        .get(list_state.selected().unwrap_or(0))
                        .map(|w| w.ssid.as_str())
                        .unwrap_or("");
                    let text = format!(
                        "\n   network:  {ssid}\n   password: {masked}\n\n   [Enter] connect (blank = saved)   [Esc] back"
                    );
                    f.render_widget(Paragraph::new(text), inner);
                }
            }
        })?;

        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match step {
                LyStep::SelectMedium => match key.code {
                    KeyCode::Left | KeyCode::Right | KeyCode::Tab => {
                        medium = if medium == NetMedium::Wlan {
                            NetMedium::Eth
                        } else {
                            NetMedium::Wlan
                        };
                    }
                    KeyCode::Enter => {
                        if medium == NetMedium::Wlan {
                            wlan_items = send_request(&DaemonRequest::ScanWifi)
                                .ok()
                                .and_then(|r| r.wifi_list)
                                .unwrap_or_default();
                        } else {
                            eth_items = send_request(&DaemonRequest::ListEth)
                                .ok()
                                .and_then(|r| r.eth_list)
                                .unwrap_or_default();
                        }
                        list_state.select(Some(0));
                        step = LyStep::SelectTarget;
                    }
                    KeyCode::Esc | KeyCode::Char('q') => break,
                    _ => {}
                },
                LyStep::SelectTarget => {
                    let len = if medium == NetMedium::Wlan {
                        wlan_items.len()
                    } else {
                        eth_items.len()
                    };
                    match key.code {
                        KeyCode::Up | KeyCode::Char('k') if len > 0 => {
                            let i = list_state.selected().unwrap_or(0);
                            list_state.select(Some(if i == 0 { len - 1 } else { i - 1 }));
                        }
                        KeyCode::Down | KeyCode::Char('j') if len > 0 => {
                            let i = list_state.selected().unwrap_or(0);
                            list_state.select(Some((i + 1) % len));
                        }
                        KeyCode::Enter if len > 0 => {
                            let idx = list_state.selected().unwrap_or(0);
                            if medium == NetMedium::Eth {
                                let iface = eth_items[idx].name.clone();
                                result_msg = Some(
                                    send_request(&DaemonRequest::ConnectEth { iface })
                                        .map(|r| r.message)
                                        .unwrap_or_else(|e| e),
                                );
                                break;
                            } else if wlan_items[idx].security == "OPEN" {
                                let ssid = wlan_items[idx].ssid.clone();
                                result_msg = Some(
                                    send_request(&DaemonRequest::ConnectWifi {
                                        ssid,
                                        password: None,
                                        user_home: user_home_dir(),
                                    })
                                    .map(|r| r.message)
                                    .unwrap_or_else(|e| e),
                                );
                                break;
                            } else {
                                password.clear();
                                step = LyStep::EnterPassword;
                            }
                        }
                        KeyCode::Esc => step = LyStep::SelectMedium,
                        _ => {}
                    }
                }
                LyStep::EnterPassword => match key.code {
                    KeyCode::Char(c) => password.push(c),
                    KeyCode::Backspace => {
                        password.pop();
                    }
                    KeyCode::Enter => {
                        let idx = list_state.selected().unwrap_or(0);
                        let ssid = wlan_items[idx].ssid.clone();
                        let pass_opt = if password.is_empty() {
                            None
                        } else {
                            Some(password.clone())
                        };
                        result_msg = Some(
                            send_request(&DaemonRequest::ConnectWifi {
                                ssid,
                                password: pass_opt,
                                user_home: user_home_dir(),
                            })
                            .map(|r| r.message)
                            .unwrap_or_else(|e| e),
                        );
                        break;
                    }
                    KeyCode::Esc => step = LyStep::SelectTarget,
                    _ => {}
                },
            }
        }
    }
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    if let Some(msg) = result_msg {
        println!("{msg}");
    }
    Ok(())
}
