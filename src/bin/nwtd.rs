#[path = "../dhcp.rs"]
mod dhcp;

use futures::stream::TryStreamExt;
use nwt::{
    config_path_for, DaemonRequest, DaemonResponse, EthInterface, SavedConfig, SavedWifi,
    WifiNetwork, SOCKET_PATH,
};
use rtnetlink::{new_connection, LinkMessageBuilder, LinkUnspec};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let _ = fs::create_dir_all("/run/nwt");
    if Path::new(SOCKET_PATH).exists() {
        let _ = fs::remove_file(SOCKET_PATH);
    }

    let listener = UnixListener::bind(SOCKET_PATH)?;
    fs::set_permissions(SOCKET_PATH, fs::Permissions::from_mode(0o666))?;

    println!("Network Thingy version 0.1.0 started on {SOCKET_PATH}");

    tokio::spawn(auto_connect_on_boot());
    for stream in listener.incoming().flatten() {
        handle_client(stream).await;
    }
    Ok(())
}

async fn handle_client(mut stream: UnixStream) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }

    let resp = match serde_json::from_str::<DaemonRequest>(&line) {
        Ok(req) => process_request(req).await,
        Err(e) => DaemonResponse {
            ok: false,
            message: format!("Bad request: {e}"),
            wifi_list: None,
            eth_list: None,
        },
    };

    if let Ok(out) = serde_json::to_string(&resp) {
        let _ = writeln!(stream, "{out}");
        let _ = stream.flush();
    }
}

fn detect_wifi_iface() -> Option<String> {
    fs::read_dir("/sys/class/net")
        .ok()?
        .flatten()
        .find_map(|e| {
            if e.path().join("wireless").exists() {
                Some(e.file_name().to_string_lossy().to_string())
            } else {
                None
            }
        })
}

async fn set_link_up(iface_name: &str, up: bool) -> Result<(), String> {
    let (connection, handle, _) = new_connection().map_err(|e| e.to_string())?;
    tokio::spawn(connection);

    let mut links = handle
        .link()
        .get()
        .match_name(iface_name.to_string())
        .execute();
    if let Some(link) = links.try_next().await.map_err(|e| e.to_string())? {
        let builder = LinkMessageBuilder::<LinkUnspec>::new().index(link.header.index);
        let msg = if up {
            builder.up().build()
        } else {
            builder.down().build()
        };
        handle
            .link()
            .set(msg)
            .execute()
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn process_request(req: DaemonRequest) -> DaemonResponse {
    match req {
        DaemonRequest::Status => {
            let mut summary = Vec::new();
            if let Ok(entries) = fs::read_dir("/sys/class/net") {
                for e in entries.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    if name == "lo" {
                        continue;
                    }
                    let oper = fs::read_to_string(e.path().join("operstate"))
                        .unwrap_or_else(|_| "unknown".into());
                    summary.push(format!("{:<10} [{}]", name, oper.trim()));
                }
            }
            DaemonResponse {
                ok: true,
                message: summary.join("\n"),
                wifi_list: None,
                eth_list: None,
            }
        }
        DaemonRequest::ScanWifi => {
            let Some(iface) = detect_wifi_iface() else {
                return DaemonResponse {
                    ok: false,
                    message: "No wireless interface detected".into(),
                    wifi_list: Some(vec![]),
                    eth_list: None,
                };
            };
            let _ = set_link_up(&iface, true).await;
            let nets = scan_iw(&iface);
            DaemonResponse {
                ok: true,
                message: "ok".into(),
                wifi_list: Some(nets),
                eth_list: None,
            }
        }
        DaemonRequest::ListEth => DaemonResponse {
            ok: true,
            message: "ok".into(),
            wifi_list: None,
            eth_list: Some(list_eth_real()),
        },
        DaemonRequest::ConnectWifi {
            ssid,
            password,
            user_home,
        } => {
            let Some(iface) = detect_wifi_iface() else {
                return DaemonResponse {
                    ok: false,
                    message: "No wireless card found".into(),
                    wifi_list: None,
                    eth_list: None,
                };
            };

            let pass = password
                .unwrap_or_else(|| lookup_saved_password(&user_home, &ssid).unwrap_or_default());
            save_wifi_profile(&user_home, &ssid, &pass);

            let _ = Command::new("pkill")
                .args(["-f", "wpa_supplicant.*/run/nwt/wpa.conf"])
                .status();
            let _ = set_link_up(&iface, true).await;

            let conf_path = "/run/nwt/wpa.conf";
            let mut wpa_conf = String::from("ctrl_interface=/run/wpa_supplicant\n");
            wpa_conf += &if pass.is_empty() {
                format!("network={{\n\tssid=\"{ssid}\"\n\tkey_mgmt=NONE\n}}\n")
            } else {
                Command::new("wpa_passphrase")
                    .args([&ssid, &pass])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                    .unwrap_or_default()
            };

            if fs::write(conf_path, wpa_conf).is_err() {
                return DaemonResponse {
                    ok: false,
                    message: "Failed to write /run/nwt/wpa.conf (start nwtd as root)".into(),
                    wifi_list: None,
                    eth_list: None,
                };
            }

            let started = Command::new("wpa_supplicant")
                .args(["-B", "-i", &iface, "-c", conf_path])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());

            if !started {
                return DaemonResponse {
                    ok: false,
                    message: format!("wpa_supplicant failed on {iface}"),
                    wifi_list: None,
                    eth_list: None,
                };
            }

            // Esperar brevemente la asociación WPA2/3 antes de pedir DHCPv4 en Rust
            let mut associated = false;
            for _ in 0..24 {
                if let Ok(o) = Command::new("wpa_cli")
                    .args(["-p", "/run/wpa_supplicant", "-i", &iface, "status"])
                    .output()
                {
                    if String::from_utf8_lossy(&o.stdout).contains("wpa_state=COMPLETED") {
                        associated = true;
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            if !associated {
                return DaemonResponse {
                    ok: false,
                    message: format!("WPA handshake timed out on {iface} (wrong password?)"),
                    wifi_list: None,
                    eth_list: None,
                };
            }

            let iface_clone = iface.clone();
            let lease_res = tokio::task::spawn_blocking(move || dhcp::obtain_lease(&iface_clone))
                .await
                .unwrap_or_else(|e| Err(e.to_string()));

            match lease_res {
                Ok(lease) => match dhcp::apply_lease(&iface, &lease).await {
                    Ok(_) => {
                        save_autoconnect("wifi", &ssid, &pass);
                        DaemonResponse {
                        ok: true,
                        message: format!(
                            "Connected to '{ssid}' on {iface} (IP: {}/{})",
                            lease.ip, lease.prefix
                        ),
                        wifi_list: None,
                        eth_list: None,
                    }
                    },
                    Err(e) => DaemonResponse {
                        ok: false,
                        message: e,
                        wifi_list: None,
                        eth_list: None,
                    },
                },
                Err(e) => DaemonResponse {
                    ok: false,
                    message: format!("Wi-Fi associated, but DHCP failed: {e}"),
                    wifi_list: None,
                    eth_list: None,
                },
            }
        }
        DaemonRequest::ConnectEth { iface } => {
            let _ = set_link_up(&iface, true).await;
            let iface_clone = iface.clone();
            let lease_res = tokio::task::spawn_blocking(move || dhcp::obtain_lease(&iface_clone))
                .await
                .unwrap_or_else(|e| Err(e.to_string()));

            match lease_res {
                Ok(lease) => match dhcp::apply_lease(&iface, &lease).await {
                    Ok(_) => {
                        save_autoconnect("eth", &iface, "");
                        DaemonResponse {
                        ok: true,
                        message: format!(
                            "Connected Ethernet '{iface}' (IP: {}/{})",
                            lease.ip, lease.prefix
                        ),
                        wifi_list: None,
                        eth_list: None,
                    }
                    },
                    Err(e) => DaemonResponse {
                        ok: false,
                        message: e,
                        wifi_list: None,
                        eth_list: None,
                    },
                },
                Err(e) => DaemonResponse {
                    ok: false,
                    message: format!("Ethernet DHCP failed on '{iface}': {e}"),
                    wifi_list: None,
                    eth_list: None,
                },
            }
        }
        DaemonRequest::Disconnect => {
            let _ = Command::new("pkill")
                .args(["-f", "wpa_supplicant.*/run/nwt/wpa.conf"])
                .status();
            if let Some(wifi) = detect_wifi_iface() {
                let _ = dhcp::flush_interface(&wifi).await;
            }
            for eth in list_eth_real() {
                let _ = dhcp::flush_interface(&eth.name).await;
            }
            DaemonResponse {
                ok: true,
                message: "All standalone interfaces disconnected & IPs flushed.".into(),
                wifi_list: None,
                eth_list: None,
            }
        }
        DaemonRequest::ClearData { user_home } => {
            let path = config_path_for(&user_home);
            if path.exists() {
                let _ = fs::remove_file(&path);
            }
            let _ = fs::remove_file("/run/nwt/wpa.conf");
            let _ = fs::remove_file(AUTOCONNECT_PATH);
            DaemonResponse {
                ok: true,
                message: "All saved network data erased.".into(),
                wifi_list: None,
                eth_list: None,
            }
        }
    }
}
fn scan_iw(iface: &str) -> Vec<WifiNetwork> {
    let out = Command::new("iw").args(["dev", iface, "scan"]).output().ok().filter(|o| !o.stdout.is_empty()).or_else(|| Command::new("iw").args(["dev", iface, "scan", "dump"]).output().ok()).ok_or(std::io::Error::other("scan"));
    let mut nets = Vec::new();
    let Ok(o) = out else { return nets };
    let text = String::from_utf8_lossy(&o.stdout);
    let mut cur_bssid = String::new();
    let mut cur_ssid = String::new();
    let mut cur_sig: u8 = 0;
    let mut cur_freq = String::new();
    let mut cur_sec = "OPEN".to_string();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("BSS ") {
            if !cur_ssid.is_empty() {
                nets.push(WifiNetwork {
                    ssid: cur_ssid.clone(),
                    bssid: cur_bssid.clone(),
                    signal: cur_sig,
                    security: cur_sec.clone(),
                    freq: cur_freq.clone(),
                });
            }
            cur_bssid = trimmed
                .strip_prefix("BSS ")
                .and_then(|s| s.split('(').next())
                .unwrap_or("")
                .trim()
                .to_string();
            cur_ssid.clear();
            cur_sec = "OPEN".into();
        } else if let Some(s) = trimmed.strip_prefix("SSID: ") {
            cur_ssid = s.trim().to_string();
        } else if let Some(f) = trimmed.strip_prefix("freq: ") {
            cur_freq = format!("{} MHz", f.trim());
        } else if let Some(sig) = trimmed.strip_prefix("signal: ") {
            let dbm: f32 = sig
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(-90.0);
            cur_sig = ((dbm + 100.0) * 2.0).clamp(0.0, 100.0) as u8;
        } else if trimmed.starts_with("RSN:") || trimmed.starts_with("WPA:") {
            cur_sec = "WPA2/3".into();
        }
    }
    if !cur_ssid.is_empty() {
        nets.push(WifiNetwork {
            ssid: cur_ssid,
            bssid: cur_bssid,
            signal: cur_sig,
            security: cur_sec,
            freq: cur_freq,
        });
    }
    nets
}
fn list_eth_real() -> Vec<EthInterface> {
    let mut list = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "lo" || entry.path().join("wireless").exists() {
                continue;
            }
            let carrier = fs::read_to_string(entry.path().join("carrier"))
                .map(|c| c.trim() == "1")
                .unwrap_or(false);
            let speed = fs::read_to_string(entry.path().join("speed"))
                .map(|s| format!("{}Mb/s", s.trim()))
                .unwrap_or_else(|_| "unknown".into());
            list.push(EthInterface {
                name,
                carrier,
                speed,
            });
        }
    }
    list
}
fn lookup_saved_password(user_home: &str, ssid: &str) -> Option<String> {
    let content = fs::read_to_string(config_path_for(user_home)).ok()?;
    let cfg: SavedConfig = toml::from_str(&content).ok()?;
    cfg.networks
        .into_iter()
        .find(|n| n.ssid == ssid)
        .map(|n| n.password)
}
fn save_wifi_profile(user_home: &str, ssid: &str, password: &str) {
    let path = config_path_for(user_home);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut cfg: SavedConfig = fs::read_to_string(&path)
        .ok()
        .and_then(|c| toml::from_str(&c).ok())
        .unwrap_or_default();
    cfg.networks.retain(|n| n.ssid != ssid);
    cfg.networks.push(SavedWifi {
        ssid: ssid.to_string(),
        password: password.to_string(),
    });
    if let Ok(serialized) = toml::to_string_pretty(&cfg) {
        let _ = fs::write(path, serialized);
    }
}


const AUTOCONNECT_PATH: &str = "/etc/nwt/autoconnect.toml";

fn save_autoconnect(kind: &str, target: &str, password: &str) {
    let _ = fs::create_dir_all("/etc/nwt");
    let content = format!("kind = \"{kind}\"\ntarget = \"{target}\"\npassword = \"{password}\"\n");
    let _ = fs::write(AUTOCONNECT_PATH, content);
}

async fn auto_connect_on_boot() {
    let Ok(raw) = fs::read_to_string(AUTOCONNECT_PATH) else {
        return;
    };
    let Ok(val) = raw.parse::<toml::Table>() else {
        return;
    };
    let kind = val.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let target = val.get("target").and_then(|v| v.as_str()).unwrap_or("");
    let password = val.get("password").and_then(|v| v.as_str()).unwrap_or("");

    if target.is_empty() {
        return;
    }

    tokio::time::sleep(Duration::from_secs(2)).await;

    match kind {
        "wifi" => {
            println!("nwtd: auto-connecting Wi-Fi '{target}'...");
            let _ = process_request(DaemonRequest::ConnectWifi {
                ssid: target.to_string(),
                password: if password.is_empty() { None } else { Some(password.to_string()) },
                user_home: String::new(),
            }).await;
        }
        "eth" => {
            println!("nwtd: auto-connecting Ethernet '{target}'...");
            let _ = process_request(DaemonRequest::ConnectEth {
                iface: target.to_string(),
            }).await;
        }
        _ => {}
    }
}
