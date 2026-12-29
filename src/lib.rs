use serde::{Deserialize, Serialize};
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
};

pub const SOCKET_PATH: &str = "/run/nwt/nwtd.sock";

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct WifiNetwork {
    pub ssid: String,
    pub bssid: String,
    pub signal: u8,
    pub security: String,
    pub freq: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct EthInterface {
    pub name: String,
    pub carrier: bool,
    pub speed: String,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum DaemonRequest {
    Status,
    ScanWifi,
    ListEth,
    ConnectWifi {
        ssid: String,
        password: Option<String>,
        user_home: String,
    },
    ConnectEth {
        iface: String,
    },
    Disconnect,
    ClearData {
        user_home: String,
    },
}

#[derive(Serialize, Deserialize, Debug)]
pub struct DaemonResponse {
    pub ok: bool,
    pub message: String,
    pub wifi_list: Option<Vec<WifiNetwork>>,
    pub eth_list: Option<Vec<EthInterface>>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct SavedConfig {
    pub networks: Vec<SavedWifi>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SavedWifi {
    pub ssid: String,
    pub password: String,
}

pub fn user_home_dir() -> String {
    std::env::var("HOME").unwrap_or_else(|_| "/tmp".into())
}

pub fn config_path_for(home: &str) -> PathBuf {
    PathBuf::from(home).join(".config/nwt/saved.toml")
}

pub fn send_request(req: &DaemonRequest) -> Result<DaemonResponse, String> {
    let mut stream = UnixStream::connect(SOCKET_PATH).map_err(|_| {
        "nwtd is not running. Start it with: sudo ./target/release/nwtd &".to_string()
    })?;

    let payload = serde_json::to_string(req).map_err(|e| e.to_string())?;
    writeln!(stream, "{payload}").map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| e.to_string())?;

    serde_json::from_str(&line).map_err(|e| format!("Invalid daemon response: {e}"))
}
