use std::{
    fs,
    net::{Ipv4Addr, ToSocketAddrs},
    time::{Duration, Instant},
};
use tokio::{net::TcpStream, time::timeout};

pub fn lan_devices() {
    println!("IP ADDRESS       MAC ADDRESS         INTERFACE");
    println!("----------------------------------------------");
    if let Ok(content) = fs::read_to_string("/proc/net/arp") {
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 6 && cols[3] != "00:00:00:00:00:00" {
                println!("{:<16} {:<19} {}", cols[0], cols[3], cols[5]);
            }
        }
    }
}

pub fn show_routes() {
    println!("IFACE      DESTINATION      GATEWAY          FLAGS");
    println!("----------------------------------------------------");
    if let Ok(content) = fs::read_to_string("/proc/net/route") {
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4 {
                let dest = parse_hex_ip(cols[1]);
                let gw = parse_hex_ip(cols[2]);
                println!("{:<10} {:<16} {:<16} {}", cols[0], dest, gw, cols[3]);
            }
        }
    }
}

fn parse_hex_ip(hex: &str) -> String {
    u32::from_str_radix(hex, 16)
        .map(|n| Ipv4Addr::from(u32::from_be(n)).to_string())
        .unwrap_or_else(|_| "0.0.0.0".into())
}

pub fn traffic_stats() {
    println!("IFACE        RX BYTES        TX BYTES        RX PKTS     TX PKTS");
    println!("------------------------------------------------------------------");
    if let Ok(content) = fs::read_to_string("/proc/net/dev") {
        for line in content.lines().skip(2) {
            if let Some((iface, rest)) = line.split_once(':') {
                let cols: Vec<&str> = rest.split_whitespace().collect();
                if cols.len() >= 10 {
                    println!(
                        "{:<12} {:<15} {:<15} {:<11} {}",
                        iface.trim(),
                        human_bytes(cols[0].parse().unwrap_or(0)),
                        human_bytes(cols[8].parse().unwrap_or(0)),
                        cols[1],
                        cols[9]
                    );
                }
            }
        }
    }
}

fn human_bytes(b: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut val = b as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < 3 {
        val /= 1024.0;
        idx += 1;
    }
    format!("{:.1} {}", val, UNITS[idx])
}

pub fn check_dns(domain: &str) {
    let start = Instant::now();
    match (domain, 80).to_socket_addrs() {
        Ok(addrs) => {
            let elapsed = start.elapsed().as_millis();
            println!("Resolved '{}' in {} ms:", domain, elapsed);
            for addr in addrs {
                println!("  -> {}", addr.ip());
            }
        }
        Err(e) => println!("DNS lookup failed for '{}': {}", domain, e),
    }
}

pub async fn scan_ports(target: &str) {
    let common_ports: &[u16] = &[
        21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 587, 993, 995, 1883, 3000, 3306, 5432,
        6379, 8000, 8080, 8443, 9000,
    ];

    println!("Scanning common TCP ports on '{}'...", target);
    let mut open = Vec::new();

    for &port in common_ports {
        let addr_str = format!("{target}:{port}");
        if let Ok(mut addrs) = addr_str.to_socket_addrs() {
            if let Some(sock_addr) = addrs.next() {
                if timeout(Duration::from_millis(250), TcpStream::connect(sock_addr))
                    .await
                    .is_ok_and(|r| r.is_ok())
                {
                    open.push(port);
                }
            }
        }
    }

    if open.is_empty() {
        println!("No common open TCP ports found on '{}'.", target);
    } else {
        println!("Open TCP ports on '{}': {:?}", target, open);
    }
}
