use dhcproto::{
    v4::{self, DhcpOption, Message, MessageType, Opcode, OptionCode},
    Decodable, Decoder, Encodable, Encoder,
};
use futures::stream::TryStreamExt;
use rtnetlink::{new_connection, RouteMessageBuilder};
use std::{
    fs, mem,
    net::Ipv4Addr,
    os::unix::io::{AsRawFd, FromRawFd, OwnedFd},
    time::{Duration, Instant},
};

pub struct DhcpLease {
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

fn read_mac(iface: &str) -> Result<[u8; 6], String> {
    let raw = fs::read_to_string(format!("/sys/class/net/{iface}/address"))
        .map_err(|e| format!("Cannot read MAC for {iface}: {e}"))?;
    let bytes: Vec<u8> = raw
        .trim()
        .split(':')
        .filter_map(|b| u8::from_str_radix(b, 16).ok())
        .collect();
    if bytes.len() != 6 {
        return Err("Invalid MAC address".into());
    }
    Ok([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]])
}

fn get_ifindex(iface: &str) -> Result<i32, String> {
    let c_iface = std::ffi::CString::new(iface).map_err(|e| e.to_string())?;
    let idx = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
    if idx == 0 {
        Err(format!("Interface {iface} not found"))
    } else {
        Ok(idx as i32)
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in header.chunks(2) {
        let word = u16::from_be_bytes([chunk[0], chunk.get(1).copied().unwrap_or(0)]);
        sum = sum.wrapping_add(word as u32);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ip_udp_packet(dhcp_payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + dhcp_payload.len()) as u16;
    let total_len = 20 + udp_len;

    let mut pkt = vec![0u8; total_len as usize];
    // Cabecera IPv4 (20 bytes): 0.0.0.0 -> 255.255.255.255, proto 17 (UDP)
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&[0, 0, 0, 0]);
    pkt[16..20].copy_from_slice(&[255, 255, 255, 255]);
    let csum = ipv4_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    // Cabecera UDP (8 bytes): puerto 68 -> 67 (checksum 0 permitido en IPv4)
    pkt[20..22].copy_from_slice(&68u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&67u16.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());

    pkt[28..].copy_from_slice(dhcp_payload);
    pkt
}

pub fn obtain_lease(iface: &str) -> Result<DhcpLease, String> {
    let mac = read_mac(iface)?;
    let ifindex = get_ifindex(iface)?;
    let eth_p_ip = (libc::ETH_P_IP as u16).to_be();

    let raw_fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM, eth_p_ip as i32) };
    if raw_fd < 0 {
        return Err("Failed to open AF_PACKET socket (nwtd must run as root)".into());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let tv = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = eth_p_ip;
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6;
    sll.sll_addr[0..6].copy_from_slice(&[0xff; 6]);

    let bind_res = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &sll as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if bind_res < 0 {
        return Err(format!("Failed to bind AF_PACKET on {iface}"));
    }

    let xid: u32 = 0x4E57_5433;

    // 1. Construir DHCPDISCOVER
    let mut discover = Message::default();
    discover
        .set_opcode(Opcode::BootRequest)
        .set_htype(v4::HType::Eth)
        .set_xid(xid)
        .set_flags(v4::Flags::default().set_broadcast())
        .set_chaddr(&mac);
    discover
        .opts_mut()
        .insert(DhcpOption::MessageType(MessageType::Discover));
    discover
        .opts_mut()
        .insert(DhcpOption::ParameterRequestList(vec![
            OptionCode::SubnetMask,
            OptionCode::Router,
            OptionCode::DomainNameServer,
        ]));

    let mut dhcp_buf = Vec::new();
    discover
        .encode(&mut Encoder::new(&mut dhcp_buf))
        .map_err(|e| e.to_string())?;
    let pkt = build_ip_udp_packet(&dhcp_buf);

    // 2. Enviar DHCPDISCOVER hasta 3 veces y leer DHCPOFFER directo en Capa 2
    let mut offer_msg = None;
    for _ in 0..3 {
        unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                pkt.as_ptr() as *const libc::c_void,
                pkt.len(),
                0,
                &sll as *const _ as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            );
        }
        if let Some(msg) = recv_dhcp_reply(fd.as_raw_fd(), xid, Duration::from_secs(3)) {
            offer_msg = Some(msg);
            break;
        }
    }

    let offer = offer_msg.ok_or_else(|| format!("Timeout waiting for DHCPOFFER on {iface}"))?;
    let offered_ip = offer.yiaddr();
    let server_ip = match offer.opts().get(OptionCode::ServerIdentifier) {
        Some(DhcpOption::ServerIdentifier(ip)) => *ip,
        _ => offer.siaddr(),
    };

    // 3. Enviar DHCPREQUEST
    let mut request = Message::default();
    request
        .set_opcode(Opcode::BootRequest)
        .set_htype(v4::HType::Eth)
        .set_xid(xid)
        .set_flags(v4::Flags::default().set_broadcast())
        .set_chaddr(&mac);
    request
        .opts_mut()
        .insert(DhcpOption::MessageType(MessageType::Request));
    request
        .opts_mut()
        .insert(DhcpOption::RequestedIpAddress(offered_ip));
    request
        .opts_mut()
        .insert(DhcpOption::ServerIdentifier(server_ip));

    dhcp_buf.clear();
    request
        .encode(&mut Encoder::new(&mut dhcp_buf))
        .map_err(|e| e.to_string())?;
    let req_pkt = build_ip_udp_packet(&dhcp_buf);

    unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            req_pkt.as_ptr() as *const libc::c_void,
            req_pkt.len(),
            0,
            &sll as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        );
    }

    // 4. Recibir DHCPACK
    let ack = recv_dhcp_reply(fd.as_raw_fd(), xid, Duration::from_secs(4))
        .ok_or_else(|| "Timeout waiting for DHCPACK".to_string())?;

    let prefix = match ack.opts().get(OptionCode::SubnetMask) {
        Some(DhcpOption::SubnetMask(mask)) => u32::from(*mask).count_ones() as u8,
        _ => 24,
    };
    let gateway = match ack.opts().get(OptionCode::Router) {
        Some(DhcpOption::Router(routers)) => routers.first().copied(),
        _ => None,
    };
    let dns = match ack.opts().get(OptionCode::DomainNameServer) {
        Some(DhcpOption::DomainNameServer(servers)) => servers.clone(),
        _ => vec![Ipv4Addr::new(1, 1, 1, 1)],
    };

    Ok(DhcpLease {
        ip: ack.yiaddr(),
        prefix,
        gateway,
        dns,
    })
}

fn recv_dhcp_reply(raw_fd: i32, expected_xid: u32, max_wait: Duration) -> Option<Message> {
    let start = Instant::now();
    let mut rx = [0u8; 1600];

    while start.elapsed() < max_wait {
        let n = unsafe { libc::recv(raw_fd, rx.as_mut_ptr() as *mut libc::c_void, rx.len(), 0) };
        if n <= 28 {
            continue;
        }
        let len = n as usize;
        // Verificar IPv4 + UDP (protocolo 17) + puerto destino 68
        let ihl = ((rx[0] & 0x0F) * 4) as usize;
        if rx[9] != 17 || len < ihl + 8 {
            continue;
        }
        let dst_port = u16::from_be_bytes([rx[ihl + 2], rx[ihl + 3]]);
        if dst_port != 68 {
            continue;
        }
        if let Ok(msg) = Message::decode(&mut Decoder::new(&rx[ihl + 8..len])) {
            if msg.xid() == expected_xid {
                return Some(msg);
            }
        }
    }
    None
}

pub async fn apply_lease(iface: &str, lease: &DhcpLease) -> Result<(), String> {
    let (connection, handle, _) = new_connection().map_err(|e| e.to_string())?;
    tokio::spawn(connection);

    let mut links = handle.link().get().match_name(iface.to_string()).execute();
    let link = links
        .try_next()
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Interface {iface} not found"))?;
    let idx = link.header.index;

    let mut addrs = handle.address().get().set_link_index_filter(idx).execute();
    while let Some(addr) = addrs.try_next().await.map_err(|e| e.to_string())? {
        let _ = handle.address().del(addr).execute().await;
    }

    handle
        .address()
        .add(idx, std::net::IpAddr::V4(lease.ip), lease.prefix)
        .execute()
        .await
        .map_err(|e| format!("Failed to assign IP: {e}"))?;

    if let Some(gw) = lease.gateway {
        let route = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
            .gateway(gw)
            .output_interface(idx)
            .build();
        let _ = handle.route().add(route).execute().await;
    }

    let mut resolv = String::from("# Generated by nwtd\n");
    for server in &lease.dns {
        resolv.push_str(&format!("nameserver {server}\n"));
    }
    let _ = fs::write("/etc/resolv.conf", resolv);

    Ok(())
}

pub async fn flush_interface(iface: &str) -> Result<(), String> {
    let (connection, handle, _) = new_connection().map_err(|e| e.to_string())?;
    tokio::spawn(connection);

    let mut links = handle.link().get().match_name(iface.to_string()).execute();
    if let Some(link) = links.try_next().await.map_err(|e| e.to_string())? {
        let idx = link.header.index;
        let mut addrs = handle.address().get().set_link_index_filter(idx).execute();
        while let Some(addr) = addrs.try_next().await.map_err(|e| e.to_string())? {
            let _ = handle.address().del(addr).execute().await;
        }
    }
    Ok(())
}
