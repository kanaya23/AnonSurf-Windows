use std::net::{Ipv4Addr, SocketAddrV4};
use tokio::net::UdpSocket;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUdpPacket<'a> {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

pub fn parse_ipv4_udp(packet: &[u8]) -> Option<ParsedUdpPacket<'_>> {
    if packet.len() < 28 {
        return None;
    }
    if (packet[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 8 {
        return None;
    }
    if packet[9] != 17 {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl + 8 || total_len > packet.len() {
        return None;
    }

    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);

    let udp = &packet[ihl..total_len];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < 8 || udp_len > udp.len() {
        return None;
    }

    Some(ParsedUdpPacket {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        payload: &udp[8..udp_len],
    })
}

fn internet_checksum(mut sum: u32, data: &[u8]) -> u16 {
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn build_ipv4_udp_reply(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];

    // IPv4 header
    pkt[0] = 0x45;
    pkt[1] = 0x00;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    let ip_cksum = internet_checksum(0, &pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // UDP header + payload
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    // UDP pseudo-header checksum
    let mut pseudo_sum: u32 = 0;
    for chunk in src_ip.octets().chunks_exact(2) {
        pseudo_sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in dst_ip.octets().chunks_exact(2) {
        pseudo_sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    pseudo_sum += 17u32;
    pseudo_sum += udp_len as u32;

    let mut udp_cksum = internet_checksum(pseudo_sum, &pkt[20..]);
    if udp_cksum == 0 {
        udp_cksum = 0xffff;
    }
    pkt[26..28].copy_from_slice(&udp_cksum.to_be_bytes());

    pkt
}

pub async fn forward_dns_query(tor_dns_port: u16, query: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    sock.connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, tor_dns_port)).await?;
    sock.send(query).await?;

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(std::time::Duration::from_secs(4), sock.recv(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "Tor DNSPort timed out"))??;
    buf.truncate(n);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rewrites_hardcoded_dns_query_and_forges_valid_reply() {
        // Spin up a loopback mock Tor DNSPort UDP server
        let mock_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_port = mock_dns.local_addr().unwrap().port();

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = mock_dns.recv_from(&mut buf).await {
                let mut reply = buf[..n].to_vec();
                if reply.len() >= 4 {
                    reply[2] |= 0x80; // QR=1 response
                }
                let _ = mock_dns.send_to(&reply, peer).await;
            }
        });

        let client_ip = Ipv4Addr::new(10, 66, 0, 2);
        let hardcoded_dns = Ipv4Addr::new(8, 8, 8, 8);
        let dns_query = [0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

        let raw_outbound = build_ipv4_udp_reply(client_ip, 54321, hardcoded_dns, 53, &dns_query);
        let parsed = parse_ipv4_udp(&raw_outbound).unwrap();
        assert_eq!(parsed.dst_ip, hardcoded_dns);
        assert_eq!(parsed.dst_port, 53);

        let dns_answer = forward_dns_query(dns_port, parsed.payload).await.unwrap();
        let forged_reply = build_ipv4_udp_reply(
            parsed.dst_ip,
            parsed.dst_port,
            parsed.src_ip,
            parsed.src_port,
            &dns_answer,
        );

        let parsed_reply = parse_ipv4_udp(&forged_reply).unwrap();
        assert_eq!(parsed_reply.src_ip, hardcoded_dns);
        assert_eq!(parsed_reply.src_port, 53);
        assert_eq!(parsed_reply.dst_ip, client_ip);
        assert_eq!(parsed_reply.dst_port, 54321);
        assert_eq!(parsed_reply.payload[2] & 0x80, 0x80);
    }
}
