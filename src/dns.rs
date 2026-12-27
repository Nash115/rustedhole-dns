use std::{net::SocketAddr, time::Duration};
use tokio::{net::UdpSocket, time::timeout};

pub async fn forward_query(query: &[u8], upstream: SocketAddr) -> std::io::Result<Vec<u8>> {
    let bind_addr = if upstream.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(upstream).await?;
    sock.send(query).await?;

    let mut buf = vec![0u8; 4096];
    let len = timeout(Duration::from_secs(3), sock.recv(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream timeout"))??;
    buf.truncate(len);
    Ok(buf)
}

pub fn build_nxdomain_response(query: &[u8], question_end: usize) -> Vec<u8> {
    let mut resp = query[..question_end].to_vec();
    let req_flags = u16::from_be_bytes([resp[2], resp[3]]);
    let resp_flags = 0x8000 | (req_flags & 0x7900) | 0x0083;
    resp[2..4].copy_from_slice(&resp_flags.to_be_bytes());
    resp[4..12].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    resp
}

pub fn parse_query_domain(packet: &[u8]) -> Option<(String, usize)> {
    if packet.len() < 12 || u16::from_be_bytes([packet[4], packet[5]]) == 0 {
        return None;
    }

    let mut pos = 12;
    let mut labels = Vec::new();

    loop {
        let len = *packet.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        let end = pos.checked_add(len)?;
        let label = std::str::from_utf8(packet.get(pos..end)?).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos = end;
    }

    let question_end = pos.checked_add(4)?;
    (packet.len() >= question_end).then_some((labels.join("."), question_end))
}
