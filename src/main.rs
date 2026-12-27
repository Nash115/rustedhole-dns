use std::sync::Arc;
use tokio::net::UdpSocket;

mod blacklist;
mod config;
mod dns;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let config = config::Config::load();

    let blacklist = Arc::new(blacklist::Blacklist::from_file(&config.blacklist_path)?);

    println!(
        "Listenning on {}, forwarding to {} (blocking: {} exact and {} wildcard, {} whitelisted)",
        config.bind_addr,
        config.dns_upstream,
        blacklist.exact_blocked.len(),
        blacklist.wildcard_blocked.len(),
        blacklist.whitelist.len(),
    );

    let socket = Arc::new(UdpSocket::bind(config.bind_addr).await?);

    let mut buf = [0u8; 4096];
    loop {
        let (len, client_addr) = socket.recv_from(&mut buf).await?;

        // Ignore answered queries
        if (buf[2] & 0x80) != 0 {
            continue;
        }

        let packet = buf[..len].to_vec();
        let blacklist = Arc::clone(&blacklist);
        let socket = Arc::clone(&socket);

        tokio::spawn(async move {
            let reply = match dns::parse_query_domain(&packet) {
                Some((domain, question_end)) if blacklist.is_blocked(&domain) => {
                    if config.logging {
                        println!("[BLOCK] {domain} ({client_addr})");
                    }
                    Ok(dns::build_nxdomain_response(&packet, question_end))
                }
                Some((domain, _)) => {
                    if config.logging {
                        println!("[ALLOW] {domain} ({client_addr})");
                    }
                    dns::forward_query(&packet, config.dns_upstream).await
                }
                None => dns::forward_query(&packet, config.dns_upstream).await,
            };

            if let Ok(resp) = reply {
                let _ = socket.send_to(&resp, client_addr).await;
            }
        });
    }
}
