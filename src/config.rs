use std::{env, net::SocketAddr};

pub struct Config {
    pub logging: bool,
    pub bind_addr: String,
    pub dns_upstream: SocketAddr,
    pub blacklist_path: String,
}

impl Config {
    pub fn load() -> Self {
        let logging = match env::var("ENABLE_LOGGING") {
            Ok(_) => true,
            Err(_) => false,
        };
        let bind_addr = match env::var("DNS_BIND") {
            Ok(addr) => addr,
            Err(_) => String::from("0.0.0.0:53"),
        };
        let dns_upstream: SocketAddr = match env::var("DNS_UPSTREAM")
            .unwrap_or(String::from("1.1.1.1:53"))
            .parse()
        {
            Ok(addr) => addr,
            Err(e) => panic!("Invalid DNS_UPSTREAM (parsing error) : {e}"),
        };
        let blacklist_path = match env::var("BLACKLIST_PATH") {
            Ok(path) => path,
            Err(_) => String::from("blacklist.txt"),
        };

        Config {
            logging,
            bind_addr,
            dns_upstream,
            blacklist_path,
        }
    }
}
