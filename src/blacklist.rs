use std::{collections::HashSet, fs, net::IpAddr};

#[derive(Default)]
pub struct Blacklist {
    pub whitelist: HashSet<String>,
    pub exact_blocked: HashSet<String>,
    pub wildcard_blocked: HashSet<String>,
}

impl Blacklist {
    pub fn from_file(path: &str) -> std::io::Result<Self> {
        let content = fs::read_to_string(path)?;
        let mut bl = Self::default();
        for line in content.lines() {
            bl.parse_line(line);
        }
        Ok(bl)
    }

    pub fn parse_line(&mut self, raw_line: &str) {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('!')
            || line.starts_with(';')
            || line.starts_with('[')
        {
            return;
        }

        // Adblock / AdGuard format : exception (whitelist)
        if let Some(rest) = line.strip_prefix("@@||") {
            if let Some(domain) = extract_adblock_domain(rest) {
                self.whitelist.insert(domain);
            }
            return;
        }

        // Adblock / AdGuard format : block domain and sub-domain
        if let Some(rest) = line.strip_prefix("||") {
            if let Some(domain) = extract_adblock_domain(rest) {
                self.wildcard_blocked.insert(domain);
            }
            return;
        }

        let line = line.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        let Some(first) = parts.next() else {
            return;
        };

        // hosts format : "0.0.0.0 ads.example.com [other.com...]"
        if first.parse::<IpAddr>().is_ok() {
            for token in parts {
                let domain = normalize_domain(token);
                if is_blockable_domain(&domain) {
                    self.exact_blocked.insert(domain);
                }
            }
            return;
        }

        // simple list format : "ads.example.com" or "*.example.com"
        if parts.next().is_none() {
            if let Some(rest) = first.strip_prefix("*.") {
                let domain = normalize_domain(rest);
                if is_blockable_domain(&domain) {
                    self.wildcard_blocked.insert(domain);
                }
            } else {
                let domain = normalize_domain(first);
                if is_blockable_domain(&domain) {
                    self.exact_blocked.insert(domain);
                }
            }
        }
    }

    pub fn is_blocked(&self, domain: &str) -> bool {
        if domain.is_empty() {
            return false;
        }
        if self.whitelist.contains(domain) || has_parent_in_set(&self.whitelist, domain) {
            return false;
        }
        self.exact_blocked.contains(domain)
            || self.wildcard_blocked.contains(domain)
            || has_parent_in_set(&self.wildcard_blocked, domain)
    }
}

fn has_parent_in_set(set: &HashSet<String>, domain: &str) -> bool {
    let mut rest = domain;
    while let Some(pos) = rest.find('.') {
        rest = &rest[pos + 1..];
        if set.contains(rest) {
            return true;
        }
    }
    false
}

fn extract_adblock_domain(rest: &str) -> Option<String> {
    let (domain_part, opts) = match rest.split_once('^') {
        Some((d, o)) => (d, o),
        None => (rest, ""),
    };
    if !opts.is_empty() && !opts.starts_with('$') {
        return None;
    }
    if let Some(mods) = opts.strip_prefix('$') {
        if !matches!(mods, "all" | "important" | "document") {
            return None;
        }
    }
    if domain_part.contains('/') || domain_part.contains('*') {
        return None;
    }
    let domain = normalize_domain(domain_part);
    is_blockable_domain(&domain).then_some(domain)
}

fn normalize_domain(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_blockable_domain(domain: &str) -> bool {
    domain.contains('.')
        && domain.parse::<IpAddr>().is_err()
        && !matches!(
            domain,
            "localhost.localdomain" | "ip6-localhost" | "ip6-loopback"
        )
}
