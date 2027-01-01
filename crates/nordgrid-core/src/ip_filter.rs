use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Normalizes an IPv4-mapped IPv6 address (e.g. `::ffff:127.0.0.1`) back to `IpAddr::V4`.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        v4 => v4,
    }
}

/// Validates and normalizes a single IPv4/IPv6 address or CIDR block (e.g. `195.67.12.40`, `195.67.12.0/24`, `::1/128`).
pub fn validate_ip_or_cidr(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Empty IP/CIDR entry".into());
    }
    if let Some((addr_part, prefix_part)) = trimmed.split_once('/') {
        let ip: IpAddr = addr_part
            .trim()
            .parse()
            .map_err(|_| format!("Invalid IP address in CIDR '{}'", trimmed))?;
        let prefix: u8 = prefix_part
            .trim()
            .parse()
            .map_err(|_| format!("Invalid CIDR prefix length in '{}'", trimmed))?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(format!("IPv4 CIDR prefix must be 0..=32 in '{}'", trimmed));
                }
                Ok(format!("{}/{}", v4, prefix))
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(format!("IPv6 CIDR prefix must be 0..=128 in '{}'", trimmed));
                }
                Ok(format!("{}/{}", v6, prefix))
            }
        }
    } else {
        let ip: IpAddr = trimmed
            .parse()
            .map_err(|_| format!("Invalid IP address or CIDR '{}'", trimmed))?;
        Ok(ip.to_string())
    }
}

/// Validates, trims, and deduplicates an IP/CIDR allowlist.
pub fn validate_allowlist(entries: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for raw in entries {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        let norm = validate_ip_or_cidr(t)?;
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    Ok(out)
}

/// Returns `true` if `rules` is empty (no restriction) OR `peer_ip` matches at least one IP/CIDR entry.
pub fn ip_matches_allowlist(peer_ip: IpAddr, rules: &[String]) -> bool {
    if rules.is_empty() {
        return true;
    }
    let ip = normalize_ip(peer_ip);
    rules.iter().any(|rule| match_single_rule(ip, rule))
}

fn match_single_rule(ip: IpAddr, rule: &str) -> bool {
    let trimmed = rule.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((addr_str, prefix_str)) = trimmed.split_once('/') {
        let Ok(net_ip) = addr_str.trim().parse::<IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix_str.trim().parse::<u8>() else {
            return false;
        };
        match (ip, normalize_ip(net_ip)) {
            (IpAddr::V4(a), IpAddr::V4(b)) => ipv4_in_cidr(a, b, prefix),
            (IpAddr::V6(a), IpAddr::V6(b)) => ipv6_in_cidr(a, b, prefix),
            _ => false,
        }
    } else {
        let Ok(target) = trimmed.parse::<IpAddr>() else {
            return false;
        };
        ip == normalize_ip(target)
    }
}

fn ipv4_in_cidr(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix > 32 {
        return false;
    }
    let mask = u32::MAX << (32 - prefix);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn ipv6_in_cidr(ip: Ipv6Addr, net: Ipv6Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix > 128 {
        return false;
    }
    let mask = u128::MAX << (128 - prefix);
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_ipv4_ipv6_and_cidr() {
        let rules = vec!["127.0.0.1/32".into(), "195.67.12.0/24".into(), "::1".into()];
        assert!(ip_matches_allowlist("127.0.0.1".parse().unwrap(), &rules));
        assert!(ip_matches_allowlist("::ffff:127.0.0.1".parse().unwrap(), &rules));
        assert!(ip_matches_allowlist("195.67.12.42".parse().unwrap(), &rules));
        assert!(!ip_matches_allowlist("195.67.13.1".parse().unwrap(), &rules));
        assert!(ip_matches_allowlist("::1".parse().unwrap(), &rules));
        assert!(!ip_matches_allowlist("8.8.8.8".parse().unwrap(), &rules));
    }

    #[test]
    fn validates_entries() {
        assert_eq!(validate_ip_or_cidr("195.67.12.0/24").unwrap(), "195.67.12.0/24");
        assert_eq!(validate_ip_or_cidr("127.0.0.1").unwrap(), "127.0.0.1");
        assert!(validate_ip_or_cidr("195.67.12.0/33").is_err());
        assert!(validate_ip_or_cidr("not-an-ip").is_err());
    }
}
