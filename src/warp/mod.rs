pub mod pool;
pub mod registrar;
pub mod socks_udp;
pub mod tunnel;

use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Stack {
    Ipv6,
    Ipv4,
    Dual,
}

impl Stack {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "ipv6" | "v6" => Ok(Self::Ipv6),
            "ipv4" | "v4" => Ok(Self::Ipv4),
            "dual" | "both" => Ok(Self::Dual),
            other => Err(format!("unsupported WARP stack {other:?}; use ipv6, ipv4, or dual")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ipv6 => "ipv6",
            Self::Ipv4 => "ipv4",
            Self::Dual => "dual",
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[allow(dead_code)]
pub struct Registration {
    pub id: String,
    pub token: String,
    pub private_key: String,
    pub public_key: String,
    pub address_v4: String,
    pub address_v6: String,
    pub peer_public_key: String,
    pub endpoint: String,
    pub endpoints: Vec<String>,
}

/// Computes the egress dedupe key matching Go's `pool.go`:
/// IPv6 collapses to its `/64` block; IPv4 stays a `/32`.
pub fn egress_block(addr: IpAddr) -> String {
    match addr {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return format!("{v4}/32");
            }
            let seg = v6.segments();
            let prefix = Ipv6Addr::new(seg[0], seg[1], seg[2], seg[3], 0, 0, 0, 0);
            format!("{prefix}/64")
        }
        IpAddr::V4(v4) => format!("{v4}/32"),
    }
}

/// Extracts the IPv6 `/48` prefix key from a `/64` egress block string
/// (e.g. `2a09:bac1:76a0:1234::/64` -> `2a09:bac1:76a0::/48`).
pub fn prefix_48(block: &str) -> Option<String> {
    let ip_part = block.split('/').next()?.trim();
    let v6: Ipv6Addr = ip_part.parse().ok()?;
    let seg = v6.segments();
    let p48 = Ipv6Addr::new(seg[0], seg[1], seg[2], 0, 0, 0, 0, 0);
    Some(format!("{p48}/48"))
}

/// Parses an address string that may include a CIDR suffix (e.g. `2a09:bac5:...::2/128`).
pub fn parse_warp_address(value: &str) -> Option<IpAddr> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ip_part = trimmed.split('/').next().unwrap_or(trimmed);
    let addr: IpAddr = ip_part.parse().ok()?;
    Some(match addr {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(v4.octets())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedupe_block_matches_go_semantics() {
        let a = parse_warp_address("2a09:bac5:39e7:18c8::278:29/128").unwrap();
        let b = parse_warp_address("2a09:bac5:39e7:18c8::999:1").unwrap();
        assert_eq!(egress_block(a), "2a09:bac5:39e7:18c8::/64");
        assert_eq!(egress_block(a), egress_block(b));

        let v4 = parse_warp_address("172.16.0.2/32").unwrap();
        assert_eq!(egress_block(v4), "172.16.0.2/32");
    }
}
