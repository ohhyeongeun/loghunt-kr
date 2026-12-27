use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;

use ipnet::IpNet;
use toml::Value;

use crate::error::{LoghuntError, Result};

pub const DEFAULT_TEXT: &str = include_str!("default.toml");

#[derive(Debug, Clone, PartialEq)]
pub struct Thresholds {
    pub unusual_methods: f64,
    pub upload_mb: f64,
    pub subdomain_length: f64,
    pub tunnel_subdomains: f64,
    pub nxdomain_names: f64,
    pub connections: f64,
    pub destinations: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub internal: Vec<IpNet>,
    pub dns_servers: HashSet<IpAddr>,
    pub proxies: HashSet<IpAddr>,
    pub long_subdomains: Vec<String>,
    pub program_dirs: Vec<String>,
    pub threshold: Thresholds,
}

impl Config {
    /// 공인 주소이면서 내부망 대역이 아니면 true. IP가 아니면 false.
    pub fn is_external(&self, address: &str) -> bool {
        let Some(ip) = parse_ip(address) else {
            return false;
        };
        if is_non_global(&ip) {
            return false;
        }
        !self.internal.iter().any(|net| net.contains(&ip))
    }

    pub fn is_dns_server(&self, address: &str) -> bool {
        parse_ip(address)
            .map(|ip| self.dns_servers.contains(&ip))
            .unwrap_or(false)
    }

    pub fn is_proxy(&self, address: &str) -> bool {
        parse_ip(address)
            .map(|ip| self.proxies.contains(&ip))
            .unwrap_or(false)
    }
}

pub fn parse_ip(text: &str) -> Option<IpAddr> {
    IpAddr::from_str(text).ok()
}

pub fn is_ipv6_link_local(ip: &Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn is_non_global(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_multicast()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_multicast()
                || v6.is_loopback()
                || v6.is_unspecified()
                || is_ipv6_link_local(v6)
        }
    }
}

fn parse_network(text: &str) -> std::result::Result<IpNet, String> {
    if let Ok(net) = IpNet::from_str(text) {
        return Ok(net);
    }
    if let Ok(ip) = IpAddr::from_str(text) {
        return Ok(IpNet::from(ip));
    }
    Err(format!("'{text}' does not appear to be an IPv4 or IPv6 network"))
}

pub fn load(path: Option<&Path>) -> Result<Config> {
    let mut data: toml::map::Map<String, Value> = toml::from_str(DEFAULT_TEXT)
        .map_err(|e| LoghuntError::new(format!("기본 설정 파싱 오류: {e}")))?;

    if let Some(p) = path {
        let raw = fs::read_to_string(p).map_err(|e| {
            LoghuntError::new(format!("설정 파일 읽기 오류: {} ({e})", p.display()))
        })?;
        let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        let custom: toml::map::Map<String, Value> = toml::from_str(text).map_err(|e| {
            LoghuntError::new(format!("설정 파일 형식 오류: {} ({e})", p.display()))
        })?;

        for (section, values) in custom {
            let Some(default_section) = data.get_mut(&section).and_then(Value::as_table_mut) else {
                return Err(LoghuntError::new(format!("알 수 없는 설정 구역: [{section}]")));
            };
            let Some(custom_table) = values.as_table() else {
                return Err(LoghuntError::new(format!("알 수 없는 설정 구역: [{section}]")));
            };
            for (key, value) in custom_table {
                let Some(default_val) = default_section.get(key) else {
                    return Err(LoghuntError::new(format!(
                        "알 수 없는 설정: {section}.{key}"
                    )));
                };
                if default_val.is_array() {
                    let Some(arr) = value.as_array() else {
                        return Err(LoghuntError::new(format!(
                            "설정값의 종류가 잘못되었습니다: {section}.{key}"
                        )));
                    };
                    if !arr.iter().all(Value::is_str) {
                        return Err(LoghuntError::new(format!(
                            "문자열 목록이어야 합니다: {section}.{key}"
                        )));
                    }
                } else {
                    // int or float, never bool
                    if !(value.is_integer() || value.is_float()) {
                        return Err(LoghuntError::new(format!(
                            "설정값의 종류가 잘못되었습니다: {section}.{key}"
                        )));
                    }
                }
                default_section.insert(key.clone(), value.clone());
            }
        }
    }

    let get_str_list = |section: &str, key: &str| -> Vec<String> {
        data[section][key]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    };

    let get_num = |section: &str, key: &str| -> f64 {
        let v = &data[section][key];
        v.as_float()
            .unwrap_or_else(|| v.as_integer().unwrap() as f64)
    };

    let internal_raw = get_str_list("network", "internal");
    let dns_raw = get_str_list("network", "dns_servers");
    let proxies_raw = get_str_list("network", "proxies");

    let mut internal = Vec::with_capacity(internal_raw.len());
    for n in internal_raw {
        internal.push(
            parse_network(&n)
                .map_err(|e| LoghuntError::new(format!("설정의 IP 주소가 잘못되었습니다: {e}")))?,
        );
    }

    let mut dns_servers = HashSet::with_capacity(dns_raw.len());
    for a in dns_raw {
        let ip = IpAddr::from_str(&a)
            .map_err(|e| LoghuntError::new(format!("설정의 IP 주소가 잘못되었습니다: {e}")))?;
        dns_servers.insert(ip);
    }

    let mut proxies = HashSet::with_capacity(proxies_raw.len());
    for a in proxies_raw {
        let ip = IpAddr::from_str(&a)
            .map_err(|e| LoghuntError::new(format!("설정의 IP 주소가 잘못되었습니다: {e}")))?;
        proxies.insert(ip);
    }

    let long_subdomains = get_str_list("allow", "long_subdomains")
        .into_iter()
        .map(|d| d.to_lowercase().trim_matches('.').to_string())
        .collect();

    let program_dirs = get_str_list("allow", "program_dirs")
        .into_iter()
        .map(|d| format!("{}\\", d.to_lowercase().trim_end_matches('\\')))
        .collect();

    let mut th_map = BTreeMap::new();
    for key in [
        "unusual_methods",
        "upload_mb",
        "subdomain_length",
        "tunnel_subdomains",
        "nxdomain_names",
        "connections",
        "destinations",
    ] {
        th_map.insert(key, get_num("threshold", key));
    }

    Ok(Config {
        internal,
        dns_servers,
        proxies,
        long_subdomains,
        program_dirs,
        threshold: Thresholds {
            unusual_methods: th_map["unusual_methods"],
            upload_mb: th_map["upload_mb"],
            subdomain_length: th_map["subdomain_length"],
            tunnel_subdomains: th_map["tunnel_subdomains"],
            nxdomain_names: th_map["nxdomain_names"],
            connections: th_map["connections"],
            destinations: th_map["destinations"],
        },
    })
}
