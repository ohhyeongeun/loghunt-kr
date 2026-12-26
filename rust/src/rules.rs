//! 탐지 규칙. 각 규칙은 근거(횟수, 시간, 원문 일부)를 함께 남깁니다.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use chrono::{DateTime, Utc};
use rayon::prelude::*;
use regex::Regex;
use serde::Serialize;

use crate::config::{is_ipv6_link_local, parse_ip, Config};
use crate::readers::{Logs, NetworkEvent, SysmonEvent};

pub const EVIDENCE_LIMIT: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    High,
    Medium,
    Low,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::High => "높음",
            Severity::Medium => "중간",
            Severity::Low => "낮음",
        }
    }

    pub const fn score(self) -> u32 {
        match self {
            Severity::High => 3,
            Severity::Medium => 2,
            Severity::Low => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Http,
    Dns,
    Sysmon,
}

impl Source {
    pub const fn label(self) -> &'static str {
        match self {
            Source::Http => "HTTP",
            Source::Dns => "DNS",
            Source::Sysmon => "Sysmon",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RuleMeta {
    pub id: &'static str,
    pub title: &'static str,
    pub source: Source,
    pub why: &'static str,
    pub action: &'static str,
    pub attack: &'static str,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule: &'static RuleMeta,
    pub severity: Severity,
    pub host: String,
    pub summary: String,
    pub count: usize,
    pub first: Option<DateTime<Utc>>,
    pub last: Option<DateTime<Utc>>,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HostSummary {
    pub name: String,
    pub score: u32,
    pub sources: Vec<String>,
    pub rules: Vec<String>,
}

pub static RULES: &[RuleMeta] = &[
    RuleMeta {
        id: "HTTP-01",
        title: "비정상 메소드 반복 사용",
        source: Source::Http,
        why: "HEAD, OPTIONS, TRACE, PUT, DELETE 등이 한 곳에서 반복되면 서버 정보 수집이나 취약점 점검 도구일 수 있습니다.",
        action: "해당 PC에서 점검 도구나 자동화 프로그램을 쓰는지 확인하고, 대상 서버에서 불필요한 메소드를 차단하세요.",
        attack: "T1595",
    },
    RuleMeta {
        id: "HTTP-02",
        title: "외부로 업로드가 더 많은 통신",
        source: Source::Http,
        why: "일반 사용자는 내려받는 양이 더 많습니다. 외부로 보낸 양이 더 크면 자료 유출의 단서가 됩니다.",
        action: "목적지의 소유자와 업무 관련성을 확인하고, 보낸 파일을 사용자와 프록시/DLP 기록으로 대조하세요.",
        attack: "T1048",
    },
    RuleMeta {
        id: "HTTP-03",
        title: "사이트 이동 후 IP 주소에서 실행파일 다운로드",
        source: Source::Http,
        why: "다른 사이트를 거쳐 도메인 없는 서버에서 실행파일을 받는 것은 드라이브 바이 다운로드의 전형적인 모습입니다.",
        action: "PC를 네트워크에서 분리하고 파일 해시를 확인하세요. 경유지와 유포지를 차단하세요.",
        attack: "T1189",
    },
    RuleMeta {
        id: "HTTP-04",
        title: "실행파일의 확장자 위장",
        source: Source::Http,
        why: "내용은 실행파일인데 이름은 문서나 그림이면 사용자와 보안 장비를 속이려는 것일 수 있습니다.",
        action: "파일을 격리하고 해시를 조회하세요. 같은 파일을 받은 다른 PC가 있는지 찾으세요.",
        attack: "T1036",
    },
    RuleMeta {
        id: "HTTP-05",
        title: "허가되지 않은 프록시 사용",
        source: Source::Http,
        why: "접속 차단 정책을 우회하는 데 프록시가 쓰일 수 있습니다.",
        action: "사내 프록시라면 설정의 network.proxies에 추가하고, 아니면 사용 목적을 확인한 뒤 차단하세요.",
        attack: "T1090",
    },
    RuleMeta {
        id: "DNS-01",
        title: "비정상적으로 긴 서브도메인",
        source: Source::Dns,
        why: "DNS 터널링은 데이터를 서브도메인에 실어 보냅니다. 긴 서브도메인의 종류가 많을수록 의심스럽습니다.",
        action: "도메인 소유자와 질의한 프로세스를 확인하세요. 정상 CDN이면 allow.long_subdomains에 추가하세요.",
        attack: "T1071.004",
    },
    RuleMeta {
        id: "DNS-02",
        title: "비허가 DNS 서버 사용",
        source: Source::Dns,
        why: "사내 DNS를 거치지 않으면 차단과 감시를 피할 수 있습니다.",
        action: "PC의 DNS 설정과 악성코드 감염 여부를 확인하고, 방화벽에서 사내 DNS 외의 53번 포트를 차단하세요.",
        attack: "T1071.004",
    },
    RuleMeta {
        id: "DNS-03",
        title: "존재하지 않는 도메인 반복 질의",
        source: Source::Dns,
        why: "악성코드가 자동 생성한 도메인(DGA)에 접속을 시도하면 NXDOMAIN 응답이 여러 이름으로 쏟아집니다.",
        action: "질의한 프로세스를 찾아 검사하세요. 같은 시간에 성공한 질의가 C2 주소일 수 있습니다.",
        attack: "T1568.002",
    },
    RuleMeta {
        id: "END-01",
        title: "비정상 폴더에서 프로그램 실행",
        source: Source::Sysmon,
        why: "악성코드는 처음에 휴지통, 임시 폴더, 다운로드 폴더처럼 쓰기 쉬운 곳에서 실행됩니다.",
        action: "파일의 서명과 해시, 부모 프로세스를 확인하세요. 업무용이면 allow.program_dirs에 추가하세요.",
        attack: "T1204.002",
    },
    RuleMeta {
        id: "END-02",
        title: "실행 후 자기 파일 삭제",
        source: Source::Sysmon,
        why: "실행된 프로그램이 자신의 원본 파일을 지우는 것은 분석을 피하려는 행동입니다.",
        action: "PC를 분리하고 메모리와 디스크를 보존하세요. 백업이나 EDR에서 원본 파일을 확보하세요.",
        attack: "T1070.004",
    },
    RuleMeta {
        id: "END-03",
        title: "실행 후 외부 접속 다수 발생",
        source: Source::Sysmon,
        why: "정상 설치 폴더 밖의 프로그램이 외부에 많이 접속하면 C2 통신이나 추가 다운로드일 수 있습니다.",
        action: "프로세스를 중지하고 접속한 IP를 차단하세요. 같은 IP에 접속한 다른 PC도 찾으세요.",
        attack: "T1071",
    },
    RuleMeta {
        id: "END-04",
        title: "netsh로 네트워크 설정 조작",
        source: Source::Sysmon,
        why: "netsh는 정상 관리 도구지만 방화벽 해제나 포트 전달에도 악용됩니다.",
        action: "관리자의 작업인지 확인하고, 아니면 방화벽 규칙과 포트 전달 설정을 되돌리세요.",
        attack: "T1562.004",
    },
];

pub fn run(logs: &Logs, config: &Config) -> Vec<Finding> {
    let mut findings: Vec<Finding> = RULES
        .par_iter()
        .flat_map(|rule| match rule.id {
            "HTTP-01" => unusual_methods(rule, &logs.http, config),
            "HTTP-02" => upload_heavy(rule, &logs.http, config),
            "HTTP-03" => drive_by(rule, &logs.http, config),
            "HTTP-04" => disguised_executable(rule, &logs.http, config),
            "HTTP-05" => proxy_use(rule, &logs.http, config),
            "DNS-01" => long_subdomain(rule, &logs.dns, config),
            "DNS-02" => unauthorized_dns(rule, &logs.dns, config),
            "DNS-03" => nxdomain_burst(rule, &logs.dns, config),
            "END-01" => unusual_folder(rule, &logs.sysmon, config),
            "END-02" => self_delete(rule, &logs.sysmon, config),
            "END-03" => many_connections(rule, &logs.sysmon, config),
            "END-04" => netsh_use(rule, &logs.sysmon, config),
            _ => Vec::new(),
        })
        .collect();

    findings.sort_by(|a, b| {
        b.severity
            .score()
            .cmp(&a.severity.score())
            .then_with(|| a.rule.id.cmp(b.rule.id))
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.summary.cmp(&b.summary))
    });
    findings
}

fn dedup_evidence(iter: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in iter {
        if seen.insert(item.clone()) {
            out.push(item);
            if out.len() >= EVIDENCE_LIMIT {
                break;
            }
        }
    }
    out
}

fn time_bounds_net(events: &[&NetworkEvent]) -> (Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
    let mut first: Option<DateTime<Utc>> = None;
    let mut last: Option<DateTime<Utc>> = None;
    for e in events {
        if let Some(t) = e.time {
            first = Some(first.map_or(t, |cur| cur.min(t)));
            last = Some(last.map_or(t, |cur| cur.max(t)));
        }
    }
    (first, last)
}

fn time_bounds_sysmon(events: &[&SysmonEvent]) -> (Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
    let mut first: Option<DateTime<Utc>> = None;
    let mut last: Option<DateTime<Utc>> = None;
    for e in events {
        if let Some(t) = e.time {
            first = Some(first.map_or(t, |cur| cur.min(t)));
            last = Some(last.map_or(t, |cur| cur.max(t)));
        }
    }
    (first, last)
}

pub fn fmt_comma_i64(n: i64) -> String {
    let neg = n < 0;
    let s = n.unsigned_abs().to_string();
    let with_commas = insert_commas(&s);
    if neg {
        format!("-{with_commas}")
    } else {
        with_commas
    }
}

pub fn fmt_comma_usize(n: usize) -> String {
    insert_commas(&n.to_string())
}

pub fn fmt_comma_f64_1(v: f64) -> String {
    let formatted = format!("{v:.1}");
    let (int_part, frac_part) = formatted.split_once('.').unwrap_or((&formatted, "0"));
    if let Some(rest) = int_part.strip_prefix('-') {
        format!("-{}.{frac_part}", insert_commas(rest))
    } else {
        format!("{}.{frac_part}", insert_commas(int_part))
    }
}

fn insert_commas(digits: &str) -> String {
    let len = digits.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (len - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

// ---------------------------------------------------------------- HTTP

fn executable_mime_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build([
                "application/x-dosexec",
                "application/vnd.microsoft.portable-executable",
            ])
            .expect("valid patterns")
    })
}

fn is_executable_ext(ext: &str) -> bool {
    matches!(
        ext,
        "exe" | "dll" | "com" | "scr" | "ocx" | "sys" | "cpl" | "msi"
    )
}

fn is_disguise_ext(ext: &str) -> bool {
    matches!(
        ext,
        "txt"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "bmp"
            | "ico"
            | "pdf"
            | "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "ppt"
            | "pptx"
            | "hwp"
            | "hwpx"
            | "zip"
            | "css"
            | "js"
            | "html"
            | "htm"
            | "mp3"
            | "mp4"
            | "dat"
    )
}

fn bare_host(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    if host.bytes().filter(|&b| b == b':').count() == 1 {
        host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host)
    } else {
        host
    }
}

fn filename_and_ext(uri: &str) -> (&str, String) {
    let path = uri.split(['?', '#']).next().unwrap_or(uri);
    let name = path.rsplit('/').next().unwrap_or(path);
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    (name, ext)
}

fn is_executable(event: &NetworkEvent) -> bool {
    executable_mime_ac().is_match(&event.resp_mime_types)
}

fn format_url(event: &NetworkEvent) -> String {
    let lower = event.uri.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        event.uri.clone()
    } else {
        let host = if !event.host.is_empty() {
            &event.host
        } else {
            &event.dst
        };
        format!("{host}{}", event.uri)
    }
}

fn unusual_methods(rule: &'static RuleMeta, events: &[NetworkEvent], config: &Config) -> Vec<Finding> {
    let mut groups: HashMap<&str, Vec<&NetworkEvent>> = HashMap::new();
    for e in events {
        let upper = e.method.to_ascii_uppercase();
        if !matches!(upper.as_str(), "" | "GET" | "POST" | "CONNECT") {
            groups.entry(e.src.as_str()).or_default().push(e);
        }
    }
    let mut out = Vec::new();
    for (src, group) in groups {
        if (group.len() as f64) > config.threshold.unusual_methods {
            let mut counts: HashMap<String, usize> = HashMap::new();
            for e in &group {
                *counts.entry(e.method.to_ascii_uppercase()).or_default() += 1;
            }
            let mut sorted: Vec<(String, usize)> = counts.into_iter().collect();
            sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let summary = sorted
                .into_iter()
                .take(5)
                .map(|(k, n)| format!("{k} {n}회"))
                .collect::<Vec<_>>()
                .join(", ");
            let (first, last) = time_bounds_net(&group);
            let evidence = dedup_evidence(group.iter().map(|e| format!("{} {}", e.method, format_url(e))));
            out.push(Finding {
                rule,
                severity: Severity::Medium,
                host: src.to_string(),
                summary,
                count: group.len(),
                first,
                last,
                evidence,
            });
        }
    }
    out
}

fn upload_heavy(rule: &'static RuleMeta, events: &[NetworkEvent], config: &Config) -> Vec<Finding> {
    let mut groups: HashMap<(&str, &str), Vec<&NetworkEvent>> = HashMap::new();
    for e in events {
        if config.is_external(&e.dst) {
            groups.entry((e.src.as_str(), e.dst.as_str())).or_default().push(e);
        }
    }
    let mut out = Vec::new();
    for ((src, dst), mut group) in groups {
        let sent_bytes: i64 = group.iter().map(|e| e.request_body_len).sum();
        let recv_bytes: i64 = group.iter().map(|e| e.response_body_len).sum();
        let sent = sent_bytes as f64 / (1024.0 * 1024.0);
        let received = recv_bytes as f64 / (1024.0 * 1024.0);
        if sent >= config.threshold.upload_mb && sent > received {
            let severity = if sent >= 50.0 * config.threshold.upload_mb {
                Severity::High
            } else {
                Severity::Medium
            };
            let (first, last) = time_bounds_net(&group);
            group.sort_by(|a, b| b.request_body_len.cmp(&a.request_body_len));
            let evidence = dedup_evidence(group.iter().map(|e| {
                format!(
                    "{} {} ({} bytes)",
                    e.method,
                    format_url(e),
                    fmt_comma_i64(e.request_body_len)
                )
            }));
            out.push(Finding {
                rule,
                severity,
                host: src.to_string(),
                summary: format!(
                    "{dst}(으)로 보냄 {}MB, 받음 {}MB",
                    fmt_comma_f64_1(sent),
                    fmt_comma_f64_1(received)
                ),
                count: group.len(),
                first,
                last,
                evidence,
            });
        }
    }
    out
}

fn drive_by(rule: &'static RuleMeta, events: &[NetworkEvent], config: &Config) -> Vec<Finding> {
    let mut groups: HashMap<(&str, String), Vec<&NetworkEvent>> = HashMap::new();
    for e in events {
        let host = bare_host(&e.host);
        let (_, ext) = filename_and_ext(&e.uri);
        if !e.referrer.is_empty()
            && e.status_code == 200
            && parse_ip(host).is_some()
            && (is_executable(e) || is_executable_ext(&ext))
        {
            groups
                .entry((e.src.as_str(), host.to_string()))
                .or_default()
                .push(e);
        }
    }
    let mut out = Vec::new();
    for ((src, host), group) in groups {
        let severity = if config.is_external(&host) {
            Severity::High
        } else {
            Severity::Medium
        };
        let (first, last) = time_bounds_net(&group);
        let evidence = dedup_evidence(
            group
                .iter()
                .map(|e| format!("{} (경유: {})", format_url(e), e.referrer)),
        );
        out.push(Finding {
            rule,
            severity,
            host: src.to_string(),
            summary: format!("{host}에서 실행파일 다운로드"),
            count: group.len(),
            first,
            last,
            evidence,
        });
    }
    out
}

fn disguised_executable(
    rule: &'static RuleMeta,
    events: &[NetworkEvent],
    _config: &Config,
) -> Vec<Finding> {
    let mut groups: HashMap<(&str, String), Vec<&NetworkEvent>> = HashMap::new();
    for e in events {
        let (_, ext) = filename_and_ext(&e.uri);
        if is_executable(e) && !ext.is_empty() && !is_executable_ext(&ext) {
            let full_url = format_url(e);
            let base_url = full_url.split('?').next().unwrap_or(&full_url).to_string();
            groups.entry((e.src.as_str(), base_url)).or_default().push(e);
        }
    }
    let mut out = Vec::new();
    for ((src, url), group) in groups {
        let (name, ext) = filename_and_ext(&group[0].uri);
        let severity = if is_disguise_ext(&ext) {
            Severity::High
        } else {
            Severity::Medium
        };
        let (first, last) = time_bounds_net(&group);
        out.push(Finding {
            rule,
            severity,
            host: src.to_string(),
            summary: format!("실행파일이 '{name}' 이름으로 전송됨"),
            count: group.len(),
            first,
            last,
            evidence: vec![url],
        });
    }
    out
}

fn proxy_use(rule: &'static RuleMeta, events: &[NetworkEvent], config: &Config) -> Vec<Finding> {
    let mut groups: HashMap<(&str, &str), Vec<&NetworkEvent>> = HashMap::new();
    for e in events {
        let is_proxy_req = e.method.eq_ignore_ascii_case("CONNECT")
            || e.uri.to_ascii_lowercase().starts_with("http://");
        if is_proxy_req && !config.is_proxy(&e.dst) {
            groups.entry((e.src.as_str(), e.dst.as_str())).or_default().push(e);
        }
    }
    let mut out = Vec::new();
    for ((src, dst), group) in groups {
        let (first, last) = time_bounds_net(&group);
        let evidence = dedup_evidence(group.iter().map(|e| format!("{} {}", e.method, format_url(e))));
        out.push(Finding {
            rule,
            severity: Severity::Medium,
            host: src.to_string(),
            summary: format!("프록시 {dst}:{}", group[0].port),
            count: group.len(),
            first,
            last,
            evidence,
        });
    }
    out
}

// ---------------------------------------------------------------- DNS

fn is_second_level(label: &str) -> bool {
    matches!(
        label,
        "co" | "com"
            | "or"
            | "org"
            | "go"
            | "gov"
            | "ac"
            | "edu"
            | "ne"
            | "net"
            | "re"
            | "pe"
            | "hs"
    )
}

/// (서브도메인, 등록 도메인). co.kr처럼 두 단계인 국가 도메인도 처리합니다.
pub fn split_domain(name: &str) -> (String, String) {
    let lowered = name.to_lowercase();
    let trimmed = lowered.trim_end_matches('.');
    let labels: Vec<&str> = trimmed.split('.').collect();
    let size = if labels.len() > 2
        && labels[labels.len() - 1].len() == 2
        && is_second_level(labels[labels.len() - 2])
    {
        3
    } else {
        2
    };
    if labels.len() <= size {
        (String::new(), labels.join("."))
    } else {
        let split_at = labels.len() - size;
        (labels[..split_at].join("."), labels[split_at..].join("."))
    }
}

fn is_domain_name(event: &NetworkEvent) -> bool {
    let lowered = event.query.to_lowercase();
    let q = lowered.trim_end_matches('.');
    !q.is_empty() && !q.ends_with(".arpa") && !q.ends_with(".local") && parse_ip(q).is_none()
}

fn long_subdomain(rule: &'static RuleMeta, events: &[NetworkEvent], config: &Config) -> Vec<Finding> {
    let mut groups: HashMap<(&str, String), Vec<&NetworkEvent>> = HashMap::new();
    for e in events {
        if !is_domain_name(e) {
            continue;
        }
        let (sub, domain) = split_domain(&e.query);
        let lowered = e.query.to_lowercase();
        let name = lowered.trim_end_matches('.');
        let allowed = config.long_subdomains.iter().any(|d| {
            name == d || (name.len() > d.len() && name.ends_with(d) && name.as_bytes()[name.len() - d.len() - 1] == b'.')
        });
        if (sub.chars().count() as f64) > config.threshold.subdomain_length && !allowed {
            groups.entry((e.src.as_str(), domain)).or_default().push(e);
        }
    }
    let mut out = Vec::new();
    for ((src, domain), group) in groups {
        let names: HashSet<String> = group.iter().map(|e| e.query.to_lowercase()).collect();
        let severity = if (names.len() as f64) >= config.threshold.tunnel_subdomains {
            Severity::High
        } else {
            Severity::Low
        };
        let (first, last) = time_bounds_net(&group);
        let evidence = dedup_evidence(group.iter().map(|e| e.query.clone()));
        out.push(Finding {
            rule,
            severity,
            host: src.to_string(),
            summary: format!("{domain}의 긴 서브도메인 {}종", names.len()),
            count: group.len(),
            first,
            last,
            evidence,
        });
    }
    out
}

fn unauthorized_dns(
    rule: &'static RuleMeta,
    events: &[NetworkEvent],
    config: &Config,
) -> Vec<Finding> {
    if config.dns_servers.is_empty() {
        return Vec::new();
    }
    let mut groups: HashMap<(&str, &str), Vec<&NetworkEvent>> = HashMap::new();
    for e in events {
        // Zeek은 mDNS(5353), LLMNR(5355), NetBIOS(137)도 dns.log에 남깁니다.
        if e.port == 53 && !config.is_dns_server(&e.dst) && !config.is_dns_server(&e.src) {
            groups.entry((e.src.as_str(), e.dst.as_str())).or_default().push(e);
        }
    }
    let mut out = Vec::new();
    for ((src, dst), group) in groups {
        let (first, last) = time_bounds_net(&group);
        let evidence = dedup_evidence(
            group
                .iter()
                .filter(|e| !e.query.is_empty())
                .map(|e| e.query.clone()),
        );
        out.push(Finding {
            rule,
            severity: Severity::Medium,
            host: src.to_string(),
            summary: format!("DNS 서버 {dst}에 직접 질의"),
            count: group.len(),
            first,
            last,
            evidence,
        });
    }
    out
}

fn nxdomain_burst(rule: &'static RuleMeta, events: &[NetworkEvent], config: &Config) -> Vec<Finding> {
    let mut groups: HashMap<&str, Vec<&NetworkEvent>> = HashMap::new();
    for e in events {
        if e.rcode_name.eq_ignore_ascii_case("NXDOMAIN") && is_domain_name(e) {
            groups.entry(e.src.as_str()).or_default().push(e);
        }
    }
    let mut out = Vec::new();
    for (src, group) in groups {
        let names: HashSet<String> = group.iter().map(|e| e.query.to_lowercase()).collect();
        if (names.len() as f64) >= config.threshold.nxdomain_names {
            let (first, last) = time_bounds_net(&group);
            let evidence = dedup_evidence(group.iter().map(|e| e.query.clone()));
            out.push(Finding {
                rule,
                severity: Severity::High,
                host: src.to_string(),
                summary: format!("없는 도메인 {}종 질의", names.len()),
                count: group.len(),
                first,
                last,
                evidence,
            });
        }
    }
    out
}

// ---------------------------------------------------------------- Sysmon

fn risky_dir_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build([
                "\\$recycle.bin\\",
                "\\users\\public\\",
                "\\temp\\",
                "\\perflogs\\",
            ])
            .expect("valid patterns")
    })
}

fn delete_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:^|[\s&|"'(])(?:del|erase|remove-item|rm)[\s/]"#).expect("valid regex")
    })
}

fn netsh_risky_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)portproxy.*\badd\b|firewall.*(\boff\b|\bdisable\b|\badd\b|\bdelete\b)")
            .expect("valid regex")
    })
}

fn is_shell(name: &str) -> bool {
    matches!(name, "cmd.exe" | "powershell.exe" | "pwsh.exe")
}

fn basename(path: &str) -> String {
    path.replace('/', "\\")
        .rsplit('\\')
        .next()
        .unwrap_or("")
        .to_lowercase()
}

fn trusted_path(image: &str, config: &Config) -> bool {
    let path = image.to_lowercase();
    config.program_dirs.iter().any(|d| path.starts_with(d)) && !risky_dir_ac().is_match(&path)
}

fn unusual_folder(rule: &'static RuleMeta, events: &[SysmonEvent], config: &Config) -> Vec<Finding> {
    let mut groups: HashMap<(&str, String), Vec<&SysmonEvent>> = HashMap::new();
    for e in events {
        if e.id == 1 && e.image.contains('\\') && !trusted_path(&e.image, config) {
            groups
                .entry((e.host.as_str(), e.image.to_lowercase()))
                .or_default()
                .push(e);
        }
    }
    let mut out = Vec::new();
    for ((host, image_lower), group) in groups {
        let severity = if risky_dir_ac().is_match(&image_lower) {
            Severity::High
        } else if image_lower.contains("\\downloads\\") {
            Severity::Medium
        } else {
            Severity::Low
        };
        let (first, last) = time_bounds_sysmon(&group);
        let evidence = dedup_evidence(group.iter().map(|e| {
            let cmd = if !e.command_line.is_empty() {
                &e.command_line
            } else {
                &e.image
            };
            let parent = if !e.parent_image.is_empty() {
                e.parent_image.as_str()
            } else {
                "알 수 없음"
            };
            format!("{cmd} (부모: {parent})")
        }));
        out.push(Finding {
            rule,
            severity,
            host: host.to_string(),
            summary: group[0].image.clone(),
            count: group.len(),
            first,
            last,
            evidence,
        });
    }
    out
}

fn self_delete(rule: &'static RuleMeta, events: &[SysmonEvent], _config: &Config) -> Vec<Finding> {
    let re = delete_re();
    let mut groups: HashMap<(&str, &str), Vec<&SysmonEvent>> = HashMap::new();
    for e in events {
        if e.id != 1 || !is_shell(&basename(&e.image)) {
            continue;
        }
        let parent = basename(&e.parent_image);
        if parent.is_empty() || is_shell(&parent) {
            continue;
        }
        let command = e.command_line.to_lowercase();
        if re.is_match(&command) && command.contains(&parent) {
            groups
                .entry((e.host.as_str(), e.parent_image.as_str()))
                .or_default()
                .push(e);
        }
    }
    let mut out = Vec::new();
    for ((host, parent), group) in groups {
        let (first, last) = time_bounds_sysmon(&group);
        let evidence = dedup_evidence(group.iter().map(|e| e.command_line.clone()));
        out.push(Finding {
            rule,
            severity: Severity::High,
            host: host.to_string(),
            summary: format!("{parent} 원본 삭제"),
            count: group.len(),
            first,
            last,
            evidence,
        });
    }
    out
}

fn many_connections(
    rule: &'static RuleMeta,
    events: &[SysmonEvent],
    config: &Config,
) -> Vec<Finding> {
    let mut groups: HashMap<(&str, String), Vec<&SysmonEvent>> = HashMap::new();
    for e in events {
        if e.id == 3
            && !e.image.is_empty()
            && !trusted_path(&e.image, config)
            && config.is_external(&e.destination_ip)
        {
            groups
                .entry((e.host.as_str(), e.image.to_lowercase()))
                .or_default()
                .push(e);
        }
    }
    let mut out = Vec::new();
    for ((host, _), group) in groups {
        let mut targets: HashMap<&str, usize> = HashMap::new();
        for e in &group {
            *targets.entry(e.destination_ip.as_str()).or_default() += 1;
        }
        if (group.len() as f64) > config.threshold.connections
            || (targets.len() as f64) > config.threshold.destinations
        {
            let mut sorted: Vec<(&str, usize)> = targets.into_iter().collect();
            sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
            let target_count = sorted.len();
            let evidence: Vec<String> = sorted
                .into_iter()
                .take(EVIDENCE_LIMIT)
                .map(|(ip, n)| format!("{ip} ({n}회)"))
                .collect();
            let (first, last) = time_bounds_sysmon(&group);
            out.push(Finding {
                rule,
                severity: Severity::High,
                host: host.to_string(),
                summary: format!(
                    "{}: 외부 {}곳에 {}회 접속",
                    group[0].image,
                    target_count,
                    group.len()
                ),
                count: group.len(),
                first,
                last,
                evidence,
            });
        }
    }
    out
}

fn netsh_use(rule: &'static RuleMeta, events: &[SysmonEvent], _config: &Config) -> Vec<Finding> {
    let re = netsh_risky_re();
    let mut groups: HashMap<(&str, &str), Vec<&SysmonEvent>> = HashMap::new();
    for e in events {
        if e.id == 1 && basename(&e.image) == "netsh.exe" {
            let cmd = if !e.command_line.is_empty() {
                e.command_line.as_str()
            } else {
                e.image.as_str()
            };
            groups.entry((e.host.as_str(), cmd)).or_default().push(e);
        }
    }
    let mut out = Vec::new();
    for ((host, command), group) in groups {
        let severity = if re.is_match(command) {
            Severity::High
        } else {
            Severity::Low
        };
        let (first, last) = time_bounds_sysmon(&group);
        let evidence = dedup_evidence(group.iter().map(|e| {
            let parent = if !e.parent_image.is_empty() {
                e.parent_image.as_str()
            } else {
                "알 수 없음"
            };
            let user = if !e.user.is_empty() {
                e.user.as_str()
            } else {
                "알 수 없음"
            };
            format!("부모: {parent}, 사용자: {user}")
        }));
        out.push(Finding {
            rule,
            severity,
            host: host.to_string(),
            summary: command.to_string(),
            count: group.len(),
            first,
            last,
            evidence,
        });
    }
    out
}

// ---------------------------------------------------------------- 호스트별 종합

/// Sysmon 컴퓨터 이름과 IP를 연결합니다. 여러 PC가 같은 IP를 쓰면 연결하지 않습니다.
pub fn host_addresses(logs: &Logs, _config: &Config) -> HashMap<String, String> {
    let mut seen: HashMap<&str, HashMap<&str, usize>> = HashMap::new();
    for e in &logs.sysmon {
        if e.id != 3 {
            continue;
        }
        let Some(ip) = parse_ip(&e.source_ip) else {
            continue;
        };
        let is_local = match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local(),
            std::net::IpAddr::V6(v6) => v6.is_loopback() || is_ipv6_link_local(&v6),
        };
        if !is_local {
            *seen
                .entry(e.host.as_str())
                .or_default()
                .entry(e.source_ip.as_str())
                .or_default() += 1;
        }
    }
    let mut names: HashMap<&str, &str> = HashMap::new();
    let mut owners: HashMap<&str, usize> = HashMap::new();
    for (host, ips) in seen {
        if let Some((&best_ip, _)) = ips
            .iter()
            .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
        {
            names.insert(host, best_ip);
            *owners.entry(best_ip).or_default() += 1;
        }
    }
    names
        .into_iter()
        .filter(|(_, ip)| owners.get(ip).copied().unwrap_or(0) == 1)
        .map(|(h, ip)| (h.to_string(), ip.to_string()))
        .collect()
}

/// 규칙마다 가장 높은 등급만 더해, 같은 규칙이 반복돼도 점수가 부풀지 않게 합니다.
pub fn summarize_hosts(
    findings: &[Finding],
    addresses: &HashMap<String, String>,
) -> Vec<HostSummary> {
    let ip_to_label: HashMap<&str, String> = addresses
        .iter()
        .map(|(host, ip)| (ip.as_str(), format!("{host} ({ip})")))
        .collect();

    let mut groups: HashMap<String, Vec<&Finding>> = HashMap::new();
    for f in findings {
        let ip = addresses
            .get(&f.host)
            .map(String::as_str)
            .unwrap_or(f.host.as_str());
        let label = ip_to_label
            .get(ip)
            .cloned()
            .unwrap_or_else(|| f.host.clone());
        groups.entry(label).or_default().push(f);
    }

    let mut result: Vec<HostSummary> = groups
        .into_iter()
        .map(|(name, items)| {
            let mut best: BTreeMap<&str, u32> = BTreeMap::new();
            let mut sources: BTreeSet<&str> = BTreeSet::new();
            for f in items {
                let score = f.severity.score();
                best.entry(f.rule.id)
                    .and_modify(|s| *s = (*s).max(score))
                    .or_insert(score);
                sources.insert(f.rule.source.label());
            }
            let total: u32 = best.values().sum();
            let rules = best.keys().map(|k| k.to_string()).collect();
            let sources = sources.into_iter().map(|s| s.to_string()).collect();
            HostSummary {
                name,
                score: total,
                sources,
                rules,
            }
        })
        .collect();

    result.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.name.cmp(&b.name)));
    result
}
