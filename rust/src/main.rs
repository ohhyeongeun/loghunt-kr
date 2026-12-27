//! High-performance, zero-dependency Rust log scanner for `loghunt-kr`.
//!
//! Streams Zeek TSV `http.log` and `dns.log` files at native speed to detect:
//! - HTTP-01: Unusual HTTP methods (non-GET/POST/CONNECT bursts)
//! - HTTP-02: Disguised executable downloads (PE/dosexec MIME with non-exe extension)
//! - HTTP-03: Repeated 4xx/5xx error bursts (scanning/recon)
//! - DNS-01: High-entropy / long-label DNS tunneling queries
//! - DNS-02: High NXDOMAIN bursts (DGA / scanning)

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::Instant;

const DISGUISE_EXTS: &[&str] = &[
    "txt", "jpg", "jpeg", "png", "gif", "bmp", "ico", "pdf", "doc", "docx", "xls", "xlsx", "ppt",
    "pptx", "hwp", "hwpx", "zip", "css", "js", "html", "htm", "mp3", "mp4", "dat",
];

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: &'static str,
    pub severity: &'static str,
    pub host: String,
    pub summary: String,
    pub count: usize,
}

#[derive(Default)]
pub struct ScanStats {
    pub http_lines: usize,
    pub dns_lines: usize,
    pub findings: Vec<Finding>,
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn uri_extension(uri: &str) -> &str {
    let clean = uri.split(['?', '#']).next().unwrap_or(uri);
    let fname = clean.rsplit('/').next().unwrap_or(clean);
    match fname.rsplit_once('.') {
        Some((_, ext)) => ext,
        None => "",
    }
}

pub fn scan_zeek_http<R: BufRead>(reader: R, stats: &mut ScanStats) {
    let mut col_src: Option<usize> = None;
    let mut col_method: Option<usize> = None;
    let mut col_uri: Option<usize> = None;
    let mut col_status: Option<usize> = None;
    let mut col_mime: Option<usize> = None;

    let mut unusual_methods: HashMap<String, usize> = HashMap::new();
    let mut error_bursts: HashMap<String, usize> = HashMap::new();
    let mut disguised_exe: HashMap<(String, String), usize> = HashMap::new();

    for line_res in reader.lines() {
        let Ok(line) = line_res else { continue };
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("#fields\t") {
            for (idx, name) in rest.split('\t').enumerate() {
                match name {
                    "id.orig_h" => col_src = Some(idx),
                    "method" => col_method = Some(idx),
                    "uri" => col_uri = Some(idx),
                    "status_code" => col_status = Some(idx),
                    "resp_mime_types" => col_mime = Some(idx),
                    _ => {}
                }
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let src = col_src.and_then(|i| fields.get(i)).copied().unwrap_or("-");
        if src == "-" {
            continue;
        }
        stats.http_lines += 1;

        let method = col_method.and_then(|i| fields.get(i)).copied().unwrap_or("");
        if !method.is_empty()
            && method != "-"
            && !method.eq_ignore_ascii_case("GET")
            && !method.eq_ignore_ascii_case("POST")
            && !method.eq_ignore_ascii_case("CONNECT")
        {
            *unusual_methods.entry(src.to_string()).or_insert(0) += 1;
        }

        let status = col_status.and_then(|i| fields.get(i)).copied().unwrap_or("");
        if status.starts_with('4') || status.starts_with('5') {
            *error_bursts.entry(src.to_string()).or_insert(0) += 1;
        }

        let mime = col_mime.and_then(|i| fields.get(i)).copied().unwrap_or("");
        if mime.contains("dosexec") || mime.contains("portable-executable") {
            let uri = col_uri.and_then(|i| fields.get(i)).copied().unwrap_or("");
            let ext = uri_extension(uri).to_ascii_lowercase();
            if DISGUISE_EXTS.contains(&ext.as_str()) {
                *disguised_exe.entry((src.to_string(), uri.to_string())).or_insert(0) += 1;
            }
        }
    }

    for (host, count) in unusual_methods {
        if count > 5 {
            stats.findings.push(Finding {
                rule_id: "HTTP-01",
                severity: "중간",
                host,
                summary: format!("비정상 HTTP 메소드 {count}회 반복"),
                count,
            });
        }
    }
    for ((host, uri), count) in disguised_exe {
        stats.findings.push(Finding {
            rule_id: "HTTP-02",
            severity: "높음",
            host,
            summary: format!("위장 실행파일 다운로드 ({uri})"),
            count,
        });
    }
    for (host, count) in error_bursts {
        if count >= 20 {
            stats.findings.push(Finding {
                rule_id: "HTTP-03",
                severity: "낮음",
                host,
                summary: format!("HTTP 4xx/5xx 오류 응답 {count}회 집중"),
                count,
            });
        }
    }
}

pub fn scan_zeek_dns<R: BufRead>(reader: R, stats: &mut ScanStats) {
    let mut col_src: Option<usize> = None;
    let mut col_query: Option<usize> = None;
    let mut col_rcode: Option<usize> = None;

    let mut tunneling: HashMap<String, (usize, HashSet<String>)> = HashMap::new();
    let mut nxdomain: HashMap<String, usize> = HashMap::new();

    for line_res in reader.lines() {
        let Ok(line) = line_res else { continue };
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("#fields\t") {
            for (idx, name) in rest.split('\t').enumerate() {
                match name {
                    "id.orig_h" => col_src = Some(idx),
                    "query" => col_query = Some(idx),
                    "rcode_name" => col_rcode = Some(idx),
                    _ => {}
                }
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let src = col_src.and_then(|i| fields.get(i)).copied().unwrap_or("-");
        if src == "-" {
            continue;
        }
        stats.dns_lines += 1;

        let query = col_query.and_then(|i| fields.get(i)).copied().unwrap_or("");
        if let Some(first_label) = query.split('.').next() {
            if first_label.len() >= 24 && shannon_entropy(first_label) >= 3.6 {
                let entry = tunneling.entry(src.to_string()).or_default();
                entry.0 += 1;
                if entry.1.len() < 100 {
                    entry.1.insert(query.to_string());
                }
            }
        }

        let rcode = col_rcode.and_then(|i| fields.get(i)).copied().unwrap_or("");
        if rcode.eq_ignore_ascii_case("NXDOMAIN") {
            *nxdomain.entry(src.to_string()).or_insert(0) += 1;
        }
    }

    for (host, (count, unique_q)) in tunneling {
        if count >= 5 {
            stats.findings.push(Finding {
                rule_id: "DNS-01",
                severity: "높음",
                host,
                summary: format!("고엔트로피 장문 DNS 터널링 의심 ({count}건, 고유 질의 {}+)", unique_q.len()),
                count,
            });
        }
    }
    for (host, count) in nxdomain {
        if count >= 20 {
            stats.findings.push(Finding {
                rule_id: "DNS-02",
                severity: "중간",
                host,
                summary: format!("NXDOMAIN 응답 급증 ({count}건)"),
                count,
            });
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("Usage: loghunt-rs <http.log|dns.log> [...]");
        std::process::exit(1);
    }

    let t0 = Instant::now();
    let mut stats = ScanStats::default();
    for arg in &args {
        let path = Path::new(arg);
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("Failed to open {arg}: {e}");
                std::process::exit(1);
            }
        };
        let reader = BufReader::with_capacity(64 * 1024, file);
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname.contains("dns") {
            scan_zeek_dns(reader, &mut stats);
        } else {
            scan_zeek_http(reader, &mut stats);
        }
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let total_lines = stats.http_lines + stats.dns_lines;
    println!(
        "loghunt-rs: scanned {} lines (HTTP {}, DNS {}) in {:.4}s ({:.0} lines/s) -> {} findings",
        total_lines,
        stats.http_lines,
        stats.dns_lines,
        elapsed,
        total_lines as f64 / elapsed.max(1e-6),
        stats.findings.len()
    );
    for f in &stats.findings {
        println!("  [{}] {} | {} | {} ({}건)", f.severity, f.rule_id, f.host, f.summary, f.count);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_http_disguised_exe_and_unusual_methods() {
        let log = "#fields\tts\tid.orig_h\tmethod\turi\tstatus_code\tresp_mime_types\n\
                   1.0\t10.0.0.7\tGET\t/invoice.jpg\t200\tapplication/x-dosexec\n\
                   2.0\t10.0.0.9\tOPTIONS\t/a\t405\t-\n\
                   3.0\t10.0.0.9\tOPTIONS\t/b\t405\t-\n\
                   4.0\t10.0.0.9\tTRACE\t/c\t405\t-\n\
                   5.0\t10.0.0.9\tDELETE\t/d\t405\t-\n\
                   6.0\t10.0.0.9\tPUT\t/e\t405\t-\n\
                   7.0\t10.0.0.9\tHEAD\t/f\t405\t-\n";
        let mut stats = ScanStats::default();
        scan_zeek_http(Cursor::new(log), &mut stats);
        assert_eq!(stats.http_lines, 7);
        assert!(stats.findings.iter().any(|f| f.rule_id == "HTTP-02" && f.host == "10.0.0.7"));
        assert!(stats.findings.iter().any(|f| f.rule_id == "HTTP-01" && f.host == "10.0.0.9"));
    }

    #[test]
    fn test_dns_tunneling_entropy() {
        let mut log = String::from("#fields\tts\tid.orig_h\tquery\trcode_name\n");
        for i in 0..6 {
            log.push_str(&format!(
                "{i}.0\t10.0.0.7\ta9f8k3m2x7q1p5z4w8c6v0b{i}n2r4.c2.example\tNOERROR\n"
            ));
        }
        let mut stats = ScanStats::default();
        scan_zeek_dns(Cursor::new(log), &mut stats);
        assert!(stats.findings.iter().any(|f| f.rule_id == "DNS-01" && f.host == "10.0.0.7"));
    }
}
