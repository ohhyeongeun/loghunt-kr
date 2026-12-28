//! High-performance, zero-dependency Rust log scanner for `loghunt-kr`.
//!
//! Streams Zeek TSV `http.log` and `dns.log` files at native speed to detect:
//! - HTTP-01: Unusual HTTP methods (non-GET/POST/CONNECT bursts)
//! - HTTP-04: Disguised executable downloads (PE/dosexec MIME with non-exe extension)
//! - HTTP-06: Repeated 4xx/5xx error bursts (scanning/recon)
//! - DNS-01: High-entropy / long-label DNS tunneling queries
//! - DNS-03: High NXDOMAIN bursts (DGA / scanning)
//!
//! Rule IDs follow the Python rule catalog in `src/loghunt/rules.py`;
//! HTTP-06 is the Rust scanner's additional error-burst detector.

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum LogKind {
    Http,
    Dns,
}

#[derive(Default)]
struct HttpColumns {
    src: Option<usize>,
    method: Option<usize>,
    uri: Option<usize>,
    status: Option<usize>,
    mime: Option<usize>,
}

#[derive(Default)]
struct DnsColumns {
    src: Option<usize>,
    query: Option<usize>,
    rcode: Option<usize>,
}

/// Aggregates detector state across every input file, so thresholds do not
/// depend on where log rotation split the events. Call [`Scanner::finish`]
/// after the last file to turn the counters into findings.
#[derive(Default)]
pub struct Scanner {
    stats: ScanStats,
    unusual_methods: HashMap<String, usize>,
    error_bursts: HashMap<String, usize>,
    disguised_exe: HashMap<(String, String), usize>,
    tunneling: HashMap<String, (usize, HashSet<String>)>,
    nxdomain: HashMap<String, usize>,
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

fn kind_from_fields(names: &[&str]) -> Option<LogKind> {
    let has = |name: &str| names.contains(&name);
    if has("query") && (has("rcode_name") || has("qtype_name")) {
        Some(LogKind::Dns)
    } else if has("method") || has("status_code") {
        Some(LogKind::Http)
    } else {
        None
    }
}

fn kind_from_header(line: &str) -> Option<LogKind> {
    if let Some(rest) = line.strip_prefix("#path\t") {
        match rest.trim() {
            "http" => return Some(LogKind::Http),
            "dns" => return Some(LogKind::Dns),
            _ => return None,
        }
    }
    if let Some(rest) = line.strip_prefix("#fields\t") {
        let names: Vec<&str> = rest.split('\t').collect();
        return kind_from_fields(&names);
    }
    None
}

impl Scanner {
    /// Scan one Zeek TSV stream. The log type comes from the `#path` /
    /// `#fields` header, never from the filename, so a renamed log is still
    /// scanned with the right detectors. Read failures are returned to the
    /// caller instead of being retried or silently skipped.
    pub fn scan_zeek<R: BufRead>(&mut self, mut reader: R) -> io::Result<()> {
        let mut prefix: Vec<String> = Vec::new();
        let mut kind: Option<LogKind> = None;
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line)? == 0 {
                break;
            }
            let line = line.trim_end_matches(['\r', '\n']).to_string();
            if kind.is_none() {
                kind = kind_from_header(&line);
            }
            if let Some(kind) = kind {
                self.scan_stream(
                    kind,
                    prefix
                        .into_iter()
                        .map(Ok)
                        .chain(std::iter::once(Ok(line)))
                        .chain(reader.lines()),
                )?;
                return Ok(());
            }
            if !line.is_empty() && !line.starts_with('#') {
                break;
            }
            prefix.push(line);
            if prefix.len() > 1024 {
                break;
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Zeek #path/#fields 헤더로 HTTP/DNS 로그를 인식할 수 없습니다",
        ))
    }

    fn scan_stream<I>(&mut self, kind: LogKind, lines: I) -> io::Result<()>
    where
        I: Iterator<Item = io::Result<String>>,
    {
        let mut http_cols = HttpColumns::default();
        let mut dns_cols = DnsColumns::default();
        for line in lines {
            let line = line?;
            match kind {
                LogKind::Http => self.scan_http_line(&line, &mut http_cols),
                LogKind::Dns => self.scan_dns_line(&line, &mut dns_cols),
            }
        }
        Ok(())
    }

    fn scan_http_line(&mut self, line: &str, cols: &mut HttpColumns) {
        if line.is_empty() {
            return;
        }
        if let Some(rest) = line.strip_prefix("#fields\t") {
            for (idx, name) in rest.split('\t').enumerate() {
                match name {
                    "id.orig_h" => cols.src = Some(idx),
                    "method" => cols.method = Some(idx),
                    "uri" => cols.uri = Some(idx),
                    "status_code" => cols.status = Some(idx),
                    "resp_mime_types" => cols.mime = Some(idx),
                    _ => {}
                }
            }
            return;
        }
        if line.starts_with('#') {
            return;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let src = cols.src.and_then(|i| fields.get(i)).copied().unwrap_or("-");
        if src == "-" {
            return;
        }
        self.stats.http_lines += 1;

        let method = cols.method.and_then(|i| fields.get(i)).copied().unwrap_or("");
        if !method.is_empty()
            && method != "-"
            && !method.eq_ignore_ascii_case("GET")
            && !method.eq_ignore_ascii_case("POST")
            && !method.eq_ignore_ascii_case("CONNECT")
        {
            *self.unusual_methods.entry(src.to_string()).or_insert(0) += 1;
        }

        let status = cols.status.and_then(|i| fields.get(i)).copied().unwrap_or("");
        if status.starts_with('4') || status.starts_with('5') {
            *self.error_bursts.entry(src.to_string()).or_insert(0) += 1;
        }

        let mime = cols.mime.and_then(|i| fields.get(i)).copied().unwrap_or("");
        if mime.contains("dosexec") || mime.contains("portable-executable") {
            let uri = cols.uri.and_then(|i| fields.get(i)).copied().unwrap_or("");
            let ext = uri_extension(uri).to_ascii_lowercase();
            if DISGUISE_EXTS.contains(&ext.as_str()) {
                *self
                    .disguised_exe
                    .entry((src.to_string(), uri.to_string()))
                    .or_insert(0) += 1;
            }
        }
    }

    fn scan_dns_line(&mut self, line: &str, cols: &mut DnsColumns) {
        if line.is_empty() {
            return;
        }
        if let Some(rest) = line.strip_prefix("#fields\t") {
            for (idx, name) in rest.split('\t').enumerate() {
                match name {
                    "id.orig_h" => cols.src = Some(idx),
                    "query" => cols.query = Some(idx),
                    "rcode_name" => cols.rcode = Some(idx),
                    _ => {}
                }
            }
            return;
        }
        if line.starts_with('#') {
            return;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let src = cols.src.and_then(|i| fields.get(i)).copied().unwrap_or("-");
        if src == "-" {
            return;
        }
        self.stats.dns_lines += 1;

        let query = cols.query.and_then(|i| fields.get(i)).copied().unwrap_or("");
        if let Some(first_label) = query.split('.').next() {
            if first_label.len() >= 24 && shannon_entropy(first_label) >= 3.6 {
                let entry = self.tunneling.entry(src.to_string()).or_default();
                entry.0 += 1;
                if entry.1.len() < 100 {
                    entry.1.insert(query.to_string());
                }
            }
        }

        let rcode = cols.rcode.and_then(|i| fields.get(i)).copied().unwrap_or("");
        if rcode.eq_ignore_ascii_case("NXDOMAIN") {
            *self.nxdomain.entry(src.to_string()).or_insert(0) += 1;
        }
    }

    pub fn finish(mut self) -> ScanStats {
        for (host, count) in self.unusual_methods.drain() {
            if count > 5 {
                self.stats.findings.push(Finding {
                    rule_id: "HTTP-01",
                    severity: "중간",
                    host,
                    summary: format!("비정상 HTTP 메소드 {count}회 반복"),
                    count,
                });
            }
        }
        for ((host, uri), count) in self.disguised_exe.drain() {
            self.stats.findings.push(Finding {
                rule_id: "HTTP-04",
                severity: "높음",
                host,
                summary: format!("위장 실행파일 다운로드 ({uri})"),
                count,
            });
        }
        for (host, count) in self.error_bursts.drain() {
            if count >= 20 {
                self.stats.findings.push(Finding {
                    rule_id: "HTTP-06",
                    severity: "낮음",
                    host,
                    summary: format!("HTTP 4xx/5xx 오류 응답 {count}회 집중"),
                    count,
                });
            }
        }
        for (host, (count, unique_q)) in self.tunneling.drain() {
            if count >= 5 {
                self.stats.findings.push(Finding {
                    rule_id: "DNS-01",
                    severity: "높음",
                    host,
                    summary: format!(
                        "고엔트로피 장문 DNS 터널링 의심 ({count}건, 고유 질의 {}+)",
                        unique_q.len()
                    ),
                    count,
                });
            }
        }
        for (host, count) in self.nxdomain.drain() {
            if count >= 20 {
                self.stats.findings.push(Finding {
                    rule_id: "DNS-03",
                    severity: "중간",
                    host,
                    summary: format!("NXDOMAIN 응답 급증 ({count}건)"),
                    count,
                });
            }
        }
        self.stats.findings.sort_by(|a, b| {
            (a.rule_id, &a.host, &a.summary).cmp(&(b.rule_id, &b.host, &b.summary))
        });
        self.stats
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("Usage: loghunt-rs <http.log|dns.log> [...]");
        std::process::exit(1);
    }

    let t0 = Instant::now();
    let mut scanner = Scanner::default();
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
        if let Err(e) = scanner.scan_zeek(reader) {
            eprintln!("Failed to scan {arg}: {e}");
            std::process::exit(1);
        }
    }
    let stats = scanner.finish();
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
        println!(
            "  [{}] {} | {} | {} ({}건)",
            f.severity, f.rule_id, f.host, f.summary, f.count
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn http_log(rows: &[&str]) -> String {
        let mut log = String::from(
            "#path\thttp\n#fields\tts\tid.orig_h\tmethod\turi\tstatus_code\tresp_mime_types\n",
        );
        for row in rows {
            log.push_str(row);
            log.push('\n');
        }
        log
    }

    #[test]
    fn test_http_disguised_exe_and_unusual_methods() {
        let log = http_log(&[
            "1.0\t10.0.0.7\tGET\t/invoice.jpg\t200\tapplication/x-dosexec",
            "2.0\t10.0.0.9\tOPTIONS\t/a\t405\t-",
            "3.0\t10.0.0.9\tOPTIONS\t/b\t405\t-",
            "4.0\t10.0.0.9\tTRACE\t/c\t405\t-",
            "5.0\t10.0.0.9\tDELETE\t/d\t405\t-",
            "6.0\t10.0.0.9\tPUT\t/e\t405\t-",
            "7.0\t10.0.0.9\tHEAD\t/f\t405\t-",
        ]);
        let mut scanner = Scanner::default();
        scanner.scan_zeek(Cursor::new(log)).unwrap();
        let stats = scanner.finish();
        assert_eq!(stats.http_lines, 7);
        // HTTP-04 is the catalog ID for disguised executables; HTTP-02 is
        // upload-heavy traffic in the Python rules.
        assert!(stats
            .findings
            .iter()
            .any(|f| f.rule_id == "HTTP-04" && f.host == "10.0.0.7"));
        assert!(stats
            .findings
            .iter()
            .any(|f| f.rule_id == "HTTP-01" && f.host == "10.0.0.9"));
    }

    #[test]
    fn test_dns_tunneling_entropy() {
        let mut log = String::from("#path\tdns\n#fields\tts\tid.orig_h\tquery\trcode_name\n");
        for i in 0..6 {
            log.push_str(&format!(
                "{i}.0\t10.0.0.7\ta9f8k3m2x7q1p5z4w8c6v0b{i}n2r4.c2.example\tNOERROR\n"
            ));
        }
        let mut scanner = Scanner::default();
        scanner.scan_zeek(Cursor::new(log)).unwrap();
        let stats = scanner.finish();
        assert!(stats
            .findings
            .iter()
            .any(|f| f.rule_id == "DNS-01" && f.host == "10.0.0.7"));
    }

    #[test]
    fn test_counters_aggregate_across_files() {
        // Three unusual methods per rotated file: neither file alone crosses
        // the >5 threshold, together they must produce HTTP-01.
        let rows = [
            "1.0\t10.0.0.9\tOPTIONS\t/a\t405\t-",
            "2.0\t10.0.0.9\tOPTIONS\t/b\t405\t-",
            "3.0\t10.0.0.9\tOPTIONS\t/c\t405\t-",
        ];
        let mut scanner = Scanner::default();
        scanner.scan_zeek(Cursor::new(http_log(&rows))).unwrap();
        scanner.scan_zeek(Cursor::new(http_log(&rows))).unwrap();
        let stats = scanner.finish();
        let finding = stats
            .findings
            .iter()
            .find(|f| f.rule_id == "HTTP-01" && f.host == "10.0.0.9")
            .expect("split activity must still be detected");
        assert_eq!(finding.count, 6);
    }

    #[test]
    fn test_dns_detected_from_header_not_filename() {
        // No filename is involved here at all: #path alone selects the DNS
        // scanner, and NXDOMAIN bursts use the catalog ID DNS-03.
        let mut log = String::from("#path\tdns\n#fields\tts\tid.orig_h\tquery\trcode_name\n");
        for i in 0..20 {
            log.push_str(&format!("{i}.0\t10.0.0.7\tmissing{i}.example\tNXDOMAIN\n"));
        }
        let mut scanner = Scanner::default();
        scanner.scan_zeek(Cursor::new(log)).unwrap();
        let stats = scanner.finish();
        assert_eq!(stats.dns_lines, 20);
        assert_eq!(stats.http_lines, 0);
        assert!(stats
            .findings
            .iter()
            .any(|f| f.rule_id == "DNS-03" && f.count == 20));
    }

    #[test]
    fn test_fields_header_alone_selects_scanner() {
        let log = "#fields\tts\tid.orig_h\tquery\tqtype_name\trcode_name\n\
                   1.0\t10.0.0.7\texample.com\tA\tNOERROR\n";
        let mut scanner = Scanner::default();
        scanner.scan_zeek(Cursor::new(log)).unwrap();
        let stats = scanner.finish();
        assert_eq!(stats.dns_lines, 1);
    }

    struct FailingReader;

    impl io::Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("persistent read failure"))
        }
    }

    #[test]
    fn test_read_errors_propagate_instead_of_spinning() {
        let mut scanner = Scanner::default();
        let result = scanner.scan_zeek(BufReader::new(FailingReader));
        assert!(result.is_err());
    }

    #[test]
    fn test_unrecognized_log_is_an_error() {
        let mut scanner = Scanner::default();
        let result = scanner.scan_zeek(Cursor::new("not a zeek log\n"));
        assert!(result.is_err());
    }
}
