use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Timelike;
use encoding_rs::{EUC_KR, UTF_16LE};
use flate2::write::GzEncoder;
use flate2::Compression;
use loghunt_rs::cli::run_from_args;
use loghunt_rs::config::{self, Config};
use loghunt_rs::demo;
use loghunt_rs::readers::{self, Logs, NetworkEvent, SysmonEvent};
use loghunt_rs::report;
use loghunt_rs::rules::{self, Severity};
use serde_json::{json, Value};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> std::io::Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("loghunt_rs_test_{pid}_{id}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn default_cfg() -> Config {
    config::load(None).unwrap()
}

fn http_event(overrides: Value) -> NetworkEvent {
    let mut base = json!({
        "ts": 1.0,
        "id.orig_h": "10.0.0.5",
        "id.resp_h": "8.8.8.8",
        "id.resp_p": 80,
        "method": "GET",
        "host": "site.example",
        "uri": "/",
        "status_code": 200,
        "request_body_len": 0,
        "response_body_len": 10,
        "resp_mime_types": ["text/html"]
    });
    if let (Some(b), Some(o)) = (base.as_object_mut(), overrides.as_object()) {
        for (k, v) in o {
            b.insert(k.clone(), v.clone());
        }
    }
    readers::network_event_from_json(base.as_object().unwrap())
}

fn dns_event(query: &str, overrides: Value) -> NetworkEvent {
    let mut base = json!({
        "ts": 1.0,
        "id.orig_h": "10.0.0.5",
        "id.resp_h": "10.0.0.53",
        "id.resp_p": 53,
        "query": query,
        "rcode_name": "NOERROR"
    });
    if let (Some(b), Some(o)) = (base.as_object_mut(), overrides.as_object()) {
        for (k, v) in o {
            b.insert(k.clone(), v.clone());
        }
    }
    readers::network_event_from_json(base.as_object().unwrap())
}

fn sysmon_event(number: i64, overrides: Value) -> SysmonEvent {
    let mut base = json!({
        "EventID": number,
        "Computer": "PC1"
    });
    if let (Some(b), Some(o)) = (base.as_object_mut(), overrides.as_object()) {
        for (k, v) in o {
            b.insert(k.clone(), v.clone());
        }
    }
    readers::sysmon_event_from_json(base.as_object().unwrap()).unwrap()
}

fn hits(settings: &Config, logs: Logs) -> Vec<(&'static str, &'static str)> {
    rules::run(&logs, settings)
        .into_iter()
        .map(|f| (f.rule.id, f.severity.as_str()))
        .collect()
}

#[test]
fn test_demo_finds_exactly_what_was_planted() {
    let dir = TempDir::new().unwrap();
    demo::write(dir.path(), 7).unwrap();
    let paths = vec![
        dir.path().join("http.jsonl"),
        dir.path().join("dns.jsonl"),
        dir.path().join("sysmon.jsonl"),
    ];
    let logs = readers::read_paths(&paths).unwrap();
    let settings = config::load(Some(&dir.path().join("loghunt.toml"))).unwrap();
    let found = rules::run(&logs, &settings);

    let actual: HashSet<(String, String)> = found
        .iter()
        .map(|f| (f.rule.id.to_string(), f.host.clone()))
        .collect();
    let expected: HashSet<(String, String)> = demo::PLANTED
        .iter()
        .map(|&(r, h)| (r.to_string(), h.to_string()))
        .collect();
    assert_eq!(actual, expected);

    let rule_ids: HashSet<&str> = found.iter().map(|f| f.rule.id).collect();
    let all_rules: HashSet<&str> = rules::RULES.iter().map(|r| r.id).collect();
    assert_eq!(rule_ids, all_rules);

    let hosts = rules::summarize_hosts(&found, &rules::host_addresses(&logs, &settings));
    let top = &hosts[0];
    assert_eq!(top.name, "FAB-PC07 (10.10.1.17)");
    assert_eq!(top.sources, vec!["DNS", "HTTP", "Sysmon"]);
}

#[test]
fn test_upload_direction_and_internal_targets() {
    let cfg = default_cfg();
    let mb: i64 = 1024 * 1024;
    assert_eq!(
        hits(
            &cfg,
            Logs {
                http: vec![http_event(json!({"request_body_len": 5 * mb}))],
                ..Default::default()
            }
        ),
        vec![("HTTP-02", "중간")]
    );
    assert!(hits(
        &cfg,
        Logs {
            http: vec![http_event(json!({
                "request_body_len": 5 * mb,
                "response_body_len": 6 * mb
            }))],
            ..Default::default()
        }
    )
    .is_empty());
    assert!(hits(
        &cfg,
        Logs {
            http: vec![http_event(json!({
                "request_body_len": 5 * mb,
                "id.resp_h": "10.0.0.9"
            }))],
            ..Default::default()
        }
    )
    .is_empty());
    assert!(hits(
        &cfg,
        Logs {
            http: vec![http_event(json!({"request_body_len": 1000}))],
            ..Default::default()
        }
    )
    .is_empty());
}

#[test]
fn test_drive_by_needs_ip_host_and_referrer() {
    let cfg = default_cfg();
    assert_eq!(
        hits(
            &cfg,
            Logs {
                http: vec![http_event(json!({
                    "host": "8.8.8.8:8080",
                    "uri": "/a/x.exe?v=1",
                    "referrer": "http://news.example/"
                }))],
                ..Default::default()
            }
        ),
        vec![("HTTP-03", "높음")]
    );
    assert!(hits(
        &cfg,
        Logs {
            http: vec![http_event(json!({
                "host": "site.example",
                "uri": "/a/x.exe?v=1",
                "referrer": "http://news.example/"
            }))],
            ..Default::default()
        }
    )
    .is_empty());
    assert!(hits(
        &cfg,
        Logs {
            http: vec![http_event(json!({
                "host": "8.8.8.8",
                "uri": "/a/x.exe"
            }))],
            ..Default::default()
        }
    )
    .is_empty());
    assert!(hits(
        &cfg,
        Logs {
            http: vec![http_event(json!({
                "host": "8.8.8.8",
                "status_code": 404,
                "uri": "/a/x.exe?v=1",
                "referrer": "http://news.example/"
            }))],
            ..Default::default()
        }
    )
    .is_empty());
}

#[test]
fn test_disguised_executable() {
    let cfg = default_cfg();
    let cases: &[(&str, Vec<(&str, &str)>)] = &[
        ("/a.jpg?x=b.exe", vec![("HTTP-04", "높음")]),
        ("/get.php?id=1", vec![("HTTP-04", "중간")]),
        ("/setup.EXE", vec![]),
        ("/download", vec![]),
    ];
    for (uri, expected) in cases {
        let actual = hits(
            &cfg,
            Logs {
                http: vec![http_event(json!({
                    "uri": uri,
                    "resp_mime_types": ["application/x-dosexec"]
                }))],
                ..Default::default()
            },
        );
        assert_eq!(actual, *expected, "uri={uri}");
    }
}

#[test]
fn test_method_threshold_is_exclusive() {
    let cfg = default_cfg();
    let ten = vec![http_event(json!({"method": "OPTIONS"})); 10];
    assert!(hits(&cfg, Logs { http: ten, ..Default::default() }).is_empty());

    let eleven = vec![http_event(json!({"method": "OPTIONS"})); 11];
    assert_eq!(
        hits(&cfg, Logs { http: eleven, ..Default::default() }),
        vec![("HTTP-01", "중간")]
    );
}

#[test]
fn test_split_domain() {
    let cases = [
        ("a.b.example.com", ("a.b", "example.com")),
        ("www.site.co.kr", ("www", "site.co.kr")),
        ("site.co.kr", ("", "site.co.kr")),
        ("localhost", ("", "localhost")),
        ("x.co.", ("", "x.co")),
    ];
    for (name, (exp_sub, exp_dom)) in cases {
        assert_eq!(
            rules::split_domain(name),
            (exp_sub.to_string(), exp_dom.to_string()),
            "name={name}"
        );
    }
}

#[test]
fn test_long_subdomain_allowlist_matches_whole_labels() {
    let cfg = default_cfg();
    let long = "a".repeat(30);
    assert!(hits(
        &cfg,
        Logs {
            dns: vec![dns_event(&format!("{long}.amazonaws.com"), json!({}))],
            ..Default::default()
        }
    )
    .is_empty());
    assert_eq!(
        hits(
            &cfg,
            Logs {
                dns: vec![dns_event(&format!("{long}.evilamazonaws.com"), json!({}))],
                ..Default::default()
            }
        ),
        vec![("DNS-01", "낮음")]
    );
    let many: Vec<NetworkEvent> = (0..20)
        .map(|n| dns_event(&format!("{long}{n}.t.example"), json!({})))
        .collect();
    assert_eq!(
        hits(&cfg, Logs { dns: many, ..Default::default() }),
        vec![("DNS-01", "높음")]
    );
}

#[test]
fn test_unauthorized_dns() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("c.toml");
    fs::write(&cfg_path, "[network]\ndns_servers = [\"10.0.0.53\"]\n").unwrap();
    let settings = config::load(Some(&cfg_path)).unwrap();

    assert_eq!(
        hits(
            &settings,
            Logs {
                dns: vec![dns_event("a.example", json!({"id.resp_h": "1.1.1.1"}))],
                ..Default::default()
            }
        ),
        vec![("DNS-02", "중간")]
    );
    assert!(hits(
        &settings,
        Logs {
            dns: vec![dns_event("a.example", json!({}))],
            ..Default::default()
        }
    )
    .is_empty());
    assert!(hits(
        &settings,
        Logs {
            dns: vec![dns_event(
                "a.example",
                json!({"id.orig_h": "10.0.0.53", "id.resp_h": "1.1.1.1"})
            )],
            ..Default::default()
        }
    )
    .is_empty());
    assert!(hits(
        &settings,
        Logs {
            dns: vec![dns_event(
                "a.example",
                json!({"id.resp_h": "224.0.0.251", "id.resp_p": 5353})
            )],
            ..Default::default()
        }
    )
    .is_empty());
    assert!(hits(
        &default_cfg(),
        Logs {
            dns: vec![dns_event("a.example", json!({"id.resp_h": "1.1.1.1"}))],
            ..Default::default()
        }
    )
    .is_empty());
}

#[test]
fn test_nxdomain_counts_distinct_names() {
    let cfg = default_cfg();
    let same = vec![dns_event("same.example", json!({"rcode_name": "NXDOMAIN"})); 100];
    assert!(hits(&cfg, Logs { dns: same, ..Default::default() }).is_empty());

    let many: Vec<NetworkEvent> = (0..20)
        .map(|n| dns_event(&format!("n{n}.example"), json!({"rcode_name": "NXDomain"})))
        .collect();
    assert_eq!(
        hits(&cfg, Logs { dns: many, ..Default::default() }),
        vec![("DNS-03", "높음")]
    );
}

#[test]
fn test_unusual_folder() {
    let cfg = default_cfg();
    let cases: &[(&str, Vec<&str>)] = &[
        (r"C:\Windows\System32\svchost.exe", vec![]),
        (r"C:\Program Files\App\a.exe", vec![]),
        (r"C:\Windows\Temp\a.exe", vec!["높음"]),
        (r"C:\data\system32\a.exe", vec!["낮음"]),
        (r"C:\WindowsFake\a.exe", vec!["낮음"]),
        (r"C:\$Recycle.Bin\S-1\a.exe", vec!["높음"]),
        (r"C:\Users\kim\Downloads\a.exe", vec!["중간"]),
    ];
    for (image, expected) in cases {
        let actual = hits(
            &cfg,
            Logs {
                sysmon: vec![sysmon_event(1, json!({"Image": image}))],
                ..Default::default()
            },
        );
        let exp: Vec<(&str, &str)> = expected.iter().map(|&s| ("END-01", s)).collect();
        assert_eq!(actual, exp, "image={image}");
    }
}

#[test]
fn test_self_delete_requires_own_file() {
    let cfg = default_cfg();
    assert_eq!(
        hits(
            &cfg,
            Logs {
                sysmon: vec![sysmon_event(
                    1,
                    json!({
                        "Image": r"C:\Windows\System32\cmd.exe",
                        "ParentImage": r"C:\Program Files\A\a.exe",
                        "CommandLine": "cmd /c del a.exe"
                    })
                )],
                ..Default::default()
            }
        ),
        vec![("END-02", "높음")]
    );
    assert!(hits(
        &cfg,
        Logs {
            sysmon: vec![sysmon_event(
                1,
                json!({
                    "Image": r"C:\Windows\System32\cmd.exe",
                    "ParentImage": r"C:\Program Files\A\a.exe",
                    "CommandLine": "cmd /c del old.log"
                })
            )],
            ..Default::default()
        }
    )
    .is_empty());
    assert!(hits(
        &cfg,
        Logs {
            sysmon: vec![sysmon_event(
                1,
                json!({
                    "Image": r"C:\Windows\System32\cmd.exe",
                    "ParentImage": r"C:\Program Files\A\a.exe",
                    "CommandLine": "cmd /c model a.exe"
                })
            )],
            ..Default::default()
        }
    )
    .is_empty());
}

#[test]
fn test_connection_burst() {
    let cfg = default_cfg();
    let image = r"D:\tool\t.exe";
    let connect = |count: usize, target: &dyn Fn(usize) -> String| -> Vec<SysmonEvent> {
        (0..count)
            .map(|n| sysmon_event(3, json!({"Image": image, "DestinationIp": target(n)})))
            .collect()
    };

    assert!(hits(
        &cfg,
        Logs {
            sysmon: connect(50, &|_| "8.8.8.8".to_string()),
            ..Default::default()
        }
    )
    .is_empty());
    assert_eq!(
        hits(
            &cfg,
            Logs {
                sysmon: connect(51, &|_| "8.8.8.8".to_string()),
                ..Default::default()
            }
        ),
        vec![("END-03", "높음")]
    );
    assert_eq!(
        hits(
            &cfg,
            Logs {
                sysmon: connect(21, &|n| format!("8.8.8.{n}")),
                ..Default::default()
            }
        ),
        vec![("END-03", "높음")]
    );
    assert!(hits(
        &cfg,
        Logs {
            sysmon: connect(60, &|_| "192.168.0.9".to_string()),
            ..Default::default()
        }
    )
    .is_empty());
}

#[test]
fn test_netsh_severity() {
    let cfg = default_cfg();
    let image = r"C:\Windows\System32\netsh.exe";
    let show = sysmon_event(1, json!({"Image": image, "CommandLine": "netsh interface show interface"}));
    let proxy = sysmon_event(
        1,
        json!({"Image": image, "CommandLine": "netsh interface portproxy add v4tov4 listenport=80"}),
    );
    assert_eq!(
        hits(&cfg, Logs { sysmon: vec![show], ..Default::default() }),
        vec![("END-04", "낮음")]
    );
    assert_eq!(
        hits(&cfg, Logs { sysmon: vec![proxy], ..Default::default() }),
        vec![("END-04", "높음")]
    );
}

#[test]
fn test_zeek_tsv_and_gzip() {
    let zeek = concat!(
        "#separator \\x09\n",
        "#set_separator\t,\n",
        "#empty_field\t(empty)\n",
        "#unset_field\t-\n",
        "#path\tdns\n",
        "#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tquery\trcode_name\n",
        "#types\ttime\taddr\taddr\tport\tstring\tstring\n",
        "1700000000.5\t10.0.0.5\t10.0.0.53\t53\ta\\x09b.example\tNXDOMAIN\n",
        "broken line\n",
        "1700000001.5\t10.0.0.5\t10.0.0.53\t53\t-\t-\n",
        "#close\t2025\n"
    );
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("dns.log.gz");
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(zeek.as_bytes()).unwrap();
    fs::write(&path, encoder.finish().unwrap()).unwrap();

    let logs = readers::read_paths(&[dir.path().to_path_buf()]).unwrap();
    let queries: Vec<&str> = logs.dns.iter().map(|e| e.query.as_str()).collect();
    assert_eq!(queries, vec!["a\tb.example", ""]);
    assert_eq!(
        logs.dns[0].time.unwrap().format("%Y").to_string(),
        "2023"
    );
    assert_eq!(logs.skipped_lines, 1);
}

#[test]
fn test_sysmon_xml_encodings() {
    let make_xml = |provider: &str| {
        format!(
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="{provider}"/><EventID>1</EventID><Computer>PC1</Computer></System><EventData>
<Data Name="UtcTime">2025-01-02 03:04:05.678</Data><Data Name="Image">C:\Temp\한글.exe</Data>
</EventData></Event>"#
        )
    };
    let events = format!(
        "{}{}",
        make_xml("Microsoft-Windows-Sysmon"),
        make_xml("Kernel-General")
    );
    let wrapped = format!(r#"<?xml version="1.0"?><Events>{events}</Events>"#);

    let encode = |enc: &str, text: &str| -> Vec<u8> {
        match enc {
            "utf-8" => text.as_bytes().to_vec(),
            "utf-16" => {
                let mut out = vec![0xff, 0xfe];
                for u in text.encode_utf16() {
                    out.extend_from_slice(&u.to_le_bytes());
                }
                let _ = UTF_16LE;
                out
            }
            "cp949" => {
                let (bytes, _, _) = EUC_KR.encode(text);
                bytes.into_owned()
            }
            _ => unreachable!(),
        }
    };

    let dir = TempDir::new().unwrap();
    for enc in ["utf-8", "utf-16", "cp949"] {
        let path = dir.path().join("s.xml");
        fs::write(&path, encode(enc, &events)).unwrap();
        let logs = readers::read_paths(&[path.clone()]).unwrap();
        assert_eq!(logs.sysmon.len(), 1, "enc={enc}");
        assert_eq!(logs.sysmon[0].image, r"C:\Temp\한글.exe", "enc={enc}");
        assert_eq!(logs.sysmon[0].time.unwrap().hour(), 3, "enc={enc}");

        fs::write(&path, encode(enc, &wrapped)).unwrap();
        let logs2 = readers::read_paths(&[path]).unwrap();
        assert_eq!(logs2.sysmon.len(), 1, "wrapped enc={enc}");
    }
}

#[test]
fn test_bad_inputs() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("x.xml");
    fs::write(&path, r#"<!DOCTYPE x [<!ENTITY a "b">]><Event/>"#).unwrap();
    let err = readers::read_paths(&[path.clone()]).unwrap_err().to_string();
    assert!(err.contains("DOCTYPE"), "err={err}");

    fs::write(&path, "hello").unwrap();
    let err = readers::read_paths(&[path]).unwrap_err().to_string();
    assert!(err.contains("인식"), "err={err}");

    let err = readers::read_paths(&[dir.path().join("none.log")])
        .unwrap_err()
        .to_string();
    assert!(err.contains("찾을 수"), "err={err}");
}

#[test]
fn test_config_mistakes_are_reported() {
    let dir = TempDir::new().unwrap();
    let bad_configs = [
        "[network]\ndns_server = []",
        "[thresholds]\na = 1",
        "[threshold]\nupload_mb = \"1\"",
        "[network]\ndns_servers = [\"abc\"]",
        "[network",
    ];
    for text in bad_configs {
        let path = dir.path().join("c.toml");
        fs::write(&path, text).unwrap();
        assert!(config::load(Some(&path)).is_err(), "should fail: {text}");
    }
}

#[test]
fn test_report_escapes_log_content() {
    let cfg = default_cfg();
    let attack = "<script>alert(1)</script>";
    let event = http_event(json!({
        "uri": format!("/{attack}/a.jpg"),
        "resp_mime_types": ["application/x-dosexec"]
    }));
    let logs = Logs {
        http: vec![event],
        ..Default::default()
    };
    let findings = rules::run(&logs, &cfg);
    assert_eq!(findings[0].severity, Severity::High);
    let html = report::to_html(&findings, &rules::summarize_hosts(&findings, &Default::default()), &logs);
    assert!(!html.contains("<script"));
    assert!(html.contains("&lt;script&gt;"));
}

#[test]
fn test_terminal_control_characters_are_removed() {
    let dir = TempDir::new().unwrap();
    let row = json!({
        "EventID": 1,
        "Computer": "PC\x1b[2J",
        "Image": "C:\\Temp\\a\x1b]0;x\x07.exe"
    });
    let path = dir.path().join("s.json");
    fs::write(&path, serde_json::to_string(&row).unwrap()).unwrap();
    let out_dir = dir.path().join("out");

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_from_args(
        [
            "loghunt",
            "scan",
            path.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
        ],
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&err));
    let stdout = String::from_utf8(out).unwrap();
    assert!(!stdout.contains('\x1b'));
}

#[test]
fn test_cli_end_to_end() {
    let dir = TempDir::new().unwrap();
    let report_dir = dir.path().join("r");

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_from_args(
        ["loghunt", "demo", "-o", report_dir.to_str().unwrap()],
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&err));
    let stdout = String::from_utf8(out).unwrap();
    assert!(stdout.contains("먼저 볼 호스트: FAB-PC07"), "stdout={stdout}");

    let findings_json: Value =
        serde_json::from_str(&fs::read_to_string(report_dir.join("findings.json")).unwrap())
            .unwrap();
    assert_eq!(findings_json["skipped_lines"], 0);
    assert!(report_dir.join("report.html").is_file());

    // init-config creates once, refuses overwrite
    let target = dir.path().join("c.toml");
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run_from_args(["loghunt", "init-config", target.to_str().unwrap()], &mut out, &mut err),
        0
    );
    assert_eq!(
        run_from_args(["loghunt", "init-config", target.to_str().unwrap()], &mut out, &mut err),
        1
    );
    assert_eq!(config::load(Some(&target)).unwrap(), default_cfg());

    // scan missing path returns 1
    let missing = dir.path().join("none");
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run_from_args(["loghunt", "scan", missing.to_str().unwrap()], &mut out, &mut err),
        1
    );

    // rules subcommand succeeds and lists all 12 rules
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(run_from_args(["loghunt", "rules"], &mut out, &mut err), 0);
    let rules_out = String::from_utf8(out).unwrap();
    assert!(rules_out.contains("HTTP-01"));
    assert!(rules_out.contains("END-04"));
}
