//! 가상 반도체 공장망의 로그. 정상 활동 속에 규칙별 이상행위를 하나씩 심습니다.
//! 외부 주소는 문서용 예약 대역(192.0.2.0/24 등)과 예약 도메인(example)만 사용합니다.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

use chrono::{DateTime, Duration, TimeZone, Utc};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{json, Value};

use crate::error::Result;

pub const DNS_SERVER: &str = "10.10.0.53";

pub const DEMO_CONFIG: &str = "# 데모 공장망 설정\n[network]\ninternal = [\"10.0.0.0/8\"]\ndns_servers = [\"10.10.0.53\"]\n";

/// 심어 둔 이상행위: (규칙, 호스트). 테스트에서 탐지 결과와 비교합니다.
pub const PLANTED: &[(&str, &str)] = &[
    ("HTTP-01", "10.10.1.12"),
    ("HTTP-02", "10.10.1.17"),
    ("HTTP-03", "10.10.1.17"),
    ("HTTP-04", "10.10.1.14"),
    ("HTTP-05", "10.10.1.15"),
    ("DNS-01", "10.10.1.17"),
    ("DNS-02", "10.10.1.15"),
    ("DNS-03", "10.10.1.19"),
    ("END-01", "FAB-PC07"),
    ("END-02", "FAB-PC07"),
    ("END-03", "FAB-PC07"),
    ("END-04", "FAB-PC11"),
];

pub fn pcs() -> BTreeMap<String, String> {
    (1..=12)
        .map(|n| (format!("FAB-PC{n:02}"), format!("10.10.1.{}", 10 + n)))
        .collect()
}

pub fn write(directory: &Path, seed: u64) -> Result<()> {
    let mut rng = StdRng::seed_from_u64(seed);
    let day: DateTime<Utc> = Utc.with_ymd_and_hms(2025, 11, 3, 9, 0, 0).unwrap();
    let pc_map = pcs();

    let mut http: Vec<(f64, Value)> = Vec::new();
    let mut dns: Vec<(f64, Value)> = Vec::new();
    let mut sysmon: Vec<(String, Value)> = Vec::new();

    let at = |minutes: f64| -> DateTime<Utc> {
        let millis = (minutes * 60_000.0).round() as i64;
        day + Duration::milliseconds(millis)
    };

    let ts_of = |minutes: f64| -> f64 {
        let dt = at(minutes);
        dt.timestamp() as f64 + (dt.timestamp_subsec_nanos() as f64 / 1_000_000_000.0)
    };

    #[allow(clippy::too_many_arguments)]
    let mut push_web = |minute: f64,
                        src: &str,
                        dst: &str,
                        host: &str,
                        uri: &str,
                        method: &str,
                        referrer: Option<&str>,
                        up: i64,
                        down: i64,
                        status: i64,
                        mime: &str,
                        port: i64| {
        let ts = ts_of(minute);
        let mut obj = json!({
            "ts": ts,
            "id.orig_h": src,
            "id.orig_p": 50000,
            "id.resp_h": dst,
            "id.resp_p": port,
            "method": method,
            "host": host,
            "uri": uri,
            "request_body_len": up,
            "response_body_len": down,
            "status_code": status,
            "resp_mime_types": [mime],
        });
        if let Some(r) = referrer {
            obj.as_object_mut()
                .unwrap()
                .insert("referrer".to_string(), json!(r));
        }
        http.push((ts, obj));
    };

    let mut push_dns = |minute: f64, src: &str, query: &str, server: &str, rcode: &str| {
        let ts = ts_of(minute);
        dns.push((
            ts,
            json!({
                "ts": ts,
                "id.orig_h": src,
                "id.orig_p": 53000,
                "id.resp_h": server,
                "id.resp_p": 53,
                "query": query,
                "qtype_name": "A",
                "rcode_name": rcode,
            }),
        ));
    };

    let mut push_sysmon =
        |minute: f64, host: &str, number: i64, image: &str, extra: &[(&str, &str)]| {
            let utc_time = at(minute).format("%Y-%m-%d %H:%M:%S.000").to_string();
            let mut obj = json!({
                "EventID": number,
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "Computer": host,
                "UtcTime": utc_time,
                "Image": image,
                "User": "FAB\\operator",
            });
            let map = obj.as_object_mut().unwrap();
            for &(k, v) in extra {
                map.insert(k.to_string(), json!(v));
            }
            sysmon.push((utc_time, obj));
        };

    // 정상 활동
    let sites = [
        ("mes.fab.example", "10.10.0.20"),
        ("news.example", "192.0.2.10"),
        ("vendor.example", "192.0.2.20"),
    ];
    let chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    let up_choices = [0i64, 0, 800];

    for (host, ip) in &pc_map {
        push_sysmon(
            0.0,
            host,
            1,
            r"C:\Windows\explorer.exe",
            &[
                ("ParentImage", r"C:\Windows\userinit.exe"),
                ("CommandLine", "explorer.exe"),
            ],
        );
        push_sysmon(
            1.0,
            host,
            1,
            chrome,
            &[
                ("ParentImage", r"C:\Windows\explorer.exe"),
                ("CommandLine", "chrome.exe"),
            ],
        );
        for _ in 0..60 {
            let minute = rng.gen_range(2.0..480.0);
            let (name, address) = sites[rng.gen_range(0..sites.len())];
            push_dns(minute, ip, name, DNS_SERVER, "NOERROR");
            let page = rng.gen_range(0..50);
            let up = up_choices[rng.gen_range(0..up_choices.len())];
            let down = rng.gen_range(5_000..400_000);
            push_web(
                minute,
                ip,
                address,
                name,
                &format!("/page/{page}"),
                "GET",
                None,
                up,
                down,
                200,
                "text/html",
                80,
            );
            push_sysmon(
                minute,
                host,
                3,
                chrome,
                &[("SourceIp", ip), ("DestinationIp", address)],
            );
        }
        push_dns(
            rng.gen_range(2.0..480.0),
            ip,
            "intranet-old.fab.example",
            DNS_SERVER,
            "NXDOMAIN",
        );
        push_dns(
            rng.gen_range(2.0..480.0),
            ip,
            "e1234567890abcdef1234567890.a.akamaized.net",
            DNS_SERVER,
            "NOERROR",
        );
        push_web(
            rng.gen_range(2.0..480.0),
            ip,
            "192.0.2.20",
            "vendor.example",
            "/tools/viewer.exe",
            "GET",
            Some("http://vendor.example/"),
            0,
            20_000,
            200,
            "application/x-dosexec",
            80,
        );
    }

    // PC02: 메소드 점검
    let methods = ["OPTIONS", "TRACE", "DELETE"];
    for n in 0..24 {
        push_web(
            60.0 + n as f64 / 10.0,
            &pc_map["FAB-PC02"],
            "10.10.0.20",
            "mes.fab.example",
            &format!("/api/{n}"),
            methods[n % 3],
            None,
            0,
            20_000,
            405,
            "text/html",
            80,
        );
    }

    // PC04: 그림으로 위장한 실행파일
    push_web(
        95.0,
        &pc_map["FAB-PC04"],
        "192.0.2.77",
        "photos.example",
        "/img/wafer_map.jpg?id=3",
        "GET",
        None,
        0,
        20_000,
        200,
        "application/x-dosexec",
        80,
    );

    // PC05: 외부 프록시와 외부 DNS
    for n in 0..12 {
        push_web(
            120.0 + n as f64,
            &pc_map["FAB-PC05"],
            "198.51.100.8",
            "blocked.example:443",
            "blocked.example:443",
            "CONNECT",
            None,
            0,
            20_000,
            200,
            "-",
            8080,
        );
        push_dns(
            120.0 + n as f64,
            &pc_map["FAB-PC05"],
            "blocked.example",
            "198.51.100.53",
            "NOERROR",
        );
    }

    // PC07: 드라이브 바이 다운로드 → 실행 → 원본 삭제 → C2 접속 → DNS 터널링, 유출
    let ip07 = &pc_map["FAB-PC07"];
    let bad = r"C:\Users\Public\update.exe";
    push_web(
        200.0,
        ip07,
        "203.0.113.66",
        "203.0.113.66",
        "/drop/update.exe?x=1",
        "GET",
        Some("http://news.example/page/3"),
        0,
        880_000,
        200,
        "application/x-dosexec",
        80,
    );
    push_sysmon(
        201.0,
        "FAB-PC07",
        1,
        bad,
        &[
            ("ParentImage", r"C:\Windows\explorer.exe"),
            ("CommandLine", bad),
        ],
    );
    let del_cmd = format!(r#"cmd.exe /c timeout 3 & del /f "{bad}""#);
    push_sysmon(
        202.0,
        "FAB-PC07",
        1,
        r"C:\Windows\System32\cmd.exe",
        &[("ParentImage", bad), ("CommandLine", &del_cmd)],
    );
    for n in 0..70 {
        let dst = format!("203.0.113.{}", 1 + n % 25);
        push_sysmon(
            203.0 + n as f64,
            "FAB-PC07",
            3,
            bad,
            &[("SourceIp", ip07), ("DestinationIp", &dst)],
        );
    }
    for n in 0..40 {
        let hi: u64 = rng.gen();
        let lo: u64 = rng.gen();
        let q = format!("{hi:016x}{lo:016x}.{n}.sync.example");
        push_dns(210.0 + n as f64 / 5.0, ip07, &q, DNS_SERVER, "NOERROR");
    }
    for n in 0..8 {
        push_web(
            230.0 + n as f64,
            ip07,
            "203.0.113.66",
            "203.0.113.66",
            &format!("/u/{n}"),
            "POST",
            None,
            9_000_000,
            200,
            200,
            "text/html",
            80,
        );
    }

    // PC09: 자동 생성 도메인
    let consonants = b"bcdfghjklmnpqrstvwxyz";
    for n in 0..45 {
        let label: String = (0..12)
            .map(|_| consonants[rng.gen_range(0..consonants.len())] as char)
            .collect();
        push_dns(
            300.0 + n as f64 / 3.0,
            &pc_map["FAB-PC09"],
            &format!("{label}.example"),
            DNS_SERVER,
            "NXDOMAIN",
        );
    }

    // PC11: 방화벽 해제
    push_sysmon(
        350.0,
        "FAB-PC11",
        1,
        r"C:\Windows\System32\netsh.exe",
        &[
            ("ParentImage", r"C:\Windows\System32\cmd.exe"),
            (
                "CommandLine",
                "netsh advfirewall set allprofiles state off",
            ),
        ],
    );

    http.sort_by(|a, b| a.0.total_cmp(&b.0));
    dns.sort_by(|a, b| a.0.total_cmp(&b.0));
    sysmon.sort_by(|a, b| a.0.cmp(&b.0));

    fs::create_dir_all(directory)?;
    write_jsonl(&directory.join("http.jsonl"), http.iter().map(|(_, v)| v))?;
    write_jsonl(&directory.join("dns.jsonl"), dns.iter().map(|(_, v)| v))?;
    write_jsonl(
        &directory.join("sysmon.jsonl"),
        sysmon.iter().map(|(_, v)| v),
    )?;
    fs::write(directory.join("loghunt.toml"), DEMO_CONFIG)?;
    Ok(())
}

fn write_jsonl<'a>(path: &Path, rows: impl Iterator<Item = &'a Value>) -> Result<()> {
    let file = File::create(path)?;
    let mut writer = BufWriter::new(file);
    for row in rows {
        serde_json::to_writer(&mut writer, row)
            .map_err(|e| crate::error::LoghuntError::new(e.to_string()))?;
        writer.write_all(b"\n")?;
    }
    writer.flush()?;
    Ok(())
}
