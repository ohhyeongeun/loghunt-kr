//! HTML과 JSON 보고서. 로그 내용은 공격자가 조작할 수 있으므로 모두 이스케이프합니다.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::error::Result;
use crate::readers::Logs;
use crate::rules::{fmt_comma_usize, Finding, HostSummary, Severity};

const STYLE: &str = r#"
:root{--bg:#fff;--ink:#191919;--mute:#666;--line:#e3e3e3;--soft:#f6f6f6;--bar:#257de0}
@media(prefers-color-scheme:dark){:root{--bg:#191919;--ink:#efefef;--mute:#a5a5a5;
--line:#3a3a3a;--soft:#242424;--bar:#338ced}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.6 "Malgun Gothic","Apple SD Gothic Neo","Noto Sans KR",sans-serif}
main{max-width:960px;margin:auto;padding:32px 20px 64px}h1{font-size:26px;margin:0}
h2{font-size:19px;margin:40px 0 12px}h3{font-size:16px;margin:0}p{margin:6px 0}
.mute{color:var(--mute)}.stats{display:flex;flex-wrap:wrap;gap:12px 40px;margin-top:20px}
.stats b{display:block;font-size:24px}.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:8px 12px 8px 0;
border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--mute);font-weight:400}
.bar{display:inline-block;height:12px;background:var(--bar);border-radius:0 3px 3px 0;
margin-right:8px;vertical-align:middle}.f{border-top:1px solid var(--line);padding:18px 0}
.tag{border:1px solid var(--ink);border-radius:4px;padding:0 7px;font-size:13px;margin-right:8px}
.tag.s3{background:var(--ink);color:var(--bg)}.tag.s1{border-color:var(--line);color:var(--mute)}
code,pre{font-family:Consolas,Menlo,monospace;font-size:13px;overflow-wrap:anywhere}
pre{background:var(--soft);padding:10px 12px;border-radius:6px;white-space:pre-wrap;margin:8px 0}
"#;

#[derive(Serialize)]
struct EventCounts {
    http: usize,
    dns: usize,
    sysmon: usize,
}

#[derive(Serialize)]
struct JsonFinding<'a> {
    rule: &'static str,
    title: &'static str,
    severity: &'static str,
    host: &'a str,
    summary: &'a str,
    count: usize,
    first: Option<String>,
    last: Option<String>,
    attack: &'static str,
    evidence: &'a [String],
}

#[derive(Serialize)]
struct JsonReport<'a> {
    events: EventCounts,
    skipped_lines: usize,
    notes: &'a [String],
    hosts: &'a [HostSummary],
    findings: Vec<JsonFinding<'a>>,
}

fn format_when(value: Option<DateTime<Utc>>) -> String {
    match value {
        Some(dt) => dt.format("%Y-%m-%d %H:%M:%S").to_string(),
        None => "-".to_string(),
    }
}

pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

pub fn to_json(findings: &[Finding], hosts: &[HostSummary], logs: &Logs) -> String {
    let report = JsonReport {
        events: EventCounts {
            http: logs.http.len(),
            dns: logs.dns.len(),
            sysmon: logs.sysmon.len(),
        },
        skipped_lines: logs.skipped_lines,
        notes: &logs.notes,
        hosts,
        findings: findings
            .iter()
            .map(|f| JsonFinding {
                rule: f.rule.id,
                title: f.rule.title,
                severity: f.severity.as_str(),
                host: &f.host,
                summary: &f.summary,
                count: f.count,
                first: f.first.map(|dt| dt.to_rfc3339()),
                last: f.last.map(|dt| dt.to_rfc3339()),
                attack: f.rule.attack,
                evidence: &f.evidence,
            })
            .collect(),
    };
    serde_json::to_string_pretty(&report).expect("serializing report")
}

pub fn to_html(findings: &[Finding], hosts: &[HostSummary], logs: &Logs) -> String {
    let mut high = 0usize;
    let mut med = 0usize;
    let mut low = 0usize;
    for f in findings {
        match f.severity {
            Severity::High => high += 1,
            Severity::Medium => med += 1,
            Severity::Low => low += 1,
        }
    }

    let mut stats = String::new();
    for (label, value) in [
        ("높음", high),
        ("중간", med),
        ("낮음", low),
        ("HTTP 이벤트", logs.http.len()),
        ("DNS 이벤트", logs.dns.len()),
        ("Sysmon 이벤트", logs.sysmon.len()),
    ] {
        stats.push_str(&format!(
            "<div><span class=mute>{label}</span><b>{}</b></div>",
            fmt_comma_usize(value)
        ));
    }

    let top = hosts.iter().map(|h| h.score).max().unwrap_or(1).max(1) as f64;
    let mut rows = String::new();
    for h in hosts {
        let width = (h.score as f64 / top * 120.0).round() as u32;
        rows.push_str(&format!(
            "<tr><td>{}</td><td style='white-space:nowrap'><span class=bar style='width:{width}px'></span>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(&h.name),
            h.score,
            h.sources.join(", "),
            h.rules.join(", ")
        ));
    }

    let mut cards = String::new();
    for f in findings {
        cards.push_str(&format!(
            "<section class=f><h3><span class='tag s{}'>{}</span>{} {}</h3>\
             <p><b>{}</b> · <code>{}</code></p>\
             <p class=mute>{}건 · {} ~ {} (UTC) · ATT&amp;CK {}</p>",
            f.severity.score(),
            f.severity.as_str(),
            f.rule.id,
            escape_html(f.rule.title),
            escape_html(&f.host),
            escape_html(&f.summary),
            fmt_comma_usize(f.count),
            format_when(f.first),
            format_when(f.last),
            f.rule.attack
        ));
        if !f.evidence.is_empty() {
            cards.push_str(&format!(
                "<pre>{}</pre>",
                escape_html(&f.evidence.join("\n"))
            ));
        }
        cards.push_str(&format!(
            "<p>{}</p><p><b>대응:</b> {}</p></section>",
            escape_html(f.rule.why),
            escape_html(f.rule.action)
        ));
    }

    let mut notes = logs.notes.clone();
    if logs.skipped_lines > 0 {
        notes.push(format!(
            "형식이 맞지 않아 건너뛴 줄: {}",
            fmt_comma_usize(logs.skipped_lines)
        ));
    }
    let note_html: String = notes
        .iter()
        .map(|n| format!("<p class=mute>{}</p>", escape_html(n)))
        .collect();

    let host_html = if !hosts.is_empty() {
        format!(
            "<h2>먼저 볼 호스트</h2><p class=mute>점수는 탐지된 규칙별 최고 등급(높음 3, 중간 2, \
             낮음 1)의 합입니다. 여러 종류의 로그에서 함께 발견된 호스트부터 확인하세요.</p>\
             <div class=scroll><table><tr><th>호스트</th><th>점수</th><th>로그</th><th>규칙</th></tr>\
             {rows}</table></div>"
        )
    } else {
        "<h2>탐지된 이상징후가 없습니다</h2>".to_string()
    };

    let findings_heading = if !findings.is_empty() {
        "<h2>탐지 내역</h2>"
    } else {
        ""
    };

    format!(
        "<!DOCTYPE html><html lang=ko><head><meta charset=utf-8>\
         <meta name=viewport content='width=device-width,initial-scale=1'>\
         <meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\">\
         <title>로그 이상징후 보고서</title><style>{STYLE}</style></head><body><main>\
         <h1>로그 이상징후 보고서</h1><div class=stats>{stats}</div>{note_html}{host_html}\
         {findings_heading}{cards}\
         <p class=mute>탐지 결과는 조사할 단서이며 침해가 확정되었다는 뜻이 아닙니다.</p>\
         </main></body></html>"
    )
}

pub fn write(findings: &[Finding], hosts: &[HostSummary], logs: &Logs, output: &Path) -> Result<PathBuf> {
    fs::create_dir_all(output)?;
    fs::write(output.join("findings.json"), to_json(findings, hosts, logs))?;
    let html_path = output.join("report.html");
    fs::write(&html_path, to_html(findings, hosts, logs))?;
    Ok(html_path)
}
