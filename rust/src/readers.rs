//! Zeek(TSV, JSON)과 Sysmon(XML, JSON) 로그를 스트리밍 방식으로 읽습니다.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use chrono::{DateTime, NaiveDateTime, Utc};
use encoding_rs::{EUC_KR, UTF_16BE, UTF_16LE};
use flate2::read::GzDecoder;
use quick_xml::events::Event as XmlEvent;
use quick_xml::Reader as XmlReader;
use rayon::prelude::*;
use serde_json::Value;

use crate::error::{LoghuntError, Result};

pub const SUFFIXES: &[&str] = &[
    ".log",
    ".json",
    ".jsonl",
    ".xml",
    ".log.gz",
    ".json.gz",
    ".jsonl.gz",
    ".xml.gz",
];

#[derive(Debug, Clone, Default)]
pub struct NetworkEvent {
    pub time: Option<DateTime<Utc>>,
    pub src: String,
    pub dst: String,
    pub port: i64,
    pub method: String,
    pub host: String,
    pub uri: String,
    pub referrer: String,
    pub resp_mime_types: String,
    pub query: String,
    pub rcode_name: String,
    pub request_body_len: i64,
    pub response_body_len: i64,
    pub status_code: i64,
}

#[derive(Debug, Clone, Default)]
pub struct SysmonEvent {
    pub id: i64,
    pub time: Option<DateTime<Utc>>,
    pub host: String,
    pub image: String,
    pub command_line: String,
    pub parent_image: String,
    pub user: String,
    pub source_ip: String,
    pub destination_ip: String,
    pub destination_hostname: String,
}

#[derive(Debug, Clone, Default)]
pub struct Logs {
    pub http: Vec<NetworkEvent>,
    pub dns: Vec<NetworkEvent>,
    pub sysmon: Vec<SysmonEvent>,
    pub skipped_lines: usize,
    pub notes: Vec<String>,
}

impl Logs {
    fn extend(&mut self, other: Logs) {
        self.http.extend(other.http);
        self.dns.extend(other.dns);
        self.sysmon.extend(other.sysmon);
        self.skipped_lines += other.skipped_lines;
        self.notes.extend(other.notes);
    }
}

pub fn read_paths(paths: &[PathBuf]) -> Result<Logs> {
    let mut logs = Logs::default();
    for path in paths {
        if path.is_dir() {
            let mut files: Vec<PathBuf> = std::fs::read_dir(path)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| {
                            let lower = n.to_ascii_lowercase();
                            SUFFIXES.iter().any(|s| lower.ends_with(s))
                        })
                        .unwrap_or(false)
                })
                .collect();
            files.sort();
            if files.is_empty() {
                return Err(LoghuntError::new(format!(
                    "읽을 수 있는 로그 파일이 없습니다: {}",
                    path.display()
                )));
            }
            // Read files in parallel, then merge in deterministic sorted order.
            let results: Vec<Result<(PathBuf, bool, Logs)>> = files
                .par_iter()
                .map(|file| {
                    let mut local = Logs::default();
                    let recognized = read_file(file, &mut local)?;
                    Ok((file.clone(), recognized, local))
                })
                .collect();
            for item in results {
                let (file, recognized, local) = item?;
                logs.extend(local);
                if !recognized {
                    let name = file
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default();
                    logs.notes.push(format!("지원하지 않는 로그라 건너뜀: {name}"));
                }
            }
        } else if path.is_file() {
            if !read_file(path, &mut logs)? {
                return Err(LoghuntError::new(format!(
                    "HTTP, DNS, Sysmon 로그로 인식할 수 없습니다: {}",
                    path.display()
                )));
            }
        } else {
            return Err(LoghuntError::new(format!(
                "파일을 찾을 수 없습니다: {}",
                path.display()
            )));
        }
    }
    Ok(logs)
}

fn read_file(path: &Path, logs: &mut Logs) -> Result<bool> {
    let file = File::open(path).map_err(|e| {
        LoghuntError::new(format!("파일을 읽을 수 없습니다: {} ({e})", path.display()))
    })?;
    let mut peek_reader = BufReader::with_capacity(64 * 1024, file);
    let magic = {
        let buf = peek_reader.fill_buf().map_err(|e| {
            LoghuntError::new(format!("파일을 읽을 수 없습니다: {} ({e})", path.display()))
        })?;
        if buf.len() >= 2 {
            [buf[0], buf[1]]
        } else {
            [0, 0]
        }
    };

    if magic == [0x1f, 0x8b] {
        let gz = GzDecoder::new(peek_reader);
        let mut buf_reader = BufReader::with_capacity(64 * 1024, gz);
        read_stream(&mut buf_reader, path, logs)
    } else {
        read_stream(&mut peek_reader, path, logs)
    }
}

fn read_stream<R: BufRead>(reader: &mut R, path: &Path, logs: &mut Logs) -> Result<bool> {
    let header = reader.fill_buf().map_err(|e| {
        LoghuntError::new(format!("파일을 읽을 수 없습니다: {} ({e})", path.display()))
    })?;
    if header.is_empty() {
        return Ok(false);
    }

    // PowerShell의 > 는 버전에 따라 UTF-16으로 저장합니다.
    if header.len() >= 2 && (header[..2] == [0xff, 0xfe] || header[..2] == [0xfe, 0xff]) {
        let mut raw = Vec::new();
        reader.read_to_end(&mut raw).map_err(|e| {
            LoghuntError::new(format!("파일을 읽을 수 없습니다: {} ({e})", path.display()))
        })?;
        let text = decode_utf16(&raw);
        return dispatch_text(&text, path, logs);
    }

    // Skip UTF-8 BOM if present, then peek first non-whitespace byte.
    let mut skip_bom = 0usize;
    if header.len() >= 3 && header[..3] == [0xef, 0xbb, 0xbf] {
        skip_bom = 3;
    }
    let first_byte = header[skip_bom..]
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace());

    match first_byte {
        Some(b'#') => {
            if skip_bom > 0 {
                reader.consume(skip_bom);
            }
            read_zeek_tsv_stream(reader, path, logs)
        }
        Some(b'{') => {
            if skip_bom > 0 {
                reader.consume(skip_bom);
            }
            read_jsonl_stream(reader, path, logs)
        }
        Some(b'[') => {
            let mut raw = Vec::new();
            reader.read_to_end(&mut raw).map_err(|e| {
                LoghuntError::new(format!("파일을 읽을 수 없습니다: {} ({e})", path.display()))
            })?;
            let text = decode_bytes(&raw);
            read_json_array(&text, logs)
        }
        Some(b'<') => {
            let mut raw = Vec::new();
            reader.read_to_end(&mut raw).map_err(|e| {
                LoghuntError::new(format!("파일을 읽을 수 없습니다: {} ({e})", path.display()))
            })?;
            let text = decode_bytes(&raw);
            read_xml(&text, path, logs)
        }
        None => {
            // Leading buffer was all whitespace; read the rest to determine format.
            let mut raw = Vec::new();
            reader.read_to_end(&mut raw).map_err(|e| {
                LoghuntError::new(format!("파일을 읽을 수 없습니다: {} ({e})", path.display()))
            })?;
            let text = decode_bytes(&raw);
            dispatch_text(&text, path, logs)
        }
        Some(_) => Ok(false),
    }
}

fn dispatch_text(text: &str, path: &Path, logs: &mut Logs) -> Result<bool> {
    let start = text.trim_start().as_bytes().first().copied();
    match start {
        Some(b'<') => read_xml(text, path, logs),
        Some(b'[') => read_json_array(text, logs),
        Some(b'{') => {
            let mut cursor = std::io::Cursor::new(text.as_bytes());
            read_jsonl_stream(&mut cursor, path, logs)
        }
        Some(b'#') => {
            let mut cursor = std::io::Cursor::new(text.as_bytes());
            read_zeek_tsv_stream(&mut cursor, path, logs)
        }
        _ => Ok(false),
    }
}

fn decode_utf16(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[..2] == [0xff, 0xfe] {
        let (cow, _, _) = UTF_16LE.decode(&raw[2..]);
        cow.into_owned()
    } else if raw.len() >= 2 && raw[..2] == [0xfe, 0xff] {
        let (cow, _, _) = UTF_16BE.decode(&raw[2..]);
        cow.into_owned()
    } else {
        String::from_utf8_lossy(raw).into_owned()
    }
}

fn decode_bytes(raw: &[u8]) -> String {
    if raw.len() >= 2 && (raw[..2] == [0xff, 0xfe] || raw[..2] == [0xfe, 0xff]) {
        return decode_utf16(raw);
    }
    let slice = raw.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(raw);
    if let Ok(s) = std::str::from_utf8(slice) {
        return s.to_string();
    }
    // 한국어 Windows의 cmd는 CP949(EUC-KR 확장)로 저장합니다.
    let (cow, _, had_errors) = EUC_KR.decode(slice);
    if !had_errors {
        return cow.into_owned();
    }
    String::from_utf8_lossy(slice).into_owned()
}

fn decode_line(buf: &[u8]) -> String {
    let trimmed = buf
        .strip_suffix(b"\n")
        .unwrap_or(buf)
        .strip_suffix(b"\r")
        .unwrap_or_else(|| buf.strip_suffix(b"\n").unwrap_or(buf));
    if let Ok(s) = std::str::from_utf8(trimmed) {
        return s.to_string();
    }
    let (cow, _, had_errors) = EUC_KR.decode(trimmed);
    if !had_errors {
        return cow.into_owned();
    }
    String::from_utf8_lossy(trimmed).into_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogKind {
    Http,
    Dns,
    Sysmon,
}

fn detect_kind_from_fields<'a, I: IntoIterator<Item = &'a str>>(names: I) -> Option<LogKind> {
    let mut has_query = false;
    let mut has_rcode_or_qtype = false;
    let mut has_http = false;
    let mut has_sysmon = false;

    for name in names {
        match name {
            "query" => has_query = true,
            "rcode_name" | "qtype_name" => has_rcode_or_qtype = true,
            "method" | "status_code" => has_http = true,
            "EventID" | "EventCode" | "event_id" => has_sysmon = true,
            _ => {}
        }
    }
    if has_query && has_rcode_or_qtype {
        Some(LogKind::Dns)
    } else if has_http {
        Some(LogKind::Http)
    } else if has_sysmon {
        Some(LogKind::Sysmon)
    } else {
        None
    }
}

fn read_zeek_tsv_stream<R: BufRead>(reader: &mut R, path: &Path, logs: &mut Logs) -> Result<bool> {
    let mut fields: Vec<String> = Vec::new();
    let mut separator = "\t".to_string();
    let mut kind: Option<LogKind> = None;
    let mut recognized = false;
    let mut raw_buf = Vec::with_capacity(4096);

    loop {
        raw_buf.clear();
        let n = reader.read_until(b'\n', &mut raw_buf).map_err(|e| {
            LoghuntError::new(format!("파일을 읽을 수 없습니다: {} ({e})", path.display()))
        })?;
        if n == 0 {
            break;
        }
        let line = decode_line(&raw_buf);
        if line.starts_with("#separator") {
            let code = line.split_once(' ').map(|(_, r)| r).unwrap_or(&line).trim();
            let unescaped = unescape_zeek(code);
            separator = if unescaped.is_empty() {
                "\t".to_string()
            } else {
                unescaped
            };
        } else if line.starts_with("#path") {
            let p = line.rsplit(&separator).next().unwrap_or("").trim();
            kind = match p {
                "http" => Some(LogKind::Http),
                "dns" => Some(LogKind::Dns),
                _ => None,
            };
        } else if line.starts_with("#fields") {
            fields = line
                .split(&separator)
                .skip(1)
                .map(|s| s.to_string())
                .collect();
            let detected = detect_kind_from_fields(fields.iter().map(|s| s.as_str()));
            if detected.is_some() {
                kind = detected;
            }
            if matches!(kind, Some(LogKind::Http | LogKind::Dns)) {
                recognized = true;
            }
        } else if !line.is_empty()
            && !line.starts_with('#')
            && matches!(kind, Some(LogKind::Http | LogKind::Dns))
        {
            let values: Vec<&str> = line.split(&separator).collect();
            if fields.is_empty() || values.len() != fields.len() {
                logs.skipped_lines += 1;
                continue;
            }
            let event = network_event_from_tsv(&fields, &values);
            match kind {
                Some(LogKind::Http) => logs.http.push(event),
                Some(LogKind::Dns) => logs.dns.push(event),
                _ => {}
            }
        }
    }
    Ok(recognized)
}

fn unescape_zeek(text: &str) -> String {
    if !text.contains("\\x") {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 3 < bytes.len() && bytes[i] == b'\\' && bytes[i + 1] == b'x' {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 2]), hex_val(bytes[i + 3])) {
                let code = (hi << 4) | lo;
                out.push(code as char);
                i += 4;
                continue;
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_empty_zeek(v: &str) -> bool {
    v.is_empty() || v == "-" || v == "(empty)"
}

fn network_event_from_tsv(fields: &[String], values: &[&str]) -> NetworkEvent {
    let mut ev = NetworkEvent::default();
    for (k, v) in fields.iter().zip(values.iter()) {
        if is_empty_zeek(v) {
            continue;
        }
        let val = unescape_zeek(v);
        match k.as_str() {
            "ts" => ev.time = parse_time_str(&val),
            "id.orig_h" => ev.src = val,
            "id.resp_h" => ev.dst = val,
            "id.resp_p" => ev.port = val.parse().unwrap_or(0),
            "method" => ev.method = val,
            "host" => ev.host = val,
            "uri" => ev.uri = val,
            "referrer" => ev.referrer = val,
            "resp_mime_types" => ev.resp_mime_types = val,
            "query" => ev.query = val,
            "rcode_name" => ev.rcode_name = val,
            "request_body_len" => ev.request_body_len = val.parse().unwrap_or(0),
            "response_body_len" => ev.response_body_len = val.parse().unwrap_or(0),
            "status_code" => ev.status_code = val.parse().unwrap_or(0),
            _ => {}
        }
    }
    ev
}

fn read_jsonl_stream<R: BufRead>(reader: &mut R, path: &Path, logs: &mut Logs) -> Result<bool> {
    let mut recognized = false;
    let mut raw_buf = Vec::with_capacity(4096);
    loop {
        raw_buf.clear();
        let n = reader.read_until(b'\n', &mut raw_buf).map_err(|e| {
            LoghuntError::new(format!("파일을 읽을 수 없습니다: {} ({e})", path.display()))
        })?;
        if n == 0 {
            break;
        }
        let line = decode_line(&raw_buf);
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(&line) {
            Ok(Value::Object(map)) => {
                if ingest_json_object(&map, logs) {
                    recognized = true;
                }
            }
            _ => {
                logs.skipped_lines += 1;
            }
        }
    }
    Ok(recognized)
}

fn read_json_array(text: &str, logs: &mut Logs) -> Result<bool> {
    let parsed: Value = serde_json::from_str(text)
        .map_err(|e| LoghuntError::new(format!("JSON 형식 오류: {e}")))?;
    let Some(rows) = parsed.as_array() else {
        return Ok(false);
    };
    let mut recognized = false;
    for row in rows {
        if let Some(map) = row.as_object() {
            if ingest_json_object(map, logs) {
                recognized = true;
            }
        } else {
            logs.skipped_lines += 1;
        }
    }
    Ok(recognized)
}

fn ingest_json_object(map: &serde_json::Map<String, Value>, logs: &mut Logs) -> bool {
    let mut kind = detect_kind_from_fields(map.keys().map(|k| k.as_str()));
    if kind.is_none() && map.contains_key("query") {
        kind = Some(LogKind::Dns);
    }
    if kind.is_none() && map.contains_key("host") && map.contains_key("uri") {
        kind = Some(LogKind::Http);
    }
    match kind {
        Some(LogKind::Sysmon) => {
            if let Some(ev) = sysmon_event_from_json(map) {
                logs.sysmon.push(ev);
            }
            true
        }
        Some(LogKind::Http) => {
            logs.http.push(network_event_from_json(map));
            true
        }
        Some(LogKind::Dns) => {
            logs.dns.push(network_event_from_json(map));
            true
        }
        None => {
            logs.skipped_lines += 1;
            false
        }
    }
}

fn json_get_str(map: &serde_json::Map<String, Value>, key: &str) -> String {
    let Some(val) = map.get(key) else {
        return String::new();
    };
    match val {
        Value::Null => String::new(),
        Value::String(s) => {
            if s == "-" || s == "(empty)" {
                String::new()
            } else {
                s.clone()
            }
        }
        Value::Array(arr) => arr
            .iter()
            .map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join(","),
        other => other.to_string(),
    }
}

fn json_get_i64(map: &serde_json::Map<String, Value>, key: &str) -> i64 {
    let Some(val) = map.get(key) else {
        return 0;
    };
    match val {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        Value::String(s) => s.parse().unwrap_or(0),
        _ => 0,
    }
}

pub fn network_event_from_json(map: &serde_json::Map<String, Value>) -> NetworkEvent {
    NetworkEvent {
        time: map.get("ts").and_then(parse_time_value),
        src: json_get_str(map, "id.orig_h"),
        dst: json_get_str(map, "id.resp_h"),
        port: json_get_i64(map, "id.resp_p"),
        method: json_get_str(map, "method"),
        host: json_get_str(map, "host"),
        uri: json_get_str(map, "uri"),
        referrer: json_get_str(map, "referrer"),
        resp_mime_types: json_get_str(map, "resp_mime_types"),
        query: json_get_str(map, "query"),
        rcode_name: json_get_str(map, "rcode_name"),
        request_body_len: json_get_i64(map, "request_body_len"),
        response_body_len: json_get_i64(map, "response_body_len"),
        status_code: json_get_i64(map, "status_code"),
    }
}

pub fn sysmon_event_from_json(map: &serde_json::Map<String, Value>) -> Option<SysmonEvent> {
    let mut row = HashMap::with_capacity(map.len());
    for (k, v) in map {
        let s = match v {
            Value::Null => continue,
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        row.insert(k.clone(), s);
    }
    sysmon_event_from_map(&row)
}

fn sysmon_event_from_map(row: &HashMap<String, String>) -> Option<SysmonEvent> {
    let origin_keys = ["Provider", "ProviderName", "SourceName", "Channel", "LogName"];
    let mut has_origin = false;
    let mut is_sysmon = false;
    for k in origin_keys {
        if let Some(val) = row.get(k) {
            if !val.is_empty() {
                has_origin = true;
                if val.to_ascii_lowercase().contains("sysmon") {
                    is_sysmon = true;
                }
            }
        }
    }
    if has_origin && !is_sysmon {
        return None;
    }

    let id = row
        .get("EventID")
        .or_else(|| row.get("EventCode"))
        .or_else(|| row.get("event_id"))
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);

    let host = row
        .get("Computer")
        .filter(|s| !s.is_empty())
        .or_else(|| row.get("ComputerName").filter(|s| !s.is_empty()))
        .cloned()
        .unwrap_or_else(|| "알 수 없음".to_string());

    let get = |k: &str| -> String {
        match row.get(k) {
            Some(v) if v != "-" => v.clone(),
            _ => String::new(),
        }
    };

    Some(SysmonEvent {
        id,
        time: row.get("UtcTime").and_then(|s| parse_time_str(s)),
        host,
        image: get("Image"),
        command_line: get("CommandLine"),
        parent_image: get("ParentImage"),
        user: get("User"),
        source_ip: get("SourceIp"),
        destination_ip: get("DestinationIp"),
        destination_hostname: get("DestinationHostname"),
    })
}

fn read_xml(text: &str, path: &Path, logs: &mut Logs) -> Result<bool> {
    if text.contains("<!DOCTYPE") || text.contains("<!ENTITY") {
        return Err(LoghuntError::new(format!(
            "DOCTYPE이 있는 XML은 읽지 않습니다: {}",
            path.display()
        )));
    }
    // Strip illegal XML 1.0 control characters.
    let cleaned: String = text
        .chars()
        .filter(|&c| {
            let code = c as u32;
            !(code <= 0x08 || code == 0x0b || code == 0x0c || (0x0e..=0x1f).contains(&code))
        })
        .collect();

    let mut reader = XmlReader::from_str(&cleaned);
    reader.config_mut().trim_text(false);

    let mut recognized = false;
    let mut in_event = false;
    let mut in_system = false;
    let mut in_event_data = false;
    let mut current_system_tag: Option<String> = None;
    let mut current_data_name: Option<String> = None;
    let mut current_text = String::new();
    let mut row: HashMap<String, String> = HashMap::new();

    loop {
        match reader.read_event() {
            Ok(XmlEvent::Start(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if local == "Event" {
                    recognized = true;
                    in_event = true;
                    row.clear();
                } else if in_event && local == "System" {
                    in_system = true;
                } else if in_event && local == "EventData" {
                    in_event_data = true;
                } else if in_system {
                    if local == "Provider" {
                        for attr in e.attributes().flatten() {
                            if attr.key.as_ref() == b"Name" {
                                if let Ok(v) = attr.unescape_value() {
                                    row.insert("Provider".to_string(), v.into_owned());
                                }
                            }
                        }
                    } else {
                        current_system_tag = Some(local);
                        current_text.clear();
                    }
                } else if in_event_data && local == "Data" {
                    current_data_name = None;
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == b"Name" {
                            if let Ok(v) = attr.unescape_value() {
                                current_data_name = Some(v.into_owned());
                            }
                        }
                    }
                    current_text.clear();
                }
            }
            Ok(XmlEvent::Empty(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if local == "Event" {
                    recognized = true;
                } else if in_system && local == "Provider" {
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == b"Name" {
                            if let Ok(v) = attr.unescape_value() {
                                row.insert("Provider".to_string(), v.into_owned());
                            }
                        }
                    }
                } else if in_event_data && local == "Data" {
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == b"Name" {
                            if let Ok(v) = attr.unescape_value() {
                                row.insert(v.into_owned(), String::new());
                            }
                        }
                    }
                }
            }
            Ok(XmlEvent::Text(e)) => {
                if current_system_tag.is_some() || current_data_name.is_some() {
                    if let Ok(t) = e.unescape() {
                        current_text.push_str(&t);
                    }
                }
            }
            Ok(XmlEvent::CData(e)) => {
                if current_system_tag.is_some() || current_data_name.is_some() {
                    current_text.push_str(&String::from_utf8_lossy(e.as_ref()));
                }
            }
            Ok(XmlEvent::End(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if local == "Event" && in_event {
                    if let Some(ev) = sysmon_event_from_map(&row) {
                        logs.sysmon.push(ev);
                    }
                    in_event = false;
                    in_system = false;
                    in_event_data = false;
                } else if local == "System" && in_system {
                    in_system = false;
                } else if local == "EventData" && in_event_data {
                    in_event_data = false;
                } else if in_system && current_system_tag.as_deref() == Some(local.as_str()) {
                    row.insert(local, std::mem::take(&mut current_text));
                    current_system_tag = None;
                } else if in_event_data && local == "Data" {
                    if let Some(name) = current_data_name.take() {
                        row.insert(name, std::mem::take(&mut current_text));
                    }
                }
            }
            Ok(XmlEvent::DocType(_)) => {
                return Err(LoghuntError::new(format!(
                    "DOCTYPE이 있는 XML은 읽지 않습니다: {}",
                    path.display()
                )));
            }
            Ok(XmlEvent::Eof) => break,
            Err(e) => {
                return Err(LoghuntError::new(format!(
                    "XML 형식 오류: {} ({e})",
                    path.display()
                )));
            }
            _ => {}
        }
    }

    Ok(recognized)
}

fn parse_time_value(val: &Value) -> Option<DateTime<Utc>> {
    match val {
        Value::Number(n) => n.as_f64().and_then(timestamp_from_f64),
        Value::String(s) => parse_time_str(s),
        _ => None,
    }
}

pub fn parse_time_str(s: &str) -> Option<DateTime<Utc>> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ts) = trimmed.parse::<f64>() {
        if let Some(dt) = timestamp_from_f64(ts) {
            return Some(dt);
        }
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f%:z",
        "%Y-%m-%dT%H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S%:z",
        "%Y-%m-%dT%H:%M:%S%:z",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(trimmed, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(ndt.and_utc());
        }
    }
    None
}

fn timestamp_from_f64(ts: f64) -> Option<DateTime<Utc>> {
    if !ts.is_finite() {
        return None;
    }
    let secs = ts.trunc() as i64;
    let nanos = ((ts - ts.trunc()) * 1_000_000_000.0).round() as i64;
    let (secs, nanos) = if nanos < 0 {
        (secs - 1, (nanos + 1_000_000_000) as u32)
    } else if nanos >= 1_000_000_000 {
        (secs + 1, (nanos - 1_000_000_000) as u32)
    } else {
        (secs, nanos as u32)
    };
    DateTime::from_timestamp(secs, nanos)
}
