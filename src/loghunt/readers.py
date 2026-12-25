"""Zeek(TSV, JSON)과 Sysmon(XML, JSON) 로그를 공통 형식으로 읽습니다."""

from __future__ import annotations

import gzip
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from xml.etree import ElementTree

from . import LoghuntError

SUFFIXES = (".log", ".json", ".jsonl", ".xml", ".log.gz", ".json.gz", ".jsonl.gz", ".xml.gz")
EMPTY = {"-", "(empty)", ""}


@dataclass
class Logs:
    http: list[dict] = field(default_factory=list)
    dns: list[dict] = field(default_factory=list)
    sysmon: list[dict] = field(default_factory=list)
    skipped_lines: int = 0
    notes: list[str] = field(default_factory=list)


def read_paths(paths: list[Path]) -> Logs:
    logs = Logs()
    for path in paths:
        if path.is_dir():
            files = sorted(p for p in path.iterdir() if p.name.lower().endswith(SUFFIXES))
            if not files:
                raise LoghuntError(f"읽을 수 있는 로그 파일이 없습니다: {path}")
            for file in files:
                if not _read_file(file, logs):
                    logs.notes.append(f"지원하지 않는 로그라 건너뜀: {file.name}")
        elif path.is_file():
            if not _read_file(path, logs):
                raise LoghuntError(f"HTTP, DNS, Sysmon 로그로 인식할 수 없습니다: {path}")
        else:
            raise LoghuntError(f"파일을 찾을 수 없습니다: {path}")
    return logs


def _text(path: Path) -> str:
    data = path.read_bytes()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    # PowerShell의 > 는 버전에 따라 UTF-16으로 저장합니다.
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    for encoding in ("utf-8-sig", "cp949"):  # 한국어 Windows의 cmd는 CP949로 저장합니다.
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _read_file(path: Path, logs: Logs) -> bool:
    try:
        text = _text(path)
    except (OSError, EOFError) as error:
        raise LoghuntError(f"파일을 읽을 수 없습니다: {path} ({error})") from error
    start = text.lstrip()[:1]
    if start == "<":
        return _read_xml(text, path, logs)
    if start in ("{", "["):
        return _read_json(text, logs)
    if start == "#":
        return _read_zeek_tsv(text, logs)
    return False


def _read_zeek_tsv(text: str, logs: Logs) -> bool:
    fields: list[str] = []
    separator, kind, recognized = "\t", None, False
    for line in text.split("\n"):
        line = line.rstrip("\r")
        if line.startswith("#separator"):
            code = line.split(" ", 1)[-1].strip()
            separator = _unescape(code) or "\t"
        elif line.startswith("#path"):
            kind = line.split(separator)[-1].strip()
        elif line.startswith("#fields"):
            fields = line.split(separator)[1:]
            kind = _kind(fields) or kind
            recognized = recognized or kind in ("http", "dns")
        elif line and not line.startswith("#") and kind in ("http", "dns"):
            values = line.split(separator)
            if not fields or len(values) != len(fields):
                logs.skipped_lines += 1
                continue
            row = {
                k: "" if v in EMPTY else _unescape(v) for k, v in zip(fields, values, strict=True)
            }
            getattr(logs, kind).append(_network_event(row))
    return recognized


def _unescape(text: str) -> str:
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), text)


def _kind(names) -> str | None:
    names = set(names)
    if "query" in names and ("rcode_name" in names or "qtype_name" in names):
        return "dns"
    if "method" in names or "status_code" in names:
        return "http"
    if names & {"EventID", "EventCode", "event_id"}:
        return "sysmon"
    return None


def _json_rows(text: str, logs: Logs) -> Iterator[dict]:
    if text.lstrip().startswith("["):
        try:
            rows = json.loads(text)
        except (json.JSONDecodeError, RecursionError) as error:
            raise LoghuntError(f"JSON 형식 오류: {error}") from error
    else:
        rows = []
        for line in text.split("\n"):
            if line.strip():
                try:
                    rows.append(json.loads(line))
                except (json.JSONDecodeError, RecursionError):
                    logs.skipped_lines += 1
    for row in rows:
        if isinstance(row, dict):
            yield row
        else:
            logs.skipped_lines += 1


def _read_json(text: str, logs: Logs) -> bool:
    recognized = False
    for row in _json_rows(text, logs):
        # Zeek은 값이 없는 필드를 생략하므로 줄마다 종류를 판단합니다.
        kind = _kind(row)
        if kind is None and "query" in row:
            kind = "dns"
        if kind is None and "host" in row and "uri" in row:
            kind = "http"
        if kind == "sysmon":
            recognized = True
            event = _sysmon_event(row)
            if event:
                logs.sysmon.append(event)
        elif kind:
            recognized = True
            getattr(logs, kind).append(_network_event(row))
        else:
            logs.skipped_lines += 1
    return recognized


def _network_event(row: dict) -> dict:
    def get(name: str) -> str:
        value = row.get(name)
        if isinstance(value, list):
            value = ",".join(map(str, value))
        return "" if value is None or value in ("-", "(empty)") else str(value)

    event = {
        "time": _time(row.get("ts")),
        "src": get("id.orig_h"),
        "dst": get("id.resp_h"),
        "port": _int(get("id.resp_p")),
    }
    for name in ("method", "host", "uri", "referrer", "resp_mime_types", "query", "rcode_name"):
        event[name] = get(name)
    for name in ("request_body_len", "response_body_len", "status_code"):
        event[name] = _int(get(name))
    return event


def _read_xml(text: str, path: Path, logs: Logs) -> bool:
    """이벤트 뷰어의 XML 내보내기와 `wevtutil qe /f:xml` 출력(루트 없음)을 읽습니다."""
    if "<!DOCTYPE" in text or "<!ENTITY" in text:  # 엔티티 확장 공격을 막습니다.
        raise LoghuntError(f"DOCTYPE이 있는 XML은 읽지 않습니다: {path}")
    text = re.sub(r"<\?xml[^>]*\?>", "", text)
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)
    try:
        root = ElementTree.fromstring(f"<root>{text}</root>")
    except ElementTree.ParseError as error:
        raise LoghuntError(f"XML 형식 오류: {path} ({error})") from error
    recognized = False
    for node in root.iterfind(".//{*}Event"):
        recognized = True
        row: dict[str, str] = {}
        for item in node.iterfind("{*}System/*"):
            name = item.tag.rsplit("}", 1)[-1]
            row[name] = item.get("Name") if name == "Provider" else (item.text or "")
        for item in node.iterfind("{*}EventData/{*}Data"):
            if item.get("Name"):
                row[item.get("Name")] = item.text or ""
        event = _sysmon_event(row)
        if event:
            logs.sysmon.append(event)
    return recognized


def _sysmon_event(row: dict) -> dict | None:
    # 다른 채널에도 이벤트 ID 1, 3이 있으므로 출처가 적혀 있으면 확인합니다.
    origin = [
        str(row[k])
        for k in ("Provider", "ProviderName", "SourceName", "Channel", "LogName")
        if row.get(k)
    ]
    if origin and not any("sysmon" in o.lower() for o in origin):
        return None
    number = _int(str(row.get("EventID") or row.get("EventCode") or row.get("event_id") or ""))
    event = {
        "id": number,
        "time": _time(row.get("UtcTime")),
        "host": str(row.get("Computer") or row.get("ComputerName") or "알 수 없음"),
    }
    for name in (
        "Image", "CommandLine", "ParentImage", "User", "SourceIp", "DestinationIp",
        "DestinationHostname",
    ):
        value = row.get(name)
        event[name] = "" if value is None or value == "-" else str(value)
    return event


def _int(text: str) -> int:
    try:
        return int(text)
    except ValueError:
        return 0


def _time(value) -> datetime | None:
    try:
        return datetime.fromtimestamp(float(value), UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        pass
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
