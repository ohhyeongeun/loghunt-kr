"""HTML과 JSON 보고서. 로그 내용은 공격자가 조작할 수 있으므로 모두 이스케이프합니다."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime
from html import escape
from pathlib import Path

from .readers import Logs
from .rules import SEVERITY, Finding, HostSummary

STYLE = """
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
"""


def _when(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else "-"


def to_json(findings: list[Finding], hosts: list[HostSummary], logs: Logs) -> str:
    return json.dumps(
        {
            "events": {"http": len(logs.http), "dns": len(logs.dns), "sysmon": len(logs.sysmon)},
            "skipped_lines": logs.skipped_lines,
            "notes": logs.notes,
            "hosts": [vars(h) for h in hosts],
            "findings": [
                {
                    "rule": f.rule.id, "title": f.rule.title, "severity": f.severity,
                    "host": f.host, "summary": f.summary, "count": f.count,
                    "first": f.first.isoformat() if f.first else None,
                    "last": f.last.isoformat() if f.last else None,
                    "attack": f.rule.attack, "evidence": f.evidence,
                }
                for f in findings
            ],
        },
        ensure_ascii=False, indent=2,
    )


def to_html(findings: list[Finding], hosts: list[HostSummary], logs: Logs) -> str:
    counts = Counter(f.severity for f in findings)
    stats = "".join(
        f"<div><span class=mute>{label}</span><b>{value:,}</b></div>"
        for label, value in (
            ("높음", counts["높음"]), ("중간", counts["중간"]), ("낮음", counts["낮음"]),
            ("HTTP 이벤트", len(logs.http)), ("DNS 이벤트", len(logs.dns)),
            ("Sysmon 이벤트", len(logs.sysmon)),
        )
    )
    top = max((h.score for h in hosts), default=1)
    rows = "".join(
        f"<tr><td>{escape(h.name)}</td><td style='white-space:nowrap'>"
        f"<span class=bar style='width:{h.score / top * 120:.0f}px'></span>{h.score}</td>"
        f"<td>{', '.join(h.sources)}</td><td>{', '.join(h.rules)}</td></tr>"
        for h in hosts
    )
    cards = "".join(
        f"<section class=f><h3><span class='tag s{SEVERITY[f.severity]}'>{f.severity}</span>"
        f"{f.rule.id} {escape(f.rule.title)}</h3>"
        f"<p><b>{escape(f.host)}</b> · <code>{escape(f.summary)}</code></p>"
        f"<p class=mute>{f.count:,}건 · {_when(f.first)} ~ {_when(f.last)} (UTC) · "
        f"ATT&amp;CK {f.rule.attack}</p>"
        + (f"<pre>{escape(chr(10).join(f.evidence))}</pre>" if f.evidence else "")
        + f"<p>{escape(f.rule.why)}</p><p><b>대응:</b> {escape(f.rule.action)}</p></section>"
        for f in findings
    )
    notes = list(logs.notes)
    if logs.skipped_lines:
        notes.append(f"형식이 맞지 않아 건너뛴 줄: {logs.skipped_lines:,}")
    note_html = "".join(f"<p class=mute>{escape(n)}</p>" for n in notes)
    host_html = (
        "<h2>먼저 볼 호스트</h2><p class=mute>점수는 탐지된 규칙별 최고 등급(높음 3, 중간 2, "
        "낮음 1)의 합입니다. 여러 종류의 로그에서 함께 발견된 호스트부터 확인하세요.</p>"
        "<div class=scroll><table><tr><th>호스트</th><th>점수</th><th>로그</th><th>규칙</th></tr>"
        f"{rows}</table></div>"
        if hosts else "<h2>탐지된 이상징후가 없습니다</h2>"
    )
    return (
        "<!DOCTYPE html><html lang=ko><head><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        "<meta http-equiv=Content-Security-Policy "
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>로그 이상징후 보고서</title><style>{STYLE}</style></head><body><main>"
        f"<h1>로그 이상징후 보고서</h1><div class=stats>{stats}</div>{note_html}{host_html}"
        f"{'<h2>탐지 내역</h2>' if findings else ''}{cards}"
        "<p class=mute>탐지 결과는 조사할 단서이며 침해가 확정되었다는 뜻이 아닙니다.</p>"
        "</main></body></html>"
    )


def write(findings, hosts, logs, output: Path) -> Path:
    output.mkdir(parents=True, exist_ok=True)
    (output / "findings.json").write_text(to_json(findings, hosts, logs), encoding="utf-8")
    path = output / "report.html"
    path.write_text(to_html(findings, hosts, logs), encoding="utf-8")
    return path
