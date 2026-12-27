"""HTML과 JSON 보고서. 로그 내용은 공격자가 조작할 수 있으므로 모두 이스케이프합니다.

보안 원칙: strict CSP (`default-src 'none'; style-src 'unsafe-inline'`)를 유지하면서
JavaScript 없이 순수 CSS(:checked 필터, <details> 증거 패널)만으로
인터랙티브 SOC 대시보드를 제공합니다.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime
from html import escape
from pathlib import Path

from .readers import Logs
from .rules import SEVERITY, Finding, HostSummary

STYLE = """
:root{
  --bg:#f4f7fb;--surface:#ffffff;--soft:#eef3fa;--ink:#111827;--mute:#5b6b88;
  --line:#d8e1ef;--bar:#2563eb;--bar2:#06b6d4;
  --high:#dc2626;--high-bg:rgba(220,38,38,.10);
  --med:#d97706;--med-bg:rgba(217,119,6,.12);
  --low:#475569;--low-bg:rgba(71,85,105,.10);
  --atk:#1d4ed8;--atk-bg:rgba(37,99,235,.10);
}
@media(prefers-color-scheme:dark){
  :root{
    --bg:#0b1020;--surface:#121a2e;--soft:#192440;--ink:#e8eefc;--mute:#94a3c4;
    --line:#253456;--bar:#4f8cff;--bar2:#22d3ee;
    --high:#f87171;--high-bg:rgba(248,113,113,.15);
    --med:#fbbf24;--med-bg:rgba(251,191,36,.15);
    --low:#94a3b8;--low-bg:rgba(148,163,184,.14);
    --atk:#60a5fa;--atk-bg:rgba(96,165,250,.15);
  }
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
  font:14.5px/1.6 "Pretendard","Malgun Gothic","Apple SD Gothic Neo","Noto Sans KR",sans-serif}
main{max-width:1080px;margin:0 auto;padding:32px 20px 72px}
.hero{background:var(--surface);border:1px solid var(--line);border-radius:16px;
  padding:24px 26px;margin-bottom:22px}
.hero-top{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:12px}
h1{font-size:24px;margin:0;letter-spacing:-.02em}
.csp-pill{font-size:12px;color:var(--mute);background:var(--soft);border:1px solid var(--line);
  border-radius:999px;padding:4px 10px;white-space:nowrap}
h2{font-size:18px;margin:34px 0 12px;letter-spacing:-.01em}
h3{font-size:15.5px;margin:0;display:flex;flex-wrap:wrap;align-items:center;gap:8px}
p{margin:6px 0}
.mute{color:var(--mute);font-size:13.5px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin-top:20px}
.stat{background:var(--soft);border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.stat span{display:block;font-size:12px;color:var(--mute)}
.stat b{display:block;font-size:22px;margin-top:2px;font-variant-numeric:tabular-nums}
.stat.s-high{border-left:4px solid var(--high)}.stat.s-high b{color:var(--high)}
.stat.s-med{border-left:4px solid var(--med)}.stat.s-med b{color:var(--med)}
.stat.s-low{border-left:4px solid var(--low)}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:14px;
  padding:18px 20px;margin-bottom:18px}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13.5px}
th,td{text-align:left;padding:10px 12px 10px 0;border-bottom:1px solid var(--line);
  vertical-align:middle}
th{color:var(--mute);font-weight:600;font-size:12.5px}
tr:last-child td{border-bottom:none}
.bar-wrap{display:inline-flex;align-items:center;gap:8px;white-space:nowrap}
.bar{display:inline-block;height:10px;background:linear-gradient(90deg,var(--bar),var(--bar2));
  border-radius:999px;min-width:6px}
.chip{display:inline-block;background:var(--soft);border:1px solid var(--line);border-radius:6px;
  padding:1px 7px;font-size:12px;margin:2px 4px 2px 0;
  font-family:ui-monospace,Consolas,Menlo,monospace}
.atk{display:inline-block;background:var(--atk-bg);color:var(--atk);border-radius:999px;
  padding:1px 8px;font-size:12px;font-weight:600;font-family:ui-monospace,Consolas,Menlo,monospace}
.tag{border-radius:999px;padding:2px 9px;font-size:12px;font-weight:700;display:inline-block}
.tag.s3{background:var(--high-bg);color:var(--high);border:1px solid var(--high)}
.tag.s2{background:var(--med-bg);color:var(--med);border:1px solid var(--med)}
.tag.s1{background:var(--low-bg);color:var(--low);border:1px solid var(--line)}
.filter-box input[type=radio]{position:absolute;opacity:0;pointer-events:none}
.filter-bar{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 16px}
.filter-bar label{cursor:pointer;padding:6px 13px;border-radius:999px;font-size:13px;
  font-weight:600;background:var(--surface);border:1px solid var(--line);
  color:var(--mute);user-select:none}
#f-all:checked~.filter-bar label[for=f-all],
#f-s3:checked~.filter-bar label[for=f-s3],
#f-s2:checked~.filter-bar label[for=f-s2],
#f-s1:checked~.filter-bar label[for=f-s1]{background:var(--bar);color:#fff;border-color:var(--bar)}
#f-s3:checked~.cards .f:not(.sev-3),
#f-s2:checked~.cards .f:not(.sev-2),
#f-s1:checked~.cards .f:not(.sev-1){display:none}
.f{background:var(--surface);border:1px solid var(--line);border-left:4px solid var(--line);
  border-radius:12px;padding:16px 18px;margin-bottom:12px}
.f.sev-3{border-left-color:var(--high)}
.f.sev-2{border-left-color:var(--med)}
.f.sev-1{border-left-color:var(--low)}
.meta-row{display:flex;flex-wrap:wrap;gap:8px 14px;align-items:center;margin:8px 0;font-size:13px}
code,pre{font-family:ui-monospace,SFMono-Regular,Consolas,Menlo,monospace;font-size:12.5px;overflow-wrap:anywhere}
code{background:var(--soft);padding:2px 6px;border-radius:5px}
pre{background:var(--soft);border:1px solid var(--line);padding:10px 12px;border-radius:8px;
  white-space:pre-wrap;margin:8px 0 0}
details{margin:10px 0}
summary{cursor:pointer;font-size:13px;font-weight:600;color:var(--bar);user-select:none}
.action-box{background:var(--soft);border-radius:8px;padding:9px 12px;margin-top:10px;
  font-size:13.5px}
.note-banner{background:var(--soft);border:1px solid var(--line);border-radius:10px;
  padding:10px 14px;margin-top:14px}
footer{margin-top:36px;padding-top:16px;border-top:1px solid var(--line);
  font-size:12.5px;color:var(--mute)}
@media print{body{background:#fff;color:#000}.filter-bar{display:none}.f{break-inside:avoid}}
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
    stat_items = (
        ("높음", counts["높음"], "s-high"),
        ("중간", counts["중간"], "s-med"),
        ("낮음", counts["낮음"], "s-low"),
        ("HTTP 이벤트", len(logs.http), ""),
        ("DNS 이벤트", len(logs.dns), ""),
        ("Sysmon 이벤트", len(logs.sysmon), ""),
    )
    stats = "".join(
        f"<div class='stat {cls}'><span>{label}</span><b>{value:,}</b></div>"
        for label, value, cls in stat_items
    )
    top = max((h.score for h in hosts), default=1)
    rows = "".join(
        f"<tr><td><b>{escape(h.name)}</b></td><td><span class=bar-wrap>"
        f"<span class=bar style='width:{h.score / top * 120:.0f}px'></span>"
        f"<b>{h.score}</b></span></td>"
        f"<td>{''.join(f'<span class=chip>{escape(s)}</span>' for s in h.sources)}</td>"
        f"<td>{''.join(f'<span class=chip>{escape(r)}</span>' for r in h.rules)}</td></tr>"
        for h in hosts
    )
    cards = "".join(
        f"<section class='f sev-{SEVERITY[f.severity]}'>"
        f"<h3><span class='tag s{SEVERITY[f.severity]}'>{f.severity}</span>"
        f"<span>{escape(f.rule.id)} {escape(f.rule.title)}</span>"
        f"<span class=atk>ATT&amp;CK {escape(f.rule.attack)}</span></h3>"
        f"<div class=meta-row><b>{escape(f.host)}</b><span>·</span>"
        f"<code>{escape(f.summary)}</code></div>"
        f"<p class=mute>{f.count:,}건 · {_when(f.first)} ~ {_when(f.last)} (UTC)</p>"
        + (
            f"<details open><summary>탐지 근거 원문 ({len(f.evidence)}건)</summary>"
            f"<pre>{escape(chr(10).join(f.evidence))}</pre></details>"
            if f.evidence
            else ""
        )
        + f"<p>{escape(f.rule.why)}</p>"
        f"<div class=action-box><b>권장 대응:</b> {escape(f.rule.action)}</div></section>"
        for f in findings
    )
    notes = list(logs.notes)
    if logs.skipped_lines:
        notes.append(f"형식이 맞지 않아 건너뛴 줄: {logs.skipped_lines:,}")
    note_html = (
        "<div class=note-banner>"
        + "".join(f"<p class=mute>{escape(n)}</p>" for n in notes)
        + "</div>"
        if notes
        else ""
    )
    host_html = (
        "<section class=panel><h2>먼저 볼 호스트 (우선순위)</h2>"
        "<p class=mute>점수는 탐지된 규칙별 최고 등급(높음 3, 중간 2, 낮음 1)의 합입니다. "
        "여러 종류의 로그에서 함께 발견된 호스트부터 확인하세요.</p>"
        "<div class=scroll><table>"
        "<tr><th>호스트</th><th>위험 점수</th><th>관측 로그</th><th>탐지 규칙</th></tr>"
        f"{rows}</table></div></section>"
        if hosts
        else "<section class=panel><h2>탐지된 이상징후가 없습니다</h2>"
        "<p class=mute>분석 대상 로그에서 기준치를 초과한 "
        "이상 패턴이 발견되지 않았습니다.</p></section>"
    )
    findings_section = (
        "<h2>탐지 내역</h2>"
        "<div class=filter-box>"
        "<input type=radio name=sev id=f-all checked>"
        "<input type=radio name=sev id=f-s3>"
        "<input type=radio name=sev id=f-s2>"
        "<input type=radio name=sev id=f-s1>"
        "<div class=filter-bar>"
        f"<label for=f-all>전체 ({len(findings)})</label>"
        f"<label for=f-s3>높음 ({counts['높음']})</label>"
        f"<label for=f-s2>중간 ({counts['중간']})</label>"
        f"<label for=f-s1>낮음 ({counts['낮음']})</label>"
        "</div>"
        f"<div class=cards>{cards}</div></div>"
        if findings
        else ""
    )
    return (
        "<!DOCTYPE html><html lang=ko><head><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        "<meta http-equiv=Content-Security-Policy "
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>로그 이상징후 보고서</title><style>{STYLE}</style></head><body><main>"
        "<header class=hero><div class=hero-top>"
        "<div><h1>로그 이상징후 보안관제 보고서</h1>"
        "<p class=mute>Zeek HTTP·DNS 및 Windows Sysmon 오프라인 분석 결과</p></div>"
        "<span class=csp-pill>Zero-JS · CSP Hardened</span></div>"
        f"<div class=stats>{stats}</div>{note_html}</header>"
        f"{host_html}{findings_section}"
        "<footer>탐지 결과는 조사할 단서이며 침해가 확정되었다는 뜻이 아닙니다.</footer>"
        "</main></body></html>"
    )


def write(findings, hosts, logs, output: Path) -> Path:
    output.mkdir(parents=True, exist_ok=True)
    (output / "findings.json").write_text(to_json(findings, hosts, logs), encoding="utf-8")
    path = output / "report.html"
    path.write_text(to_html(findings, hosts, logs), encoding="utf-8")
    return path
