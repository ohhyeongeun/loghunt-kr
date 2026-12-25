from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import LoghuntError, __version__, config, demo, readers, report, rules


def _printable(text: str) -> str:
    """로그에 숨은 제어 문자가 터미널을 조작하지 못하게 합니다."""
    return "".join(c if c.isprintable() else "?" for c in text)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loghunt", description="Zeek HTTP/DNS 로그와 Sysmon 로그의 이상징후 탐지"
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="로그 파일이나 폴더 분석")
    scan.add_argument("paths", nargs="+", type=Path)
    scan.add_argument("-c", "--config", type=Path)
    sample = commands.add_parser("demo", help="가상 공장망 로그를 만들어 분석")
    for command in (scan, sample):
        command.add_argument("-o", "--output", type=Path, default=Path("loghunt-report"))
    commands.add_parser("rules", help="탐지 규칙 목록")
    init = commands.add_parser("init-config", help="기본 설정 파일 만들기")
    init.add_argument("path", type=Path, nargs="?", default=Path("loghunt.toml"))
    return parser


def _scan(paths: list[Path], settings: config.Config, output: Path) -> None:
    logs = readers.read_paths(paths)
    if logs.dns and not settings.dns_servers:
        logs.notes.append(
            "설정에 network.dns_servers가 없어 DNS-02(비허가 DNS 서버) 규칙을 실행하지 않았습니다."
        )
    findings = rules.run(logs, settings)
    hosts = rules.summarize_hosts(findings, rules.host_addresses(logs, settings))
    path = report.write(findings, hosts, logs, output)
    print(f"이벤트: HTTP {len(logs.http):,}, DNS {len(logs.dns):,}, Sysmon {len(logs.sysmon):,}")
    for note in logs.notes:
        print(f"참고: {_printable(note)}")
    if logs.skipped_lines:
        print(f"참고: 형식이 맞지 않아 건너뛴 줄 {logs.skipped_lines:,}개")
    print(f"탐지: {len(findings)}건\n")
    for f in findings[:30]:
        print(f"[{f.severity}] {f.rule.id} {_printable(f.host)}: {_printable(f.summary)[:100]}")
    if len(findings) > 30:
        print(f"... 외 {len(findings) - 30}건은 보고서에 있습니다.")
    if hosts:
        first = hosts[0]
        print(f"\n먼저 볼 호스트: {_printable(first.name)} ({', '.join(first.sources)})")
    print(f"보고서: {path.resolve()}")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = _parser().parse_args(argv)
    try:
        if args.command == "scan":
            _scan(args.paths, config.load(args.config), args.output)
        elif args.command == "demo":
            logs = args.output / "logs"
            demo.write(logs)
            _scan([logs], config.load(logs / "loghunt.toml"), args.output)
        elif args.command == "rules":
            for r in rules.RULES:
                print(f"{r.id}  {r.title}  (ATT&CK {r.attack})\n         {r.why}")
        else:
            with args.path.open("x", encoding="utf-8") as file:
                file.write(config.DEFAULT_TEXT)
            print(f"설정 파일: {args.path.resolve()}")
    except FileExistsError as error:
        print(f"오류: 이미 있는 파일은 덮어쓰지 않습니다: {error.filename}", file=sys.stderr)
        return 1
    except (LoghuntError, OSError) as error:
        print(f"오류: {error}", file=sys.stderr)
        return 1
    return 0
