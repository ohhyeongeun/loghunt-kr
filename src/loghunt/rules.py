"""탐지 규칙. 각 규칙은 근거(횟수, 시간, 원문 일부)를 함께 남깁니다."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime

from .config import Config, parse_ip
from .readers import Logs

SEVERITY = {"높음": 3, "중간": 2, "낮음": 1}
EVIDENCE_LIMIT = 5


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    source: str
    why: str
    action: str
    attack: str
    check: Callable


@dataclass
class Finding:
    rule: Rule
    severity: str
    host: str
    summary: str
    count: int
    first: datetime | None
    last: datetime | None
    evidence: list[str] = field(default_factory=list)


RULES: list[Rule] = []


def rule(id: str, title: str, source: str, *, why: str, action: str, attack: str):
    def register(check):
        RULES.append(Rule(id, title, source, why, action, attack, check))
        return check

    return register


def run(logs: Logs, config: Config) -> list[Finding]:
    findings = []
    for item in RULES:
        for severity, host, summary, events, evidence in item.check(getattr(logs, item.source),
                                                                    config):
            times = [e["time"] for e in events if e["time"]]
            findings.append(
                Finding(
                    item, severity, host, summary, len(events),
                    min(times, default=None), max(times, default=None),
                    list(dict.fromkeys(evidence))[:EVIDENCE_LIMIT],
                )
            )
    findings.sort(key=lambda f: (-SEVERITY[f.severity], f.rule.id, f.host, f.summary))
    return findings


def _group(events: Iterable[dict], key: Callable[[dict], tuple]) -> dict[tuple, list[dict]]:
    groups = defaultdict(list)
    for event in events:
        groups[key(event)].append(event)
    return groups


# ---------------------------------------------------------------- HTTP

EXECUTABLE_MIME = ("application/x-dosexec", "application/vnd.microsoft.portable-executable")
EXECUTABLE_EXT = {"exe", "dll", "com", "scr", "ocx", "sys", "cpl", "msi"}
DISGUISE_EXT = {
    "txt", "jpg", "jpeg", "png", "gif", "bmp", "ico", "pdf", "doc", "docx", "xls", "xlsx", "ppt",
    "pptx", "hwp", "hwpx", "zip", "css", "js", "html", "htm", "mp3", "mp4", "dat",
}


def _bare_host(host: str) -> str:
    if host.startswith("["):
        return host[1:].split("]")[0]
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def _filename(uri: str) -> tuple[str, str]:
    name = re.split(r"[?#]", uri, maxsplit=1)[0].rsplit("/", 1)[-1]
    return name, name.rsplit(".", 1)[1].lower() if "." in name else ""


def _is_executable(event: dict) -> bool:
    return any(m in event["resp_mime_types"].lower() for m in EXECUTABLE_MIME)


def _url(event: dict) -> str:
    if event["uri"].lower().startswith(("http://", "https://")):
        return event["uri"]
    return f"{event['host'] or event['dst']}{event['uri']}"


@rule(
    "HTTP-01", "비정상 메소드 반복 사용", "http",
    why="HEAD, OPTIONS, TRACE, PUT, DELETE 등이 한 곳에서 반복되면 서버 정보 수집이나 "
        "취약점 점검 도구일 수 있습니다.",
    action="해당 PC에서 점검 도구나 자동화 프로그램을 쓰는지 확인하고, 대상 서버에서 불필요한 "
           "메소드를 차단하세요.",
    attack="T1595",
)
def unusual_methods(events, config):
    unusual = [e for e in events if e["method"].upper() not in ("", "GET", "POST", "CONNECT")]
    for (src,), group in _group(unusual, lambda e: (e["src"],)).items():
        if len(group) > config.threshold["unusual_methods"]:
            kinds = Counter(e["method"].upper() for e in group)
            text = ", ".join(f"{k} {n}회" for k, n in kinds.most_common(5))
            yield "중간", src, text, group, [f"{e['method']} {_url(e)}" for e in group]


@rule(
    "HTTP-02", "외부로 업로드가 더 많은 통신", "http",
    why="일반 사용자는 내려받는 양이 더 많습니다. 외부로 보낸 양이 더 크면 자료 유출의 "
        "단서가 됩니다.",
    action="목적지의 소유자와 업무 관련성을 확인하고, 보낸 파일을 사용자와 프록시/DLP 기록으로 "
           "대조하세요.",
    attack="T1048",
)
def upload_heavy(events, config):
    external = [e for e in events if config.is_external(e["dst"])]
    for (src, dst), group in _group(external, lambda e: (e["src"], e["dst"])).items():
        sent = sum(e["request_body_len"] for e in group) / 1024**2
        received = sum(e["response_body_len"] for e in group) / 1024**2
        if sent >= config.threshold["upload_mb"] and sent > received:
            severity = "높음" if sent >= 50 * config.threshold["upload_mb"] else "중간"
            largest = sorted(group, key=lambda e: -e["request_body_len"])
            yield (
                severity, src, f"{dst}(으)로 보냄 {sent:,.1f}MB, 받음 {received:,.1f}MB", group,
                [f"{e['method']} {_url(e)} ({e['request_body_len']:,} bytes)" for e in largest],
            )


@rule(
    "HTTP-03", "사이트 이동 후 IP 주소에서 실행파일 다운로드", "http",
    why="다른 사이트를 거쳐 도메인 없는 서버에서 실행파일을 받는 것은 드라이브 바이 다운로드의 "
        "전형적인 모습입니다.",
    action="PC를 네트워크에서 분리하고 파일 해시를 확인하세요. 경유지와 유포지를 차단하세요.",
    attack="T1189",
)
def drive_by(events, config):
    def suspicious(e):
        return (
            e["referrer"] and e["status_code"] == 200 and parse_ip(_bare_host(e["host"]))
            and (_is_executable(e) or _filename(e["uri"])[1] in EXECUTABLE_EXT)
        )

    groups = _group(filter(suspicious, events), lambda e: (e["src"], _bare_host(e["host"])))
    for (src, host), group in groups.items():
        severity = "높음" if config.is_external(host) else "중간"
        yield (
            severity, src, f"{host}에서 실행파일 다운로드", group,
            [f"{_url(e)} (경유: {e['referrer']})" for e in group],
        )


@rule(
    "HTTP-04", "실행파일의 확장자 위장", "http",
    why="내용은 실행파일인데 이름은 문서나 그림이면 사용자와 보안 장비를 속이려는 것일 수 "
        "있습니다.",
    action="파일을 격리하고 해시를 조회하세요. 같은 파일을 받은 다른 PC가 있는지 찾으세요.",
    attack="T1036",
)
def disguised_executable(events, config):
    def mismatch(e):
        extension = _filename(e["uri"])[1]
        return _is_executable(e) and extension and extension not in EXECUTABLE_EXT

    for (src, url), group in _group(
        filter(mismatch, events), lambda e: (e["src"], _url(e).split("?")[0])
    ).items():
        name, extension = _filename(group[0]["uri"])
        # .php, .aspx 같은 동적 페이지는 정상 다운로드에도 쓰이므로 한 단계 낮춥니다.
        severity = "높음" if extension in DISGUISE_EXT else "중간"
        yield severity, src, f"실행파일이 '{name}' 이름으로 전송됨", group, [url]


@rule(
    "HTTP-05", "허가되지 않은 프록시 사용", "http",
    why="접속 차단 정책을 우회하는 데 프록시가 쓰일 수 있습니다.",
    action="사내 프록시라면 설정의 network.proxies에 추가하고, 아니면 사용 목적을 확인한 뒤 "
           "차단하세요.",
    attack="T1090",
)
def proxy_use(events, config):
    used = [
        e for e in events
        if (e["method"].upper() == "CONNECT" or e["uri"].lower().startswith("http://"))
        and e["dst"] not in config.proxies
    ]
    for (src, dst), group in _group(used, lambda e: (e["src"], e["dst"])).items():
        yield "중간", src, f"프록시 {dst}:{group[0]['port']}", group, [
            f"{e['method']} {_url(e)}" for e in group
        ]


# ---------------------------------------------------------------- DNS

SECOND_LEVEL = {"co", "com", "or", "org", "go", "gov", "ac", "edu", "ne", "net", "re", "pe", "hs"}


def split_domain(name: str) -> tuple[str, str]:
    """(서브도메인, 등록 도메인). co.kr처럼 두 단계인 국가 도메인도 처리합니다."""
    labels = name.lower().rstrip(".").split(".")
    size = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL else 2
    return ".".join(labels[:-size]), ".".join(labels[-size:])


def _is_name(event: dict) -> bool:
    query = event["query"].lower().rstrip(".")
    return bool(query) and not query.endswith((".arpa", ".local")) and parse_ip(query) is None


@rule(
    "DNS-01", "비정상적으로 긴 서브도메인", "dns",
    why="DNS 터널링은 데이터를 서브도메인에 실어 보냅니다. 긴 서브도메인의 종류가 많을수록 "
        "의심스럽습니다.",
    action="도메인 소유자와 질의한 프로세스를 확인하세요. 정상 CDN이면 allow.long_subdomains에 "
           "추가하세요.",
    attack="T1071.004",
)
def long_subdomain(events, config):
    groups = defaultdict(list)
    for e in filter(_is_name, events):
        sub, domain = split_domain(e["query"])
        name = e["query"].lower().rstrip(".")
        allowed = any(name == d or name.endswith("." + d) for d in config.long_subdomains)
        if len(sub) > config.threshold["subdomain_length"] and not allowed:
            groups[e["src"], domain].append(e)
    for (src, domain), group in groups.items():
        names = {e["query"].lower() for e in group}
        severity = "높음" if len(names) >= config.threshold["tunnel_subdomains"] else "낮음"
        yield severity, src, f"{domain}의 긴 서브도메인 {len(names)}종", group, [
            e["query"] for e in group
        ]


@rule(
    "DNS-02", "비허가 DNS 서버 사용", "dns",
    why="사내 DNS를 거치지 않으면 차단과 감시를 피할 수 있습니다.",
    action="PC의 DNS 설정과 악성코드 감염 여부를 확인하고, 방화벽에서 사내 DNS 외의 53번 포트를 "
           "차단하세요.",
    attack="T1071.004",
)
def unauthorized_dns(events, config):
    if not config.dns_servers:
        return
    direct = [
        e for e in events
        # Zeek은 mDNS(5353), LLMNR(5355), NetBIOS(137)도 dns.log에 남깁니다.
        if e["port"] == 53 and e["dst"] not in config.dns_servers
        and e["src"] not in config.dns_servers
    ]
    for (src, dst), group in _group(direct, lambda e: (e["src"], e["dst"])).items():
        yield "중간", src, f"DNS 서버 {dst}에 직접 질의", group, [
            e["query"] for e in group if e["query"]
        ]


@rule(
    "DNS-03", "존재하지 않는 도메인 반복 질의", "dns",
    why="악성코드가 자동 생성한 도메인(DGA)에 접속을 시도하면 NXDOMAIN 응답이 여러 이름으로 "
        "쏟아집니다.",
    action="질의한 프로세스를 찾아 검사하세요. 같은 시간에 성공한 질의가 C2 주소일 수 있습니다.",
    attack="T1568.002",
)
def nxdomain_burst(events, config):
    failed = [e for e in events if e["rcode_name"].upper() == "NXDOMAIN" and _is_name(e)]
    for (src,), group in _group(failed, lambda e: (e["src"],)).items():
        names = {e["query"].lower() for e in group}
        if len(names) >= config.threshold["nxdomain_names"]:
            yield "높음", src, f"없는 도메인 {len(names)}종 질의", group, [
                e["query"] for e in group
            ]


# ---------------------------------------------------------------- Sysmon

RISKY_DIR = re.compile(r"\\\$recycle\.bin\\|\\users\\public\\|\\temp\\|\\perflogs\\")
DELETE = re.compile(r"(?:^|[\s&|\"'(])(?:del|erase|remove-item|rm)(?=[\s/])", re.IGNORECASE)
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe"}


def _basename(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _trusted_path(image: str, config: Config) -> bool:
    # 문자열 포함이 아니라 시작 위치로 비교해 C:\Temp\system32\ 같은 우회를 막습니다.
    path = image.lower()
    return path.startswith(config.program_dirs) and not RISKY_DIR.search(path)


@rule(
    "END-01", "비정상 폴더에서 프로그램 실행", "sysmon",
    why="악성코드는 처음에 휴지통, 임시 폴더, 다운로드 폴더처럼 쓰기 쉬운 곳에서 실행됩니다.",
    action="파일의 서명과 해시, 부모 프로세스를 확인하세요. 업무용이면 allow.program_dirs에 "
           "추가하세요.",
    attack="T1204.002",
)
def unusual_folder(events, config):
    started = [
        e for e in events
        if e["id"] == 1 and "\\" in e["Image"] and not _trusted_path(e["Image"], config)
    ]
    for (host, image), group in _group(started, lambda e: (e["host"], e["Image"].lower())).items():
        if RISKY_DIR.search(image):
            severity = "높음"
        else:
            severity = "중간" if "\\downloads\\" in image else "낮음"
        yield severity, host, group[0]["Image"], group, [
            f"{e['CommandLine'] or e['Image']} (부모: {e['ParentImage'] or '알 수 없음'})"
            for e in group
        ]


@rule(
    "END-02", "실행 후 자기 파일 삭제", "sysmon",
    why="실행된 프로그램이 자신의 원본 파일을 지우는 것은 분석을 피하려는 행동입니다.",
    action="PC를 분리하고 메모리와 디스크를 보존하세요. 백업이나 EDR에서 원본 파일을 "
           "확보하세요.",
    attack="T1070.004",
)
def self_delete(events, config):
    def deletes_parent(e):
        parent, command = _basename(e["ParentImage"]), e["CommandLine"].lower()
        return (
            e["id"] == 1 and _basename(e["Image"]) in SHELLS and parent and parent not in SHELLS
            and DELETE.search(command) and parent in command
        )

    for (host, parent), group in _group(
        filter(deletes_parent, events), lambda e: (e["host"], e["ParentImage"])
    ).items():
        yield "높음", host, f"{parent} 원본 삭제", group, [e["CommandLine"] for e in group]


@rule(
    "END-03", "실행 후 외부 접속 다수 발생", "sysmon",
    why="정상 설치 폴더 밖의 프로그램이 외부에 많이 접속하면 C2 통신이나 추가 다운로드일 수 "
        "있습니다.",
    action="프로세스를 중지하고 접속한 IP를 차단하세요. 같은 IP에 접속한 다른 PC도 찾으세요.",
    attack="T1071",
)
def many_connections(events, config):
    outbound = [
        e for e in events
        if e["id"] == 3 and e["Image"] and not _trusted_path(e["Image"], config)
        and config.is_external(e["DestinationIp"])
    ]
    for (host, _), group in _group(outbound, lambda e: (e["host"], e["Image"].lower())).items():
        targets = Counter(e["DestinationIp"] for e in group)
        limit = config.threshold
        if len(group) > limit["connections"] or len(targets) > limit["destinations"]:
            yield (
                "높음", host,
                f"{group[0]['Image']}: 외부 {len(targets)}곳에 {len(group)}회 접속", group,
                [f"{ip} ({n}회)" for ip, n in targets.most_common(EVIDENCE_LIMIT)],
            )


@rule(
    "END-04", "netsh로 네트워크 설정 조작", "sysmon",
    why="netsh는 정상 관리 도구지만 방화벽 해제나 포트 전달에도 악용됩니다.",
    action="관리자의 작업인지 확인하고, 아니면 방화벽 규칙과 포트 전달 설정을 되돌리세요.",
    attack="T1562.004",
)
def netsh_use(events, config):
    used = [e for e in events if e["id"] == 1 and _basename(e["Image"]) == "netsh.exe"]
    for (host, command), group in _group(
        used, lambda e: (e["host"], e["CommandLine"] or e["Image"])
    ).items():
        risky = re.search(
            r"portproxy.*\badd\b|firewall.*(\boff\b|\bdisable\b|\badd\b|\bdelete\b)",
            command, re.IGNORECASE,
        )
        yield "높음" if risky else "낮음", host, command, group, [
            f"부모: {e['ParentImage'] or '알 수 없음'}, 사용자: {e['User'] or '알 수 없음'}"
            for e in group
        ]


# ---------------------------------------------------------------- 호스트별 종합


@dataclass
class HostSummary:
    name: str
    score: int
    sources: list[str]
    rules: list[str]


def host_addresses(logs: Logs, config: Config) -> dict[str, str]:
    """Sysmon 컴퓨터 이름과 IP를 연결합니다. 여러 PC가 같은 IP를 쓰면 연결하지 않습니다."""
    seen: dict[str, Counter] = defaultdict(Counter)
    for e in logs.sysmon:
        ip = parse_ip(e["SourceIp"])
        if e["id"] == 3 and ip and not ip.is_loopback and not ip.is_link_local:
            seen[e["host"]][e["SourceIp"]] += 1
    names = {host: ips.most_common(1)[0][0] for host, ips in seen.items()}
    owners = Counter(names.values())
    return {host: ip for host, ip in names.items() if owners[ip] == 1}


def summarize_hosts(findings: list[Finding], addresses: dict[str, str]) -> list[HostSummary]:
    """규칙마다 가장 높은 등급만 더해, 같은 규칙이 반복돼도 점수가 부풀지 않게 합니다."""
    names = {ip: f"{host} ({ip})" for host, ip in addresses.items()}
    groups = defaultdict(list)
    for f in findings:
        ip = addresses.get(f.host, f.host)
        groups[names.get(ip, f.host)].append(f)
    result = []
    for name, items in groups.items():
        best: dict[str, int] = {}
        for f in items:
            best[f.rule.id] = max(best.get(f.rule.id, 0), SEVERITY[f.severity])
        labels = {"http": "HTTP", "dns": "DNS", "sysmon": "Sysmon"}
        sources = sorted({labels[f.rule.source] for f in items})
        result.append(HostSummary(name, sum(best.values()), sources, sorted(best)))
    return sorted(result, key=lambda h: (-h.score, h.name))
