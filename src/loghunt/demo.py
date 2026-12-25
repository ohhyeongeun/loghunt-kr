"""가상 반도체 공장망의 로그. 정상 활동 속에 규칙별 이상행위를 하나씩 심습니다.

외부 주소는 문서용 예약 대역(192.0.2.0/24 등)과 예약 도메인(example)만 사용합니다.
"""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

DAY = datetime(2025, 11, 3, 9, 0, tzinfo=UTC)
DNS_SERVER = "10.10.0.53"
PCS = {f"FAB-PC{n:02d}": f"10.10.1.{10 + n}" for n in range(1, 13)}
CONFIG = f"""# 데모 공장망 설정
[network]
internal = ["10.0.0.0/8"]
dns_servers = ["{DNS_SERVER}"]
"""
# 심어 둔 이상행위: (규칙, 호스트). 테스트에서 탐지 결과와 비교합니다.
PLANTED = {
    ("HTTP-01", PCS["FAB-PC02"]),
    ("HTTP-02", PCS["FAB-PC07"]),
    ("HTTP-03", PCS["FAB-PC07"]),
    ("HTTP-04", PCS["FAB-PC04"]),
    ("HTTP-05", PCS["FAB-PC05"]),
    ("DNS-01", PCS["FAB-PC07"]),
    ("DNS-02", PCS["FAB-PC05"]),
    ("DNS-03", PCS["FAB-PC09"]),
    ("END-01", "FAB-PC07"),
    ("END-02", "FAB-PC07"),
    ("END-03", "FAB-PC07"),
    ("END-04", "FAB-PC11"),
}


def write(directory: Path, seed: int = 7) -> None:
    rng = random.Random(seed)
    http: list[dict] = []
    dns: list[dict] = []
    sysmon: list[dict] = []

    def at(minutes: float) -> datetime:
        return DAY + timedelta(minutes=minutes)

    def web(minute, src, dst, host, uri, *, method="GET", ref=None, up=0, down=20_000,
            status=200, mime="text/html", port=80):
        row = {
            "ts": at(minute).timestamp(), "id.orig_h": src, "id.orig_p": 50000,
            "id.resp_h": dst, "id.resp_p": port, "method": method, "host": host, "uri": uri,
            "request_body_len": up, "response_body_len": down, "status_code": status,
            "resp_mime_types": [mime],
        }
        if ref:
            row["referrer"] = ref
        http.append(row)

    def ask(minute, src, query, *, server=DNS_SERVER, rcode="NOERROR"):
        dns.append({
            "ts": at(minute).timestamp(), "id.orig_h": src, "id.orig_p": 53000,
            "id.resp_h": server, "id.resp_p": 53, "query": query, "qtype_name": "A",
            "rcode_name": rcode,
        })

    def event(minute, host, number, image, **data):
        sysmon.append({
            "EventID": number, "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": host, "UtcTime": at(minute).strftime("%Y-%m-%d %H:%M:%S.000"),
            "Image": image, "User": "FAB\\operator", **data,
        })

    # 정상 활동
    sites = [("mes.fab.example", "10.10.0.20"), ("news.example", "192.0.2.10"),
             ("vendor.example", "192.0.2.20")]
    chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    for host, ip in PCS.items():
        event(0, host, 1, r"C:\Windows\explorer.exe", ParentImage=r"C:\Windows\userinit.exe",
              CommandLine="explorer.exe")
        event(1, host, 1, chrome, ParentImage=r"C:\Windows\explorer.exe", CommandLine="chrome.exe")
        for _ in range(60):
            minute = rng.uniform(2, 480)
            name, address = rng.choice(sites)
            ask(minute, ip, name)
            web(minute, ip, address, name, f"/page/{rng.randrange(50)}",
                up=rng.choice([0, 0, 800]), down=rng.randrange(5_000, 400_000))
            event(minute, host, 3, chrome, SourceIp=ip, DestinationIp=address)
        ask(rng.uniform(2, 480), ip, "intranet-old.fab.example", rcode="NXDOMAIN")
        ask(rng.uniform(2, 480), ip, "e1234567890abcdef1234567890.a.akamaized.net")
        web(rng.uniform(2, 480), ip, "192.0.2.20", "vendor.example", "/tools/viewer.exe",
            ref="http://vendor.example/", mime="application/x-dosexec")

    # PC02: 메소드 점검
    for n in range(24):
        web(60 + n / 10, PCS["FAB-PC02"], "10.10.0.20", "mes.fab.example", f"/api/{n}",
            method=("OPTIONS", "TRACE", "DELETE")[n % 3], status=405)
    # PC04: 그림으로 위장한 실행파일
    web(95, PCS["FAB-PC04"], "192.0.2.77", "photos.example", "/img/wafer_map.jpg?id=3",
        mime="application/x-dosexec")
    # PC05: 외부 프록시와 외부 DNS
    for n in range(12):
        web(120 + n, PCS["FAB-PC05"], "198.51.100.8", "blocked.example:443",
            "blocked.example:443", method="CONNECT", port=8080, mime="-")
        ask(120 + n, PCS["FAB-PC05"], "blocked.example", server="198.51.100.53")
    # PC07: 드라이브 바이 다운로드 → 실행 → 원본 삭제 → C2 접속 → DNS 터널링, 유출
    ip, bad = PCS["FAB-PC07"], r"C:\Users\Public\update.exe"
    web(200, ip, "203.0.113.66", "203.0.113.66", "/drop/update.exe?x=1",
        ref="http://news.example/page/3", mime="application/x-dosexec", down=880_000)
    event(201, "FAB-PC07", 1, bad, ParentImage=r"C:\Windows\explorer.exe", CommandLine=bad)
    event(202, "FAB-PC07", 1, r"C:\Windows\System32\cmd.exe", ParentImage=bad,
          CommandLine=f'cmd.exe /c timeout 3 & del /f "{bad}"')
    for n in range(70):
        event(203 + n, "FAB-PC07", 3, bad, SourceIp=ip, DestinationIp=f"203.0.113.{1 + n % 25}")
    for n in range(40):
        ask(210 + n / 5, ip, f"{rng.getrandbits(128):032x}.{n}.sync.example")
    for n in range(8):
        web(230 + n, ip, "203.0.113.66", "203.0.113.66", f"/u/{n}", method="POST",
            up=9_000_000, down=200)
    # PC09: 자동 생성 도메인
    for n in range(45):
        label = "".join(rng.choices("bcdfghjklmnpqrstvwxyz", k=12))
        ask(300 + n / 3, PCS["FAB-PC09"], f"{label}.example", rcode="NXDOMAIN")
    # PC11: 방화벽 해제
    event(350, "FAB-PC11", 1, r"C:\Windows\System32\netsh.exe",
          ParentImage=r"C:\Windows\System32\cmd.exe",
          CommandLine="netsh advfirewall set allprofiles state off")

    directory.mkdir(parents=True, exist_ok=True)
    for name, rows, key in (("http", http, "ts"), ("dns", dns, "ts"),
                            ("sysmon", sysmon, "UtcTime")):
        rows.sort(key=lambda r, k=key: r[k])
        text = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
        (directory / f"{name}.jsonl").write_text(text, encoding="utf-8")
    (directory / "loghunt.toml").write_text(CONFIG, encoding="utf-8")
