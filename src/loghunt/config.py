from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path

from . import LoghuntError

DEFAULT_TEXT = (files("loghunt") / "default.toml").read_text(encoding="utf-8")


@dataclass(frozen=True)
class Config:
    internal: tuple
    dns_servers: frozenset[str]
    proxies: frozenset[str]
    long_subdomains: tuple[str, ...]
    program_dirs: tuple[str, ...]
    threshold: dict[str, float]

    def is_external(self, address: str) -> bool:
        """공인 주소이면서 내부망 대역이 아니면 True. IP가 아니면 False."""
        ip = parse_ip(address)
        if ip is None or ip.is_multicast or ip.is_loopback or ip.is_link_local:
            return False
        if ip.is_unspecified or address == "255.255.255.255":
            return False
        return not any(ip.version == net.version and ip in net for net in self.internal)


def parse_ip(text: str):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def load(path: Path | None = None) -> Config:
    data = tomllib.loads(DEFAULT_TEXT)
    if path:
        try:
            custom = tomllib.loads(path.read_text(encoding="utf-8-sig"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
            raise LoghuntError(f"설정 파일 형식 오류: {path} ({error})") from error
        for section, values in custom.items():
            if section not in data or not isinstance(values, dict):
                raise LoghuntError(f"알 수 없는 설정 구역: [{section}]")
            for key, value in values.items():
                if key not in data[section]:  # 오타로 규칙이 조용히 꺼지는 일을 막습니다.
                    raise LoghuntError(f"알 수 없는 설정: {section}.{key}")
                expected = list if isinstance(data[section][key], list) else (int, float)
                if not isinstance(value, expected) or isinstance(value, bool):
                    raise LoghuntError(f"설정값의 종류가 잘못되었습니다: {section}.{key}")
                if isinstance(value, list) and not all(isinstance(v, str) for v in value):
                    raise LoghuntError(f"문자열 목록이어야 합니다: {section}.{key}")
                data[section][key] = value
    network, allow = data["network"], data["allow"]
    try:
        internal = tuple(ipaddress.ip_network(n) for n in network["internal"])
        servers = frozenset(str(ipaddress.ip_address(a)) for a in network["dns_servers"])
        proxies = frozenset(str(ipaddress.ip_address(a)) for a in network["proxies"])
    except ValueError as error:
        raise LoghuntError(f"설정의 IP 주소가 잘못되었습니다: {error}") from error
    return Config(
        internal=internal,
        dns_servers=servers,
        proxies=proxies,
        long_subdomains=tuple(d.lower().strip(".") for d in allow["long_subdomains"]),
        program_dirs=tuple(d.lower().rstrip("\\") + "\\" for d in allow["program_dirs"]),
        threshold=data["threshold"],
    )
