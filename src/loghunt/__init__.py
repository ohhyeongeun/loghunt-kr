"""Zeek HTTP/DNS 로그와 Sysmon 로그의 이상징후 탐지."""

__version__ = "0.1.0"


class LoghuntError(Exception):
    """사용자에게 그대로 보여 줄 수 있는 오류."""
