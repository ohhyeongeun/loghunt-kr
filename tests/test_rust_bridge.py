import os
import subprocess
import sys
from pathlib import Path

import pytest

from loghunt import rust_bridge


def _touch(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"")
    return path


def test_find_rust_binary_windows_exe_release_and_debug(tmp_path, monkeypatch):
    monkeypatch.setattr(rust_bridge, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(rust_bridge.os, "name", "nt")
    monkeypatch.setattr(rust_bridge.shutil, "which", lambda _name: None)

    debug_exe = _touch(tmp_path / "rust" / "target" / "debug" / "loghunt-rs.exe")
    assert rust_bridge.find_rust_binary() == debug_exe
    assert rust_bridge.is_rust_available() is True

    release_exe = _touch(tmp_path / "rust" / "target" / "release" / "loghunt-rs.exe")
    assert rust_bridge.find_rust_binary() == release_exe


def test_find_rust_binary_posix_and_fallback(tmp_path, monkeypatch):
    monkeypatch.setattr(rust_bridge, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(rust_bridge.os, "name", "posix")
    monkeypatch.setattr(rust_bridge.shutil, "which", lambda _name: None)

    assert rust_bridge.find_rust_binary() is None
    assert rust_bridge.is_rust_available() is False

    # Windows .exe should not be picked up on POSIX when absent.
    _touch(tmp_path / "rust" / "target" / "release" / "loghunt-rs.exe")
    assert rust_bridge.find_rust_binary() is None

    release_bin = _touch(tmp_path / "rust" / "target" / "release" / "loghunt-rs")
    assert rust_bridge.find_rust_binary() == release_bin


def test_find_rust_binary_uses_path_fallback(tmp_path, monkeypatch):
    monkeypatch.setattr(rust_bridge, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(rust_bridge.shutil, "which", lambda _name: "/usr/local/bin/loghunt-rs")
    assert rust_bridge.find_rust_binary() == Path("/usr/local/bin/loghunt-rs")


def test_scan_fast_missing_binary_raises(tmp_path, monkeypatch):
    monkeypatch.setattr(rust_bridge, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(rust_bridge.shutil, "which", lambda _name: None)
    with pytest.raises(FileNotFoundError, match="loghunt-rs binary not found"):
        rust_bridge.scan_fast([tmp_path / "http.log"])


def test_scan_fast_decodes_utf8_explicitly(tmp_path, monkeypatch):
    fake_bin = _touch(tmp_path / "rust" / "target" / "release" / "loghunt-rs")
    seen = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return subprocess.CompletedProcess(
            cmd, 0, stdout="  [높음] HTTP-02 | 위장 실행파일 다운로드  \n"
        )

    monkeypatch.setattr(rust_bridge, "find_rust_binary", lambda: fake_bin)
    monkeypatch.setattr(rust_bridge.subprocess, "run", fake_run)

    out = rust_bridge.scan_fast([tmp_path / "http.log"])
    assert out == "[높음] HTTP-02 | 위장 실행파일 다운로드"
    assert seen["kwargs"]["encoding"] == "utf-8"
    assert seen["kwargs"]["text"] is True
    assert seen["kwargs"]["capture_output"] is True
    assert seen["kwargs"]["check"] is True


def test_scan_fast_utf8_under_ascii_locale(tmp_path):
    """Ensure Korean UTF-8 output decodes even when PYTHONUTF8=0 and LC_ALL=C."""
    script = (
        "import sys; sys.stdout.buffer.write('[높음] HTTP-02 | 한글 요약\\n'.encode('utf-8'))"
    )
    wrapper = tmp_path / "fake_loghunt_rs.py"
    wrapper.write_text(script, encoding="utf-8")

    src_dir = str(Path(rust_bridge.__file__).resolve().parents[1])
    code = (
        "import sys\n"
        "from pathlib import Path\n"
        "from unittest.mock import patch\n"
        "from loghunt import rust_bridge\n"
        'with patch.object(rust_bridge, "find_rust_binary", return_value=Path(sys.executable)):\n'
        f"    res = rust_bridge.scan_fast([Path({str(wrapper)!r})])\n"
        "sys.stdout.buffer.write(res.encode('utf-8'))\n"
    )
    env = os.environ | {"LC_ALL": "C", "LANG": "C", "PYTHONUTF8": "0", "PYTHONPATH": src_dir}
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=True,
    )
    assert proc.stdout == "[높음] HTTP-02 | 한글 요약"
