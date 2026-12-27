"""Optional Python-to-Rust accelerator bridge for `loghunt-rs`."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_BIN_NAME = "loghunt-rs"


def _candidate_names() -> tuple[str, ...]:
    if os.name == "nt":
        return (f"{_BIN_NAME}.exe", _BIN_NAME)
    return (_BIN_NAME,)


def find_rust_binary() -> Path | None:
    """Locate the compiled `loghunt-rs` binary if available."""
    for profile in ("release", "debug"):
        for name in _candidate_names():
            cand = _REPO_ROOT / "rust" / "target" / profile / name
            if cand.is_file():
                return cand
    found = shutil.which(_BIN_NAME)
    return Path(found) if found else None


def is_rust_available() -> bool:
    return find_rust_binary() is not None


def scan_fast(paths: Sequence[str | Path]) -> str:
    """Run the native Rust Zeek HTTP/DNS scanner on the given log files."""
    binary = find_rust_binary()
    if binary is None:
        raise FileNotFoundError(
            "loghunt-rs binary not found; build it with "
            "`cargo build --release --manifest-path rust/Cargo.toml`"
        )
    proc = subprocess.run(
        [str(binary), *(str(p) for p in paths)],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return proc.stdout.strip()
