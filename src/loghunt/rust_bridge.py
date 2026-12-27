"""Optional Python-to-Rust accelerator bridge for `loghunt-rs`."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Sequence

_REPO_ROOT = Path(__file__).resolve().parents[2]


def find_rust_binary() -> Path | None:
    """Locate the compiled `loghunt-rs` binary if available."""
    for rel in ("rust/target/release/loghunt-rs", "rust/target/debug/loghunt-rs"):
        cand = _REPO_ROOT / rel
        if cand.is_file():
            return cand
    found = shutil.which("loghunt-rs")
    return Path(found) if found else None


def is_rust_available() -> bool:
    return find_rust_binary() is not None


def scan_fast(paths: Sequence[str | Path]) -> str:
    """Run the native Rust Zeek HTTP/DNS scanner on the given log files."""
    binary = find_rust_binary()
    if binary is None:
        raise FileNotFoundError(
            "loghunt-rs binary not found; build it with `cargo build --release --manifest-path rust/Cargo.toml`"
        )
    proc = subprocess.run(
        [str(binary), *(str(p) for p in paths)],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()
