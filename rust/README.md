# loghunt-rs (Rust CLI)

High-performance Rust port of [`loghunt-kr`](../README.md) with full CLI, detection rule, parser, demo generator, and report parity.

## Build & Run

Requires Rust 1.75+ (`cargo`).

```bash
cd rust
cargo build --release
```

The standalone release binary is located at `target/release/loghunt` (`target\release\loghunt.exe` on Windows) with `default.toml` embedded directly in the executable.

### Usage

```bash
# Generate synthetic semiconductor fab logs and analyze them
./target/release/loghunt demo

# Create a default configuration file
./target/release/loghunt init-config

# Scan Zeek HTTP/DNS logs (TSV, JSONL, gzip) and Sysmon logs (XML, JSON)
./target/release/loghunt scan http.log dns.log sysmon.xml -c loghunt.toml -o loghunt-report

# List all 12 detection rules
./target/release/loghunt rules
```

### Run Tests

```bash
cargo test
```

## Performance Advantages over Python

- **Multi-core parallelism (`rayon`)**: Parses directory log files in parallel and evaluates all 12 detection rules concurrently across CPU cores.
- **Fast pattern matching (`aho-corasick` + `regex`)**: Uses compiled Aho-Corasick automatons for executable MIME types and risky Windows directory detection alongside precompiled regexes.
- **Streaming I/O (`BufReader`)**: Streams Zeek TSV and JSON Lines logs line-by-line (including `.gz` streams via `flate2`) without loading raw text into memory twice.
- **Typed zero-overhead event structs**: Replaces per-event Python `dict` allocations with compact Rust structs (`NetworkEvent`, `SysmonEvent`).
- **Self-contained native binary**: Single statically linked executable with `default.toml` embedded via `include_str!`, requiring no Python runtime.
