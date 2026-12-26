use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};

use crate::config::{self, Config};
use crate::demo;
use crate::error::{LoghuntError, Result};
use crate::readers;
use crate::report;
use crate::rules::{self, fmt_comma_usize};

#[derive(Debug, Parser)]
#[command(
    name = "loghunt",
    version,
    about = "Zeek HTTP/DNS 로그와 Sysmon 로그의 이상징후 탐지"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// 로그 파일이나 폴더 분석
    Scan {
        /// 분석할 로그 파일 또는 폴더 경로
        #[arg(required = true, num_args = 1..)]
        paths: Vec<PathBuf>,

        /// 설정 파일 경로
        #[arg(short = 'c', long = "config")]
        config: Option<PathBuf>,

        /// 보고서 출력 폴더
        #[arg(short = 'o', long = "output", default_value = "loghunt-report")]
        output: PathBuf,
    },
    /// 가상 공장망 로그를 만들어 분석
    Demo {
        /// 보고서 출력 폴더
        #[arg(short = 'o', long = "output", default_value = "loghunt-report")]
        output: PathBuf,
    },
    /// 탐지 규칙 목록
    Rules,
    /// 기본 설정 파일 만들기
    InitConfig {
        /// 생성할 설정 파일 경로
        #[arg(default_value = "loghunt.toml")]
        path: PathBuf,
    },
}

/// 로그에 숨은 제어 문자가 터미널을 조작하지 못하게 합니다.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn resolve_display(path: &Path) -> String {
    let resolved = path.canonicalize().unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        }
    });
    let s = resolved.display().to_string();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

fn run_scan<W: Write>(
    paths: &[PathBuf],
    settings: &Config,
    output: &Path,
    out: &mut W,
) -> Result<()> {
    let mut logs = readers::read_paths(paths)?;
    if !logs.dns.is_empty() && settings.dns_servers.is_empty() {
        logs.notes.push(
            "설정에 network.dns_servers가 없어 DNS-02(비허가 DNS 서버) 규칙을 실행하지 않았습니다."
                .to_string(),
        );
    }
    let findings = rules::run(&logs, settings);
    let addresses = rules::host_addresses(&logs, settings);
    let hosts = rules::summarize_hosts(&findings, &addresses);
    let report_path = report::write(&findings, &hosts, &logs, output)?;

    writeln!(
        out,
        "이벤트: HTTP {}, DNS {}, Sysmon {}",
        fmt_comma_usize(logs.http.len()),
        fmt_comma_usize(logs.dns.len()),
        fmt_comma_usize(logs.sysmon.len())
    )?;
    for note in &logs.notes {
        writeln!(out, "참고: {}", printable(note))?;
    }
    if logs.skipped_lines > 0 {
        writeln!(
            out,
            "참고: 형식이 맞지 않아 건너뛴 줄 {}개",
            fmt_comma_usize(logs.skipped_lines)
        )?;
    }
    writeln!(out, "탐지: {}건\n", findings.len())?;

    for f in findings.iter().take(30) {
        let host = printable(&f.host);
        let summary: String = printable(&f.summary).chars().take(100).collect();
        writeln!(
            out,
            "[{}] {} {}: {}",
            f.severity.as_str(),
            f.rule.id,
            host,
            summary
        )?;
    }
    if findings.len() > 30 {
        writeln!(out, "... 외 {}건은 보고서에 있습니다.", findings.len() - 30)?;
    }
    if let Some(first) = hosts.first() {
        writeln!(
            out,
            "\n먼저 볼 호스트: {} ({})",
            printable(&first.name),
            first.sources.join(", ")
        )?;
    }
    writeln!(out, "보고서: {}", resolve_display(&report_path))?;
    Ok(())
}

pub fn execute<W1: Write, W2: Write>(cli: Cli, out: &mut W1, err: &mut W2) -> i32 {
    let res = match cli.command {
        Commands::Scan {
            paths,
            config: cfg_path,
            output,
        } => config::load(cfg_path.as_deref())
            .and_then(|settings| run_scan(&paths, &settings, &output, out)),
        Commands::Demo { output } => {
            let logs_dir = output.join("logs");
            demo::write(&logs_dir, 7)
                .and_then(|()| config::load(Some(&logs_dir.join("loghunt.toml"))))
                .and_then(|settings| run_scan(&[logs_dir], &settings, &output, out))
        }
        Commands::Rules => (|| -> Result<()> {
            for r in rules::RULES {
                writeln!(out, "{}  {}  (ATT&CK {})\n         {}", r.id, r.title, r.attack, r.why)?;
            }
            Ok(())
        })(),
        Commands::InitConfig { path } => (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .map_err(|e| {
                    if e.kind() == ErrorKind::AlreadyExists {
                        LoghuntError::new(format!(
                            "이미 있는 파일은 덮어쓰지 않습니다: {}",
                            path.display()
                        ))
                    } else {
                        LoghuntError::Io(e)
                    }
                })?;
            file.write_all(config::DEFAULT_TEXT.as_bytes())?;
            writeln!(out, "설정 파일: {}", resolve_display(&path))?;
            Ok(())
        })(),
    };

    match res {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(err, "오류: {e}");
            1
        }
    }
}

pub fn run_from_args<I, T, W1, W2>(args: I, out: &mut W1, err: &mut W2) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
    W1: Write,
    W2: Write,
{
    match Cli::try_parse_from(args) {
        Ok(cli) => execute(cli, out, err),
        Err(e) => {
            let _ = write!(err, "{e}");
            e.exit_code()
        }
    }
}
