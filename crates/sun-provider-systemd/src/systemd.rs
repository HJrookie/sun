#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use sun_core::sanitize::sanitize_terminal;
use sun_model::InitServiceDetail;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ParsedSystemdUnit {
    pub description: Option<String>,
    pub exec_start: Option<String>,
    pub restart: Option<String>,
}

/// 纯 Rust 解析 Systemd .service INI 文件（支持 `\` 折行与 `ExecStart=` 空行重置规则）
pub fn parse_systemd_unit(content: &str, out: &mut ParsedSystemdUnit) {
    let logical_lines = join_continuations(content);
    let mut section = String::new();

    for line in logical_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed[1..trimmed.len() - 1].to_string();
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();

        match (section.as_str(), key) {
            ("Unit", "Description") => {
                out.description = (!val.is_empty()).then(|| sanitize_terminal(val));
            }
            ("Service", "ExecStart") => {
                if val.is_empty() {
                    out.exec_start = None; // Systemd 允许用空 ExecStart= 清空前序配置
                } else {
                    out.exec_start = Some(sanitize_terminal(val));
                }
            }
            ("Service", "Restart") => {
                out.restart = (!val.is_empty()).then(|| sanitize_terminal(val));
            }
            _ => {}
        }
    }
}

fn join_continuations(content: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut acc = String::new();
    for raw in content.lines() {
        let trimmed_end = raw.trim_end_matches('\r');
        if let Some(without_slash) = trimmed_end.strip_suffix('\\') {
            acc.push_str(without_slash);
            acc.push(' ');
        } else if acc.is_empty() {
            lines.push(trimmed_end.to_string());
        } else {
            acc.push_str(trimmed_end.trim_start());
            lines.push(std::mem::take(&mut acc));
        }
    }
    if !acc.is_empty() {
        lines.push(acc);
    }
    lines
}

pub fn inspect_systemd_unit(unit: &str) -> Option<InitServiceDetail> {
    let unit_dirs = [
        "/etc/systemd/system",
        "/run/systemd/system",
        "/usr/local/lib/systemd/system",
        "/lib/systemd/system",
        "/usr/lib/systemd/system",
    ];

    let mut found_path: Option<PathBuf> = None;
    for dir in unit_dirs {
        let p = Path::new(dir).join(unit);
        if p.exists() {
            found_path = Some(p);
            break;
        }
    }

    let mut parsed = ParsedSystemdUnit::default();
    if let Some(ref main_path) = found_path
        && let Ok(text) = std::fs::read_to_string(main_path)
    {
        parse_systemd_unit(&text, &mut parsed);
    }

    // 合并 drop-in 覆盖文件 (<unit>.d/*.conf)
    for dir in unit_dirs {
        let drop_in_dir = Path::new(dir).join(format!("{unit}.d"));
        if let Ok(entries) = std::fs::read_dir(&drop_in_dir) {
            let mut confs: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|de| de.path()))
                .filter(|p| p.extension().is_some_and(|ext| ext == "conf"))
                .collect();
            confs.sort();
            for conf in confs {
                if let Ok(text) = std::fs::read_to_string(&conf) {
                    parse_systemd_unit(&text, &mut parsed);
                }
            }
        }
    }

    // 通过 /run/systemd/units/invocation:<unit> 零子进程判断活跃态
    let invocation_path = Path::new("/run/systemd/units").join(format!("invocation:{unit}"));
    let active_state = if std::fs::symlink_metadata(&invocation_path).is_ok() {
        Some("active".to_string())
    } else {
        None
    };

    Some(InitServiceDetail {
        manager: "systemd".to_string(),
        unit: unit.to_string(),
        description: parsed.description,
        unit_file: found_path.map(|p| p.to_string_lossy().into_owned()),
        exec_start: parsed.exec_start,
        restart_policy: parsed.restart,
        active_state,
    })
}

/// 仅当用户显式传 `-l` 时调用，带硬超时轮询和强杀兜底，绝不挂起终端
pub fn fetch_journal_logs(unit: &str, tail: usize, budget: Duration) -> Vec<String> {
    let Ok(mut child) = Command::new("journalctl")
        .args([
            "-u",
            unit,
            "-n",
            &tail.to_string(),
            "--no-pager",
            "-q",
            "-o",
            "short-iso",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return Vec::new();
    };

    let deadline = Instant::now() + budget;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Vec::new();
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return Vec::new(),
        }
    }

    let Ok(output) = child.wait_with_output() else {
        return Vec::new();
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(sanitize_terminal)
        .filter(|l| !l.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_unit_with_continuations_and_dropin_reset() {
        let base = "\
[Unit]
Description=High performance web server
[Service]
ExecStart=/usr/sbin/nginx \\
  -g 'daemon on;'
Restart=on-failure
";
        let dropin = "\
[Service]
ExecStart=
ExecStart=/usr/sbin/nginx -g 'daemon off;'
Restart=always
";
        let mut parsed = ParsedSystemdUnit::default();
        parse_systemd_unit(base, &mut parsed);
        parse_systemd_unit(dropin, &mut parsed);
        assert_eq!(
            parsed.description.as_deref(),
            Some("High performance web server")
        );
        assert_eq!(
            parsed.exec_start.as_deref(),
            Some("/usr/sbin/nginx -g 'daemon off;'")
        );
        assert_eq!(parsed.restart.as_deref(), Some("always"));
    }
}
