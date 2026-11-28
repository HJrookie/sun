#![forbid(unsafe_code)]

use std::io::Write;
use sun_model::{DiagnosticHint, EcosystemReport, OriginKind, SocketProto};

pub fn render_json(report: &EcosystemReport, mut out: impl Write) -> std::io::Result<()> {
    serde_json::to_writer_pretty(&mut out, report)?;
    writeln!(out)
}

pub fn render_terminal(
    report: &EcosystemReport,
    show_timings: bool,
    use_color: bool,
    mut out: impl Write,
) -> std::io::Result<()> {
    let (bold, cyan, green, yellow, red, dim, reset) = if use_color {
        ("\x1b[1m", "\x1b[36m", "\x1b[32m", "\x1b[33m", "\x1b[31m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "", "", "", "")
    };

    writeln!(
        out,
        "{bold}☀️  SUN X-RAY{reset}  │  Target: {cyan}{}{reset}",
        report.query
    )?;
    writeln!(out, "{dim}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{reset}")?;

    if report.sockets.is_empty() && report.processes.is_empty() {
        writeln!(out, "未发现监听在 {} 上的活动 Socket 或进程。", report.query)?;
    }

    for sock in &report.sockets {
        let proto = match sock.proto {
            SocketProto::Tcp => "TCP",
            SocketProto::Udp => "UDP",
        };
        writeln!(
            out,
            "🌐 Socket: {bold}{} {}:{}{reset}  {dim}(inode={}, uid={}){reset}",
            proto, sock.local_addr, sock.local_port, sock.inode, sock.uid
        )?;
    }

    for proc_info in &report.processes {
        writeln!(out)?;
        let badge = match &proc_info.origin {
            OriginKind::ContainerScope { runtime, hint } => {
                format!("{cyan}[{}]{reset} container_hint={}", runtime.to_uppercase(), hint)
            }
            OriginKind::SystemdService { unit } => {
                format!("{green}[SYSTEMD]{reset} unit={}", unit)
            }
            OriginKind::UserSession => format!("{yellow}[USER SESSION]{reset}"),
            OriginKind::HostInitOrManual => format!("{yellow}[HOST / MANUAL]{reset}"),
        };
        writeln!(out, "{}", badge)?;
        writeln!(
            out,
            "⚙️  PID: {bold}{}{reset} (PPID {})  │  UID/EUID: {}/{}  │  Comm: {}",
            proc_info.pid, proc_info.ppid, proc_info.uid, proc_info.euid, proc_info.comm
        )?;
        writeln!(out, "   Command: {bold}{}{reset}", proc_info.cmdline)?;
        if let Some(cwd) = &proc_info.cwd {
            writeln!(out, "   Workdir: {}", cwd)?;
        }
        if let Some(exe) = &proc_info.exe {
            if proc_info.exe_deleted {
                writeln!(out, "   Binary : {red}{} ⚠️  (二进制已更新但进程未重启!){reset}", exe)?;
            } else {
                writeln!(out, "   Binary : {}", exe)?;
            }
        }

        if !proc_info.lineage.is_empty() {
            let chain: Vec<String> = proc_info
                .lineage
                .iter()
                .map(|n| format!("{}({})", n.comm, n.pid))
                .collect();
            writeln!(out, "🔗 Lineage: {}", chain.join(" ➔ "))?;
        }
    }

    for hint in &report.hints {
        match hint {
            DiagnosticHint::PermissionDeniedProcesses { skipped_count } => {
                writeln!(
                    out,
                    "\n{yellow}🔒 提示: 有 {} 个其他用户的进程因权限不足被跳过，请尝试 `sudo sun {}` 获取完整视图。{reset}",
                    skipped_count, report.query
                )?;
            }
            DiagnosticHint::SocketSubsystemFallback { reason } => {
                writeln!(out, "\n{red}⚠️  Netlink 查询异常: {}{reset}", reason)?;
            }
            DiagnosticHint::NonLinuxHost => {
                writeln!(out, "\n{yellow}ℹ️  当前运行在非 Linux 宿主机，内核探测功能仅在 Linux 下生效。{reset}")?;
            }
        }
    }

    if show_timings {
        let t = &report.timings;
        writeln!(
            out,
            "\n{dim}⏱  Timings: Netlink {:.2}ms │ ProcScan {:.2}ms │ Enrich {:.2}ms │ Total {:.2}ms{reset}",
            t.sock_diag_us as f64 / 1000.0,
            t.proc_scan_us as f64 / 1000.0,
            t.enrich_us as f64 / 1000.0,
            t.total_us as f64 / 1000.0,
        )?;
    }

    writeln!(out, "{dim}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{reset}")
}
