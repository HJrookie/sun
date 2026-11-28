#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::io::Write;
use sun_model::{
    ContainerDetail, DiagnosticHint, EcosystemReport, OriginKind, ProcessDetail, SocketProto,
};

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
    writeln!(
        out,
        "{dim}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{reset}"
    )?;

    if report.sockets.is_empty() && report.processes.is_empty() && report.containers.is_empty() {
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

    let mut rendered_containers: HashSet<String> = HashSet::new();

    for proc_info in &report.processes {
        if is_host_proxy_process(proc_info) && proc_info.container_id.is_some() {
            continue;
        }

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
                writeln!(
                    out,
                    "   Binary : {red}{} ⚠️  (二进制已更新但进程未重启!){reset}",
                    exe
                )?;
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

        if let Some(cid) = &proc_info.container_id {
            if let Some(c) = report.containers.iter().find(|x| &x.full_id == cid) {
                if rendered_containers.insert(c.full_id.clone()) {
                    writeln!(out)?;
                    render_container_card(c, None, use_color, &mut out)?;
                }
            }
        }
    }

    for container in &report.containers {
        if !rendered_containers.insert(container.full_id.clone()) {
            continue;
        }
        let proxy_pids: Vec<String> = report
            .processes
            .iter()
            .filter(|p| {
                is_host_proxy_process(p)
                    && p.container_id.as_deref() == Some(container.full_id.as_str())
            })
            .map(|p| format!("{}({})", p.comm, p.pid))
            .collect();

        writeln!(out)?;
        render_container_card(
            container,
            if proxy_pids.is_empty() {
                None
            } else {
                Some(&proxy_pids)
            },
            use_color,
            &mut out,
        )?;
    }

    for hint in &report.hints {
        match hint {
            DiagnosticHint::PermissionDeniedProcesses { skipped_count } => {
                if report.containers.is_empty() {
                    writeln!(
                        out,
                        "\n{yellow}🔒 提示: 有 {} 个进程因缺少权限（如 CAP_SYS_PTRACE 或非 root）被跳过，可尝试 `sudo sun {}` 获取完整视图。{reset}",
                        skipped_count, report.query
                    )?;
                }
            }
            DiagnosticHint::ProviderWarning { provider, message } => {
                writeln!(
                    out,
                    "\n{yellow}⚠️  插件 [{}] 提示: {}{reset}",
                    provider, message
                )?;
            }
            DiagnosticHint::EnrichmentTimeout { budget_ms } => {
                writeln!(
                    out,
                    "\n{yellow}⏱  部分容器守护进程探测超出 {}ms 预算，已优先输出内核视图。{reset}",
                    budget_ms
                )?;
            }
            DiagnosticHint::SocketSubsystemFallback { reason } => {
                writeln!(out, "\n{red}⚠️  Netlink 查询异常: {}{reset}", reason)?;
            }
            DiagnosticHint::NonLinuxHost => {
                writeln!(
                    out,
                    "\n{yellow}ℹ️  当前运行在非 Linux 宿主机，内核探测功能仅在 Linux 下生效。{reset}"
                )?;
            }
        }
    }

    if show_timings {
        let t = &report.timings;
        writeln!(
            out,
            "\n{dim}⏱  Timings: Netlink {:.2}ms │ ProcScan {:.2}ms │ ProcEnrich {:.2}ms │ Providers {:.2}ms │ Total {:.2}ms{reset}",
            t.sock_diag_us as f64 / 1000.0,
            t.proc_scan_us as f64 / 1000.0,
            t.enrich_us as f64 / 1000.0,
            t.provider_us as f64 / 1000.0,
            t.total_us as f64 / 1000.0,
        )?;
    }

    writeln!(
        out,
        "{dim}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{reset}"
    )
}

fn is_host_proxy_process(p: &ProcessDetail) -> bool {
    matches!(
        p.comm.as_str(),
        "docker-proxy" | "dockerd" | "rootlessport" | "pasta" | "slirp4netns" | "gvproxy"
    )
}

fn render_container_card(
    c: &ContainerDetail,
    proxy_pids: Option<&[String]>,
    use_color: bool,
    mut out: impl Write,
) -> std::io::Result<()> {
    let (bold, cyan, green, dim, reset) = if use_color {
        ("\x1b[1m", "\x1b[36m", "\x1b[32m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };

    let compose_tag = match &c.compose {
        Some(cmp) => format!(
            "  {dim}(Compose: {} / {}){reset}",
            cmp.project.as_deref().unwrap_or("-"),
            cmp.service.as_deref().unwrap_or("-")
        ),
        None => String::new(),
    };
    let health_tag = match &c.health {
        Some(h) => format!(" ({h})"),
        None => String::new(),
    };

    writeln!(
        out,
        "{cyan}[{}]{reset} {bold}{}{reset}  {dim}[{}]{reset}{}",
        c.runtime.to_uppercase(),
        c.name,
        c.id,
        compose_tag
    )?;
    writeln!(
        out,
        "   Image  : {bold}{}{reset}  │  State: {green}{}{}{reset}",
        c.image, c.status, health_tag
    )?;

    if !c.ports.is_empty() {
        let port_list: Vec<String> = c
            .ports
            .iter()
            .map(|p| format!("{}:{}->{}/{}", p.host_ip, p.host_port, p.container_port, p.proto))
            .collect();
        writeln!(out, "   Ports  : {}", port_list.join(", "))?;
    }

    if !c.mounts.is_empty() {
        for (i, m) in c.mounts.iter().enumerate() {
            let mode = if m.rw { "rw" } else { "ro" };
            let prefix = if i == 0 { "   Mounts : " } else { "            " };
            writeln!(
                out,
                "{}{} ➔ {} ({}, {})",
                prefix, m.source, m.destination, m.mount_type, mode
            )?;
        }
    }

    if !c.internal_processes.is_empty() {
        writeln!(out, "   {bold}🐳 容器内部真实进程:{reset}")?;
        // 按 (comm, cmdline) 折叠多 Worker 进程（如 12 个相同 nginx worker 合并为一行）
        let mut groups: Vec<(&str, &str, Vec<u32>)> = Vec::new();
        for ip in &c.internal_processes {
            if let Some(g) = groups
                .iter_mut()
                .find(|(c_name, cmd, _)| *c_name == ip.comm && *cmd == ip.cmdline)
            {
                g.2.push(ip.host_pid);
            } else {
                groups.push((&ip.comm, &ip.cmdline, vec![ip.host_pid]));
            }
        }
        for (comm, cmdline, pids) in groups {
            if pids.len() == 1 {
                writeln!(out, "      • PID {bold}{}{reset} [{}]: {}", pids[0], comm, cmdline)?;
            } else {
                let pid_span = if pids.len() <= 4 {
                    pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
                } else {
                    format!("{}..{}", pids[0], pids[pids.len() - 1])
                };
                writeln!(
                    out,
                    "      • {bold}×{}{reset} [{}]: {}  {dim}(PIDs: {}){reset}",
                    pids.len(),
                    comm,
                    cmdline,
                    pid_span
                )?;
            }
        }
    } else if !c.entrypoint_cmd.is_empty() {
        writeln!(out, "   Entry  : {}", c.entrypoint_cmd)?;
    }

    if let Some(proxies) = proxy_pids {
        writeln!(out, "   {dim}Host Proxy: {} (已自动穿透){reset}", proxies.join(", "))?;
    } else {
        writeln!(out, "   {dim}Mode: 端口直查穿透 (Port-Matched){reset}")?;
    }

    Ok(())
}
