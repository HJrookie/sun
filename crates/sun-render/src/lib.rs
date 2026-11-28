#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::io::Write;
use sun_model::{
    ContainerDetail, DiagnosticHint, EcosystemReport, NetworkContext, OriginKind, ProcessDetail,
    ProcessVitals, SocketProto,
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

        if let Some(vitals) = &proc_info.vitals {
            render_vitals_line(vitals, use_color, &mut out)?;
        }

        if let Some(net) = &proc_info.network {
            render_network_section(net, use_color, &mut out)?;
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
            DiagnosticHint::HighFdPressure {
                pid,
                comm,
                fd_open,
                fd_limit,
                percent,
            } => {
                writeln!(
                    out,
                    "\n{red}🚨 FD 水位告警: PID {} [{}] 已打开 {}/{} 文件句柄 ({}%)，接近 Too many open files 上限!{reset}",
                    pid, comm, fd_open, fd_limit, percent
                )?;
            }
            DiagnosticHint::ProcessStateAnomaly {
                pid,
                comm,
                state,
                description,
            } => {
                writeln!(
                    out,
                    "\n{red}🚨 进程状态异常: PID {} [{}] 状态为 '{}' — {}{reset}",
                    pid, comm, state, description
                )?;
            }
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
            "\n{dim}⏱  Timings: Netlink {:.2}ms │ ProcScan {:.2}ms │ ProcEnrich {:.2}ms │ Providers {:.2}ms │ Topology {:.2}ms │ Total {:.2}ms{reset}",
            t.sock_diag_us as f64 / 1000.0,
            t.proc_scan_us as f64 / 1000.0,
            t.enrich_us as f64 / 1000.0,
            t.provider_us as f64 / 1000.0,
            t.topology_us as f64 / 1000.0,
            t.total_us as f64 / 1000.0,
        )?;
    }

    writeln!(
        out,
        "{dim}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{reset}"
    )
}

fn render_vitals_line(
    v: &ProcessVitals,
    use_color: bool,
    mut out: impl Write,
) -> std::io::Result<()> {
    let (yellow, red, dim, reset) = if use_color {
        ("\x1b[33m", "\x1b[31m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };

    let mem = v
        .rss_bytes
        .map(format_bytes)
        .unwrap_or_else(|| "-".to_string());
    let uptime = v
        .uptime_secs
        .map(format_uptime)
        .unwrap_or_else(|| "-".to_string());
    let threads = v
        .threads
        .map(|t| t.to_string())
        .unwrap_or_else(|| "-".to_string());

    let fd_str = match (v.fd_open, v.fd_soft_limit) {
        (Some(open), Some(limit)) if limit > 0 => {
            let pct = (open as f64 / limit as f64) * 100.0;
            let label = format!("{}/{} ({:.1}%)", open, limit, pct);
            if pct >= 90.0 {
                format!("{red}{} 🚨{reset}", label)
            } else if pct >= 80.0 {
                format!("{yellow}{} ⚠️{reset}", label)
            } else {
                label
            }
        }
        (Some(open), None) => format!("{}/unlimited", open),
        _ => "-".to_string(),
    };

    let swap_note = v
        .swap_bytes
        .filter(|&s| s > 0)
        .map(|s| format!("  {yellow}│ Swap {}{reset}", format_bytes(s)))
        .unwrap_or_default();

    writeln!(
        out,
        "📊 Vitals : MEM {} │ Uptime {} │ Threads {} │ FDs {}{swap_note}  {dim}(state={}){reset}",
        mem, uptime, threads, fd_str, v.state
    )
}

fn render_network_section(
    net: &NetworkContext,
    use_color: bool,
    mut out: impl Write,
) -> std::io::Result<()> {
    let (bold, cyan, green, dim, reset) = if use_color {
        ("\x1b[1m", "\x1b[36m", "\x1b[32m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };

    if net.listening.len() > 1 || net.inbound_active_count > 0 {
        let mut ports: Vec<String> = net
            .listening
            .iter()
            .map(|s| {
                let p = match s.proto {
                    SocketProto::Tcp => "tcp",
                    SocketProto::Udp => "udp",
                };
                format!("{}/{}", s.local_port, p)
            })
            .collect();
        ports.dedup();
        writeln!(
            out,
            "📡 Sockets: Listen [{}] │ Inbound Active: {} conns",
            ports.join(", "),
            net.inbound_active_count
        )?;
    }

    if !net.outbound_peers.is_empty() {
        writeln!(out, "🔀 {bold}Outbound Neighbors (出站连接拓扑):{reset}")?;
        for peer in &net.outbound_peers {
            let proto = match peer.proto {
                SocketProto::Tcp => "TCP",
                SocketProto::Udp => "UDP",
            };
            let peer_desc = match &peer.local_peer {
                Some(lp) => {
                    let origin_badge = match &lp.origin {
                        OriginKind::SystemdService { unit } => {
                            format!("{green}[SYSTEMD: {}]{reset}", unit)
                        }
                        OriginKind::ContainerScope { runtime, hint } => {
                            format!("{cyan}[{}: {}]{reset}", runtime.to_uppercase(), hint)
                        }
                        _ => format!("{dim}[LOCAL]{reset}"),
                    };
                    if let Some(cname) = &lp.container_name {
                        format!(
                            "{cyan}[DOCKER: {}]{reset} (via {} PID {})",
                            cname, lp.comm, lp.pid
                        )
                    } else {
                        format!("{bold}{}{reset} (PID {}) {}", lp.comm, lp.pid, origin_badge)
                    }
                }
                None => format!("{dim}[remote]{reset}"),
            };

            writeln!(
                out,
                "   ➔ {} {:<21}  ×{} {:<11}  │  {}",
                proto,
                format!("{}:{}", peer.remote_addr, peer.remote_port),
                peer.active_count,
                peer.state_summary,
                peer_desc
            )?;
        }
    }

    Ok(())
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
    let rss_tag = match c.aggregate_rss_bytes {
        Some(bytes) => format!("  │  MEM: {bold}{}{reset}", format_bytes(bytes)),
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
        "   Image  : {bold}{}{reset}  │  State: {green}{}{}{reset}{}",
        c.image, c.status, health_tag, rss_tag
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

    if let Some(net) = &c.network {
        render_network_section(net, use_color, &mut out)?;
    }

    if let Some(proxies) = proxy_pids {
        writeln!(out, "   {dim}Host Proxy: {} (已自动穿透){reset}", proxies.join(", "))?;
    } else {
        writeln!(out, "   {dim}Mode: 端口直查穿透 (Port-Matched){reset}")?;
    }

    Ok(())
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

fn format_uptime(secs: u64) -> String {
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    let rem_s = secs % 60;
    if days > 0 {
        format!("{}d {}h", days, hours)
    } else if hours > 0 {
        format!("{}h {}m", hours, mins)
    } else if mins > 0 {
        format!("{}m {}s", mins, rem_s)
    } else {
        format!("{}s", rem_s)
    }
}
