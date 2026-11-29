#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::io::Write;
use sun_model::{
    ContainerDetail, DiagnosticHint, EcosystemReport, HostSnapshot, NetworkContext, OriginKind,
    ProcessDetail, ProcessVitals, SocketProto,
};

#[derive(Debug, Clone, Copy)]
pub struct RenderOptions {
    pub show_timings: bool,
    pub full: bool,
    pub use_color: bool,
}

pub fn render_snapshot_json(snap: &HostSnapshot, mut out: impl Write) -> std::io::Result<()> {
    serde_json::to_writer_pretty(&mut out, snap)?;
    writeln!(out)
}

pub fn render_snapshot_markdown(snap: &HostSnapshot, mut out: impl Write) -> std::io::Result<()> {
    let sys = &snap.system;
    writeln!(
        out,
        "# ☀️ SUN Host Snapshot: `{}`\n",
        sys.hostname.as_deref().unwrap_or("linux-host")
    )?;
    if let Some(os) = &sys.os_pretty {
        writeln!(out, "- **OS**: `{os}` (`{}`)", sys.arch)?;
    }
    if let Some(kr) = &sys.kernel_release {
        writeln!(out, "- **Kernel**: `{kr}`")?;
    }
    if let Some(mem) = &sys.memory {
        writeln!(
            out,
            "- **Memory**: `{}` / `{}` (Swap `{}` / `{}`)",
            format_bytes(mem.used_bytes),
            format_bytes(mem.total_bytes),
            format_bytes(mem.swap_used_bytes),
            format_bytes(mem.swap_total_bytes)
        )?;
    }
    writeln!(
        out,
        "- **Services**: {} listening │ **Containers**: {}\n",
        snap.services.len(),
        snap.containers.len()
    )?;
    if !snap.services.is_empty() {
        writeln!(out, "| Ports | Service / Container | Origin | RSS | FD% |")?;
        writeln!(out, "| :--- | :--- | :--- | :--- | :--- |")?;
        for sv in &snap.services {
            let pstr: Vec<String> = sv
                .ports
                .iter()
                .map(|p| format!("{}:{}", p.local_addr, p.local_port))
                .collect();
            let rss = sv.rss_bytes.map(format_bytes).unwrap_or("-".into());
            let fd = sv
                .fd_percent_tenths
                .map(|t| format!("{:.1}%", t as f64 / 10.0))
                .unwrap_or("-".into());
            let orig = match &sv.origin {
                OriginKind::ContainerScope { runtime, .. } => runtime.clone(),
                OriginKind::SystemdService { unit } => unit.clone(),
                OriginKind::UserSession => "user".into(),
                OriginKind::HostInitOrManual => "host".into(),
            };
            writeln!(
                out,
                "| `{}` | `{}` | `{}` | `{}` | `{}` |",
                pstr.join(", "),
                sv.comm,
                orig,
                rss,
                fd
            )?;
        }
    }
    Ok(())
}

/// 终端严守不刷屏准则：只呈现 10 余行全机健康摘要，引导用户用 `--json` 进网页大盘查看 50+ 服务明细
pub fn render_snapshot_terminal_summary(
    snap: &HostSnapshot,
    opts: RenderOptions,
    mut out: impl Write,
) -> std::io::Result<()> {
    let (bold, cyan, yellow, red, dim, reset) = if opts.use_color {
        ("[1m", "[36m", "[33m", "[31m", "[2m", "[0m")
    } else {
        ("", "", "", "", "", "")
    };

    let sys = &snap.system;
    let host_label = sys.hostname.as_deref().unwrap_or("linux-host");
    writeln!(
        out,
        "{bold}☀️  SUN HOST SNAPSHOT{reset}  │  Host: {cyan}{host_label}{reset}"
    )?;
    writeln!(
        out,
        "{dim}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{reset}"
    )?;

    if let Some(os) = &sys.os_pretty {
        let kr = sys.kernel_release.as_deref().unwrap_or("-");
        writeln!(out, "🖥️  System : {os}  │  Kernel {kr} ({})", sys.arch)?;
    }
    if let Some(mem) = &sys.memory {
        let pct = if mem.total_bytes > 0 {
            (mem.used_bytes as f64 / mem.total_bytes as f64) * 100.0
        } else {
            0.0
        };
        let steal_note = sys
            .cpu_steal_tenths
            .map(|st| format!("  │  CPU Steal: {:.1}%", st as f64 / 10.0))
            .unwrap_or_default();
        let cores_note = sys
            .cpu_cores
            .map(|c| format!(" ({c} vCPU)"))
            .unwrap_or_default();
        writeln!(
            out,
            "📊 Health : RAM {} / {} ({:.1}%){cores_note}{steal_note}",
            format_bytes(mem.used_bytes),
            format_bytes(mem.total_bytes),
            pct
        )?;
    }
    if let Some(load) = &sys.load_avg {
        let up = sys.uptime_secs.map(format_uptime).unwrap_or("-".into());
        writeln!(
            out,
            "⏱  Uptime : {up}  │  Load Avg: {} {} {}",
            load[0], load[1], load[2]
        )?;
    }

    let total_ports: usize = snap.services.iter().map(|s| s.ports.len()).sum();
    writeln!(
        out,
        "🔎 Scope  : {bold}{}{reset} 项监听服务 ({total_ports} 个端口)  │  {bold}{}{reset} 个运行中容器",
        snap.services.len(),
        snap.containers.len()
    )?;

    for hint in &snap.hints {
        match hint {
            DiagnosticHint::PublicDatabaseExposure {
                proto,
                port,
                service_hint,
            } => {
                let ps = match proto {
                    SocketProto::Tcp => "TCP",
                    SocketProto::Udp => "UDP",
                };
                writeln!(
                    out,
                    "{red}🛡️  安全暴露面告警: [{service_hint}] 正在公网 ({ps} 0.0.0.0:{port}) 监听!{reset}"
                )?;
            }
            DiagnosticHint::HighFdPressure {
                pid,
                comm,
                fd_open,
                fd_limit,
                percent,
            } => {
                writeln!(
                    out,
                    "{red}🚨 FD 水位告警: PID {pid} [{comm}] {fd_open}/{fd_limit} ({percent}%){reset}"
                )?;
            }
            DiagnosticHint::HostCpuSteal { steal_tenths } => {
                writeln!(
                    out,
                    "{yellow}⚡ VPS 宿主机提示: CPU Steal 达 {:.1}%，存在硬件资源超售抢占!{reset}",
                    *steal_tenths as f64 / 10.0
                )?;
            }
            _ => {}
        }
    }

    writeln!(
        out,
        "
{cyan}💡 为防终端刷屏，交互式表格筛选与拓扑视图请运行:{reset}"
    )?;
    writeln!(
        out,
        "   {bold}sun snapshot --json{reset}  {dim}(粘贴至 https://vps-craft.com/sun){reset}"
    )?;

    if opts.show_timings {
        let t = &snap.timings;
        writeln!(
            out,
            "
{dim}⏱  Timings: Netlink {:.2}ms │ ProcScan {:.2}ms │ ProcEnrich {:.2}ms │ Providers {:.2}ms │ Topology {:.2}ms │ Total {:.2}ms{reset}",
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

pub fn render_json(report: &EcosystemReport, mut out: impl Write) -> std::io::Result<()> {
    serde_json::to_writer_pretty(&mut out, report)?;
    writeln!(out)
}

pub fn render_markdown(
    report: &EcosystemReport,
    full: bool,
    mut out: impl Write,
) -> std::io::Result<()> {
    writeln!(
        out,
        "# ☀️ SUN X-Ray Diagnostic Report: `{}`\n",
        report.query
    )?;

    if !report.sockets.is_empty() {
        writeln!(out, "## Listening Sockets")?;
        for s in &report.sockets {
            let p = match s.proto {
                SocketProto::Tcp => "TCP",
                SocketProto::Udp => "UDP",
            };
            writeln!(
                out,
                "- `{p} {}:{}` (inode=`{}`, uid=`{}`)",
                s.local_addr, s.local_port, s.inode, s.uid
            )?;
        }
        writeln!(out)?;
    }

    for p in &report.processes {
        let cmd = format_cmdline_with_limit(&p.cmdline, full, 240);
        writeln!(out, "## Process PID {} (`{}`)", p.pid, p.comm)?;
        writeln!(out, "- **Origin**: `{:?}`", p.origin)?;
        writeln!(out, "- **User**: `uid={}` / `euid={}`", p.uid, p.euid)?;
        writeln!(out, "- **Command**: `{}`", cmd)?;
        if let Some(cwd) = &p.cwd {
            writeln!(out, "- **Workdir**: `{}`", cwd)?;
        }
        if let Some(exe) = &p.exe {
            let del = if p.exe_deleted { " *(DELETED)*" } else { "" };
            writeln!(out, "- **Binary**: `{}`{}", exe, del)?;
        }
        if !p.collapsed_worker_pids.is_empty() {
            writeln!(
                out,
                "- **Child Workers**: {} collapsed",
                p.collapsed_worker_pids.len()
            )?;
        }
        if !p.matched_fds.is_empty() {
            for mfd in &p.matched_fds {
                writeln!(out, "- **Matched Handle**: `{mfd}`")?;
            }
        }
        if let Some(init) = &p.init_service {
            writeln!(out, "- **Service**: `{}` (`{}`)", init.unit, init.manager)?;
            if let Some(uf) = &init.unit_file {
                writeln!(out, "- **Unit File**: `{uf}`")?;
            }
            if let Some(rp) = &init.restart_policy {
                writeln!(out, "- **Restart Policy**: `{rp}`")?;
            }
        }
        if !p.lineage.is_empty() {
            let chain: Vec<String> = p
                .lineage
                .iter()
                .map(|n| format!("`{}({})`", n.comm, n.pid))
                .collect();
            writeln!(out, "- **Lineage**: {}", chain.join(" ➔ "))?;
        }
        if let Some(v) = &p.vitals {
            let mem = v.rss_bytes.map(format_bytes).unwrap_or("-".into());
            let up = v.uptime_secs.map(format_uptime).unwrap_or("-".into());
            let fd = match (v.fd_open, v.fd_soft_limit) {
                (Some(o), Some(l)) => format!("{o}/{l}"),
                (Some(o), None) => format!("{o}/unlimited"),
                _ => "-".into(),
            };
            writeln!(
                out,
                "- **Vitals**: MEM `{mem}`, Uptime `{up}`, Threads `{}`, FDs `{fd}`, State `{}`",
                v.threads.map(|t| t.to_string()).unwrap_or("-".into()),
                v.state
            )?;
        }
        if let Some(net) = &p.network
            && !net.outbound_peers.is_empty()
        {
            writeln!(out, "- **Outbound Neighbors**:")?;
            for peer in &net.outbound_peers {
                let target_desc = match &peer.local_peer {
                    Some(lp) => lp
                        .container_name
                        .as_ref()
                        .map(|cn| format!("Docker `{cn}`"))
                        .unwrap_or_else(|| format!("`{}` (PID {})", lp.comm, lp.pid)),
                    None => "remote".into(),
                };
                writeln!(
                    out,
                    "  - `{}:{}` ×{} ({}) ➔ {}",
                    peer.remote_addr,
                    peer.remote_port,
                    peer.active_count,
                    peer.state_summary,
                    target_desc
                )?;
            }
        }
        if !p.env_vars.is_empty() {
            writeln!(out, "- **Environment ({} vars)**:", p.env_vars.len())?;
            for ev in &p.env_vars {
                writeln!(out, "  - `{}` = `{}`", ev.key, ev.value)?;
            }
        }
        if !p.recent_logs.is_empty() {
            writeln!(out, "- **Recent Logs**:\n```text")?;
            for line in &p.recent_logs {
                writeln!(out, "{line}")?;
            }
            writeln!(out, "```")?;
        }
        writeln!(out)?;
    }

    for c in &report.containers {
        writeln!(
            out,
            "## Container `{}` (`{}` · `{}`)",
            c.name, c.runtime, c.id
        )?;
        writeln!(out, "- **Image**: `{}` (`{}`)", c.image, c.status)?;
        if let Some(rss) = c.aggregate_rss_bytes {
            writeln!(out, "- **Total RSS**: `{}`", format_bytes(rss))?;
        }
        if !c.ports.is_empty() {
            let ps: Vec<String> = c
                .ports
                .iter()
                .map(|pm| {
                    format!(
                        "{}:{}->{}/{}",
                        pm.host_ip, pm.host_port, pm.container_port, pm.proto
                    )
                })
                .collect();
            writeln!(out, "- **Ports**: {}", ps.join(", "))?;
        }
        if !c.internal_processes.is_empty() {
            writeln!(out, "- **Internal Processes**:")?;
            for ip in c.internal_processes.iter().take(if full { 32 } else { 6 }) {
                writeln!(
                    out,
                    "  - PID {} `[{}]`: `{}`",
                    ip.host_pid, ip.comm, ip.cmdline
                )?;
            }
        }
        if !c.recent_logs.is_empty() {
            writeln!(out, "- **Recent Logs**:\n```text")?;
            for line in &c.recent_logs {
                writeln!(out, "{line}")?;
            }
            writeln!(out, "```")?;
        }
        writeln!(out)?;
    }

    Ok(())
}

pub fn render_terminal(
    report: &EcosystemReport,
    opts: RenderOptions,
    mut out: impl Write,
) -> std::io::Result<()> {
    let use_color = opts.use_color;
    let (bold, cyan, green, yellow, red, dim, reset) = if use_color {
        (
            "\x1b[1m", "\x1b[36m", "\x1b[32m", "\x1b[33m", "\x1b[31m", "\x1b[2m", "\x1b[0m",
        )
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

    let has_ambiguous = report
        .hints
        .iter()
        .any(|h| matches!(h, DiagnosticHint::AmbiguousMatches { .. }));

    if report.sockets.is_empty()
        && report.processes.is_empty()
        && report.containers.is_empty()
        && !has_ambiguous
    {
        writeln!(
            out,
            "未发现与 {} 匹配的活动端口、进程或容器。",
            report.query
        )?;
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
                format!(
                    "{cyan}[{}]{reset} container_hint={}",
                    runtime.to_uppercase(),
                    hint
                )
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
        let cmd_view = format_cmdline_with_limit(&proc_info.cmdline, opts.full, 200);
        writeln!(out, "   Command: {bold}{}{reset}", cmd_view)?;

        if !proc_info.collapsed_worker_pids.is_empty() {
            let w_span = format_pid_span(&proc_info.collapsed_worker_pids);
            writeln!(
                out,
                "   Workers: (+{} child workers folded  {dim}PIDs: {}{reset})",
                proc_info.collapsed_worker_pids.len(),
                w_span
            )?;
        }

        if !proc_info.matched_fds.is_empty() {
            for (i, mfd) in proc_info.matched_fds.iter().enumerate() {
                let prefix = if i == 0 {
                    "📂 Matched: "
                } else {
                    "           "
                };
                writeln!(out, "{prefix}{cyan}{mfd}{reset}")?;
            }
        }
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

        if let Some(init) = &proc_info.init_service {
            let state_tag = init
                .active_state
                .as_deref()
                .map(|st| format!(" ({st})"))
                .unwrap_or_default();
            writeln!(
                out,
                "🧩 Service: {green}{}{}{reset}  {dim}[{}]{reset}",
                init.unit, state_tag, init.manager
            )?;
            if let Some(desc) = &init.description {
                writeln!(out, "   Desc   : {desc}")?;
            }
            if let Some(uf) = &init.unit_file {
                let restart_note = init
                    .restart_policy
                    .as_deref()
                    .map(|r| format!("  │  Restart: {r}"))
                    .unwrap_or_default();
                writeln!(out, "   Unit   : {uf}{restart_note}")?;
            }
        }

        if let Some(vitals) = &proc_info.vitals {
            render_vitals_line(vitals, use_color, &mut out)?;
        }

        if let Some(net) = &proc_info.network {
            let force_show_listen = report.sockets.is_empty() && !net.listening.is_empty();
            render_network_section(net, force_show_listen, "", use_color, &mut out)?;
        }

        if !proc_info.env_vars.is_empty() {
            let masked_cnt = proc_info.env_vars.iter().filter(|e| e.masked).count();
            writeln!(
                out,
                "🔑 {bold}Environment ({} vars, {} masked):{reset}",
                proc_info.env_vars.len(),
                masked_cnt
            )?;
            for ev in &proc_info.env_vars {
                let val_color = if ev.masked { yellow } else { dim };
                writeln!(out, "   {} = {val_color}{}{reset}", ev.key, ev.value)?;
            }
        }
        if !proc_info.recent_logs.is_empty() {
            writeln!(
                out,
                "📜 {bold}Recent Logs (Last {}):{reset}",
                proc_info.recent_logs.len()
            )?;
            for line in &proc_info.recent_logs {
                writeln!(out, "   {dim}│{reset} {line}")?;
            }
        }

        if let Some(cid) = &proc_info.container_id
            && let Some(c) = report.containers.iter().find(|x| &x.full_id == cid)
            && rendered_containers.insert(c.full_id.clone())
        {
            writeln!(out)?;
            render_container_card(c, None, opts.full, use_color, &mut out)?;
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
            opts.full,
            use_color,
            &mut out,
        )?;
    }

    for hint in &report.hints {
        match hint {
            DiagnosticHint::SameNumberPidExists { pid } => {
                writeln!(
                    out,
                    "\n{cyan}💡 提示: 本机同时存在 PID {pid}，如需查看该进程请运行 `sun pid:{pid}`。{reset}"
                )?;
            }
            DiagnosticHint::AmbiguousMatches { total, candidates } => {
                writeln!(
                    out,
                    "\n{yellow}🔍 共匹配到 {} 个独立目标（为防刷屏已自动收口），请精确锁定其中一个：{reset}",
                    total
                )?;
                for c in candidates {
                    let sum = truncate_chars(&c.summary, 90)
                        .map(|(head, _)| format!("{head}…"))
                        .unwrap_or_else(|| c.summary.clone());
                    writeln!(
                        out,
                        "   • {bold}{:<28}{reset}  {dim}{}{reset}",
                        c.label, sum
                    )?;
                }
                if let Some(first_pid) = candidates.iter().find_map(|c| c.pid) {
                    writeln!(out, "   {dim}示例: `sun pid:{first_pid}`{reset}")?;
                }
            }
            DiagnosticHint::HostCpuSteal { steal_tenths } => {
                writeln!(
                    out,
                    "\n{yellow}⚡ VPS 宿主机提示: 累计 CPU Steal 达 {:.1}%，存在明显的虚拟化硬件资源抢占/超售现象。{reset}",
                    *steal_tenths as f64 / 10.0
                )?;
            }
            DiagnosticHint::PublicDatabaseExposure {
                proto,
                port,
                service_hint,
            } => {
                let p_str = match proto {
                    SocketProto::Tcp => "TCP",
                    SocketProto::Udp => "UDP",
                };
                writeln!(
                    out,
                    "\n{red}🛡️  安全暴露面告警: 敏感服务 [{service_hint}] 正在公网全网卡 ({p_str} 0.0.0.0:{port}) 监听！请确认防火墙规则或改绑 127.0.0.1。{reset}"
                )?;
            }
            DiagnosticHint::LoopbackOnlyBind { proto, port } => {
                let p_str = match proto {
                    SocketProto::Tcp => "TCP",
                    SocketProto::Udp => "UDP",
                };
                writeln!(
                    out,
                    "\n{cyan}💡 网络提示: 该服务仅监听在本地回环 ({p_str} 127.0.0.1:{port})，外部网络无法直接访问，需通过 Nginx/Caddy 反代或改绑 0.0.0.0。{reset}"
                )?;
            }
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
                if report.containers.is_empty() && report.processes.is_empty() && !has_ambiguous {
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

    if opts.show_timings {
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
    force_show_listen: bool,
    indent: &str,
    use_color: bool,
    mut out: impl Write,
) -> std::io::Result<()> {
    let (bold, cyan, green, dim, reset) = if use_color {
        ("\x1b[1m", "\x1b[36m", "\x1b[32m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };

    if force_show_listen || net.listening.len() > 1 || net.inbound_active_count > 0 {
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
        let listen_part = if ports.is_empty() {
            "none".to_string()
        } else {
            ports.join(", ")
        };
        writeln!(
            out,
            "{indent}📡 Sockets: Listen [{}] │ Inbound Active: {} conns",
            listen_part, net.inbound_active_count
        )?;
    }

    if !net.outbound_peers.is_empty() {
        writeln!(
            out,
            "{indent}🔀 {bold}Outbound Neighbors (出站连接拓扑):{reset}"
        )?;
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
                "{indent}   ➔ {} {:<21}  ×{} {:<11}  │  {}",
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
    full: bool,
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
            .map(|p| {
                format!(
                    "{}:{}->{}/{}",
                    p.host_ip, p.host_port, p.container_port, p.proto
                )
            })
            .collect();
        writeln!(out, "   Ports  : {}", port_list.join(", "))?;
    }

    if !c.mounts.is_empty() {
        for (i, m) in c.mounts.iter().enumerate() {
            let mode = if m.rw { "rw" } else { "ro" };
            let prefix = if i == 0 {
                "   Mounts : "
            } else {
                "            "
            };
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
            let cmd_view = format_cmdline_with_limit(cmdline, full, 160);
            if pids.len() == 1 {
                writeln!(
                    out,
                    "      • PID {bold}{}{reset} [{}]: {}",
                    pids[0], comm, cmd_view
                )?;
            } else {
                let pid_span = format_pid_span(&pids);
                writeln!(
                    out,
                    "      • {bold}×{}{reset} [{}]: {}  {dim}(PIDs: {}){reset}",
                    pids.len(),
                    comm,
                    cmd_view,
                    pid_span
                )?;
            }
        }
    } else if !c.entrypoint_cmd.is_empty() {
        writeln!(out, "   Entry  : {}", c.entrypoint_cmd)?;
    }

    if let Some(net) = &c.network {
        render_network_section(net, true, "   ", use_color, &mut out)?;
    }

    if !c.recent_logs.is_empty() {
        writeln!(
            out,
            "   📜 {bold}Recent Logs (Last {}):{reset}",
            c.recent_logs.len()
        )?;
        for line in &c.recent_logs {
            writeln!(out, "      {dim}│{reset} {line}")?;
        }
    }

    if let Some(proxies) = proxy_pids {
        writeln!(
            out,
            "   {dim}Host Proxy: {} (已自动穿透){reset}",
            proxies.join(", ")
        )?;
    } else {
        writeln!(out, "   {dim}Mode: 容器直连 / 端口匹配穿透{reset}")?;
    }

    Ok(())
}

fn format_pid_span(pids: &[u32]) -> String {
    if pids.len() <= 4 {
        pids.iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        format!("{}..{}", pids[0], pids[pids.len() - 1])
    }
}

fn format_cmdline_with_limit(cmdline: &str, full: bool, max_chars: usize) -> String {
    if full {
        return cmdline.to_string();
    }
    match truncate_chars(cmdline, max_chars) {
        Some((head, total)) => format!("{head}… [共 {total} 字符，加 --full 展开]"),
        None => cmdline.to_string(),
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> Option<(&str, usize)> {
    let total = s.chars().count();
    if total <= max_chars {
        return None;
    }
    let byte_end = s
        .char_indices()
        .nth(max_chars)
        .map(|(i, _)| i)
        .unwrap_or(s.len());
    Some((&s[..byte_end], total))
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
