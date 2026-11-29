#![forbid(unsafe_code)]

pub mod procfs;
pub mod query;
pub mod sanitize;
pub mod security;
pub mod snapshot;
pub mod sock_diag;
pub mod sysinfo;
pub mod topology;
pub mod traits;
pub mod vitals;

use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::mpsc;
use std::time::{Duration, Instant};
#[cfg(target_os = "linux")]
use sun_model::{ContainerDetail, DisambiguationCandidate, ProcessDetail};
use sun_model::{DiagnosticHint, EcosystemReport, PhaseTimings, TargetQuery};
#[cfg(target_os = "linux")]
use traits::ProbeInput;
use traits::{InitProvider, RuntimeProvider};

#[derive(Debug, Clone, Copy)]
pub struct InspectOptions {
    pub provider_budget: Duration,
    pub include_logs: bool,
    pub log_tail: usize,
    pub include_env: bool,
    pub reveal_secrets: bool,
}

impl Default for InspectOptions {
    fn default() -> Self {
        Self {
            provider_budget: Duration::from_millis(120),
            include_logs: false,
            log_tail: 15,
            include_env: false,
            reveal_secrets: false,
        }
    }
}

pub fn inspect_port(port: u16) -> EcosystemReport {
    inspect_port_with_providers(port, &[], Duration::from_millis(150))
}

pub fn inspect_port_with_providers(
    port: u16,
    providers: &[Arc<dyn RuntimeProvider>],
    provider_budget: Duration,
) -> EcosystemReport {
    inspect_target_full(
        TargetQuery::Port(port),
        providers,
        &[],
        InspectOptions {
            provider_budget,
            ..Default::default()
        },
    )
}

pub fn inspect_target_with_providers(
    query: TargetQuery,
    providers: &[Arc<dyn RuntimeProvider>],
    provider_budget: Duration,
) -> EcosystemReport {
    inspect_target_full(
        query,
        providers,
        &[],
        InspectOptions {
            provider_budget,
            ..Default::default()
        },
    )
}

pub fn inspect_target_full(
    query: TargetQuery,
    runtime_providers: &[Arc<dyn RuntimeProvider>],
    init_providers: &[Arc<dyn InitProvider>],
    opts: InspectOptions,
) -> EcosystemReport {
    let total_start = Instant::now();

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (runtime_providers, init_providers, opts);
        let query_label = format_query_label(&query);
        EcosystemReport {
            schema_version: 1,
            query: query_label,
            sockets: Vec::new(),
            processes: Vec::new(),
            containers: Vec::new(),
            hints: vec![DiagnosticHint::NonLinuxHost],
            host_steal_tenths: None,
            timings: PhaseTimings {
                total_us: total_start.elapsed().as_micros() as u64,
                ..Default::default()
            },
        }
    }

    #[cfg(target_os = "linux")]
    {
        match query {
            TargetQuery::Port(port) => run_port_pipeline(
                port,
                false,
                runtime_providers,
                init_providers,
                opts,
                total_start,
            ),
            TargetQuery::AutoNumeric(num) => {
                if num <= u16::MAX as u32 {
                    let report = run_port_pipeline(
                        num as u16,
                        true,
                        runtime_providers,
                        init_providers,
                        opts,
                        total_start,
                    );
                    if report.sockets.is_empty()
                        && report.processes.is_empty()
                        && report.containers.is_empty()
                        && query::pid_exists(num)
                    {
                        return run_pid_pipeline(
                            num,
                            runtime_providers,
                            init_providers,
                            opts,
                            total_start,
                        );
                    }
                    report
                } else {
                    run_pid_pipeline(num, runtime_providers, init_providers, opts, total_start)
                }
            }
            TargetQuery::Pid(pid) => {
                run_pid_pipeline(pid, runtime_providers, init_providers, opts, total_start)
            }
            TargetQuery::Path(ref raw_path) => run_path_pipeline(
                raw_path,
                runtime_providers,
                init_providers,
                opts,
                total_start,
            ),
            TargetQuery::Name(ref keyword) => run_name_pipeline(
                keyword,
                runtime_providers,
                init_providers,
                opts,
                total_start,
            ),
            TargetQuery::Snapshot => EcosystemReport {
                schema_version: 1,
                query: "snapshot".to_string(),
                sockets: Vec::new(),
                processes: Vec::new(),
                containers: Vec::new(),
                hints: Vec::new(),
                host_steal_tenths: vitals::read_host_cpu_steal_tenths(),
                timings: PhaseTimings {
                    total_us: total_start.elapsed().as_micros() as u64,
                    ..Default::default()
                },
            },
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn format_query_label(q: &TargetQuery) -> String {
    match q {
        TargetQuery::AutoNumeric(n) => n.to_string(),
        TargetQuery::Port(p) => format!(":{p}"),
        TargetQuery::Pid(p) => format!("PID {p}"),
        TargetQuery::Path(path) => path.clone(),
        TargetQuery::Name(name) => name.clone(),
        TargetQuery::Snapshot => "snapshot".to_string(),
    }
}

#[cfg(target_os = "linux")]
fn run_port_pipeline(
    port: u16,
    check_same_pid_hint: bool,
    runtime_providers: &[Arc<dyn RuntimeProvider>],
    init_providers: &[Arc<dyn InitProvider>],
    opts: InspectOptions,
    total_start: Instant,
) -> EcosystemReport {
    let mut hints = Vec::new();
    let t_sock = Instant::now();
    let sockets = match sock_diag::query_sockets_by_port(port) {
        Ok(s) => s,
        Err(e) => {
            hints.push(DiagnosticHint::SocketSubsystemFallback {
                reason: e.to_string(),
            });
            Vec::new()
        }
    };
    let sock_diag_us = t_sock.elapsed().as_micros() as u64;

    let inodes: Vec<u32> = sockets.iter().map(|s| s.inode).collect();
    let hint_uids: Vec<u32> = sockets.iter().map(|s| s.uid).collect();

    let t_scan = Instant::now();
    let mut matched_pids = Vec::new();
    if !inodes.is_empty()
        && let Ok(scan) = procfs::find_pids_by_inodes_prioritized(&inodes, &hint_uids)
    {
        matched_pids = scan.matched_pids;
        if scan.permission_denied_count > 0 {
            hints.push(DiagnosticHint::PermissionDeniedProcesses {
                skipped_count: scan.permission_denied_count,
            });
        }
    }
    let proc_scan_us = t_scan.elapsed().as_micros() as u64;

    let t_enrich = Instant::now();
    let mut processes: Vec<_> = matched_pids
        .into_iter()
        .filter_map(procfs::collect_process_detail)
        .collect();
    let enrich_us = t_enrich.elapsed().as_micros() as u64;

    let t_prov = Instant::now();
    let mut containers: Vec<ContainerDetail> = Vec::new();
    if !runtime_providers.is_empty() {
        if !processes.is_empty() {
            run_process_providers(
                &mut processes,
                &mut containers,
                &sockets,
                runtime_providers,
                opts.provider_budget,
                &mut hints,
            );
        }
        if containers.is_empty() && !sockets.is_empty() {
            run_socket_fallback_providers(
                &sockets,
                &mut containers,
                runtime_providers,
                opts.provider_budget,
                &mut hints,
            );
        }
    }
    run_init_logs_and_env(
        &mut processes,
        &mut containers,
        runtime_providers,
        init_providers,
        opts,
        &mut hints,
    );
    let provider_us = t_prov.elapsed().as_micros() as u64;

    let t_topo = Instant::now();
    if !processes.is_empty() || !containers.is_empty() {
        topology::enrich_ecosystem_vitals_and_topology(
            &mut processes,
            &mut containers,
            runtime_providers,
            &mut hints,
        );
    }
    security::audit_listening_sockets(&sockets, true, &mut hints);
    let host_steal_tenths = vitals::read_host_cpu_steal_tenths();
    security::check_host_steal_warning(host_steal_tenths, &mut hints);
    let topology_us = t_topo.elapsed().as_micros() as u64;

    if check_same_pid_hint
        && (!sockets.is_empty() || !containers.is_empty())
        && !processes.iter().any(|p| p.pid == port as u32)
        && query::pid_exists(port as u32)
    {
        hints.push(DiagnosticHint::SameNumberPidExists { pid: port as u32 });
    }

    EcosystemReport {
        schema_version: 1,
        query: format!(":{port}"),
        sockets,
        processes,
        containers,
        hints,
        host_steal_tenths,
        timings: PhaseTimings {
            sock_diag_us,
            proc_scan_us,
            enrich_us,
            topology_us,
            provider_us,
            total_us: total_start.elapsed().as_micros() as u64,
        },
    }
}

#[cfg(target_os = "linux")]
fn run_pid_pipeline(
    pid: u32,
    runtime_providers: &[Arc<dyn RuntimeProvider>],
    init_providers: &[Arc<dyn InitProvider>],
    opts: InspectOptions,
    total_start: Instant,
) -> EcosystemReport {
    let mut hints = Vec::new();
    let t_enrich = Instant::now();
    let mut processes: Vec<ProcessDetail> =
        procfs::collect_process_detail(pid).into_iter().collect();
    let enrich_us = t_enrich.elapsed().as_micros() as u64;

    let t_prov = Instant::now();
    let mut containers = Vec::new();
    if !runtime_providers.is_empty() && !processes.is_empty() {
        run_process_providers(
            &mut processes,
            &mut containers,
            &[],
            runtime_providers,
            opts.provider_budget,
            &mut hints,
        );
    }
    run_init_logs_and_env(
        &mut processes,
        &mut containers,
        runtime_providers,
        init_providers,
        opts,
        &mut hints,
    );
    let provider_us = t_prov.elapsed().as_micros() as u64;

    let t_topo = Instant::now();
    if !processes.is_empty() || !containers.is_empty() {
        topology::enrich_ecosystem_vitals_and_topology(
            &mut processes,
            &mut containers,
            runtime_providers,
            &mut hints,
        );
    }
    audit_process_listening(&processes, &mut hints);
    let host_steal_tenths = vitals::read_host_cpu_steal_tenths();
    security::check_host_steal_warning(host_steal_tenths, &mut hints);
    let topology_us = t_topo.elapsed().as_micros() as u64;

    EcosystemReport {
        schema_version: 1,
        query: format!("PID {pid}"),
        sockets: Vec::new(),
        processes,
        containers,
        hints,
        host_steal_tenths,
        timings: PhaseTimings {
            sock_diag_us: 0,
            proc_scan_us: 0,
            enrich_us,
            topology_us,
            provider_us,
            total_us: total_start.elapsed().as_micros() as u64,
        },
    }
}

#[cfg(target_os = "linux")]
fn run_path_pipeline(
    raw_path: &str,
    runtime_providers: &[Arc<dyn RuntimeProvider>],
    init_providers: &[Arc<dyn InitProvider>],
    opts: InspectOptions,
    total_start: Instant,
) -> EcosystemReport {
    let mut hints = Vec::new();
    let canonical = std::fs::canonicalize(raw_path)
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let canonical_ref = canonical.as_deref().filter(|c| *c != raw_path);

    let t_sock = Instant::now();
    let unix_inodes = sock_diag::find_unix_socket_inodes_by_path(raw_path, canonical_ref);
    let sock_diag_us = t_sock.elapsed().as_micros() as u64;

    let t_scan = Instant::now();
    let mut matched_items = Vec::new();
    if let Ok(scan) = query::find_pids_by_path(raw_path, canonical_ref, &unix_inodes) {
        matched_items = scan.matched;
        if scan.permission_denied_count > 0 {
            hints.push(DiagnosticHint::PermissionDeniedProcesses {
                skipped_count: scan.permission_denied_count,
            });
        }
    }
    let proc_scan_us = t_scan.elapsed().as_micros() as u64;

    if matched_items.len() > 6 {
        let t_enrich = Instant::now();
        let top_pids: Vec<u32> = matched_items.iter().take(10).map(|(p, _)| *p).collect();
        let candidates = build_pid_candidates(&top_pids);
        hints.push(DiagnosticHint::AmbiguousMatches {
            total: matched_items.len(),
            candidates,
        });
        return EcosystemReport {
            schema_version: 1,
            query: raw_path.to_string(),
            sockets: Vec::new(),
            processes: Vec::new(),
            containers: Vec::new(),
            hints,
            host_steal_tenths: None,
            timings: PhaseTimings {
                sock_diag_us,
                proc_scan_us,
                enrich_us: t_enrich.elapsed().as_micros() as u64,
                topology_us: 0,
                provider_us: 0,
                total_us: total_start.elapsed().as_micros() as u64,
            },
        };
    }

    let t_enrich = Instant::now();
    let mut processes: Vec<_> = matched_items
        .into_iter()
        .filter_map(|(pid, fds)| {
            let mut d = procfs::collect_process_detail(pid)?;
            d.matched_fds = fds;
            Some(d)
        })
        .collect();
    let enrich_us = t_enrich.elapsed().as_micros() as u64;

    let t_prov = Instant::now();
    let mut containers = Vec::new();
    if !runtime_providers.is_empty() && !processes.is_empty() {
        run_process_providers(
            &mut processes,
            &mut containers,
            &[],
            runtime_providers,
            opts.provider_budget,
            &mut hints,
        );
    }
    run_init_logs_and_env(
        &mut processes,
        &mut containers,
        runtime_providers,
        init_providers,
        opts,
        &mut hints,
    );
    let provider_us = t_prov.elapsed().as_micros() as u64;

    let t_topo = Instant::now();
    if !processes.is_empty() || !containers.is_empty() {
        topology::enrich_ecosystem_vitals_and_topology(
            &mut processes,
            &mut containers,
            runtime_providers,
            &mut hints,
        );
    }
    audit_process_listening(&processes, &mut hints);
    let host_steal_tenths = vitals::read_host_cpu_steal_tenths();
    security::check_host_steal_warning(host_steal_tenths, &mut hints);
    let topology_us = t_topo.elapsed().as_micros() as u64;

    EcosystemReport {
        schema_version: 1,
        query: raw_path.to_string(),
        sockets: Vec::new(),
        processes,
        containers,
        hints,
        host_steal_tenths,
        timings: PhaseTimings {
            sock_diag_us,
            proc_scan_us,
            enrich_us,
            topology_us,
            provider_us,
            total_us: total_start.elapsed().as_micros() as u64,
        },
    }
}

#[cfg(target_os = "linux")]
fn run_name_pipeline(
    keyword: &str,
    runtime_providers: &[Arc<dyn RuntimeProvider>],
    init_providers: &[Arc<dyn InitProvider>],
    opts: InspectOptions,
    total_start: Instant,
) -> EcosystemReport {
    let mut hints = Vec::new();
    let t_scan = Instant::now();
    let mut containers = Vec::new();
    let t_prov_start = Instant::now();
    let prov_rx = if !runtime_providers.is_empty() {
        let (tx, rx) = mpsc::channel();
        for prov in runtime_providers {
            let tx = tx.clone();
            let prov = Arc::clone(prov);
            let kw = keyword.to_string();
            let budget = opts.provider_budget;
            std::thread::spawn(move || {
                let res = prov.inspect_by_name(&kw, budget);
                let _ = tx.send((prov.name().to_string(), res));
            });
        }
        drop(tx);
        Some(rx)
    } else {
        None
    };

    let mut raw_matches = Vec::new();
    if let Ok(scan) = query::find_pids_by_name(keyword) {
        raw_matches = scan.matches;
        if scan.permission_denied_count > 0 {
            hints.push(DiagnosticHint::PermissionDeniedProcesses {
                skipped_count: scan.permission_denied_count,
            });
        }
    }
    let proc_scan_us = t_scan.elapsed().as_micros() as u64;

    if let Some(rx) = prov_rx {
        let deadline = t_prov_start + opts.provider_budget;
        for _ in runtime_providers {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                hints.push(DiagnosticHint::EnrichmentTimeout {
                    budget_ms: opts.provider_budget.as_millis() as u64,
                });
                break;
            };
            match rx.recv_timeout(rem) {
                Ok((_, Ok(found))) => {
                    for c in found {
                        if !containers
                            .iter()
                            .any(|x: &ContainerDetail| x.full_id == c.full_id)
                        {
                            containers.push(c);
                        }
                    }
                }
                Ok((pname, Err(e))) => {
                    hints.push(DiagnosticHint::ProviderWarning {
                        provider: pname,
                        message: e.to_string(),
                    });
                }
                Err(_) => break,
            }
        }
    }

    let container_pid_set: std::collections::HashSet<u32> = containers
        .iter()
        .flat_map(|c| c.internal_processes.iter().map(|ip| ip.host_pid))
        .chain(containers.iter().filter_map(|c| c.init_host_pid))
        .collect();
    raw_matches.retain(|m| !container_pid_set.contains(&m.pid));

    let entries: Vec<(u32, u32, String, String)> = raw_matches
        .into_iter()
        .map(|m| (m.pid, m.ppid, m.comm, m.cmdline))
        .collect();
    let grouped = query::group_worker_trees(&entries);

    let total_targets = grouped.len() + containers.len();
    if total_targets > 4 {
        let t_enrich = Instant::now();
        let mut candidates = Vec::new();
        for c in containers.iter().take(5) {
            candidates.push(DisambiguationCandidate {
                pid: c.init_host_pid,
                container_name: Some(c.name.clone()),
                label: format!("[{}] {}", c.runtime.to_uppercase(), c.name),
                summary: format!("{} ({})", c.image, c.status),
            });
        }
        for (pid, workers) in grouped
            .iter()
            .take(10usize.saturating_sub(candidates.len()))
        {
            if let Some(p) = procfs::collect_process_detail(*pid) {
                let extra = if workers.is_empty() {
                    String::new()
                } else {
                    format!(" (+{} workers)", workers.len())
                };
                candidates.push(DisambiguationCandidate {
                    pid: Some(p.pid),
                    container_name: None,
                    label: format!("PID {} [{}]{}", p.pid, p.comm, extra),
                    summary: p.cmdline,
                });
            }
        }
        hints.push(DiagnosticHint::AmbiguousMatches {
            total: total_targets,
            candidates,
        });
        return EcosystemReport {
            schema_version: 1,
            query: keyword.to_string(),
            sockets: Vec::new(),
            processes: Vec::new(),
            containers: Vec::new(),
            hints,
            host_steal_tenths: None,
            timings: PhaseTimings {
                sock_diag_us: 0,
                proc_scan_us,
                enrich_us: t_enrich.elapsed().as_micros() as u64,
                topology_us: 0,
                provider_us: t_prov_start.elapsed().as_micros() as u64,
                total_us: total_start.elapsed().as_micros() as u64,
            },
        };
    }

    let t_enrich = Instant::now();
    let mut processes = Vec::new();
    for (pid, worker_pids) in grouped {
        if let Some(mut detail) = procfs::collect_process_detail(pid) {
            detail.collapsed_worker_pids = worker_pids;
            processes.push(detail);
        }
    }
    let enrich_us = t_enrich.elapsed().as_micros() as u64;

    if !runtime_providers.is_empty() && !processes.is_empty() {
        run_process_providers(
            &mut processes,
            &mut containers,
            &[],
            runtime_providers,
            opts.provider_budget,
            &mut hints,
        );
    }
    run_init_logs_and_env(
        &mut processes,
        &mut containers,
        runtime_providers,
        init_providers,
        opts,
        &mut hints,
    );
    let provider_us = t_prov_start.elapsed().as_micros() as u64;

    let t_topo = Instant::now();
    if !processes.is_empty() || !containers.is_empty() {
        topology::enrich_ecosystem_vitals_and_topology(
            &mut processes,
            &mut containers,
            runtime_providers,
            &mut hints,
        );
    }
    audit_process_listening(&processes, &mut hints);
    let host_steal_tenths = vitals::read_host_cpu_steal_tenths();
    security::check_host_steal_warning(host_steal_tenths, &mut hints);
    let topology_us = t_topo.elapsed().as_micros() as u64;

    EcosystemReport {
        schema_version: 1,
        query: keyword.to_string(),
        sockets: Vec::new(),
        processes,
        containers,
        hints,
        host_steal_tenths,
        timings: PhaseTimings {
            sock_diag_us: 0,
            proc_scan_us,
            enrich_us,
            topology_us,
            provider_us,
            total_us: total_start.elapsed().as_micros() as u64,
        },
    }
}

#[cfg(target_os = "linux")]
fn audit_process_listening(processes: &[ProcessDetail], hints: &mut Vec<DiagnosticHint>) {
    let all_listening: Vec<sun_model::SocketEndpoint> = processes
        .iter()
        .filter_map(|p| p.network.as_ref())
        .flat_map(|n| n.listening.iter().cloned())
        .collect();
    if !all_listening.is_empty() {
        security::audit_listening_sockets(&all_listening, false, hints);
    }
}

#[cfg(target_os = "linux")]
fn run_init_logs_and_env(
    processes: &mut [ProcessDetail],
    containers: &mut [ContainerDetail],
    runtime_providers: &[Arc<dyn RuntimeProvider>],
    init_providers: &[Arc<dyn InitProvider>],
    opts: InspectOptions,
    hints: &mut Vec<DiagnosticHint>,
) {
    let budget = if opts.include_logs {
        opts.provider_budget.max(Duration::from_millis(250))
    } else {
        opts.provider_budget
    };

    if opts.include_env {
        for p in processes.iter_mut() {
            p.env_vars = procfs::collect_process_env(p.pid, opts.reveal_secrets);
        }
    }

    if !init_providers.is_empty() {
        for proc_detail in processes.iter_mut() {
            if proc_detail.container_id.is_some() {
                continue;
            }
            for iprov in init_providers {
                if !iprov.might_handle(proc_detail) {
                    continue;
                }
                match iprov.inspect(proc_detail, opts.include_logs, opts.log_tail, budget) {
                    Ok(Some((init_detail, logs))) => {
                        proc_detail.init_service = Some(init_detail);
                        if !logs.is_empty() {
                            proc_detail.recent_logs = logs;
                        }
                        break;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        hints.push(DiagnosticHint::ProviderWarning {
                            provider: iprov.name().to_string(),
                            message: e.to_string(),
                        });
                    }
                }
            }
        }
    }

    if opts.include_logs && !containers.is_empty() && !runtime_providers.is_empty() {
        for c in containers.iter_mut() {
            for rprov in runtime_providers {
                match rprov.fetch_logs(&c.full_id, opts.log_tail, budget) {
                    Ok(lines) if !lines.is_empty() => {
                        c.recent_logs = lines;
                        break;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        hints.push(DiagnosticHint::ProviderWarning {
                            provider: rprov.name().to_string(),
                            message: format!("logs: {e}"),
                        });
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn build_pid_candidates(pids: &[u32]) -> Vec<DisambiguationCandidate> {
    pids.iter()
        .filter_map(|&pid| {
            let p = procfs::collect_process_detail(pid)?;
            Some(DisambiguationCandidate {
                pid: Some(p.pid),
                container_name: None,
                label: format!("PID {} [{}]", p.pid, p.comm),
                summary: p.cmdline,
            })
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn run_process_providers(
    processes: &mut [ProcessDetail],
    containers: &mut Vec<ContainerDetail>,
    sockets: &[sun_model::SocketEndpoint],
    providers: &[Arc<dyn RuntimeProvider>],
    budget: Duration,
    hints: &mut Vec<DiagnosticHint>,
) {
    let (tx, rx) = mpsc::channel();
    let deadline = Instant::now() + budget;
    let mut pending = 0usize;

    for (idx, proc_detail) in processes.iter().enumerate() {
        let input = Arc::new(ProbeInput {
            process: proc_detail.clone(),
            sockets: sockets.to_vec(),
        });

        for provider in providers {
            if !provider.might_handle(&input) {
                continue;
            }
            pending += 1;
            let tx = tx.clone();
            let provider = Arc::clone(provider);
            let input = Arc::clone(&input);

            std::thread::spawn(move || {
                let pname = provider.name().to_string();
                let res = provider.inspect_process(&input, budget);
                let _ = tx.send((idx, pname, res));
            });
        }
    }
    drop(tx);

    let mut seen_warnings = std::collections::HashSet::new();

    while pending > 0 {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            hints.push(DiagnosticHint::EnrichmentTimeout {
                budget_ms: budget.as_millis() as u64,
            });
            break;
        };

        match rx.recv_timeout(remaining) {
            Ok((idx, _pname, Ok(Some(container)))) => {
                processes[idx].container_id = Some(container.full_id.clone());
                if !containers.iter().any(|c| c.full_id == container.full_id) {
                    containers.push(container);
                }
            }
            Ok((_, pname, Err(e))) => {
                let key = format!("{pname}:{e}");
                if seen_warnings.insert(key) {
                    hints.push(DiagnosticHint::ProviderWarning {
                        provider: pname,
                        message: e.to_string(),
                    });
                }
            }
            Ok((_, _, Ok(None))) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {
                hints.push(DiagnosticHint::EnrichmentTimeout {
                    budget_ms: budget.as_millis() as u64,
                });
                break;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        pending -= 1;
    }
}

#[cfg(target_os = "linux")]
fn run_socket_fallback_providers(
    sockets: &[sun_model::SocketEndpoint],
    containers: &mut Vec<ContainerDetail>,
    providers: &[Arc<dyn RuntimeProvider>],
    budget: Duration,
    hints: &mut Vec<DiagnosticHint>,
) {
    let (tx, rx) = mpsc::channel();
    let deadline = Instant::now() + budget;
    let mut pending = 0usize;

    for provider in providers {
        pending += 1;
        let tx = tx.clone();
        let provider = Arc::clone(provider);
        let socks = sockets.to_vec();

        std::thread::spawn(move || {
            let pname = provider.name().to_string();
            let res = provider.inspect_by_sockets(&socks, budget);
            let _ = tx.send((pname, res));
        });
    }
    drop(tx);

    let mut seen_warnings = std::collections::HashSet::new();

    while pending > 0 {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            hints.push(DiagnosticHint::EnrichmentTimeout {
                budget_ms: budget.as_millis() as u64,
            });
            break;
        };

        match rx.recv_timeout(remaining) {
            Ok((_, Ok(found))) => {
                for c in found {
                    if !containers.iter().any(|x| x.full_id == c.full_id) {
                        containers.push(c);
                    }
                }
            }
            Ok((pname, Err(e))) => {
                let key = format!("{pname}:{e}");
                if seen_warnings.insert(key) {
                    hints.push(DiagnosticHint::ProviderWarning {
                        provider: pname,
                        message: e.to_string(),
                    });
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                hints.push(DiagnosticHint::EnrichmentTimeout {
                    budget_ms: budget.as_millis() as u64,
                });
                break;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        pending -= 1;
    }
}

pub use snapshot::collect_host_snapshot;
