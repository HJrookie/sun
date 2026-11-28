#![forbid(unsafe_code)]

pub mod procfs;
pub mod sanitize;
pub mod sock_diag;
pub mod topology;
pub mod traits;
pub mod vitals;

use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::mpsc;
use std::time::{Duration, Instant};
#[cfg(target_os = "linux")]
use sun_model::ContainerDetail;
use sun_model::{DiagnosticHint, EcosystemReport, PhaseTimings};
#[cfg(target_os = "linux")]
use traits::ProbeInput;
use traits::RuntimeProvider;

pub fn inspect_port(port: u16) -> EcosystemReport {
    inspect_port_with_providers(port, &[], Duration::from_millis(150))
}

pub fn inspect_port_with_providers(
    port: u16,
    providers: &[Arc<dyn RuntimeProvider>],
    provider_budget: Duration,
) -> EcosystemReport {
    let total_start = Instant::now();
    let mut hints = Vec::new();

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (providers, provider_budget);
        hints.push(DiagnosticHint::NonLinuxHost);
        return EcosystemReport {
            schema_version: 1,
            query: format!(":{}", port),
            sockets: Vec::new(),
            processes: Vec::new(),
            containers: Vec::new(),
            hints,
            timings: PhaseTimings {
                total_us: total_start.elapsed().as_micros() as u64,
                ..Default::default()
            },
        };
    }

    #[cfg(target_os = "linux")]
    {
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

        let t_scan = Instant::now();
        let mut matched_pids = Vec::new();
        if !inodes.is_empty() {
            if let Ok(scan) = procfs::find_pids_by_inodes(&inodes) {
                matched_pids = scan.matched_pids;
                if scan.permission_denied_count > 0 {
                    hints.push(DiagnosticHint::PermissionDeniedProcesses {
                        skipped_count: scan.permission_denied_count,
                    });
                }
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
        if !providers.is_empty() {
            if !processes.is_empty() {
                run_process_providers(
                    &mut processes,
                    &mut containers,
                    &sockets,
                    providers,
                    provider_budget,
                    &mut hints,
                );
            }
            if containers.is_empty() && !sockets.is_empty() {
                run_socket_fallback_providers(
                    &sockets,
                    &mut containers,
                    providers,
                    provider_budget,
                    &mut hints,
                );
            }
        }
        let provider_us = t_prov.elapsed().as_micros() as u64;

        // 邻居拓扑与健康预警（在容器穿透之后运行，这样容器内进程也能一起算出内存总和与外部 DB 依赖！）
        let t_topo = Instant::now();
        if !processes.is_empty() || !containers.is_empty() {
            topology::enrich_ecosystem_vitals_and_topology(
                &mut processes,
                &mut containers,
                providers,
                &mut hints,
            );
        }
        let topology_us = t_topo.elapsed().as_micros() as u64;

        EcosystemReport {
            schema_version: 1,
            query: format!(":{}", port),
            sockets,
            processes,
            containers,
            hints,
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
}

#[cfg(target_os = "linux")]
fn run_process_providers(
    processes: &mut [sun_model::ProcessDetail],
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
