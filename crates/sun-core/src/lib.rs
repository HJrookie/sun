#![forbid(unsafe_code)]

pub mod procfs;
pub mod sanitize;
pub mod sock_diag;
pub mod traits;

use std::time::Instant;
use sun_model::{DiagnosticHint, EcosystemReport, PhaseTimings};

pub fn inspect_port(port: u16) -> EcosystemReport {
    let total_start = Instant::now();
    let mut hints = Vec::new();

    #[cfg(not(target_os = "linux"))]
    {
        hints.push(DiagnosticHint::NonLinuxHost);
        return EcosystemReport {
            schema_version: 1,
            query: format!(":{}", port),
            sockets: Vec::new(),
            processes: Vec::new(),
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
        let processes = matched_pids
            .into_iter()
            .filter_map(procfs::collect_process_detail)
            .collect();
        let enrich_us = t_enrich.elapsed().as_micros() as u64;

        EcosystemReport {
            schema_version: 1,
            query: format!(":{}", port),
            sockets,
            processes,
            hints,
            timings: PhaseTimings {
                sock_diag_us,
                proc_scan_us,
                enrich_us,
                total_us: total_start.elapsed().as_micros() as u64,
            },
        }
    }
}
