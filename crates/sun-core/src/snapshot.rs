#![forbid(unsafe_code)]

use crate::sysinfo::collect_host_system_info;
use crate::traits::{InitProvider, RuntimeProvider};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sun_model::{DiagnosticHint, HostSnapshot, PhaseTimings};

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::procfs::{
        collect_pid_socket_inodes, collect_process_detail, find_pids_by_inodes_prioritized,
        read_pid_net_sockets, shares_self_netns, sum_pids_rss_bytes,
    };
    use crate::query::group_worker_trees;
    use crate::security::{audit_listening_sockets, check_host_steal_warning};
    use crate::sock_diag::{KernelSocket, TCP_LISTEN, query_active_sockets};
    use crate::topology::{OutboundCandidate, analyze_pid_sockets, finalize_network_context};
    use std::collections::{HashMap, HashSet};
    use std::sync::mpsc;
    use sun_model::{
        ContainerDetail, LocalPeerService, OriginKind, ProcessDetail, SnapshotServiceEntry,
        SocketEndpoint, SocketProto,
    };

    pub fn collect_snapshot(
        runtime_providers: &[Arc<dyn RuntimeProvider>],
        init_providers: &[Arc<dyn InitProvider>],
        budget: Duration,
    ) -> HostSnapshot {
        let total_start = Instant::now();
        let mut hints = Vec::new();
        let system = collect_host_system_info();

        // 1. 并发先拉取所有容器详情（与本地 Netlink / /proc 扫描并行）
        let t_prov_start = Instant::now();
        let rx_opt = if !runtime_providers.is_empty() {
            let (tx, rx) = mpsc::channel();
            for prov in runtime_providers {
                let tx = tx.clone();
                let prov = Arc::clone(prov);
                std::thread::spawn(move || {
                    let res = prov.inspect_all(budget);
                    let _ = tx.send((prov.name().to_string(), res));
                });
            }
            drop(tx);
            Some(rx)
        } else {
            None
        };

        // 2. 一次 Netlink 拿到全机活跃与监听 Socket（排除海量 TIME_WAIT）
        let t_sock = Instant::now();
        let host_active = match query_active_sockets() {
            Ok(s) => s,
            Err(e) => {
                hints.push(DiagnosticHint::SocketSubsystemFallback {
                    reason: e.to_string(),
                });
                Vec::new()
            }
        };
        let sock_diag_us = t_sock.elapsed().as_micros() as u64;

        let listen_sockets: Vec<&KernelSocket> = host_active
            .iter()
            .filter(|s| {
                (s.proto == SocketProto::Tcp && s.state == TCP_LISTEN)
                    || (s.proto == SocketProto::Udp && s.remote_port == 0)
            })
            .collect();

        let listen_inodes: Vec<u32> = listen_sockets.iter().map(|s| s.inode).collect();
        let hint_uids: Vec<u32> = {
            let mut u: Vec<u32> = listen_sockets.iter().map(|s| s.uid).collect();
            u.sort_unstable();
            u.dedup();
            u
        };

        // 3. 单遍两阶段并发反查全机所有监听端口的属主 PID
        let t_scan = Instant::now();
        let mut matched_pids = Vec::new();
        if !listen_inodes.is_empty()
            && let Ok(scan) = find_pids_by_inodes_prioritized(&listen_inodes, &hint_uids)
        {
            matched_pids = scan.matched_pids;
            if scan.permission_denied_count > 0 {
                hints.push(DiagnosticHint::PermissionDeniedProcesses {
                    skipped_count: scan.permission_denied_count,
                });
            }
        }
        let proc_scan_us = t_scan.elapsed().as_micros() as u64;

        // 4. 采集属主进程详情，并用 Master/Worker 树自动折叠同组监听 Worker
        let t_enrich = Instant::now();
        let raw_details: Vec<ProcessDetail> = matched_pids
            .into_iter()
            .filter_map(collect_process_detail)
            .collect();

        let group_input: Vec<(u32, u32, String, String)> = raw_details
            .iter()
            .map(|p| (p.pid, p.ppid, p.comm.clone(), p.cmdline.clone()))
            .collect();
        let grouped = group_worker_trees(&group_input);

        let mut detail_map: HashMap<u32, ProcessDetail> =
            raw_details.into_iter().map(|d| (d.pid, d)).collect();
        let mut processes: Vec<ProcessDetail> = Vec::with_capacity(grouped.len());
        for (leader_pid, workers) in grouped {
            if let Some(mut d) = detail_map.remove(&leader_pid) {
                d.collapsed_worker_pids = workers;
                processes.push(d);
            }
        }
        let enrich_us = t_enrich.elapsed().as_micros() as u64;

        // 5. 回收并发容器详情，并补全宿主机 Systemd/OpenRC 元数据
        let mut containers: Vec<ContainerDetail> = Vec::new();
        if let Some(rx) = rx_opt {
            let deadline = t_prov_start + budget;
            for _ in runtime_providers {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    hints.push(DiagnosticHint::EnrichmentTimeout {
                        budget_ms: budget.as_millis() as u64,
                    });
                    break;
                };
                match rx.recv_timeout(rem) {
                    Ok((_, Ok(found))) => {
                        for c in found {
                            if !containers.iter().any(|x| x.full_id == c.full_id) {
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

        for p in &mut processes {
            for iprov in init_providers {
                if iprov.might_handle(p)
                    && let Ok(Some((init_d, _))) = iprov.inspect(p, false, 0, budget)
                {
                    p.init_service = Some(init_d);
                    break;
                }
            }
        }
        let provider_us = t_prov_start.elapsed().as_micros() as u64;

        // 6. 精确按 Socket 维度构建内存拓扑索引（支持共享多端口的 dockerd / rootless 代理）
        let t_topo = Instant::now();
        let mut proc_inodes_map: HashMap<u32, HashSet<u32>> = HashMap::new();
        let mut inode_to_peer: HashMap<u32, LocalPeerService> = HashMap::new();

        {
            let c_by_pid = build_container_pid_index(&containers);
            let c_by_port = build_container_port_index(&containers);

            for p in &processes {
                let mut inos = collect_pid_socket_inodes(p.pid);
                for &wpid in &p.collapsed_worker_pids {
                    inos.extend(collect_pid_socket_inodes(wpid));
                }

                if is_proxy_comm(&p.comm) {
                    // 代理进程按单个 Socket 精准路由到各自的容器名，绝不串联串台
                    for s in &listen_sockets {
                        if !inos.contains(&s.inode) {
                            continue;
                        }
                        let proto_s = proto_key(s.proto);
                        let matched_c = c_by_port.get(&(proto_s, s.local_port)).copied();
                        inode_to_peer.insert(
                            s.inode,
                            LocalPeerService {
                                pid: p.pid,
                                comm: p.comm.clone(),
                                origin: p.origin.clone(),
                                container_name: matched_c.map(|c| c.name.clone()),
                            },
                        );
                    }
                } else {
                    let matched_c = c_by_pid.get(&p.pid).copied();
                    let peer = LocalPeerService {
                        pid: p.pid,
                        comm: p.comm.clone(),
                        origin: p.origin.clone(),
                        container_name: matched_c.map(|c| c.name.clone()),
                    };
                    for &ino in &inos {
                        inode_to_peer.entry(ino).or_insert_with(|| peer.clone());
                    }
                }

                proc_inodes_map.insert(p.pid, inos);
            }
        }

        // 计算所有容器的聚合物理内存 & 容器内部跨 Netns 网络拓扑
        for c in &mut containers {
            let pids: Vec<u32> = c.internal_processes.iter().map(|ip| ip.host_pid).collect();
            if !pids.is_empty() {
                c.aggregate_rss_bytes = sum_pids_rss_bytes(&pids);
                if let Some(first_pid) = c.init_host_pid.or_else(|| pids.first().copied()) {
                    let mut c_inodes = HashSet::new();
                    for &pid in &pids {
                        c_inodes.extend(collect_pid_socket_inodes(pid));
                    }
                    if !c_inodes.is_empty() {
                        let net_socks = if shares_self_netns(first_pid) {
                            host_active.clone()
                        } else {
                            read_pid_net_sockets(first_pid)
                        };
                        let (listening, inbound, cands) =
                            analyze_pid_sockets(&c_inodes, &net_socks, &host_active);
                        c.network = Some(finalize_network_context(
                            listening,
                            inbound,
                            cands,
                            &inode_to_peer,
                        ));
                    }
                }
            }
        }

        let c_by_pid = build_container_pid_index(&containers);
        let c_by_port = build_container_port_index(&containers);

        let mut services = Vec::new();
        let mut seen_container_entries = HashSet::new();

        for p in &processes {
            let inos = proc_inodes_map.get(&p.pid).cloned().unwrap_or_default();
            let pid_socks = if shares_self_netns(p.pid) {
                host_active.clone()
            } else {
                read_pid_net_sockets(p.pid)
            };
            let (mut listening, inbound, out_cands): (
                Vec<SocketEndpoint>,
                usize,
                Vec<OutboundCandidate>,
            ) = analyze_pid_sockets(&inos, &pid_socks, &host_active);

            if is_proxy_comm(&p.comm) {
                // 剥离已经映射到各独立容器的代理端口（那些端口会在下面直接由各自容器卡片精确展示）
                listening
                    .retain(|ls| !c_by_port.contains_key(&(proto_key(ls.proto), ls.local_port)));
                if listening.is_empty() {
                    continue;
                }
            }

            let linked_container = if is_proxy_comm(&p.comm) {
                None
            } else {
                c_by_pid.get(&p.pid).copied()
            };

            if let Some(c) = linked_container
                && !seen_container_entries.insert(c.full_id.clone())
            {
                // 同一个 --network host 容器内有多个独立监听进程时，合并它们的端口与入站活跃数
                if let Some(existing) =
                    services.iter_mut().find(|sv: &&mut SnapshotServiceEntry| {
                        sv.container_id.as_deref() == Some(c.full_id.as_str())
                    })
                {
                    for ls in listening {
                        if !existing.ports.iter().any(|ep| {
                            ep.proto == ls.proto
                                && ep.local_port == ls.local_port
                                && ep.local_addr == ls.local_addr
                        }) {
                            existing.ports.push(ls);
                        }
                    }
                    existing.inbound_active_count += inbound;
                }
                continue;
            }

            let net_ctx = if let Some(c) = linked_container {
                let mut merged =
                    finalize_network_context(listening, inbound, out_cands, &inode_to_peer);
                if let Some(c_net) = &c.network
                    && !c_net.outbound_peers.is_empty()
                {
                    merged.outbound_peers = c_net.outbound_peers.clone();
                }
                merged
            } else {
                finalize_network_context(listening, inbound, out_cands, &inode_to_peer)
            };

            let rss_bytes = if let Some(c) = linked_container {
                c.aggregate_rss_bytes
            } else if !p.collapsed_worker_pids.is_empty() {
                let mut all_p = vec![p.pid];
                all_p.extend(&p.collapsed_worker_pids);
                sum_pids_rss_bytes(&all_p).or_else(|| p.vitals.as_ref().and_then(|v| v.rss_bytes))
            } else {
                p.vitals.as_ref().and_then(|v| v.rss_bytes)
            };

            let (fd_open, fd_soft_limit, fd_percent_tenths, threads, uptime_secs, state) =
                match &p.vitals {
                    Some(v) => {
                        let pct = match (v.fd_open, v.fd_soft_limit) {
                            (Some(o), Some(l)) if l > 0 => {
                                Some(((o as u64).saturating_mul(1000) / l).min(1000) as u16)
                            }
                            _ => None,
                        };
                        (
                            v.fd_open,
                            v.fd_soft_limit,
                            pct,
                            v.threads,
                            v.uptime_secs,
                            v.state,
                        )
                    }
                    None => (None, None, None, None, None, '?'),
                };

            if state == 'D' {
                hints.push(DiagnosticHint::ProcessStateAnomaly {
                    pid: p.pid,
                    comm: p.comm.clone(),
                    state: 'D',
                    description: "不可中断睡眠（通常因磁盘或 NFS I/O 卡死）".into(),
                });
            }
            if let Some(pct_tenths) = fd_percent_tenths
                && pct_tenths >= 800
                && let (Some(o), Some(l)) = (fd_open, fd_soft_limit)
            {
                hints.push(DiagnosticHint::HighFdPressure {
                    pid: p.pid,
                    comm: p.comm.clone(),
                    fd_open: o,
                    fd_limit: l,
                    percent: (pct_tenths / 10) as u8,
                });
            }

            let entry_id = if let Some(c) = linked_container {
                format!("container:{}", c.id)
            } else {
                format!("pid:{}", p.pid)
            };

            services.push(SnapshotServiceEntry {
                id: entry_id,
                pid: linked_container
                    .and_then(|c| c.init_host_pid)
                    .or(Some(p.pid)),
                comm: linked_container
                    .map(|c| c.name.clone())
                    .unwrap_or_else(|| p.comm.clone()),
                cmdline: linked_container
                    .map(|c| {
                        c.internal_processes
                            .first()
                            .map(|ip| ip.cmdline.clone())
                            .unwrap_or_else(|| c.entrypoint_cmd.clone())
                    })
                    .unwrap_or_else(|| p.cmdline.clone()),
                origin: if let Some(c) = linked_container {
                    OriginKind::ContainerScope {
                        runtime: c.runtime.clone(),
                        hint: c.id.clone(),
                    }
                } else {
                    p.origin.clone()
                },
                unit: p.init_service.as_ref().map(|i| i.unit.clone()),
                container_id: linked_container.map(|c| c.full_id.clone()),
                container_name: linked_container.map(|c| c.name.clone()),
                worker_count: p.collapsed_worker_pids.len(),
                ports: net_ctx.listening,
                inbound_active_count: net_ctx.inbound_active_count,
                outbound_peers: net_ctx.outbound_peers,
                rss_bytes,
                threads,
                uptime_secs,
                fd_open,
                fd_soft_limit,
                fd_percent_tenths,
                exe_deleted: p.exe_deleted,
            });
        }

        // 所有由代理映射端口（或尚未建服务卡）的容器，严格按各自自身的 c.ports 精准生成独立服务项
        for c in &containers {
            if seen_container_entries.contains(&c.full_id) {
                continue;
            }
            let mut ports: Vec<SocketEndpoint> = c
                .ports
                .iter()
                .filter_map(|pm| {
                    let ip = pm.host_ip.parse().ok()?;
                    let proto = if pm.proto.eq_ignore_ascii_case("udp") {
                        SocketProto::Udp
                    } else {
                        SocketProto::Tcp
                    };
                    Some(SocketEndpoint {
                        proto,
                        local_addr: ip,
                        local_port: pm.host_port,
                        state: TCP_LISTEN,
                        uid: 0,
                        inode: 0,
                    })
                })
                .collect();
            if ports.is_empty()
                && let Some(c_net) = &c.network
            {
                ports = c_net.listening.clone();
            }

            services.push(SnapshotServiceEntry {
                id: format!("container:{}", c.id),
                pid: c.init_host_pid,
                comm: c.name.clone(),
                cmdline: c
                    .internal_processes
                    .first()
                    .map(|ip| ip.cmdline.clone())
                    .unwrap_or_else(|| c.entrypoint_cmd.clone()),
                origin: OriginKind::ContainerScope {
                    runtime: c.runtime.clone(),
                    hint: c.id.clone(),
                },
                unit: None,
                container_id: Some(c.full_id.clone()),
                container_name: Some(c.name.clone()),
                worker_count: c.internal_processes.len().saturating_sub(1),
                ports,
                inbound_active_count: c
                    .network
                    .as_ref()
                    .map(|n| n.inbound_active_count)
                    .unwrap_or(0),
                outbound_peers: c
                    .network
                    .as_ref()
                    .map(|n| n.outbound_peers.clone())
                    .unwrap_or_default(),
                rss_bytes: c.aggregate_rss_bytes,
                threads: None,
                uptime_secs: None,
                fd_open: None,
                fd_soft_limit: None,
                fd_percent_tenths: None,
                exe_deleted: false,
            });
        }

        services.sort_by_key(|s| {
            (
                s.ports.first().map(|p| p.local_port).unwrap_or(u16::MAX),
                s.pid.unwrap_or(u32::MAX),
            )
        });

        let all_listen_endpoints: Vec<SocketEndpoint> =
            listen_sockets.iter().map(|s| s.to_endpoint()).collect();
        audit_listening_sockets(&all_listen_endpoints, false, &mut hints);
        check_host_steal_warning(system.cpu_steal_tenths, &mut hints);
        let topology_us = t_topo.elapsed().as_micros() as u64;

        let generated_at_epoch_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        HostSnapshot {
            schema_version: 1,
            report_kind: "host_snapshot".to_string(),
            generated_at_epoch_s,
            system,
            services,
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

    fn proto_key(p: SocketProto) -> &'static str {
        match p {
            SocketProto::Tcp => "tcp",
            SocketProto::Udp => "udp",
        }
    }

    fn build_container_pid_index(containers: &[ContainerDetail]) -> HashMap<u32, &ContainerDetail> {
        let mut map = HashMap::new();
        for c in containers {
            if let Some(pid) = c.init_host_pid {
                map.insert(pid, c);
            }
            for ip in &c.internal_processes {
                map.insert(ip.host_pid, c);
            }
        }
        map
    }

    fn build_container_port_index(
        containers: &[ContainerDetail],
    ) -> HashMap<(&'static str, u16), &ContainerDetail> {
        let mut map = HashMap::new();
        for c in containers {
            for pm in &c.ports {
                let p_key = if pm.proto.eq_ignore_ascii_case("udp") {
                    "udp"
                } else {
                    "tcp"
                };
                map.insert((p_key, pm.host_port), c);
            }
        }
        map
    }

    fn is_proxy_comm(comm: &str) -> bool {
        matches!(
            comm,
            "docker-proxy" | "dockerd" | "rootlessport" | "pasta" | "slirp4netns" | "gvproxy"
        )
    }
}

pub fn collect_host_snapshot(
    runtime_providers: &[Arc<dyn RuntimeProvider>],
    init_providers: &[Arc<dyn InitProvider>],
    budget: Duration,
) -> HostSnapshot {
    #[cfg(target_os = "linux")]
    {
        linux::collect_snapshot(runtime_providers, init_providers, budget)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (runtime_providers, init_providers, budget);
        let t = Instant::now();
        HostSnapshot {
            schema_version: 1,
            report_kind: "host_snapshot".to_string(),
            generated_at_epoch_s: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            system: collect_host_system_info(),
            services: Vec::new(),
            containers: Vec::new(),
            hints: vec![DiagnosticHint::NonLinuxHost],
            timings: PhaseTimings {
                total_us: t.elapsed().as_micros() as u64,
                ..Default::default()
            },
        }
    }
}
