#![forbid(unsafe_code)]

use crate::sock_diag::{KernelSocket, TCP_LISTEN, normalize_ip, tcp_state_name};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use sun_model::{LocalPeerService, NetworkContext, PeerEndpoint, SocketEndpoint, SocketProto};

#[derive(Debug, Clone)]
pub struct OutboundCandidate {
    pub proto: SocketProto,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub active_count: usize,
    pub state_summary: String,
    pub matched_listen_inodes: Vec<u32>,
}

/// 纯函数（Mac/Linux 全平台可测）：从 PID 持有的 Socket 集合中分离：
/// 1) 自身全部监听端口  2) 入站活跃连接数  3) 聚合后的出站依赖（含潜在本地监听 Inode 索引）
pub fn analyze_pid_sockets(
    pid_inodes: &HashSet<u32>,
    pid_net_sockets: &[KernelSocket],
    host_active_sockets: &[KernelSocket],
) -> (Vec<SocketEndpoint>, usize, Vec<OutboundCandidate>) {
    let mut listening: Vec<SocketEndpoint> = Vec::new();
    let mut listen_ports: HashSet<(SocketProto, u16)> = HashSet::new();
    let mut owned_sockets: Vec<&KernelSocket> = Vec::new();

    for sock in pid_net_sockets {
        if !pid_inodes.contains(&sock.inode) {
            continue;
        }
        owned_sockets.push(sock);
        let is_listening = (sock.proto == SocketProto::Tcp && sock.state == TCP_LISTEN)
            || (sock.proto == SocketProto::Udp && sock.remote_port == 0);
        if is_listening {
            listening.push(sock.to_endpoint());
            listen_ports.insert((sock.proto, sock.local_port));
        }
    }

    listening.sort_by_key(|s| (s.local_port, s.local_addr.to_string()));

    let mut inbound_active_count = 0usize;
    let mut outbound_groups: BTreeMap<(u8, IpAddr, u16), (usize, HashSet<&'static str>)> =
        BTreeMap::new();

    for sock in owned_sockets {
        let is_listening = (sock.proto == SocketProto::Tcp && sock.state == TCP_LISTEN)
            || (sock.proto == SocketProto::Udp && sock.remote_port == 0);
        if is_listening || sock.remote_port == 0 {
            continue;
        }

        // 若该连接占用的本地端口正好是自己正在 LISTEN 的端口，则为入站客户端连接
        if listen_ports.contains(&(sock.proto, sock.local_port)) {
            inbound_active_count += 1;
            continue;
        }

        let norm_remote = normalize_ip(sock.remote_addr);
        if norm_remote.is_unspecified() {
            continue;
        }
        let proto_key = match sock.proto {
            SocketProto::Tcp => 0,
            SocketProto::Udp => 1,
        };
        let entry = outbound_groups
            .entry((proto_key, norm_remote, sock.remote_port))
            .or_insert_with(|| (0, HashSet::new()));
        entry.0 += 1;
        entry.1.insert(tcp_state_name(sock.state));
    }

    // 在全机活跃表中筛选监听中的 Socket，用于比对本地出站对端
    let host_listeners: Vec<&KernelSocket> = host_active_sockets
        .iter()
        .filter(|s| {
            (s.proto == SocketProto::Tcp && s.state == TCP_LISTEN)
                || (s.proto == SocketProto::Udp && s.remote_port == 0)
        })
        .collect();

    let mut candidates = Vec::new();
    for ((proto_key, r_ip, r_port), (count, states)) in outbound_groups {
        let proto = if proto_key == 0 {
            SocketProto::Tcp
        } else {
            SocketProto::Udp
        };
        let mut state_list: Vec<&str> = states.into_iter().collect();
        state_list.sort_unstable();

        // 若远程 IP 属于本机（loopback 或匹配宿主机某块网卡/通配监听器），收集该监听端口的 Inode
        let mut matched_listen_inodes = Vec::new();
        for ls in &host_listeners {
            if ls.proto != proto || ls.local_port != r_port {
                continue;
            }
            let norm_listen = normalize_ip(ls.local_addr);
            if norm_listen == r_ip || (norm_listen.is_unspecified() && is_local_target_ip(r_ip)) {
                matched_listen_inodes.push(ls.inode);
            }
        }

        candidates.push(OutboundCandidate {
            proto,
            remote_addr: r_ip,
            remote_port: r_port,
            active_count: count,
            state_summary: state_list.join("/"),
            matched_listen_inodes,
        });
    }

    (listening, inbound_active_count, candidates)
}

fn is_local_target_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

pub fn finalize_network_context(
    listening: Vec<SocketEndpoint>,
    inbound_active_count: usize,
    candidates: Vec<OutboundCandidate>,
    inode_to_peer: &HashMap<u32, LocalPeerService>,
) -> NetworkContext {
    let outbound_peers = candidates
        .into_iter()
        .map(|c| {
            let local_peer = c
                .matched_listen_inodes
                .iter()
                .find_map(|ino| inode_to_peer.get(ino).cloned());
            PeerEndpoint {
                proto: c.proto,
                remote_addr: c.remote_addr,
                remote_port: c.remote_port,
                active_count: c.active_count,
                state_summary: c.state_summary,
                local_peer,
            }
        })
        .collect();

    NetworkContext {
        listening,
        inbound_active_count,
        outbound_peers,
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::procfs::{
        collect_pid_socket_inodes, collect_process_detail, find_pids_by_inodes,
        read_pid_net_sockets, shares_self_netns, sum_pids_rss_bytes,
    };
    use crate::sock_diag::query_active_sockets;
    use crate::traits::RuntimeProvider;
    use std::sync::Arc;
    use std::time::Duration;
    use sun_model::{ContainerDetail, DiagnosticHint, OriginKind, ProcessDetail};

    pub fn enrich_ecosystem_vitals_and_topology(
        processes: &mut [ProcessDetail],
        containers: &mut [ContainerDetail],
        providers: &[Arc<dyn RuntimeProvider>],
        hints: &mut Vec<DiagnosticHint>,
    ) {
        // 1. 进程级健康告警（FD 高水位 & 异常状态）
        for p in processes.iter() {
            if let Some(v) = &p.vitals {
                if v.state == 'D' {
                    hints.push(DiagnosticHint::ProcessStateAnomaly {
                        pid: p.pid,
                        comm: p.comm.clone(),
                        state: 'D',
                        description: "不可中断睡眠（通常因磁盘或 NFS I/O 卡死）".into(),
                    });
                } else if v.state == 'Z' {
                    hints.push(DiagnosticHint::ProcessStateAnomaly {
                        pid: p.pid,
                        comm: p.comm.clone(),
                        state: 'Z',
                        description: "僵尸进程（父进程未回收退出状态）".into(),
                    });
                }
                if let (Some(open), Some(soft)) = (v.fd_open, v.fd_soft_limit)
                    && soft > 0
                {
                    let pct = ((open as u64).saturating_mul(100) / soft).min(100) as u8;
                    if pct >= 80 {
                        hints.push(DiagnosticHint::HighFdPressure {
                            pid: p.pid,
                            comm: p.comm.clone(),
                            fd_open: open,
                            fd_limit: soft,
                            percent: pct,
                        });
                    }
                }
            }
        }

        // 2. 一次性获取活跃 Socket（LISTEN + ESTABLISHED + SYN_SENT + CLOSE_WAIT）
        let Ok(host_active) = query_active_sockets() else {
            return;
        };

        // 收集所有需要分析邻居拓扑的 PID（跳过宿主机纯 proxy，优先穿透容器内部进程）
        struct TargetNetAnalysis {
            idx: usize,
            is_proc: bool,
            listening: Vec<SocketEndpoint>,
            inbound: usize,
            out_cands: Vec<OutboundCandidate>,
        }
        let mut target_pid_analyses: Vec<TargetNetAnalysis> = Vec::new();
        let mut all_peer_listen_inodes: HashSet<u32> = HashSet::new();

        for (idx, p) in processes.iter().enumerate() {
            if is_proxy_comm(&p.comm) && p.container_id.is_some() {
                continue;
            }
            let pid_inodes = collect_pid_socket_inodes(p.pid);
            let pid_socks = if shares_self_netns(p.pid) {
                host_active.clone()
            } else {
                read_pid_net_sockets(p.pid)
            };
            let (listening, inbound, out_cands) =
                analyze_pid_sockets(&pid_inodes, &pid_socks, &host_active);
            for c in &out_cands {
                all_peer_listen_inodes.extend(&c.matched_listen_inodes);
            }
            target_pid_analyses.push(TargetNetAnalysis {
                idx,
                is_proc: true,
                listening,
                inbound,
                out_cands,
            });
        }

        for (c_idx, c) in containers.iter_mut().enumerate() {
            let pids: Vec<u32> = c.internal_processes.iter().map(|ip| ip.host_pid).collect();
            if !pids.is_empty() {
                c.aggregate_rss_bytes = sum_pids_rss_bytes(&pids);
            }
            if let Some(first_pid) = c.init_host_pid.or_else(|| pids.first().copied()) {
                let mut combined_inodes = HashSet::new();
                for &pid in &pids {
                    combined_inodes.extend(collect_pid_socket_inodes(pid));
                }
                if combined_inodes.is_empty() {
                    continue;
                }
                let net_socks = if shares_self_netns(first_pid) {
                    host_active.clone()
                } else {
                    read_pid_net_sockets(first_pid)
                };
                let (listening, inbound, out_cands) =
                    analyze_pid_sockets(&combined_inodes, &net_socks, &host_active);
                for cand in &out_cands {
                    all_peer_listen_inodes.extend(&cand.matched_listen_inodes);
                }
                target_pid_analyses.push(TargetNetAnalysis {
                    idx: c_idx,
                    is_proc: false,
                    listening,
                    inbound,
                    out_cands,
                });
            }
        }

        // 3. 批量一次扫描，把所有出站命中本机的监听 Inode 映射回具体服务（如 mysqld / redis-server）
        let mut inode_to_peer: HashMap<u32, LocalPeerService> = HashMap::new();
        if !all_peer_listen_inodes.is_empty() {
            let inode_vec: Vec<u32> = all_peer_listen_inodes.iter().copied().collect();
            if let Ok(scan) = find_pids_by_inodes(&inode_vec) {
                for peer_pid in scan.matched_pids {
                    let Some(peer_detail) = collect_process_detail(peer_pid) else {
                        continue;
                    };
                    let peer_inodes = collect_pid_socket_inodes(peer_pid);

                    // 若对端本地服务本身也是容器代理或容器，尝试顺手解析它的容器名
                    let mut container_name = None;
                    if is_proxy_comm(&peer_detail.comm)
                        || matches!(peer_detail.origin, OriginKind::ContainerScope { .. })
                    {
                        let peer_socks: Vec<SocketEndpoint> = host_active
                            .iter()
                            .filter(|s| s.state == TCP_LISTEN && peer_inodes.contains(&s.inode))
                            .map(|s| s.to_endpoint())
                            .collect();
                        let input = crate::traits::ProbeInput {
                            process: peer_detail.clone(),
                            sockets: peer_socks,
                        };
                        for prov in providers {
                            if prov.might_handle(&input)
                                && let Ok(Some(cd)) =
                                    prov.inspect_process(&input, Duration::from_millis(40))
                            {
                                container_name = Some(cd.name);
                                break;
                            }
                        }
                    }

                    let service = LocalPeerService {
                        pid: peer_detail.pid,
                        comm: peer_detail.comm,
                        origin: peer_detail.origin,
                        container_name,
                    };

                    for ino in peer_inodes {
                        if all_peer_listen_inodes.contains(&ino) {
                            inode_to_peer.insert(ino, service.clone());
                        }
                    }
                }
            }
        }

        // 4. 组装写回 ProcessDetail 和 ContainerDetail
        for item in target_pid_analyses {
            let net_ctx = finalize_network_context(
                item.listening,
                item.inbound,
                item.out_cands,
                &inode_to_peer,
            );
            if item.is_proc {
                processes[item.idx].network = Some(net_ctx);
            } else {
                containers[item.idx].network = Some(net_ctx);
            }
        }
    }

    fn is_proxy_comm(comm: &str) -> bool {
        matches!(
            comm,
            "docker-proxy" | "dockerd" | "rootlessport" | "pasta" | "slirp4netns" | "gvproxy"
        )
    }
}

#[cfg(target_os = "linux")]
pub use linux::enrich_ecosystem_vitals_and_topology;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sock_diag::TCP_ESTABLISHED;

    #[test]
    fn separates_inbound_and_groups_outbound_with_local_peer_match() {
        let pid_inodes: HashSet<u32> = [10, 11, 12, 13].into_iter().collect();
        let pid_socks = vec![
            // 自己监听 8080
            KernelSocket {
                proto: SocketProto::Tcp,
                state: TCP_LISTEN,
                local_addr: "0.0.0.0".parse().unwrap(),
                local_port: 8080,
                remote_addr: "0.0.0.0".parse().unwrap(),
                remote_port: 0,
                uid: 0,
                inode: 10,
            },
            // 入站客户端连接 (local_port == 8080)
            KernelSocket {
                proto: SocketProto::Tcp,
                state: TCP_ESTABLISHED,
                local_addr: "127.0.0.1".parse().unwrap(),
                local_port: 8080,
                remote_addr: "127.0.0.1".parse().unwrap(),
                remote_port: 55100,
                uid: 0,
                inode: 11,
            },
            // 出站连本机 6379 Redis 连接池 x2
            KernelSocket {
                proto: SocketProto::Tcp,
                state: TCP_ESTABLISHED,
                local_addr: "127.0.0.1".parse().unwrap(),
                local_port: 41001,
                remote_addr: "127.0.0.1".parse().unwrap(),
                remote_port: 6379,
                uid: 0,
                inode: 12,
            },
            KernelSocket {
                proto: SocketProto::Tcp,
                state: TCP_ESTABLISHED,
                local_addr: "127.0.0.1".parse().unwrap(),
                local_port: 41002,
                remote_addr: "::ffff:127.0.0.1".parse().unwrap(),
                remote_port: 6379,
                uid: 0,
                inode: 13,
            },
        ];

        let host_active = vec![
            pid_socks[0].clone(),
            KernelSocket {
                proto: SocketProto::Tcp,
                state: TCP_LISTEN,
                local_addr: "127.0.0.1".parse().unwrap(),
                local_port: 6379,
                remote_addr: "0.0.0.0".parse().unwrap(),
                remote_port: 0,
                uid: 0,
                inode: 999,
            },
        ];

        let (listening, inbound, out) = analyze_pid_sockets(&pid_inodes, &pid_socks, &host_active);
        assert_eq!(listening.len(), 1);
        assert_eq!(inbound, 1);
        assert_eq!(out.len(), 1); // 两条 6379（含 ::ffff 映射）精准合并成一组！
        assert_eq!(out[0].active_count, 2);
        assert_eq!(out[0].matched_listen_inodes, vec![999]);
    }
}
