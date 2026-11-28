#![forbid(unsafe_code)]

use serde::Deserialize;
use std::collections::HashMap;
use sun_core::sanitize::sanitize_terminal;
use sun_model::{
    ComposeMeta, ContainerDetail, ContainerProcessSummary, PortMapping, SocketEndpoint,
    SocketProto, VolumeMount,
};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ProxyArgs {
    pub proto: Option<String>,
    pub host_port: Option<u16>,
    pub container_ip: Option<String>,
    pub container_port: Option<u16>,
}

pub fn parse_docker_proxy_cmdline(cmdline: &str) -> ProxyArgs {
    let mut args = ProxyArgs::default();
    let tokens: Vec<&str> = cmdline.split_whitespace().collect();
    let mut i = 0;
    while i + 1 < tokens.len() {
        match tokens[i] {
            "-proto" => {
                args.proto = Some(tokens[i + 1].to_ascii_lowercase());
                i += 2;
            }
            "-host-port" => {
                args.host_port = tokens[i + 1].parse().ok();
                i += 2;
            }
            "-container-ip" => {
                args.container_ip = Some(tokens[i + 1].to_string());
                i += 2;
            }
            "-container-port" => {
                args.container_port = tokens[i + 1].parse().ok();
                i += 2;
            }
            _ => i += 1,
        }
    }
    args
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContainerSummary {
    pub id: String,
    #[serde(default)]
    pub names: Option<Vec<String>>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub labels: Option<HashMap<String, String>>,
    #[serde(default)]
    pub ports: Option<Vec<ApiPort>>,
    #[serde(default)]
    pub network_settings: Option<SummaryNetworkSettings>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ApiPort {
    #[serde(default)]
    pub private_port: u16,
    #[serde(default)]
    pub public_port: Option<u16>,
    #[serde(default, rename = "Type")]
    pub proto: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct SummaryNetworkSettings {
    #[serde(default)]
    pub networks: Option<HashMap<String, EndpointNet>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct EndpointNet {
    #[serde(default, rename = "IPAddress")]
    pub ip_address: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContainerInspect {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub state: Option<InspectState>,
    #[serde(default)]
    pub config: Option<InspectConfig>,
    #[serde(default)]
    pub mounts: Option<Vec<InspectMount>>,
    #[serde(default)]
    pub network_settings: Option<InspectNetworkSettings>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct InspectState {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub health: Option<InspectHealth>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct InspectHealth {
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct InspectConfig {
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub entrypoint: Option<Vec<String>>,
    #[serde(default)]
    pub cmd: Option<Vec<String>>,
    #[serde(default)]
    pub labels: Option<HashMap<String, String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct InspectMount {
    #[serde(default, rename = "Type")]
    pub mount_type: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub destination: Option<String>,
    #[serde(default, rename = "RW")]
    pub rw: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct InspectNetworkSettings {
    #[serde(default)]
    pub ports: Option<HashMap<String, Option<Vec<InspectPortBinding>>>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct InspectPortBinding {
    #[serde(default)]
    pub host_ip: Option<String>,
    #[serde(default)]
    pub host_port: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContainerTop {
    #[serde(default)]
    pub titles: Vec<String>,
    #[serde(default)]
    pub processes: Vec<Vec<String>>,
}

/// 解析 Docker /containers/{id}/top 响应，兼容 GNU ps (`CMD`) 与 BusyBox ps (`COMMAND`)
pub fn parse_container_top(top: ContainerTop) -> Vec<ContainerProcessSummary> {
    let pid_col = top
        .titles
        .iter()
        .position(|t| t.eq_ignore_ascii_case("PID"));
    let cmd_col = top
        .titles
        .iter()
        .position(|t| t.eq_ignore_ascii_case("CMD") || t.eq_ignore_ascii_case("COMMAND"));

    let (Some(p_idx), Some(c_idx)) = (pid_col, cmd_col) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for row in top.processes.into_iter().take(16) {
        let Some(pid_str) = row.get(p_idx) else {
            continue;
        };
        let Some(cmd_raw) = row.get(c_idx) else {
            continue;
        };
        let Ok(host_pid) = pid_str.trim().parse::<u32>() else {
            continue;
        };
        let cmdline = sanitize_terminal(cmd_raw.trim());
        let comm = cmdline
            .split_whitespace()
            .next()
            .unwrap_or("proc")
            .rsplit('/')
            .next()
            .unwrap_or("proc")
            .trim_end_matches(':')
            .to_string();
        out.push(ContainerProcessSummary {
            host_pid,
            comm,
            cmdline,
        });
    }
    out
}

pub fn match_container_by_port<'a>(
    containers: &'a [ContainerSummary],
    proxy_args: &ProxyArgs,
    sockets: &[SocketEndpoint],
) -> Option<&'a str> {
    let mut target_ports: Vec<(u16, &str)> = Vec::new();
    if let Some(hp) = proxy_args.host_port {
        let proto = proxy_args.proto.as_deref().unwrap_or("tcp");
        target_ports.push((hp, proto));
    }
    for s in sockets {
        let p = match s.proto {
            SocketProto::Tcp => "tcp",
            SocketProto::Udp => "udp",
        };
        target_ports.push((s.local_port, p));
    }

    for c in containers {
        let Some(ports) = &c.ports else { continue };
        let port_hit = ports.iter().any(|p| {
            let Some(pub_port) = p.public_port else {
                return false;
            };
            let matches_host = target_ports
                .iter()
                .any(|&(tp, tproto)| tp == pub_port && p.proto.eq_ignore_ascii_case(tproto));
            let matches_cport = proxy_args
                .container_port
                .map(|cp| cp == p.private_port)
                .unwrap_or(true);
            matches_host && matches_cport
        });

        if !port_hit {
            continue;
        }

        if let Some(ref cip) = proxy_args.container_ip {
            let ip_hit = c
                .network_settings
                .as_ref()
                .and_then(|ns| ns.networks.as_ref())
                .map(|nets| {
                    nets.values()
                        .any(|n| n.ip_address.as_deref() == Some(cip.as_str()))
                })
                .unwrap_or(false);
            if !ip_hit {
                continue;
            }
        }

        return Some(c.id.as_str());
    }

    None
}

pub fn match_all_containers_by_sockets<'a>(
    containers: &'a [ContainerSummary],
    sockets: &[SocketEndpoint],
) -> Vec<&'a str> {
    let target_ports: Vec<(u16, &str)> = sockets
        .iter()
        .map(|s| {
            let p = match s.proto {
                SocketProto::Tcp => "tcp",
                SocketProto::Udp => "udp",
            };
            (s.local_port, p)
        })
        .collect();

    let mut ids = Vec::new();
    for c in containers {
        let Some(ports) = &c.ports else { continue };
        let hit = ports.iter().any(|p| {
            let Some(pub_port) = p.public_port else {
                return false;
            };
            target_ports
                .iter()
                .any(|&(tp, tproto)| tp == pub_port && p.proto.eq_ignore_ascii_case(tproto))
        });
        if hit {
            ids.push(c.id.as_str());
        }
    }
    ids
}

pub fn match_containers_by_name<'a>(
    containers: &'a [ContainerSummary],
    keyword: &str,
) -> Vec<&'a str> {
    let needle = keyword.to_ascii_lowercase();
    let mut ids = Vec::new();
    for c in containers {
        let name_hit = c.names.as_ref().is_some_and(|names| {
            names.iter().any(|n| {
                n.trim_start_matches('/')
                    .to_ascii_lowercase()
                    .contains(&needle)
            })
        });
        let img_hit = c
            .image
            .as_deref()
            .is_some_and(|img| img.to_ascii_lowercase().contains(&needle));
        let compose_hit = c.labels.as_ref().is_some_and(|lbls| {
            lbls.get("com.docker.compose.project")
                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                || lbls
                    .get("com.docker.compose.service")
                    .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
        });
        if name_hit || img_hit || compose_hit {
            ids.push(c.id.as_str());
        }
    }
    ids
}

pub fn build_container_detail(runtime: &str, inspect: ContainerInspect) -> ContainerDetail {
    let full_id = sanitize_terminal(&inspect.id);
    let short_id: String = full_id.chars().take(12).collect();
    let name = sanitize_terminal(inspect.name.trim_start_matches('/'));

    let (status, init_host_pid, health) = match inspect.state {
        Some(st) => (
            sanitize_terminal(st.status.as_deref().unwrap_or("unknown")),
            st.pid.filter(|&p| p > 0),
            st.health
                .and_then(|h| h.status)
                .map(|s| sanitize_terminal(&s)),
        ),
        None => ("unknown".into(), None, None),
    };

    let (image, entrypoint_cmd, compose) = match inspect.config {
        Some(cfg) => {
            let img = sanitize_terminal(cfg.image.as_deref().unwrap_or("unknown"));
            let mut cmd_parts = Vec::new();
            if let Some(ep) = cfg.entrypoint {
                cmd_parts.extend(ep);
            }
            if let Some(cmd) = cfg.cmd {
                cmd_parts.extend(cmd);
            }
            let combined = sanitize_terminal(&cmd_parts.join(" "));

            let compose = cfg.labels.as_ref().and_then(|labels| {
                let project = labels
                    .get("com.docker.compose.project")
                    .map(|s| sanitize_terminal(s));
                let service = labels
                    .get("com.docker.compose.service")
                    .map(|s| sanitize_terminal(s));
                if project.is_some() || service.is_some() {
                    Some(ComposeMeta { project, service })
                } else {
                    None
                }
            });
            (img, combined, compose)
        }
        None => ("unknown".into(), String::new(), None),
    };

    let mut ports = Vec::new();
    if let Some(ns) = inspect.network_settings
        && let Some(port_map) = ns.ports
    {
        for (cport_proto, bindings_opt) in port_map {
            let Some((cp_str, proto)) = cport_proto.split_once('/') else {
                continue;
            };
            let Ok(container_port) = cp_str.parse::<u16>() else {
                continue;
            };
            if let Some(bindings) = bindings_opt {
                for b in bindings {
                    if let Some(hp) = b.host_port.and_then(|s| s.parse::<u16>().ok()) {
                        ports.push(PortMapping {
                            host_ip: sanitize_terminal(b.host_ip.as_deref().unwrap_or("0.0.0.0")),
                            host_port: hp,
                            container_port,
                            proto: sanitize_terminal(proto),
                        });
                    }
                }
            }
        }
    }
    ports.sort_by_key(|p| (p.host_port, p.container_port, p.host_ip.clone()));
    ports.dedup();

    let mut mounts = Vec::new();
    if let Some(raw_mounts) = inspect.mounts {
        for m in raw_mounts {
            mounts.push(VolumeMount {
                mount_type: sanitize_terminal(m.mount_type.as_deref().unwrap_or("unknown")),
                source: sanitize_terminal(m.source.as_deref().unwrap_or("")),
                destination: sanitize_terminal(m.destination.as_deref().unwrap_or("")),
                rw: m.rw.unwrap_or(true),
            });
        }
    }

    let internal_processes = match init_host_pid {
        Some(pid) => sun_core::procfs::find_container_processes(pid, &full_id),
        None => Vec::new(),
    };

    ContainerDetail {
        runtime: runtime.to_string(),
        id: short_id,
        full_id,
        name,
        image,
        status,
        health,
        compose,
        ports,
        mounts,
        entrypoint_cmd,
        init_host_pid,
        internal_processes,
        aggregate_rss_bytes: None,
        network: None,
        recent_logs: Vec::new(),
    }
}

/// 解码 Docker Engine `/containers/{id}/logs` 响应：
/// 自动识别 8 字节多路复用二进制帧头 `[stream_type, 0,0,0, len(be32)]` 或纯 TTY 文本行，并做安全消毒。
pub fn decode_docker_log_stream(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut multiplexed = false;

    while pos + 8 <= bytes.len() {
        let stype = bytes[pos];
        let zero_pad = bytes[pos + 1] == 0 && bytes[pos + 2] == 0 && bytes[pos + 3] == 0;
        let frame_len = u32::from_be_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        if (stype == 1 || stype == 2) && zero_pad && pos + 8 + frame_len <= bytes.len() {
            multiplexed = true;
            let chunk = String::from_utf8_lossy(&bytes[pos + 8..pos + 8 + frame_len]);
            for line in chunk.lines() {
                let clean = sanitize_terminal(line);
                if !clean.is_empty() {
                    out.push(clean);
                }
            }
            pos += 8 + frame_len;
        } else {
            break;
        }
    }

    if multiplexed {
        return out;
    }

    // TTY 容器或纯文本日志回退
    String::from_utf8_lossy(bytes)
        .lines()
        .map(sanitize_terminal)
        .filter(|l| !l.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_proxy_flags() {
        let cmd = "/usr/bin/docker-proxy -proto tcp -host-ip 0.0.0.0 -host-port 18080 -container-ip 172.17.0.2 -container-port 80";
        let args = parse_docker_proxy_cmdline(cmd);
        assert_eq!(args.proto.as_deref(), Some("tcp"));
        assert_eq!(args.host_port, Some(18080));
        assert_eq!(args.container_ip.as_deref(), Some("172.17.0.2"));
        assert_eq!(args.container_port, Some(80));
    }

    #[test]
    fn parses_container_top_busybox_and_gnu() {
        let top = ContainerTop {
            titles: vec!["PID".into(), "USER".into(), "TIME".into(), "COMMAND".into()],
            processes: vec![
                vec![
                    "120".into(),
                    "root".into(),
                    "0:00".into(),
                    "nginx: master process nginx -g daemon off;".into(),
                ],
                vec![
                    "125".into(),
                    "nginx".into(),
                    "0:00".into(),
                    "nginx: worker process".into(),
                ],
            ],
        };
        let procs = parse_container_top(top);
        assert_eq!(procs.len(), 2);
        assert_eq!(procs[0].host_pid, 120);
        assert_eq!(procs[0].comm, "nginx");
    }

    #[test]
    fn decodes_multiplexed_docker_log_frames() {
        let mut frame = vec![1, 0, 0, 0, 0, 0, 0, 6];
        frame.extend_from_slice(b"hello\n");
        frame.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 5]);
        frame.extend_from_slice(b"warn\n");
        assert_eq!(decode_docker_log_stream(&frame), vec!["hello", "warn"]);
    }
}
