#![forbid(unsafe_code)]

use crate::sock_diag::normalize_ip;
use std::collections::HashSet;
use sun_model::{DiagnosticHint, SocketEndpoint};

fn sensitive_service_name(port: u16) -> Option<&'static str> {
    match port {
        3306 => Some("MySQL / MariaDB"),
        5432 => Some("PostgreSQL"),
        6379 => Some("Redis"),
        27017 => Some("MongoDB"),
        11211 => Some("Memcached"),
        9200 => Some("Elasticsearch"),
        2375 => Some("Docker Plaintext API"),
        2181 => Some("ZooKeeper"),
        _ => None,
    }
}

/// 审计监听端口的安全姿态：
/// 1) 敏感数据库/引擎是否裸露绑定在 0.0.0.0 / ::（而非 127.0.0.1）
/// 2) 当用户查询具体业务端口时，若全部只绑在 127.0.0.1 / ::1，提醒外网无法直连
pub fn audit_listening_sockets(
    sockets: &[SocketEndpoint],
    is_port_query: bool,
    hints: &mut Vec<DiagnosticHint>,
) {
    let mut seen_exposed = HashSet::new();
    let mut has_any_listen = false;
    let mut all_loopback = true;

    for s in sockets {
        has_any_listen = true;
        let ip = normalize_ip(s.local_addr);

        if ip.is_unspecified() {
            all_loopback = false;
            if let Some(svc) = sensitive_service_name(s.local_port)
                && seen_exposed.insert((s.proto, s.local_port))
            {
                hints.push(DiagnosticHint::PublicDatabaseExposure {
                    proto: s.proto,
                    port: s.local_port,
                    service_hint: svc.to_string(),
                });
            }
        } else if !ip.is_loopback() {
            all_loopback = false;
        }
    }

    if is_port_query
        && has_any_listen
        && all_loopback
        && let Some(first) = sockets.first()
        && sensitive_service_name(first.local_port).is_none()
        && first.local_port > 1024
    {
        hints.push(DiagnosticHint::LoopbackOnlyBind {
            proto: first.proto,
            port: first.local_port,
        });
    }
}

pub fn check_host_steal_warning(steal_tenths: Option<u16>, hints: &mut Vec<DiagnosticHint>) {
    if let Some(st) = steal_tenths
        && st >= 50
    {
        // >= 5.0% 即提示存在明显虚拟化 CPU Steal 抢占
        hints.push(DiagnosticHint::HostCpuSteal { steal_tenths: st });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sun_model::SocketProto;

    #[test]
    fn flags_public_redis_and_loopback_app_port() {
        let redis_pub = vec![SocketEndpoint {
            proto: SocketProto::Tcp,
            local_addr: "0.0.0.0".parse().unwrap(),
            local_port: 6379,
            state: 10,
            uid: 0,
            inode: 1,
        }];
        let mut h1 = Vec::new();
        audit_listening_sockets(&redis_pub, true, &mut h1);
        assert!(matches!(
            h1.as_slice(),
            [DiagnosticHint::PublicDatabaseExposure { port: 6379, .. }]
        ));

        let app_local = vec![SocketEndpoint {
            proto: SocketProto::Tcp,
            local_addr: "127.0.0.1".parse().unwrap(),
            local_port: 8080,
            state: 10,
            uid: 0,
            inode: 2,
        }];
        let mut h2 = Vec::new();
        audit_listening_sockets(&app_local, true, &mut h2);
        assert!(matches!(
            h2.as_slice(),
            [DiagnosticHint::LoopbackOnlyBind { port: 8080, .. }]
        ));
    }
}
