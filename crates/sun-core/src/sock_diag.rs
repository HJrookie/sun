#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use sun_model::{SocketEndpoint, SocketProto};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelSocket {
    pub proto: SocketProto,
    pub state: u8,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub uid: u32,
    pub inode: u32,
}

impl KernelSocket {
    pub fn to_endpoint(&self) -> SocketEndpoint {
        SocketEndpoint {
            proto: self.proto,
            local_addr: self.local_addr,
            local_port: self.local_port,
            state: self.state,
            uid: self.uid,
            inode: self.inode,
        }
    }
}

pub const TCP_ESTABLISHED: u8 = 1;
pub const TCP_SYN_SENT: u8 = 2;
pub const TCP_SYN_RECV: u8 = 3;
pub const TCP_CLOSE_WAIT: u8 = 8;
pub const TCP_LISTEN: u8 = 10;

/// 将 IPv4-mapped IPv6 (`::ffff:127.0.0.1`) 统一折叠为纯 IPv4，避免双栈匹配漏查
#[inline]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            let o = v6.octets();
            if o[0..10] == [0; 10] && o[10] == 0xff && o[11] == 0xff {
                IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
            } else {
                IpAddr::V6(v6)
            }
        }
        v4 => v4,
    }
}

pub fn tcp_state_name(state: u8) -> &'static str {
    match state {
        1 => "ESTABLISHED",
        2 => "SYN_SENT",
        3 => "SYN_RECV",
        4 => "FIN_WAIT1",
        5 => "FIN_WAIT2",
        6 => "TIME_WAIT",
        7 => "CLOSE",
        8 => "CLOSE_WAIT",
        9 => "LAST_ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        _ => "UNKNOWN",
    }
}

/// 跨 Netns 回退：解析 `/proc/<pid>/net/tcp` 或 `/proc/<pid>/net/tcp6`
pub fn parse_proc_net_tcp(bytes: &[u8], is_v6: bool, proto: SocketProto) -> Vec<KernelSocket> {
    let mut out = Vec::new();
    let Ok(text) = std::str::from_utf8(bytes) else {
        return out;
    };

    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode
        if cols.len() < 10 {
            continue;
        }
        let Some((local_addr, local_port)) = parse_hex_addr_port(cols[1], is_v6) else {
            continue;
        };
        let Some((remote_addr, remote_port)) = parse_hex_addr_port(cols[2], is_v6) else {
            continue;
        };
        let Ok(state) = u8::from_str_radix(cols[3], 16) else {
            continue;
        };
        let Ok(uid) = cols[7].parse::<u32>() else {
            continue;
        };
        let Ok(inode) = cols[9].parse::<u32>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }

        out.push(KernelSocket {
            proto,
            state,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            uid,
            inode,
        });
    }
    out
}

fn parse_hex_addr_port(token: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    if !is_v6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(ip_hex, 16).ok()?;
        let octets = word.to_ne_bytes();
        Some((IpAddr::V4(Ipv4Addr::from(octets)), port))
    } else {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            octets[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        Some((IpAddr::V6(Ipv6Addr::from(octets)), port))
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use rustix::net::{
        AddressFamily, Protocol, RecvFlags, SendFlags, SocketFlags, SocketType, ipproto, netlink,
        recv, sendto, socket_with,
        sockopt::{self, Timeout},
    };
    use std::io;
    use std::time::Duration;

    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const NLM_F_REQUEST: u16 = 0x0001;
    const NLM_F_DUMP: u16 = 0x0300;
    const TCPF_LISTEN: u32 = 1 << TCP_LISTEN;
    const TCPF_ACTIVE_AND_LISTEN: u32 = (1 << TCP_ESTABLISHED)
        | (1 << TCP_SYN_SENT)
        | (1 << TCP_SYN_RECV)
        | (1 << TCP_CLOSE_WAIT)
        | (1 << TCP_LISTEN);

    pub fn query_sockets_by_port(target_port: u16) -> io::Result<Vec<SocketEndpoint>> {
        let all = query_netlink(TCPF_LISTEN, Some(target_port))?;
        Ok(all.into_iter().map(|s| s.to_endpoint()).collect())
    }

    /// 一次性查询内核中所有活跃连接与监听 Socket（显式排除海量 TIME_WAIT 噪音）
    pub fn query_active_sockets() -> io::Result<Vec<KernelSocket>> {
        query_netlink(TCPF_ACTIVE_AND_LISTEN, None)
    }

    fn query_netlink(tcp_states: u32, port_filter: Option<u16>) -> io::Result<Vec<KernelSocket>> {
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            Some(netlink::SOCK_DIAG),
        )
        .map_err(io::Error::from)?;

        sockopt::set_socket_timeout(&fd, Timeout::Recv, Some(Duration::from_millis(200)))
            .map_err(io::Error::from)?;

        let mut results = Vec::new();
        let queries = [
            (
                AddressFamily::INET,
                ipproto::TCP,
                SocketProto::Tcp,
                tcp_states,
            ),
            (
                AddressFamily::INET6,
                ipproto::TCP,
                SocketProto::Tcp,
                tcp_states,
            ),
            (
                AddressFamily::INET,
                ipproto::UDP,
                SocketProto::Udp,
                u32::MAX,
            ),
            (
                AddressFamily::INET6,
                ipproto::UDP,
                SocketProto::Udp,
                u32::MAX,
            ),
        ];

        let mut recv_buf = vec![0u8; 64 * 1024];

        for (seq, (family, proto, s_proto, states)) in queries.into_iter().enumerate() {
            let req = build_inet_diag_req(family, proto, states, (seq + 1) as u32);
            let nl_addr = netlink::SocketAddrNetlink::new(0, 0);
            sendto(&fd, &req, SendFlags::empty(), &nl_addr).map_err(io::Error::from)?;

            'dump: loop {
                let (n, _) =
                    recv(&fd, &mut recv_buf[..], RecvFlags::empty()).map_err(io::Error::from)?;
                if n == 0 {
                    break;
                }
                let data = &recv_buf[..n];
                let mut offset = 0;

                while offset + 16 <= data.len() {
                    let msg_len =
                        u32::from_ne_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
                    let msg_type =
                        u16::from_ne_bytes(data[offset + 4..offset + 6].try_into().unwrap());

                    if msg_len < 16 || offset + msg_len > data.len() {
                        break 'dump;
                    }
                    if msg_type == NLMSG_DONE {
                        break 'dump;
                    }
                    if msg_type == NLMSG_ERROR {
                        if msg_len >= 20 {
                            let err_code = i32::from_ne_bytes(
                                data[offset + 16..offset + 20].try_into().unwrap(),
                            );
                            if err_code < 0 {
                                return Err(io::Error::from_raw_os_error(-err_code));
                            }
                        }
                        break 'dump;
                    }

                    if msg_type == SOCK_DIAG_BY_FAMILY && msg_len >= 16 + 72 {
                        let p = &data[offset + 16..offset + msg_len];
                        if let Some(ep) = parse_inet_diag_msg(p, s_proto)
                            && port_filter.is_none_or(|tp| ep.local_port == tp)
                        {
                            results.push(ep);
                        }
                    }

                    let aligned_len = (msg_len + 3) & !3;
                    offset += aligned_len;
                }
            }
        }

        Ok(results)
    }

    fn build_inet_diag_req(
        family: AddressFamily,
        proto: Protocol,
        states: u32,
        seq: u32,
    ) -> [u8; 72] {
        let mut buf = [0u8; 72];
        buf[0..4].copy_from_slice(&72u32.to_ne_bytes());
        buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        buf[12..16].copy_from_slice(&0u32.to_ne_bytes());

        buf[16] = family.as_raw() as u8;
        buf[17] = proto.as_raw().get() as u8;
        buf[18] = 0;
        buf[19] = 0;
        buf[20..24].copy_from_slice(&states.to_ne_bytes());
        buf[64..72].fill(0xFF);
        buf
    }

    fn parse_inet_diag_msg(p: &[u8], proto: SocketProto) -> Option<KernelSocket> {
        if p.len() < 72 {
            return None;
        }
        let family = p[0];
        let state = p[1];
        let local_port = u16::from_be_bytes([p[4], p[5]]);
        let remote_port = u16::from_be_bytes([p[6], p[7]]);

        let (local_addr, remote_addr) = if family == AddressFamily::INET.as_raw() as u8 {
            (
                IpAddr::V4(Ipv4Addr::new(p[8], p[9], p[10], p[11])),
                IpAddr::V4(Ipv4Addr::new(p[24], p[25], p[26], p[27])),
            )
        } else if family == AddressFamily::INET6.as_raw() as u8 {
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&p[8..24]);
            dst.copy_from_slice(&p[24..40]);
            (
                IpAddr::V6(Ipv6Addr::from(src)),
                IpAddr::V6(Ipv6Addr::from(dst)),
            )
        } else {
            return None;
        };

        let uid = u32::from_ne_bytes(p[64..68].try_into().ok()?);
        let inode = u32::from_ne_bytes(p[68..72].try_into().ok()?);
        if inode == 0 {
            return None;
        }

        Some(KernelSocket {
            proto,
            state,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            uid,
            inode,
        })
    }
}

#[cfg(target_os = "linux")]
pub use linux::{query_active_sockets, query_sockets_by_port};

#[cfg(not(target_os = "linux"))]
pub fn query_sockets_by_port(_target_port: u16) -> std::io::Result<Vec<SocketEndpoint>> {
    Ok(Vec::new())
}

#[cfg(not(target_os = "linux"))]
pub fn query_active_sockets() -> std::io::Result<Vec<KernelSocket>> {
    Ok(Vec::new())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixSocketEntry {
    pub inode: u32,
    pub path: String,
}

/// 解析 /proc/net/unix 提取带有绑定路径的 Unix Domain Socket Inode（如 /var/run/docker.sock）
pub fn parse_proc_net_unix(bytes: &[u8]) -> Vec<UnixSocketEntry> {
    let mut out = Vec::new();
    let Ok(text) = std::str::from_utf8(bytes) else {
        return out;
    };
    for line in text.lines().skip(1) {
        let mut parts = line.split_whitespace();
        // Num RefCount Protocol Flags Type St Inode [Path...]
        let Some(_) = parts.next() else { continue };
        let Some(_) = parts.next() else { continue };
        let Some(_) = parts.next() else { continue };
        let Some(_) = parts.next() else { continue };
        let Some(_) = parts.next() else { continue };
        let Some(_) = parts.next() else { continue };
        let Some(inode_str) = parts.next() else {
            continue;
        };
        let Ok(inode) = inode_str.parse::<u32>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        let rest_path: Vec<&str> = parts.collect();
        if rest_path.is_empty() {
            continue;
        }
        out.push(UnixSocketEntry {
            inode,
            path: rest_path.join(" "),
        });
    }
    out
}

#[cfg(target_os = "linux")]
pub fn find_unix_socket_inodes_by_path(raw_path: &str, canonical_path: Option<&str>) -> Vec<u32> {
    let Ok(bytes) = std::fs::read("/proc/net/unix") else {
        return Vec::new();
    };
    parse_proc_net_unix(&bytes)
        .into_iter()
        .filter(|e| {
            e.path == raw_path
                || canonical_path.is_some_and(|cp| e.path == cp)
                || e.path.strip_prefix('@').is_some_and(|abs| abs == raw_path)
        })
        .map(|e| e.inode)
        .collect()
}

#[cfg(not(target_os = "linux"))]
pub fn find_unix_socket_inodes_by_path(_raw_path: &str, _canonical_path: Option<&str>) -> Vec<u32> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_ipv4_mapped_ipv6() {
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(normalize_ip(mapped), "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn parses_proc_net_tcp_entry() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:C000 0100007F:0CEA 01 00000000:00000000 00:00000000 00000000  1000        0 54321 1 00000000 20 4 30 10 -1\n";
        let socks = parse_proc_net_tcp(sample.as_bytes(), false, SocketProto::Tcp);
        assert_eq!(socks.len(), 1);
        assert_eq!(socks[0].local_port, 49152);
        assert_eq!(socks[0].remote_addr, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(socks[0].remote_port, 3306);
        assert_eq!(socks[0].state, TCP_ESTABLISHED);
        assert_eq!(socks[0].inode, 54321);
    }

    #[test]
    fn parses_proc_net_unix_entries() {
        let sample = "Num       RefCount Protocol Flags    Type St Inode Path\n00000000: 00000002 00000000 00010000 0001 01 12345 /run/docker.sock\n00000000: 00000003 00000000 00000000 0001 03 12346\n";
        let list = parse_proc_net_unix(sample.as_bytes());
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].inode, 12345);
        assert_eq!(list[0].path, "/run/docker.sock");
    }
}
