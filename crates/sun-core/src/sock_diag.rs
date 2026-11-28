#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod linux {
    use rustix::net::{
        AddressFamily, Protocol, RecvFlags, SendFlags, SocketFlags, SocketType,
        ipproto, netlink, recv, sendto, socket_with,
        sockopt::{self, Timeout},
    };
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Duration;
    use sun_model::{SocketEndpoint, SocketProto};

    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const NLM_F_REQUEST: u16 = 0x0001;
    const NLM_F_DUMP: u16 = 0x0300;
    const TCPF_LISTEN: u32 = 1 << 10; // TCP_LISTEN = 10

    pub fn query_sockets_by_port(target_port: u16) -> io::Result<Vec<SocketEndpoint>> {
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            Some(netlink::SOCK_DIAG),
        )
        .map_err(io::Error::from)?;

        // 防止内核 Netlink 异常时无限阻塞
        sockopt::set_socket_timeout(&fd, Timeout::Recv, Some(Duration::from_millis(200)))
            .map_err(io::Error::from)?;

        let mut results = Vec::new();
        let queries = [
            (AddressFamily::INET, ipproto::TCP, SocketProto::Tcp, TCPF_LISTEN),
            (AddressFamily::INET6, ipproto::TCP, SocketProto::Tcp, TCPF_LISTEN),
            // UDP socket 在 Linux 内核处于 TCP_CLOSE (7) 或 TCP_ESTABLISHED (1)，不能只查 TCPF_LISTEN
            (AddressFamily::INET, ipproto::UDP, SocketProto::Udp, u32::MAX),
            (AddressFamily::INET6, ipproto::UDP, SocketProto::Udp, u32::MAX),
        ];

        let mut recv_buf = vec![0u8; 32 * 1024];

        for (seq, (family, proto, s_proto, states)) in queries.into_iter().enumerate() {
            let req = build_inet_diag_req(family, proto, states, (seq + 1) as u32);
            let nl_addr = netlink::SocketAddrNetlink::new(0, 0);
            sendto(&fd, &req, SendFlags::empty(), &nl_addr).map_err(io::Error::from)?;

            'dump: loop {
                let (n, _) = recv(&fd, &mut recv_buf[..], RecvFlags::empty())
                    .map_err(io::Error::from)?;
                if n == 0 {
                    break;
                }
                let data = &recv_buf[..n];
                let mut offset = 0;

                while offset + 16 <= data.len() {
                    let msg_len = u32::from_ne_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
                    let msg_type = u16::from_ne_bytes(data[offset + 4..offset + 6].try_into().unwrap());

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

                    // SOCK_DIAG_BY_FAMILY 响应载荷为 72 字节 struct inet_diag_msg
                    if msg_type == SOCK_DIAG_BY_FAMILY && msg_len >= 16 + 72 {
                        let p = &data[offset + 16..offset + msg_len];
                        if let Some(ep) = parse_inet_diag_msg(p, s_proto) {
                            if ep.local_port == target_port {
                                results.push(ep);
                            }
                        }
                    }

                    // Netlink 4 字节对齐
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
        // nlmsghdr (16 bytes)
        buf[0..4].copy_from_slice(&72u32.to_ne_bytes());
        buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        buf[12..16].copy_from_slice(&0u32.to_ne_bytes());

        // inet_diag_req_v2 (56 bytes)
        buf[16] = family.as_raw() as u8;
        buf[17] = proto.as_raw().get() as u8;
        buf[18] = 0; // idiag_ext
        buf[19] = 0; // pad
        buf[20..24].copy_from_slice(&states.to_ne_bytes());
        // idiag_cookie[2] = INET_DIAG_NOCOOKIE (~0U)
        buf[64..72].fill(0xFF);
        buf
    }

    fn parse_inet_diag_msg(p: &[u8], proto: SocketProto) -> Option<SocketEndpoint> {
        if p.len() < 72 {
            return None;
        }
        let family = p[0];
        let state = p[1];
        // inet_diag_sockid starts at offset 4 (network byte order / big endian for ports & IPs)
        let local_port = u16::from_be_bytes([p[4], p[5]]);
        let local_addr = if family == AddressFamily::INET.as_raw() as u8 {
            IpAddr::V4(Ipv4Addr::new(p[8], p[9], p[10], p[11]))
        } else if family == AddressFamily::INET6.as_raw() as u8 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&p[8..24]);
            IpAddr::V6(Ipv6Addr::from(octets))
        } else {
            return None;
        };

        let uid = u32::from_ne_bytes(p[64..68].try_into().ok()?);
        let inode = u32::from_ne_bytes(p[68..72].try_into().ok()?);

        // inode == 0 表示内核 TIME_WAIT bucket 等无属主 socket
        if inode == 0 {
            return None;
        }

        Some(SocketEndpoint {
            proto,
            local_addr,
            local_port,
            state,
            uid,
            inode,
        })
    }
}

#[cfg(target_os = "linux")]
pub use linux::query_sockets_by_port;

#[cfg(not(target_os = "linux"))]
pub fn query_sockets_by_port(_target_port: u16) -> std::io::Result<Vec<sun_model::SocketEndpoint>> {
    Ok(Vec::new())
}
