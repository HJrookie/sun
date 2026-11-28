#![forbid(unsafe_code)]

use crate::sanitize::sanitize_terminal;
use sun_model::OriginKind;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedStat {
    pub pid: u32,
    pub comm: String,
    pub state: char,
    pub ppid: u32,
}

/// 抗陷阱 /proc/<pid>/stat 解析器：
/// 进程名 (comm) 内可能自带空格甚至括号（如 `(Web (Content) 1)`），
/// 绝不能直接按空格 split，必须锚定第一个 `(` 和最后一个 `)`！
pub fn parse_proc_stat(bytes: &[u8]) -> Option<ParsedStat> {
    let open_paren = bytes.iter().position(|&b| b == b'(')?;
    let close_paren = bytes.iter().rposition(|&b| b == b')')?;
    if close_paren <= open_paren {
        return None;
    }

    let pid_str = std::str::from_utf8(bytes[..open_paren].trim_ascii()).ok()?;
    let pid: u32 = pid_str.parse().ok()?;

    let comm_raw = String::from_utf8_lossy(&bytes[open_paren + 1..close_paren]);
    let comm = sanitize_terminal(&comm_raw);

    let rest = bytes.get(close_paren + 1..)?.trim_ascii_start();
    let mut parts = rest.split(|&b| b == b' ').filter(|s| !s.is_empty());

    let state_bytes = parts.next()?;
    let state = state_bytes.first().copied().map(char::from).unwrap_or('?');

    let ppid_bytes = parts.next()?;
    let ppid: u32 = std::str::from_utf8(ppid_bytes).ok()?.parse().ok()?;

    Some(ParsedStat {
        pid,
        comm,
        state,
        ppid,
    })
}

/// 从 /proc/<pid>/status 解析 Real UID 和 Effective UID
pub fn parse_status_uids(bytes: &[u8]) -> (u32, u32) {
    for line in bytes.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"Uid:") {
            let mut nums = rest
                .split(|&b| b == b' ' || b == b'\t')
                .filter(|s| !s.is_empty());
            let ruid = nums
                .next()
                .and_then(|b| std::str::from_utf8(b).ok()?.parse::<u32>().ok())
                .unwrap_or(0);
            let euid = nums
                .next()
                .and_then(|b| std::str::from_utf8(b).ok()?.parse::<u32>().ok())
                .unwrap_or(ruid);
            return (ruid, euid);
        }
    }
    (0, 0)
}

/// 解析 /proc/<pid>/cmdline（NUL 字节分隔）并做终端字符消毒
pub fn parse_cmdline(bytes: &[u8], fallback_comm: &str) -> String {
    let trimmed = bytes.trim_ascii_end();
    // 去掉末尾连续 \0
    let end = trimmed
        .iter()
        .rposition(|&b| b != 0)
        .map(|i| i + 1)
        .unwrap_or(0);
    if end == 0 {
        return format!("[{}]", fallback_comm);
    }

    let mut out = String::with_capacity(end);
    for arg in bytes[..end].split(|&b| b == 0) {
        if arg.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        let s = String::from_utf8_lossy(arg);
        out.push_str(&sanitize_terminal(&s));
    }

    if out.is_empty() {
        format!("[{}]", fallback_comm)
    } else {
        out
    }
}

/// 兼容 cgroup v1 / hybrid / v2 的进程来源初判
pub fn classify_cgroup(lines: &[String]) -> OriginKind {
    for line in lines {
        // 典型 cgroup v2 / v1 示例:
        // 0::/system.slice/docker-abc123...scope
        // 0::/system.slice/nginx.service
        // 11:pids:/docker/abc123...
        let path = line.rsplit(':').next().unwrap_or(line);

        if path.contains("kubepods") {
            return OriginKind::ContainerScope {
                runtime: "kubernetes".into(),
                hint: path.rsplit('/').next().unwrap_or(path).to_string(),
            };
        }
        if let Some(seg) = path.split('/').find(|s| s.starts_with("docker-") || s.starts_with("libpod-") || s.starts_with("cri-containerd-")) {
            let runtime = if seg.starts_with("docker-") {
                "docker"
            } else if seg.starts_with("libpod-") {
                "podman"
            } else {
                "containerd"
            };
            let id_short: String = seg
                .trim_start_matches("docker-")
                .trim_start_matches("libpod-")
                .trim_start_matches("cri-containerd-")
                .trim_end_matches(".scope")
                .chars()
                .take(12)
                .collect();
            return OriginKind::ContainerScope {
                runtime: runtime.into(),
                hint: id_short,
            };
        }
        if path.contains("/docker/") {
            let id_short: String = path.rsplit('/').next().unwrap_or("").chars().take(12).collect();
            return OriginKind::ContainerScope {
                runtime: "docker".into(),
                hint: id_short,
            };
        }
        if let Some(unit) = path.split('/').find(|s| s.ends_with(".service")) {
            return OriginKind::SystemdService {
                unit: unit.to_string(),
            };
        }
        if path.contains("user.slice") || path.contains("session-") {
            return OriginKind::UserSession;
        }
    }
    OriginKind::HostInitOrManual
}

#[inline]
pub fn parse_socket_inode(link_bytes: &[u8]) -> Option<u32> {
    let inner = link_bytes.strip_prefix(b"socket:[")?.strip_suffix(b"]")?;
    let mut val: u32 = 0;
    if inner.is_empty() {
        return None;
    }
    for &b in inner {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(val)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use rustix::fd::{AsFd, OwnedFd};
    use rustix::fs::{CWD, FileType, Mode, OFlags, RawDir, openat, readlinkat_raw};
    use rustix::io::Errno;
    use std::collections::{BTreeSet, HashMap};
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use sun_model::{LineageNode, ProcessDetail};

    pub struct ScanResult {
        pub matched_pids: Vec<u32>,
        pub permission_denied_count: usize,
    }

    /// 并行扫描 /proc/<pid>/fd，通过 readlinkat_raw 零堆分配匹配目标 socket inode
    pub fn find_pids_by_inodes(target_inodes: &[u32]) -> std::io::Result<ScanResult> {
        if target_inodes.is_empty() {
            return Ok(ScanResult {
                matched_pids: Vec::new(),
                permission_denied_count: 0,
            });
        }

        let proc_fd = openat(
            CWD,
            c"/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?;

        let mut pids: Vec<(u32, CString)> = Vec::with_capacity(512);
        let mut dir_buf = [MaybeUninit::<u8>::uninit(); 8192];
        let mut iter = RawDir::new(&proc_fd, &mut dir_buf[..]);

        while let Some(entry_res) = iter.next() {
            let Ok(entry) = entry_res else {
                continue;
            };
            let ftype = entry.file_type();
            if ftype != FileType::Directory && ftype != FileType::Unknown {
                continue;
            }
            let name_bytes = entry.file_name().to_bytes();
            if let Some(pid) = parse_ascii_u32(name_bytes) {
                pids.push((pid, entry.file_name().to_owned()));
            }
        }

        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 8);
        let chunk_size = (pids.len() / workers).max(1);
        let denied = AtomicUsize::new(0);
        let matched = std::sync::Mutex::new(BTreeSet::new());

        std::thread::scope(|s| {
            for chunk in pids.chunks(chunk_size) {
                let proc_ref = proc_fd.as_fd();
                let denied_ref = &denied;
                let matched_ref = &matched;

                s.spawn(move || {
                    let mut fd_dir_buf = [MaybeUninit::<u8>::uninit(); 8192];
                    let mut link_buf = [MaybeUninit::<u8>::uninit(); 128];

                    for (pid, pid_cstr) in chunk {
                        let pid_dir = match openat(
                            proc_ref,
                            pid_cstr.as_c_str(),
                            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                            Mode::empty(),
                        ) {
                            Ok(fd) => fd,
                            Err(Errno::NOENT | Errno::SRCH) => continue, // TOCTOU: 进程已退出
                            Err(Errno::ACCESS | Errno::PERM) => {
                                denied_ref.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            Err(_) => continue,
                        };

                        let fd_dir = match openat(
                            &pid_dir,
                            c"fd",
                            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                            Mode::empty(),
                        ) {
                            Ok(fd) => fd,
                            Err(Errno::NOENT | Errno::SRCH) => continue,
                            Err(Errno::ACCESS | Errno::PERM) => {
                                denied_ref.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            Err(_) => continue,
                        };

                        let mut fd_iter = RawDir::new(&fd_dir, &mut fd_dir_buf[..]);
                        while let Some(Ok(fd_entry)) = fd_iter.next() {
                            let ft = fd_entry.file_type();
                            if ft != FileType::Symlink && ft != FileType::Unknown {
                                continue;
                            }
                            if let Ok((link_bytes, _)) =
                                readlinkat_raw(&fd_dir, fd_entry.file_name(), &mut link_buf[..])
                            {
                                if let Some(ino) = parse_socket_inode(link_bytes) {
                                    if target_inodes.contains(&ino) {
                                        matched_ref.lock().unwrap().insert(*pid);
                                        break; // 该 PID 已命中，无需继续扫它的剩余 FD
                                    }
                                }
                            }
                        }
                    }
                });
            }
        });

        let matched_pids = matched.into_inner().unwrap().into_iter().collect();
        Ok(ScanResult {
            matched_pids,
            permission_denied_count: denied.load(Ordering::Relaxed),
        })
    }

    pub fn collect_process_detail(pid: u32) -> Option<ProcessDetail> {
        let proc_fd = openat(
            CWD,
            c"/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;

        let pid_cstr = CString::new(pid.to_string()).ok()?;
        let pid_fd = openat(
            &proc_fd,
            pid_cstr.as_c_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;

        let mut buf = Vec::with_capacity(4096);
        read_at_into(&pid_fd, c"stat", &mut buf)?;
        let stat = parse_proc_stat(&buf)?;

        let (uid, euid) = if read_at_into(&pid_fd, c"status", &mut buf).is_some() {
            parse_status_uids(&buf)
        } else {
            (0, 0)
        };

        let cmdline = if read_at_into(&pid_fd, c"cmdline", &mut buf).is_some() {
            parse_cmdline(&buf, &stat.comm)
        } else {
            format!("[{}]", stat.comm)
        };

        let (exe, exe_deleted) = match readlink_str(&pid_fd, c"exe") {
            Some(raw) => {
                let deleted = raw.ends_with(" (deleted)");
                (Some(raw), deleted)
            }
            None => (None, false),
        };
        let cwd = readlink_str(&pid_fd, c"cwd");

        let cgroup_raw: Vec<String> = if read_at_into(&pid_fd, c"cgroup", &mut buf).is_some() {
            String::from_utf8_lossy(&buf)
                .lines()
                .map(sanitize_terminal)
                .filter(|l| !l.is_empty())
                .collect()
        } else {
            Vec::new()
        };

        let origin = classify_cgroup(&cgroup_raw);
        let lineage = trace_lineage(&proc_fd, pid);

        Some(ProcessDetail {
            pid: stat.pid,
            ppid: stat.ppid,
            uid,
            euid,
            comm: stat.comm,
            cmdline,
            exe,
            exe_deleted,
            cwd,
            cgroup_raw,
            origin,
            lineage,
        })
    }

    fn trace_lineage(proc_fd: &OwnedFd, start_pid: u32) -> Vec<LineageNode> {
        let mut chain = Vec::new();
        let mut cur = start_pid;
        let mut seen = HashMap::new();
        let mut buf = Vec::with_capacity(1024);

        for _ in 0..32 {
            if cur == 0 || seen.contains_key(&cur) {
                break;
            }
            seen.insert(cur, ());
            let Ok(pid_cstr) = CString::new(cur.to_string()) else {
                break;
            };
            let Ok(pid_fd) = openat(
                proc_fd,
                pid_cstr.as_c_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            ) else {
                break;
            };

            if read_at_into(&pid_fd, c"stat", &mut buf).is_none() {
                break;
            }
            let Some(st) = parse_proc_stat(&buf) else {
                break;
            };
            let cmd = if read_at_into(&pid_fd, c"cmdline", &mut buf).is_some() {
                parse_cmdline(&buf, &st.comm)
            } else {
                format!("[{}]", st.comm)
            };

            let next_ppid = st.ppid;
            chain.push(LineageNode {
                pid: st.pid,
                ppid: st.ppid,
                comm: st.comm,
                cmdline: cmd,
            });
            if cur == 1 || next_ppid == 0 {
                break;
            }
            cur = next_ppid;
        }

        chain.reverse(); // 从 PID 1 顺排到当前进程
        chain
    }

    fn read_at_into(dir_fd: &OwnedFd, name: &std::ffi::CStr, out: &mut Vec<u8>) -> Option<()> {
        out.clear();
        let fd = openat(dir_fd, name, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).ok()?;
        let mut tmp = [0u8; 4096];
        loop {
            match rustix::io::read(&fd, &mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    out.extend_from_slice(&tmp[..n]);
                    // 防止恶意超长 cmdline 耗尽内存，MVP 上限 64KB
                    if out.len() >= 64 * 1024 {
                        break;
                    }
                }
                Err(Errno::INTR) => continue,
                Err(_) => return None,
            }
        }
        Some(())
    }

    fn readlink_str(dir_fd: &OwnedFd, name: &std::ffi::CStr) -> Option<String> {
        let mut buf = [MaybeUninit::<u8>::uninit(); 4096];
        let (bytes, _) = readlinkat_raw(dir_fd, name, &mut buf[..]).ok()?;
        Some(sanitize_terminal(&String::from_utf8_lossy(bytes)))
    }

    fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
        if bytes.is_empty() {
            return None;
        }
        let mut v: u32 = 0;
        for &b in bytes {
            if !b.is_ascii_digit() {
                return None;
            }
            v = v.checked_mul(10)?.checked_add((b - b'0') as u32)?;
        }
        Some(v)
    }
}

#[cfg(target_os = "linux")]
pub use linux::{collect_process_detail, find_pids_by_inodes};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stat_with_spaces_and_nested_parens() {
        let raw = b"4155 (Web (Content) 1) S 2301 4155 4155 0 -1 4194304";
        let st = parse_proc_stat(raw).expect("should parse tricky comm");
        assert_eq!(st.pid, 4155);
        assert_eq!(st.comm, "Web (Content) 1");
        assert_eq!(st.state, 'S');
        assert_eq!(st.ppid, 2301);
    }

    #[test]
    fn parses_cgroup_v2_docker_and_systemd() {
        let docker = vec!["0::/system.slice/docker-7c9a8b12e4f09999.scope".to_string()];
        assert_eq!(
            classify_cgroup(&docker),
            OriginKind::ContainerScope {
                runtime: "docker".into(),
                hint: "7c9a8b12e4f0".into()
            }
        );

        let sysd = vec!["0::/system.slice/nginx.service".to_string()];
        assert_eq!(
            classify_cgroup(&sysd),
            OriginKind::SystemdService {
                unit: "nginx.service".into()
            }
        );
    }

    #[test]
    fn parses_socket_inode_fast() {
        assert_eq!(parse_socket_inode(b"socket:[981234]"), Some(981234));
        assert_eq!(parse_socket_inode(b"pipe:[123]"), None);
    }
}
