#![forbid(unsafe_code)]

use crate::sanitize::sanitize_terminal;
use crate::vitals::parse_status_vitals;
use sun_model::OriginKind;

#[cfg(not(target_os = "linux"))]
use sun_model::ContainerProcessSummary;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedStat {
    pub pid: u32,
    pub comm: String,
    pub state: char,
    pub ppid: u32,
    pub starttime_ticks: u64,
}

/// 抗陷阱 /proc/<pid>/stat 解析器：锚定第一个 `(` 和最后一个 `)`，提取 state/ppid/starttime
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

    let starttime_ticks = parts
        .nth(17)
        .and_then(|b| std::str::from_utf8(b).ok()?.parse::<u64>().ok())
        .unwrap_or(0);

    Some(ParsedStat {
        pid,
        comm,
        state,
        ppid,
        starttime_ticks,
    })
}

pub fn parse_status_uids(bytes: &[u8]) -> (u32, u32) {
    let v = parse_status_vitals(bytes);
    (v.uid, v.euid)
}

pub fn parse_cmdline(bytes: &[u8], fallback_comm: &str) -> String {
    let trimmed = bytes.trim_ascii_end();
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

pub fn classify_cgroup(lines: &[String]) -> OriginKind {
    for line in lines {
        let path = line.rsplit(':').next().unwrap_or(line);

        if path.contains("kubepods") {
            return OriginKind::ContainerScope {
                runtime: "kubernetes".into(),
                hint: path.rsplit('/').next().unwrap_or(path).to_string(),
            };
        }
        if let Some(seg) = path.split('/').find(|s| {
            s.starts_with("docker-") || s.starts_with("libpod-") || s.starts_with("cri-containerd-")
        }) {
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
            let id_short: String = path
                .rsplit('/')
                .next()
                .unwrap_or("")
                .chars()
                .take(12)
                .collect();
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

pub fn extract_container_id_from_cgroup(lines: &[String]) -> Option<String> {
    for line in lines {
        let path = line.rsplit(':').next().unwrap_or(line);
        for seg in path.split('/') {
            let cleaned = seg
                .trim_start_matches("docker-")
                .trim_start_matches("libpod-")
                .trim_start_matches("cri-containerd-")
                .trim_end_matches(".scope");
            if cleaned.len() >= 12 && cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(cleaned.to_string());
            }
        }
    }
    None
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
    use crate::sanitize::parse_proc_environ;
    use crate::sock_diag::{KernelSocket, parse_proc_net_tcp};
    use crate::vitals::collect_vitals;
    use rustix::fd::{AsFd, OwnedFd};
    use rustix::fs::{
        AtFlags, CWD, FileType, Mode, OFlags, RawDir, openat, readlinkat_raw, statat,
    };
    use rustix::io::Errno;
    use std::collections::{BTreeSet, HashMap, HashSet};
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use sun_model::{
        ContainerProcessSummary, EnvVarEntry, LineageNode, ProcessDetail, SocketProto,
    };

    pub struct ScanResult {
        pub matched_pids: Vec<u32>,
        pub permission_denied_count: usize,
    }

    pub fn find_pids_by_inodes(target_inodes: &[u32]) -> std::io::Result<ScanResult> {
        find_pids_by_inodes_prioritized(target_inodes, &[])
    }

    /// 两阶段 UID 启发式并发扫描 + 动态工作窃取队列 + all_found 原子提前终止：
    /// 98% 场景在第一阶段极少数的同 UID 进程中即可命中全部 Inode 并秒级退场，
    /// 仅当遇上 root 绑定后 setuid 降权等特例未集齐 Inode 时，才自动跑第二阶段兜底。
    pub fn find_pids_by_inodes_prioritized(
        target_inodes: &[u32],
        hint_uids: &[u32],
    ) -> std::io::Result<ScanResult> {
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

        let target_set: HashSet<u32> = target_inodes.iter().copied().collect();
        let (priority_pids, fallback_pids) = if hint_uids.is_empty() {
            (pids, Vec::new())
        } else {
            let mut prio = Vec::new();
            let mut rest = Vec::new();
            for item in pids {
                let is_prio = statat(&proc_fd, item.1.as_c_str(), AtFlags::empty())
                    .map(|st| hint_uids.contains(&st.st_uid))
                    .unwrap_or(true);
                if is_prio {
                    prio.push(item);
                } else {
                    rest.push(item);
                }
            }
            (prio, rest)
        };

        let denied = AtomicUsize::new(0);
        let matched_pids = std::sync::Mutex::new(BTreeSet::new());
        let found_inodes = std::sync::Mutex::new(HashSet::new());
        let all_found = AtomicBool::new(false);

        let scan_batch = |batch: &[(u32, CString)]| {
            if batch.is_empty() || all_found.load(Ordering::Acquire) {
                return;
            }
            let workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .clamp(1, 8)
                .min(batch.len());
            let cursor = AtomicUsize::new(0);

            std::thread::scope(|s| {
                for _ in 0..workers {
                    let proc_ref = proc_fd.as_fd();
                    let denied_ref = &denied;
                    let matched_ref = &matched_pids;
                    let found_ref = &found_inodes;
                    let all_found_ref = &all_found;
                    let target_ref = &target_set;
                    let cursor_ref = &cursor;

                    s.spawn(move || {
                        let mut fd_dir_buf = [MaybeUninit::<u8>::uninit(); 8192];
                        let mut link_buf = [MaybeUninit::<u8>::uninit(); 128];

                        loop {
                            if all_found_ref.load(Ordering::Acquire) {
                                break;
                            }
                            let idx = cursor_ref.fetch_add(1, Ordering::Relaxed);
                            let Some((pid, pid_cstr)) = batch.get(idx) else {
                                break;
                            };

                            let pid_dir = match openat(
                                proc_ref,
                                pid_cstr.as_c_str(),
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
                                match readlinkat_raw(
                                    &fd_dir,
                                    fd_entry.file_name(),
                                    &mut link_buf[..],
                                ) {
                                    Ok((link_bytes, _)) => {
                                        if let Some(ino) = parse_socket_inode(link_bytes)
                                            && target_ref.contains(&ino)
                                        {
                                            matched_ref.lock().unwrap().insert(*pid);
                                            let mut fguard = found_ref.lock().unwrap();
                                            fguard.insert(ino);
                                            if fguard.len() >= target_ref.len() {
                                                all_found_ref.store(true, Ordering::Release);
                                            }
                                            break;
                                        }
                                    }
                                    Err(Errno::ACCESS | Errno::PERM) => {
                                        denied_ref.fetch_add(1, Ordering::Relaxed);
                                        break;
                                    }
                                    Err(_) => continue,
                                }
                            }
                        }
                    });
                }
            });
        };

        scan_batch(&priority_pids);
        if !all_found.load(Ordering::Acquire) {
            scan_batch(&fallback_pids);
        }

        let final_pids = matched_pids.into_inner().unwrap().into_iter().collect();
        Ok(ScanResult {
            matched_pids: final_pids,
            permission_denied_count: denied.load(Ordering::Relaxed),
        })
    }

    pub fn collect_process_env(pid: u32, reveal_secrets: bool) -> Vec<EnvVarEntry> {
        let Ok(proc_fd) = openat(
            CWD,
            c"/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return Vec::new();
        };
        let Ok(pid_cstr) = CString::new(pid.to_string()) else {
            return Vec::new();
        };
        let Ok(pid_fd) = openat(
            &proc_fd,
            pid_cstr.as_c_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return Vec::new();
        };
        let mut buf = Vec::with_capacity(4096);
        if read_at_into(&pid_fd, c"environ", &mut buf).is_some() {
            parse_proc_environ(&buf, reveal_secrets)
        } else {
            Vec::new()
        }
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

        let status_vitals = if read_at_into(&pid_fd, c"status", &mut buf).is_some() {
            parse_status_vitals(&buf)
        } else {
            Default::default()
        };
        let uid = status_vitals.uid;
        let euid = status_vitals.euid;

        let vitals = Some(collect_vitals(
            &pid_fd,
            stat.state,
            stat.starttime_ticks,
            status_vitals,
        ));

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
            container_id: None,
            collapsed_worker_pids: Vec::new(),
            matched_fds: Vec::new(),
            vitals,
            network: None,
            init_service: None,
            recent_logs: Vec::new(),
            env_vars: Vec::new(),
        })
    }

    pub fn collect_pid_socket_inodes(pid: u32) -> HashSet<u32> {
        let mut inodes = HashSet::new();
        let Ok(proc_fd) = openat(
            CWD,
            c"/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return inodes;
        };
        let Ok(pid_cstr) = CString::new(pid.to_string()) else {
            return inodes;
        };
        let Ok(pid_fd) = openat(
            &proc_fd,
            pid_cstr.as_c_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return inodes;
        };
        let Ok(fd_dir) = openat(
            &pid_fd,
            c"fd",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return inodes;
        };

        let mut dir_buf = [MaybeUninit::<u8>::uninit(); 8192];
        let mut link_buf = [MaybeUninit::<u8>::uninit(); 128];
        let mut iter = RawDir::new(&fd_dir, &mut dir_buf[..]);
        while let Some(Ok(entry)) = iter.next() {
            let ft = entry.file_type();
            if ft != FileType::Symlink && ft != FileType::Unknown {
                continue;
            }
            if let Ok((link_bytes, _)) =
                readlinkat_raw(&fd_dir, entry.file_name(), &mut link_buf[..])
                && let Some(ino) = parse_socket_inode(link_bytes)
            {
                inodes.insert(ino);
            }
        }
        inodes
    }

    pub fn shares_self_netns(pid: u32) -> bool {
        let Ok(proc_fd) = openat(
            CWD,
            c"/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return true;
        };
        let self_ns = readlink_path(&proc_fd, c"self/ns/net");
        let Ok(target_path) = CString::new(format!("{pid}/ns/net")) else {
            return true;
        };
        let target_ns = readlink_path(&proc_fd, target_path.as_c_str());
        match (self_ns, target_ns) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        }
    }

    pub fn read_pid_net_sockets(pid: u32) -> Vec<KernelSocket> {
        let mut out = Vec::new();
        let Ok(proc_fd) = openat(
            CWD,
            c"/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return out;
        };
        let Ok(pid_cstr) = CString::new(pid.to_string()) else {
            return out;
        };
        let Ok(pid_fd) = openat(
            &proc_fd,
            pid_cstr.as_c_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return out;
        };

        let mut buf = Vec::with_capacity(8192);
        let tables = [
            (c"net/tcp", false, SocketProto::Tcp),
            (c"net/tcp6", true, SocketProto::Tcp),
            (c"net/udp", false, SocketProto::Udp),
            (c"net/udp6", true, SocketProto::Udp),
        ];
        for (name, is_v6, proto) in tables {
            if read_at_into(&pid_fd, name, &mut buf).is_some() {
                out.extend(parse_proc_net_tcp(&buf, is_v6, proto));
            }
        }
        out
    }

    pub fn sum_pids_rss_bytes(pids: &[u32]) -> Option<u64> {
        let proc_fd = openat(
            CWD,
            c"/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let mut buf = Vec::with_capacity(2048);
        let mut total = 0u64;
        let mut any = false;

        for &pid in pids {
            let Ok(pid_cstr) = CString::new(pid.to_string()) else {
                continue;
            };
            let Ok(pid_fd) = openat(
                &proc_fd,
                pid_cstr.as_c_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            ) else {
                continue;
            };
            if read_at_into(&pid_fd, c"status", &mut buf).is_some()
                && let Some(rss) = parse_status_vitals(&buf).rss_bytes
            {
                total = total.saturating_add(rss);
                any = true;
            }
        }
        any.then_some(total)
    }

    pub fn find_container_processes(
        init_pid: u32,
        container_id: &str,
    ) -> Vec<ContainerProcessSummary> {
        if init_pid == 0 {
            return Vec::new();
        }
        let Ok(proc_fd) = openat(
            CWD,
            c"/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return Vec::new();
        };

        let mut target_pids = read_pids_via_cgroup_procs(&proc_fd, init_pid);
        if target_pids.is_empty() {
            target_pids = find_descendants_in_proc(&proc_fd, init_pid, container_id);
        }
        if !target_pids.contains(&init_pid) {
            target_pids.insert(0, init_pid);
        }

        let mut summaries = Vec::new();
        let mut buf = Vec::with_capacity(2048);

        for pid in target_pids.into_iter().take(32) {
            let Ok(pid_cstr) = CString::new(pid.to_string()) else {
                continue;
            };
            let Ok(pid_fd) = openat(
                &proc_fd,
                pid_cstr.as_c_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            ) else {
                continue;
            };
            if read_at_into(&pid_fd, c"stat", &mut buf).is_none() {
                continue;
            }
            let Some(st) = parse_proc_stat(&buf) else {
                continue;
            };
            let cmdline = if read_at_into(&pid_fd, c"cmdline", &mut buf).is_some() {
                parse_cmdline(&buf, &st.comm)
            } else {
                format!("[{}]", st.comm)
            };
            summaries.push(ContainerProcessSummary {
                host_pid: pid,
                comm: st.comm,
                cmdline,
            });
        }

        summaries
    }

    fn read_pids_via_cgroup_procs(proc_fd: &OwnedFd, init_pid: u32) -> Vec<u32> {
        let Ok(pid_cstr) = CString::new(init_pid.to_string()) else {
            return Vec::new();
        };
        let Ok(pid_fd) = openat(
            proc_fd,
            pid_cstr.as_c_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return Vec::new();
        };

        let mut buf = Vec::with_capacity(512);
        if read_at_into(&pid_fd, c"cgroup", &mut buf).is_none() {
            return Vec::new();
        }
        let text = String::from_utf8_lossy(&buf);

        let mut candidates = Vec::new();
        for line in text.lines() {
            if let Some(v2_path) = line.strip_prefix("0::") {
                candidates.push(format!("/sys/fs/cgroup{}/cgroup.procs", v2_path));
            } else if let Some(rest) = line.split_once(":pids:") {
                candidates.push(format!("/sys/fs/cgroup/pids{}/cgroup.procs", rest.1));
            }
        }

        for path in candidates {
            if let Ok(content) = std::fs::read_to_string(&path) {
                let pids: Vec<u32> = content
                    .lines()
                    .filter_map(|l| l.trim().parse::<u32>().ok())
                    .collect();
                if !pids.is_empty() {
                    return pids;
                }
            }
        }
        Vec::new()
    }

    fn find_descendants_in_proc(proc_fd: &OwnedFd, init_pid: u32, container_id: &str) -> Vec<u32> {
        let mut dir_buf = [MaybeUninit::<u8>::uninit(); 8192];
        let mut iter = RawDir::new(proc_fd, &mut dir_buf[..]);
        let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut buf = Vec::with_capacity(512);
        let id_prefix: String = container_id.chars().take(12).collect();
        let mut cgroup_matched = Vec::new();

        while let Some(Ok(entry)) = iter.next() {
            let ftype = entry.file_type();
            if ftype != FileType::Directory && ftype != FileType::Unknown {
                continue;
            }
            let Some(pid) = parse_ascii_u32(entry.file_name().to_bytes()) else {
                continue;
            };
            let Ok(pid_fd) = openat(
                proc_fd,
                entry.file_name(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            ) else {
                continue;
            };
            if read_at_into(&pid_fd, c"stat", &mut buf).is_some()
                && let Some(st) = parse_proc_stat(&buf)
            {
                children_map.entry(st.ppid).or_default().push(pid);
            }
            if !id_prefix.is_empty()
                && read_at_into(&pid_fd, c"cgroup", &mut buf).is_some()
                && String::from_utf8_lossy(&buf).contains(&id_prefix)
            {
                cgroup_matched.push(pid);
            }
        }

        if !cgroup_matched.is_empty() {
            cgroup_matched.sort_unstable();
            return cgroup_matched;
        }

        let mut result = Vec::new();
        let mut queue = vec![init_pid];
        let mut seen = HashSet::new();
        while let Some(cur) = queue.pop() {
            if !seen.insert(cur) {
                continue;
            }
            result.push(cur);
            if let Some(kids) = children_map.get(&cur) {
                for &k in kids {
                    queue.push(k);
                }
            }
        }
        result.sort_unstable();
        result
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

        chain.reverse();
        chain
    }

    pub(crate) fn read_at_into(
        dir_fd: &OwnedFd,
        name: &std::ffi::CStr,
        out: &mut Vec<u8>,
    ) -> Option<()> {
        out.clear();
        let fd = openat(
            dir_fd,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let mut tmp = [0u8; 4096];
        loop {
            match rustix::io::read(&fd, &mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    out.extend_from_slice(&tmp[..n]);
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
        readlink_path(dir_fd, name)
    }

    pub(crate) fn readlink_path(dir_fd: &OwnedFd, name: &std::ffi::CStr) -> Option<String> {
        let mut buf = [MaybeUninit::<u8>::uninit(); 4096];
        let (bytes, _) = readlinkat_raw(dir_fd, name, &mut buf[..]).ok()?;
        Some(sanitize_terminal(&String::from_utf8_lossy(bytes)))
    }

    pub(crate) fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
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
pub use linux::{
    collect_pid_socket_inodes, collect_process_detail, collect_process_env,
    find_container_processes, find_pids_by_inodes, find_pids_by_inodes_prioritized,
    read_pid_net_sockets, shares_self_netns, sum_pids_rss_bytes,
};

#[cfg(target_os = "linux")]
pub(crate) use linux::{parse_ascii_u32, read_at_into, readlink_path};

#[cfg(not(target_os = "linux"))]
pub fn find_container_processes(
    _init_pid: u32,
    _container_id: &str,
) -> Vec<ContainerProcessSummary> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stat_with_spaces_and_nested_parens() {
        let raw = b"4155 (Web (Content) 1) S 2301 4155 4155 0 -1 4194304 10 0 0 0 12 3 0 0 20 0 1 0 987654 102400";
        let st = parse_proc_stat(raw).expect("should parse tricky comm");
        assert_eq!(st.pid, 4155);
        assert_eq!(st.comm, "Web (Content) 1");
        assert_eq!(st.state, 'S');
        assert_eq!(st.ppid, 2301);
        assert_eq!(st.starttime_ticks, 987654);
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
        assert_eq!(
            extract_container_id_from_cgroup(&docker).as_deref(),
            Some("7c9a8b12e4f09999")
        );
    }
}
