#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use sun_model::TargetQuery;

pub fn parse_target_arg(raw: &str) -> Result<TargetQuery, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("目标参数不能为空".to_string());
    }

    if trimmed == "snapshot" {
        return Ok(TargetQuery::Snapshot);
    }

    if let Some(rest) = trimmed.strip_prefix("name:") {
        let kw = rest.trim();
        if kw.is_empty() {
            return Err("name: 后不能为空".to_string());
        }
        return Ok(TargetQuery::Name(kw.to_string()));
    }

    if let Some(rest) = trimmed.strip_prefix("pid:") {
        let pid: u32 = rest
            .trim()
            .parse()
            .map_err(|_| format!("无效的 PID: {rest}"))?;
        if pid == 0 {
            return Err("PID 不能为 0".to_string());
        }
        return Ok(TargetQuery::Pid(pid));
    }

    let explicit_port_str = trimmed
        .strip_prefix(':')
        .or_else(|| trimmed.strip_prefix("tcp:"))
        .or_else(|| trimmed.strip_prefix("udp:"));
    if let Some(p_str) = explicit_port_str {
        let port: u16 = p_str
            .trim()
            .parse()
            .map_err(|_| format!("无效端口号 (1..=65535): {p_str}"))?;
        if port == 0 {
            return Err("端口号不能为 0".to_string());
        }
        return Ok(TargetQuery::Port(port));
    }

    if trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.contains('/')
    {
        return Ok(TargetQuery::Path(trimmed.to_string()));
    }

    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        let num: u32 = trimmed
            .parse()
            .map_err(|_| format!("数字超出范围: {trimmed}"))?;
        if num == 0 {
            return Err("端口或 PID 不能为 0".to_string());
        }
        if num <= u16::MAX as u32 {
            return Ok(TargetQuery::AutoNumeric(num));
        }
        return Ok(TargetQuery::Pid(num));
    }

    Ok(TargetQuery::Name(trimmed.to_string()))
}

pub fn matches_fs_path(candidate: &str, query_raw: &str, query_canonical: Option<&str>) -> bool {
    let clean = candidate.strip_suffix(" (deleted)").unwrap_or(candidate);
    check_single_path(clean, query_raw)
        || query_canonical.is_some_and(|cp| check_single_path(clean, cp))
}

fn check_single_path(clean_candidate: &str, target: &str) -> bool {
    let t = target.trim_end_matches('/');
    if t.is_empty() {
        return clean_candidate == "/";
    }
    if clean_candidate == t {
        return true;
    }
    clean_candidate
        .strip_prefix(t)
        .is_some_and(|rest| rest.starts_with('/'))
}

pub fn should_exclude_self_process(
    pid: u32,
    self_pid: u32,
    ancestors: &HashSet<u32>,
    cmdline: &str,
) -> bool {
    if pid == self_pid {
        return true;
    }
    ancestors.contains(&pid) && cmdline.contains("sun")
}

pub fn group_worker_trees(entries: &[(u32, u32, String, String)]) -> Vec<(u32, Vec<u32>)> {
    let pid_set: HashSet<u32> = entries.iter().map(|e| e.0).collect();
    let mut children_under_parent: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut handled: HashSet<u32> = HashSet::new();

    for (pid, ppid, _, _) in entries {
        if *ppid != 0 && *ppid != *pid && pid_set.contains(ppid) {
            children_under_parent.entry(*ppid).or_default().push(*pid);
            handled.insert(*pid);
        }
    }

    let mut result: Vec<(u32, Vec<u32>)> = Vec::new();
    let mut sibling_groups: HashMap<(u32, &str, &str), Vec<u32>> = HashMap::new();
    for (pid, ppid, comm, cmdline) in entries {
        if handled.contains(pid) {
            continue;
        }
        if children_under_parent.contains_key(pid) {
            let mut kids = children_under_parent.remove(pid).unwrap_or_default();
            kids.sort_unstable();
            result.push((*pid, kids));
            continue;
        }
        if *ppid > 1 {
            sibling_groups
                .entry((*ppid, comm.as_str(), cmdline.as_str()))
                .or_default()
                .push(*pid);
        } else {
            result.push((*pid, Vec::new()));
        }
    }

    for (_, mut pids) in sibling_groups {
        pids.sort_unstable();
        let leader = pids[0];
        let rest = pids.into_iter().skip(1).collect();
        result.push((leader, rest));
    }

    result.sort_by_key(|(pid, _)| *pid);
    result
}

/// 零堆分配 ASCII 大小写不敏感字节切片包含检测（用于 /proc 热路径）
#[inline]
pub fn contains_ascii_ignore_case(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|w| {
        w.iter()
            .zip(needle_lower)
            .all(|(&a, &b)| a.to_ascii_lowercase() == b)
    })
}

/// 零分配抽取 /proc/<pid>/stat 中 (pid, ppid, comm_slice)
pub fn extract_stat_comm_slice(bytes: &[u8]) -> Option<(u32, u32, &[u8])> {
    let open = bytes.iter().position(|&b| b == b'(')?;
    let close = bytes.iter().rposition(|&b| b == b')')?;
    if close <= open {
        return None;
    }
    let pid: u32 = std::str::from_utf8(bytes[..open].trim_ascii())
        .ok()?
        .parse()
        .ok()?;
    let rest = bytes.get(close + 1..)?.trim_ascii_start();
    let mut parts = rest.split(|&b| b == b' ').filter(|s| !s.is_empty());
    let _state = parts.next()?;
    let ppid: u32 = std::str::from_utf8(parts.next()?).ok()?.parse().ok()?;
    Some((pid, ppid, &bytes[open + 1..close]))
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::procfs::{
        parse_ascii_u32, parse_proc_stat, parse_socket_inode, read_at_into, readlink_path,
    };
    use crate::sanitize::sanitize_terminal;
    use rustix::fd::AsFd;
    use rustix::fs::{CWD, FileType, Mode, OFlags, RawDir, openat, readlinkat_raw};
    use rustix::io::Errno;
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub struct NameMatchItem {
        pub pid: u32,
        pub ppid: u32,
        pub comm: String,
        pub cmdline: String,
    }

    pub struct NameScanResult {
        pub matches: Vec<NameMatchItem>,
        pub permission_denied_count: usize,
    }

    pub struct PathScanResult {
        pub matched: Vec<(u32, Vec<String>)>,
        pub permission_denied_count: usize,
    }

    pub fn pid_exists(pid: u32) -> bool {
        let Ok(pid_cstr) = CString::new(format!("/proc/{pid}")) else {
            return false;
        };
        openat(
            CWD,
            pid_cstr.as_c_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .is_ok()
    }

    pub fn read_self_ancestors() -> HashSet<u32> {
        let mut ancestors = HashSet::new();
        let Ok(proc_fd) = openat(
            CWD,
            c"/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return ancestors;
        };

        let mut cur = std::process::id();
        let mut buf = Vec::with_capacity(512);
        for _ in 0..8 {
            if cur <= 1 || !ancestors.insert(cur) {
                break;
            }
            let Ok(pid_cstr) = CString::new(cur.to_string()) else {
                break;
            };
            let Ok(pid_fd) = openat(
                &proc_fd,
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
            cur = st.ppid;
        }
        ancestors
    }

    pub fn find_pids_by_name(keyword: &str) -> std::io::Result<NameScanResult> {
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
        while let Some(Ok(entry)) = iter.next() {
            let ftype = entry.file_type();
            if ftype != FileType::Directory && ftype != FileType::Unknown {
                continue;
            }
            if let Some(pid) = parse_ascii_u32(entry.file_name().to_bytes()) {
                pids.push((pid, entry.file_name().to_owned()));
            }
        }

        let needle_bytes: Vec<u8> = keyword.bytes().map(|b| b.to_ascii_lowercase()).collect();
        let self_pid = std::process::id();
        let ancestors = read_self_ancestors();

        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 8)
            .min(pids.len().max(1));
        let cursor = AtomicUsize::new(0);
        let denied = AtomicUsize::new(0);
        let matches = std::sync::Mutex::new(Vec::new());

        std::thread::scope(|s| {
            for _ in 0..workers {
                let proc_ref = proc_fd.as_fd();
                let pids_ref = &pids;
                let cursor_ref = &cursor;
                let denied_ref = &denied;
                let matches_ref = &matches;
                let needle_ref = &needle_bytes;
                let ancestors_ref = &ancestors;

                s.spawn(move || {
                    let mut stat_buf = Vec::with_capacity(512);
                    let mut cmd_buf = Vec::with_capacity(2048);
                    let mut cg_buf = Vec::with_capacity(512);

                    loop {
                        let idx = cursor_ref.fetch_add(1, Ordering::Relaxed);
                        let Some((pid, pid_cstr)) = pids_ref.get(idx) else {
                            break;
                        };
                        if *pid == self_pid {
                            continue;
                        }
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

                        if read_at_into(&pid_dir, c"stat", &mut stat_buf).is_none() {
                            continue;
                        }
                        let Some((parsed_pid, ppid, comm_slice)) =
                            extract_stat_comm_slice(&stat_buf)
                        else {
                            continue;
                        };

                        let mut hit = contains_ascii_ignore_case(comm_slice, needle_ref);
                        let has_cmd = read_at_into(&pid_dir, c"cmdline", &mut cmd_buf).is_some();
                        let cmd_end = if has_cmd {
                            let end = cmd_buf
                                .iter()
                                .rposition(|&b| b != 0)
                                .map(|i| i + 1)
                                .unwrap_or(0);
                            for b in &mut cmd_buf[..end] {
                                if *b == 0 {
                                    *b = b' ';
                                }
                            }
                            end
                        } else {
                            0
                        };

                        if !hit && cmd_end > 0 {
                            hit = contains_ascii_ignore_case(&cmd_buf[..cmd_end], needle_ref);
                        }

                        if !hit && read_at_into(&pid_dir, c"cgroup", &mut cg_buf).is_some() {
                            hit = contains_ascii_ignore_case(&cg_buf, needle_ref);
                        }

                        if !hit {
                            continue;
                        }

                        let comm = sanitize_terminal(&String::from_utf8_lossy(comm_slice));
                        let cmdline = if cmd_end > 0 {
                            sanitize_terminal(String::from_utf8_lossy(&cmd_buf[..cmd_end]).trim())
                        } else {
                            format!("[{comm}]")
                        };

                        if should_exclude_self_process(*pid, self_pid, ancestors_ref, &cmdline) {
                            continue;
                        }

                        matches_ref.lock().unwrap().push(NameMatchItem {
                            pid: parsed_pid,
                            ppid,
                            comm,
                            cmdline,
                        });
                    }
                });
            }
        });

        let mut final_matches = matches.into_inner().unwrap();
        final_matches.sort_by_key(|m| m.pid);
        Ok(NameScanResult {
            matches: final_matches,
            permission_denied_count: denied.load(Ordering::Relaxed),
        })
    }

    pub fn find_pids_by_path(
        raw_path: &str,
        canonical_path: Option<&str>,
        unix_inodes: &[u32],
    ) -> std::io::Result<PathScanResult> {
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
        while let Some(Ok(entry)) = iter.next() {
            let ftype = entry.file_type();
            if ftype != FileType::Directory && ftype != FileType::Unknown {
                continue;
            }
            if let Some(pid) = parse_ascii_u32(entry.file_name().to_bytes()) {
                pids.push((pid, entry.file_name().to_owned()));
            }
        }

        let self_pid = std::process::id();
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 8)
            .min(pids.len().max(1));
        let cursor = AtomicUsize::new(0);
        let denied = AtomicUsize::new(0);
        let matched = std::sync::Mutex::new(Vec::new());

        std::thread::scope(|s| {
            for _ in 0..workers {
                let proc_ref = proc_fd.as_fd();
                let pids_ref = &pids;
                let cursor_ref = &cursor;
                let denied_ref = &denied;
                let matched_ref = &matched;

                s.spawn(move || {
                    let mut fd_dir_buf = [MaybeUninit::<u8>::uninit(); 8192];
                    let mut link_buf = [MaybeUninit::<u8>::uninit(); 1024];

                    loop {
                        let idx = cursor_ref.fetch_add(1, Ordering::Relaxed);
                        let Some((pid, pid_cstr)) = pids_ref.get(idx) else {
                            break;
                        };
                        if *pid == self_pid {
                            continue;
                        }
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

                        let mut hits: Vec<String> = Vec::new();
                        if let Some(exe) = readlink_path(&pid_dir, c"exe")
                            && matches_fs_path(&exe, raw_path, canonical_path)
                        {
                            hits.push(format!("exe ➔ {exe}"));
                        }
                        if let Some(cwd) = readlink_path(&pid_dir, c"cwd")
                            && matches_fs_path(&cwd, raw_path, canonical_path)
                        {
                            hits.push(format!("cwd ➔ {cwd}"));
                        }

                        if let Ok(fd_dir) = openat(
                            &pid_dir,
                            c"fd",
                            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                            Mode::empty(),
                        ) {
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
                                        let fd_name = fd_entry.file_name().to_string_lossy();
                                        if !unix_inodes.is_empty()
                                            && let Some(ino) = parse_socket_inode(link_bytes)
                                            && unix_inodes.contains(&ino)
                                        {
                                            hits.push(format!(
                                                "fd/{fd_name} ➔ unix_socket:[{ino}] ({raw_path})"
                                            ));
                                        }
                                        let link_str = String::from_utf8_lossy(link_bytes);
                                        if matches_fs_path(&link_str, raw_path, canonical_path) {
                                            hits.push(format!(
                                                "fd/{fd_name} ➔ {}",
                                                sanitize_terminal(&link_str)
                                            ));
                                        }
                                        if hits.len() >= 3 {
                                            break;
                                        }
                                    }
                                    Err(Errno::ACCESS | Errno::PERM) => {
                                        if hits.is_empty() {
                                            denied_ref.fetch_add(1, Ordering::Relaxed);
                                        }
                                        break;
                                    }
                                    Err(_) => continue,
                                }
                            }
                        }

                        if !hits.is_empty() {
                            matched_ref.lock().unwrap().push((*pid, hits));
                        }
                    }
                });
            }
        });

        let mut pids_out = matched.into_inner().unwrap();
        pids_out.sort_by_key(|(pid, _)| *pid);
        Ok(PathScanResult {
            matched: pids_out,
            permission_denied_count: denied.load(Ordering::Relaxed),
        })
    }
}

#[cfg(target_os = "linux")]
pub use linux::{find_pids_by_name, find_pids_by_path, pid_exists};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_smart_args_correctly() {
        assert_eq!(
            parse_target_arg("8080").unwrap(),
            TargetQuery::AutoNumeric(8080)
        );
        assert_eq!(parse_target_arg(":8080").unwrap(), TargetQuery::Port(8080));
        assert_eq!(parse_target_arg("tcp:443").unwrap(), TargetQuery::Port(443));
        assert_eq!(
            parse_target_arg("pid:1521").unwrap(),
            TargetQuery::Pid(1521)
        );
        assert_eq!(
            parse_target_arg("120000").unwrap(),
            TargetQuery::Pid(120000)
        );
        assert_eq!(
            parse_target_arg("nginx").unwrap(),
            TargetQuery::Name("nginx".into())
        );
        assert_eq!(
            parse_target_arg("/var/log/app.log").unwrap(),
            TargetQuery::Path("/var/log/app.log".into())
        );
    }

    #[test]
    fn path_matching_handles_deleted_and_dir_boundaries() {
        assert!(matches_fs_path(
            "/var/log/app.log (deleted)",
            "/var/log/app.log",
            None
        ));
        assert!(matches_fs_path(
            "/var/log/nginx/access.log",
            "/var/log",
            None
        ));
        assert!(!matches_fs_path("/var/log2/app.log", "/var/log", None));
    }

    #[test]
    fn collapses_master_and_worker_trees() {
        let input = vec![
            (100, 1, "nginx".into(), "nginx: master process".into()),
            (101, 100, "nginx".into(), "nginx: worker process".into()),
            (102, 100, "nginx".into(), "nginx: worker process".into()),
            (500, 1, "nginx-exporter".into(), "nginx-exporter".into()),
        ];
        let grouped = group_worker_trees(&input);
        assert_eq!(grouped, vec![(100, vec![101, 102]), (500, vec![])]);
    }

    #[test]
    fn excludes_invoking_shell_matching_self() {
        let ancestors: HashSet<u32> = [50, 1].into_iter().collect();
        assert!(should_exclude_self_process(
            50,
            51,
            &ancestors,
            "sh -c sun nginx"
        ));
        assert!(!should_exclude_self_process(
            200,
            51,
            &ancestors,
            "nginx: master"
        ));
        assert!(!should_exclude_self_process(
            50,
            51,
            &ancestors,
            "/bin/bash"
        ));
    }

    #[test]
    fn zero_alloc_case_insensitive_search_works() {
        assert!(contains_ascii_ignore_case(b"Nginx: Master", b"nginx"));
        assert!(!contains_ascii_ignore_case(b"python3", b"nginx"));
        let st = extract_stat_comm_slice(b"123 (Web (1)) S 99 1").unwrap();
        assert_eq!(st, (123, 99, &b"Web (1)"[..]));
    }
}
