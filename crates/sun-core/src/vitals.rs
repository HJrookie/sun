#![forbid(unsafe_code)]

#[derive(Debug, Default, PartialEq, Eq)]
pub struct StatusVitals {
    pub uid: u32,
    pub euid: u32,
    pub threads: Option<u32>,
    pub rss_bytes: Option<u64>,
    pub swap_bytes: Option<u64>,
}

/// 一次遍历 /proc/<pid>/status 同时提取 UID、Threads、VmRSS、VmSwap，零额外 syscall
pub fn parse_status_vitals(bytes: &[u8]) -> StatusVitals {
    let mut out = StatusVitals::default();
    for line in bytes.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"Uid:") {
            let mut nums = rest
                .split(|&b| b == b' ' || b == b'\t')
                .filter(|s| !s.is_empty());
            out.uid = nums
                .next()
                .and_then(|b| std::str::from_utf8(b).ok()?.parse::<u32>().ok())
                .unwrap_or(0);
            out.euid = nums
                .next()
                .and_then(|b| std::str::from_utf8(b).ok()?.parse::<u32>().ok())
                .unwrap_or(out.uid);
        } else if let Some(rest) = line.strip_prefix(b"Threads:") {
            out.threads = std::str::from_utf8(rest.trim_ascii())
                .ok()
                .and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix(b"VmRSS:") {
            out.rss_bytes = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix(b"VmSwap:") {
            out.swap_bytes = parse_kb_field(rest);
        }
    }
    out
}

fn parse_kb_field(rest: &[u8]) -> Option<u64> {
    let num_bytes = rest
        .trim_ascii_start()
        .split(|&b| b == b' ' || b == b'\t')
        .next()?;
    let kb: u64 = std::str::from_utf8(num_bytes).ok()?.parse().ok()?;
    Some(kb.saturating_mul(1024))
}

/// 从 /proc/<pid>/limits 解析 `Max open files` 的 Soft / Hard 上限（None 表示 unlimited）
pub fn parse_limits_nofile(bytes: &[u8]) -> Option<(Option<u64>, Option<u64>)> {
    for line in bytes.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"Max open files") {
            let tokens: Vec<&str> = std::str::from_utf8(rest).ok()?.split_whitespace().collect();
            if tokens.len() >= 2 {
                let soft = parse_limit_val(tokens[0]);
                let hard = parse_limit_val(tokens[1]);
                return Some((soft, hard));
            }
        }
    }
    None
}

fn parse_limit_val(s: &str) -> Option<u64> {
    if s.eq_ignore_ascii_case("unlimited") {
        None
    } else {
        s.parse::<u64>().ok()
    }
}

pub fn parse_uptime_secs(bytes: &[u8]) -> Option<f64> {
    let first = std::str::from_utf8(bytes).ok()?.split_whitespace().next()?;
    first.parse::<f64>().ok()
}

/// 从 `/proc/stat` 首行解析宿主机累计 CPU Steal 占比（单位：十分之一百分比，如 150 = 15.0%）
/// 严格按内核口径累加 user..=steal (8 项)，绝不重复累加已计入 user/nice 的 guest 时间。
pub fn parse_host_cpu_steal_tenths(bytes: &[u8]) -> Option<u16> {
    let first_line = bytes.split(|&b| b == b'\n').next()?;
    let line_str = std::str::from_utf8(first_line).ok()?;
    let mut parts = line_str.split_whitespace();
    if parts.next()? != "cpu" {
        return None;
    }
    let cols: Vec<u64> = parts
        .take(8)
        .filter_map(|t| t.parse::<u64>().ok())
        .collect();
    if cols.len() < 8 {
        return None;
    }
    let total: u64 = cols.iter().sum();
    if total == 0 {
        return None;
    }
    let steal = cols[7];
    let tenths = steal.saturating_mul(1000) / total;
    Some(tenths.min(1000) as u16)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use rustix::fd::OwnedFd;
    use rustix::fs::{CWD, Mode, OFlags, RawDir, openat};
    use rustix::io::Errno;
    use std::mem::MaybeUninit;
    use std::sync::OnceLock;
    use sun_model::ProcessVitals;

    pub fn read_host_cpu_steal_tenths() -> Option<u16> {
        let fd = openat(
            CWD,
            c"/proc/stat",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let mut buf = [0u8; 512];
        let n = rustix::io::read(&fd, &mut buf).ok()?;
        parse_host_cpu_steal_tenths(&buf[..n])
    }

    pub fn collect_vitals(
        pid_fd: &OwnedFd,
        state: char,
        starttime_ticks: u64,
        status_vitals: StatusVitals,
    ) -> ProcessVitals {
        let fd_open = count_open_fds(pid_fd);
        let (fd_soft_limit, fd_hard_limit) = read_limits(pid_fd).unwrap_or((None, None));
        let uptime_secs = compute_uptime_secs(starttime_ticks);

        ProcessVitals {
            state,
            rss_bytes: status_vitals.rss_bytes,
            swap_bytes: status_vitals.swap_bytes,
            threads: status_vitals.threads,
            uptime_secs,
            fd_open,
            fd_soft_limit,
            fd_hard_limit,
        }
    }

    fn count_open_fds(pid_fd: &OwnedFd) -> Option<u32> {
        let fd_dir = openat(
            pid_fd,
            c"fd",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let mut dir_buf = [MaybeUninit::<u8>::uninit(); 8192];
        let mut iter = RawDir::new(&fd_dir, &mut dir_buf[..]);
        let mut count = 0u32;

        while let Some(Ok(entry)) = iter.next() {
            let name = entry.file_name().to_bytes();
            if name != b"." && name != b".." {
                count = count.saturating_add(1);
            }
        }
        Some(count)
    }

    fn read_limits(pid_fd: &OwnedFd) -> Option<(Option<u64>, Option<u64>)> {
        let fd = openat(
            pid_fd,
            c"limits",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let mut buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 2048];
        loop {
            match rustix::io::read(&fd, &mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.len() >= 16 * 1024 {
                        break;
                    }
                }
                Err(Errno::INTR) => continue,
                Err(_) => return None,
            }
        }
        parse_limits_nofile(&buf)
    }

    fn compute_uptime_secs(starttime_ticks: u64) -> Option<u64> {
        static BOOT_SECS: OnceLock<Option<f64>> = OnceLock::new();
        let boot_secs = (*BOOT_SECS.get_or_init(|| {
            let fd = openat(
                CWD,
                c"/proc/uptime",
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?;
            let mut tmp = [0u8; 128];
            let n = rustix::io::read(&fd, &mut tmp).ok()?;
            parse_uptime_secs(&tmp[..n])
        }))?;

        let hz = rustix::param::clock_ticks_per_second().max(1) as f64;
        let start_secs = starttime_ticks as f64 / hz;
        if boot_secs >= start_secs {
            Some((boot_secs - start_secs) as u64)
        } else {
            Some(0)
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::{collect_vitals, read_host_cpu_steal_tenths};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_vitals_fields() {
        let raw = b"Name:\tpython3\nUid:\t1000\t1000\t1000\t1000\nVmRSS:\t   48200 kB\nVmSwap:\t     128 kB\nThreads:\t12\n";
        let v = parse_status_vitals(raw);
        assert_eq!(v.uid, 1000);
        assert_eq!(v.euid, 1000);
        assert_eq!(v.threads, Some(12));
        assert_eq!(v.rss_bytes, Some(48200 * 1024));
        assert_eq!(v.swap_bytes, Some(128 * 1024));
    }

    #[test]
    fn parses_limits_nofile_numeric_and_unlimited() {
        let raw = b"Limit                     Soft Limit           Hard Limit           Units\nMax open files            1024                 1048576              files\n";
        assert_eq!(parse_limits_nofile(raw), Some((Some(1024), Some(1048576))));

        let unlim = b"Max open files            unlimited            unlimited            files\n";
        assert_eq!(parse_limits_nofile(unlim), Some((None, None)));
    }

    #[test]
    fn parses_host_cpu_steal_tenths_from_proc_stat() {
        let raw = b"cpu  1000 0 500 7000 0 0 0 1500 200 0\ncpu0 500 0 250 3500 0 0 0 750 100 0\n";
        assert_eq!(parse_host_cpu_steal_tenths(raw), Some(150));
    }
}
