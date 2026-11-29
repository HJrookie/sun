#![forbid(unsafe_code)]

use crate::sanitize::sanitize_terminal;
use crate::vitals::parse_host_cpu_steal_tenths;
use sun_model::{HostMemoryInfo, HostSystemInfo};

pub fn parse_meminfo(bytes: &[u8]) -> Option<HostMemoryInfo> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut mem_total_kb: Option<u64> = None;
    let mut mem_free_kb: u64 = 0;
    let mut mem_avail_kb: Option<u64> = None;
    let mut buffers_kb: u64 = 0;
    let mut cached_kb: u64 = 0;
    let mut swap_total_kb: u64 = 0;
    let mut swap_free_kb: u64 = 0;

    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let val_kb = rest
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        match key {
            "MemTotal" => mem_total_kb = Some(val_kb),
            "MemAvailable" => mem_avail_kb = Some(val_kb),
            "MemFree" => mem_free_kb = val_kb,
            "Buffers" => buffers_kb = val_kb,
            "Cached" => cached_kb = val_kb,
            "SwapTotal" => swap_total_kb = val_kb,
            "SwapFree" => swap_free_kb = val_kb,
            _ => {}
        }
    }

    let total_kb = mem_total_kb?;
    let avail_kb = mem_avail_kb.unwrap_or_else(|| mem_free_kb + buffers_kb + cached_kb);
    let used_kb = total_kb.saturating_sub(avail_kb);
    let swap_used_kb = swap_total_kb.saturating_sub(swap_free_kb);

    Some(HostMemoryInfo {
        total_bytes: total_kb.saturating_mul(1024),
        available_bytes: avail_kb.saturating_mul(1024),
        used_bytes: used_kb.saturating_mul(1024),
        swap_total_bytes: swap_total_kb.saturating_mul(1024),
        swap_used_bytes: swap_used_kb.saturating_mul(1024),
    })
}

pub fn parse_os_release(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    for line in text.lines() {
        if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
            let trimmed = val.trim().trim_matches('"').trim_matches('\'');
            if !trimmed.is_empty() {
                return Some(sanitize_terminal(trimmed));
            }
        }
    }
    None
}

pub fn parse_loadavg(bytes: &[u8]) -> Option<[String; 3]> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut parts = text.split_whitespace();
    let l1 = parts.next()?.to_string();
    let l5 = parts.next()?.to_string();
    let l15 = parts.next()?.to_string();
    Some([l1, l5, l15])
}

pub fn parse_cpu_cores_from_proc_stat(bytes: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(bytes).ok()?;
    let count = text
        .lines()
        .filter(|line| {
            line.strip_prefix("cpu")
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        })
        .count();
    (count > 0).then_some(count as u32)
}

pub fn parse_host_stat_summary(bytes: &[u8]) -> (Option<u32>, Option<u16>) {
    (
        parse_cpu_cores_from_proc_stat(bytes),
        parse_host_cpu_steal_tenths(bytes),
    )
}

#[cfg(target_os = "linux")]
pub fn collect_host_system_info() -> HostSystemInfo {
    use crate::vitals::parse_uptime_secs;

    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| sanitize_terminal(s.trim()))
        .filter(|s| !s.is_empty());

    let kernel_release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| sanitize_terminal(s.trim()))
        .filter(|s| !s.is_empty());

    let os_pretty = std::fs::read("/etc/os-release")
        .ok()
        .and_then(|b| parse_os_release(&b));

    let uptime_secs = std::fs::read("/proc/uptime")
        .ok()
        .and_then(|b| parse_uptime_secs(&b))
        .map(|f| f as u64);

    let load_avg = std::fs::read("/proc/loadavg")
        .ok()
        .and_then(|b| parse_loadavg(&b));

    let (cpu_cores, cpu_steal_tenths) = std::fs::read("/proc/stat")
        .ok()
        .map(|b| parse_host_stat_summary(&b))
        .unwrap_or((None, None));

    let memory = std::fs::read("/proc/meminfo")
        .ok()
        .and_then(|b| parse_meminfo(&b));

    HostSystemInfo {
        hostname,
        os_pretty,
        kernel_release,
        arch: std::env::consts::ARCH.to_string(),
        uptime_secs,
        load_avg,
        cpu_cores,
        cpu_steal_tenths,
        memory,
    }
}

#[cfg(not(target_os = "linux"))]
pub fn collect_host_system_info() -> HostSystemInfo {
    HostSystemInfo {
        hostname: None,
        os_pretty: None,
        kernel_release: None,
        arch: std::env::consts::ARCH.to_string(),
        uptime_secs: None,
        load_avg: None,
        cpu_cores: None,
        cpu_steal_tenths: None,
        memory: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_meminfo_and_os_release_and_stat() {
        let mem = b"MemTotal:        4096000 kB\nMemFree:          512000 kB\nMemAvailable:    2048000 kB\nSwapTotal:       1024000 kB\nSwapFree:         768000 kB\n";
        let info = parse_meminfo(mem).unwrap();
        assert_eq!(info.total_bytes, 4096000 * 1024);
        assert_eq!(info.used_bytes, 2048000 * 1024);
        assert_eq!(info.swap_used_bytes, 256000 * 1024);

        let os = b"NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n";
        assert_eq!(parse_os_release(os).as_deref(), Some("Ubuntu 24.04.1 LTS"));

        let stat = b"cpu  1000 0 500 8000 0 0 0 500 0 0\ncpu0 500 0 250 4000 0 0 0 250 0 0\ncpu1 500 0 250 4000 0 0 0 250 0 0\n";
        assert_eq!(parse_host_stat_summary(stat), (Some(2), Some(50)));
    }
}
