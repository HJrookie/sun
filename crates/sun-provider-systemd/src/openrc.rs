#![forbid(unsafe_code)]

use std::path::Path;
use sun_core::sanitize::sanitize_terminal;
use sun_model::{InitServiceDetail, ProcessDetail};

/// 在 Alpine / Gentoo 等 OpenRC 发行版中，通过血缘链（supervise-daemon）或 /run/openrc/started 识别服务
pub fn detect_openrc_service(process: &ProcessDetail) -> Option<InitServiceDetail> {
    let started_dir = Path::new("/run/openrc/started");
    if !started_dir.exists() {
        return None;
    }

    // 检查血缘链中是否出现 supervise-daemon 或 /etc/init.d/<name>
    for node in &process.lineage {
        if (node.comm == "supervise-daemon" || node.cmdline.contains("/etc/init.d/"))
            && let Some(svc_name) = extract_service_name(&node.cmdline, &process.comm)
        {
            return build_openrc_detail(&svc_name, started_dir);
        }
    }

    // 回退检查当前进程 comm 是否直接注册在 /run/openrc/started/<comm>
    if started_dir.join(&process.comm).exists() {
        return build_openrc_detail(&process.comm, started_dir);
    }

    None
}

fn extract_service_name(cmdline: &str, fallback_comm: &str) -> Option<String> {
    for tok in cmdline.split_whitespace() {
        if let Some(rest) = tok.strip_prefix("/etc/init.d/") {
            return Some(sanitize_terminal(rest));
        }
    }
    Some(fallback_comm.to_string())
}

fn build_openrc_detail(svc_name: &str, started_dir: &Path) -> Option<InitServiceDetail> {
    let init_script = Path::new("/etc/init.d").join(svc_name);
    let unit_file = init_script
        .exists()
        .then(|| init_script.to_string_lossy().into_owned());
    let active_state = started_dir
        .join(svc_name)
        .exists()
        .then(|| "started".to_string());

    Some(InitServiceDetail {
        manager: "openrc".to_string(),
        unit: svc_name.to_string(),
        description: None,
        unit_file,
        exec_start: None,
        restart_policy: None,
        active_state,
    })
}
