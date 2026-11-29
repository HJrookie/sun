#![forbid(unsafe_code)]

pub mod api;
pub mod discovery;
pub mod unix_http;

use api::{
    ContainerInspect, ContainerSummary, ContainerTop, build_container_detail,
    decode_docker_log_stream, match_all_containers_by_sockets, match_container_by_port,
    match_containers_by_name, parse_container_top, parse_docker_proxy_cmdline,
};
use discovery::{SocketCandidate, discover_runtime_sockets};
use std::path::Path;
use std::time::{Duration, Instant};
use sun_core::procfs::extract_container_id_from_cgroup;
use sun_core::traits::{ProbeInput, ProviderError, RuntimeProvider};
use sun_model::{ContainerDetail, OriginKind, SocketEndpoint};
use unix_http::{HttpError, unix_get_bytes, unix_get_json};

pub struct DockerProvider {
    candidates: Vec<SocketCandidate>,
}

impl DockerProvider {
    pub fn auto_discover() -> Self {
        Self {
            candidates: discover_runtime_sockets(),
        }
    }

    pub fn with_candidates(candidates: Vec<SocketCandidate>) -> Self {
        Self { candidates }
    }
}

impl RuntimeProvider for DockerProvider {
    fn name(&self) -> &'static str {
        "docker/podman"
    }

    fn might_handle(&self, input: &ProbeInput) -> bool {
        let proc = &input.process;
        if let OriginKind::ContainerScope { runtime, .. } = &proc.origin
            && (runtime == "docker" || runtime == "podman" || runtime == "containerd")
        {
            return true;
        }
        matches!(
            proc.comm.as_str(),
            "docker-proxy" | "dockerd" | "rootlessport" | "pasta" | "slirp4netns" | "gvproxy"
        ) || proc
            .exe
            .as_deref()
            .is_some_and(|e| e.ends_with("/docker-proxy") || e.ends_with("/rootlessport"))
    }

    fn inspect_process(
        &self,
        input: &ProbeInput,
        budget: Duration,
    ) -> Result<Option<ContainerDetail>, ProviderError> {
        let deadline = Instant::now() + budget;
        let direct_id = extract_container_id_from_cgroup(&input.process.cgroup_raw);
        let proxy_args = parse_docker_proxy_cmdline(&input.process.cmdline);
        let mut last_perm_err: Option<ProviderError> = None;

        for cand in &self.candidates {
            if !cand.path.exists() {
                continue;
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(ProviderError::Timeout);
            };

            if let Some(ref cid) = direct_id {
                match fetch_full_container(&cand.path, cand.runtime_label, cid, deadline) {
                    Ok(detail) => return Ok(Some(detail)),
                    Err(ProviderError::PermissionDenied(m)) => {
                        last_perm_err = Some(ProviderError::PermissionDenied(m));
                        continue;
                    }
                    Err(ProviderError::Timeout) => return Err(ProviderError::Timeout),
                    Err(_) => continue,
                }
            }

            let containers_bytes = match unix_get_json(&cand.path, "/containers/json", rem) {
                Ok(b) => b,
                Err(HttpError::NotFound) => continue,
                Err(HttpError::PermissionDenied(m)) => {
                    last_perm_err = Some(ProviderError::PermissionDenied(m));
                    continue;
                }
                Err(HttpError::Timeout) => return Err(ProviderError::Timeout),
                Err(_) => continue,
            };

            let summaries: Vec<ContainerSummary> = serde_json::from_slice(&containers_bytes)
                .map_err(|e| ProviderError::Protocol(e.to_string()))?;

            let Some(matched_id) = match_container_by_port(&summaries, &proxy_args, &input.sockets)
            else {
                continue;
            };

            let detail =
                fetch_full_container(&cand.path, cand.runtime_label, matched_id, deadline)?;
            return Ok(Some(detail));
        }

        if let Some(err) = last_perm_err {
            return Err(err);
        }
        Ok(None)
    }

    fn inspect_by_sockets(
        &self,
        sockets: &[SocketEndpoint],
        budget: Duration,
    ) -> Result<Vec<ContainerDetail>, ProviderError> {
        let deadline = Instant::now() + budget;
        let mut last_perm_err: Option<ProviderError> = None;

        for cand in &self.candidates {
            if !cand.path.exists() {
                continue;
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(ProviderError::Timeout);
            };

            let containers_bytes = match unix_get_json(&cand.path, "/containers/json", rem) {
                Ok(b) => b,
                Err(HttpError::NotFound) => continue,
                Err(HttpError::PermissionDenied(m)) => {
                    last_perm_err = Some(ProviderError::PermissionDenied(m));
                    continue;
                }
                Err(HttpError::Timeout) => return Err(ProviderError::Timeout),
                Err(_) => continue,
            };

            let summaries: Vec<ContainerSummary> = serde_json::from_slice(&containers_bytes)
                .map_err(|e| ProviderError::Protocol(e.to_string()))?;

            let matched_ids = match_all_containers_by_sockets(&summaries, sockets);
            if matched_ids.is_empty() {
                continue;
            }

            let mut results = Vec::new();
            for cid in matched_ids {
                if let Ok(detail) =
                    fetch_full_container(&cand.path, cand.runtime_label, cid, deadline)
                {
                    results.push(detail);
                }
            }
            if !results.is_empty() {
                return Ok(results);
            }
        }

        if let Some(err) = last_perm_err {
            return Err(err);
        }
        Ok(Vec::new())
    }

    fn inspect_by_name(
        &self,
        name: &str,
        budget: Duration,
    ) -> Result<Vec<ContainerDetail>, ProviderError> {
        let deadline = Instant::now() + budget;
        let mut last_perm_err: Option<ProviderError> = None;

        for cand in &self.candidates {
            if !cand.path.exists() {
                continue;
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(ProviderError::Timeout);
            };
            let containers_bytes = match unix_get_json(&cand.path, "/containers/json", rem) {
                Ok(b) => b,
                Err(HttpError::NotFound) => continue,
                Err(HttpError::PermissionDenied(m)) => {
                    last_perm_err = Some(ProviderError::PermissionDenied(m));
                    continue;
                }
                Err(HttpError::Timeout) => return Err(ProviderError::Timeout),
                Err(_) => continue,
            };

            let summaries: Vec<ContainerSummary> = serde_json::from_slice(&containers_bytes)
                .map_err(|e| ProviderError::Protocol(e.to_string()))?;

            let matched_ids = match_containers_by_name(&summaries, name);
            if matched_ids.is_empty() {
                continue;
            }

            let mut results = Vec::new();
            for cid in matched_ids.into_iter().take(6) {
                if let Ok(detail) =
                    fetch_full_container(&cand.path, cand.runtime_label, cid, deadline)
                {
                    results.push(detail);
                }
            }
            if !results.is_empty() {
                return Ok(results);
            }
        }

        if let Some(err) = last_perm_err {
            return Err(err);
        }
        Ok(Vec::new())
    }

    fn fetch_logs(
        &self,
        container_id: &str,
        tail: usize,
        budget: Duration,
    ) -> Result<Vec<String>, ProviderError> {
        let deadline = Instant::now() + budget;
        let url = format!("/containers/{container_id}/logs?stdout=1&stderr=1&tail={tail}");
        for cand in &self.candidates {
            if !cand.path.exists() {
                continue;
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(ProviderError::Timeout);
            };
            match unix_get_bytes(&cand.path, &url, "*/*", rem) {
                Ok(bytes) => return Ok(decode_docker_log_stream(&bytes)),
                Err(HttpError::NotFound) => continue,
                Err(HttpError::PermissionDenied(m)) => {
                    return Err(ProviderError::PermissionDenied(m));
                }
                Err(HttpError::Timeout) => return Err(ProviderError::Timeout),
                Err(_) => continue,
            }
        }
        Ok(Vec::new())
    }

    fn inspect_all(&self, budget: Duration) -> Result<Vec<ContainerDetail>, ProviderError> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let deadline = Instant::now() + budget;
        let mut last_perm_err: Option<ProviderError> = None;

        for cand in &self.candidates {
            if !cand.path.exists() {
                continue;
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(ProviderError::Timeout);
            };
            let containers_bytes = match unix_get_json(&cand.path, "/containers/json", rem) {
                Ok(b) => b,
                Err(HttpError::NotFound) => continue,
                Err(HttpError::PermissionDenied(m)) => {
                    last_perm_err = Some(ProviderError::PermissionDenied(m));
                    continue;
                }
                Err(HttpError::Timeout) => return Err(ProviderError::Timeout),
                Err(_) => continue,
            };

            let summaries: Vec<ContainerSummary> = serde_json::from_slice(&containers_bytes)
                .map_err(|e| ProviderError::Protocol(e.to_string()))?;
            if summaries.is_empty() {
                return Ok(Vec::new());
            }

            let ids: Vec<String> = summaries.into_iter().take(64).map(|c| c.id).collect();
            let cursor = AtomicUsize::new(0);
            let out = std::sync::Mutex::new(Vec::new());
            let workers = ids.len().clamp(1, 4);

            std::thread::scope(|scope| {
                for _ in 0..workers {
                    let sock_path = &cand.path;
                    let rlabel = cand.runtime_label;
                    let ids_ref = &ids;
                    let cursor_ref = &cursor;
                    let out_ref = &out;
                    scope.spawn(move || {
                        loop {
                            if Instant::now() >= deadline {
                                break;
                            }
                            let i = cursor_ref.fetch_add(1, Ordering::Relaxed);
                            let Some(cid) = ids_ref.get(i) else {
                                break;
                            };
                            if let Ok(detail) =
                                fetch_full_container(sock_path, rlabel, cid, deadline)
                            {
                                out_ref.lock().unwrap().push(detail);
                            }
                        }
                    });
                }
            });

            let mut list = out.into_inner().unwrap();
            list.sort_by(|a, b| a.name.cmp(&b.name));
            return Ok(list);
        }

        if let Some(err) = last_perm_err {
            return Err(err);
        }
        Ok(Vec::new())
    }
}

fn fetch_full_container(
    sock_path: &Path,
    runtime_label: &str,
    container_id: &str,
    deadline: Instant,
) -> Result<ContainerDetail, ProviderError> {
    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
        return Err(ProviderError::Timeout);
    };
    let inspect_url = format!("/containers/{container_id}/json");
    let inspect_bytes = unix_get_json(sock_path, &inspect_url, rem).map_err(|e| match e {
        HttpError::Timeout => ProviderError::Timeout,
        HttpError::PermissionDenied(m) => ProviderError::PermissionDenied(m),
        other => ProviderError::Transport(format!("{:?}", other)),
    })?;

    let inspect: ContainerInspect = serde_json::from_slice(&inspect_bytes)
        .map_err(|e| ProviderError::Protocol(e.to_string()))?;

    let mut detail = build_container_detail(runtime_label, inspect);

    // 若因沙箱隔离或无 root 权限导致宿主机 /proc 未能查出内部进程，且仍有时间余量，回退调 /top API
    if detail.internal_processes.is_empty()
        && detail.status == "running"
        && let Some(rem2) = deadline.checked_duration_since(Instant::now())
    {
        let top_url = format!("/containers/{}/top", detail.full_id);
        if let Ok(top_bytes) = unix_get_json(sock_path, &top_url, rem2)
            && let Ok(top) = serde_json::from_slice::<ContainerTop>(&top_bytes)
        {
            detail.internal_processes = parse_container_top(top);
        }
    }

    Ok(detail)
}
