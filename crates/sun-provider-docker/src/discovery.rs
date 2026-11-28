#![forbid(unsafe_code)]

use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct SocketCandidate {
    pub runtime_label: &'static str,
    pub path: PathBuf,
}

/// 按优先级发现宿主机上可能存在的 Docker / Podman (含 Rootless) Unix Socket
pub fn discover_runtime_sockets() -> Vec<SocketCandidate> {
    let mut list = Vec::new();

    if let Ok(host) = std::env::var("DOCKER_HOST") {
        if let Some(p) = host.strip_prefix("unix://") {
            list.push(SocketCandidate {
                runtime_label: "docker",
                path: PathBuf::from(p),
            });
        }
    }

    // 标准 rootful Docker & Podman
    list.push(SocketCandidate {
        runtime_label: "docker",
        path: PathBuf::from("/var/run/docker.sock"),
    });
    list.push(SocketCandidate {
        runtime_label: "docker",
        path: PathBuf::from("/run/docker.sock"),
    });
    list.push(SocketCandidate {
        runtime_label: "podman",
        path: PathBuf::from("/run/podman/podman.sock"),
    });

    // Rootless Docker / Rootless Podman (/run/user/<uid>/...)
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let base = PathBuf::from(xdg);
        list.push(SocketCandidate {
            runtime_label: "docker-rootless",
            path: base.join("docker.sock"),
        });
        list.push(SocketCandidate {
            runtime_label: "podman-rootless",
            path: base.join("podman/podman.sock"),
        });
    }

    #[cfg(target_os = "linux")]
    {
        let uid = rustix::process::getuid().as_raw();
        let user_run = PathBuf::from(format!("/run/user/{uid}"));
        list.push(SocketCandidate {
            runtime_label: "docker-rootless",
            path: user_run.join("docker.sock"),
        });
        list.push(SocketCandidate {
            runtime_label: "podman-rootless",
            path: user_run.join("podman/podman.sock"),
        });
    }

    // 去重保留顺序
    let mut seen = std::collections::HashSet::new();
    list.retain(|c| seen.insert(c.path.clone()));
    list
}
