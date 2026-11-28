#![forbid(unsafe_code)]

use std::fmt;
use std::time::Duration;
use sun_model::{ContainerDetail, ProcessDetail, SocketEndpoint};

#[derive(Debug, Clone)]
pub struct ProbeInput {
    pub process: ProcessDetail,
    pub sockets: Vec<SocketEndpoint>,
}

#[derive(Debug, Clone)]
pub enum ProviderError {
    PermissionDenied(String),
    Timeout,
    Transport(String),
    Protocol(String),
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionDenied(m) => write!(f, "permission denied: {m}"),
            Self::Timeout => write!(f, "timed out"),
            Self::Transport(m) => write!(f, "transport error: {m}"),
            Self::Protocol(m) => write!(f, "protocol error: {m}"),
        }
    }
}

/// 外部运行时适配器边界（Docker / Podman / Containerd / K8s 等）
pub trait RuntimeProvider: Send + Sync {
    fn name(&self) -> &'static str;

    fn might_handle(&self, input: &ProbeInput) -> bool;

    fn inspect_process(
        &self,
        input: &ProbeInput,
        budget: Duration,
    ) -> Result<Option<ContainerDetail>, ProviderError>;

    fn inspect_by_sockets(
        &self,
        sockets: &[SocketEndpoint],
        budget: Duration,
    ) -> Result<Vec<ContainerDetail>, ProviderError>;

    /// 按名称/镜像/Compose 标签模糊检索容器
    fn inspect_by_name(
        &self,
        name: &str,
        budget: Duration,
    ) -> Result<Vec<ContainerDetail>, ProviderError>;
}
