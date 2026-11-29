#![forbid(unsafe_code)]

use std::fmt;
use std::time::Duration;
use sun_model::{ContainerDetail, InitServiceDetail, ProcessDetail, SocketEndpoint};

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

/// 外部容器运行时适配器边界（Docker / Podman / Containerd / K8s 等）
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

    fn inspect_by_name(
        &self,
        name: &str,
        budget: Duration,
    ) -> Result<Vec<ContainerDetail>, ProviderError>;

    /// 全机快照模式：并发拉取运行中容器详情（受时间预算约束）
    fn inspect_all(&self, _budget: Duration) -> Result<Vec<ContainerDetail>, ProviderError> {
        Ok(Vec::new())
    }

    fn fetch_logs(
        &self,
        _container_id: &str,
        _tail: usize,
        _budget: Duration,
    ) -> Result<Vec<String>, ProviderError> {
        Ok(Vec::new())
    }
}

/// 服务管理 / Init 系统适配器边界（Systemd / OpenRC / Runit）
pub trait InitProvider: Send + Sync {
    fn name(&self) -> &'static str;

    fn might_handle(&self, process: &ProcessDetail) -> bool;

    fn inspect(
        &self,
        process: &ProcessDetail,
        include_logs: bool,
        tail: usize,
        budget: Duration,
    ) -> Result<Option<(InitServiceDetail, Vec<String>)>, ProviderError>;
}
