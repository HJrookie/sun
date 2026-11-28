#![forbid(unsafe_code)]

use std::time::Duration;
use sun_model::ProcessDetail;

#[derive(Debug, Clone)]
pub struct EnrichedRuntime {
    pub provider_name: &'static str,
    pub summary: String,
}

/// 外部运行时适配器边界（如 Docker / Containerd / Podman）
pub trait RuntimeProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn matches(&self, proc_detail: &ProcessDetail) -> bool;
    fn inspect(&self, proc_detail: &ProcessDetail, budget: Duration) -> Option<EnrichedRuntime>;
}
