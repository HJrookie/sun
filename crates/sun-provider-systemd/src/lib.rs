#![forbid(unsafe_code)]

pub mod openrc;
pub mod systemd;

use std::time::Duration;
use sun_core::traits::{InitProvider, ProviderError};
use sun_model::{InitServiceDetail, OriginKind, ProcessDetail};

#[derive(Debug, Default)]
pub struct LinuxInitProvider;

impl LinuxInitProvider {
    pub fn new() -> Self {
        Self
    }
}

impl InitProvider for LinuxInitProvider {
    fn name(&self) -> &'static str {
        "systemd/openrc"
    }

    fn might_handle(&self, process: &ProcessDetail) -> bool {
        matches!(process.origin, OriginKind::SystemdService { .. })
            || std::path::Path::new("/run/openrc/started").exists()
    }

    fn inspect(
        &self,
        process: &ProcessDetail,
        include_logs: bool,
        tail: usize,
        budget: Duration,
    ) -> Result<Option<(InitServiceDetail, Vec<String>)>, ProviderError> {
        if let OriginKind::SystemdService { unit } = &process.origin
            && let Some(detail) = systemd::inspect_systemd_unit(unit)
        {
            let logs = if include_logs {
                systemd::fetch_journal_logs(unit, tail, budget)
            } else {
                Vec::new()
            };
            return Ok(Some((detail, logs)));
        }

        if let Some(openrc_detail) = openrc::detect_openrc_service(process) {
            return Ok(Some((openrc_detail, Vec::new())));
        }

        Ok(None)
    }
}
