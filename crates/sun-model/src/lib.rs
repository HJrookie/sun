#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SocketProto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketEndpoint {
    pub proto: SocketProto,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub state: u8,
    pub uid: u32,
    pub inode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OriginKind {
    SystemdService { unit: String },
    ContainerScope { runtime: String, hint: String },
    UserSession,
    HostInitOrManual,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageNode {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub cmdline: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMapping {
    pub host_ip: String,
    pub host_port: u16,
    pub container_port: u16,
    pub proto: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMount {
    pub mount_type: String,
    pub source: String,
    pub destination: String,
    pub rw: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposeMeta {
    pub project: Option<String>,
    pub service: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerProcessSummary {
    pub host_pid: u32,
    pub comm: String,
    pub cmdline: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerDetail {
    pub runtime: String,
    pub id: String,
    pub full_id: String,
    pub name: String,
    pub image: String,
    pub status: String,
    pub health: Option<String>,
    pub compose: Option<ComposeMeta>,
    pub ports: Vec<PortMapping>,
    pub mounts: Vec<VolumeMount>,
    pub entrypoint_cmd: String,
    pub init_host_pid: Option<u32>,
    pub internal_processes: Vec<ContainerProcessSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessDetail {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub euid: u32,
    pub comm: String,
    pub cmdline: String,
    pub exe: Option<String>,
    pub exe_deleted: bool,
    pub cwd: Option<String>,
    pub cgroup_raw: Vec<String>,
    pub origin: OriginKind,
    pub lineage: Vec<LineageNode>,
    pub container_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DiagnosticHint {
    PermissionDeniedProcesses { skipped_count: usize },
    SocketSubsystemFallback { reason: String },
    ProviderWarning { provider: String, message: String },
    EnrichmentTimeout { budget_ms: u64 },
    NonLinuxHost,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseTimings {
    pub sock_diag_us: u64,
    pub proc_scan_us: u64,
    pub enrich_us: u64,
    pub provider_us: u64,
    pub total_us: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcosystemReport {
    pub schema_version: u32,
    pub query: String,
    pub sockets: Vec<SocketEndpoint>,
    pub processes: Vec<ProcessDetail>,
    pub containers: Vec<ContainerDetail>,
    pub hints: Vec<DiagnosticHint>,
    pub timings: PhaseTimings,
}
