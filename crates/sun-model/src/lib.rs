#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum TargetQuery {
    AutoNumeric(u32),
    Port(u16),
    Pid(u32),
    Path(String),
    Name(String),
    Snapshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SocketProto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SocketEndpoint {
    pub proto: SocketProto,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub state: u8,
    pub uid: u32,
    pub inode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OriginKind {
    SystemdService { unit: String },
    ContainerScope { runtime: String, hint: String },
    UserSession,
    HostInitOrManual,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LineageNode {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub cmdline: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessVitals {
    pub state: char,
    pub rss_bytes: Option<u64>,
    pub swap_bytes: Option<u64>,
    pub threads: Option<u32>,
    pub uptime_secs: Option<u64>,
    pub fd_open: Option<u32>,
    pub fd_soft_limit: Option<u64>,
    pub fd_hard_limit: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EnvVarEntry {
    pub key: String,
    pub value: String,
    pub masked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LocalPeerService {
    pub pid: u32,
    pub comm: String,
    pub origin: OriginKind,
    pub container_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PeerEndpoint {
    pub proto: SocketProto,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub active_count: usize,
    pub state_summary: String,
    pub local_peer: Option<LocalPeerService>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetworkContext {
    pub listening: Vec<SocketEndpoint>,
    pub inbound_active_count: usize,
    pub outbound_peers: Vec<PeerEndpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InitServiceDetail {
    pub manager: String,
    pub unit: String,
    pub description: Option<String>,
    pub unit_file: Option<String>,
    pub exec_start: Option<String>,
    pub restart_policy: Option<String>,
    pub active_state: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PortMapping {
    pub host_ip: String,
    pub host_port: u16,
    pub container_port: u16,
    pub proto: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VolumeMount {
    pub mount_type: String,
    pub source: String,
    pub destination: String,
    pub rw: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ComposeMeta {
    pub project: Option<String>,
    pub service: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContainerProcessSummary {
    pub host_pid: u32,
    pub comm: String,
    pub cmdline: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
    pub aggregate_rss_bytes: Option<u64>,
    pub network: Option<NetworkContext>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_logs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
    pub collapsed_worker_pids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_fds: Vec<String>,
    pub vitals: Option<ProcessVitals>,
    pub network: Option<NetworkContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init_service: Option<InitServiceDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_logs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_vars: Vec<EnvVarEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DisambiguationCandidate {
    pub pid: Option<u32>,
    pub container_name: Option<String>,
    pub label: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DiagnosticHint {
    PermissionDeniedProcesses {
        skipped_count: usize,
    },
    SocketSubsystemFallback {
        reason: String,
    },
    ProviderWarning {
        provider: String,
        message: String,
    },
    EnrichmentTimeout {
        budget_ms: u64,
    },
    SameNumberPidExists {
        pid: u32,
    },
    AmbiguousMatches {
        total: usize,
        candidates: Vec<DisambiguationCandidate>,
    },
    HighFdPressure {
        pid: u32,
        comm: String,
        fd_open: u32,
        fd_limit: u64,
        percent: u8,
    },
    ProcessStateAnomaly {
        pid: u32,
        comm: String,
        state: char,
        description: String,
    },
    HostCpuSteal {
        /// 十分之一百分比（例如 142 代表 14.2%），保持整数 Eq/Hash 精确性
        steal_tenths: u16,
    },
    PublicDatabaseExposure {
        proto: SocketProto,
        port: u16,
        service_hint: String,
    },
    LoopbackOnlyBind {
        proto: SocketProto,
        port: u16,
    },
    NonLinuxHost,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PhaseTimings {
    pub sock_diag_us: u64,
    pub proc_scan_us: u64,
    pub enrich_us: u64,
    pub topology_us: u64,
    pub provider_us: u64,
    pub total_us: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EcosystemReport {
    pub schema_version: u32,
    pub query: String,
    pub sockets: Vec<SocketEndpoint>,
    pub processes: Vec<ProcessDetail>,
    pub containers: Vec<ContainerDetail>,
    pub hints: Vec<DiagnosticHint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_steal_tenths: Option<u16>,
    pub timings: PhaseTimings,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HostMemoryInfo {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HostSystemInfo {
    pub hostname: Option<String>,
    pub os_pretty: Option<String>,
    pub kernel_release: Option<String>,
    pub arch: String,
    pub uptime_secs: Option<u64>,
    pub load_avg: Option<[String; 3]>,
    pub cpu_cores: Option<u32>,
    pub cpu_steal_tenths: Option<u16>,
    pub memory: Option<HostMemoryInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SnapshotServiceEntry {
    pub id: String,
    pub pid: Option<u32>,
    pub comm: String,
    pub cmdline: String,
    pub origin: OriginKind,
    pub unit: Option<String>,
    pub container_id: Option<String>,
    pub container_name: Option<String>,
    pub worker_count: usize,
    pub ports: Vec<SocketEndpoint>,
    pub inbound_active_count: usize,
    pub outbound_peers: Vec<PeerEndpoint>,
    pub rss_bytes: Option<u64>,
    pub threads: Option<u32>,
    pub uptime_secs: Option<u64>,
    pub fd_open: Option<u32>,
    pub fd_soft_limit: Option<u64>,
    pub fd_percent_tenths: Option<u16>,
    pub exe_deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HostSnapshot {
    pub schema_version: u32,
    pub report_kind: String,
    pub generated_at_epoch_s: u64,
    pub system: HostSystemInfo,
    pub services: Vec<SnapshotServiceEntry>,
    pub containers: Vec<ContainerDetail>,
    pub hints: Vec<DiagnosticHint>,
    pub timings: PhaseTimings,
}
