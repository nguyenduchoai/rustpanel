use crate::docker::DockerEngineStatus;
use crate::plan::ExecutionPlan;
use crate::security::{SecurityOp, SecurityPosture};
use crate::site::SiteConfig;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeTelemetry {
    pub cpu_usage_percent: f32,
    pub ram_used_mb: u64,
    pub ram_total_mb: u64,
    pub disk_used_gb: f32,
    pub disk_total_gb: f32,
    pub load_avg_1m: f32,
    #[serde(default)]
    pub load_avg_5m: f32,
    #[serde(default)]
    pub load_avg_15m: f32,
    #[serde(default)]
    pub swap_used_mb: u64,
    #[serde(default)]
    pub swap_total_mb: u64,
    #[serde(default)]
    pub net_rx_kb_s: f32,
    #[serde(default)]
    pub net_tx_kb_s: f32,
    #[serde(default)]
    pub disk_read_kb_s: f32,
    #[serde(default)]
    pub disk_write_kb_s: f32,
    pub os_distro: String,
    pub arch: String,
    pub kernel_version: String,
    pub uptime_seconds: u64,
    pub installed_runtimes: Vec<String>,
    #[serde(default)]
    pub docker: Option<DockerEngineStatus>,
    #[serde(default)]
    pub security: Option<SecurityPosture>,
    pub timestamp: DateTime<Utc>,
}

/// Gói tin do `mpn-agent` trên VPS gửi ngược về `mpn-cloud` qua WebSocket Reverse Tunnel
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentToCloudMessage {
    Register {
        node_id: String,
        enroll_token: String,
        agent_version: String,
        #[serde(default)]
        site_operations_v1: bool,
        #[serde(default)]
        private_service_environment_v1: bool,
        #[serde(default)]
        staged_git_releases_v1: bool,
        telemetry: NodeTelemetry,
    },
    Heartbeat {
        node_id: String,
        telemetry: NodeTelemetry,
    },
    CommandResponse {
        request_id: Uuid,
        node_id: String,
        success: bool,
        message: String,
        plan: Option<ExecutionPlan>,
        #[serde(default)]
        data: Option<serde_json::Value>,
    },
}

/// Gói tin điều khiển từ `mpn-cloud` đẩy xuống `mpn-agent` qua Reverse Tunnel (VPS không cần mở port)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CloudToAgentMessage {
    RegisteredAck {
        node_id: String,
        cloud_time: DateTime<Utc>,
    },
    DeploySite {
        request_id: Uuid,
        site: SiteConfig,
        apply_immediately: bool,
        #[serde(default)]
        dotenv_content: Option<String>,
        #[serde(default)]
        dotenv_expected_sha256: Option<String>,
    },
    CloseOperation {
        request_id: Uuid,
        operation_id: Uuid,
    },
    QueryOperation {
        request_id: Uuid,
        operation_id: Uuid,
    },
    ControlSiteService {
        request_id: Uuid,
        site: SiteConfig,
        action: ServiceAction,
    },
    InstallRuntime {
        request_id: Uuid,
        runtime: String,
        version: String,
    },
    /// Lệnh bảo mật (tường lửa, fail2ban, quét mã độc, WAF) — Agent chuyển tiếp tới `mpn-root`
    SecurityCommand {
        request_id: Uuid,
        op: SecurityOp,
    },
    RemoveSite {
        request_id: Uuid,
        site: SiteConfig,
        purge_files: bool,
    },
    WriteSiteFile {
        request_id: Uuid,
        site: SiteConfig,
        rel_path: String,
        content: String,
        permissions: String,
        restart_service: bool,
    },
    DeleteSiteFile {
        request_id: Uuid,
        site: SiteConfig,
        rel_path: String,
    },
    DockerCommand {
        request_id: Uuid,
        op: crate::docker::DockerOp,
    },
    UpdateAgent {
        request_id: Uuid,
        download_url: String,
        expected_sha256: String,
        target_version: String,
    },
    /// Cloud từ chối kết nối (sai enroll token / node không tồn tại) trước khi đóng socket
    AuthError {
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Reload,
}
