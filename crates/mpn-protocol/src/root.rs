//! Giao thức giữa `mpn-agent` (user thường `mpn-agent`) và `mpn-root` (root) qua Unix Socket.
//!
//! Nguyên tắc tách quyền: Agent KHÔNG được gửi `ExecutionPlan` hay đường dẫn/lệnh tuỳ ý.
//! Agent chỉ gửi yêu cầu cấp cao (SiteConfig, SecurityOp...). `mpn-root` tự kiểm tra lại
//! (`SiteConfig::validate`, `SecurityOp::validate`) rồi tự sinh kế hoạch thực thi.

use crate::security::SecurityOp;
use crate::site::SiteConfig;
use serde::{Deserialize, Serialize};

/// Giới hạn kích thước 1 yêu cầu JSON trên socket (hỗ trợ upload tệp / ZIP tới 24 MiB base64).
pub const ROOT_SOCKET_MAX_REQUEST_BYTES: usize = 36 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RootRequest {
    Ping,
    BackupTargets,
    BackupProfile {
        op: crate::backup::BackupProfileOp,
    },
    RecoveryCatalog { profile: String },
    ValidateRecoverySource {source:crate::backup::RecoverySnapshot,target:String},
    RecoverLocalSite { site: SiteConfig, source: crate::backup::RecoverySnapshot },
    QueryBackupJob {
        operation_id: uuid::Uuid,
    },
    BackupSnapshots {
        profile: String,
        site: String,
        owner_id: uuid::Uuid,
    },
    BackupJob {
        operation_id: uuid::Uuid,
        profile: String,
        site: SiteConfig,
        owner_id: uuid::Uuid,
        action: crate::BackupAction,
    },
    SiteOperation {
        operation_id: uuid::Uuid,
        command: Box<RootRequest>,
    },
    /// A local panel can only mutate sites it registered under this durable ownership ID.
    LocalSiteCommand {
        owner_id: uuid::Uuid,
        create: bool,
        command: Box<RootRequest>,
    },
    /// Legacy root helpers must reject Git deploys before updating the serving checkout.
    StagedGitOperation {
        operation_id: uuid::Uuid,
        command: Box<RootRequest>,
    },
    /// Older helpers reject this envelope before touching the service unit.
    PrivateEnvironmentOperation {
        operation_id: uuid::Uuid,
        command: Box<RootRequest>,
    },
    CloseOperation {
        operation_id: uuid::Uuid,
    },
    QueryOperation {
        operation_id: uuid::Uuid,
    },
    QueryOperationLogs {
        operation_id: uuid::Uuid,
    },
    ListSiteReleases {
        site: SiteConfig,
        #[serde(default)]
        owner_id: Option<uuid::Uuid>,
    },
    RollbackSiteRelease {
        site: SiteConfig,
        generation: String,
        #[serde(default)]
        owner_id: Option<uuid::Uuid>,
    },
    DeploySite {
        site: SiteConfig,
        #[serde(default)]
        dotenv_content: Option<String>,
        #[serde(default)]
        dotenv_expected_sha256: Option<String>,
    },
    /// Restore only this local registration's staged migration. The helper derives all paths
    /// from the job UUID and never accepts a compose definition, executable or host path.
    ImportLocalSite {
        site: SiteConfig,
        job_id: uuid::Uuid,
    },
    RemoveSite {
        site: SiteConfig,
        purge_files: bool,
    },
    ControlSiteService {
        site: SiteConfig,
        action: crate::tunnel::ServiceAction,
    },
    WriteSiteFile {
        site: SiteConfig,
        rel_path: String,
        content: String,
        permissions: String,
        restart_service: bool,
    },
    DeleteSiteFile {
        site: SiteConfig,
        rel_path: String,
    },
    ListSiteFiles {
        site: SiteConfig,
        rel_dir: String,
        #[serde(default)]
        owner_id: Option<uuid::Uuid>,
    },
    ReadSiteFile {
        site: SiteConfig,
        rel_path: String,
        #[serde(default)]
        owner_id: Option<uuid::Uuid>,
    },
    MkdirSiteDir {
        site: SiteConfig,
        rel_path: String,
        #[serde(default)]
        owner_id: Option<uuid::Uuid>,
    },
    RenameSiteEntry {
        site: SiteConfig,
        from_path: String,
        to_path: String,
        #[serde(default)]
        owner_id: Option<uuid::Uuid>,
    },
    UploadSiteFile {
        site: SiteConfig,
        rel_path: String,
        content_base64: String,
        permissions: String,
        #[serde(default)]
        owner_id: Option<uuid::Uuid>,
    },
    ExtractSiteZip {
        site: SiteConfig,
        rel_path: String,
        dest_dir: String,
        #[serde(default)]
        owner_id: Option<uuid::Uuid>,
    },
    DownloadSiteFile {
        site: SiteConfig,
        rel_path: String,
        #[serde(default)]
        owner_id: Option<uuid::Uuid>,
    },
    CompressSiteZip {
        site: SiteConfig,
        source_paths: Vec<String>,
        archive_path: String,
        #[serde(default)]
        owner_id: Option<uuid::Uuid>,
    },
    CopySiteEntry {
        site: SiteConfig,
        from_path: String,
        to_path: String,
        #[serde(default)]
        owner_id: Option<uuid::Uuid>,
    },
    SearchSiteFiles {
        site: SiteConfig,
        query: String,
        #[serde(default)]
        owner_id: Option<uuid::Uuid>,
    },
    InstallSiteSsl {
        site: SiteConfig,
        cert_pem: String,
        key_pem: String,
        #[serde(default)]
        owner_id: Option<uuid::Uuid>,
    },
    InspectSiteSsl {
        site_name: String,
        ssl_mode: crate::SslMode,
    },
    SiteDeployKey {
        site: SiteConfig,
        #[serde(default)]
        owner_id: Option<uuid::Uuid>,
        #[serde(default)]
        generate: bool,
        #[serde(default)]
        rotate: bool,
    },
    SiteLogs {
        site: SiteConfig,
        log_kind: SiteLogKind,
        tail: usize,
        #[serde(default)]
        owner_id: Option<uuid::Uuid>,
    },
    Database {
        op: crate::database::DatabaseOp,
    },
    Cron {
        op: crate::cron::CronOp,
    },
    ListRuntimes,
    SecurityTriage,
    Security {
        op: SecurityOp,
    },
    /// Trạng thái Docker Engine (chỉ root đọc được `/var/run/docker.sock`)
    DockerInspect {
        include_images: bool,
    },
    Docker {
        op: crate::docker::DockerOp,
    },
    InstallRuntime {
        runtime_label: String,
    },
    ControlHostService {
        unit: String,
        action: HostServiceAction,
    },
    CloudflareTunnel {
        op: crate::cloudflare::CloudflareTunnelOp,
    },
    System {
        op: crate::system::SystemOp,
    },
    UpdateAgent {
        download_url: String,
        expected_sha256: String,
        target_version: String,
    },
}

/// Loại nhật ký của website cần đọc trên VPS.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SiteLogKind {
    Service,
    NginxError,
    NginxAccess,
    PhpFpm,
}

/// Thao tác điều khiển dịch vụ hệ thống (Nginx, PHP-FPM, MariaDB, PostgreSQL, MongoDB, Redis, Docker).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HostServiceAction {
    Start,
    Stop,
    Restart,
    Reload,
    Logs { tail: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RootResponse {
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub logs: Vec<String>,
    #[serde(default)]
    pub data: Option<serde_json::Value>,
}

impl RootResponse {
    pub fn ok(message: impl Into<String>) -> Self {
        Self {
            ok: true,
            message: message.into(),
            ..Default::default()
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: message.into(),
            ..Default::default()
        }
    }
}
