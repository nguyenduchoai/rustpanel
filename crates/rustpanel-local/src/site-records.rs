use chrono::{DateTime, Utc};
use mpn_protocol::{local_site, SiteConfig, SslMode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Action {
    Create,
    Redeploy,
    Update,
    Delete,
    EnableHttps,
    Start,
    Stop,
    Restart,
}

impl Action {
    pub(super) fn parse(s: &str) -> Option<Self> {
        match s {
            "redeploy" => Some(Self::Redeploy),
            "enable-https" => Some(Self::EnableHttps),
            "start" => Some(Self::Start),
            "stop" => Some(Self::Stop),
            "restart" => Some(Self::Restart),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Progress {
    Queued,
    Offline,
    Busy,
    Waiting,
    Interrupted,
    Closed,
    InvalidReceipt,
    Running,
    Stopped,
    Removed,
    Failed,
    HostConflict,
    HealthFailed,
    SourceFailed,
    WorktreeChanged,
    RuntimeFailed,
    ImportStorage,
    ImportData,
    CertificateFailed,
}

impl Progress {
    pub(super) fn pending(self) -> bool {
        matches!(
            self,
            Self::Queued | Self::Offline | Self::Busy | Self::Waiting
        )
    }

    pub(super) fn unresolved(self) -> bool {
        self.pending()
            || matches!(
                self,
                Self::Interrupted | Self::Closed | Self::InvalidReceipt
            )
    }

    pub(super) fn status(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Removed => "removed",
            s if s.pending() => "pending",
            s if s.unresolved() => "unknown",
            _ => "failed",
        }
    }

    pub(super) fn message(self) -> &'static str {
        match self {
            Self::Queued => "Đã lưu yêu cầu triển khai hoặc điều khiển site.",
            Self::Offline => "Chưa kết nối được root helper. Panel sẽ kiểm tra lại.",
            Self::Busy => "Root helper đang xử lý. Panel đang chờ biên nhận.",
            Self::Waiting => "Đang chờ kết quả được root helper ghi nhận.",
            Self::Interrupted => "Root helper bị ngắt khi thực hiện. Cần đối chiếu site và biên nhận trên VPS.",
            Self::Closed => "Biên nhận đã đóng trước khi có kết quả. Cần đối chiếu trạng thái trên VPS.",
            Self::InvalidReceipt => "Biên nhận thiếu kết quả phù hợp. Cần kiểm tra root helper và trạng thái site.",
            Self::Running => "Root helper đã xác minh vhost và phản hồi HTTP của site.",
            Self::Stopped => "Root helper đã xác nhận dừng site.",
            Self::Removed => "Root helper đã xoá website khỏi VPS.",
            Self::Failed => "Root helper thực hiện không thành công. Dùng mã thao tác để tra biên nhận trên VPS.",
            Self::HostConflict => "Tên, tài khoản, vhost hoặc cổng đã được sử dụng trên VPS. Xem biên nhận để xác định mục bị trùng.",
            Self::HealthFailed => "Site chưa vượt qua kiểm tra HTTP. Kiểm tra nội dung, dịch vụ ứng dụng và tên miền.",
            Self::WorktreeChanged => "Mã nguồn trên VPS khác với nhánh triển khai. Kiểm tra thay đổi tại chỗ và lịch sử Git trước khi triển khai lại.",
            Self::SourceFailed => "Không đồng bộ được mã nguồn. Kiểm tra URL kho Git, quyền đọc và nhánh đã chọn.",
            Self::ImportStorage => "Kiểm tra dung lượng trống, đường dẫn sao lưu và volume của website trên VPS đích.",
            Self::ImportData => "Bản sao hoặc cơ sở dữ liệu chưa vượt qua kiểm tra khi khôi phục. Xem biên nhận trên VPS đích.",
            Self::CertificateFailed => "Chưa cấp được chứng chỉ. Kiểm tra DNS của từng tên miền và đường vào cổng 80 trên VPS đích.",
            Self::RuntimeFailed => "Không khởi chạy được runtime hoặc dịch vụ. Kiểm tra nhật ký trên VPS.",
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Operation {
    pub id: Uuid,
    pub request_key: Option<Uuid>,
    pub action: Action,
    pub claim: bool,
    pub progress: Progress,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_config: Option<SiteConfig>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub purge_files: bool,
}

impl Operation {
    pub(super) fn new(action: Action, request_key: Option<Uuid>, claim: bool) -> Self {
        // HTTP request keys belong to clients. Only the panel chooses IDs in the shared
        // privileged receipt namespace, which may also contain unrelated Cloud operations.
        Self {
            id: Uuid::new_v4(),
            request_key,
            action,
            claim,
            progress: Progress::Queued,
            updated_at: Utc::now(),
            target_config: None,
            purge_files: false,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    pub owner_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_job: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<mpn_protocol::backup::RecoverySnapshot>,
    pub config: SiteConfig,
    pub operations: Vec<Operation>,
}

impl Entry {
    pub(super) fn last(&self) -> &Operation {
        self.operations
            .last()
            .expect("validated site always has a creation operation")
    }

    pub(super) fn deployed(&self) -> bool {
        self.operations.iter().any(|o| {
            matches!(o.action, Action::Create | Action::Redeploy) && o.progress == Progress::Running
        })
    }

    pub(super) fn supports_backup(&self) -> bool {
        self.deployed()
            && (self.import_job.is_some()
                || matches!(
                    self.config.runtime,
                    mpn_protocol::RuntimeConfig::Static { .. }
                        | mpn_protocol::RuntimeConfig::Proxy { .. }
                ))
    }

    pub(super) fn summary(&self, op: &Operation) -> SiteSummary {
        let (memory_mb, spa_fallback, pass_websocket) = match &self.config.runtime {
            mpn_protocol::RuntimeConfig::Static { spa_fallback } => {
                (None, Some(*spa_fallback), None)
            }
            mpn_protocol::RuntimeConfig::Proxy { pass_websocket, .. } => {
                (None, None, Some(*pass_websocket))
            }
            mpn_protocol::RuntimeConfig::Node { memory_mb, .. }
            | mpn_protocol::RuntimeConfig::Python { memory_mb, .. }
            | mpn_protocol::RuntimeConfig::Go { memory_mb, .. }
            | mpn_protocol::RuntimeConfig::Rust { memory_mb, .. } => (Some(*memory_mb), None, None),
            mpn_protocol::RuntimeConfig::Php { .. } => (None, None, None),
        };
        let git_repo_url = self
            .config
            .codebase
            .git_repo_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let git_branch = git_repo_url
            .as_ref()
            .map(|_| self.config.codebase.git_branch.clone());
        let (node_package_manager, node_build_script) = match &self.config.runtime {
            mpn_protocol::RuntimeConfig::Node {
                package_manager,
                build_script,
                ..
            } => (Some(package_manager.clone()), build_script.clone()),
            _ => (None, None),
        };
        SiteSummary {
            name: self.config.name.clone(),
            hostname: self.config.hostnames[0].clone(),
            hostnames: self.config.hostnames.clone(),
            runtime: self.config.runtime.kind_label(),
            root_dir: if self.recovery.is_some() {
                format!("/srv/rustpanel-recovered/{}/web", self.config.name)
            } else if self.import_job.is_some() {
                format!("/var/lib/mpn/imported-sites/{}/web", self.config.name)
            } else {
                self.config.root_dir.clone()
            },
            imported: self.import_job.is_some(),
            ssl_mode: self.config.ssl_mode.clone(),
            nginx_options: self.config.nginx_options.clone(),
            memory_mb,
            git_repo_url,
            git_branch,
            node_package_manager,
            node_build_script,
            spa_fallback,
            pass_websocket,
            status: op.progress.status(),
            message: op.progress.message(),
            last_action: op.action,
            operation_id: op.id,
            updated_at: op.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SiteSummary {
    pub name: String,
    pub hostname: String,
    pub hostnames: Vec<String>,
    pub runtime: &'static str,
    pub root_dir: String,
    pub imported: bool,
    pub ssl_mode: SslMode,
    pub nginx_options: mpn_protocol::SiteNginxOptions,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_repo_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_package_manager: Option<mpn_protocol::NodePackageManager>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_build_script: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spa_fallback: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pass_websocket: Option<bool>,
    pub status: &'static str,
    pub message: &'static str,
    last_action: Action,
    pub operation_id: Uuid,
    pub updated_at: DateTime<Utc>,
}

impl SiteSummary {
    pub(crate) fn last_action_name(&self) -> &'static str {
        match self.last_action {
            Action::Create => "create",
            Action::Redeploy => "redeploy",
            Action::Update => "update",
            Action::Delete => "delete",
            Action::EnableHttps => "enable-https",
            Action::Start => "start",
            Action::Stop => "stop",
            Action::Restart => "restart",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registry {
    pub version: u8,
    pub installation_id: Uuid,
    pub sites: BTreeMap<String, Entry>,
    // Omitting the default preserves the checksum of registries written by v0.2.x.
    #[serde(
        default,
        skip_serializing_if = "crate::settings::Inbox::unchanged_since_install"
    )]
    pub inbox: crate::settings::Inbox,
}

impl Registry {
    pub(super) fn by_request(&self, key: Option<Uuid>) -> Option<(&Entry, &Operation)> {
        let key = key?;
        self.sites.values().find_map(|site| {
            site.operations
                .iter()
                .find(|op| op.request_key == Some(key))
                .map(|op| (site, op))
        })
    }

    pub(super) fn valid(&self, installation: Uuid) -> bool {
        if self.version != 1 || self.installation_id != installation {
            return false;
        }
        let (mut owners, mut hosts, mut ports) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let (mut operations, mut requests) = (BTreeSet::new(), BTreeSet::new());
        self.sites.iter().all(|(name, entry)| {
            let site = &entry.config;
            name == &site.name
                && local_site::validate(site).is_ok()
                && !entry.owner_id.is_nil()
                && owners.insert(entry.owner_id)
                && entry
                    .recovery
                    .as_ref()
                    .is_none_or(|source| source.valid() && entry.import_job.is_none())
                && entry.import_job.is_none_or(|job| {
                    !job.is_nil()
                        && entry.operations.first().and_then(|op| op.request_key) == Some(job)
                })
                && site.hostnames.iter().all(|h| hosts.insert(h))
                && local_site::service_port(site).is_none_or(|p| ports.insert(p))
                && !entry.operations.is_empty()
                && entry.operations.iter().enumerate().all(|(n, op)| {
                    (op.action == Action::Create) == (n == 0)
                        && (!op.claim || matches!(op.action, Action::Create | Action::Redeploy))
                        && (op.action != Action::Create || op.claim)
                        && !op.id.is_nil()
                        && operations.insert(op.id)
                        && op
                            .request_key
                            .is_none_or(|k| !k.is_nil() && requests.insert(k))
                        && (n + 1 == entry.operations.len() || !op.progress.unresolved())
                        && (op.progress != Progress::Stopped || op.action == Action::Stop)
                        && (op.progress != Progress::Removed || op.action == Action::Delete)
                        && (op.progress != Progress::Running
                            || !matches!(op.action, Action::Stop | Action::Delete))
                        && op
                            .target_config
                            .as_ref()
                            .is_none_or(|cfg| cfg.name == *name && local_site::validate(cfg).is_ok())
                })
        })
    }
}
