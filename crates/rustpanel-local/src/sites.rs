#[path = "site-notifications.rs"]
mod notifications;
#[path = "site-receipts.rs"]
mod receipts;
#[path = "site-records.rs"]
mod records;
#[path = "site-store.rs"]
mod storage;

use mpn_protocol::{local_site, SiteConfig};
pub use records::SiteSummary;
use records::{Action, Entry, Operation, Registry};
use std::{collections::BTreeSet, fmt, path::PathBuf, sync::Mutex};
use storage::Store;
use uuid::Uuid;

#[derive(Debug)]
pub struct SiteError {
    pub status: u16,
    pub message: String,
}

impl SiteError {
    fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
    fn missing() -> Self {
        Self::new(404, "Không tìm thấy site cục bộ.")
    }
    fn key_conflict() -> Self {
        Self::new(409, "Mã yêu cầu đã được dùng cho thao tác khác.")
    }
}

impl fmt::Display for SiteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for SiteError {}

pub struct SiteManager {
    store: Store,
    root_socket: String,
    management_host: String,
    external_port: u16,
    active: Mutex<BTreeSet<Uuid>>,
    health_check: Mutex<Option<std::time::Instant>>,
}

impl SiteManager {
    pub fn new(
        state_dir: PathBuf,
        root_socket: String,
        management_host: String,
        external_port: u16,
    ) -> Result<Self, SiteError> {
        Ok(Self {
            store: Store::open(state_dir)?,
            root_socket,
            management_host: management_host.trim_end_matches('.').to_ascii_lowercase(),
            external_port,
            active: Mutex::new(BTreeSet::new()),
            health_check: Mutex::new(None),
        })
    }

    fn protects_panel(&self, site: &SiteConfig) -> bool {
        site.hostnames.contains(&self.management_host)
            || local_site::service_port(site) == Some(self.external_port)
    }

    pub(crate) fn state_dir(&self) -> &std::path::Path {
        self.store.directory()
    }

    pub(crate) fn read_sites_readonly(
        dir: &std::path::Path,
    ) -> Result<Vec<(Uuid, SiteSummary, SiteConfig)>, SiteError> {
        let state = Store::read_readonly(dir)?;
        Ok(state
            .sites
            .values()
            .map(|entry| {
                (
                    entry.owner_id,
                    entry.summary(entry.last()),
                    entry.config.clone(),
                )
            })
            .collect())
    }

    pub(crate) fn push_ai_event(&self, message: String) {
        let _ = self.store.update(|state| {
            let changed = state
                .inbox
                .push(crate::settings::Category::Server, None, message);
            Ok(((), changed))
        });
    }

    pub(crate) fn site_config(&self, name: &str) -> Result<(Uuid, SiteConfig), SiteError> {
        self.store.read(|registry| {
            let entry = registry.sites.get(name).ok_or_else(SiteError::missing)?;
            Ok((entry.owner_id, entry.config.clone()))
        })
    }

    pub(crate) fn list_configs(&self) -> Result<Vec<(SiteSummary, SiteConfig)>, SiteError> {
        self.store.read(|registry| {
            Ok(registry
                .sites
                .values()
                .map(|entry| (entry.summary(entry.last()), entry.config.clone()))
                .collect())
        })
    }

    pub(crate) fn operation_summary(
        &self,
        name: &str,
        op_id: Uuid,
    ) -> Result<Option<SiteSummary>, SiteError> {
        self.store.read(|registry| {
            Ok(registry.sites.get(name).and_then(|entry| {
                entry
                    .operations
                    .iter()
                    .find(|op| op.id == op_id)
                    .map(|op| entry.summary(op))
            }))
        })
    }

    pub(crate) fn backup_sources(&self) -> Result<Vec<String>, SiteError> {
        self.store.read(|registry| {
            Ok(registry
                .sites
                .values()
                .filter(|site| site.supports_backup())
                .map(|site| site.config.name.clone())
                .collect())
        })
    }

    pub(crate) fn backup_source(&self, name: &str) -> Result<(Uuid, SiteConfig), SiteError> {
        self.store.read(|registry| {
            let entry = registry.sites.get(name).ok_or_else(SiteError::missing)?;
            if !entry.supports_backup() {
                return Err(SiteError::new(422, "Chọn website tĩnh, website đã nhập hoặc reverse proxy PostgreSQL đã được triển khai thành công."));
            }
            Ok((entry.owner_id, entry.config.clone()))
        })
    }

    pub(crate) fn check_available(&self, site: &SiteConfig) -> Result<(), SiteError> {
        local_site::validate(site).map_err(|e| SiteError::new(400, e))?;
        if self.protects_panel(site) {
            return Err(SiteError::new(
                409,
                "Tên miền hoặc cổng đã dành cho panel quản trị.",
            ));
        }
        self.store.read(|state| check_conflicts(state, site))
    }

    pub async fn list(&self) -> Result<Vec<SiteSummary>, SiteError> {
        self.store
            .read(|state| Ok(state.sites.values().map(|s| s.summary(s.last())).collect()))
    }

    pub async fn create(
        &self,
        site: SiteConfig,
        request_key: Option<Uuid>,
    ) -> Result<SiteSummary, SiteError> {
        self.create_with_source(site, request_key, None, None).await
    }

    pub(crate) async fn import(
        &self,
        site: SiteConfig,
        job: Uuid,
    ) -> Result<SiteSummary, SiteError> {
        self.create_with_source(site, Some(job), Some(job), None)
            .await
    }

    pub(crate) async fn recover(
        &self,
        site: SiteConfig,
        source: mpn_protocol::backup::RecoverySnapshot,
        key: Option<Uuid>,
    ) -> Result<SiteSummary, SiteError> {
        if !source.valid() {
            return Err(SiteError::new(400, "Định danh snapshot không hợp lệ."));
        }
        self.create_with_source(site, key, None, Some(source)).await
    }

    pub(crate) async fn recovery_retry(
        &self,
        site: &SiteConfig,
        source: &mpn_protocol::backup::RecoverySnapshot,
        key: Uuid,
    ) -> Result<Option<SiteSummary>, SiteError> {
        let previous = self.store.read(|state| match state.by_request(Some(key)) {
            Some((entry, op))
                if entry.config == *site
                    && entry.recovery.as_ref() == Some(source)
                    && op.claim
                    && matches!(op.action, Action::Create | Action::Redeploy) =>
            {
                Ok(Some(op.id))
            }
            Some(_) => Err(SiteError::key_conflict()),
            None => Ok(None),
        })?;
        match previous {
            Some(id) => self.result(&site.name, id).await.map(Some),
            None => Ok(None),
        }
    }

    pub(crate) fn imported_status(&self, job: Uuid) -> Result<Option<SiteSummary>, SiteError> {
        self.store.read(|state| {
            Ok(state
                .sites
                .values()
                .find(|s| s.import_job == Some(job))
                .map(|s| {
                    s.summary(
                        s.operations
                            .iter()
                            .find(|op| op.progress == records::Progress::Running)
                            .unwrap_or_else(|| s.last()),
                    )
                }))
        })
    }

    async fn create_with_source(
        &self,
        site: SiteConfig,
        request_key: Option<Uuid>,
        import_job: Option<Uuid>,
        recovery: Option<mpn_protocol::backup::RecoverySnapshot>,
    ) -> Result<SiteSummary, SiteError> {
        validate_key(request_key)?;
        local_site::validate(&site).map_err(|e| SiteError::new(400, e))?;
        if self.protects_panel(&site) {
            return Err(SiteError::new(
                409,
                "Tên miền hoặc cổng đã dành cho panel quản trị.",
            ));
        }
        let name = site.name.clone();
        let id = self.store.update(|state| {
            if let Some((entry, op)) = state.by_request(request_key) {
                return if entry.config == site
                    && entry.import_job == import_job
                    && entry.recovery == recovery
                    && (op.action == Action::Create
                        || (recovery.is_some() && op.action == Action::Redeploy && op.claim))
                {
                    Ok((op.id, false))
                } else {
                    Err(SiteError::key_conflict())
                };
            }
            if let Some(previous) = state.sites.get_mut(&name) {
                // Replacing a failed initial recovery requires the same local owner and
                // target configuration. The helper also fences published and ready data.
                if recovery.is_some()
                    && previous.recovery.is_some()
                    && previous.config == site
                    && !previous.deployed()
                    && previous.last().progress.status() == "failed"
                {
                    let op = Operation::new(Action::Redeploy, request_key, true);
                    let id = op.id;
                    previous.recovery = recovery;
                    previous.operations.push(op);
                    return Ok((id, true));
                }
            }
            check_conflicts(state, &site)?;
            let op = Operation::new(Action::Create, request_key, true);
            let id = op.id;
            state.sites.insert(
                name.clone(),
                Entry {
                    owner_id: Uuid::new_v4(),
                    import_job,
                    recovery,
                    config: site,
                    operations: vec![op],
                },
            );
            Ok((id, true))
        })?;
        self.result(&name, id).await
    }

    pub async fn update(
        &self,
        name: &str,
        patch: SiteUpdatePatch,
        request_key: Option<Uuid>,
    ) -> Result<SiteSummary, SiteError> {
        validate_key(request_key)?;
        let id = self.store.update(|state| {
            let entry = state.sites.get(name).ok_or_else(SiteError::missing)?;
            let mut candidate = entry.config.clone();
            apply_site_patch(&mut candidate, &patch)?;
            local_site::validate(&candidate).map_err(|e| SiteError::new(400, e))?;
            if self.protects_panel(&candidate) {
                return Err(SiteError::new(
                    409,
                    "Tên miền hoặc cổng đã dành cho panel quản trị.",
                ));
            }
            if let Some((prev_entry, op)) = state.by_request(request_key) {
                return if prev_entry.config.name == name
                    && op.action == Action::Update
                    && op.target_config.as_ref() == Some(&candidate)
                {
                    Ok((op.id, false))
                } else {
                    Err(SiteError::key_conflict())
                };
            }
            if entry.last().progress.unresolved() {
                return Err(SiteError::new(
                    409,
                    "Site còn thao tác chờ hoặc cần đối chiếu biên nhận.",
                ));
            }
            if !entry.deployed() {
                return Err(SiteError::new(
                    409,
                    "Cần triển khai site thành công trước khi sửa cấu hình.",
                ));
            }
            check_conflicts_except(state, &candidate, Some(name))?;
            let entry = state.sites.get_mut(name).ok_or_else(SiteError::missing)?;
            let mut op = Operation::new(Action::Update, request_key, false);
            op.target_config = Some(candidate);
            let id = op.id;
            entry.operations.push(op);
            Ok((id, true))
        })?;
        self.result(name, id).await
    }

    pub async fn delete(
        &self,
        name: &str,
        purge_files: bool,
        request_key: Option<Uuid>,
    ) -> Result<serde_json::Value, SiteError> {
        validate_key(request_key)?;
        let (id, was_never_deployed) = self.store.update(|state| {
            if let Some((entry, op)) = state.by_request(request_key) {
                return if entry.config.name == name
                    && op.action == Action::Delete
                    && op.purge_files == purge_files
                {
                    Ok(((op.id, !entry.deployed()), false))
                } else {
                    Err(SiteError::key_conflict())
                };
            }
            let entry = state.sites.get_mut(name).ok_or_else(SiteError::missing)?;
            if entry.last().progress.unresolved() {
                return Err(SiteError::new(
                    409,
                    "Site còn thao tác chờ hoặc cần đối chiếu biên nhận.",
                ));
            }
            let never_deployed = !entry.deployed();
            let mut op = Operation::new(Action::Delete, request_key, false);
            op.purge_files = purge_files;
            let id = op.id;
            entry.operations.push(op);
            Ok(((id, never_deployed), true))
        })?;
        self.drive(name, id).await?;

        let remaining = self.store.read(|state| {
            Ok(state
                .sites
                .get(name)
                .map(|entry| (entry.last().progress, entry.summary(entry.last()))))
        })?;

        match remaining {
            None => Ok(serde_json::json!({
                "name": name,
                "status": "removed",
                "deleted": true,
                "purge_files": purge_files,
                "message": "Root helper đã xoá website khỏi VPS.",
                "operation_id": id,
            })),
            Some((records::Progress::HostConflict, _)) if was_never_deployed => {
                // If an initial deploy failed before claiming a local ownership record on the VPS,
                // allow removing the dead registry entry cleanly.
                self.store.update(|state| {
                    state.sites.remove(name);
                    state.inbox.push(
                        crate::settings::Category::Website,
                        Some(id),
                        format!("{name} · Đã xoá bản ghi website lỗi chưa triển khai."),
                    );
                    Ok(((), true))
                })?;
                Ok(serde_json::json!({
                    "name": name,
                    "status": "removed",
                    "deleted": true,
                    "purge_files": purge_files,
                    "message": "Đã xoá bản ghi website lỗi chưa triển khai.",
                    "operation_id": id,
                }))
            }
            Some((_, summary)) => {
                if summary.status == "failed" {
                    return Err(SiteError::new(422, summary.message));
                }
                serde_json::to_value(summary)
                    .map_err(|_| SiteError::new(500, "Không tuần tự hóa được trạng thái xoá site."))
            }
        }
    }

    pub async fn action(
        &self,
        name: &str,
        action: &str,
        request_key: Option<Uuid>,
    ) -> Result<SiteSummary, SiteError> {
        validate_key(request_key)?;
        let action = Action::parse(action)
            .ok_or_else(|| SiteError::new(400, "Thao tác site không hợp lệ."))?;
        let id = self.store.update(|state| {
            if let Some((entry, op)) = state.by_request(request_key) {
                return if entry.config.name == name && op.action == action {
                    Ok((op.id, false))
                } else {
                    Err(SiteError::key_conflict())
                };
            }
            let entry = state.sites.get_mut(name).ok_or_else(SiteError::missing)?;
            if entry.last().progress.unresolved() {
                return Err(SiteError::new(
                    409,
                    "Site còn thao tác chờ hoặc cần đối chiếu biên nhận.",
                ));
            }
            let deployed = entry.deployed();
            if action == Action::EnableHttps && entry.config.ssl_mode != mpn_protocol::SslMode::None
            {
                return Err(SiteError::new(409, "HTTPS đã được bật cho website."));
            }
            if !deployed && action != Action::Redeploy {
                return Err(SiteError::new(
                    409,
                    "Cần triển khai site thành công trước khi điều khiển dịch vụ.",
                ));
            }
            let op = Operation::new(action, request_key, !deployed);
            let id = op.id;
            entry.operations.push(op);
            Ok((id, true))
        })?;
        self.result(name, id).await
    }

    async fn result(&self, name: &str, id: Uuid) -> Result<SiteSummary, SiteError> {
        self.drive(name, id).await?;
        self.store.read(|state| {
            let entry = state.sites.get(name).ok_or_else(SiteError::missing)?;
            let op = entry
                .operations
                .iter()
                .find(|op| op.id == id)
                .ok_or_else(SiteError::missing)?;
            Ok(entry.summary(op))
        })
    }

    /// Run on startup and periodically. A lost HTTP response or service restart never loses
    /// the accepted intent. The same operation ID is always used to consult the helper.
    pub async fn reconcile(&self) -> Result<(), SiteError> {
        self.monitor_helper().await?;
        let pending = self.store.read(|state| {
            Ok(state
                .sites
                .iter()
                .filter(|(_, site)| site.last().progress.unresolved())
                .map(|(name, site)| (name.clone(), site.last().id))
                .collect::<Vec<_>>())
        })?;
        for (name, id) in pending {
            self.drive(&name, id).await?;
        }
        Ok(())
    }
}

fn validate_key(key: Option<Uuid>) -> Result<(), SiteError> {
    if key.is_some_and(|k| k.is_nil()) {
        Err(SiteError::new(400, "Mã yêu cầu không hợp lệ."))
    } else {
        Ok(())
    }
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteUpdatePatch {
    pub hostnames: Option<Vec<String>>,
    pub ssl_mode: Option<mpn_protocol::SslMode>,
    pub memory_mb: Option<u32>,
    pub spa_fallback: Option<bool>,
    pub pass_websocket: Option<bool>,
    pub git_branch: Option<String>,
    pub nginx_options: Option<mpn_protocol::SiteNginxOptions>,
    #[serde(default)]
    pub node_package_manager: Option<mpn_protocol::NodePackageManager>,
    #[serde(default)]
    pub node_build_script: Option<String>,
}

fn apply_site_patch(candidate: &mut SiteConfig, patch: &SiteUpdatePatch) -> Result<(), SiteError> {
    if let Some(hosts) = &patch.hostnames {
        let mut normalized = Vec::new();
        for h in hosts {
            let clean = h.trim().trim_end_matches('.').to_ascii_lowercase();
            if clean.is_empty() {
                continue;
            }
            if !normalized.contains(&clean) {
                normalized.push(clean);
            }
        }
        if normalized.is_empty() || normalized.len() > 10 {
            return Err(SiteError::new(400, "Cần từ 1 đến 10 tên miền hợp lệ."));
        }
        candidate.hostnames = normalized;
    }
    if let Some(ssl_mode) = &patch.ssl_mode {
        candidate.ssl_mode = ssl_mode.clone();
    }
    if let Some(opts) = &patch.nginx_options {
        mpn_protocol::site::validate_nginx_options(opts)
            .map_err(|e| SiteError::new(400, e.to_string()))?;
        candidate.nginx_options = opts.clone();
    }
    if let Some(mem) = patch.memory_mb {
        match &mut candidate.runtime {
            mpn_protocol::RuntimeConfig::Node { memory_mb, .. }
            | mpn_protocol::RuntimeConfig::Python { memory_mb, .. }
            | mpn_protocol::RuntimeConfig::Go { memory_mb, .. }
            | mpn_protocol::RuntimeConfig::Rust { memory_mb, .. } => {
                *memory_mb = mem;
            }
            _ => {
                return Err(SiteError::new(
                    400,
                    "Loại website này không hỗ trợ giới hạn RAM dịch vụ.",
                ));
            }
        }
    }
    if let Some(spa) = patch.spa_fallback {
        match &mut candidate.runtime {
            mpn_protocol::RuntimeConfig::Static { spa_fallback } => {
                *spa_fallback = spa;
            }
            _ => {
                return Err(SiteError::new(
                    400,
                    "Chỉ website tĩnh mới hỗ trợ cấu hình SPA fallback.",
                ));
            }
        }
    }
    if let Some(ws) = patch.pass_websocket {
        match &mut candidate.runtime {
            mpn_protocol::RuntimeConfig::Proxy { pass_websocket, .. } => {
                *pass_websocket = ws;
            }
            _ => {
                return Err(SiteError::new(
                    400,
                    "Chỉ Reverse Proxy mới hỗ trợ cấu hình WebSocket.",
                ));
            }
        }
    }
    if let Some(branch) = &patch.git_branch {
        if candidate.codebase.git_repo_url.is_none() {
            return Err(SiteError::new(
                400,
                "Website này không dùng kho mã nguồn Git.",
            ));
        }
        candidate.codebase.git_branch = branch.trim().to_string();
    }
    if let Some(pm) = &patch.node_package_manager {
        match &mut candidate.runtime {
            mpn_protocol::RuntimeConfig::Node {
                package_manager, ..
            } => {
                *package_manager = pm.clone();
            }
            _ => {
                return Err(SiteError::new(
                    400,
                    "Chỉ website Node.js mới hỗ trợ cấu hình trình quản lý gói.",
                ));
            }
        }
    }
    if let Some(script) = &patch.node_build_script {
        match &mut candidate.runtime {
            mpn_protocol::RuntimeConfig::Node { build_script, .. } => {
                let trimmed = script.trim();
                *build_script = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                };
            }
            _ => {
                return Err(SiteError::new(
                    400,
                    "Chỉ website Node.js mới hỗ trợ script build.",
                ));
            }
        }
    }
    Ok(())
}

fn check_conflicts(state: &Registry, site: &SiteConfig) -> Result<(), SiteError> {
    if state.sites.contains_key(&site.name) {
        return Err(SiteError::new(409, "Tên site đã được sử dụng."));
    }
    check_conflicts_except(state, site, None)
}

fn check_conflicts_except(
    state: &Registry,
    site: &SiteConfig,
    ignore_name: Option<&str>,
) -> Result<(), SiteError> {
    let port = local_site::service_port(site);
    for (other_name, entry) in &state.sites {
        if ignore_name == Some(other_name.as_str()) {
            continue;
        }
        let other = &entry.config;
        if other.hostnames.iter().any(|h| site.hostnames.contains(h)) {
            return Err(SiteError::new(409, "Tên miền đã gắn với site khác."));
        }
        if port.is_some() && port == local_site::service_port(other) {
            return Err(SiteError::new(409, "Cổng ứng dụng đã gắn với site khác."));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "site-tests.rs"]
mod tests;
