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

fn check_conflicts(state: &Registry, site: &SiteConfig) -> Result<(), SiteError> {
    if state.sites.contains_key(&site.name) {
        return Err(SiteError::new(409, "Tên site đã được sử dụng."));
    }
    let port = local_site::service_port(site);
    for other in state.sites.values().map(|s| &s.config) {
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
