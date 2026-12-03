use super::{
    records::{Action, Operation, Progress},
    SiteError, SiteManager,
};
use chrono::Utc;
use mpn_agent::root_client::call_root;
use mpn_protocol::{RootRequest, RootResponse, ServiceAction, SiteConfig};
use std::{collections::BTreeSet, sync::Mutex, time::Duration};
use uuid::Uuid;

const QUERY_TIMEOUT: Duration = Duration::from_secs(2);
// A deploy can run for minutes. Disconnecting this client does not cancel the helper's
// journaled operation. Later polls consult the receipt and never manufacture a fresh UUID.
const DISPATCH_TIMEOUT: Duration = Duration::from_millis(1500);

struct Active<'a> {
    set: &'a Mutex<BTreeSet<Uuid>>,
    id: Uuid,
}

impl Drop for Active<'_> {
    fn drop(&mut self) {
        if let Ok(mut set) = self.set.lock() {
            set.remove(&self.id);
        }
    }
}

enum Receipt {
    Absent,
    Observed(Progress),
}

impl SiteManager {
    pub(super) async fn drive(&self, name: &str, id: Uuid) -> Result<(), SiteError> {
        if !self
            .active
            .lock()
            .map_err(|_| SiteError::new(503, "Không khóa được thao tác site."))?
            .insert(id)
        {
            return Ok(());
        }
        // Also releases on cancellation when the request disconnects.
        let _active = Active {
            set: &self.active,
            id,
        };
        let work = self.store.read(|state| {
            let entry = state.sites.get(name).ok_or_else(SiteError::missing)?;
            let op = entry.last();
            Ok((op.id == id && op.progress.unresolved()).then(|| {
                (
                    op.clone(),
                    entry.owner_id,
                    entry.config.clone(),
                    entry.import_job,
                    entry.recovery.clone(),
                )
            }))
        })?;
        let Some((op, owner, site, import_job, recovery)) = work else {
            return Ok(());
        };
        let expected_snapshot = recovery
            .as_ref()
            .filter(|_| op.claim)
            .map(|s| s.snapshot.as_str());
        let target_protects_panel = op
            .target_config
            .as_ref()
            .unwrap_or(&site);
        let outcome = match self.query(&op, expected_snapshot).await {
            Receipt::Observed(state) => state,
            Receipt::Absent if !op.progress.pending() => return Ok(()),
            Receipt::Absent if self.protects_panel(target_protects_panel) => Progress::HostConflict,
            Receipt::Absent => {
                self.record(name, id, Progress::Waiting)?;
                let request = site_request(&op, owner, site, import_job, recovery.clone());
                // Only the durable receipt can establish the terminal outcome. Socket errors,
                // late writes and missing reply frames are all followed by the same query.
                let _ = call_root(&self.root_socket, &request, DISPATCH_TIMEOUT).await;
                match self.query(&op, expected_snapshot).await {
                    Receipt::Absent => Progress::Waiting,
                    Receipt::Observed(state) => state,
                }
            }
        };
        // Closed/interrupted/malformed receipts fence this mutation. A later unavailable
        // helper or unrelated busy operation must never make it eligible for another dispatch.
        if op.progress.pending() || !outcome.pending() {
            self.record(name, id, outcome)?;
        }
        Ok(())
    }

    fn record(&self, name: &str, id: Uuid, progress: Progress) -> Result<(), SiteError> {
        self.store.update(|state| {
            let entry = state.sites.get_mut(name).ok_or_else(SiteError::missing)?;
            let op = entry.operations.last_mut().ok_or_else(SiteError::missing)?;
            if op.id != id || op.progress == progress || !op.progress.unresolved() {
                return Ok(((), false));
            }
            op.progress = progress;
            op.updated_at = Utc::now();
            if op.action == Action::EnableHttps && progress == Progress::Running {
                entry.config.ssl_mode = mpn_protocol::SslMode::LetsEncrypt;
            }
            if op.action == Action::Update && progress == Progress::Running {
                if let Some(target) = op.target_config.clone() {
                    entry.config = target;
                }
            }
            if !progress.pending() {
                state.inbox.push(
                    crate::settings::Category::Website,
                    Some(id),
                    format!("{} · {}", name, progress.message()),
                );
            }
            if op.action == Action::Delete && progress == Progress::Removed {
                state.sites.remove(name);
            }
            Ok(((), true))
        })
    }

    async fn query(&self, op: &Operation, expected_snapshot: Option<&str>) -> Receipt {
        let req = RootRequest::QueryOperation {
            operation_id: op.id,
        };
        match call_root(&self.root_socket, &req, QUERY_TIMEOUT).await {
            Ok(response) if response.ok => decode(&response, op.action, expected_snapshot),
            Ok(response)
                if response
                    .data
                    .as_ref()
                    .and_then(|v| v["operation_uncertain"].as_bool())
                    == Some(true) =>
            {
                Receipt::Observed(Progress::Interrupted)
            }
            _ => Receipt::Observed(Progress::Offline),
        }
    }
}

fn site_request(
    op: &Operation,
    owner_id: Uuid,
    mut site: SiteConfig,
    import_job: Option<Uuid>,
    recovery: Option<mpn_protocol::backup::RecoverySnapshot>,
) -> RootRequest {
    if op.action == Action::EnableHttps {
        site.ssl_mode = mpn_protocol::SslMode::LetsEncrypt;
    }
    let command = if let Some(source) = recovery.filter(|_| op.claim) {
        RootRequest::RecoverLocalSite { site, source }
    } else {
        match (op.action, import_job.filter(|_| op.claim)) {
            (Action::Create | Action::Redeploy, Some(job_id)) => {
                RootRequest::ImportLocalSite { site, job_id }
            }
            (Action::Create | Action::Redeploy | Action::EnableHttps, None) => {
                RootRequest::DeploySite {
                    site,
                    dotenv_content: None,
                    dotenv_expected_sha256: None,
                }
            }
            (Action::Update, _) => RootRequest::DeploySite {
                site: op.target_config.clone().unwrap_or(site),
                dotenv_content: None,
                dotenv_expected_sha256: None,
            },
            (Action::Delete, _) => RootRequest::RemoveSite {
                site,
                purge_files: op.purge_files,
            },
            (action, _) => RootRequest::ControlSiteService {
                site,
                action: match action {
                    Action::Start => ServiceAction::Start,
                    Action::Stop => ServiceAction::Stop,
                    Action::Restart => ServiceAction::Restart,
                    _ => unreachable!(),
                },
            },
        }
    };
    let git = matches!(&command, RootRequest::DeploySite {site,..} if site.uses_git_source());
    let command = Box::new(RootRequest::LocalSiteCommand {
        owner_id,
        create: op.claim,
        command: Box::new(command),
    });
    if git {
        RootRequest::StagedGitOperation {
            operation_id: op.id,
            command,
        }
    } else {
        RootRequest::SiteOperation {
            operation_id: op.id,
            command,
        }
    }
}

fn decode(response: &RootResponse, action: Action, expected_snapshot: Option<&str>) -> Receipt {
    let data = response.data.as_ref();
    let state = match data.and_then(|v| v["status"].as_str()) {
        Some("absent") => return Receipt::Absent,
        Some("in_progress") => Progress::Busy,
        Some("interrupted") => Progress::Interrupted,
        Some("closed") => Progress::Closed,
        Some("completed") => {
            let result = &data.expect("status came from data")["result"];
            if result["data"]["operation_uncertain"].as_bool() == Some(true) {
                Progress::Interrupted
            } else {
                if result["success"].as_bool() == Some(true)
                    && expected_snapshot.is_some_and(|expected| {
                        result["data"]["snapshot"].as_str() != Some(expected)
                    })
                {
                    return Receipt::Observed(Progress::InvalidReceipt);
                }
                match (
                    result["success"].as_bool(),
                    result["data"]["site_health"].as_str(),
                ) {
                    (Some(false), _) => classify_failure(result["message"].as_str().unwrap_or("")),
                    (Some(true), Some("removed")) if action == Action::Delete => Progress::Removed,
                    (Some(true), Some("stopped")) if action == Action::Stop => Progress::Stopped,
                    (Some(true), Some("running"))
                        if !matches!(action, Action::Stop | Action::Delete) =>
                    {
                        Progress::Running
                    }
                    _ => Progress::InvalidReceipt,
                }
            }
        }
        _ => Progress::InvalidReceipt,
    };
    Receipt::Observed(state)
}

fn classify_failure(full_message: &str) -> Progress {
    // Build tools and remote repositories can place credentials in stderr. Detailed results
    // stay in the existing root-only receipt, addressable by the operation ID in the UI.
    let m = full_message.to_ascii_lowercase();
    if ["certbot", "acme challenge", "certificate is not"]
        .iter()
        .any(|text| m.contains(text))
    {
        Progress::CertificateFailed
    } else if [
        "free disk",
        "free space",
        "database volume",
        "storage is missing",
    ]
    .iter()
    .any(|text| m.contains(text))
    {
        Progress::ImportStorage
    } else if [
        "export manifest",
        "import archive",
        "database import",
        "table inventory",
        "checksum",
        "archive verification",
    ]
    .iter()
    .any(|text| m.contains(text))
    {
        Progress::ImportData
    } else if m.contains("local git changes")
        || m.contains("git remote has changed")
        || m.contains("deployment branch have diverged")
        || m.contains("overwritten by merge")
    {
        Progress::WorktreeChanged
    } else if [
        "already",
        "conflict",
        "in use",
        "occupied",
        "another site",
        "owned",
        "ownership",
        "claim",
        "reserved",
        "refusing to adopt",
    ]
    .iter()
    .any(|s| m.contains(s))
    {
        Progress::HostConflict
    } else if m.contains("expected route matched") || m.contains("health check") {
        Progress::HealthFailed
    } else if m.contains("git clone")
        || m.contains("repository")
        || m.contains("git fetch")
        || m.contains("git reset")
    {
        Progress::SourceFailed
    } else if m.contains("systemctl") || m.contains("runtime") {
        Progress::RuntimeFailed
    } else {
        Progress::Failed
    }
}
