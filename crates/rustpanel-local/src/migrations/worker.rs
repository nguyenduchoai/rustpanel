use super::*;
use crate::import_source::ExportReceipt;
use mpn_protocol::ImportManifest;

impl Manager {
    pub(super) async fn transfer(
        &self,
        mut job: Job,
        panel: SourcePanel,
        source: Arc<SourceConnection>,
        selected: SourceSite,
    ) {
        let id = job.id;
        let result = self.copy(&mut job, panel, source, selected).await;
        if let Err(detail) = result {
            if self.jobs.update(&mut job, Phase::Failed, &detail).is_ok() {
                let _ = self.jobs.clear_input(id);
                let _ = self.sites.record_migration(id, &job.site.name, false);
            }
        }
        if let Ok(mut active) = self.active.lock() {
            active.remove(&id);
        }
    }

    async fn copy(
        &self,
        job: &mut Job,
        panel: SourcePanel,
        source: Arc<SourceConnection>,
        selected: SourceSite,
    ) -> std::result::Result<(), String> {
        let _permit = self
            .transfers
            .acquire()
            .await
            .map_err(|_| "Đã dừng hàng đợi chuyển website.")?;
        self.jobs
            .update(
                job,
                Phase::Copying,
                "Đang sao chép tệp và sao lưu cơ sở dữ liệu trên máy nguồn.",
            )
            .map_err(|_| "Không lưu được trạng thái sao chép.")?;
        let path = self.jobs.input(job.id);
        let ExportReceipt {
            site,
            files_sha256,
            files_bytes,
            database_sha256,
            database_bytes,
            file_count,
            file_bytes,
            database_tables,
            ..
        } = import_source::export(&source, panel, &job.domain, &path).await?;
        drop(source);
        if site.domain != selected.domain
            || site.databases != selected.databases
            || site.runtime != selected.runtime
            || site.aliases != selected.aliases
            || !site.blockers.is_empty()
        {
            return Err("Cấu hình nguồn đã thay đổi sau khi đọc danh sách. Hãy kết nối và chọn lại website.".into());
        }
        job.tables = database_tables.iter().map(|db| db.len() as u64).sum();
        job.rows = database_tables
            .iter()
            .flat_map(|db| db.values())
            .try_fold(0_u64, |a, b| a.checked_add(*b))
            .ok_or("Số bản ghi nguồn không hợp lệ.")?;
        job.bytes = database_bytes
            .iter()
            .try_fold(files_bytes, |a, b| a.checked_add(*b))
            .ok_or("Kích thước bản sao không hợp lệ.")?;
        job.files = file_count;
        let manifest = ImportManifest {
            runtime: site.runtime,
            domain: site.domain,
            databases: site.databases,
            files_sha256,
            files_bytes,
            file_count,
            file_payload_bytes: file_bytes,
            database_sha256,
            database_bytes,
            database_tables,
        };
        manifest
            .validate()
            .map_err(|_| "Bản sao không đáp ứng các điều kiện để khôi phục an toàn.")?;
        jobs::write_json(&path, "manifest.json", &manifest)
            .map_err(|_| "Không lưu được thông tin kiểm chứng bản sao.")?;
        self.jobs
            .update(
                job,
                Phase::Staged,
                "Đã nhận bản sao. Đang chờ dịch vụ khôi phục trên máy đích.",
            )
            .map_err(|_| "Không lưu được kết quả sao chép.".to_owned())
    }

    pub(super) async fn maintain(&self) -> Result<()> {
        self.scans
            .lock()
            .map_err(|_| ApiError::internal())?
            .retain(|_, s| s.expires > Instant::now());
        for snapshot in self.jobs.list()? {
            let id = snapshot.id;
            if matches!(snapshot.phase, Phase::Verified | Phase::Interrupted) {
                continue;
            }
            let mut job = {
                let active = self.active.lock().map_err(|_| ApiError::internal())?;
                if active.contains(&id) {
                    continue;
                }
                let Some(latest) = self.jobs.load(id)? else {
                    continue;
                };
                latest
            };
            match job.phase {
                Phase::Queued | Phase::Copying => {
                    self.jobs.update(&mut job,Phase::Interrupted,
                        "Phiên SSH đã đóng khi dịch vụ khởi động lại. Hãy kết nối lại để tạo bản sao mới.")?;
                    self.jobs.clear_input(id)?;
                    self.sites.record_migration(id, &job.site.name, false)?;
                }
                Phase::Staged | Phase::Restoring | Phase::Failed => {
                    self.reconcile_target(&mut job).await?
                }
                Phase::Verified => {
                    self.jobs.clear_input(id)?;
                }
                Phase::Interrupted => {}
            }
        }
        Ok(())
    }

    async fn reconcile_target(&self, job: &mut Job) -> Result<()> {
        let id = job.id;
        let receipt = match self.sites.imported_status(id)? {
            Some(outcome) => outcome,
            None if job.phase == Phase::Staged => {
                match self.sites.import(job.site.clone(), id).await {
                    Ok(o) => o,
                    Err(e) if e.status == 409 || e.status == 400 => {
                        self.jobs.update(job, Phase::Failed, &e.message)?;
                        self.jobs.clear_input(id)?;
                        self.sites.record_migration(id, &job.site.name, false)?;
                        return Ok(());
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            _ => return Ok(()),
        };
        let phase = match receipt.status {
            "running" => Phase::Verified,
            "failed" => Phase::Failed,
            _ => Phase::Restoring,
        };
        if phase == Phase::Verified {
            self.jobs.clear_input(id)?;
        }
        if phase != job.phase || job.detail != receipt.message {
            self.jobs.update(job, phase, receipt.message)?;
            if matches!(phase, Phase::Verified | Phase::Failed) {
                self.sites
                    .record_migration(id, &job.site.name, phase == Phase::Verified)?;
            }
        }
        Ok(())
    }
}
