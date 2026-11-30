use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConnectionForm {
    panel: SourcePanel,
    host: IpAddr,
    port: u16,
    fingerprint: String,
    password: String,
}

#[derive(Serialize)]
pub(super) struct Inventory {
    scan_id: Uuid,
    sites: Vec<Choice>,
}

pub(super) async fn scan(
    State(manager): State<Arc<Manager>>,
    Extension(session): Extension<Session>,
    body: std::result::Result<Json<ConnectionForm>, JsonRejection>,
) -> Result<Json<Inventory>> {
    let Json(form) = body?;
    let pass = Zeroizing::new(form.password);
    let host = destination::remote_ip(form.host)?;
    if form.port == 0 || pass.is_empty() || pass.len() > 1024 || form.fingerprint.len() > 100 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Kiểm tra cổng SSH, mật khẩu và fingerprint.",
        ));
    }
    let _permit = manager.probing.try_acquire().map_err(|_| busy())?;
    let source = Arc::new(SourceConnection {
        host,
        port: form.port,
        fingerprint: form.fingerprint,
        password: pass,
    });
    let sites = import_source::inventory(&source, form.panel)
        .await
        .map_err(source_error)?
        .into_iter()
        .map(|site| Choice {
            job_id: Uuid::new_v4(),
            site,
        })
        .collect::<Vec<_>>();
    let scan_id = Uuid::new_v4();
    let mut scans = manager.scans.lock().map_err(|_| ApiError::internal())?;
    scans.retain(|_, s| s.expires > Instant::now() && s.session != session.handle());
    if scans.len() >= 16 {
        return Err(busy());
    }
    scans.insert(
        scan_id,
        Survey {
            session: session.handle().into(),
            expires: Instant::now() + SCAN_TTL,
            panel: form.panel,
            source,
            sites: sites.clone(),
        },
    );
    Ok(Json(Inventory { scan_id, sites }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Forget {
    scan_id: Uuid,
}
pub(super) async fn forget(
    State(m): State<Arc<Manager>>,
    Extension(session): Extension<Session>,
    body: std::result::Result<Json<Forget>, JsonRejection>,
) -> Result<StatusCode> {
    let Json(input) = body?;
    let mut scans = m.scans.lock().map_err(|_| ApiError::internal())?;
    if scans
        .get(&input.scan_id)
        .is_some_and(|s| s.session == session.handle())
    {
        scans.remove(&input.scan_id);
    }
    Ok(StatusCode::NO_CONTENT)
}
