use crate::{
    auth::Session,
    http_error::ApiError,
    origin::{single_header, ManagementOrigin},
    rate_limit::RateLimiter,
    sites::SiteManager,
};
use axum::{
    body::Bytes,
    extract::{rejection::JsonRejection, DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use mpn_agent::security_triage::redact_sensitive;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path as FsPath, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use url::Url;

const OBS_FILE: &str = "observability.json";
const MAX_HOURLY_BUCKETS: usize = 24;
const MAX_TOP_PATHS: usize = 20;
const MAX_TOP_REFERRERS: usize = 15;
const MAX_ISSUES_PER_SITE: usize = 100;
const MAX_VISITOR_HASHES: usize = 50_000;
const ALERT_COOLDOWN_SECS: u64 = 300;
const INGEST_IP_SITE_LIMIT: u32 = 120;
const INGEST_SITE_GLOBAL_LIMIT: u32 = 600;
const FLUSH_INTERVAL_SECS: u64 = 10;

const SDK_JS: &str = r#"(function(){
  var s=document.currentScript;if(!s)return;
  var site=s.getAttribute("data-site"),key=s.getAttribute("data-key");
  if(!site||!key)return;
  var base;try{base=new URL(s.src).origin;}catch(e){return;}
  var evUrl=base+"/panel/ingest/events/"+encodeURIComponent(site)+"?key="+encodeURIComponent(key);
  var erUrl=base+"/panel/ingest/errors/"+encodeURIComponent(site)+"?key="+encodeURIComponent(key);
  function send(u,p){
    var b=JSON.stringify(p);
    try{if(navigator.sendBeacon&&navigator.sendBeacon(u,new Blob([b],{type:"application/json"})))return;}catch(e){}
    try{fetch(u,{method:"POST",headers:{"Content-Type":"application/json"},body:b,keepalive:true,mode:"cors"}).catch(function(){});}catch(e){}
  }
  function pv(){
    var lm=0;
    try{var n=performance.getEntriesByType&&performance.getEntriesByType("navigation")[0];if(n&&n.loadEventEnd>0)lm=Math.round(n.loadEventEnd);}catch(e){}
    send(evUrl,{path:location.pathname||"/",referrer:document.referrer||"",load_ms:lm>0?lm:undefined});
  }
  var last=location.pathname;
  function nav(){if(location.pathname!==last){last=location.pathname;pv();}}
  if(history.pushState){var o=history.pushState;history.pushState=function(){var r=o.apply(this,arguments);nav();return r;};}
  window.addEventListener("popstate",nav);
  window.addEventListener("error",function(e){
    send(erUrl,{level:"error",message:String(e.message||"Script error"),stack:e.error&&e.error.stack?String(e.error.stack):"",url:location.href});
  });
  window.addEventListener("unhandledrejection",function(e){
    var r=e.reason;
    send(erUrl,{level:"error",message:String((r&&r.message)||r||"Unhandled promise rejection"),stack:r&&r.stack?String(r.stack):"",url:location.href});
  });
  if(document.readyState==="complete")pv();else window.addEventListener("load",pv,{once:true});
})();"#;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SiteObsConfig {
    pub enabled: bool,
    pub ingest_key: String,
    #[serde(default = "default_true")]
    pub alert_on_new_error: bool,
}

impl SiteObsConfig {
    fn new_default() -> Self {
        Self {
            enabled: false,
            ingest_key: generate_ingest_key(),
            alert_on_new_error: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct HourlyBucket {
    pub hour_epoch: i64,
    pub pageviews: u64,
    pub visitors: u64,
    pub errors: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct SiteAnalytics {
    pub total_pageviews: u64,
    pub total_load_ms: u64,
    pub load_samples: u64,
    #[serde(default)]
    pub hourly: VecDeque<HourlyBucket>,
    #[serde(default)]
    pub top_paths: BTreeMap<String, u64>,
    #[serde(default)]
    pub top_referrers: BTreeMap<String, u64>,
}

impl SiteAnalytics {
    fn ensure_bucket(&mut self, now_hour: i64) -> &mut HourlyBucket {
        if self.hourly.back().is_none_or(|b| b.hour_epoch != now_hour) {
            self.hourly.push_back(HourlyBucket {
                hour_epoch: now_hour,
                pageviews: 0,
                visitors: 0,
                errors: 0,
            });
            while self.hourly.len() > MAX_HOURLY_BUCKETS {
                self.hourly.pop_front();
            }
        }
        self.hourly.back_mut().expect("bucket inserted")
    }

    fn avg_load_ms(&self) -> u32 {
        if self.load_samples == 0 {
            0
        } else {
            (self.total_load_ms / self.load_samples) as u32
        }
    }

    fn totals_24h(&self) -> (u64, u64, u64) {
        let cutoff = current_hour_epoch() - ((MAX_HOURLY_BUCKETS as i64 - 1) * 3600);
        let mut pv = 0u64;
        let mut vis = 0u64;
        let mut errs = 0u64;
        for b in &self.hourly {
            if b.hour_epoch >= cutoff {
                pv = pv.saturating_add(b.pageviews);
                vis = vis.saturating_add(b.visitors);
                errs = errs.saturating_add(b.errors);
            }
        }
        (pv, vis, errs)
    }

    fn prune_maps(&mut self) {
        prune_top_map(&mut self.top_paths, MAX_TOP_PATHS);
        prune_top_map(&mut self.top_referrers, MAX_TOP_REFERRERS);
    }
}

fn prune_top_map(map: &mut BTreeMap<String, u64>, max_len: usize) {
    if map.len() <= max_len {
        return;
    }
    let mut entries: Vec<(String, u64)> = map.iter().map(|(k, v)| (k.clone(), *v)).collect();
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    entries.truncate(max_len);
    *map = entries.into_iter().collect();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ErrorStatus {
    Open,
    Resolved,
    Ignored,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ErrorIssue {
    pub fingerprint: String,
    pub site: String,
    pub level: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    pub status: ErrorStatus,
    pub count: u64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct ObservabilityStore {
    #[serde(default)]
    pub configs: BTreeMap<String, SiteObsConfig>,
    #[serde(default)]
    pub analytics: BTreeMap<String, SiteAnalytics>,
    #[serde(default)]
    pub issues: Vec<ErrorIssue>,
}

struct VisitorTracker {
    hour_epoch: i64,
    salt: [u8; 16],
    seen: HashSet<u64>,
}

impl VisitorTracker {
    fn new() -> Self {
        Self {
            hour_epoch: current_hour_epoch(),
            salt: random_salt(),
            seen: HashSet::new(),
        }
    }

    fn record(&mut self, site: &str, ip: &str, user_agent: &str) -> bool {
        let now_hour = current_hour_epoch();
        if self.hour_epoch != now_hour {
            self.hour_epoch = now_hour;
            self.salt = random_salt();
            self.seen.clear();
        }
        if self.seen.len() >= MAX_VISITOR_HASHES {
            return false;
        }
        let mut hasher = Sha256::new();
        hasher.update(self.salt);
        hasher.update(site.as_bytes());
        hasher.update(b"|");
        hasher.update(ip.as_bytes());
        hasher.update(b"|");
        hasher.update(user_agent.as_bytes());
        let digest = hasher.finalize();
        let hash = u64::from_le_bytes(digest[..8].try_into().unwrap_or([0u8; 8]));
        self.seen.insert(hash)
    }
}

pub(crate) struct ObservabilityService {
    sites: Arc<SiteManager>,
    origin: Arc<ManagementOrigin>,
    data_dir: PathBuf,
    store: Mutex<ObservabilityStore>,
    visitors: Mutex<VisitorTracker>,
    alert_times: Mutex<BTreeMap<String, Instant>>,
    dirty: AtomicBool,
    limiter: RateLimiter,
}

fn current_hour_epoch() -> i64 {
    let secs = Utc::now().timestamp();
    secs - secs.rem_euclid(3600)
}

fn random_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    let _ = SystemRandom::new().fill(&mut salt);
    salt
}

fn generate_ingest_key() -> String {
    let mut bytes = [0u8; 24];
    let _ = SystemRandom::new().fill(&mut bytes);
    hex::encode(bytes)
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn load_store(data_dir: &FsPath) -> ObservabilityStore {
    let Ok(raw) = fs::read_to_string(data_dir.join(OBS_FILE)) else {
        return ObservabilityStore::default();
    };
    serde_json::from_str::<ObservabilityStore>(&raw).unwrap_or_default()
}

fn save_store(data_dir: &FsPath, store: &ObservabilityStore) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("Không tạo được thư mục dữ liệu: {e}"))?;
    let bytes = serde_json::to_vec_pretty(store)
        .map_err(|e| format!("Không tuần tự hoá được dữ liệu observability: {e}"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(data_dir)
        .map_err(|e| format!("Không tạo được tệp tạm: {e}"))?;
    tmp.write_all(&bytes)
        .map_err(|e| format!("Không ghi được observability.json: {e}"))?;
    let _ = tmp
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600));
    let _ = tmp.as_file().sync_all();
    tmp.persist(data_dir.join(OBS_FILE))
        .map_err(|e| format!("Không lưu được observability.json: {e}"))?;
    Ok(())
}

pub(crate) fn load_observability_readonly(data_dir: &FsPath) -> ObservabilityStore {
    load_store(data_dir)
}

fn sanitize_text(raw: &str, max_chars: usize) -> String {
    let redacted = redact_sensitive(raw);
    redacted
        .chars()
        .filter(|c| *c == '\n' || *c == '\t' || !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn normalize_path(raw: Option<&str>) -> String {
    let raw = raw.unwrap_or("/").trim();
    let without_query = raw.split(['?', '#']).next().unwrap_or("/");
    let clean: String = without_query
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .take(160)
        .collect();
    if clean.is_empty() {
        "/".into()
    } else if clean.starts_with('/') {
        clean
    } else {
        format!("/{clean}")
    }
}

fn normalize_referrer(raw: Option<&str>, site_host: &str) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    let parsed = Url::parse(s).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host.is_empty() || host == site_host.to_ascii_lowercase() {
        return None;
    }
    Some(host.chars().take(120).collect())
}

fn compute_fingerprint(site: &str, level: &str, message: &str, stack: Option<&str>) -> String {
    let norm_msg: String = message
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .take(120)
        .collect::<String>()
        .to_ascii_lowercase();
    let top_frame = stack
        .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
        .unwrap_or("")
        .trim()
        .chars()
        .take(120)
        .collect::<String>();
    let mut hasher = Sha256::new();
    hasher.update(site.as_bytes());
    hasher.update(b"|");
    hasher.update(level.as_bytes());
    hasher.update(b"|");
    hasher.update(norm_msg.as_bytes());
    hasher.update(b"|");
    hasher.update(top_frame.as_bytes());
    hex::encode(hasher.finalize())[..16].to_string()
}

fn parse_error_payload(body: &[u8]) -> (String, String, Option<String>, Option<String>, Option<String>) {
    let val = serde_json::from_slice::<Value>(body).unwrap_or_else(|_| Value::Object(Default::default()));
    let level_raw = val
        .get("level")
        .and_then(Value::as_str)
        .unwrap_or("error")
        .trim()
        .to_ascii_lowercase();
    let level = match level_raw.as_str() {
        "warning" | "warn" => "warning".to_string(),
        "fatal" | "critical" => "fatal".to_string(),
        _ => "error".to_string(),
    };

    // Sentry-compatible exception payload fallback
    let sentry_exc = val
        .get("exception")
        .and_then(|e| e.get("values"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first());

    let message_raw = if let Some(m) = val.get("message").and_then(Value::as_str) {
        m.to_string()
    } else if let Some(exc) = sentry_exc {
        let ty = exc.get("type").and_then(Value::as_str).unwrap_or("Error");
        let v = exc.get("value").and_then(Value::as_str).unwrap_or("");
        if v.is_empty() {
            ty.to_string()
        } else {
            format!("{ty}: {v}")
        }
    } else {
        "Unknown error".to_string()
    };

    let stack_raw = val
        .get("stack")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| {
            sentry_exc
                .and_then(|e| e.get("stacktrace"))
                .and_then(|st| st.get("frames"))
                .and_then(Value::as_array)
                .map(|frames| {
                    frames
                        .iter()
                        .rev()
                        .take(15)
                        .map(|f| {
                            let file = f.get("filename").and_then(Value::as_str).unwrap_or("?");
                            let func = f.get("function").and_then(Value::as_str).unwrap_or("?");
                            let line = f.get("lineno").and_then(Value::as_u64).unwrap_or(0);
                            format!("at {func} ({file}:{line})")
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                })
        });

    let url = val
        .get("url")
        .and_then(Value::as_str)
        .or_else(|| val.get("request").and_then(|r| r.get("url")).and_then(Value::as_str))
        .map(|s| sanitize_text(s, 300))
        .filter(|s| !s.is_empty());

    let release = val
        .get("release")
        .and_then(Value::as_str)
        .map(|s| sanitize_text(s, 80))
        .filter(|s| !s.is_empty());

    let message = sanitize_text(&message_raw, 300);
    let message = if message.is_empty() {
        "Unknown error".to_string()
    } else {
        message
    };
    let stack = stack_raw
        .map(|s| sanitize_text(&s, 4000))
        .filter(|s| !s.is_empty());

    (level, message, stack, url, release)
}

fn cors_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, X-RustPanel-Key"),
    );
    headers.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("cross-origin"),
    );
}

fn prune_site_issues(issues: &mut Vec<ErrorIssue>, site: &str) {
    let mut count = 0usize;
    issues.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
    issues.retain(|issue| {
        if issue.site != site {
            return true;
        }
        count += 1;
        count <= MAX_ISSUES_PER_SITE
    });
}

#[derive(Deserialize)]
struct KeyQuery {
    key: Option<String>,
}

impl ObservabilityService {
    pub(crate) fn new(sites: Arc<SiteManager>, origin: Arc<ManagementOrigin>) -> Arc<Self> {
        let data_dir = sites.state_dir().to_path_buf();
        let initial = load_store(&data_dir);
        Arc::new(Self {
            sites,
            origin,
            data_dir,
            store: Mutex::new(initial),
            visitors: Mutex::new(VisitorTracker::new()),
            alert_times: Mutex::new(BTreeMap::new()),
            dirty: AtomicBool::new(false),
            limiter: RateLimiter::new(4096),
        })
    }

    pub(crate) fn spawn_background(self: &Arc<Self>) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let weak = Arc::downgrade(self);
        handle.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(FLUSH_INTERVAL_SECS));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                let Some(svc) = weak.upgrade() else {
                    break;
                };
                let _ = svc.flush_now();
            }
        });
    }

    pub(crate) fn flush_now(&self) -> Result<(), String> {
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        let snapshot = self
            .store
            .lock()
            .map_err(|_| "Không khoá được bộ nhớ observability.".to_string())?
            .clone();
        if let Err(err) = save_store(&self.data_dir, &snapshot) {
            self.dirty.store(true, Ordering::Release);
            return Err(err);
        }
        Ok(())
    }

    fn check_ingest_rate(&self, site: &str, client_ip: &str) -> bool {
        let win = Duration::from_secs(60);
        let ip_key = format!("ip:{client_ip}|site:{site}");
        let site_key = format!("site:{site}");
        self.limiter.allow(&ip_key, INGEST_IP_SITE_LIMIT, win)
            && self.limiter.allow(&site_key, INGEST_SITE_GLOBAL_LIMIT, win)
    }

    pub(crate) fn protected_routes(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/panel/api/observability", get(get_observability))
            .route("/panel/api/observability/config", post(update_obs_config))
            .route(
                "/panel/api/observability/errors/status",
                post(update_error_status),
            )
            .with_state(self.clone())
    }

    pub(crate) fn public_routes(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/panel/ingest/sdk.js", get(serve_sdk_js))
            .route(
                "/panel/ingest/events/{site}",
                post(ingest_event)
                    .options(preflight_cors)
                    .layer(DefaultBodyLimit::max(64 * 1024)),
            )
            .route(
                "/panel/ingest/errors/{site}",
                post(ingest_error)
                    .options(preflight_cors)
                    .layer(DefaultBodyLimit::max(64 * 1024)),
            )
            .with_state(self.clone())
    }

    fn verify_ingest_key(&self, site: &str, headers: &HeaderMap, query: &KeyQuery) -> Option<bool> {
        let supplied = single_header(headers, "x-rustpanel-key")
            .or(query.key.as_deref())
            .map(str::trim)?;
        let store = self.store.lock().ok()?;
        let cfg = store.configs.get(site)?;
        if !cfg.enabled || !constant_time_eq(&cfg.ingest_key, supplied) {
            return None;
        }
        Some(cfg.alert_on_new_error)
    }

    fn should_send_alert(&self, site: &str) -> bool {
        let Ok(mut map) = self.alert_times.lock() else {
            return false;
        };
        if let Some(last) = map.get(site) {
            if last.elapsed() < Duration::from_secs(ALERT_COOLDOWN_SECS) {
                return false;
            }
        }
        map.insert(site.to_string(), Instant::now());
        true
    }

    fn snippet_for(&self, base_origin: &str, site: &str, key: &str) -> String {
        if key.is_empty() {
            return String::new();
        }
        format!(
            "<script defer src=\"{base_origin}/panel/ingest/sdk.js\" data-site=\"{site}\" data-key=\"{key}\"></script>"
        )
    }

    fn site_obs_entry(
        &self,
        site_name: &str,
        hostname: &str,
        store: &ObservabilityStore,
    ) -> Value {
        let cfg = store.configs.get(site_name);
        let enabled = cfg.is_some_and(|c| c.enabled);
        let alert_on_new_error = cfg.map(|c| c.alert_on_new_error).unwrap_or(true);
        let ingest_key = cfg.map(|c| c.ingest_key.as_str()).unwrap_or("");
        let primary = self.origin.primary_origin();
        let tunnel = self.origin.extra_origins().into_iter().next();
        let snippet_html = self.snippet_for(primary, site_name, ingest_key);
        let tunnel_snippet_html = tunnel.map(|t| self.snippet_for(&t, site_name, ingest_key));
        let empty = SiteAnalytics::default();
        let a = store.analytics.get(site_name).unwrap_or(&empty);
        let (pv_24h, vis_24h, err_24h) = a.totals_24h();
        let open_errors = store
            .issues
            .iter()
            .filter(|i| i.site == site_name && i.status == ErrorStatus::Open)
            .count();
        let mut top_paths: Vec<Value> = a
            .top_paths
            .iter()
            .map(|(k, v)| serde_json::json!({ "path": k, "count": v }))
            .collect();
        top_paths.sort_by(|x, y| y["count"].as_u64().cmp(&x["count"].as_u64()));
        let mut top_referrers: Vec<Value> = a
            .top_referrers
            .iter()
            .map(|(k, v)| serde_json::json!({ "referrer": k, "count": v }))
            .collect();
        top_referrers.sort_by(|x, y| y["count"].as_u64().cmp(&x["count"].as_u64()));

        serde_json::json!({
            "name": site_name,
            "hostname": hostname,
            "enabled": enabled,
            "alert_on_new_error": alert_on_new_error,
            "ingest_key": ingest_key,
            "snippet_html": snippet_html,
            "tunnel_snippet_html": tunnel_snippet_html,
            "total_pageviews": a.total_pageviews,
            "pageviews_24h": pv_24h,
            "visitors_24h": vis_24h,
            "errors_24h": err_24h,
            "avg_load_ms": a.avg_load_ms(),
            "open_errors": open_errors,
            "hourly": a.hourly,
            "top_paths": top_paths,
            "top_referrers": top_referrers,
        })
    }
}

async fn serve_sdk_js() -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    cors_headers(&mut headers);
    (StatusCode::OK, headers, SDK_JS)
}

async fn preflight_cors() -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    cors_headers(&mut headers);
    (StatusCode::NO_CONTENT, headers)
}

async fn ingest_event(
    State(svc): State<Arc<ObservabilityService>>,
    Path(site_name): Path<String>,
    Query(query): Query<KeyQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let mut resp_headers = HeaderMap::new();
    cors_headers(&mut resp_headers);
    if !mpn_protocol::site::is_valid_site_name(&site_name)
        || svc.verify_ingest_key(&site_name, &headers, &query).is_none()
    {
        return (
            StatusCode::UNAUTHORIZED,
            resp_headers,
            Json(serde_json::json!({ "ok": false })),
        );
    }
    let client_ip = single_header(&headers, "x-real-ip")
        .or_else(|| {
            single_header(&headers, "x-forwarded-for")
                .and_then(|s| s.split(',').next().map(str::trim))
        })
        .unwrap_or("unknown");
    if !svc.check_ingest_rate(&site_name, client_ip) {
        resp_headers.insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return (
            StatusCode::TOO_MANY_REQUESTS,
            resp_headers,
            Json(serde_json::json!({ "ok": false, "error": "Quá nhiều yêu cầu gửi dữ liệu." })),
        );
    }
    let site_host = svc
        .sites
        .site_config(&site_name)
        .ok()
        .and_then(|(_, c)| c.hostnames.into_iter().next())
        .unwrap_or_default();

    let payload = serde_json::from_slice::<Value>(&body).unwrap_or_else(|_| Value::Object(Default::default()));
    let path = normalize_path(payload.get("path").and_then(Value::as_str));
    let referrer = normalize_referrer(payload.get("referrer").and_then(Value::as_str), &site_host);
    let load_ms = payload
        .get("load_ms")
        .and_then(Value::as_u64)
        .filter(|v| *v > 0 && *v <= 60_000);

    let ua = single_header(&headers, "user-agent").unwrap_or("");
    let is_unique = svc
        .visitors
        .lock()
        .map(|mut v| v.record(&site_name, client_ip, ua))
        .unwrap_or(false);

    if let Ok(mut store) = svc.store.lock() {
        let analytics = store.analytics.entry(site_name.clone()).or_default();
        analytics.total_pageviews = analytics.total_pageviews.saturating_add(1);
        if let Some(ms) = load_ms {
            analytics.total_load_ms = analytics.total_load_ms.saturating_add(ms);
            analytics.load_samples = analytics.load_samples.saturating_add(1);
        }
        let bucket = analytics.ensure_bucket(current_hour_epoch());
        bucket.pageviews = bucket.pageviews.saturating_add(1);
        if is_unique {
            bucket.visitors = bucket.visitors.saturating_add(1);
        }
        *analytics.top_paths.entry(path).or_insert(0) += 1;
        if let Some(ref_host) = referrer {
            *analytics.top_referrers.entry(ref_host).or_insert(0) += 1;
        }
        analytics.prune_maps();
        svc.dirty.store(true, Ordering::Release);
    }

    (
        StatusCode::ACCEPTED,
        resp_headers,
        Json(serde_json::json!({ "ok": true })),
    )
}

async fn ingest_error(
    State(svc): State<Arc<ObservabilityService>>,
    Path(site_name): Path<String>,
    Query(query): Query<KeyQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let mut resp_headers = HeaderMap::new();
    cors_headers(&mut resp_headers);
    if !mpn_protocol::site::is_valid_site_name(&site_name) {
        return (
            StatusCode::UNAUTHORIZED,
            resp_headers,
            Json(serde_json::json!({ "ok": false })),
        );
    }
    let Some(alert_enabled) = svc.verify_ingest_key(&site_name, &headers, &query) else {
        return (
            StatusCode::UNAUTHORIZED,
            resp_headers,
            Json(serde_json::json!({ "ok": false })),
        );
    };
    let client_ip = single_header(&headers, "x-real-ip")
        .or_else(|| {
            single_header(&headers, "x-forwarded-for")
                .and_then(|s| s.split(',').next().map(str::trim))
        })
        .unwrap_or("unknown");
    if !svc.check_ingest_rate(&site_name, client_ip) {
        resp_headers.insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return (
            StatusCode::TOO_MANY_REQUESTS,
            resp_headers,
            Json(serde_json::json!({ "ok": false, "error": "Quá nhiều yêu cầu gửi dữ liệu." })),
        );
    }

    let (level, message, stack, url, release) = parse_error_payload(&body);
    let fingerprint = compute_fingerprint(&site_name, &level, &message, stack.as_deref());
    let now = Utc::now();
    let mut should_notify = false;

    if let Ok(mut store) = svc.store.lock() {
        let analytics = store.analytics.entry(site_name.clone()).or_default();
        let bucket = analytics.ensure_bucket(current_hour_epoch());
        bucket.errors = bucket.errors.saturating_add(1);

        if let Some(existing) = store
            .issues
            .iter_mut()
            .find(|i| i.site == site_name && i.fingerprint == fingerprint)
        {
            existing.count = existing.count.saturating_add(1);
            existing.last_seen = now;
            if existing.status == ErrorStatus::Resolved {
                existing.status = ErrorStatus::Open;
                should_notify = alert_enabled && matches!(level.as_str(), "error" | "fatal");
            }
            if stack.is_some() {
                existing.stack = stack;
            }
        } else {
            store.issues.push(ErrorIssue {
                fingerprint: fingerprint.clone(),
                site: site_name.clone(),
                level: level.clone(),
                message: message.clone(),
                stack,
                url,
                release,
                status: ErrorStatus::Open,
                count: 1,
                first_seen: now,
                last_seen: now,
            });
            prune_site_issues(&mut store.issues, &site_name);
            should_notify = alert_enabled && matches!(level.as_str(), "error" | "fatal");
        }
        svc.dirty.store(true, Ordering::Release);
    }

    if should_notify && svc.should_send_alert(&site_name) {
        let title = format!("Lỗi mới trên {site_name} [{level}]");
        svc.sites.push_ai_event(format!("{title}: {message}"));
        let cfg = crate::ai::config::load_config(&svc.data_dir).unwrap_or_default();
        if !cfg.telegram_bot_token.is_empty() || cfg.alert_webhook_url.is_some() {
            let body_txt = format!("Website: {site_name}\nMã lỗi: {fingerprint}\nChi tiết: {message}");
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    crate::ai::tools::send_optional_alert(&cfg, &title, &body_txt).await;
                });
            }
        }
    }

    (
        StatusCode::ACCEPTED,
        resp_headers,
        Json(serde_json::json!({ "ok": true, "fingerprint": fingerprint })),
    )
}

async fn get_observability(
    Extension(session): Extension<Session>,
    State(svc): State<Arc<ObservabilityService>>,
) -> Result<Json<Value>, ApiError> {
    let site_list = svc.sites.list_configs()?;
    let store = svc.store.lock().map_err(|_| ApiError::internal())?.clone();
    let sites_out: Vec<Value> = site_list
        .iter()
        .filter(|(s, _)| session.can_view_site(&s.name))
        .map(|(s, _)| {
            let mut entry = svc.site_obs_entry(&s.name, &s.hostname, &store);
            if !session.can_write() {
                entry["ingest_key"] = Value::String(String::new());
                entry["snippet_html"] = Value::String(String::new());
                entry["tunnel_snippet_html"] = Value::Null;
            }
            entry
        })
        .collect();
    let issues: Vec<_> = store
        .issues
        .into_iter()
        .filter(|i| session.can_view_site(&i.site))
        .collect();
    Ok(Json(serde_json::json!({
        "sites": sites_out,
        "issues": issues,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateObsConfigBody {
    site: String,
    enabled: Option<bool>,
    alert_on_new_error: Option<bool>,
    #[serde(default)]
    rotate_key: bool,
}

async fn update_obs_config(
    Extension(session): Extension<Session>,
    State(svc): State<Arc<ObservabilityService>>,
    body: Result<Json<UpdateObsConfigBody>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    session.require_site_write(&req.site)?;
    let summary = svc
        .sites
        .list_configs()?
        .into_iter()
        .map(|(s, _)| s)
        .find(|s| s.name == req.site)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Không tìm thấy website."))?;

    let entry = {
        let mut store = svc.store.lock().map_err(|_| ApiError::internal())?;
        let cfg = store
            .configs
            .entry(req.site.clone())
            .or_insert_with(SiteObsConfig::new_default);
        if cfg.ingest_key.is_empty() || req.rotate_key {
            cfg.ingest_key = generate_ingest_key();
        }
        if let Some(enabled) = req.enabled {
            cfg.enabled = enabled;
        }
        if let Some(alert) = req.alert_on_new_error {
            cfg.alert_on_new_error = alert;
        }
        save_store(&svc.data_dir, &store)
            .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        svc.dirty.store(false, Ordering::Release);
        svc.site_obs_entry(&summary.name, &summary.hostname, &store)
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "message": if req.rotate_key {
            "Đã tạo lại Ingest Key. Hãy cập nhật mã nhúng <script> trên website."
        } else {
            "Đã lưu cấu hình Phân tích & Theo dõi lỗi."
        },
        "site": entry,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateErrorStatusBody {
    site: String,
    fingerprint: String,
    status: ErrorStatus,
}

async fn update_error_status(
    Extension(session): Extension<Session>,
    State(svc): State<Arc<ObservabilityService>>,
    body: Result<Json<UpdateErrorStatusBody>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    session.require_site_write(&req.site)?;
    let updated = {
        let mut store = svc.store.lock().map_err(|_| ApiError::internal())?;
        let Some(issue) = store
            .issues
            .iter_mut()
            .find(|i| i.site == req.site && i.fingerprint == req.fingerprint)
        else {
            return Err(ApiError::new(StatusCode::NOT_FOUND, "Không tìm thấy lỗi."));
        };
        issue.status = req.status;
        let copy = issue.clone();
        save_store(&svc.data_dir, &store)
            .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        svc.dirty.store(false, Ordering::Release);
        copy
    };
    Ok(Json(serde_json::json!({ "ok": true, "issue": updated })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpn_protocol::{IsolationEngine, RuntimeConfig, SiteConfig, SslMode};

    fn test_site(name: &str, host: &str) -> SiteConfig {
        let user = format!("site_{}", name.replace('-', "_"));
        SiteConfig {
            name: name.into(),
            system_user: user.clone(),
            root_dir: format!("/home/{user}/www"),
            hostnames: vec![host.into()],
            runtime: RuntimeConfig::Static { spa_fallback: true },
            isolation: IsolationEngine::NativeSystemd,
            codebase: Default::default(),
            ssl_mode: SslMode::None,
            speed_boost: false,
            custom_vhost: None,
            waf_mode: mpn_protocol::WafMode::Off,
            nginx_options: Default::default(),
        }
    }

    #[tokio::test]
    async fn analytics_ingest_error_fingerprinting_reopen_and_redaction() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("root.sock").to_str().unwrap().to_owned();
        let sites = Arc::new(
            SiteManager::new(
                dir.path().join("data"),
                socket,
                "panel.example.com".into(),
                443,
            )
            .unwrap(),
        );
        let origin = Arc::new(ManagementOrigin::parse("https://panel.example.com").unwrap());
        let _ = sites.create(test_site("shop", "shop.example.com"), None).await;
        let svc = ObservabilityService::new(sites.clone(), origin);

        let cfg_res = update_obs_config(
            Extension(Session::test_admin()),
            State(svc.clone()),
            Ok(Json(UpdateObsConfigBody {
                site: "shop".into(),
                enabled: Some(true),
                alert_on_new_error: Some(false),
                rotate_key: true,
            })),
        )
        .await
        .unwrap();
        let key = cfg_res.0["site"]["ingest_key"].as_str().unwrap().to_string();
        assert_eq!(key.len(), 48);

        // Unauthorized ingest fails
        let mut h_bad = HeaderMap::new();
        h_bad.insert("x-rustpanel-key", HeaderValue::from_static("wrong"));
        let res = ingest_event(
            State(svc.clone()),
            Path("shop".into()),
            Query(KeyQuery { key: None }),
            h_bad,
            Bytes::from_static(br#"{"path":"/home"}"#),
        )
        .await
        .into_response();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // Valid pageviews & unique visitors
        let mut h1 = HeaderMap::new();
        h1.insert("x-real-ip", HeaderValue::from_static("203.0.113.10"));
        h1.insert("user-agent", HeaderValue::from_static("BrowserA"));
        let res = ingest_event(
            State(svc.clone()),
            Path("shop".into()),
            Query(KeyQuery {
                key: Some(key.clone()),
            }),
            h1.clone(),
            Bytes::from_static(br#"{"path":"/pricing?utm=1","referrer":"https://google.com/search","load_ms":300}"#),
        )
        .await
        .into_response();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        assert_eq!(
            res.headers().get("access-control-allow-origin").unwrap(),
            "*"
        );

        // Same visitor hits again -> pv=2, unique=1
        let _ = ingest_event(
            State(svc.clone()),
            Path("shop".into()),
            Query(KeyQuery {
                key: Some(key.clone()),
            }),
            h1,
            Bytes::from_static(br#"{"path":"/pricing","load_ms":500}"#),
        )
        .await;

        svc.flush_now().unwrap();
        let snap = load_observability_readonly(sites.state_dir());
        let a = &snap.analytics["shop"];
        assert_eq!(a.total_pageviews, 2);
        assert_eq!(a.avg_load_ms(), 400);
        assert_eq!(a.totals_24h(), (2, 1, 0));
        assert_eq!(a.top_paths.get("/pricing"), Some(&2));
        assert_eq!(a.top_referrers.get("google.com"), Some(&1));

        // Sentry-compatible error payload with secret redaction
        let sentry_body = br#"{"level":"error","exception":{"values":[{"type":"TypeError","value":"boom api_key=sk-1234567890abcdef123456","stacktrace":{"frames":[{"filename":"app.js","function":"pay","lineno":42}]}}]},"request":{"url":"https://shop.example.com/checkout"}}"#;
        let er_res = ingest_error(
            State(svc.clone()),
            Path("shop".into()),
            Query(KeyQuery {
                key: Some(key.clone()),
            }),
            HeaderMap::new(),
            Bytes::from_static(sentry_body),
        )
        .await
        .into_response();
        assert_eq!(er_res.status(), StatusCode::ACCEPTED);

        svc.flush_now().unwrap();
        let store_after = load_observability_readonly(sites.state_dir());
        assert_eq!(store_after.issues.len(), 1);
        let fp = store_after.issues[0].fingerprint.clone();
        assert!(!store_after.issues[0].message.contains("sk-1234567890abcdef123456"));
        assert_eq!(store_after.issues[0].status, ErrorStatus::Open);

        // Resolve and re-ingest same error -> automatically reopens & count=2
        let _ = update_error_status(
            Extension(Session::test_admin()),
            State(svc.clone()),
            Ok(Json(UpdateErrorStatusBody {
                site: "shop".into(),
                fingerprint: fp.clone(),
                status: ErrorStatus::Resolved,
            })),
        )
        .await
        .unwrap();
        let _ = ingest_error(
            State(svc.clone()),
            Path("shop".into()),
            Query(KeyQuery { key: Some(key) }),
            HeaderMap::new(),
            Bytes::from_static(sentry_body),
        )
        .await;
        svc.flush_now().unwrap();
        let reopened = load_observability_readonly(sites.state_dir());
        assert_eq!(reopened.issues[0].status, ErrorStatus::Open);
        assert_eq!(reopened.issues[0].count, 2);
    }

    #[tokio::test]
    async fn ingest_debounces_disk_writes_until_flush_now() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("root.sock").to_str().unwrap().to_owned();
        let sites = Arc::new(
            SiteManager::new(dir.path().join("data"), socket, "panel.example.com".into(), 443)
                .unwrap(),
        );
        let origin = Arc::new(ManagementOrigin::parse("https://panel.example.com").unwrap());
        let _ = sites.create(test_site("blog", "blog.example.com"), None).await;
        let svc = ObservabilityService::new(sites.clone(), origin);
        let cfg_res = update_obs_config(
            Extension(Session::test_admin()),
            State(svc.clone()),
            Ok(Json(UpdateObsConfigBody {
                site: "blog".into(),
                enabled: Some(true),
                alert_on_new_error: Some(false),
                rotate_key: true,
            })),
        )
        .await
        .unwrap();
        let key = cfg_res.0["site"]["ingest_key"].as_str().unwrap().to_string();

        for i in 0..5 {
            let mut h = HeaderMap::new();
            h.insert("x-real-ip", HeaderValue::from_static("198.51.100.5"));
            let body = format!(r#"{{"path":"/post-{i}"}}"#);
            let res = ingest_event(
                State(svc.clone()),
                Path("blog".into()),
                Query(KeyQuery { key: Some(key.clone()) }),
                h,
                Bytes::from(body),
            )
            .await
            .into_response();
            assert_eq!(res.status(), StatusCode::ACCEPTED);
        }

        // Not flushed yet -> disk still shows 0 pageviews
        let before = load_observability_readonly(sites.state_dir());
        assert_eq!(before.analytics.get("blog").map(|a| a.total_pageviews).unwrap_or(0), 0);

        svc.flush_now().unwrap();
        let after = load_observability_readonly(sites.state_dir());
        assert_eq!(after.analytics["blog"].total_pageviews, 5);
    }

    #[tokio::test]
    async fn ingest_enforces_rate_limit_with_429_and_cors() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("root.sock").to_str().unwrap().to_owned();
        let sites = Arc::new(
            SiteManager::new(dir.path().join("data"), socket, "panel.example.com".into(), 443)
                .unwrap(),
        );
        let origin = Arc::new(ManagementOrigin::parse("https://panel.example.com").unwrap());
        let _ = sites.create(test_site("api", "api.example.com"), None).await;
        let svc = ObservabilityService::new(sites.clone(), origin);
        let cfg_res = update_obs_config(
            Extension(Session::test_admin()),
            State(svc.clone()),
            Ok(Json(UpdateObsConfigBody {
                site: "api".into(),
                enabled: Some(true),
                alert_on_new_error: Some(false),
                rotate_key: true,
            })),
        )
        .await
        .unwrap();
        let key = cfg_res.0["site"]["ingest_key"].as_str().unwrap().to_string();

        for _ in 0..INGEST_IP_SITE_LIMIT {
            let mut h = HeaderMap::new();
            h.insert("x-real-ip", HeaderValue::from_static("198.51.100.99"));
            let res = ingest_event(
                State(svc.clone()),
                Path("api".into()),
                Query(KeyQuery { key: Some(key.clone()) }),
                h,
                Bytes::from_static(br#"{"path":"/"}"#),
            )
            .await
            .into_response();
            assert_eq!(res.status(), StatusCode::ACCEPTED);
        }

        let mut h = HeaderMap::new();
        h.insert("x-real-ip", HeaderValue::from_static("198.51.100.99"));
        let limited = ingest_event(
            State(svc.clone()),
            Path("api".into()),
            Query(KeyQuery { key: Some(key) }),
            h,
            Bytes::from_static(br#"{"path":"/"}"#),
        )
        .await
        .into_response();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.headers().get("access-control-allow-origin").unwrap(), "*");
        assert_eq!(limited.headers().get("retry-after").unwrap(), "60");
    }
}
