use super::*;
use mpn_protocol::{
    CodebaseConfig, IsolationEngine, RootRequest, RootResponse, RuntimeConfig, ServiceAction,
    SslMode, WafMode,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixListener,
    task::JoinHandle,
};

pub(super) fn site(name: &str, host: &str, port: u16) -> SiteConfig {
    let user = local_site::canonical_user(name);
    SiteConfig {
        name: name.into(),
        root_dir: format!("/home/{user}/www"),
        system_user: user,
        hostnames: vec![host.into()],
        runtime: RuntimeConfig::Proxy {
            upstream_url: format!("http://127.0.0.1:{port}"),
            pass_websocket: false,
        },
        isolation: IsolationEngine::NativeSystemd,
        codebase: CodebaseConfig::default(),
        ssl_mode: SslMode::None,
        speed_boost: false,
        custom_vhost: None,
        waf_mode: WafMode::Off,
        nginx_options: Default::default(),
    }
}

pub(super) fn manager(dir: &Path, socket: &Path) -> Result<SiteManager, SiteError> {
    SiteManager::new(
        dir.join("state"),
        socket.to_string_lossy().into_owned(),
        "panel.example.com".into(),
        8443,
    )
}

#[derive(Default)]
pub(super) struct Journal {
    pub receipts: BTreeMap<Uuid, Value>,
    pub commands: Vec<(Uuid, Uuid, bool)>,
    pub next_result: Option<Value>,
}

pub(super) struct Helper {
    pub journal: Arc<Mutex<Journal>>,
    task: JoinHandle<()>,
}

impl Helper {
    pub(super) fn listen(socket: &Path) -> Self {
        let listener = UnixListener::bind(socket).unwrap();
        let journal = Arc::new(Mutex::new(Journal::default()));
        let state = Arc::clone(&journal);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let (read, mut write) = stream.into_split();
                    let mut line = String::new();
                    BufReader::new(read).read_line(&mut line).await.unwrap();
                    if line.is_empty() {
                        return;
                    }
                    let req: RootRequest = serde_json::from_str(&line).unwrap();
                    let response = {
                        let mut j = state.lock().unwrap();
                        match req {
                            RootRequest::Ping => RootResponse::ok("online"),
                            RootRequest::QueryOperation { operation_id } => RootResponse {
                                data: Some(
                                    j.receipts.get(&operation_id).cloned().unwrap_or_else(
                                        || json!({"status":"absent","result":null}),
                                    ),
                                ),
                                ..RootResponse::ok("receipt")
                            },
                            RootRequest::SiteOperation { operation_id,command } | RootRequest::StagedGitOperation { operation_id,command } => {
                                let RootRequest::LocalSiteCommand {
                                    owner_id,
                                    create,
                                    command,
                                } = *command
                                else {
                                    panic!("unscoped local operation")
                                };
                                let health = match *command {
                                    RootRequest::DeploySite {
                                        dotenv_content: None,
                                        dotenv_expected_sha256: None,
                                        ..
                                    } => "running",
                                    RootRequest::ImportLocalSite { .. } => "running",
                                    RootRequest::ControlSiteService {
                                        action: ServiceAction::Stop,
                                        ..
                                    } => "stopped",
                                    RootRequest::ControlSiteService { .. } => "running",
                                    _ => panic!("unexpected local site command"),
                                };
                                j.commands.push((operation_id, owner_id, create));
                                let result =
                                    j.next_result.take().unwrap_or_else(|| completed(health));
                                j.receipts.entry(operation_id).or_insert(result);
                                // Simulate an acknowledged transport whose payload provides no
                                // proof of health. The panel must still recover the journal result.
                                RootResponse::ok("submitted")
                            }
                            _ => panic!("unexpected helper request"),
                        }
                    };
                    let mut frame = serde_json::to_vec(&response).unwrap();
                    frame.push(b'\n');
                    let _ = write.write_all(&frame).await;
                });
            }
        });
        Self { journal, task }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) fn completed(health: &str) -> Value {
    json!({"status":"completed","result":{"success":true,"message":"verified","data":{"site_health":health}}})
}
