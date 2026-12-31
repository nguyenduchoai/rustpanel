mod ai;
mod apps;
mod audit;
mod auth;
mod backups;
mod cookies;
mod credentials;
mod cron;
mod databases;
mod deployments;
mod docker;
mod files;
#[path = "http-error.rs"]
mod http_error;
mod import_source;
mod listener;
mod mcp;
mod migrations;
mod observability;
mod origin;
mod rate_limit;
mod root_rpc;
mod runtimes;
mod security;
mod server;
mod settings;
mod sites;
mod system;
mod totp;
mod tunnel;
mod uptime;
mod users;

#[cfg(test)]
#[path = "server-tests.rs"]
mod server_tests;
#[cfg(test)]
#[path = "startup-tests.rs"]
mod startup_tests;

use auth::Auth;
use credentials::{account_path, set_password, Account};
use mpn_agent::root_client::default_root_socket;
use origin::ManagementOrigin;
use sites::SiteManager;
use std::{env, io, path::PathBuf, process::ExitCode, sync::Arc, time::Duration};

const HELP: &str = "rustpanel-local [serve]\n\
    Serve /panel/ to Nginx on /run/rustpanel-local/panel.sock. Set RUSTPANEL_ORIGIN to the public HTTPS origin.\n\
rustpanel-local mcp\n\
    Run the MCP JSON-RPC 2.0 server over stdio for Claude Code, LightCode, Cursor, and Codex.\n\
rustpanel-local set-password USER\n\
    Read one password from stdin. Update /etc/rustpanel/account.d/account.json or RUSTPANEL_ACCOUNT_FILE.";

async fn serve() -> io::Result<()> {
    if mpn_agent::is_effective_root() {
        return Err(io::Error::other(
            "run the web service as the unprivileged mpn-agent account",
        ));
    }
    let configured = env::var("RUSTPANEL_ORIGIN")
        .map_err(|_| io::Error::other("RUSTPANEL_ORIGIN is required"))?;
    let origin = Arc::new(ManagementOrigin::parse(&configured)?);
    let account = Account::for_service().map_err(|err| {
        io::Error::other(format!("cannot load local administrator account: {err}"))
    })?;
    let data_dir = env::var_os("RUSTPANEL_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/var/lib/rustpanel-local".into());
    let socket = default_root_socket();
    let sites = Arc::new(
        SiteManager::new(data_dir, socket.clone(), origin.host.clone(), origin.port)
            .map_err(|err| io::Error::other(err.message))?,
    );
    let http_socket = env::var_os("RUSTPANEL_HTTP_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| listener::DEFAULT_SOCKET.into());
    let (listener, _listener_lock) = listener::bind(&http_socket).await?;
    let manager = sites.clone();
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(Duration::from_secs(5));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            let _ = manager.reconcile().await;
        }
    });
    eprintln!(
        "RustPanel listening on {} for {configured}/panel/",
        http_socket.display()
    );
    axum::serve(
        listener,
        server::router(Arc::new(Auth::new(account)), origin, sites, socket),
    )
    .await
}

#[tokio::main]
async fn main() -> ExitCode {
    if let Some(result) = import_source::serve_askpass() {
        return result;
    }
    let args: Vec<_> = env::args().skip(1).collect();
    let result = match args.as_slice() {
        [] => serve().await,
        [cmd] if cmd == "serve" => serve().await,
        [cmd] if cmd == "mcp" => mcp::serve_stdio().await,
        [cmd] if cmd == "--backup-format-version" => {
            println!("{}", mpn_protocol::backup::BACKUP_FORMAT_VERSION);
            Ok(())
        }
        [cmd] if matches!(cmd.as_str(), "--help" | "-h") => {
            println!("{HELP}");
            Ok(())
        }
        [cmd] if matches!(cmd.as_str(), "--version" | "-V") => {
            println!("rustpanel-local {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        [cmd, user] if cmd == "set-password" => {
            set_password(&account_path(), user, io::stdin().lock())
        }
        _ => Err(io::Error::other(HELP)),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rustpanel-local: {error}");
            ExitCode::FAILURE
        }
    }
}
