//! lib.rs is the Osmium-compatible backend entry. It connects MySQL for account
//! records and Redis for presence, captcha, and relay tickets, then serves HTTP,
//! the signaling socket, the two relay sockets, and a small STUN listener.
//! Online sockets stay in this process. A restart clears Redis presence so a
//! dead process does not keep advertising devices as online.

mod account;
mod app;
mod cache;
mod config;
mod crypto;
mod db;
mod error;
mod http;
mod model;
mod relay;
mod session;
mod signaling;
mod stun;
mod util;

pub use config::Config;
pub use crypto::totp_code;

use app::App;
use cache::Cache;
use db::Db;
use std::net::SocketAddr;
use tokio::net::TcpListener;

/// Running is a server bound to an ephemeral or configured port.
pub struct Running {
    /// addr is the HTTP and WebSocket address tests and clients dial.
    pub addr: SocketAddr,
    /// stun is the UDP address advertised in registered frames.
    pub stun: SocketAddr,
}

/// spawn connects the datastores, binds sockets, and serves until the task is dropped.
/// An empty public_base is replaced with the bound HTTP origin so QR links use
/// the same host and port the test client just discovered.
pub async fn spawn(mut cfg: Config) -> Result<Running, String> {
    let listener = TcpListener::bind(cfg.bind).await.map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    if cfg.public_base.is_empty() {
        cfg.public_base = format!("http://{addr}");
    }
    let stun_socket = stun::bind(cfg.stun_bind).await;
    let stun_addr = stun_socket.local_addr().map_err(|e| e.to_string())?;
    let db = Db::connect(&cfg.mysql_url).await?;
    let cache = Cache::connect(&cfg.redis_url).await?;
    if let Err(err) = cache.scan_del("osmium:presence:*").await {
        tracing::warn!(code = err.code, "presence cleanup skipped");
    }
    let app = App::new(cfg, db, cache, stun_addr.ip().to_string(), stun_addr.port());
    let sweep = app.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(15)).await;
            session::sweep(&sweep).await;
        }
    });
    tokio::spawn(stun::serve(stun_socket));
    let app_http = app.clone();
    tokio::spawn(async move {
        let router = http::router(app_http).into_make_service_with_connect_info::<SocketAddr>();
        if let Err(err) = axum::serve(listener, router).await {
            tracing::error!(error = %err, "http server stopped");
        }
    });
    Ok(Running { addr, stun: stun_addr })
}
