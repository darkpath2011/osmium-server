//! main.rs starts the Osmium backend with settings from the environment.
//! The default listen address is 0.0.0.0:8787 and the default datastores are
//! the local dev MySQL account and the local Redis password. Override
//! OSMIUM_MYSQL_URL or OSMIUM_REDIS_URL when those services move.

use osmium_server::{spawn, Config};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter(EnvFilter::from_default_env()).init();
    let cfg = Config::from_env();
    tracing::info!(bind = %cfg.bind, "starting osmium-server");
    if let Err(err) = spawn(cfg).await {
        eprintln!("osmium-server failed to start: {err}");
        std::process::exit(1);
    }
    std::future::pending::<()>().await;
}
