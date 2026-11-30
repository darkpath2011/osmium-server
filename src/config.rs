//! config.rs loads the process settings that choose MySQL, Redis, and public URLs.
//! A missing variable falls back to the local dev services so `cargo run` can
//! attach to 127.0.0.1 without a separate config file. Tests build a Config
//! in code so two cases can change limits without racing on the environment.

use std::env;
use std::net::SocketAddr;

/// Config is the immutable settings bag copied into the shared server state.
#[derive(Clone, Debug)]
pub struct Config {
    /// bind is the HTTP and WebSocket listen address.
    pub bind: SocketAddr,
    /// public_base is the HTTP origin written into QR and OAuth links.
    pub public_base: String,
    /// mysql_url is the business-account DSN, including the database name.
    pub mysql_url: String,
    /// redis_url is the ephemeral-state DSN, including the password.
    pub redis_url: String,
    /// hmac_key signs QR query strings and external-scan parameters.
    pub hmac_key: String,
    /// stun_bind is the UDP address for classic STUN Binding responses.
    pub stun_bind: SocketAddr,
    /// expose_otp includes dev_code in captcha poll bodies and opens /api/dev.
    pub expose_otp: bool,
    /// oauth_dev serves a local consent page instead of a real provider.
    pub oauth_dev: bool,
    /// rate_per_minute is the per-IP ceiling; zero disables the limiter.
    pub rate_per_minute: u32,
    /// daily_remote_limit is how many accepted connect_request calls skip captcha.
    pub daily_remote_limit: u32,
    /// qr_confirm_min_ms rejects a confirm that arrives sooner than this.
    pub qr_confirm_min_ms: u64,
    /// stoken_ttl_sec is the long-session lifetime returned as expires_in.
    pub stoken_ttl_sec: i64,
    /// ltoken_ttl_sec is the short-access lifetime returned as expires_in.
    pub ltoken_ttl_sec: i64,
    /// max_login_keys is the per-account login-key cap reported as max_keys.
    pub max_login_keys: i64,
    /// max_quick_apps is the per-account quick-launch cap.
    pub max_quick_apps: i64,
    /// max_devices is the login-device cap, matching the client default of 1000.
    pub max_devices: i64,
    /// power_cooldown_ms separates power commands to the same target.
    pub power_cooldown_ms: i64,
    /// connect_cooldown_ms is applied after a bad access-code rejection.
    pub connect_cooldown_ms: i64,
    /// bridge_timeout_ms drops a session that never exchanges candidates.
    pub bridge_timeout_ms: i64,
    /// presence_ttl_sec is refreshed by ping; expiry marks the device offline.
    pub presence_ttl_sec: u64,
    /// update_version empty means the update endpoint reports no newer build.
    pub update_version: String,
    /// update_version_code is the Android integer beside version.
    pub update_version_code: i64,
    /// update_notes is the human text inside a published update.
    pub update_notes: String,
    /// update_installer is the Windows installer https URL.
    pub update_installer: String,
    /// update_portable is the Windows portable https URL.
    pub update_portable: String,
    /// update_apk is the Android package https URL.
    pub update_apk: String,
}

impl Config {
    /// from_env reads OSMIUM_* variables and otherwise uses the local dev services.
    /// The root MySQL account is intentionally not read here; the process only
    /// needs the dev account that owns the `app` database.
    pub fn from_env() -> Self {
        let mut cfg = Self::local_defaults();
        if let Ok(v) = env::var("OSMIUM_BIND") {
            if let Ok(addr) = v.parse() {
                cfg.bind = addr;
            }
        }
        if let Ok(v) = env::var("OSMIUM_PUBLIC_BASE") {
            cfg.public_base = v.trim_end_matches('/').to_string();
        }
        if let Ok(v) = env::var("OSMIUM_MYSQL_URL") {
            cfg.mysql_url = v;
        }
        if let Ok(v) = env::var("OSMIUM_REDIS_URL") {
            cfg.redis_url = v;
        }
        if let Ok(v) = env::var("OSMIUM_HMAC_KEY") {
            cfg.hmac_key = v;
        }
        if let Ok(v) = env::var("OSMIUM_STUN_BIND") {
            if let Ok(addr) = v.parse() {
                cfg.stun_bind = addr;
            }
        }
        cfg.expose_otp = env_flag("OSMIUM_DEV_EXPOSE_OTP", cfg.expose_otp);
        cfg.oauth_dev = env_flag("OSMIUM_OAUTH_DEV", cfg.oauth_dev);
        if let Ok(v) = env::var("OSMIUM_UPDATE_VERSION") {
            cfg.update_version = v;
        }
        cfg
    }

    /// for_tests returns a loopback config with OTP disclosure and a loose rate limit.
    /// Callers still share the dev MySQL database, so tests must use an itest- email prefix.
    pub fn for_tests() -> Self {
        let mut cfg = Self::local_defaults();
        cfg.bind = "127.0.0.1:0".parse().expect("bind");
        cfg.public_base = String::new();
        cfg.stun_bind = "127.0.0.1:0".parse().expect("stun");
        cfg.expose_otp = true;
        cfg.oauth_dev = true;
        cfg.rate_per_minute = 100_000;
        cfg.qr_confirm_min_ms = 0;
        cfg.daily_remote_limit = 1000;
        cfg.update_version = "9.9.9".into();
        cfg.update_version_code = 99;
        cfg.update_notes = "test manifest".into();
        cfg.update_installer = "https://example.com/OsmiumSetup.exe".into();
        cfg.update_portable = "https://example.com/OsmiumPortable.exe".into();
        cfg.update_apk = "https://example.com/osmium.apk".into();
        cfg
    }

    /// local_defaults points at the dev MySQL account and the Redis password.
    /// public_base is the tunnel origin clients use to reach this process.
    fn local_defaults() -> Self {
        Self {
            bind: "0.0.0.0:8787".parse().expect("bind"),
            public_base: "http://85.137.240.103:42098".into(),
            mysql_url: "mysql://dev:dev_dev_pw@127.0.0.1:3306/app?charset=utf8mb4".into(),
            redis_url: "redis://:redis_dev_pw@127.0.0.1:6379/0".into(),
            hmac_key: "osmium-dev-hmac-key".into(),
            stun_bind: "0.0.0.0:3478".parse().expect("stun"),
            expose_otp: false,
            oauth_dev: false,
            rate_per_minute: 600,
            daily_remote_limit: 50,
            qr_confirm_min_ms: 1000,
            stoken_ttl_sec: 30 * 24 * 3600,
            ltoken_ttl_sec: 30 * 60,
            max_login_keys: 10,
            max_quick_apps: 100,
            max_devices: 1000,
            power_cooldown_ms: 5000,
            connect_cooldown_ms: 15000,
            bridge_timeout_ms: 60_000,
            presence_ttl_sec: 45,
            update_version: String::new(),
            update_version_code: 0,
            update_notes: String::new(),
            update_installer: String::new(),
            update_portable: String::new(),
            update_apk: String::new(),
        }
    }
}

/// env_flag treats 1, true, and yes as enabled, and 0, false, and no as disabled.
fn env_flag(name: &str, default: bool) -> bool {
    match env::var(name) {
        Ok(v) => matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        Err(_) => default,
    }
}
