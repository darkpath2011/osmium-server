//! db.rs owns the MySQL schema and the row load/save calls for accounts.
//! Tables are prefixed `osmium_` so they can live in the shared `app` database
//! without taking over unrelated products. A schema version mismatch drops only
//! those tables and recreates them; other tables in `app` are left alone.

use crate::error::ApiError;
use crate::model::{Device, LoginKeyRow, QuickAppRow, User};
use sqlx::mysql::MySqlPoolOptions;
use sqlx::MySqlPool;

const SCHEMA: &str = "1";

/// Db is a cheap clone of the MySQL pool.
#[derive(Clone)]
pub struct Db {
    pool: MySqlPool,
}

impl Db {
    /// connect opens the pool and applies the versioned schema before serving.
    pub async fn connect(url: &str) -> Result<Self, String> {
        let pool = MySqlPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect(url)
            .await
            .map_err(|e| e.to_string())?;
        let db = Self { pool };
        db.migrate().await.map_err(|e| e.to_string())?;
        Ok(db)
    }

    /// migrate creates the osmium tables or rebuilds them when the version changes.
    async fn migrate(&self) -> Result<(), sqlx::Error> {
        let _ = sqlx::query(
            "CREATE TABLE IF NOT EXISTS osmium_meta (k VARCHAR(32) PRIMARY KEY, v VARCHAR(64) NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        )
        .execute(&self.pool)
        .await?;
        let current: Option<String> = sqlx::query_scalar("SELECT v FROM osmium_meta WHERE k='schema'")
            .fetch_optional(&self.pool)
            .await?;
        if current.as_deref() != Some(SCHEMA) {
            for table in [
                "osmium_tokens",
                "osmium_login_keys",
                "osmium_blacklist",
                "osmium_login_history",
                "osmium_remote_history",
                "osmium_quick_launch",
                "osmium_oauth",
                "osmium_devices",
                "osmium_users",
            ] {
                sqlx::query(&format!("DROP TABLE IF EXISTS {table}"))
                    .execute(&self.pool)
                    .await?;
            }
            self.create_tables().await?;
            sqlx::query("INSERT INTO osmium_meta (k, v) VALUES ('schema', ?) ON DUPLICATE KEY UPDATE v=VALUES(v)")
                .bind(SCHEMA)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    /// create_tables builds the durable account, device, history, and token tables.
    async fn create_tables(&self) -> Result<(), sqlx::Error> {
        let statements = [
            "CREATE TABLE osmium_users (
                id VARCHAR(64) PRIMARY KEY,
                email VARCHAR(320) NOT NULL,
                email_norm VARCHAR(320) NOT NULL,
                password_hash VARCHAR(255) NULL,
                username VARCHAR(64) NOT NULL,
                avatar_data MEDIUMTEXT NULL,
                recovery_email VARCHAR(320) NULL,
                locked TINYINT NOT NULL DEFAULT 0,
                locked_at VARCHAR(40) NULL,
                totp_secret VARCHAR(128) NULL,
                two_fa_enabled TINYINT NOT NULL DEFAULT 0,
                username_changed_at BIGINT NULL,
                avatar_changed_at BIGINT NULL,
                email_changed_at BIGINT NULL,
                password_reset_at BIGINT NULL,
                recovery_email_changed_at BIGINT NULL,
                created_at BIGINT NOT NULL,
                UNIQUE KEY uq_osmium_email (email_norm)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
            "CREATE TABLE osmium_devices (
                id VARCHAR(16) PRIMARY KEY,
                secret VARCHAR(128) NOT NULL,
                user_id VARCHAR(64) NULL,
                raw_name VARCHAR(255) NOT NULL,
                custom_name VARCHAR(255) NULL,
                os_version VARCHAR(255) NOT NULL,
                last_ip VARCHAR(64) NOT NULL,
                allow_remote TINYINT NOT NULL DEFAULT 1,
                allow_quick_launch TINYINT NOT NULL DEFAULT 0,
                allow_remote_power TINYINT NOT NULL DEFAULT 0,
                wol_macs_json TEXT NOT NULL,
                wol_broadcasts_json TEXT NOT NULL,
                wol_ready TINYINT NOT NULL DEFAULT 0,
                client_version VARCHAR(32) NOT NULL,
                last_active_at BIGINT NOT NULL,
                KEY idx_osmium_dev_user (user_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
            "CREATE TABLE osmium_tokens (
                token_hash CHAR(64) PRIMARY KEY,
                kind VARCHAR(16) NOT NULL,
                user_id VARCHAR(64) NOT NULL,
                device_id VARCHAR(16) NOT NULL,
                expires_at BIGINT NOT NULL,
                KEY idx_osmium_token_user (user_id),
                KEY idx_osmium_token_device (device_id, kind)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
            "CREATE TABLE osmium_login_keys (
                id VARCHAR(64) PRIMARY KEY,
                user_id VARCHAR(64) NOT NULL,
                name VARCHAR(128) NOT NULL,
                key_prefix VARCHAR(32) NOT NULL,
                key_hash CHAR(64) NOT NULL,
                created_at BIGINT NOT NULL,
                last_used_at BIGINT NULL,
                UNIQUE KEY uq_osmium_key_hash (key_hash),
                KEY idx_osmium_key_user (user_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
            "CREATE TABLE osmium_blacklist (
                owner_user_id VARCHAR(64) NOT NULL,
                blocked_user_id VARCHAR(64) NOT NULL,
                created_at BIGINT NOT NULL,
                PRIMARY KEY (owner_user_id, blocked_user_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
            "CREATE TABLE osmium_login_history (
                id VARCHAR(64) PRIMARY KEY,
                user_id VARCHAR(64) NOT NULL,
                device_id VARCHAR(16) NOT NULL,
                device_name VARCHAR(255) NOT NULL,
                os_version VARCHAR(255) NOT NULL,
                ip VARCHAR(64) NOT NULL,
                event_type VARCHAR(32) NOT NULL,
                created_at BIGINT NOT NULL,
                KEY idx_osmium_login_hist (user_id, created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
            "CREATE TABLE osmium_remote_history (
                id VARCHAR(64) PRIMARY KEY,
                user_id VARCHAR(64) NOT NULL,
                session_id VARCHAR(64) NOT NULL,
                role VARCHAR(16) NOT NULL,
                same_account TINYINT NOT NULL,
                view_only TINYINT NOT NULL,
                in_progress TINYINT NOT NULL,
                local_device_id VARCHAR(16) NOT NULL,
                local_device_name VARCHAR(255) NOT NULL,
                peer_device_id VARCHAR(16) NOT NULL,
                peer_device_name VARCHAR(255) NOT NULL,
                peer_user_name VARCHAR(255) NOT NULL,
                started_at BIGINT NOT NULL,
                ended_at BIGINT NULL,
                duration_sec BIGINT NULL,
                KEY idx_osmium_remote_user (user_id, started_at),
                KEY idx_osmium_remote_session (session_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
            "CREATE TABLE osmium_quick_launch (
                id VARCHAR(64) PRIMARY KEY,
                user_id VARCHAR(64) NOT NULL,
                device_id VARCHAR(16) NOT NULL,
                name VARCHAR(255) NOT NULL,
                exe_path TEXT NOT NULL,
                icon_data MEDIUMTEXT NULL,
                created_at BIGINT NOT NULL,
                KEY idx_osmium_ql_user (user_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
            "CREATE TABLE osmium_oauth (
                provider VARCHAR(16) NOT NULL,
                subject VARCHAR(191) NOT NULL,
                user_id VARCHAR(64) NOT NULL,
                PRIMARY KEY (provider, subject),
                KEY idx_osmium_oauth_user (user_id, provider)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        ];
        for sql in statements {
            sqlx::query(sql).execute(&self.pool).await?;
        }
        Ok(())
    }

    /// user_by_email loads an account by the normalized address.
    pub async fn user_by_email(&self, email_norm: &str) -> Result<Option<User>, ApiError> {
        sqlx::query_as::<_, User>(&format!("SELECT {USER_COLS} FROM osmium_users WHERE email_norm=?"))
            .bind(email_norm)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)
    }

    /// user_by_id loads an account by its public id.
    pub async fn user_by_id(&self, id: &str) -> Result<Option<User>, ApiError> {
        sqlx::query_as::<_, User>(&format!("SELECT {USER_COLS} FROM osmium_users WHERE id=?"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)
    }

    /// save_user inserts or replaces every mutable account column.
    pub async fn save_user(&self, u: &User) -> Result<(), ApiError> {
        sqlx::query(
            "INSERT INTO osmium_users (id, email, email_norm, password_hash, username, avatar_data, recovery_email, locked, locked_at, totp_secret, two_fa_enabled, username_changed_at, avatar_changed_at, email_changed_at, password_reset_at, recovery_email_changed_at, created_at)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
             ON DUPLICATE KEY UPDATE email=VALUES(email), email_norm=VALUES(email_norm), password_hash=VALUES(password_hash), username=VALUES(username), avatar_data=VALUES(avatar_data), recovery_email=VALUES(recovery_email), locked=VALUES(locked), locked_at=VALUES(locked_at), totp_secret=VALUES(totp_secret), two_fa_enabled=VALUES(two_fa_enabled), username_changed_at=VALUES(username_changed_at), avatar_changed_at=VALUES(avatar_changed_at), email_changed_at=VALUES(email_changed_at), password_reset_at=VALUES(password_reset_at), recovery_email_changed_at=VALUES(recovery_email_changed_at)",
        )
        .bind(&u.id)
        .bind(&u.email)
        .bind(&u.email_norm)
        .bind(&u.password_hash)
        .bind(&u.username)
        .bind(&u.avatar_data)
        .bind(&u.recovery_email)
        .bind(u.locked)
        .bind(&u.locked_at)
        .bind(&u.totp_secret)
        .bind(u.two_fa_enabled)
        .bind(u.username_changed_at)
        .bind(u.avatar_changed_at)
        .bind(u.email_changed_at)
        .bind(u.password_reset_at)
        .bind(u.recovery_email_changed_at)
        .bind(u.created_at)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(db_err)
    }

    /// email_or_recovery_used reports whether some other account already holds this address.
    pub async fn email_or_recovery_used(&self, email_norm: &str, except_user: &str) -> Result<bool, ApiError> {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM osmium_users WHERE id<>? AND (email_norm=? OR LOWER(IFNULL(recovery_email,''))=?)",
        )
        .bind(except_user)
        .bind(email_norm)
        .bind(email_norm)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(n > 0)
    }

    /// device_by_id loads one machine row.
    pub async fn device_by_id(&self, id: &str) -> Result<Option<Device>, ApiError> {
        sqlx::query_as::<_, Device>(&format!("SELECT {DEVICE_COLS} FROM osmium_devices WHERE id=?"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)
    }

    /// devices_by_user lists machines owned by the account, ordered by id for a stable list.
    pub async fn devices_by_user(&self, user_id: &str) -> Result<Vec<Device>, ApiError> {
        sqlx::query_as::<_, Device>(&format!(
            "SELECT {DEVICE_COLS} FROM osmium_devices WHERE user_id=? ORDER BY id"
        ))
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)
    }

    /// count_devices counts machines already bound to the account.
    pub async fn count_devices(&self, user_id: &str) -> Result<i64, ApiError> {
        sqlx::query_scalar("SELECT COUNT(*) FROM osmium_devices WHERE user_id=?")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await
            .map_err(db_err)
    }

    /// save_device inserts or updates one machine row.
    pub async fn save_device(&self, d: &Device) -> Result<(), ApiError> {
        sqlx::query(
            "INSERT INTO osmium_devices (id, secret, user_id, raw_name, custom_name, os_version, last_ip, allow_remote, allow_quick_launch, allow_remote_power, wol_macs_json, wol_broadcasts_json, wol_ready, client_version, last_active_at)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
             ON DUPLICATE KEY UPDATE secret=VALUES(secret), user_id=VALUES(user_id), raw_name=VALUES(raw_name), custom_name=VALUES(custom_name), os_version=VALUES(os_version), last_ip=VALUES(last_ip), allow_remote=VALUES(allow_remote), allow_quick_launch=VALUES(allow_quick_launch), allow_remote_power=VALUES(allow_remote_power), wol_macs_json=VALUES(wol_macs_json), wol_broadcasts_json=VALUES(wol_broadcasts_json), wol_ready=VALUES(wol_ready), client_version=VALUES(client_version), last_active_at=VALUES(last_active_at)",
        )
        .bind(&d.id)
        .bind(&d.secret)
        .bind(&d.user_id)
        .bind(&d.raw_name)
        .bind(&d.custom_name)
        .bind(&d.os_version)
        .bind(&d.last_ip)
        .bind(d.allow_remote)
        .bind(d.allow_quick_launch)
        .bind(d.allow_remote_power)
        .bind(&d.wol_macs_json)
        .bind(&d.wol_broadcasts_json)
        .bind(d.wol_ready)
        .bind(&d.client_version)
        .bind(d.last_active_at)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(db_err)
    }

    /// delete_device removes one machine and its tokens.
    pub async fn delete_device(&self, id: &str) -> Result<(), ApiError> {
        sqlx::query("DELETE FROM osmium_tokens WHERE device_id=?").bind(id).execute(&self.pool).await.map_err(db_err)?;
        sqlx::query("DELETE FROM osmium_devices WHERE id=?").bind(id).execute(&self.pool).await.map(|_| ()).map_err(db_err)
    }

    /// insert_token stores the hash of a new stoken or ltoken.
    pub async fn insert_token(&self, hash: &str, kind: &str, user_id: &str, device_id: &str, expires_at: i64) -> Result<(), ApiError> {
        sqlx::query("INSERT INTO osmium_tokens (token_hash, kind, user_id, device_id, expires_at) VALUES (?,?,?,?,?)")
            .bind(hash)
            .bind(kind)
            .bind(user_id)
            .bind(device_id)
            .bind(expires_at)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(db_err)
    }

    /// token loads one unexpired-or-not row by hash. Callers check expires_at.
    pub async fn token(&self, hash: &str) -> Result<Option<TokenRow>, ApiError> {
        sqlx::query_as::<_, TokenRow>("SELECT token_hash, kind, user_id, device_id, expires_at FROM osmium_tokens WHERE token_hash=?")
            .bind(hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)
    }

    /// delete_token removes one hash.
    pub async fn delete_token(&self, hash: &str) -> Result<(), ApiError> {
        sqlx::query("DELETE FROM osmium_tokens WHERE token_hash=?").bind(hash).execute(&self.pool).await.map(|_| ()).map_err(db_err)
    }

    /// delete_user_tokens removes every stoken and ltoken for the account.
    pub async fn delete_user_tokens(&self, user_id: &str) -> Result<(), ApiError> {
        sqlx::query("DELETE FROM osmium_tokens WHERE user_id=?").bind(user_id).execute(&self.pool).await.map(|_| ()).map_err(db_err)
    }

    /// delete_device_ltokens removes short tokens so a refresh cannot leave two valid ltokens.
    pub async fn delete_device_ltokens(&self, device_id: &str) -> Result<(), ApiError> {
        sqlx::query("DELETE FROM osmium_tokens WHERE device_id=? AND kind='ltoken'")
            .bind(device_id)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(db_err)
    }

    /// insert_login_history appends one login or logout event.
    pub async fn insert_login_history(&self, id: &str, user_id: &str, device_id: &str, name: &str, os: &str, ip: &str, event: &str, created_at: i64) -> Result<(), ApiError> {
        sqlx::query("INSERT INTO osmium_login_history (id, user_id, device_id, device_name, os_version, ip, event_type, created_at) VALUES (?,?,?,?,?,?,?,?)")
            .bind(id).bind(user_id).bind(device_id).bind(name).bind(os).bind(ip).bind(event).bind(created_at)
            .execute(&self.pool).await.map(|_| ()).map_err(db_err)
    }

    /// login_history returns the newest events for the account page.
    pub async fn login_history(&self, user_id: &str) -> Result<Vec<HistRow>, ApiError> {
        sqlx::query_as::<_, HistRow>("SELECT id, device_id, device_name, os_version, ip, event_type, created_at FROM osmium_login_history WHERE user_id=? ORDER BY created_at DESC LIMIT 200")
            .bind(user_id).fetch_all(&self.pool).await.map_err(db_err)
    }

    /// insert_remote_history writes one side of a session, host or controller.
    pub async fn insert_remote_history(&self, row: &RemoteInsert) -> Result<(), ApiError> {
        sqlx::query("INSERT INTO osmium_remote_history (id, user_id, session_id, role, same_account, view_only, in_progress, local_device_id, local_device_name, peer_device_id, peer_device_name, peer_user_name, started_at, ended_at, duration_sec) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(&row.id).bind(&row.user_id).bind(&row.session_id).bind(&row.role)
            .bind(if row.same_account { 1 } else { 0 }).bind(if row.view_only { 1 } else { 0 }).bind(1i8)
            .bind(&row.local_device_id).bind(&row.local_device_name).bind(&row.peer_device_id).bind(&row.peer_device_name).bind(&row.peer_user_name)
            .bind(row.started_at).bind(None::<i64>).bind(None::<i64>)
            .execute(&self.pool).await.map(|_| ()).map_err(db_err)
    }

    /// finish_remote_history closes every open row for the session id.
    pub async fn finish_remote_history(&self, session_id: &str, ended_at: i64, duration_sec: i64) -> Result<(), ApiError> {
        sqlx::query("UPDATE osmium_remote_history SET in_progress=0, ended_at=?, duration_sec=? WHERE session_id=? AND in_progress=1")
            .bind(ended_at).bind(duration_sec).bind(session_id)
            .execute(&self.pool).await.map(|_| ()).map_err(db_err)
    }

    /// remote_history lists both roles the account participated in.
    pub async fn remote_history(&self, user_id: &str) -> Result<Vec<RemoteRow>, ApiError> {
        sqlx::query_as::<_, RemoteRow>("SELECT id, session_id, role, same_account, view_only, in_progress, local_device_id, local_device_name, peer_device_id, peer_device_name, peer_user_name, started_at, ended_at, duration_sec FROM osmium_remote_history WHERE user_id=? ORDER BY started_at DESC LIMIT 200")
            .bind(user_id).fetch_all(&self.pool).await.map_err(db_err)
    }

    /// blacklist_has reports whether the owner blocked the controller account.
    pub async fn blacklist_has(&self, owner: &str, blocked: &str) -> Result<bool, ApiError> {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM osmium_blacklist WHERE owner_user_id=? AND blocked_user_id=?")
            .bind(owner).bind(blocked).fetch_one(&self.pool).await.map_err(db_err)?;
        Ok(n > 0)
    }

    /// blacklist_add inserts one pair and ignores a duplicate.
    pub async fn blacklist_add(&self, owner: &str, blocked: &str, created_at: i64) -> Result<(), ApiError> {
        sqlx::query("INSERT IGNORE INTO osmium_blacklist (owner_user_id, blocked_user_id, created_at) VALUES (?,?,?)")
            .bind(owner).bind(blocked).bind(created_at).execute(&self.pool).await.map(|_| ()).map_err(db_err)
    }

    /// blacklist_remove deletes one pair.
    pub async fn blacklist_remove(&self, owner: &str, blocked: &str) -> Result<(), ApiError> {
        sqlx::query("DELETE FROM osmium_blacklist WHERE owner_user_id=? AND blocked_user_id=?")
            .bind(owner).bind(blocked).execute(&self.pool).await.map(|_| ()).map_err(db_err)
    }

    /// blacklist_list returns blocked ids and timestamps for the account page.
    pub async fn blacklist_list(&self, owner: &str) -> Result<Vec<(String, i64)>, ApiError> {
        let rows: Vec<(String, i64)> = sqlx::query_as("SELECT blocked_user_id, created_at FROM osmium_blacklist WHERE owner_user_id=? ORDER BY created_at")
            .bind(owner).fetch_all(&self.pool).await.map_err(db_err)?;
        Ok(rows)
    }

    /// insert_login_key stores a new hashed key.
    pub async fn insert_login_key(&self, row: &LoginKeyRow) -> Result<(), ApiError> {
        sqlx::query("INSERT INTO osmium_login_keys (id, user_id, name, key_prefix, key_hash, created_at, last_used_at) VALUES (?,?,?,?,?,?,?)")
            .bind(&row.id).bind(&row.user_id).bind(&row.name).bind(&row.key_prefix).bind(&row.key_hash).bind(row.created_at).bind(row.last_used_at)
            .execute(&self.pool).await.map(|_| ()).map_err(db_err)
    }

    /// login_keys lists key metadata, never the hash, for one account.
    pub async fn login_keys(&self, user_id: &str) -> Result<Vec<LoginKeyRow>, ApiError> {
        sqlx::query_as::<_, LoginKeyRow>("SELECT id, user_id, name, key_prefix, key_hash, created_at, last_used_at FROM osmium_login_keys WHERE user_id=? ORDER BY created_at")
            .bind(user_id).fetch_all(&self.pool).await.map_err(db_err)
    }

    /// login_key_by_hash finds the key presented at login.
    pub async fn login_key_by_hash(&self, hash: &str) -> Result<Option<LoginKeyRow>, ApiError> {
        sqlx::query_as::<_, LoginKeyRow>("SELECT id, user_id, name, key_prefix, key_hash, created_at, last_used_at FROM osmium_login_keys WHERE key_hash=?")
            .bind(hash).fetch_optional(&self.pool).await.map_err(db_err)
    }

    /// touch_login_key records the last successful use.
    pub async fn touch_login_key(&self, id: &str, at: i64) -> Result<(), ApiError> {
        sqlx::query("UPDATE osmium_login_keys SET last_used_at=? WHERE id=?").bind(at).bind(id).execute(&self.pool).await.map(|_| ()).map_err(db_err)
    }

    /// delete_login_key removes one key owned by the account.
    pub async fn delete_login_key(&self, user_id: &str, id: &str) -> Result<u64, ApiError> {
        let r = sqlx::query("DELETE FROM osmium_login_keys WHERE user_id=? AND id=?").bind(user_id).bind(id).execute(&self.pool).await.map_err(db_err)?;
        Ok(r.rows_affected())
    }

    /// count_login_keys returns the current key count against max_keys.
    pub async fn count_login_keys(&self, user_id: &str) -> Result<i64, ApiError> {
        sqlx::query_scalar("SELECT COUNT(*) FROM osmium_login_keys WHERE user_id=?").bind(user_id).fetch_one(&self.pool).await.map_err(db_err)
    }

    /// insert_app stores one quick-launch shortcut.
    pub async fn insert_app(&self, row: &QuickAppRow) -> Result<(), ApiError> {
        sqlx::query("INSERT INTO osmium_quick_launch (id, user_id, device_id, name, exe_path, icon_data, created_at) VALUES (?,?,?,?,?,?,?)")
            .bind(&row.id).bind(&row.user_id).bind(&row.device_id).bind(&row.name).bind(&row.exe_path).bind(&row.icon_data).bind(row.created_at)
            .execute(&self.pool).await.map(|_| ()).map_err(db_err)
    }

    /// apps lists shortcuts for the account.
    pub async fn apps(&self, user_id: &str) -> Result<Vec<QuickAppRow>, ApiError> {
        sqlx::query_as::<_, QuickAppRow>("SELECT id, user_id, device_id, name, exe_path, icon_data, created_at FROM osmium_quick_launch WHERE user_id=? ORDER BY created_at")
            .bind(user_id).fetch_all(&self.pool).await.map_err(db_err)
    }

    /// count_apps returns the shortcut count.
    pub async fn count_apps(&self, user_id: &str) -> Result<i64, ApiError> {
        sqlx::query_scalar("SELECT COUNT(*) FROM osmium_quick_launch WHERE user_id=?").bind(user_id).fetch_one(&self.pool).await.map_err(db_err)
    }

    /// delete_app removes one shortcut owned by the account.
    pub async fn delete_app(&self, user_id: &str, id: &str) -> Result<u64, ApiError> {
        let r = sqlx::query("DELETE FROM osmium_quick_launch WHERE user_id=? AND id=?").bind(user_id).bind(id).execute(&self.pool).await.map_err(db_err)?;
        Ok(r.rows_affected())
    }

    /// oauth_subject finds the account bound to a provider identity.
    pub async fn oauth_subject(&self, provider: &str, subject: &str) -> Result<Option<String>, ApiError> {
        sqlx::query_scalar("SELECT user_id FROM osmium_oauth WHERE provider=? AND subject=?")
            .bind(provider).bind(subject).fetch_optional(&self.pool).await.map_err(db_err)
    }

    /// oauth_user_provider finds an existing binding for this account and channel.
    pub async fn oauth_user_provider(&self, user_id: &str, provider: &str) -> Result<Option<String>, ApiError> {
        sqlx::query_scalar("SELECT subject FROM osmium_oauth WHERE user_id=? AND provider=?")
            .bind(user_id).bind(provider).fetch_optional(&self.pool).await.map_err(db_err)
    }

    /// oauth_providers lists channels already bound to the account.
    pub async fn oauth_providers(&self, user_id: &str) -> Result<Vec<String>, ApiError> {
        sqlx::query_scalar("SELECT provider FROM osmium_oauth WHERE user_id=?")
            .bind(user_id).fetch_all(&self.pool).await.map_err(db_err)
    }

    /// insert_oauth binds a provider subject to an account.
    pub async fn insert_oauth(&self, provider: &str, subject: &str, user_id: &str) -> Result<(), ApiError> {
        sqlx::query("INSERT INTO osmium_oauth (provider, subject, user_id) VALUES (?,?,?)")
            .bind(provider).bind(subject).bind(user_id).execute(&self.pool).await.map(|_| ()).map_err(db_err)
    }

    /// delete_oauth removes one channel from the account.
    pub async fn delete_oauth(&self, user_id: &str, provider: &str) -> Result<u64, ApiError> {
        let r = sqlx::query("DELETE FROM osmium_oauth WHERE user_id=? AND provider=?").bind(user_id).bind(provider).execute(&self.pool).await.map_err(db_err)?;
        Ok(r.rows_affected())
    }

    /// purge_email_prefix deletes test accounts whose normalized email starts with prefix.
    pub async fn purge_email_prefix(&self, prefix: &str) -> Result<u64, ApiError> {
        let like = format!("{prefix}%");
        let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM osmium_users WHERE email_norm LIKE ?")
            .bind(&like).fetch_all(&self.pool).await.map_err(db_err)?;
        let n = ids.len() as u64;
        for id in ids {
            self.delete_user_tree(&id).await?;
        }
        Ok(n)
    }

    /// delete_user_tree removes an account and the rows that point at it.
    pub async fn delete_user_tree(&self, user_id: &str) -> Result<(), ApiError> {
        for sql in [
            "DELETE FROM osmium_tokens WHERE user_id=?",
            "DELETE FROM osmium_login_keys WHERE user_id=?",
            "DELETE FROM osmium_login_history WHERE user_id=?",
            "DELETE FROM osmium_remote_history WHERE user_id=?",
            "DELETE FROM osmium_quick_launch WHERE user_id=?",
            "DELETE FROM osmium_oauth WHERE user_id=?",
            "DELETE FROM osmium_devices WHERE user_id=?",
        ] {
            sqlx::query(sql).bind(user_id).execute(&self.pool).await.map_err(db_err)?;
        }
        sqlx::query("DELETE FROM osmium_blacklist WHERE owner_user_id=? OR blocked_user_id=?")
            .bind(user_id).bind(user_id).execute(&self.pool).await.map_err(db_err)?;
        sqlx::query("DELETE FROM osmium_users WHERE id=?").bind(user_id).execute(&self.pool).await.map(|_| ()).map_err(db_err)
    }
}

const USER_COLS: &str = "id, email, email_norm, password_hash, username, avatar_data, recovery_email, locked, locked_at, totp_secret, two_fa_enabled, username_changed_at, avatar_changed_at, email_changed_at, password_reset_at, recovery_email_changed_at, created_at";

const DEVICE_COLS: &str = "id, secret, user_id, raw_name, custom_name, os_version, last_ip, allow_remote, allow_quick_launch, allow_remote_power, wol_macs_json, wol_broadcasts_json, wol_ready, client_version, last_active_at";

/// TokenRow is one stored session token hash.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct TokenRow {
    /// token_hash is the SHA-256 hex of the presented secret.
    pub token_hash: String,
    /// kind is stoken or ltoken.
    pub kind: String,
    /// user_id owns the token.
    pub user_id: String,
    /// device_id is the machine the token was issued to.
    pub device_id: String,
    /// expires_at is the Unix millisecond after which the token is rejected.
    pub expires_at: i64,
}

/// HistRow is one login-history record before RFC3339 formatting.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct HistRow {
    /// id is the event id.
    pub id: String,
    /// device_id is the machine that signed in.
    pub device_id: String,
    /// device_name is the name captured at the event.
    pub device_name: String,
    /// os_version is the operating system captured at the event.
    pub os_version: String,
    /// ip is the peer address captured at the event.
    pub ip: String,
    /// event_type is login or logout.
    pub event_type: String,
    /// created_at is Unix milliseconds.
    pub created_at: i64,
}

/// RemoteInsert is the writable half of one history side.
pub struct RemoteInsert {
    /// id is the row id.
    pub id: String,
    /// user_id is the account that will see this row.
    pub user_id: String,
    /// session_id groups the host and controller rows.
    pub session_id: String,
    /// role is host or controller.
    pub role: String,
    /// same_account copies the session flag.
    pub same_account: bool,
    /// view_only copies the session flag.
    pub view_only: bool,
    /// local_device_id is this side's device.
    pub local_device_id: String,
    /// local_device_name is this side's display name.
    pub local_device_name: String,
    /// peer_device_id is the other device.
    pub peer_device_id: String,
    /// peer_device_name is the other display name.
    pub peer_device_name: String,
    /// peer_user_name is the other account's username.
    pub peer_user_name: String,
    /// started_at is Unix milliseconds.
    pub started_at: i64,
}

/// RemoteRow is one history side read back for HTTP.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct RemoteRow {
    /// id is the row id.
    pub id: String,
    /// session_id groups the pair.
    pub session_id: String,
    /// role is host or controller.
    pub role: String,
    /// same_account is 1 when both devices shared an account.
    pub same_account: i8,
    /// view_only is 1 when the controller requested view only.
    pub view_only: i8,
    /// in_progress is 1 until session_end closes the row.
    pub in_progress: i8,
    /// local_device_id is this side.
    pub local_device_id: String,
    /// local_device_name is this side's name.
    pub local_device_name: String,
    /// peer_device_id is the other side.
    pub peer_device_id: String,
    /// peer_device_name is the other side's name.
    pub peer_device_name: String,
    /// peer_user_name is the other username.
    pub peer_user_name: String,
    /// started_at is Unix milliseconds.
    pub started_at: i64,
    /// ended_at is Unix milliseconds, null while the session is open.
    pub ended_at: Option<i64>,
    /// duration_sec is the closed length, null while open.
    pub duration_sec: Option<i64>,
}

/// db_err logs the SQL failure and returns the public internal code.
fn db_err(err: sqlx::Error) -> ApiError {
    tracing::error!(error = %err, "mysql");
    ApiError::internal()
}
