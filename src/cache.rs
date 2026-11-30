//! cache.rs is the Redis side of the backend: captcha, OTP, presence, tickets,
//! and counters. MySQL remains the account record. Keys are prefixed `osmium:`
//! so this process does not collide with other users of the same Redis.

use crate::error::ApiError;
use redis::AsyncCommands;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::time::Duration;

/// Cache clones a multiplexed Redis connection for each command.
#[derive(Clone)]
pub struct Cache {
    conn: redis::aio::MultiplexedConnection,
}

impl Cache {
    /// connect authenticates with the URL password and keeps one multiplexed socket.
    pub async fn connect(url: &str) -> Result<Self, String> {
        let client = redis::Client::open(url).map_err(|e| e.to_string())?;
        let conn = client
            .get_multiplexed_async_connection_with_config(
                &redis::AsyncConnectionConfig::new()
                    .set_connection_timeout(Duration::from_secs(3))
                    .set_response_timeout(Duration::from_secs(3)),
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(Self { conn })
    }

    /// set_json writes a JSON value with a TTL in seconds.
    pub async fn set_json<T: Serialize>(&self, key: &str, value: &T, ttl_sec: u64) -> Result<(), ApiError> {
        let text = serde_json::to_string(value).map_err(|_| ApiError::internal())?;
        let mut con = self.conn.clone();
        con.set_ex::<_, _, ()>(key, text, ttl_sec)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "redis set");
                ApiError::internal()
            })
    }

    /// get_json reads a JSON value, returning None when the key is absent.
    pub async fn get_json<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, ApiError> {
        let mut con = self.conn.clone();
        let text: Option<String> = con.get(key).await.map_err(|e| {
            tracing::error!(error = %e, "redis get");
            ApiError::internal()
        })?;
        match text {
            None => Ok(None),
            Some(text) => serde_json::from_str(&text).map(Some).map_err(|_| ApiError::internal()),
        }
    }

    /// del removes one key and ignores a missing key.
    pub async fn del(&self, key: &str) -> Result<(), ApiError> {
        let mut con = self.conn.clone();
        let () = con.del(key).await.map_err(|e| {
            tracing::error!(error = %e, "redis del");
            ApiError::internal()
        })?;
        Ok(())
    }

    /// incr_ttl increments a counter and sets its TTL when this is the first hit.
    pub async fn incr_ttl(&self, key: &str, ttl_sec: u64) -> Result<i64, ApiError> {
        let mut con = self.conn.clone();
        let n: i64 = con.incr(key, 1).await.map_err(|e| {
            tracing::error!(error = %e, "redis incr");
            ApiError::internal()
        })?;
        if n == 1 {
            let () = con.expire(key, ttl_sec as i64).await.map_err(|e| {
                tracing::error!(error = %e, "redis expire");
                ApiError::internal()
            })?;
        }
        Ok(n)
    }

    /// set_raw writes a string with TTL.
    pub async fn set_raw(&self, key: &str, value: &str, ttl_sec: u64) -> Result<(), ApiError> {
        let mut con = self.conn.clone();
        con.set_ex::<_, _, ()>(key, value, ttl_sec).await.map_err(|e| {
            tracing::error!(error = %e, "redis set raw");
            ApiError::internal()
        })
    }

    /// get_raw reads a string key.
    pub async fn get_raw(&self, key: &str) -> Result<Option<String>, ApiError> {
        let mut con = self.conn.clone();
        con.get(key).await.map_err(|e| {
            tracing::error!(error = %e, "redis get raw");
            ApiError::internal()
        })
    }

    /// scan_del deletes every key matching the glob, used at startup for stale presence.
    pub async fn scan_del(&self, pattern: &str) -> Result<(), ApiError> {
        let mut con = self.conn.clone();
        let mut cursor: u64 = 0;
        loop {
            let (next, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(pattern)
                .arg("COUNT")
                .arg(200)
                .query_async(&mut con)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "redis scan");
                    ApiError::internal()
                })?;
            if !keys.is_empty() {
                let () = con.del(keys).await.map_err(|e| {
                    tracing::error!(error = %e, "redis scan del");
                    ApiError::internal()
                })?;
            }
            cursor = next;
            if cursor == 0 {
                break;
            }
        }
        Ok(())
    }
}

/// key joins the osmium prefix and the caller segments with colons.
pub fn key(parts: &[&str]) -> String {
    let mut out = String::from("osmium");
    for part in parts {
        out.push(':');
        out.push_str(part);
    }
    out
}
