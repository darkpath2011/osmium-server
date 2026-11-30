//! app.rs is the process-wide handle shared by HTTP, signaling, and the relay.
//! MySQL and Redis are reached through this type. WebSocket senders stay in a
//! mutex because a socket cannot be stored in Redis. Callers enqueue Push
//! values and return; the socket task is the only writer for its connection,
//! so a handler never waits on a slow client while holding the live lock.

use crate::cache::{self, Cache};
use crate::config::Config;
use crate::crypto::{self, eq};
use crate::db::Db;
use crate::error::{ApiError, Outcome, Push};
use crate::model::{Device, DeviceIn, Presence, Session, Ticket, User};
use crate::util::{self, mask_ip};
use axum::response::IntoResponse;
use axum::response::Response;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};

/// RelayOut is one frame the relay task writes to its WebSocket.
#[derive(Clone, Debug)]
pub enum RelayOut {
    /// Text is a JSON control frame such as relay_peer_ready or relay_ack.
    Text(String),
    /// Binary is an opaque media batch forwarded without inspection.
    Binary(Vec<u8>),
}

/// LiveSock is the outbound half of one signaling connection.
pub struct LiveSock {
    /// tx queues JSON text; the socket task drains it.
    pub tx: mpsc::UnboundedSender<String>,
    /// generation lets an old task ignore itself after a newer login kicked it.
    pub generation: u64,
    /// user_id is the account bound by the current ltoken, if any.
    pub user_id: Option<String>,
}

/// Live is the in-process half of signaling and relay state.
pub struct Live {
    /// sockets maps a device id to its current signaling sender.
    pub sockets: HashMap<String, LiveSock>,
    /// sessions maps a session id to the remote-control state machine.
    pub sessions: HashMap<String, Session>,
    /// tickets maps a relay token to its one-time binding.
    pub tickets: HashMap<String, Ticket>,
    /// relays maps `session|channel|role` to that socket's outbound queue.
    pub relays: HashMap<String, mpsc::UnboundedSender<RelayOut>>,
    /// next_gen increments for every signaling attach.
    pub next_gen: u64,
}

/// App is a cheap clone around the shared server resources.
#[derive(Clone)]
pub struct App {
    inner: Arc<Inner>,
}

struct Inner {
    cfg: Config,
    db: Db,
    cache: Cache,
    live: Mutex<Live>,
    stun_host: String,
    stun_port: u16,
}

impl App {
    /// new stores the pools and the STUN address advertised in registered frames.
    pub fn new(cfg: Config, db: Db, cache: Cache, stun_host: String, stun_port: u16) -> Self {
        Self {
            inner: Arc::new(Inner {
                cfg,
                db,
                cache,
                live: Mutex::new(Live {
                    sockets: HashMap::new(),
                    sessions: HashMap::new(),
                    tickets: HashMap::new(),
                    relays: HashMap::new(),
                    next_gen: 1,
                }),
                stun_host,
                stun_port,
            }),
        }
    }

    /// cfg returns the immutable settings.
    pub fn cfg(&self) -> &Config {
        &self.inner.cfg
    }

    /// db returns the MySQL pool handle.
    pub fn db(&self) -> &Db {
        &self.inner.db
    }

    /// cache returns the Redis handle.
    pub fn cache(&self) -> &Cache {
        &self.inner.cache
    }

    /// stun_host is the host written into signaling messages.
    pub fn stun_host(&self) -> &str {
        &self.inner.stun_host
    }

    /// stun_port is the UDP port written into signaling messages.
    pub fn stun_port(&self) -> u16 {
        self.inner.stun_port
    }

    /// live locks the in-process socket and session maps.
    pub async fn live(&self) -> tokio::sync::MutexGuard<'_, Live> {
        self.inner.live.lock().await
    }

    /// reply delivers signaling pushes and then converts the HTTP result.
    /// Pushes are queued before the response is built so a client that polls
    /// immediately after the HTTP call can already see the device-list update.
    pub async fn reply(&self, result: Result<Outcome, ApiError>) -> Response {
        match result {
            Ok(outcome) => {
                self.deliver(&outcome.pushes).await;
                outcome.into_response()
            }
            Err(err) => err.into_response(),
        }
    }

    /// deliver enqueues text to each live signaling socket and drops a dead sender.
    pub async fn deliver(&self, pushes: &[Push]) {
        if pushes.is_empty() {
            return;
        }
        let mut live = self.live().await;
        for push in pushes {
            let gone = match live.sockets.get(&push.device_id) {
                Some(sock) => sock.tx.send(push.text.clone()).is_err(),
                None => false,
            };
            if gone {
                live.sockets.remove(&push.device_id);
            }
        }
    }

    /// bump_rate counts one HTTP call for an IP and returns 429 when the minute cap is hit.
    /// A zero cap disables the limiter. Redis errors fail open so a cache blip
    /// does not turn every login into an internal error.
    pub async fn bump_rate(&self, ip: &str) -> Result<(), ApiError> {
        let limit = self.cfg().rate_per_minute;
        if limit == 0 {
            return Ok(());
        }
        let key = cache::key(&["rl", ip]);
        match self.cache().incr_ttl(&key, 60).await {
            Ok(n) if n > limit as i64 => Err(ApiError::status(axum::http::StatusCode::TOO_MANY_REQUESTS, 4001).with_retry(60)),
            Ok(_) => Ok(()),
            Err(err) => {
                tracing::warn!(error = ?err.code, "rate limit skipped");
                Ok(())
            }
        }
    }

    /// attach_socket installs a new signaling sender and drops the previous one.
    /// The returned generation must be presented on disconnect so a kicked task
    /// does not delete the replacement it just lost to.
    pub async fn attach_socket(&self, device_id: &str, tx: mpsc::UnboundedSender<String>, user_id: Option<String>) -> u64 {
        let mut live = self.live().await;
        let generation = live.next_gen;
        live.next_gen = live.next_gen.wrapping_add(1);
        live.sockets.insert(
            device_id.to_string(),
            LiveSock {
                tx,
                generation,
                user_id,
            },
        );
        generation
    }

    /// set_socket_user updates the account bound to an already attached socket.
    pub async fn set_socket_user(&self, device_id: &str, user_id: Option<String>) {
        let mut live = self.live().await;
        if let Some(sock) = live.sockets.get_mut(device_id) {
            sock.user_id = user_id;
        }
    }

    /// socket_user reads the account currently bound to the device socket.
    pub async fn socket_user(&self, device_id: &str) -> Option<String> {
        self.live().await.sockets.get(device_id).and_then(|s| s.user_id.clone())
    }

    /// detach_socket removes the sender only when the generation still matches.
    pub async fn detach_socket(&self, device_id: &str, generation: u64) -> bool {
        let mut live = self.live().await;
        let matches = live.sockets.get(device_id).is_some_and(|s| s.generation == generation);
        if matches {
            live.sockets.remove(device_id);
        }
        matches
    }

    /// online_user_devices lists device ids whose live socket is bound to the account.
    pub async fn online_user_devices(&self, user_id: &str) -> Vec<String> {
        self.live()
            .await
            .sockets
            .iter()
            .filter_map(|(id, sock)| {
                sock.user_id.as_deref().filter(|u| *u == user_id).map(|_| id.clone())
            })
            .collect()
    }

    /// put_presence writes the online record with the configured TTL.
    pub async fn put_presence(&self, device_id: &str, presence: &Presence) -> Result<(), ApiError> {
        self.cache()
            .set_json(&cache::key(&["presence", device_id]), presence, self.cfg().presence_ttl_sec)
            .await
    }

    /// touch_presence extends TTL by rewriting the same JSON when the device is known.
    pub async fn touch_presence(&self, device_id: &str) -> Result<(), ApiError> {
        if let Some(presence) = self.presence(device_id).await? {
            self.put_presence(device_id, &presence).await?;
        }
        Ok(())
    }

    /// presence loads the Redis online record.
    pub async fn presence(&self, device_id: &str) -> Result<Option<Presence>, ApiError> {
        self.cache().get_json(&cache::key(&["presence", device_id])).await
    }

    /// clear_presence deletes the online record so device lists flip to offline.
    pub async fn clear_presence(&self, device_id: &str) -> Result<(), ApiError> {
        self.cache().del(&cache::key(&["presence", device_id])).await
    }

    /// save_session mirrors the state machine into memory and Redis.
    /// Memory is what the signaling loop reads. Redis keeps a copy that
    /// survives a restart long enough for relay tickets to be rejected cleanly
    /// instead of being minted again for an abandoned session.
    pub async fn save_session(&self, session: &Session) -> Result<(), ApiError> {
        {
            let mut live = self.live().await;
            live.sessions.insert(session.id.clone(), session.clone());
        }
        self.cache()
            .set_json(&cache::key(&["session", &session.id]), session, 7200)
            .await
    }

    /// session loads the in-memory copy, then Redis if this process has not seen it.
    pub async fn session(&self, id: &str) -> Result<Option<Session>, ApiError> {
        if let Some(found) = self.live().await.sessions.get(id).cloned() {
            return Ok(Some(found));
        }
        let loaded: Option<Session> = self.cache().get_json(&cache::key(&["session", id])).await?;
        if let Some(session) = &loaded {
            self.live().await.sessions.insert(id.to_string(), session.clone());
        }
        Ok(loaded)
    }

    /// save_ticket stores a one-time relay token in memory and Redis.
    pub async fn save_ticket(&self, token: &str, ticket: &Ticket) -> Result<(), ApiError> {
        self.live().await.tickets.insert(token.to_string(), ticket.clone());
        self.cache().set_json(&cache::key(&["ticket", token]), ticket, 3600).await
    }

    /// claim_ticket marks a matching unused ticket as used and rejects a second presentation.
    /// The query role and channel must match the ticket minted in bridge_ready.
    /// A token that was already used cannot be presented by a third socket.
    pub async fn claim_ticket(&self, token: &str, session_id: &str, role: &str, channel: &str) -> Result<Ticket, ()> {
        let mut live = self.live().await;
        if !live.tickets.contains_key(token) {
            drop(live);
            let loaded: Option<Ticket> = self.cache().get_json(&cache::key(&["ticket", token])).await.map_err(|_| ())?;
            let mut live = self.live().await;
            if let Some(ticket) = loaded {
                live.tickets.entry(token.to_string()).or_insert(ticket);
            }
            return self.claim_locked(&mut live, token, session_id, role, channel).await;
        }
        self.claim_locked(&mut live, token, session_id, role, channel).await
    }

    /// claim_locked checks the ticket while the live mutex is already held.
    async fn claim_locked(
        &self,
        live: &mut Live,
        token: &str,
        session_id: &str,
        role: &str,
        channel: &str,
    ) -> Result<Ticket, ()> {
        let Some(ticket) = live.tickets.get_mut(token) else {
            return Err(());
        };
        if ticket.used || ticket.session_id != session_id || ticket.role != role || ticket.channel != channel {
            return Err(());
        }
        ticket.used = true;
        let updated = ticket.clone();
        let _ = self.cache().set_json(&cache::key(&["ticket", token]), &updated, 3600).await;
        Ok(updated)
    }
}

/// adopt_device binds the presented id and secret, or mints a new id when the secret mismatches.
/// A matching secret keeps the id. A mismatch allocates a fresh 9-digit id and, when the
/// caller supplied a fallback secret, tells the client to switch to that secret. The old
/// row is left in place so a different machine that still owns it is not overwritten.
pub async fn adopt_device(
    app: &App,
    requested_id: &str,
    secret: &str,
    fallback: Option<&str>,
    name: &str,
    os_version: &str,
    ip: &str,
) -> Result<Adopted, ApiError> {
    if secret.is_empty() {
        return Err(ApiError::bad(1001));
    }
    if !util::valid_device_id(requested_id) {
        return Err(ApiError::bad(1009));
    }
    let now = util::now_ms();
    if let Some(mut existing) = app.db().device_by_id(requested_id).await? {
        if eq(&existing.secret, secret) {
            if !name.is_empty() {
                existing.raw_name = name.to_string();
            }
            if !os_version.is_empty() {
                existing.os_version = os_version.to_string();
            }
            if !ip.is_empty() {
                existing.last_ip = ip.to_string();
            }
            existing.last_active_at = now;
            app.db().save_device(&existing).await?;
            return Ok(Adopted { device: existing, reassigned: false, use_fallback: false });
        }
        let use_fallback = fallback.is_some_and(|s| !s.is_empty());
        let new_secret = if use_fallback { fallback.unwrap().to_string() } else { secret.to_string() };
        let device = insert_fresh(app, &new_secret, name, os_version, ip, now).await?;
        return Ok(Adopted { device, reassigned: true, use_fallback });
    }
    let device = Device {
        id: requested_id.to_string(),
        secret: secret.to_string(),
        user_id: None,
        raw_name: if name.is_empty() { "Osmium".into() } else { name.into() },
        custom_name: None,
        os_version: os_version.to_string(),
        last_ip: ip.to_string(),
        allow_remote: 1,
        allow_quick_launch: 0,
        allow_remote_power: 0,
        wol_macs_json: "[]".into(),
        wol_broadcasts_json: "[]".into(),
        wol_ready: 0,
        client_version: String::new(),
        last_active_at: now,
    };
    app.db().save_device(&device).await?;
    Ok(Adopted { device, reassigned: false, use_fallback: false })
}

/// insert_fresh allocates a 9-digit id that is not already stored.
async fn insert_fresh(app: &App, secret: &str, name: &str, os_version: &str, ip: &str, now: i64) -> Result<Device, ApiError> {
    for _ in 0..8 {
        let id = crypto::random_digits(9);
        if app.db().device_by_id(&id).await?.is_some() {
            continue;
        }
        let device = Device {
            id,
            secret: secret.to_string(),
            user_id: None,
            raw_name: if name.is_empty() { "Osmium".into() } else { name.into() },
            custom_name: None,
            os_version: os_version.to_string(),
            last_ip: ip.to_string(),
            allow_remote: 1,
            allow_quick_launch: 0,
            allow_remote_power: 0,
            wol_macs_json: "[]".into(),
            wol_broadcasts_json: "[]".into(),
            wol_ready: 0,
            client_version: String::new(),
            last_active_at: now,
        };
        app.db().save_device(&device).await?;
        return Ok(device);
    }
    Err(ApiError::internal())
}

/// Adopted is the device row plus the two flags the client must persist.
pub struct Adopted {
    /// device is the row the rest of the request should bind.
    pub device: Device,
    /// reassigned tells the client to replace its local device id.
    pub reassigned: bool,
    /// use_fallback tells the client to store fallbackDeviceSecret.
    pub use_fallback: bool,
}

/// bind_device moves the machine onto the account, enforcing the 1000-device cap.
/// When the row already belongs to this account the cap is not consulted again.
/// A row that belonged to someone else moves, because presenting the secret proves
/// the caller holds the device; the previous owner receives a fresh device list.
pub async fn bind_device(app: &App, device: &mut Device, user_id: &str) -> Result<Vec<Push>, ApiError> {
    if device.user_id.as_deref() == Some(user_id) {
        return Ok(Vec::new());
    }
    let count = app.db().count_devices(user_id).await?;
    if count >= app.cfg().max_devices {
        return Err(ApiError::bad(2009));
    }
    let previous = device.user_id.clone();
    device.user_id = Some(user_id.to_string());
    app.db().save_device(device).await?;
    let mut pushes = sync_user(app, user_id).await?;
    if let Some(old) = previous {
        if old != user_id {
            pushes.extend(sync_user(app, &old).await?);
        }
    }
    Ok(pushes)
}

/// sync_user builds an account_devices_sync push for every online device of the account.
pub async fn sync_user(app: &App, user_id: &str) -> Result<Vec<Push>, ApiError> {
    let devices = device_list(app, user_id).await?;
    let text = json!({ "type": "account_devices_sync", "devices": devices }).to_string();
    let ids = app.online_user_devices(user_id).await;
    Ok(ids
        .into_iter()
        .map(|device_id| Push { device_id, text: text.clone() })
        .collect())
}

/// device_list merges MySQL rows with Redis presence into AccountDeviceDto objects.
pub async fn device_list(app: &App, user_id: &str) -> Result<Vec<Value>, ApiError> {
    let rows = app.db().devices_by_user(user_id).await?;
    let mut out = Vec::with_capacity(rows.len());
    for device in rows {
        let presence = app.presence(&device.id).await?;
        out.push(device_dto(&device, presence.as_ref()));
    }
    Ok(out)
}

/// device_dto builds one snake_case device object shared by HTTP and signaling sync.
pub fn device_dto(device: &Device, presence: Option<&Presence>) -> Value {
    let online = presence.is_some_and(|p| p.online);
    let allow_remote = presence.map(|p| p.allow_remote).unwrap_or(device.allow_remote != 0);
    let allow_quick = presence.map(|p| p.allow_quick_launch).unwrap_or(device.allow_quick_launch != 0);
    let allow_power = presence.map(|p| p.allow_remote_power).unwrap_or(device.allow_remote_power != 0);
    let wol_macs = presence.map(|p| p.wol_macs.clone()).unwrap_or_else(|| device.macs());
    let wol_bcast = presence.map(|p| p.wol_broadcasts.clone()).unwrap_or_else(|| device.broadcasts());
    let wol_ready = presence.map(|p| p.wol_ready).unwrap_or(device.wol_ready != 0);
    let controlled = presence.is_some_and(|p| p.controlled);
    let blank = Presence {
        online: false,
        allow_remote,
        allow_quick_launch: allow_quick,
        allow_remote_power: allow_power,
        wol_macs: wol_macs.clone(),
        wol_broadcasts: wol_bcast.clone(),
        wol_ready,
        client_version: device.client_version.clone(),
        observed_ip: device.last_ip.clone(),
        user_id: device.user_id.clone().unwrap_or_default(),
        controlled: false,
        active_session_id: None,
        controller_user_id: None,
        controller_user_name: None,
        controller_device_id: None,
        controller_device_name: None,
        host_display_name: None,
        session_started_at: 0,
    };
    let presence = presence.unwrap_or(&blank);
    json!({
        "device_id": device.id,
        "device_name": device.display_name(),
        "raw_device_name": device.raw_name,
        "custom_name": device.custom_name.clone().unwrap_or_default(),
        "os_version": device.os_version,
        "last_ip": mask_ip(&device.last_ip),
        "is_online": online,
        "allow_remote": allow_remote,
        "allow_remote_power": allow_power,
        "allow_quick_launch": allow_quick,
        "wol_macs": wol_macs,
        "wol_broadcasts": wol_bcast,
        "wol_ready": wol_ready,
        "is_being_controlled": controlled,
        "active_session_id": if controlled { presence.active_session_id.clone() } else { None },
        "controller_user_id": if controlled { presence.controller_user_id.clone() } else { None },
        "controller_user_name": if controlled { presence.controller_user_name.clone() } else { None },
        "controller_device_id": if controlled { presence.controller_device_id.clone() } else { None },
        "controller_device_name": if controlled { presence.controller_device_name.clone() } else { None },
        "host_display_name": if controlled { presence.host_display_name.clone() } else { None },
        "session_started_at": if controlled { presence.session_started_at } else { 0 },
        "last_active_at": device.last_active_at,
    })
}

/// login_json builds AccountLoginSessionData, including both freshly issued tokens.
pub fn login_json(user: &User, device_id: &str, reassigned: bool, stoken: &str, ltoken: &str, stoken_ttl: i64, ltoken_ttl: i64) -> Value {
    json!({
        "user_id": user.id,
        "email": user.email,
        "recovery_email": user.recovery_email.clone().unwrap_or_default(),
        "has_recovery_email": user.recovery_email.as_ref().is_some_and(|e| !e.is_empty()),
        "username": user.username,
        "avatar_data": user.avatar_data,
        "stoken": stoken,
        "stoken_expires_in": stoken_ttl,
        "ltoken": ltoken,
        "ltoken_expires_in": ltoken_ttl,
        "account_status": if user.is_locked() { "locked" } else { "active" },
        "locked": user.is_locked(),
        "locked_at": user.locked_at,
        "has_email": user.has_email(),
        "has_password": user.has_password(),
        "two_fa_enabled": user.two_fa(),
        "device_id": device_id,
        "device_id_reassigned": reassigned,
    })
}

/// status_json builds AccountStatusData, including the device cap.
pub async fn status_json(app: &App, user: &User) -> Result<Value, ApiError> {
    let count = app.db().count_devices(&user.id).await?;
    Ok(json!({
        "user_id": user.id,
        "email": user.email,
        "recovery_email": user.recovery_email.clone().unwrap_or_default(),
        "has_recovery_email": user.recovery_email.as_ref().is_some_and(|e| !e.is_empty()),
        "username": user.username,
        "avatar_data": user.avatar_data,
        "account_status": if user.is_locked() { "locked" } else { "active" },
        "locked": user.is_locked(),
        "locked_at": user.locked_at,
        "device_count": count,
        "max_devices": app.cfg().max_devices,
        "has_email": user.has_email(),
        "has_password": user.has_password(),
        "two_fa_enabled": user.two_fa(),
    }))
}

/// issue_tokens inserts a new stoken and ltoken for the device and returns the plaintext pair.
pub async fn issue_tokens(app: &App, user_id: &str, device_id: &str) -> Result<(String, String), ApiError> {
    let stoken = crypto::random_token(32);
    let ltoken = crypto::random_token(32);
    let now = util::now_ms();
    app.db().delete_device_ltokens(device_id).await?;
    app.db()
        .insert_token(&crypto::sha256_hex(&stoken), "stoken", user_id, device_id, now + app.cfg().stoken_ttl_sec * 1000)
        .await?;
    app.db()
        .insert_token(&crypto::sha256_hex(&ltoken), "ltoken", user_id, device_id, now + app.cfg().ltoken_ttl_sec * 1000)
        .await?;
    Ok((stoken, ltoken))
}

/// issue_ltoken rotates only the short token and leaves the presented stoken in place.
pub async fn issue_ltoken(app: &App, user_id: &str, device_id: &str) -> Result<String, ApiError> {
    let ltoken = crypto::random_token(32);
    let now = util::now_ms();
    app.db().delete_device_ltokens(device_id).await?;
    app.db()
        .insert_token(&crypto::sha256_hex(&ltoken), "ltoken", user_id, device_id, now + app.cfg().ltoken_ttl_sec * 1000)
        .await?;
    Ok(ltoken)
}

/// require_ltoken loads the account for a presented short token or returns 403.
/// An expired row is deleted so a later presentation cannot succeed after the clock passes.
pub async fn require_ltoken(app: &App, token: &str) -> Result<(User, crate::db::TokenRow), ApiError> {
    if token.is_empty() {
        return Err(ApiError::forbidden());
    }
    let Some(row) = app.db().token(&crypto::sha256_hex(token)).await? else {
        return Err(ApiError::forbidden());
    };
    if row.kind != "ltoken" || row.expires_at < util::now_ms() {
        app.db().delete_token(&row.token_hash).await?;
        return Err(ApiError::forbidden());
    }
    let Some(user) = app.db().user_by_id(&row.user_id).await? else {
        return Err(ApiError::forbidden());
    };
    Ok((user, row))
}

/// require_stoken loads the account for a long token or returns 403.
pub async fn require_stoken(app: &App, token: &str) -> Result<(User, crate::db::TokenRow), ApiError> {
    if token.is_empty() {
        return Err(ApiError::forbidden());
    }
    let Some(row) = app.db().token(&crypto::sha256_hex(token)).await? else {
        return Err(ApiError::forbidden());
    };
    if row.kind != "stoken" || row.expires_at < util::now_ms() {
        app.db().delete_token(&row.token_hash).await?;
        return Err(ApiError::forbidden());
    }
    let Some(user) = app.db().user_by_id(&row.user_id).await? else {
        return Err(ApiError::forbidden());
    };
    Ok((user, row))
}

/// parse_device reads the common device block and rejects a bad id or missing secret.
pub fn parse_device(body: &Value) -> Result<DeviceIn, ApiError> {
    let device_id = crate::util::json_str(body, "device_id");
    let device_secret = crate::util::json_str(body, "device_secret");
    let mut device_name = crate::util::json_str(body, "device_name");
    let os_version = crate::util::json_str(body, "os_version");
    if device_secret.is_empty() {
        return Err(ApiError::bad(1001));
    }
    if !util::valid_device_id(&device_id) {
        return Err(ApiError::bad(1009));
    }
    if device_name.is_empty() {
        device_name = "Osmium".into();
    }
    Ok(DeviceIn { device_id, device_name, os_version, device_secret })
}

/// open_login finishes a password or key login by binding the device and issuing tokens.
pub async fn open_login(app: &App, user: &User, device_in: &DeviceIn, ip: &str) -> Result<Outcome, ApiError> {
    let adopted = adopt_device(app, &device_in.device_id, &device_in.device_secret, None, &device_in.device_name, &device_in.os_version, ip).await?;
    let mut device = adopted.device;
    let mut pushes = bind_device(app, &mut device, &user.id).await?;
    let (stoken, ltoken) = issue_tokens(app, &user.id, &device.id).await?;
    app.db()
        .insert_login_history(
            &format!("lh_{}", crypto::random_id(12)),
            &user.id,
            &device.id,
            &device.display_name(),
            &device.os_version,
            ip,
            "login",
            util::now_ms(),
        )
        .await?;
    pushes.extend(sync_user(app, &user.id).await?);
    let mut outcome = Outcome::ok(login_json(user, &device.id, adopted.reassigned, &stoken, &ltoken, app.cfg().stoken_ttl_sec, app.cfg().ltoken_ttl_sec));
    outcome.pushes = pushes;
    Ok(outcome)
}

/// relay_key builds the map key for one relay socket.
pub fn relay_key(session_id: &str, channel: &str, role: &str) -> String {
    format!("{session_id}|{channel}|{role}")
}

/// cooldown_remaining returns milliseconds left on the account connect cooldown, or zero.
pub async fn cooldown_remaining(app: &App, user_id: &str) -> Result<i64, ApiError> {
    let raw = app.cache().get_raw(&cache::key(&["cd", user_id])).await?;
    let Some(raw) = raw else {
        return Ok(0);
    };
    let deadline: i64 = raw.parse().unwrap_or(0);
    Ok((deadline - util::now_ms()).max(0))
}

/// set_cooldown stores an absolute deadline and lets Redis expire the key.
pub async fn set_cooldown(app: &App, user_id: &str, duration_ms: i64) -> Result<(), ApiError> {
    let deadline = util::now_ms() + duration_ms;
    let ttl = (duration_ms / 1000).max(1) as u64;
    app.cache().set_raw(&cache::key(&["cd", user_id]), &deadline.to_string(), ttl).await
}
