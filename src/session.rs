//! session.rs runs one remote-control attempt from connect_request to session_end.
//! The phase on the session record is the only accepted order: the host must
//! challenge before the controller authenticates, the version result is sent to
//! both peers, and relay tickets are minted once both candidate lists exist.
//! Ending is serialized on the live mutex so a relay disconnect and an explicit
//! session_end cannot both insert history or both clear the controlled flag.

use crate::account::{bump_remote_count, prepare_remote_captcha, remote_count_ok};
use crate::app::{self, cooldown_remaining, relay_key, set_cooldown, sync_user, App};
use crate::crypto::{self, eq};
use crate::db::RemoteInsert;
use crate::error::Push;
use crate::model::{Phase, Presence, Session, Ticket};
use crate::util::{self, json_bool, json_str, version_compatible};
use serde_json::{json, Value};

/// accept_register binds the socket, answers registered, and syncs the account list.
/// An invalid ltoken still completes transport registration with accountAuthenticated
/// false. The previous socket for this device is replaced inside attach_socket;
/// its task exits without clearing the new presence because the generation differs.
pub async fn accept_register(app: &App, peer_ip: &str, msg: &Value, tx: tokio::sync::mpsc::UnboundedSender<String>) -> Result<(String, u64), String> {
    let requested = json_str(msg, "deviceId");
    let secret = json_str(msg, "deviceSecret");
    let fallback = json_str(msg, "fallbackDeviceSecret");
    let name = json_str(msg, "deviceName");
    let os_version = json_str(msg, "osVersion");
    let adopted = match app::adopt_device(app, &requested, &secret, Some(&fallback), &name, &os_version, peer_ip).await {
        Ok(v) => v,
        Err(err) => return Err(json!({"type":"error","code": err.code, "message":"register rejected"}).to_string()),
    };
    let mut device = adopted.device;
    let ltoken = json_str(msg, "ltoken");
    let mut user_id = None;
    let mut authenticated = false;
    if !ltoken.is_empty() {
        if let Ok((user, row)) = app::require_ltoken(app, &ltoken).await {
            if row.device_id == device.id || adopted.reassigned {
                if let Err(err) = app::bind_device(app, &mut device, &user.id).await {
                    return Err(json!({"type":"error","code": err.code, "message":"device limit"}).to_string());
                }
                user_id = Some(user.id);
                authenticated = true;
            }
        }
    }
    let generation = app.attach_socket(&device.id, tx, user_id.clone()).await;
    let (allow_power, macs, broadcasts, wol_ready) = power_profile(msg.get("powerProfile"));
    device.allow_remote = if json_bool(msg, "allowRemote", true) { 1 } else { 0 };
    device.allow_quick_launch = if json_bool(msg, "allowQuickLaunch", false) { 1 } else { 0 };
    device.allow_remote_power = if allow_power { 1 } else { 0 };
    device.wol_macs_json = serde_json::to_string(&macs).unwrap_or_else(|_| "[]".into());
    device.wol_broadcasts_json = serde_json::to_string(&broadcasts).unwrap_or_else(|_| "[]".into());
    device.wol_ready = if wol_ready { 1 } else { 0 };
    device.client_version = json_str(msg, "clientVersion");
    device.last_ip = peer_ip.to_string();
    device.last_active_at = util::now_ms();
    if !name.is_empty() {
        device.raw_name = name.clone();
    }
    app.db().save_device(&device).await.map_err(|_| json!({"type":"error","code":5001,"message":"store"}).to_string())?;
    let presence = Presence {
        online: true,
        allow_remote: device.allow_remote != 0,
        allow_quick_launch: device.allow_quick_launch != 0,
        allow_remote_power: allow_power,
        wol_macs: macs,
        wol_broadcasts: broadcasts,
        wol_ready,
        client_version: device.client_version.clone(),
        observed_ip: peer_ip.to_string(),
        user_id: user_id.clone().unwrap_or_default(),
        controlled: false,
        active_session_id: None,
        controller_user_id: None,
        controller_user_name: None,
        controller_device_id: None,
        controller_device_name: None,
        host_display_name: None,
        session_started_at: 0,
    };
    app.put_presence(&device.id, &presence).await.map_err(|_| json!({"type":"error","code":5001,"message":"presence"}).to_string())?;
    let mut cooldown = 0;
    if let Some(uid) = &user_id {
        cooldown = cooldown_remaining(app, uid).await.unwrap_or(0);
    }
    let registered = json!({
        "type": "registered",
        "deviceId": device.id,
        "deviceIdReassigned": adopted.reassigned,
        "useFallbackSecret": adopted.use_fallback,
        "accountAuthenticated": authenticated,
        "stunHost": app.stun_host(),
        "stunPort": app.stun_port(),
        "observedIp": peer_ip,
        "cooldownRemainingMs": cooldown,
    });
    let mut pushes = vec![Push { device_id: device.id.clone(), text: registered.to_string() }];
    if let Some(uid) = &user_id {
        if let Ok(extra) = sync_user(app, uid).await {
            pushes.extend(extra);
        }
    }
    app.deliver(&pushes).await;
    Ok((device.id, generation))
}

/// on_message handles one signaling frame after register and returns pushes for every peer.
pub async fn on_message(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let kind = json_str(msg, "type");
    let _ = app.touch_presence(device_id).await;
    match kind.as_str() {
        "ping" => vec![self_push(device_id, json!({"type":"pong"}))],
        "auth_update" => auth_update(app, device_id, msg).await,
        "update_status" => update_status(app, device_id, msg).await,
        "connect_request" => connect_request(app, device_id, msg).await,
        "connect_reject" => forward_reject(app, device_id, msg).await,
        "connect_challenge" => forward_challenge(app, device_id, msg).await,
        "connect_auth" => forward_auth(app, device_id, msg).await,
        "connect_auth_verified" => forward_verified(app, device_id, msg).await,
        "session_version_report" => version_report(app, device_id, msg).await,
        "bridge_candidates" => bridge_candidates(app, device_id, msg).await,
        "relay_fallback" => relay_fallback(app, device_id, msg).await,
        "webrtc_offer" | "webrtc_answer" | "webrtc_ice" => forward_webrtc(app, device_id, msg).await,
        "session_confirm" => session_confirm(app, device_id, msg).await,
        "session_end" => {
            let sid = json_str(msg, "sessionId");
            end_session(app, &sid, device_id, &json_str(msg, "reason"), json_bool(msg, "failed", false), false).await
        }
        "account_force_disconnect" => force_disconnect(app, device_id, msg).await,
        "account_blacklist_user" => blacklist_user(app, device_id, msg).await,
        "quick_launch_browse_req" | "quick_launch_validate_req" | "quick_launch_start_req" | "quick_launch_cancel" => quick_req(app, device_id, msg).await,
        "quick_launch_browse_res" | "quick_launch_validate_res" | "quick_launch_start_res" => quick_res(device_id, msg),
        _ => vec![self_push(device_id, json!({"type":"error","code":4010,"message":"unknown type"}))],
    }
}

/// on_disconnect clears presence and ends sessions only for the generation that still owns the socket.
pub async fn on_disconnect(app: &App, device_id: &str, generation: u64) {
    if !app.detach_socket(device_id, generation).await {
        return;
    }
    let user_id = app.presence(device_id).await.ok().flatten().map(|p| p.user_id);
    let _ = app.clear_presence(device_id).await;
    let ids = sessions_touching(app, device_id).await;
    for id in ids {
        let pushes = end_session(app, &id, device_id, "peer disconnected", false, true).await;
        app.deliver(&pushes).await;
    }
    if let Some(uid) = user_id.filter(|u| !u.is_empty()) {
        if let Ok(pushes) = sync_user(app, &uid).await {
            app.deliver(&pushes).await;
        }
    }
}

/// sweep ends sessions that never exchanged candidates before the bridge timeout.
pub async fn sweep(app: &App) {
    let now = util::now_ms();
    let limit = app.cfg().bridge_timeout_ms;
    let stale: Vec<String> = {
        let live = app.live().await;
        live.sessions.iter().filter(|(_, s)| {
            !matches!(s.phase, Phase::Bridged | Phase::Established | Phase::Ended) && now - s.created_ms > limit
        }).map(|(id, _)| id.clone()).collect()
    };
    for id in stale {
        let pushes = end_session(app, &id, "", "bridge timeout", true, false).await;
        app.deliver(&pushes).await;
    }
}

/// end_session closes history, clears the controlled flag, and tells the peer.
/// The phase flip happens under the live mutex before any database write, so a
/// second caller observes Ended and returns without sending another session_end.
/// Relay senders are dropped in that same critical section, which closes the
/// media sockets without waiting for them to notice at the TCP layer.
pub async fn end_session(app: &App, session_id: &str, from_device: &str, reason: &str, failed: bool, peer_offline: bool) -> Vec<Push> {
    let session = {
        let mut live = app.live().await;
        let Some(session) = live.sessions.get_mut(session_id) else {
            return Vec::new();
        };
        if session.phase == Phase::Ended {
            return Vec::new();
        }
        session.phase = Phase::Ended;
        let snapshot = session.clone();
        for channel in ["video", "audio"] {
            for role in ["client", "host"] {
                live.relays.remove(&relay_key(session_id, channel, role));
            }
        }
        snapshot
    };
    let _ = app.save_session(&session).await;
    if session.started_ms.is_some() && !failed {
        let started = session.started_ms.unwrap_or(util::now_ms());
        let ended = util::now_ms();
        let _ = app.db().finish_remote_history(session_id, ended, ((ended - started) / 1000).max(0)).await;
    }
    if let Ok(Some(mut presence)) = app.presence(&session.host_device).await {
        presence.controlled = false;
        presence.active_session_id = None;
        presence.controller_user_id = None;
        presence.controller_user_name = None;
        presence.controller_device_id = None;
        presence.controller_device_name = None;
        presence.host_display_name = None;
        presence.session_started_at = 0;
        let _ = app.put_presence(&session.host_device, &presence).await;
    }
    let peer = if from_device == session.controller_device { session.host_device.clone() } else { session.controller_device.clone() };
    let mut body = json!({
        "type": "session_end",
        "sessionId": session.id,
        "fromDeviceId": from_device,
        "reason": if reason.is_empty() { "session ended" } else { reason },
        "role": if from_device == session.host_device { "host" } else { "controller" },
        "failed": failed,
    });
    if peer_offline {
        body["peerOffline"] = json!(true);
    }
    let mut pushes = Vec::new();
    if !peer.is_empty() && peer != from_device {
        pushes.push(Push { device_id: peer, text: body.to_string() });
    }
    if let Ok(extra) = sync_user(app, &session.controller_user).await {
        pushes.extend(extra);
    }
    if let Some(host_user) = &session.host_user {
        if host_user != &session.controller_user {
            if let Ok(extra) = sync_user(app, host_user).await {
                pushes.extend(extra);
            }
        }
    }
    pushes
}

async fn auth_update(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let ltoken = json_str(msg, "ltoken");
    if ltoken.is_empty() {
        app.set_socket_user(device_id, None).await;
        if let Ok(Some(mut presence)) = app.presence(device_id).await {
            presence.user_id.clear();
            let _ = app.put_presence(device_id, &presence).await;
        }
        return vec![self_push(device_id, json!({"type":"auth_updated","accountAuthenticated": false}))];
    }
    let Ok((user, row)) = app::require_ltoken(app, &ltoken).await else {
        return vec![self_push(device_id, json!({"type":"auth_updated","accountAuthenticated": false}))];
    };
    if row.device_id != device_id {
        return vec![self_push(device_id, json!({"type":"auth_updated","accountAuthenticated": false}))];
    }
    if let Ok(Some(mut device)) = app.db().device_by_id(device_id).await {
        let _ = app::bind_device(app, &mut device, &user.id).await;
    }
    app.set_socket_user(device_id, Some(user.id.clone())).await;
    if let Ok(Some(mut presence)) = app.presence(device_id).await {
        presence.user_id = user.id.clone();
        let _ = app.put_presence(device_id, &presence).await;
    }
    let mut pushes = vec![self_push(device_id, json!({"type":"auth_updated","accountAuthenticated": true}))];
    if let Ok(extra) = sync_user(app, &user.id).await {
        pushes.extend(extra);
    }
    pushes
}

async fn update_status(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let Ok(Some(mut device)) = app.db().device_by_id(device_id).await else {
        return vec![self_push(device_id, json!({"type":"error","code":1009,"message":"unknown device"}))];
    };
    let (allow_power, macs, broadcasts, wol_ready) = power_profile(msg.get("powerProfile"));
    if msg.get("allowRemote").is_some() {
        device.allow_remote = if json_bool(msg, "allowRemote", true) { 1 } else { 0 };
    }
    if msg.get("allowQuickLaunch").is_some() {
        device.allow_quick_launch = if json_bool(msg, "allowQuickLaunch", false) { 1 } else { 0 };
    }
    if msg.get("powerProfile").is_some() {
        device.allow_remote_power = if allow_power { 1 } else { 0 };
        device.wol_macs_json = serde_json::to_string(&macs).unwrap_or_else(|_| "[]".into());
        device.wol_broadcasts_json = serde_json::to_string(&broadcasts).unwrap_or_else(|_| "[]".into());
        device.wol_ready = if wol_ready { 1 } else { 0 };
    }
    let name = json_str(msg, "deviceName");
    if !name.is_empty() {
        device.raw_name = name;
    }
    device.last_active_at = util::now_ms();
    let _ = app.db().save_device(&device).await;
    if let Ok(Some(mut presence)) = app.presence(device_id).await {
        presence.allow_remote = device.allow_remote != 0;
        presence.allow_quick_launch = device.allow_quick_launch != 0;
        if msg.get("powerProfile").is_some() {
            presence.allow_remote_power = allow_power;
            presence.wol_macs = macs;
            presence.wol_broadcasts = broadcasts;
            presence.wol_ready = wol_ready;
        }
        let _ = app.put_presence(device_id, &presence).await;
    }
    if let Some(uid) = device.user_id.clone().filter(|uid| !uid.is_empty()) {
        return sync_user(app, &uid).await.unwrap_or_default();
    }
    Vec::new()
}

async fn connect_request(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let session_id = json_str(msg, "sessionId");
    let target = json_str(msg, "targetDeviceId");
    let reject = |code: Value, extra: Value| -> Vec<Push> {
        let mut body = json!({"type":"connect_reject","sessionId": session_id, "code": code, "reason": extra["reason"]});
        if let Some(ms) = extra.get("remainingMs") {
            body["remainingMs"] = ms.clone();
        }
        if let Some(ch) = extra.get("challenge") {
            body["challenge"] = ch.clone();
        }
        vec![self_push(device_id, body)]
    };
    let Some(user_id) = app.socket_user(device_id).await else {
        return reject(json!(2010), json!({"reason":"login required"}));
    };
    let ltoken = json_str(msg, "ltoken");
    let Ok((user, row)) = app::require_ltoken(app, &ltoken).await else {
        return reject(json!(2010), json!({"reason":"ltoken"}));
    };
    if user.id != user_id || row.device_id != device_id {
        return reject(json!(2010), json!({"reason":"ltoken mismatch"}));
    }
    if user.is_locked() {
        return reject(json!(2005), json!({"reason":"locked"}));
    }
    if target == device_id {
        return reject(json!(4008), json!({"reason":"self"}));
    }
    let Ok(Some(target_dev)) = app.db().device_by_id(&target).await else {
        return reject(json!(4006), json!({"reason":"offline"}));
    };
    let presence = app.presence(&target).await.ok().flatten();
    if presence.as_ref().is_none_or(|p| !p.online) {
        return reject(json!(4006), json!({"reason":"offline"}));
    }
    let allow_remote = presence.as_ref().is_some_and(|p| p.allow_remote);
    if !allow_remote {
        return reject(json!(4007), json!({"reason":"remote disabled"}));
    }
    if host_busy(app, &target).await {
        return reject(json!(4009), json!({"reason":"busy"}));
    }
    if let Some(owner) = target_dev.user_id.clone() {
        if app.db().blacklist_has(&owner, &user.id).await.unwrap_or(false) {
            return reject(json!(2011), json!({"reason":"blacklisted"}));
        }
    }
    let left = cooldown_remaining(app, &user.id).await.unwrap_or(0);
    if left > 0 {
        return reject(json!(4005), json!({"reason":"cooldown","remainingMs": left}));
    }
    let same = json_bool(msg, "sameAccountConnect", false);
    if same && target_dev.user_id.as_deref() != Some(user.id.as_str()) {
        return reject(json!(2010), json!({"reason":"same-account mismatch"}));
    }
    match remote_count_ok(app, &user.id).await {
        Ok(false) => {
            let challenge = prepare_remote_captcha(app, &user.id).await.unwrap_or(json!({}));
            return reject(json!(100), json!({"reason":"captcha","challenge": challenge}));
        }
        Err(_) => return vec![self_push(device_id, json!({"type":"error","code":5001,"message":"quota"}))],
        Ok(true) => {}
    }
    if app.session(&session_id).await.ok().flatten().is_some_and(|s| s.phase != Phase::Ended) {
        return reject(json!(4009), json!({"reason":"duplicate"}));
    }
    let _ = bump_remote_count(app, &user.id).await;
    let same_secret = if same { Some(crypto::random_token(32)) } else { None };
    let controller_dev = app.db().device_by_id(device_id).await.ok().flatten();
    let session = Session {
        id: session_id.clone(),
        controller_device: device_id.to_string(),
        host_device: target.clone(),
        controller_user: user.id.clone(),
        controller_name: user.username.clone(),
        controller_device_name: controller_dev.as_ref().map(|d| d.display_name()).unwrap_or_else(|| json_str(msg, "clientName")),
        host_user: target_dev.user_id.clone(),
        host_name: target_dev.display_name(),
        view_only: json_bool(msg, "viewOnly", false),
        same_account: same,
        same_secret: same_secret.clone(),
        client_public_key: json_str(msg, "clientPublicKey"),
        enable_encryption: json_bool(msg, "enableEncryption", true),
        phase: Phase::Incoming,
        client_version: controller_dev.as_ref().map(|d| d.client_version.clone()).unwrap_or_default(),
        host_version: target_dev.client_version.clone(),
        controller_cands: json!([]),
        host_cands: json!([]),
        controller_audio: json!([]),
        host_audio: json!([]),
        controller_caps: Vec::new(),
        host_caps: Vec::new(),
        controller_sent: false,
        host_sent: false,
        video_client: String::new(),
        video_host: String::new(),
        audio_client: String::new(),
        audio_host: String::new(),
        tickets_ready: false,
        webrtc: false,
        created_ms: util::now_ms(),
        started_ms: None,
        history_controller: None,
        history_host: None,
    };
    if app.save_session(&session).await.is_err() {
        return vec![self_push(device_id, json!({"type":"error","code":5001,"message":"session"}))];
    }
    let incoming = json!({
        "type": "incoming_connect",
        "sessionId": session.id,
        "clientDeviceId": device_id,
        "clientName": json_str(msg, "clientName"),
        "controllerUserId": user.id,
        "controllerUserName": user.username,
        "controllerDeviceName": session.controller_device_name,
        "hostDisplayName": session.host_name,
        "clientPublicKey": session.client_public_key,
        "enableEncryption": session.enable_encryption,
        "sameAccountVerified": same,
        "sameAccountAuthSecret": same_secret,
        "viewOnlyRequested": session.view_only,
        "webrtcRequested": false,
        "candidates": msg.get("candidates").cloned().unwrap_or(json!([])),
        "observedClientIp": controller_dev.map(|d| d.last_ip).unwrap_or_default(),
    });
    vec![Push { device_id: target, text: incoming.to_string() }]
}

async fn forward_reject(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let sid = json_str(msg, "sessionId");
    let Some(session) = app.session(&sid).await.ok().flatten() else {
        return Vec::new();
    };
    if device_id != session.host_device {
        return vec![self_push(device_id, json!({"type":"error","code":4010,"message":"not host"}))];
    }
    let mut body = msg.clone();
    body["type"] = json!("connect_reject");
    body["sessionId"] = json!(sid);
    let code = msg.get("code").and_then(|c| c.as_str()).unwrap_or("");
    if code == "INVALID_ACCESS_CODE" {
        let _ = set_cooldown(app, &session.controller_user, app.cfg().connect_cooldown_ms).await;
        body["remainingMs"] = json!(app.cfg().connect_cooldown_ms);
    }
    let pushes = vec![Push { device_id: session.controller_device.clone(), text: body.to_string() }];
    let mut end = end_session(app, &sid, device_id, code, true, false).await;
    end.extend(pushes);
    end
}

async fn forward_challenge(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let sid = json_str(msg, "sessionId");
    let Some(mut session) = app.session(&sid).await.ok().flatten() else {
        return vec![self_push(device_id, json!({"type":"error","code":4010,"sessionId": sid, "message":"no session"}))];
    };
    if device_id != session.host_device || session.phase != Phase::Incoming {
        return vec![self_push(device_id, json!({"type":"error","code":4010,"sessionId": sid, "message":"challenge order"}))];
    }
    session.phase = Phase::Challenged;
    let _ = app.save_session(&session).await;
    vec![Push { device_id: session.controller_device.clone(), text: json!({
        "type": "connect_challenge",
        "sessionId": sid,
        "hostDeviceId": session.host_device,
        "hostName": session.host_name,
        "controllerUserName": session.controller_name,
        "hostPublicKey": json_str(msg, "hostPublicKey"),
        "hostChallengeNonce": json_str(msg, "hostChallengeNonce"),
        "enableEncryption": json_bool(msg, "enableEncryption", session.enable_encryption),
        "sameAccountAuthSecret": session.same_secret,
        "stunHost": app.stun_host(),
        "stunPort": app.stun_port(),
    }).to_string() }]
}

async fn forward_auth(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let sid = json_str(msg, "sessionId");
    let Some(session) = app.session(&sid).await.ok().flatten() else {
        return vec![self_push(device_id, json!({"type":"error","code":4010,"sessionId": sid}))];
    };
    if device_id != session.controller_device {
        return vec![self_push(device_id, json!({"type":"error","code":4010,"sessionId": sid}))];
    }
    vec![Push { device_id: session.host_device.clone(), text: json!({
        "type": "connect_auth",
        "sessionId": sid,
        "clientDeviceId": session.controller_device,
        "authTag": json_str(msg, "authTag"),
    }).to_string() }]
}

async fn forward_verified(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let sid = json_str(msg, "sessionId");
    let Some(mut session) = app.session(&sid).await.ok().flatten() else {
        return vec![self_push(device_id, json!({"type":"error","code":4010,"sessionId": sid}))];
    };
    if device_id != session.host_device {
        return vec![self_push(device_id, json!({"type":"error","code":4010,"sessionId": sid}))];
    }
    let host_version = json_str(msg, "hostVersion");
    if !host_version.is_empty() {
        session.host_version = host_version;
    }
    session.phase = Phase::Authed;
    let _ = app.save_session(&session).await;
    vec![Push { device_id: session.controller_device, text: json!({
        "type": "connect_auth_verified",
        "sessionId": sid,
        "hostDeviceId": device_id,
    }).to_string() }]
}

async fn version_report(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let sid = json_str(msg, "sessionId");
    let Some(mut session) = app.session(&sid).await.ok().flatten() else {
        return vec![self_push(device_id, json!({"type":"error","code":4010,"sessionId": sid}))];
    };
    if device_id != session.controller_device || session.phase != Phase::Authed {
        return vec![self_push(device_id, json!({"type":"error","code":4010,"sessionId": sid, "message":"version order"}))];
    }
    let reported = json_str(msg, "version");
    if !reported.is_empty() {
        session.client_version = reported;
    }
    let compatible = version_compatible(&session.client_version, &session.host_version, "1.1.1");
    session.phase = if compatible { Phase::Versioned } else { Phase::Ended };
    let _ = app.save_session(&session).await;
    let body = json!({
        "type": "version_check_result",
        "sessionId": sid,
        "compatible": compatible,
        "code": if compatible { "0" } else { "4023" },
        "clientVersion": session.client_version,
        "hostVersion": session.host_version,
        "reason": if compatible { "" } else { "version below 1.1.1" },
        "webrtc": session.webrtc,
        "stunHost": app.stun_host(),
        "stunPort": app.stun_port(),
    }).to_string();
    vec![
        Push { device_id: session.controller_device, text: body.clone() },
        Push { device_id: session.host_device, text: body },
    ]
}

async fn bridge_candidates(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let sid = json_str(msg, "sessionId");
    let Some(mut session) = app.session(&sid).await.ok().flatten() else {
        return vec![self_push(device_id, json!({"type":"error","code":4010,"sessionId": sid}))];
    };
    if session.phase != Phase::Versioned && session.phase != Phase::Bridged {
        return vec![self_push(device_id, json!({"type":"error","code":4010,"sessionId": sid, "message":"bridge order"}))];
    }
    let cands = msg.get("candidates").cloned().unwrap_or(json!([]));
    let audio = msg.get("audioCandidates").cloned().unwrap_or(json!([]));
    let caps = string_list(msg, "transportCaps");
    if device_id == session.controller_device {
        session.controller_cands = cands;
        session.controller_audio = audio;
        session.controller_caps = caps;
        session.controller_sent = true;
    } else if device_id == session.host_device {
        session.host_cands = cands;
        session.host_audio = audio;
        session.host_caps = caps;
        session.host_sent = true;
    } else {
        return vec![self_push(device_id, json!({"type":"error","code":4010,"sessionId": sid}))];
    }
    let mut pushes = Vec::new();
    if session.controller_sent && session.host_sent {
        if !session.tickets_ready {
            session.video_client = crypto::random_token(24);
            session.video_host = crypto::random_token(24);
            session.audio_client = crypto::random_token(24);
            session.audio_host = crypto::random_token(24);
            session.tickets_ready = true;
            if store_ticket(app, &session.video_client, &session.id, "client", "video").await.is_err()
                || store_ticket(app, &session.video_host, &session.id, "host", "video").await.is_err()
                || store_ticket(app, &session.audio_client, &session.id, "client", "audio").await.is_err()
                || store_ticket(app, &session.audio_host, &session.id, "host", "audio").await.is_err()
            {
                return vec![self_push(device_id, json!({"type":"error","code":5001,"sessionId": sid}))];
            }
        }
        session.phase = Phase::Bridged;
        let share_audio = session.controller_caps.iter().any(|c| c == "audio-sep-v2") && session.host_caps.iter().any(|c| c == "audio-sep-v2");
        let kcp = session.controller_caps.iter().any(|c| c == "kcp-v1") && session.host_caps.iter().any(|c| c == "kcp-v1");
        pushes.push(ready_push(&session, true, share_audio, kcp, app));
        pushes.push(ready_push(&session, false, share_audio, kcp, app));
    }
    let _ = app.save_session(&session).await;
    pushes
}

async fn relay_fallback(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let sid = json_str(msg, "sessionId");
    let Some(mut session) = app.session(&sid).await.ok().flatten() else {
        return vec![self_push(device_id, json!({"type":"error","code":4010,"sessionId": sid}))];
    };
    if !session.tickets_ready {
        session.video_client = crypto::random_token(24);
        session.video_host = crypto::random_token(24);
        session.audio_client = crypto::random_token(24);
        session.audio_host = crypto::random_token(24);
        session.tickets_ready = true;
        let _ = store_ticket(app, &session.video_client, &session.id, "client", "video").await;
        let _ = store_ticket(app, &session.video_host, &session.id, "host", "video").await;
        let _ = store_ticket(app, &session.audio_client, &session.id, "client", "audio").await;
        let _ = store_ticket(app, &session.audio_host, &session.id, "host", "audio").await;
        let _ = app.save_session(&session).await;
    }
    let channel = {
        let c = json_str(msg, "channel");
        if c.is_empty() { "video".into() } else { c }
    };
    let body = json!({
        "type": "relay_fallback",
        "sessionId": sid,
        "channel": channel,
        "fromDeviceId": device_id,
        "relayToken": if device_id == session.controller_device { &session.video_client } else { &session.video_host },
        "relayPath": "/relay",
        "audioRelayToken": if device_id == session.controller_device { &session.audio_client } else { &session.audio_host },
        "audioRelayPath": "/relay-audio",
    });
    // Each peer must receive the ticket minted for its own role, not the sender's ticket.
    let to_controller = json!({
        "type": "relay_fallback",
        "sessionId": sid,
        "channel": channel,
        "fromDeviceId": device_id,
        "relayToken": session.video_client,
        "relayPath": "/relay",
        "audioRelayToken": session.audio_client,
        "audioRelayPath": "/relay-audio",
    });
    let to_host = json!({
        "type": "relay_fallback",
        "sessionId": sid,
        "channel": channel,
        "fromDeviceId": device_id,
        "relayToken": session.video_host,
        "relayPath": "/relay",
        "audioRelayToken": session.audio_host,
        "audioRelayPath": "/relay-audio",
    });
    let _ = body;
    vec![
        Push { device_id: session.controller_device, text: to_controller.to_string() },
        Push { device_id: session.host_device, text: to_host.to_string() },
    ]
}

async fn forward_webrtc(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let sid = json_str(msg, "sessionId");
    let Some(session) = app.session(&sid).await.ok().flatten() else {
        return Vec::new();
    };
    let peer = if device_id == session.controller_device { session.host_device } else { session.controller_device };
    let mut body = msg.clone();
    body["fromDeviceId"] = json!(device_id);
    vec![Push { device_id: peer, text: body.to_string() }]
}

async fn session_confirm(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let sid = json_str(msg, "sessionId");
    let Some(mut session) = app.session(&sid).await.ok().flatten() else {
        return vec![self_push(device_id, json!({"type":"error","code":4010,"sessionId": sid}))];
    };
    if device_id != session.controller_device || !matches!(session.phase, Phase::Bridged | Phase::Established) {
        return vec![self_push(device_id, json!({"type":"error","code":4010,"sessionId": sid, "message":"confirm order"}))];
    }
    if session.phase == Phase::Established {
        return Vec::new();
    }
    let started = util::now_ms();
    session.phase = Phase::Established;
    session.started_ms = Some(started);
    let controller_hist = format!("rh_{}", crypto::random_id(12));
    let host_hist = format!("rh_{}", crypto::random_id(12));
    session.history_controller = Some(controller_hist.clone());
    if session.host_user.is_some() {
        session.history_host = Some(host_hist.clone());
    }
    let _ = app.save_session(&session).await;
    let _ = app.db().insert_remote_history(&RemoteInsert {
        id: controller_hist,
        user_id: session.controller_user.clone(),
        session_id: session.id.clone(),
        role: "controller".into(),
        same_account: session.same_account,
        view_only: session.view_only,
        local_device_id: session.controller_device.clone(),
        local_device_name: session.controller_device_name.clone(),
        peer_device_id: session.host_device.clone(),
        peer_device_name: session.host_name.clone(),
        peer_user_name: host_username(app, &session).await,
        started_at: started,
    }).await;
    if let Some(host_user) = &session.host_user {
        let _ = app.db().insert_remote_history(&RemoteInsert {
            id: host_hist,
            user_id: host_user.clone(),
            session_id: session.id.clone(),
            role: "host".into(),
            same_account: session.same_account,
            view_only: session.view_only,
            local_device_id: session.host_device.clone(),
            local_device_name: session.host_name.clone(),
            peer_device_id: session.controller_device.clone(),
            peer_device_name: session.controller_device_name.clone(),
            peer_user_name: session.controller_name.clone(),
            started_at: started,
        }).await;
    }
    if let Ok(Some(mut presence)) = app.presence(&session.host_device).await {
        presence.controlled = true;
        presence.active_session_id = Some(session.id.clone());
        presence.controller_user_id = Some(session.controller_user.clone());
        presence.controller_user_name = Some(session.controller_name.clone());
        presence.controller_device_id = Some(session.controller_device.clone());
        presence.controller_device_name = Some(session.controller_device_name.clone());
        presence.host_display_name = Some(session.host_name.clone());
        presence.session_started_at = started;
        let _ = app.put_presence(&session.host_device, &presence).await;
    }
    let body = json!({
        "type": "session_established",
        "sessionId": session.id,
        "startedAt": started,
        "clientDeviceId": session.controller_device,
        "hostDeviceId": session.host_device,
    }).to_string();
    let mut pushes = vec![
        Push { device_id: session.controller_device.clone(), text: body.clone() },
        Push { device_id: session.host_device.clone(), text: body },
    ];
    if let Ok(extra) = sync_user(app, &session.controller_user).await {
        pushes.extend(extra);
    }
    if let Some(host_user) = &session.host_user {
        if host_user != &session.controller_user {
            if let Ok(extra) = sync_user(app, host_user).await {
                pushes.extend(extra);
            }
        }
    }
    pushes
}

async fn force_disconnect(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let Some(user_id) = app.socket_user(device_id).await else {
        return vec![self_push(device_id, json!({"type":"error","code":2010,"message":"login required"}))];
    };
    let target = json_str(msg, "targetHostDeviceId");
    let Ok(Some(device)) = app.db().device_by_id(&target).await else {
        return vec![self_push(device_id, json!({"type":"error","code":1013,"message":"device"}))];
    };
    if device.user_id.as_deref() != Some(user_id.as_str()) {
        return vec![self_push(device_id, json!({"type":"error","code":2001,"message":"not owner"}))];
    }
    let mut pushes = Vec::new();
    for sid in sessions_for_host(app, &target).await {
        pushes.extend(end_session(app, &sid, device_id, "account force disconnect", false, false).await);
    }
    pushes
}

async fn blacklist_user(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let Some(user_id) = app.socket_user(device_id).await else {
        return vec![self_push(device_id, json!({"type":"error","code":2010,"message":"login required"}))];
    };
    let target = json_str(msg, "targetHostDeviceId");
    let Ok(Some(device)) = app.db().device_by_id(&target).await else {
        return vec![self_push(device_id, json!({"type":"error","code":1013,"message":"device"}))];
    };
    if device.user_id.as_deref() != Some(user_id.as_str()) {
        return vec![self_push(device_id, json!({"type":"error","code":2001,"message":"not owner"}))];
    }
    let Some(sid) = sessions_for_host(app, &target).await.into_iter().next() else {
        return vec![self_push(device_id, json!({"type":"error","code":1013,"message":"no session"}))];
    };
    let Some(session) = app.session(&sid).await.ok().flatten() else {
        return Vec::new();
    };
    let _ = app.db().blacklist_add(&user_id, &session.controller_user, util::now_ms()).await;
    end_session(app, &sid, device_id, "blacklisted", false, false).await
}

async fn quick_req(app: &App, device_id: &str, msg: &Value) -> Vec<Push> {
    let Some(user_id) = app.socket_user(device_id).await else {
        return vec![self_push(device_id, json!({"type":"error","code":2010,"message":"login required"}))];
    };
    let target = json_str(msg, "targetDeviceId");
    let presence = app.presence(&target).await.ok().flatten();
    if presence.as_ref().is_none_or(|p| !p.online) {
        return vec![self_push(device_id, quick_fail(msg, 4006, "offline"))];
    }
    if !presence.as_ref().is_some_and(|p| p.allow_quick_launch) {
        return vec![self_push(device_id, quick_fail(msg, 4018, "quick launch disabled"))];
    }
    let mut body = msg.clone();
    body["requesterDeviceId"] = json!(device_id);
    body["requesterUserId"] = json!(user_id);
    vec![Push { device_id: target, text: body.to_string() }]
}

fn quick_res(device_id: &str, msg: &Value) -> Vec<Push> {
    let requester = json_str(msg, "requesterDeviceId");
    if requester.is_empty() || requester == device_id {
        return Vec::new();
    }
    vec![Push { device_id: requester, text: msg.to_string() }]
}

fn quick_fail(msg: &Value, code: i32, reason: &str) -> Value {
    let kind = json_str(msg, "type");
    let res = kind.replace("_req", "_res").replace("quick_launch_cancel", "quick_launch_start_res");
    json!({
        "type": res,
        "requestId": json_str(msg, "requestId"),
        "ok": false,
        "code": code,
        "reason": reason,
    })
}

fn ready_push(session: &Session, to_controller: bool, share_audio: bool, kcp: bool, app: &App) -> Push {
    let (device, peer, token, audio_token, cands, audio) = if to_controller {
        (
            session.controller_device.clone(),
            session.host_device.clone(),
            session.video_client.clone(),
            session.audio_client.clone(),
            session.host_cands.clone(),
            if share_audio { session.host_audio.clone() } else { json!([]) },
        )
    } else {
        (
            session.host_device.clone(),
            session.controller_device.clone(),
            session.video_host.clone(),
            session.audio_host.clone(),
            session.controller_cands.clone(),
            if share_audio { session.controller_audio.clone() } else { json!([]) },
        )
    };
    Push {
        device_id: device,
        text: json!({
            "type": "bridge_ready",
            "sessionId": session.id,
            "peerDeviceId": peer,
            "candidates": cands,
            "audioCandidates": audio,
            "stunHost": app.stun_host(),
            "stunPort": app.stun_port(),
            "relayToken": token,
            "relayPath": "/relay",
            "audioRelayToken": audio_token,
            "audioRelayPath": "/relay-audio",
            "kcpEnabled": kcp,
        }).to_string(),
    }
}

async fn store_ticket(app: &App, token: &str, session_id: &str, role: &str, channel: &str) -> Result<(), crate::error::ApiError> {
    app.save_ticket(token, &Ticket { session_id: session_id.into(), role: role.into(), channel: channel.into(), used: false }).await
}

async fn host_busy(app: &App, host: &str) -> bool {
    let live = app.live().await;
    live.sessions.values().any(|s| s.host_device == host && s.phase != Phase::Ended)
}

async fn sessions_touching(app: &App, device_id: &str) -> Vec<String> {
    let live = app.live().await;
    live.sessions.values().filter(|s| s.phase != Phase::Ended && (s.controller_device == device_id || s.host_device == device_id)).map(|s| s.id.clone()).collect()
}

async fn sessions_for_host(app: &App, host: &str) -> Vec<String> {
    let live = app.live().await;
    live.sessions.values().filter(|s| s.phase != Phase::Ended && s.host_device == host).map(|s| s.id.clone()).collect()
}

async fn host_username(app: &App, session: &Session) -> String {
    let Some(uid) = &session.host_user else {
        return String::new();
    };
    app.db().user_by_id(uid).await.ok().flatten().map(|u| u.username).unwrap_or_default()
}

fn power_profile(profile: Option<&Value>) -> (bool, Vec<String>, Vec<String>, bool) {
    let Some(profile) = profile else {
        return (false, Vec::new(), Vec::new(), false);
    };
    (
        json_bool(profile, "allowRemotePower", false),
        string_list(profile, "wolMacs"),
        string_list(profile, "wolBroadcasts"),
        json_bool(profile, "wolReady", false),
    )
}

fn string_list(v: &Value, name: &str) -> Vec<String> {
    v.get(name).and_then(|x| x.as_array()).map(|arr| arr.iter().filter_map(|item| item.as_str().map(|s| s.to_string())).collect()).unwrap_or_default()
}

fn self_push(device_id: &str, body: Value) -> Push {
    Push { device_id: device_id.to_string(), text: body.to_string() }
}

/// eq is referenced so a future constant-time session id check can share the helper.
#[allow(dead_code)]
fn same_id(a: &str, b: &str) -> bool {
    eq(a, b)
}
