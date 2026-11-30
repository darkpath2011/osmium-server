//! http.rs maps the account paths from the protocol onto account.rs.
//! Bodies are JSON. The captcha submit and the dev OAuth form also accept
//! URL-encoded fields because those requests come from an HTML form in the
//! WebView. Token headers are the only credentials; there is no cookie.

use crate::account::{self, captcha_html, oauth_html, result_html};
use crate::app::App;
use crate::cache;
use crate::error::{html_response, redirect, ApiError};
use crate::model::Challenge;
use crate::relay::{self, Query as RelayQuery};
use crate::signaling;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State, WebSocketUpgrade};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{middleware, Router};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

/// router builds the HTTP and WebSocket surface, including the per-IP limiter.
pub fn router(app: App) -> Router {
    Router::new()
        .route("/", get(signaling_route))
        .route("/relay", get(relay_video))
        .route("/relay-audio", get(relay_audio))
        .route("/health", get(health))
        .route("/api/update", get(update))
        .route("/api/auth/register/send-code", post(register_send))
        .route("/api/auth/register/confirm", post(register_confirm))
        .route("/api/auth/login", post(login))
        .route("/api/auth/login/2fa/verify", post(login_2fa))
        .route("/api/auth/login/key", post(login_key))
        .route("/api/auth/ltoken", post(ltoken))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/recovery/lookup", post(recovery_lookup))
        .route("/api/auth/reset-password/send-code", post(reset_send))
        .route("/api/auth/reset-password/confirm", post(reset_confirm))
        .route("/api/auth/recovery-login/send-code", post(recovery_login_send))
        .route("/api/auth/recovery-login/confirm", post(recovery_login_confirm))
        .route("/api/auth/captcha/{id}", get(captcha_page))
        .route("/api/auth/captcha/{id}/submit", post(captcha_submit))
        .route("/api/auth/result", get(captcha_result))
        .route("/api/auth/challenge/{id}", get(poll_challenge))
        .route("/api/auth/qr/create", post(qr_create))
        .route("/api/auth/qr/{id}", get(qr_poll))
        .route("/api/auth/qr/cancel", post(qr_cancel))
        .route("/api/auth/qr/mobile/register", post(qr_mobile_register))
        .route("/qr/login", get(qr_login))
        .route("/api/auth/qr/mobile/confirm", post(qr_mobile_confirm))
        .route("/api/auth/oauth/providers", get(oauth_providers))
        .route("/api/auth/oauth/start", post(oauth_start))
        .route("/api/auth/oauth/poll/{id}", get(oauth_poll))
        .route("/api/auth/oauth/cancel", post(oauth_cancel))
        .route("/api/auth/oauth/page/{id}", get(oauth_page))
        .route("/api/auth/oauth/dev/complete", post(oauth_dev_complete))
        .route("/api/account/status", get(account_status))
        .route("/api/account/profile", post(profile))
        .route("/api/account/email/send-code", post(email_send))
        .route("/api/account/email/confirm", post(email_confirm))
        .route("/api/account/recovery-email/send-code", post(recovery_email_send))
        .route("/api/account/recovery-email/confirm", post(recovery_email_confirm))
        .route("/api/account/recovery-email/remove/send-code", post(recovery_remove_send))
        .route("/api/account/recovery-email/remove/confirm", post(recovery_remove_confirm))
        .route("/api/account/password/send-code", post(password_send))
        .route("/api/account/password/confirm", post(password_confirm))
        .route("/api/account/lock/send-code", post(lock_send))
        .route("/api/account/lock/confirm", post(lock_confirm))
        .route("/api/account/unlock/send-code", post(unlock_send))
        .route("/api/account/unlock/confirm", post(unlock_confirm))
        .route("/api/account/delete", post(delete_account))
        .route("/api/account/devices", get(devices))
        .route("/api/account/devices/remove", post(devices_remove))
        .route("/api/account/devices/rename", post(devices_rename))
        .route("/api/account/devices/power", post(devices_power))
        .route("/api/account/login-history", get(login_history))
        .route("/api/account/remote-history", get(remote_history))
        .route("/api/account/quick-launch/apps", get(quick_list).post(quick_add))
        .route("/api/account/quick-launch/apps/delete", post(quick_delete))
        .route("/api/account/blacklist", get(blacklist))
        .route("/api/account/blacklist/remove", post(blacklist_remove))
        .route("/api/account/2fa/setup/start", post(two_fa_start))
        .route("/api/account/2fa/setup/confirm", post(two_fa_confirm))
        .route("/api/account/2fa/remove", post(two_fa_remove))
        .route("/api/account/login-keys", get(login_keys))
        .route("/api/account/login-keys/send-code", post(login_key_send))
        .route("/api/account/login-keys/create", post(login_key_create))
        .route("/api/account/login-keys/delete", post(login_key_delete))
        .route("/api/account/oauth/bindings", get(oauth_bindings))
        .route("/api/account/oauth/bind/start", post(oauth_bind))
        .route("/api/account/oauth/unbind", post(oauth_unbind))
        .route("/api/dev/quota", post(dev_quota))
        .route("/api/dev/purge", post(dev_purge))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(app.clone(), rate_limit))
        .with_state(app)
}

async fn rate_limit(State(app): State<App>, req: axum::extract::Request, next: middleware::Next) -> Response {
    let ip = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string()).unwrap_or_else(|| "unknown".into());
    if let Err(err) = app.bump_rate(&ip).await {
        return err.into_response();
    }
    next.run(req).await
}

async fn health() -> Response {
    axum::Json(json!({"ok": true})).into_response()
}

async fn not_found() -> Response {
    ApiError::bad(1013).into_response()
}

async fn signaling_route(State(app): State<App>, ws: WebSocketUpgrade, ConnectInfo(peer): ConnectInfo<SocketAddr>) -> Response {
    ws.on_upgrade(move |socket| signaling::run(socket, app, peer)).into_response()
}

async fn relay_video(State(app): State<App>, ws: WebSocketUpgrade, Query(query): Query<RelayQuery>) -> Response {
    ws.on_upgrade(move |socket| relay::run(socket, app, query, "video")).into_response()
}

async fn relay_audio(State(app): State<App>, ws: WebSocketUpgrade, Query(query): Query<RelayQuery>) -> Response {
    ws.on_upgrade(move |socket| relay::run(socket, app, query, "audio")).into_response()
}

async fn update(State(app): State<App>, Query(q): Query<HashMap<String, String>>) -> Response {
    let platform = q.get("platform").cloned().unwrap_or_default();
    app.reply(account::update_manifest(&app, &platform).await).await
}

async fn register_send(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::register_send_code(&app, &value).await).await
}

async fn register_confirm(State(app): State<App>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::register_confirm(&app, &value, &peer.ip().to_string()).await).await
}

async fn login(State(app): State<App>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::login_start(&app, &value, &peer.ip().to_string()).await).await
}

async fn login_2fa(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::login_2fa(&app, &value).await).await
}

async fn login_key(State(app): State<App>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::login_key(&app, &value, &peer.ip().to_string()).await).await
}

async fn ltoken(State(app): State<App>, headers: HeaderMap) -> Response {
    app.reply(account::issue_ltoken_route(&app, &hdr(&headers, "x-stoken")).await).await
}

async fn logout(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::logout(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn recovery_lookup(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::recovery_lookup(&app, &value).await).await
}

async fn reset_send(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::reset_send(&app, &value).await).await
}

async fn reset_confirm(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::reset_confirm(&app, &value).await).await
}

async fn recovery_login_send(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::recovery_login_send(&app, &value).await).await
}

async fn recovery_login_confirm(State(app): State<App>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::recovery_login_confirm(&app, &value, &peer.ip().to_string()).await).await
}

async fn captcha_page(State(app): State<App>, Path(id): Path<String>) -> Response {
    let secret = app.cache().get_json::<Challenge>(&cache::key(&["challenge", &id])).await.ok().flatten().map(|c| c.secret).unwrap_or_default();
    html_response(StatusCode::OK, captcha_html(&id, &secret))
}

async fn captcha_submit(State(app): State<App>, Path(id): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    let secret = {
        let header = hdr(&headers, "x-challenge-secret");
        if !header.is_empty() {
            header
        } else {
            read_body(&headers, &body).ok().and_then(|v| v.get("secret").and_then(|s| s.as_str()).map(|s| s.to_string())).unwrap_or_default()
        }
    };
    if let Err(err) = account::submit_captcha(&app, &id, &secret).await {
        return err.into_response();
    }
    redirect(&format!("/api/auth/result?challenge_id={id}"))
}

async fn captcha_result() -> Response {
    html_response(StatusCode::OK, result_html())
}

async fn poll_challenge(State(app): State<App>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    app.reply(account::poll_challenge(&app, &id, &hdr(&headers, "x-challenge-secret")).await).await
}

async fn qr_create(State(app): State<App>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::qr_create(&app, &value, &peer.ip().to_string()).await).await
}

async fn qr_poll(State(app): State<App>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    app.reply(account::qr_poll(&app, &id, &hdr(&headers, "x-qr-poll-secret")).await).await
}

async fn qr_cancel(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::qr_cancel(&app, &value, &hdr(&headers, "x-qr-poll-secret")).await).await
}

async fn qr_mobile_register(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::qr_mobile_register(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn qr_login(State(app): State<App>, headers: HeaderMap) -> Response {
    let mut map = HashMap::new();
    for (name, value) in headers.iter() {
        if let Ok(text) = value.to_str() {
            map.insert(name.as_str().to_ascii_lowercase(), text.to_string());
        }
    }
    app.reply(account::qr_verify_get(&app, &map).await).await
}

async fn qr_mobile_confirm(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::qr_mobile_confirm(&app, &hdr(&headers, "x-ltoken"), &value, &hdr(&headers, "x-qr-confirm-token")).await).await
}

async fn oauth_providers(State(app): State<App>) -> Response {
    app.reply(account::oauth_providers(&app).await).await
}

async fn oauth_start(State(app): State<App>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::oauth_start(&app, &value, &peer.ip().to_string()).await).await
}

async fn oauth_poll(State(app): State<App>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    app.reply(account::oauth_poll(&app, &id, &hdr(&headers, "x-oauth-secret")).await).await
}

async fn oauth_cancel(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::oauth_cancel(&app, &value, &hdr(&headers, "x-oauth-secret")).await).await
}

async fn oauth_page(Path(id): Path<String>) -> Response {
    html_response(StatusCode::OK, oauth_html(&id, "dev"))
}

async fn oauth_dev_complete(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    let outcome = account::oauth_dev_complete(&app, &value).await;
    if outcome.as_ref().ok().is_some_and(|o| o.code == 0) {
        let _ = app.reply(outcome).await;
        return redirect("/api/auth/result?oauth=1");
    }
    app.reply(outcome).await
}

async fn oauth_bindings(State(app): State<App>, headers: HeaderMap) -> Response {
    app.reply(account::oauth_bindings(&app, &hdr(&headers, "x-ltoken")).await).await
}

async fn oauth_bind(State(app): State<App>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::oauth_bind_start(&app, &hdr(&headers, "x-ltoken"), &value, &peer.ip().to_string()).await).await
}

async fn oauth_unbind(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::oauth_unbind(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn account_status(State(app): State<App>, headers: HeaderMap) -> Response {
    app.reply(account::account_status(&app, &hdr(&headers, "x-ltoken")).await).await
}

async fn profile(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::update_profile(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn email_send(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::email_send(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn email_confirm(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::email_confirm(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn recovery_email_send(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::recovery_email_send(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn recovery_email_confirm(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::recovery_email_confirm(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn recovery_remove_send(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::recovery_remove_send(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn recovery_remove_confirm(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::recovery_remove_confirm(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn password_send(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::password_send(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn password_confirm(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::password_confirm(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn lock_send(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::lock_send(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn lock_confirm(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::lock_confirm(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn unlock_send(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::unlock_send(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn unlock_confirm(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::unlock_confirm(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn delete_account(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::delete_account(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn devices(State(app): State<App>, headers: HeaderMap) -> Response {
    app.reply(account::device_list_route(&app, &hdr(&headers, "x-ltoken")).await).await
}

async fn devices_remove(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::remove_device(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn devices_rename(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::rename_device(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn devices_power(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::power_command(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn login_history(State(app): State<App>, headers: HeaderMap) -> Response {
    app.reply(account::login_history(&app, &hdr(&headers, "x-ltoken")).await).await
}

async fn remote_history(State(app): State<App>, headers: HeaderMap) -> Response {
    app.reply(account::remote_history(&app, &hdr(&headers, "x-ltoken")).await).await
}

async fn quick_list(State(app): State<App>, headers: HeaderMap) -> Response {
    app.reply(account::quick_list(&app, &hdr(&headers, "x-ltoken")).await).await
}

async fn quick_add(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::quick_add(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn quick_delete(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::quick_delete(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn blacklist(State(app): State<App>, headers: HeaderMap) -> Response {
    app.reply(account::blacklist_list(&app, &hdr(&headers, "x-ltoken")).await).await
}

async fn blacklist_remove(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::blacklist_remove(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn two_fa_start(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::two_fa_start(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn two_fa_confirm(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::two_fa_confirm(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn two_fa_remove(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::two_fa_remove(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn login_keys(State(app): State<App>, headers: HeaderMap) -> Response {
    app.reply(account::login_keys_list(&app, &hdr(&headers, "x-ltoken")).await).await
}

async fn login_key_send(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::login_key_send(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn login_key_create(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::login_key_create(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn login_key_delete(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::login_key_delete(&app, &hdr(&headers, "x-ltoken"), &value).await).await
}

async fn dev_quota(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::dev_quota(&app, &value).await).await
}

async fn dev_purge(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(value) = read_body(&headers, &body) else { return ApiError::bad(1001).into_response(); };
    app.reply(account::dev_purge(&app, &value).await).await
}

/// read_body accepts an empty body, a JSON object, or a URL-encoded form.
fn read_body(headers: &HeaderMap, body: &[u8]) -> Result<Value, ApiError> {
    if body.is_empty() {
        return Ok(json!({}));
    }
    if body.len() > 700_000 {
        return Err(ApiError::bad(1003));
    }
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    if ct.contains("application/x-www-form-urlencoded") {
        return Ok(form_value(body));
    }
    if !ct.is_empty() && !ct.contains("application/json") {
        return Err(ApiError::status(StatusCode::UNSUPPORTED_MEDIA_TYPE, 1002));
    }
    serde_json::from_slice(body).map_err(|_| ApiError::bad(1001))
}

/// form_value turns a=b&c=d into a JSON object of strings.
fn form_value(body: &[u8]) -> Value {
    let text = String::from_utf8_lossy(body);
    let mut map = Map::new();
    for pair in text.split('&') {
        let Some((k, v)) = pair.split_once('=') else { continue };
        map.insert(pct(k), json!(pct(v)));
    }
    Value::Object(map)
}

/// pct decodes %HH and turns plus signs into spaces.
fn pct(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// hdr reads one header as text, using the lowercase name axum stores.
fn hdr(headers: &HeaderMap, name: &str) -> String {
    headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_string()
}
