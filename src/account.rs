//! account.rs implements the HTTP account contract on top of MySQL and Redis.
//! Passwords, devices, and history stay in MySQL. Captcha challenges, email
//! codes, QR sessions, and OAuth polls stay in Redis and expire on their own.
//! Login always starts as HTTP 202 because the desktop client treats a login
//! response without a challenge as a failure, even when the password is right.

use crate::app::{self, open_login, parse_device, require_ltoken, require_stoken, status_json, sync_user, App};
use crate::cache::key;
use crate::crypto::{self, eq};
use crate::error::{ApiError, Outcome, Push};
use crate::model::{Action, CachedBody, Challenge, DeviceIn, LoginKeyRow, OAuthFlow, Otp, QrLogin, QuickAppRow, User};
use crate::util::{self, json_bool, json_str, mask_ip, rfc3339, same_subnet24, valid_avatar, valid_email, valid_password, valid_username};
use serde_json::{json, Value};
use std::collections::HashMap;

const CHALLENGE_TTL: u64 = 180;
const OTP_TTL: u64 = 600;

/// register_send_code starts a captcha and later emails a code to an unused address.
pub async fn register_send_code(app: &App, body: &Value) -> Result<Outcome, ApiError> {
    let email = norm_email(&json_str(body, "email"))?;
    if app.db().user_by_email(&email).await?.is_some() {
        return Err(ApiError::bad(2003));
    }
    new_challenge(app, Action::RegisterOtp { email }).await
}

/// register_confirm creates the account and returns a logged-in session.
pub async fn register_confirm(app: &App, body: &Value, ip: &str) -> Result<Outcome, ApiError> {
    let email = norm_email(&json_str(body, "email"))?;
    let username = json_str(body, "username");
    let password = json_str(body, "password");
    let code = json_str(body, "code");
    if !valid_username(&username) {
        return Err(ApiError::bad(1007));
    }
    if !valid_password(&password) {
        return Err(ApiError::bad(1005));
    }
    if app.db().user_by_email(&email).await?.is_some() {
        return Err(ApiError::bad(2003));
    }
    let otp = take_otp(app, &otp_key("register", &email), &code).await?;
    if !eq(&otp.email, &email) {
        return Err(ApiError::bad(3008));
    }
    let password_hash = hash_pw(&password).await?;
    let now = util::now_ms();
    let user = User {
        id: format!("usr_{}", crypto::random_id(16)),
        email: email.clone(),
        email_norm: email,
        password_hash: Some(password_hash),
        username,
        avatar_data: None,
        recovery_email: None,
        locked: 0,
        locked_at: None,
        totp_secret: None,
        two_fa_enabled: 0,
        username_changed_at: None,
        avatar_changed_at: None,
        email_changed_at: None,
        password_reset_at: None,
        recovery_email_changed_at: None,
        created_at: now,
    };
    app.db().save_user(&user).await?;
    let device = parse_device(body)?;
    open_login(app, &user, &device, ip).await
}

/// login_start always returns a captcha challenge for a well-formed password login.
pub async fn login_start(app: &App, body: &Value, ip: &str) -> Result<Outcome, ApiError> {
    let email = norm_email(&json_str(body, "email"))?;
    let password = json_str(body, "password");
    if !valid_password(&password) {
        return Err(ApiError::bad(1005));
    }
    let device = parse_device(body)?;
    new_challenge(app, Action::Login { email, password, device, ip: ip.to_string() }).await
}

/// login_2fa completes a password login that stopped on code 102.
pub async fn login_2fa(app: &App, body: &Value) -> Result<Outcome, ApiError> {
    let token = json_str(body, "two_fa_token");
    let code = json_str(body, "code");
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::bad(1006));
    }
    let Some(pending) = app.cache().get_json::<TwoFaPending>(&key(&["2fa", &token])).await? else {
        return Err(ApiError::bad(3020));
    };
    let Some(user) = app.db().user_by_id(&pending.user_id).await? else {
        return Err(ApiError::bad(3020));
    };
    let secret = user.totp_secret.clone().unwrap_or_default();
    if !crypto::totp_matches(&secret, &code, util::now_s() as u64) {
        return Err(ApiError::bad(3019));
    }
    app.cache().del(&key(&["2fa", &token])).await?;
    open_login(app, &user, &pending.device, &pending.ip).await
}

/// login_key exchanges a stored login key for a session and does not ask for captcha or TOTP.
/// The key is already a high-entropy secret, and the documented success body is the session
/// itself, so a second factor would leave the desktop client without a branch to follow.
pub async fn login_key(app: &App, body: &Value, ip: &str) -> Result<Outcome, ApiError> {
    let presented = json_str(body, "login_key");
    if presented.is_empty() {
        return Err(ApiError::bad(2019));
    }
    let device = parse_device(body)?;
    let Some(row) = app.db().login_key_by_hash(&crypto::sha256_hex(&presented)).await? else {
        return Err(ApiError::bad(2019));
    };
    let Some(user) = app.db().user_by_id(&row.user_id).await? else {
        return Err(ApiError::bad(2019));
    };
    app.db().touch_login_key(&row.id, util::now_ms()).await?;
    open_login(app, &user, &device, ip).await
}

/// issue_ltoken_route rotates the short token when the long token is still valid.
pub async fn issue_ltoken_route(app: &App, stoken: &str) -> Result<Outcome, ApiError> {
    let (user, row) = require_stoken(app, stoken).await?;
    let ltoken = app::issue_ltoken(app, &user.id, &row.device_id).await?;
    Ok(Outcome::ok(json!({
        "user_id": user.id,
        "email": user.email,
        "recovery_email": user.recovery_email.clone().unwrap_or_default(),
        "has_recovery_email": user.recovery_email.as_ref().is_some_and(|e| !e.is_empty()),
        "username": user.username,
        "avatar_data": user.avatar_data,
        "ltoken": ltoken,
        "expires_in": app.cfg().ltoken_ttl_sec,
        "account_status": if user.is_locked() { "locked" } else { "active" },
        "locked": user.is_locked(),
        "locked_at": user.locked_at,
        "has_email": user.has_email(),
        "has_password": user.has_password(),
        "two_fa_enabled": user.two_fa(),
        "device_id": row.device_id,
    })))
}

/// logout drops this device's short token and optionally every long token for the account.
pub async fn logout(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let (user, row) = require_ltoken(app, ltoken).await?;
    let revoke = json_bool(body, "revoke_stoken", false);
    app.db().delete_token(&row.token_hash).await?;
    let mut pushes = Vec::new();
    if revoke {
        app.db().delete_user_tokens(&user.id).await?;
        let text = json!({"type":"account_revoked","reason":"logout"}).to_string();
        for device_id in app.online_user_devices(&user.id).await {
            pushes.push(Push { device_id, text: text.clone() });
        }
    }
    app.db()
        .insert_login_history(&format!("lh_{}", crypto::random_id(12)), &user.id, &row.device_id, "", "", "", "logout", util::now_ms())
        .await?;
    let mut outcome = Outcome::empty();
    outcome.pushes = pushes;
    Ok(outcome)
}

/// recovery_lookup returns masked channels and a short recovery token.
pub async fn recovery_lookup(app: &App, body: &Value) -> Result<Outcome, ApiError> {
    let email = norm_email(&json_str(body, "email"))?;
    let Some(user) = app.db().user_by_email(&email).await? else {
        return Err(ApiError::bad(2004));
    };
    let mut channels = vec![json!({"channel":"primary","masked": mask_email(&user.email)})];
    if let Some(recovery) = user.recovery_email.as_ref().filter(|e| !e.is_empty()) {
        channels.push(json!({"channel":"recovery","masked": mask_email(recovery)}));
    }
    let token = crypto::random_token(24);
    app.cache().set_json(&key(&["recovery", &token]), &user.id, 900).await?;
    Ok(Outcome::ok(json!({
        "recovery_token": token,
        "expires_in": 900,
        "channels": channels,
    })))
}

/// reset_send starts a captcha and then stores a reset code for the chosen channel.
pub async fn reset_send(app: &App, body: &Value) -> Result<Outcome, ApiError> {
    let (user, channel, email) = recovery_channel(app, body).await?;
    assert_cooldown(user.password_reset_at, 86_400, 4017)?;
    new_challenge(app, Action::SendOtp {
        purpose: "reset".into(),
        otp_key: otp_key("reset", &json_str(body, "recovery_token")),
        user_id: user.id,
        email,
        extra: json!({"channel": channel}),
    }).await
}

/// reset_confirm replaces the password and revokes existing sessions.
pub async fn reset_confirm(app: &App, body: &Value) -> Result<Outcome, ApiError> {
    let (mut user, channel, email) = recovery_channel(app, body).await?;
    let code = json_str(body, "code");
    let new_password = json_str(body, "new_password");
    if !valid_password(&new_password) {
        return Err(ApiError::bad(1005));
    }
    assert_cooldown(user.password_reset_at, 86_400, 4017)?;
    let otp = take_otp(app, &otp_key("reset", &json_str(body, "recovery_token")), &code).await?;
    if otp.extra.get("channel").and_then(|v| v.as_str()) != Some(channel.as_str()) || !eq(&otp.email, &email) {
        return Err(ApiError::bad(3008));
    }
    user.password_hash = Some(hash_pw(&new_password).await?);
    user.password_reset_at = Some(util::now_ms());
    app.db().save_user(&user).await?;
    app.db().delete_user_tokens(&user.id).await?;
    Ok(Outcome::empty())
}

/// recovery_login_send emails a code that will sign the device in.
pub async fn recovery_login_send(app: &App, body: &Value) -> Result<Outcome, ApiError> {
    let user = recovery_user(app, &json_str(body, "recovery_token")).await?;
    let email = norm_email(&json_str(body, "confirm_email"))?;
    if !eq(&email, &user.email.to_lowercase()) {
        return Err(ApiError::bad(2008));
    }
    new_challenge(app, Action::SendOtp {
        purpose: "recovery-login".into(),
        otp_key: otp_key("recovery-login", &json_str(body, "recovery_token")),
        user_id: user.id,
        email,
        extra: json!({}),
    }).await
}

/// recovery_login_confirm signs the device in after the recovery code matches.
pub async fn recovery_login_confirm(app: &App, body: &Value, ip: &str) -> Result<Outcome, ApiError> {
    let user = recovery_user(app, &json_str(body, "recovery_token")).await?;
    let email = norm_email(&json_str(body, "confirm_email"))?;
    if !eq(&email, &user.email.to_lowercase()) {
        return Err(ApiError::bad(2008));
    }
    take_otp(app, &otp_key("recovery-login", &json_str(body, "recovery_token")), &json_str(body, "code")).await?;
    let device = parse_device(body)?;
    open_login(app, &user, &device, ip).await
}

/// poll_challenge returns 101 until submit, then the deferred login or code result.
/// The first resolved body is cached on the challenge so a second poll does not
/// mint another session. Login is resolved here, while OTP generation already
/// happened at submit, because confirm may race the poll response.
pub async fn poll_challenge(app: &App, id: &str, secret: &str) -> Result<Outcome, ApiError> {
    let mut challenge = load_challenge(app, id, secret).await?;
    if challenge.exp_ms < util::now_ms() {
        return Err(ApiError::bad(3001));
    }
    if !challenge.passed {
        return Ok(Outcome::pending());
    }
    if let Some(cached) = &challenge.cached {
        return Ok(from_cache(cached));
    }
    let outcome = match &challenge.action {
        Action::Login { email, password, device, ip } => {
            finish_login(app, email, password, device, ip).await?
        }
        _ => Outcome::ok(json!({"expires_in": OTP_TTL})),
    };
    challenge.cached = Some(CachedBody {
        status: outcome.status.as_u16(),
        code: outcome.code,
        data: outcome.data.clone(),
    });
    save_challenge(app, &challenge).await?;
    Ok(outcome)
}

/// submit_captcha marks the challenge passed and performs OTP or quota side effects.
pub async fn submit_captcha(app: &App, id: &str, secret: &str) -> Result<(), ApiError> {
    let mut challenge = load_challenge(app, id, secret).await?;
    if challenge.exp_ms < util::now_ms() {
        return Err(ApiError::bad(3001));
    }
    if challenge.passed {
        return Ok(());
    }
    challenge.passed = true;
    if !challenge.side_done {
        match &challenge.action.clone() {
            Action::RegisterOtp { email } => {
                let code = mint_otp(app, &otp_key("register", email), "", email, json!({})).await?;
                challenge.cached = Some(code_cache(&code, app.cfg().expose_otp));
            }
            Action::SendOtp { otp_key, user_id, email, extra, .. } => {
                let code = mint_otp(app, otp_key, user_id, email, extra.clone()).await?;
                challenge.cached = Some(code_cache(&code, app.cfg().expose_otp));
            }
            Action::RemoteQuota { user_id } => {
                let day = util::day_key(util::now_ms());
                app.cache().set_raw(&key(&["rok", user_id, &day]), "1", 172_800).await?;
                challenge.cached = Some(CachedBody { status: 200, code: 0, data: json!({"unlocked": true}) });
            }
            Action::QrVerify { qr_id } => {
                if let Some(mut qr) = app.cache().get_json::<QrLogin>(&key(&["qr", qr_id])).await? {
                    qr.verified = true;
                    qr.state = "awaiting_confirm".into();
                    app.cache().set_json(&key(&["qr", qr_id]), &qr, 180).await?;
                }
                challenge.cached = Some(CachedBody { status: 200, code: 0, data: json!({"qr_id": qr_id, "state": "awaiting_confirm"}) });
            }
            Action::Login { .. } => {}
        }
        challenge.side_done = true;
    }
    save_challenge(app, &challenge).await?;
    Ok(())
}

/// account_status returns the session fields plus the device count.
pub async fn account_status(app: &App, ltoken: &str) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    Ok(Outcome::ok(status_json(app, &user).await?))
}

/// update_profile changes the username and avatar, each with its own hourly cooldown.
pub async fn update_profile(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let (mut user, _) = require_ltoken(app, ltoken).await?;
    let now = util::now_ms();
    if let Some(username) = optional_string(body, "username") {
        if username != user.username {
            if !valid_username(&username) {
                return Err(ApiError::bad(1007));
            }
            assert_cooldown(user.username_changed_at, 3600, 4014)?;
            user.username = username;
            user.username_changed_at = Some(now);
        }
    }
    if body.get("avatar_data").is_some() && !body.get("avatar_data").unwrap().is_null() {
        let avatar = json_str(body, "avatar_data");
        let current = user.avatar_data.clone().unwrap_or_default();
        if avatar != current {
            if let Err(code) = valid_avatar(&avatar) {
                return Err(ApiError::bad(code));
            }
            assert_cooldown(user.avatar_changed_at, 3600, 4015)?;
            user.avatar_data = if avatar.is_empty() { None } else { Some(avatar) };
            user.avatar_changed_at = Some(now);
        }
    }
    app.db().save_user(&user).await?;
    let pushes = sync_user(app, &user.id).await?;
    let mut outcome = Outcome::ok(json!({"username": user.username, "avatar_data": user.avatar_data}));
    outcome.pushes = pushes;
    Ok(outcome)
}

/// email_send starts the primary-email change after an optional password check.
pub async fn email_send(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let user = auth_user(app, ltoken).await?;
    assert_cooldown(user.email_changed_at, 86_400, 4016)?;
    if user.has_password() {
        check_password(&user, &json_str(body, "password")).await?;
    }
    if user.has_email() {
        let current = norm_email(&json_str(body, "current_email")).unwrap_or_default();
        if !current.is_empty() && current != user.email.to_lowercase() {
            return Err(ApiError::bad(2008));
        }
    }
    let new_email = norm_email(&json_str(body, "new_email"))?;
    if app.db().email_or_recovery_used(&new_email, &user.id).await? {
        return Err(ApiError::bad(2003));
    }
    new_challenge(app, Action::SendOtp {
        purpose: "email".into(),
        otp_key: otp_key("email", &user.id),
        user_id: user.id,
        email: new_email.clone(),
        extra: json!({"new_email": new_email}),
    }).await
}

/// email_confirm stores the new primary address.
pub async fn email_confirm(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let mut user = auth_user(app, ltoken).await?;
    let new_email = norm_email(&json_str(body, "new_email"))?;
    assert_cooldown(user.email_changed_at, 86_400, 4016)?;
    let otp = take_otp(app, &otp_key("email", &user.id), &json_str(body, "code")).await?;
    if otp.extra.get("new_email").and_then(|v| v.as_str()) != Some(new_email.as_str()) {
        return Err(ApiError::bad(3008));
    }
    user.email = new_email.clone();
    user.email_norm = new_email;
    user.email_changed_at = Some(util::now_ms());
    app.db().save_user(&user).await?;
    Ok(Outcome::ok(json!({"email": user.email, "has_email": true, "has_password": user.has_password()})))
}

/// recovery_email_send starts a code for the auxiliary address.
pub async fn recovery_email_send(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let user = auth_user(app, ltoken).await?;
    check_password(&user, &json_str(body, "password")).await?;
    let current = norm_email(&json_str(body, "current_email")).unwrap_or_default();
    if user.has_email() && current != user.email.to_lowercase() {
        return Err(ApiError::bad(2008));
    }
    let recovery = norm_email(&json_str(body, "recovery_email"))?;
    if recovery == user.email.to_lowercase() {
        return Err(ApiError::bad(2022));
    }
    if app.db().email_or_recovery_used(&recovery, &user.id).await? {
        return Err(ApiError::bad(2021));
    }
    assert_cooldown(user.recovery_email_changed_at, 86_400, 4025)?;
    new_challenge(app, Action::SendOtp {
        purpose: "recovery-set".into(),
        otp_key: otp_key("recovery-set", &user.id),
        user_id: user.id.clone(),
        email: recovery.clone(),
        extra: json!({"recovery_email": recovery}),
    }).await
}

/// recovery_email_confirm stores the auxiliary address.
pub async fn recovery_email_confirm(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let mut user = auth_user(app, ltoken).await?;
    check_password(&user, &json_str(body, "password")).await?;
    let recovery = norm_email(&json_str(body, "recovery_email"))?;
    assert_cooldown(user.recovery_email_changed_at, 86_400, 4025)?;
    let otp = take_otp(app, &otp_key("recovery-set", &user.id), &json_str(body, "code")).await?;
    if otp.extra.get("recovery_email").and_then(|v| v.as_str()) != Some(recovery.as_str()) {
        return Err(ApiError::bad(3008));
    }
    user.recovery_email = Some(recovery.clone());
    user.recovery_email_changed_at = Some(util::now_ms());
    app.db().save_user(&user).await?;
    Ok(Outcome::ok(json!({"recovery_email": recovery, "has_recovery_email": true})))
}

/// recovery_remove_send starts a code that clears the auxiliary address.
pub async fn recovery_remove_send(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let user = auth_user(app, ltoken).await?;
    check_password(&user, &json_str(body, "password")).await?;
    if user.recovery_email.as_ref().is_none_or(|e| e.is_empty()) {
        return Err(ApiError::bad(2020));
    }
    let confirm = norm_email(&json_str(body, "confirm_email"))?;
    if confirm != user.email.to_lowercase() {
        return Err(ApiError::bad(2008));
    }
    assert_cooldown(user.recovery_email_changed_at, 86_400, 4025)?;
    new_challenge(app, Action::SendOtp {
        purpose: "recovery-remove".into(),
        otp_key: otp_key("recovery-remove", &user.id),
        user_id: user.id,
        email: confirm,
        extra: json!({}),
    }).await
}

/// recovery_remove_confirm clears the auxiliary address.
pub async fn recovery_remove_confirm(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let mut user = auth_user(app, ltoken).await?;
    check_password(&user, &json_str(body, "password")).await?;
    assert_cooldown(user.recovery_email_changed_at, 86_400, 4025)?;
    take_otp(app, &otp_key("recovery-remove", &user.id), &json_str(body, "code")).await?;
    user.recovery_email = None;
    user.recovery_email_changed_at = Some(util::now_ms());
    app.db().save_user(&user).await?;
    Ok(Outcome::ok(json!({"recovery_email": "", "has_recovery_email": false})))
}

/// password_send starts a code that sets the first password on an OAuth account.
pub async fn password_send(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let user = auth_user(app, ltoken).await?;
    if user.has_password() {
        return Err(ApiError::bad(2014));
    }
    if !user.has_email() {
        return Err(ApiError::bad(2013));
    }
    let confirm = norm_email(&json_str(body, "confirm_email"))?;
    if confirm != user.email.to_lowercase() {
        return Err(ApiError::bad(2008));
    }
    new_challenge(app, Action::SendOtp {
        purpose: "password-set".into(),
        otp_key: otp_key("password-set", &user.id),
        user_id: user.id,
        email: confirm,
        extra: json!({}),
    }).await
}

/// password_confirm stores the first password.
pub async fn password_confirm(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let mut user = auth_user(app, ltoken).await?;
    if user.has_password() {
        return Err(ApiError::bad(2014));
    }
    let new_password = json_str(body, "new_password");
    if !valid_password(&new_password) {
        return Err(ApiError::bad(1005));
    }
    take_otp(app, &otp_key("password-set", &user.id), &json_str(body, "code")).await?;
    user.password_hash = Some(hash_pw(&new_password).await?);
    app.db().save_user(&user).await?;
    Ok(Outcome::ok(json!({"has_email": user.has_email(), "has_password": true, "profile_complete": user.has_email()})))
}

/// lock_send starts the lock confirmation code.
pub async fn lock_send(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let user = auth_user(app, ltoken).await?;
    if user.is_locked() {
        return Err(ApiError::bad(2006));
    }
    confirm_primary(&user, body)?;
    new_challenge(app, Action::SendOtp {
        purpose: "lock".into(),
        otp_key: otp_key("lock", &user.id),
        user_id: user.id,
        email: user.email.to_lowercase(),
        extra: json!({}),
    }).await
}

/// lock_confirm locks the account and returns the status object.
pub async fn lock_confirm(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let mut user = auth_user(app, ltoken).await?;
    if user.is_locked() {
        return Err(ApiError::bad(2006));
    }
    take_otp(app, &otp_key("lock", &user.id), &json_str(body, "code")).await?;
    user.locked = 1;
    user.locked_at = Some(util::now_ms().to_string());
    app.db().save_user(&user).await?;
    Ok(Outcome::ok(status_json(app, &user).await?))
}

/// unlock_send starts an unlock code on the primary or recovery channel.
pub async fn unlock_send(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let user = auth_user(app, ltoken).await?;
    if !user.is_locked() {
        return Err(ApiError::bad(2007));
    }
    let channel = {
        let raw = json_str(body, "channel");
        if raw.is_empty() { "primary".into() } else { raw.to_lowercase() }
    };
    let email = channel_email(&user, &channel)?;
    let confirm = norm_email(&json_str(body, "confirm_email"))?;
    if confirm != email {
        return Err(ApiError::bad(2008));
    }
    new_challenge(app, Action::SendOtp {
        purpose: "unlock".into(),
        otp_key: otp_key("unlock", &user.id),
        user_id: user.id,
        email,
        extra: json!({"channel": channel}),
    }).await
}

/// unlock_confirm clears the lock flag.
pub async fn unlock_confirm(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let mut user = auth_user(app, ltoken).await?;
    if !user.is_locked() {
        return Err(ApiError::bad(2007));
    }
    let channel = {
        let raw = json_str(body, "channel");
        if raw.is_empty() { "primary".into() } else { raw.to_lowercase() }
    };
    let otp = take_otp(app, &otp_key("unlock", &user.id), &json_str(body, "code")).await?;
    if otp.extra.get("channel").and_then(|v| v.as_str()) != Some(channel.as_str()) {
        return Err(ApiError::bad(3008));
    }
    user.locked = 0;
    user.locked_at = None;
    app.db().save_user(&user).await?;
    Ok(Outcome::ok(status_json(app, &user).await?))
}

/// delete_account requires confirm true, checks the password, and revokes every device.
pub async fn delete_account(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let user = auth_user(app, ltoken).await?;
    if user.is_locked() {
        return Err(ApiError::locked());
    }
    if !json_bool(body, "confirm", false) {
        return Err(ApiError::bad(1011));
    }
    if user.has_password() {
        check_password(&user, &json_str(body, "password")).await?;
    }
    let pushes = revoke_all(app, &user.id, "deleted").await?;
    app.db().delete_user_tree(&user.id).await?;
    let mut outcome = Outcome::empty();
    outcome.pushes = pushes;
    Ok(outcome)
}

/// device_list_route returns the account's machines and the configured cap.
pub async fn device_list_route(app: &App, ltoken: &str) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    Ok(Outcome::ok(json!({
        "devices": app::device_list(app, &user.id).await?,
        "max_devices": app.cfg().max_devices,
    })))
}

/// remove_device unbinds one machine and tells that socket to drop its session.
pub async fn remove_device(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    let device_id = json_str(body, "device_id");
    let Some(device) = app.db().device_by_id(&device_id).await? else {
        return Err(ApiError::bad(1013));
    };
    if device.user_id.as_deref() != Some(user.id.as_str()) {
        return Err(ApiError::bad(1013));
    }
    app.db().delete_device(&device_id).await?;
    app.clear_presence(&device_id).await?;
    let mut pushes = vec![Push { device_id: device_id.clone(), text: json!({"type":"account_revoked","reason":"device_removed"}).to_string() }];
    pushes.extend(sync_user(app, &user.id).await?);
    let mut outcome = Outcome::ok(json!({"devices": app::device_list(app, &user.id).await?, "max_devices": app.cfg().max_devices}));
    outcome.pushes = pushes;
    Ok(outcome)
}

/// rename_device sets or clears the custom label and pushes a fresh device list.
pub async fn rename_device(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    let device_id = json_str(body, "device_id");
    let custom = json_str(body, "custom_name");
    let Some(mut device) = app.db().device_by_id(&device_id).await? else {
        return Err(ApiError::bad(1013));
    };
    if device.user_id.as_deref() != Some(user.id.as_str()) {
        return Err(ApiError::bad(1013));
    }
    if !custom.is_empty() && !valid_username(&custom) && custom.chars().count() > 32 {
        return Err(ApiError::bad(1007));
    }
    device.custom_name = if custom.is_empty() { None } else { Some(custom) };
    app.db().save_device(&device).await?;
    let pushes = sync_user(app, &user.id).await?;
    let mut outcome = Outcome::ok(json!({"devices": app::device_list(app, &user.id).await?, "max_devices": app.cfg().max_devices}));
    outcome.pushes = pushes;
    Ok(outcome)
}

/// power_command wakes, shuts down, or restarts another device on the same account.
/// Wake of an online target does not emit a magic-packet relay. Shutdown and restart
/// require a live signaling socket and send power_command only to that socket.
/// Wake of an offline target pushes power_wol_relay to the account's other online devices.
pub async fn power_command(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let (user, token) = require_ltoken(app, ltoken).await?;
    if user.is_locked() {
        return Err(ApiError::locked());
    }
    if !user.profile_complete() {
        return Err(ApiError::bad(2012));
    }
    let action = json_str(body, "action").to_lowercase();
    if !matches!(action.as_str(), "wake" | "shutdown" | "restart") {
        return Err(ApiError::bad(1001));
    }
    let target_id = json_str(body, "device_id");
    if target_id == token.device_id {
        return Err(ApiError::bad(4008));
    }
    let Some(target) = app.db().device_by_id(&target_id).await? else {
        return Err(ApiError::bad(1013));
    };
    if target.user_id.as_deref() != Some(user.id.as_str()) {
        return Err(ApiError::bad(1013));
    }
    let presence = app.presence(&target_id).await?;
    let online = presence.as_ref().is_some_and(|p| p.online);
    let allow_power = presence.as_ref().map(|p| p.allow_remote_power).unwrap_or(target.allow_remote_power != 0);
    if !allow_power {
        return Err(ApiError::bad(4011));
    }
    let cd_key = key(&["power", &target_id]);
    if app.cache().get_raw(&cd_key).await?.is_some() {
        return Err(ApiError::bad(4013).with_retry((app.cfg().power_cooldown_ms / 1000).max(1) as u64));
    }
    let requester = app.db().device_by_id(&token.device_id).await?.unwrap_or(target.clone());
    let delay = 3i64;
    let command_id = format!("pwr_{}", crypto::random_id(12));
    let issued = util::now_ms();
    app.cache().set_raw(&cd_key, "1", (app.cfg().power_cooldown_ms / 1000).max(1) as u64).await?;
    if action == "wake" {
        let macs = presence.as_ref().map(|p| p.wol_macs.clone()).unwrap_or_else(|| target.macs());
        let broadcasts = presence.as_ref().map(|p| p.wol_broadcasts.clone()).unwrap_or_else(|| target.broadcasts());
        if online {
            return Ok(Outcome::ok(json!({
                "action": "wake",
                "target_device_id": target_id,
                "delivered": false,
                "already_online": true,
                "target_online": true,
                "delay_seconds": delay,
                "relayed_count": 0,
                "same_subnet_relayed_count": 0,
                "wol_macs": macs,
                "wol_broadcasts": broadcasts,
            })));
        }
        if macs.is_empty() || broadcasts.is_empty() {
            return Err(ApiError::bad(4012));
        }
        let text = json!({
            "type": "power_wol_relay",
            "commandId": command_id,
            "targetDeviceId": target_id,
            "targetDeviceName": target.display_name(),
            "requesterUserId": user.id,
            "requesterDeviceId": token.device_id,
            "macs": macs,
            "broadcasts": broadcasts,
            "ports": [9, 7],
            "issuedAt": issued,
        }).to_string();
        let mut pushes = Vec::new();
        let mut same = 0i64;
        for device_id in app.online_user_devices(&user.id).await {
            if device_id == target_id {
                continue;
            }
            if let Some(peer) = app.db().device_by_id(&device_id).await? {
                if broadcasts.iter().any(|b| same_subnet24(&peer.last_ip, b)) {
                    same += 1;
                }
            }
            pushes.push(Push { device_id, text: text.clone() });
        }
        let relayed = pushes.len() as i64;
        let mut outcome = Outcome::ok(json!({
            "action": "wake",
            "target_device_id": target_id,
            "delivered": relayed > 0,
            "already_online": false,
            "target_online": false,
            "delay_seconds": delay,
            "relayed_count": relayed,
            "same_subnet_relayed_count": same,
            "wol_macs": macs,
            "wol_broadcasts": broadcasts,
        }));
        outcome.pushes = pushes;
        return Ok(outcome);
    }
    if !online {
        return Err(ApiError::bad(4006));
    }
    let text = json!({
        "type": "power_command",
        "commandId": command_id,
        "action": action,
        "targetDeviceId": target_id,
        "requesterUserId": user.id,
        "requesterDeviceId": token.device_id,
        "requesterDeviceName": requester.display_name(),
        "delaySeconds": delay,
        "issuedAt": issued,
    }).to_string();
    let mut outcome = Outcome::ok(json!({
        "action": action,
        "target_device_id": target_id,
        "delivered": true,
        "already_online": true,
        "target_online": true,
        "delay_seconds": delay,
        "relayed_count": 0,
        "same_subnet_relayed_count": 0,
        "wol_macs": target.macs(),
        "wol_broadcasts": target.broadcasts(),
    }));
    outcome.pushes = vec![Push { device_id: target_id, text }];
    Ok(outcome)
}

/// login_history returns recent sign-in events with RFC3339 timestamps.
pub async fn login_history(app: &App, ltoken: &str) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    let rows = app.db().login_history(&user.id).await?;
    let records: Vec<Value> = rows.into_iter().map(|r| json!({
        "id": r.id,
        "device_id": r.device_id,
        "device_name": r.device_name,
        "os_version": r.os_version,
        "ip": mask_ip(&r.ip),
        "event_type": r.event_type,
        "created_at": rfc3339(r.created_at),
    })).collect();
    Ok(Outcome::ok(json!({"records": records})))
}

/// remote_history returns both sides of sessions this account took part in.
/// Timestamps are RFC3339 strings because the desktop model parses them with
/// DateTimeOffset, even though the protocol note also mentions Unix milliseconds.
pub async fn remote_history(app: &App, ltoken: &str) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    let rows = app.db().remote_history(&user.id).await?;
    let records: Vec<Value> = rows.into_iter().map(|r| json!({
        "id": r.id,
        "session_id": r.session_id,
        "role": r.role,
        "same_account": r.same_account != 0,
        "view_only": r.view_only != 0,
        "in_progress": r.in_progress != 0,
        "local_device_id": r.local_device_id,
        "local_device_name": r.local_device_name,
        "peer_device_id": r.peer_device_id,
        "peer_device_name": r.peer_device_name,
        "peer_user_name": r.peer_user_name,
        "started_at": rfc3339(r.started_at),
        "ended_at": r.ended_at.map(rfc3339),
        "duration_sec": r.duration_sec.unwrap_or(0),
    })).collect();
    Ok(Outcome::ok(json!({"records": records})))
}

/// quick_list returns saved shortcuts merged with the current device flags.
pub async fn quick_list(app: &App, ltoken: &str) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    Ok(Outcome::ok(json!({"apps": quick_dtos(app, &user.id).await?, "max_apps": app.cfg().max_quick_apps})))
}

/// quick_add stores one shortcut and tells online devices to refresh.
pub async fn quick_add(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    if app.db().count_apps(&user.id).await? >= app.cfg().max_quick_apps {
        return Err(ApiError::bad(4020));
    }
    let device_id = json_str(body, "device_id");
    let name = json_str(body, "name");
    let exe_path = json_str(body, "exe_path");
    if name.is_empty() || exe_path.is_empty() || device_id.is_empty() {
        return Err(ApiError::bad(1001));
    }
    let Some(device) = app.db().device_by_id(&device_id).await? else {
        return Err(ApiError::bad(1013));
    };
    if device.user_id.as_deref() != Some(user.id.as_str()) {
        return Err(ApiError::bad(1013));
    }
    let icon = json_str(body, "icon_data");
    if !icon.is_empty() {
        if let Err(code) = valid_avatar(&icon) {
            return Err(ApiError::bad(code));
        }
    }
    let row = QuickAppRow {
        id: format!("app_{}", crypto::random_id(12)),
        user_id: user.id.clone(),
        device_id,
        name,
        exe_path,
        icon_data: if icon.is_empty() { None } else { Some(icon) },
        created_at: util::now_ms(),
    };
    app.db().insert_app(&row).await?;
    let apps = quick_dtos(app, &user.id).await?;
    let app_json = apps.iter().find(|a| a["id"] == row.id).cloned().unwrap_or(json!({}));
    let mut outcome = Outcome::ok(json!({"app": app_json}));
    outcome.pushes = quick_sync(app, &user.id).await?;
    Ok(outcome)
}

/// quick_delete removes one shortcut and pushes the sync notice.
pub async fn quick_delete(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    let id = json_str(body, "id");
    if app.db().delete_app(&user.id, &id).await? == 0 {
        return Err(ApiError::bad(4019));
    }
    let mut outcome = Outcome::empty();
    outcome.pushes = quick_sync(app, &user.id).await?;
    Ok(outcome)
}

/// blacklist_list returns blocked accounts with masked-free usernames and RFC3339 times.
pub async fn blacklist_list(app: &App, ltoken: &str) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    let rows = app.db().blacklist_list(&user.id).await?;
    let mut items = Vec::new();
    for (blocked, at) in rows {
        let username = match app.db().user_by_id(&blocked).await? {
            Some(u) => u.username,
            None => String::new(),
        };
        items.push(json!({"blocked_user_id": blocked, "blocked_username": username, "created_at": rfc3339(at)}));
    }
    Ok(Outcome::ok(json!({"items": items})))
}

/// blacklist_remove deletes one blocked account.
pub async fn blacklist_remove(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    app.db().blacklist_remove(&user.id, &json_str(body, "blocked_user_id")).await?;
    Ok(Outcome::empty())
}

/// two_fa_start returns a base32 seed and otpauth URI after the password matches.
pub async fn two_fa_start(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let user = auth_user(app, ltoken).await?;
    if user.two_fa() {
        return Err(ApiError::bad(2017));
    }
    check_password(&user, &json_str(body, "password")).await?;
    let raw = crypto::random_bytes(20);
    let secret = crypto::base32_encode(&raw);
    let setup = crypto::random_token(24);
    app.cache().set_json(&key(&["setup2fa", &setup]), &json!({"user_id": user.id, "secret": secret}), 600).await?;
    let label = url_min(&user.email);
    let uri = format!("otpauth://totp/Osmium:{label}?secret={secret}&issuer=Osmium&digits=6&period=30");
    Ok(Outcome::ok(json!({"setup_token": setup, "secret": secret, "otpauth_uri": uri, "expires_in": 600})))
}

/// two_fa_confirm enables TOTP when the setup code matches the seed.
pub async fn two_fa_confirm(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let mut user = auth_user(app, ltoken).await?;
    if user.two_fa() {
        return Err(ApiError::bad(2017));
    }
    let setup = json_str(body, "setup_token");
    let code = json_str(body, "code");
    let Some(saved) = app.cache().get_json::<Value>(&key(&["setup2fa", &setup])).await? else {
        return Err(ApiError::bad(3020));
    };
    if saved.get("user_id").and_then(|v| v.as_str()) != Some(user.id.as_str()) {
        return Err(ApiError::bad(3020));
    }
    let secret = saved.get("secret").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if !crypto::totp_matches(&secret, &code, util::now_s() as u64) {
        return Err(ApiError::bad(3019));
    }
    user.totp_secret = Some(secret);
    user.two_fa_enabled = 1;
    app.db().save_user(&user).await?;
    app.cache().del(&key(&["setup2fa", &setup])).await?;
    Ok(Outcome::ok(json!({"two_fa_enabled": true})))
}

/// two_fa_remove disables TOTP after the password matches.
pub async fn two_fa_remove(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let mut user = auth_user(app, ltoken).await?;
    if !user.two_fa() {
        return Err(ApiError::bad(2018));
    }
    check_password(&user, &json_str(body, "password")).await?;
    user.totp_secret = None;
    user.two_fa_enabled = 0;
    app.db().save_user(&user).await?;
    Ok(Outcome::ok(json!({"two_fa_enabled": false})))
}

/// login_keys_list returns key metadata and the configured cap.
pub async fn login_keys_list(app: &App, ltoken: &str) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    let rows = app.db().login_keys(&user.id).await?;
    let keys: Vec<Value> = rows.into_iter().map(|k| json!({
        "id": k.id,
        "name": k.name,
        "key_prefix": k.key_prefix,
        "created_at": k.created_at,
        "last_used_at": k.last_used_at.unwrap_or(0),
    })).collect();
    Ok(Outcome::ok(json!({"keys": keys, "max_keys": app.cfg().max_login_keys})))
}

/// login_key_send starts the captcha required before a key is minted.
pub async fn login_key_send(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let user = auth_user(app, ltoken).await?;
    confirm_primary(&user, body)?;
    if app.db().count_login_keys(&user.id).await? >= app.cfg().max_login_keys {
        return Err(ApiError::bad(4022));
    }
    new_challenge(app, Action::SendOtp {
        purpose: "login-key".into(),
        otp_key: otp_key("login-key", &user.id),
        user_id: user.id,
        email: user.email.to_lowercase(),
        extra: json!({}),
    }).await
}

/// login_key_create returns the plaintext key once and stores only its hash.
pub async fn login_key_create(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let user = auth_user(app, ltoken).await?;
    if app.db().count_login_keys(&user.id).await? >= app.cfg().max_login_keys {
        return Err(ApiError::bad(4022));
    }
    let name = json_str(body, "name");
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::bad(1001));
    }
    take_otp(app, &otp_key("login-key", &user.id), &json_str(body, "code")).await?;
    let login_key = format!("osm_{}", crypto::random_token(24));
    let prefix: String = login_key.chars().take(8).collect();
    let now = util::now_ms();
    let row = LoginKeyRow {
        id: format!("key_{}", crypto::random_id(12)),
        user_id: user.id,
        name: name.clone(),
        key_prefix: prefix.clone(),
        key_hash: crypto::sha256_hex(&login_key),
        created_at: now,
        last_used_at: None,
    };
    app.db().insert_login_key(&row).await?;
    Ok(Outcome::ok(json!({
        "id": row.id,
        "name": name,
        "key_prefix": prefix,
        "login_key": login_key,
        "created_at": now,
    })))
}

/// login_key_delete removes one key by id.
pub async fn login_key_delete(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    if app.db().delete_login_key(&user.id, &json_str(body, "id")).await? == 0 {
        return Err(ApiError::bad(1013));
    }
    Ok(Outcome::empty())
}

/// qr_create returns a signed /qr/login URL the phone parser accepts.
pub async fn qr_create(app: &App, body: &Value, ip: &str) -> Result<Outcome, ApiError> {
    let device = parse_device(body)?;
    let now = util::now_s();
    let exp = now + 120;
    let qid = crypto::random_id(16);
    let nonce = crypto::random_id(16);
    let sig = crypto::hmac_b64(&app.cfg().hmac_key, &format!("v=1\n{qid}\n{now}\n{exp}\n{nonce}"));
    let qr_url = format!("{}/qr/login?v=1&qid={qid}&ts={now}&exp={exp}&nonce={nonce}&sig={sig}", app.cfg().public_base);
    let secret = crypto::random_token(24);
    let qr = QrLogin {
        id: qid.clone(),
        poll_secret: secret.clone(),
        state: "pending".into(),
        channel: String::new(),
        device,
        ip: ip.to_string(),
        scan_token: String::new(),
        scan_nonce: String::new(),
        bind_header: String::new(),
        user_id: String::new(),
        username: String::new(),
        avatar: None,
        scanned_ms: 0,
        exp_ms: exp * 1000,
        verified: false,
        session: None,
    };
    app.cache().set_json(&key(&["qr", &qid]), &qr, 150).await?;
    Ok(Outcome::ok(json!({
        "qr_id": qid,
        "poll_secret": secret,
        "qr_url": qr_url,
        "poll_url": format!("/api/auth/qr/{qid}"),
        "expires_in": 120,
        "expires_at": exp,
        "poll_interval_ms": 1500,
    })))
}

/// qr_poll returns the current QR state and, once confirmed, the PC session.
pub async fn qr_poll(app: &App, id: &str, secret: &str) -> Result<Outcome, ApiError> {
    let Some(mut qr) = app.cache().get_json::<QrLogin>(&key(&["qr", id])).await? else {
        return Err(ApiError::bad(3012));
    };
    if !eq(&qr.poll_secret, secret) {
        return Err(ApiError::bad(3003));
    }
    if qr.exp_ms < util::now_ms() && qr.state != "confirmed" {
        qr.state = "expired".into();
    }
    Ok(Outcome::ok(json!({
        "qr_id": qr.id,
        "state": qr.state,
        "channel": qr.channel,
        "expires_in": ((qr.exp_ms - util::now_ms()) / 1000).max(0),
        "username": qr.username,
        "avatar_data": qr.avatar,
        "session": qr.session,
    })))
}

/// qr_cancel marks the PC session cancelled when the poll secret matches.
pub async fn qr_cancel(app: &App, body: &Value, secret: &str) -> Result<Outcome, ApiError> {
    let id = {
        let qid = json_str(body, "qid");
        if qid.is_empty() { json_str(body, "qr_id") } else { qid }
    };
    let Some(mut qr) = app.cache().get_json::<QrLogin>(&key(&["qr", &id])).await? else {
        return Err(ApiError::bad(3012));
    };
    if !eq(&qr.poll_secret, secret) {
        return Err(ApiError::bad(3003));
    }
    qr.state = "cancelled".into();
    app.cache().set_json(&key(&["qr", &id]), &qr, 60).await?;
    Ok(Outcome::empty())
}

/// qr_mobile_register checks the signed URL and returns the headers for GET /qr/login.
pub async fn qr_mobile_register(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    let qr_url = json_str(body, "qr_url");
    let channel = json_str(body, "channel").to_lowercase();
    if channel != "in_app" && channel != "external" {
        return Err(ApiError::bad(1001));
    }
    let params = query_pairs(&qr_url);
    let qid = params.get("qid").cloned().unwrap_or_default();
    verify_qr_sig(app, &params)?;
    if channel == "external" {
        verify_ext_sig(app, &qid, body)?;
    }
    let Some(mut qr) = app.cache().get_json::<QrLogin>(&key(&["qr", &qid])).await? else {
        return Err(ApiError::bad(3012));
    };
    if qr.exp_ms < util::now_ms() || qr.state == "expired" {
        return Err(ApiError::bad(3011));
    }
    if qr.state == "cancelled" {
        return Err(ApiError::bad(3016));
    }
    let scan_token = crypto::random_token(24);
    let scan_nonce = crypto::random_id(16);
    let bind_header = crypto::random_id(16);
    qr.state = "scanned".into();
    qr.channel = channel.clone();
    qr.scan_token = scan_token.clone();
    qr.scan_nonce = scan_nonce.clone();
    qr.bind_header = bind_header.clone();
    qr.user_id = user.id.clone();
    qr.username = user.username.clone();
    qr.avatar = user.avatar_data.clone();
    qr.scanned_ms = util::now_ms();
    app.cache().set_json(&key(&["qr", &qid]), &qr, 180).await?;
    app.cache().set_raw(&key(&["qscan", &scan_token]), &qid, 180).await?;
    Ok(Outcome::ok(json!({
        "qr_id": qid,
        "channel": channel,
        "scan_token": scan_token,
        "scan_nonce": scan_nonce,
        "verify_url": format!("{}/qr/login", app.cfg().public_base),
        "required_headers": {"X-Osmium-Qr-Bind": bind_header},
        "expires_in": 120,
    })))
}

/// qr_verify_get is the phone GET /qr/login. The first call is a captcha challenge.
pub async fn qr_verify_get(app: &App, headers: &HashMap<String, String>) -> Result<Outcome, ApiError> {
    let token = headers.get("x-qr-scan-token").cloned().unwrap_or_default();
    let Some(qid) = app.cache().get_raw(&key(&["qscan", &token])).await? else {
        return Err(ApiError::bad(3012));
    };
    let nonce = headers.get("x-qr-scan-nonce").cloned().unwrap_or_default();
    let bind = headers.get("x-osmium-qr-bind").cloned().unwrap_or_default();
    let Some(qr) = app.cache().get_json::<QrLogin>(&key(&["qr", &qid])).await? else {
        return Err(ApiError::bad(3012));
    };
    if !eq(&qr.scan_token, &token) || !eq(&qr.scan_nonce, &nonce) || !eq(&qr.bind_header, &bind) {
        return Err(ApiError::bad(3014));
    }
    if qr.verified || qr.state == "awaiting_confirm" || qr.state == "confirmed" {
        return Ok(Outcome::ok(json!({"qr_id": qr.id, "state": qr.state})));
    }
    new_challenge(app, Action::QrVerify { qr_id: qr.id }).await
}

/// qr_mobile_confirm confirms or cancels. Confirm mints the PC session.
/// X-QR-Confirm-Token is the scan_token from register. A confirm that arrives
/// before qr_confirm_min_ms returns 3015 so the phone waits and retries.
pub async fn qr_mobile_confirm(app: &App, ltoken: &str, body: &Value, confirm_token: &str) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    let qid = {
        let id = json_str(body, "qid");
        if id.is_empty() { json_str(body, "qr_id") } else { id }
    };
    let action = json_str(body, "action").to_lowercase();
    let Some(mut qr) = app.cache().get_json::<QrLogin>(&key(&["qr", &qid])).await? else {
        return Err(ApiError::bad(3012));
    };
    if !eq(&qr.scan_token, confirm_token) || qr.user_id != user.id {
        return Err(ApiError::bad(3014));
    }
    if qr.state == "cancelled" {
        return Err(ApiError::bad(3016));
    }
    if action == "cancel" {
        qr.state = "cancelled".into();
        app.cache().set_json(&key(&["qr", &qid]), &qr, 60).await?;
        return Ok(Outcome::empty());
    }
    if action != "confirm" {
        return Err(ApiError::bad(1001));
    }
    if qr.state != "awaiting_confirm" && qr.state != "scanned" {
        return Err(ApiError::bad(3014));
    }
    if !qr.verified && qr.state != "awaiting_confirm" {
        return Err(ApiError::bad(3014));
    }
    let waited = util::now_ms() - qr.scanned_ms;
    if waited < app.cfg().qr_confirm_min_ms as i64 {
        return Err(ApiError::bad(3015).with_retry(1));
    }
    let outcome = open_login(app, &user, &qr.device, &qr.ip).await?;
    qr.state = "confirmed".into();
    qr.session = Some(outcome.data.clone());
    app.cache().set_json(&key(&["qr", &qid]), &qr, 120).await?;
    let mut done = Outcome::empty();
    done.pushes = outcome.pushes;
    Ok(done)
}

/// oauth_providers reports which channels this process can start.
pub async fn oauth_providers(app: &App) -> Result<Outcome, ApiError> {
    Ok(Outcome::ok(provider_json(app, &[])))
}

/// oauth_start begins a login poll. Unconfigured channels return 5007.
pub async fn oauth_start(app: &App, body: &Value, ip: &str) -> Result<Outcome, ApiError> {
    let provider = json_str(body, "provider").to_lowercase();
    ensure_provider(app, &provider)?;
    let device = parse_device(body)?;
    start_oauth(app, &provider, "login", "", Some(device), ip).await
}

/// oauth_poll returns pending until the consent page finishes the flow.
pub async fn oauth_poll(app: &App, id: &str, secret: &str) -> Result<Outcome, ApiError> {
    let Some(flow) = app.cache().get_json::<OAuthFlow>(&key(&["oauth", id])).await? else {
        return Err(ApiError::bad(3017));
    };
    if !eq(&flow.secret, secret) {
        return Err(ApiError::bad(3003));
    }
    if flow.exp_ms < util::now_ms() && flow.phase == "pending" {
        return Err(ApiError::bad(3017));
    }
    Ok(Outcome::ok(json!({
        "state": flow.phase,
        "intent": flow.intent,
        "provider": flow.provider,
        "bound": flow.bound,
        "expires_in": ((flow.exp_ms - util::now_ms()) / 1000).max(0),
        "two_fa_token": flow.two_fa_token,
        "session": flow.session,
    })))
}

/// oauth_cancel drops a pending flow.
pub async fn oauth_cancel(app: &App, body: &Value, secret: &str) -> Result<Outcome, ApiError> {
    let id = json_str(body, "state");
    let Some(flow) = app.cache().get_json::<OAuthFlow>(&key(&["oauth", &id])).await? else {
        return Ok(Outcome::empty());
    };
    if !eq(&flow.secret, secret) {
        return Err(ApiError::bad(3003));
    }
    app.cache().del(&key(&["oauth", &id])).await?;
    Ok(Outcome::empty())
}

/// oauth_bindings lists available and already bound channels.
pub async fn oauth_bindings(app: &App, ltoken: &str) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    let bound = app.db().oauth_providers(&user.id).await?;
    Ok(Outcome::ok(json!({
        "available": provider_json(app, &[]),
        "bound": provider_flags(&bound),
    })))
}

/// oauth_bind_start begins a bind poll for the logged-in account.
pub async fn oauth_bind_start(app: &App, ltoken: &str, body: &Value, ip: &str) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    let provider = json_str(body, "provider").to_lowercase();
    ensure_provider(app, &provider)?;
    if app.db().oauth_user_provider(&user.id, &provider).await?.is_some() {
        return Err(ApiError::bad(2016));
    }
    start_oauth(app, &provider, "bind", &user.id, None, ip).await
}

/// oauth_unbind removes one channel from the account.
pub async fn oauth_unbind(app: &App, ltoken: &str, body: &Value) -> Result<Outcome, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    let provider = json_str(body, "provider").to_lowercase();
    ensure_provider(app, &provider)?;
    if app.db().delete_oauth(&user.id, &provider).await? == 0 {
        return Err(ApiError::bad(1013));
    }
    Ok(Outcome::empty())
}

/// oauth_dev_complete finishes the local consent page by binding or signing in.
/// This route exists only while oauth_dev is on. The typed email is trusted,
/// which is acceptable for a local consent form and is not a real provider check.
pub async fn oauth_dev_complete(app: &App, body: &Value) -> Result<Outcome, ApiError> {
    if !app.cfg().oauth_dev {
        return Err(ApiError::bad(5007));
    }
    let state = json_str(body, "state");
    let email = norm_email(&json_str(body, "email"))?;
    let username = json_str(body, "username");
    let Some(mut flow) = app.cache().get_json::<OAuthFlow>(&key(&["oauth", &state])).await? else {
        return Err(ApiError::bad(3017));
    };
    let subject = format!("dev:{email}");
    if flow.intent == "bind" {
        if app.db().oauth_user_provider(&flow.user_id, &flow.provider).await?.is_some() {
            return Err(ApiError::bad(2016));
        }
        if let Some(owner) = app.db().oauth_subject(&flow.provider, &subject).await? {
            if owner != flow.user_id {
                return Err(ApiError::bad(2015));
            }
        }
        app.db().insert_oauth(&flow.provider, &subject, &flow.user_id).await?;
        flow.phase = "completed".into();
        flow.bound = true;
        app.cache().set_json(&key(&["oauth", &state]), &flow, 300).await?;
        return Ok(Outcome::ok(json!({"bound": true})));
    }
    let user = if let Some(owner) = app.db().oauth_subject(&flow.provider, &subject).await? {
        app.db().user_by_id(&owner).await?.ok_or_else(ApiError::bad_missing)?
    } else if let Some(existing) = app.db().user_by_email(&email).await? {
        app.db().insert_oauth(&flow.provider, &subject, &existing.id).await?;
        existing
    } else {
        let name = if valid_username(&username) { username } else { email.split('@').next().unwrap_or("user").to_string() };
        let user = User {
            id: format!("usr_{}", crypto::random_id(16)),
            email: email.clone(),
            email_norm: email.clone(),
            password_hash: None,
            username: if valid_username(&name) { name } else { "user".into() },
            avatar_data: None,
            recovery_email: None,
            locked: 0,
            locked_at: None,
            totp_secret: None,
            two_fa_enabled: 0,
            username_changed_at: None,
            avatar_changed_at: None,
            email_changed_at: None,
            password_reset_at: None,
            recovery_email_changed_at: None,
            created_at: util::now_ms(),
        };
        app.db().save_user(&user).await?;
        app.db().insert_oauth(&flow.provider, &subject, &user.id).await?;
        user
    };
    let device = flow.device.clone().ok_or_else(|| ApiError::bad(1001))?;
    if user.two_fa() {
        let ticket = crypto::random_token(24);
        app.cache().set_json(&key(&["2fa", &ticket]), &TwoFaPending { user_id: user.id.clone(), device, ip: flow.ip.clone() }, 300).await?;
        flow.phase = "two_fa_required".into();
        flow.two_fa_token = Some(ticket);
        app.cache().set_json(&key(&["oauth", &state]), &flow, 300).await?;
        return Ok(Outcome::two_fa(json!({"two_fa_token": flow.two_fa_token, "expires_in": 300})));
    }
    let outcome = open_login(app, &user, &device, &flow.ip).await?;
    flow.phase = "completed".into();
    flow.session = Some(outcome.data.clone());
    flow.bound = true;
    app.cache().set_json(&key(&["oauth", &state]), &flow, 300).await?;
    Ok(outcome)
}

/// update_manifest returns the configured desktop or Android update, or a null data body.
pub async fn update_manifest(app: &App, platform: &str) -> Result<Outcome, ApiError> {
    if platform != "windows" && platform != "android" {
        return Err(ApiError::bad(1001));
    }
    if app.cfg().update_version.is_empty() {
        return Ok(Outcome { status: axum::http::StatusCode::OK, code: 1013, data: Value::Null, retry_after: None, pushes: Vec::new() });
    }
    let mut downloads = serde_json::Map::new();
    if platform == "windows" {
        downloads.insert("installer".into(), json!(app.cfg().update_installer));
        downloads.insert("portable".into(), json!(app.cfg().update_portable));
    } else {
        downloads.insert("apk".into(), json!(app.cfg().update_apk));
    }
    Ok(Outcome::ok(json!({
        "version": app.cfg().update_version,
        "versionCode": app.cfg().update_version_code,
        "notes": app.cfg().update_notes,
        "downloads": downloads,
    })))
}

/// dev_quota forces the daily remote counter, used by the protocol test.
pub async fn dev_quota(app: &App, body: &Value) -> Result<Outcome, ApiError> {
    if !app.cfg().expose_otp {
        return Err(ApiError::bad(1013));
    }
    let user_id = json_str(body, "user_id");
    let count = body.get("count").and_then(|v| v.as_i64()).unwrap_or(0);
    let day = util::day_key(util::now_ms());
    app.cache().set_raw(&key(&["rcount", &user_id, &day]), &count.to_string(), 172_800).await?;
    app.cache().del(&key(&["rok", &user_id, &day])).await?;
    Ok(Outcome::empty())
}

/// dev_purge deletes accounts whose email starts with the given prefix.
pub async fn dev_purge(app: &App, body: &Value) -> Result<Outcome, ApiError> {
    if !app.cfg().expose_otp {
        return Err(ApiError::bad(1013));
    }
    let prefix = json_str(body, "email_prefix");
    if prefix.len() < 4 {
        return Err(ApiError::bad(1001));
    }
    let n = app.db().purge_email_prefix(&prefix).await?;
    Ok(Outcome::ok(json!({"deleted": n})))
}

/// captcha_html is the form the WebView posts to the /submit path.
pub fn captcha_html(id: &str, secret: &str) -> String {
    format!(
        "<!doctype html><meta charset=utf-8><title>Osmium</title>\
         <form method=post action=\"/api/auth/captcha/{id}/submit\">\
         <input type=hidden name=secret value=\"{secret}\">\
         <p>Osmium captcha</p><button type=submit>Continue</button></form>"
    )
}

/// oauth_html is the local consent form used when oauth_dev is enabled.
pub fn oauth_html(state: &str, provider: &str) -> String {
    format!(
        "<!doctype html><meta charset=utf-8><title>Osmium</title>\
         <form method=post action=\"/api/auth/oauth/dev/complete\">\
         <input type=hidden name=state value=\"{state}\">\
         <p>{provider}</p><input name=email><input name=username><button type=submit>Continue</button></form>"
    )
}

/// result_html is the page the WebView is redirected to after a captcha submit.
pub fn result_html() -> String {
    "<!doctype html><meta charset=utf-8><title>Osmium</title><p>ok</p>".into()
}

/// prepare_remote_captcha creates the connect-time challenge and returns its public object.
pub async fn prepare_remote_captcha(app: &App, user_id: &str) -> Result<Value, ApiError> {
    let challenge = build_challenge(Action::RemoteQuota { user_id: user_id.to_string() });
    save_challenge(app, &challenge).await?;
    Ok(public_challenge(&challenge))
}

/// remote_count_ok reports whether this connect may proceed without a fresh captcha.
/// The counter increments only after the connect is accepted. A passed captcha
/// sets a day-scoped flag on the account, not on the old session id.
pub async fn remote_count_ok(app: &App, user_id: &str) -> Result<bool, ApiError> {
    let day = util::day_key(util::now_ms());
    if app.cache().get_raw(&key(&["rok", user_id, &day])).await?.is_some() {
        return Ok(true);
    }
    let raw = app.cache().get_raw(&key(&["rcount", user_id, &day])).await?;
    let count: i64 = raw.and_then(|s| s.parse().ok()).unwrap_or(0);
    Ok(count < app.cfg().daily_remote_limit as i64)
}

/// bump_remote_count records one accepted connect against the daily cap.
pub async fn bump_remote_count(app: &App, user_id: &str) -> Result<(), ApiError> {
    let day = util::day_key(util::now_ms());
    let key = key(&["rcount", user_id, &day]);
    let current = app.cache().get_raw(&key).await?.and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
    app.cache().set_raw(&key, &(current + 1).to_string(), 172_800).await
}

#[derive(serde::Serialize, serde::Deserialize)]
struct TwoFaPending {
    user_id: String,
    device: DeviceIn,
    ip: String,
}

impl ApiError {
    /// bad_missing is a stand-in used when an oauth row disappeared mid-request.
    fn bad_missing() -> Self {
        ApiError::bad(2004)
    }
}

/// finish_login checks the password after captcha and either opens a session or asks for TOTP.
async fn finish_login(app: &App, email: &str, password: &str, device: &DeviceIn, ip: &str) -> Result<Outcome, ApiError> {
    let Some(user) = app.db().user_by_email(email).await? else {
        return Err(ApiError::bad(2002));
    };
    let hash = user.password_hash.clone().unwrap_or_default();
    if hash.is_empty() || !verify_pw(password, &hash).await {
        return Err(ApiError::bad(2002));
    }
    if user.two_fa() {
        let ticket = crypto::random_token(24);
        app.cache()
            .set_json(&key(&["2fa", &ticket]), &TwoFaPending { user_id: user.id, device: device.clone(), ip: ip.to_string() }, 300)
            .await?;
        return Ok(Outcome::two_fa(json!({"two_fa_token": ticket, "expires_in": 300})));
    }
    open_login(app, &user, device, ip).await
}

/// new_challenge stores a challenge and returns the HTTP 202 object.
async fn new_challenge(app: &App, action: Action) -> Result<Outcome, ApiError> {
    let challenge = build_challenge(action);
    save_challenge(app, &challenge).await?;
    Ok(Outcome::challenge(public_challenge(&challenge)))
}

/// build_challenge allocates ids and a three-minute expiry.
fn build_challenge(action: Action) -> Challenge {
    Challenge {
        id: crypto::random_id(18),
        secret: crypto::random_token(24),
        exp_ms: util::now_ms() + CHALLENGE_TTL as i64 * 1000,
        passed: false,
        action,
        side_done: false,
        cached: None,
    }
}

/// public_challenge is the object the client opens and polls.
fn public_challenge(challenge: &Challenge) -> Value {
    json!({
        "challenge_id": challenge.id,
        "challenge_secret": challenge.secret,
        "captcha_url": format!("/api/auth/captcha/{}", challenge.id),
        "poll_url": format!("/api/auth/challenge/{}", challenge.id),
        "expires_in": CHALLENGE_TTL,
    })
}

/// save_challenge writes the Redis record.
async fn save_challenge(app: &App, challenge: &Challenge) -> Result<(), ApiError> {
    app.cache().set_json(&key(&["challenge", &challenge.id]), challenge, CHALLENGE_TTL).await
}

/// load_challenge checks the secret and distinguishes a missing challenge from a bad secret.
async fn load_challenge(app: &App, id: &str, secret: &str) -> Result<Challenge, ApiError> {
    let Some(challenge) = app.cache().get_json::<Challenge>(&key(&["challenge", id])).await? else {
        return Err(ApiError::bad(3002));
    };
    if !eq(&challenge.secret, secret) {
        return Err(ApiError::bad(3003));
    }
    Ok(challenge)
}

/// from_cache rebuilds an Outcome from the stored poll body.
fn from_cache(cached: &CachedBody) -> Outcome {
    Outcome {
        status: axum::http::StatusCode::from_u16(cached.status).unwrap_or(axum::http::StatusCode::OK),
        code: cached.code,
        data: cached.data.clone(),
        retry_after: None,
        pushes: Vec::new(),
    }
}

/// code_cache is the poll body for an OTP challenge, with the code only in dev mode.
fn code_cache(code: &str, expose: bool) -> CachedBody {
    let mut data = json!({"expires_in": OTP_TTL});
    if expose {
        data["dev_code"] = json!(code);
    }
    CachedBody { status: 200, code: 0, data }
}

/// mint_otp stores a six-digit code and returns it for the dev poll body.
async fn mint_otp(app: &App, otp_key: &str, user_id: &str, email: &str, extra: Value) -> Result<String, ApiError> {
    let code = crypto::random_digits(6);
    let otp = Otp { code: code.clone(), attempts: 0, user_id: user_id.to_string(), email: email.to_string(), extra };
    app.cache().set_json(otp_key, &otp, OTP_TTL).await?;
    if app.cfg().expose_otp {
        tracing::info!(target: "osmium_otp", email, code, "dev otp");
    }
    Ok(code)
}

/// take_otp burns a matching code and counts mismatches toward 3009.
async fn take_otp(app: &App, otp_key: &str, code: &str) -> Result<Otp, ApiError> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::bad(1006));
    }
    let Some(mut otp) = app.cache().get_json::<Otp>(otp_key).await? else {
        return Err(ApiError::bad(3007));
    };
    if otp.attempts >= 5 {
        app.cache().del(otp_key).await?;
        return Err(ApiError::bad(3009));
    }
    if !eq(&otp.code, code) {
        otp.attempts += 1;
        if otp.attempts >= 5 {
            app.cache().del(otp_key).await?;
            return Err(ApiError::bad(3009));
        }
        app.cache().set_json(otp_key, &otp, OTP_TTL).await?;
        return Err(ApiError::bad(3008));
    }
    app.cache().del(otp_key).await?;
    Ok(otp)
}

/// otp_key keeps email codes out of MySQL and scopes them by purpose.
fn otp_key(purpose: &str, subject: &str) -> String {
    key(&["otp", purpose, subject])
}

/// norm_email lowercases a syntactically acceptable address.
fn norm_email(email: &str) -> Result<String, ApiError> {
    let email = email.trim().to_lowercase();
    if !valid_email(&email) {
        return Err(ApiError::bad(1004));
    }
    Ok(email)
}

/// hash_pw runs Argon2 off the async worker.
async fn hash_pw(password: &str) -> Result<String, ApiError> {
    let password = password.to_string();
    tokio::task::spawn_blocking(move || crypto::hash_password(&password))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(|_| ApiError::internal())
}

/// verify_pw runs Argon2 verification off the async worker.
async fn verify_pw(password: &str, hash: &str) -> bool {
    let password = password.to_string();
    let hash = hash.to_string();
    tokio::task::spawn_blocking(move || crypto::verify_password(&password, &hash))
        .await
        .unwrap_or(false)
}

/// check_password is the async password compare used by mutating routes.
async fn check_password(user: &User, password: &str) -> Result<(), ApiError> {
    let Some(hash) = user.password_hash.clone() else {
        return Err(ApiError::bad(1005));
    };
    if !verify_pw(password, &hash).await {
        return Err(ApiError::bad(2002));
    }
    Ok(())
}

/// auth_user loads the ltoken account. Locked accounts may still call these routes;
/// power and delete check the lock themselves and answer 423.
async fn auth_user(app: &App, ltoken: &str) -> Result<User, ApiError> {
    let (user, _) = require_ltoken(app, ltoken).await?;
    Ok(user)
}

/// assert_cooldown returns the specific cooldown code and a Retry-After value.
fn assert_cooldown(changed_at: Option<i64>, window_sec: i64, code: i32) -> Result<(), ApiError> {
    let Some(changed_at) = changed_at else {
        return Ok(());
    };
    let left = changed_at + window_sec * 1000 - util::now_ms();
    if left > 0 {
        return Err(ApiError::bad(code).with_retry(((left + 999) / 1000) as u64));
    }
    Ok(())
}

/// optional_string returns Some when the field is a JSON string, including empty.
fn optional_string(body: &Value, name: &str) -> Option<String> {
    match body.get(name) {
        Some(Value::String(s)) => Some(s.clone()),
        _ => None,
    }
}

/// confirm_primary requires confirm_email to match the account address.
fn confirm_primary(user: &User, body: &Value) -> Result<(), ApiError> {
    if !user.has_email() {
        return Err(ApiError::bad(2013));
    }
    let confirm = norm_email(&json_str(body, "confirm_email"))?;
    if confirm != user.email.to_lowercase() {
        return Err(ApiError::bad(2008));
    }
    Ok(())
}

/// recovery_user loads the account stored under a recovery token.
async fn recovery_user(app: &App, token: &str) -> Result<User, ApiError> {
    if token.is_empty() {
        return Err(ApiError::bad(3021));
    }
    let Some(user_id) = app.cache().get_json::<String>(&key(&["recovery", token])).await? else {
        return Err(ApiError::bad(3021));
    };
    app.db().user_by_id(&user_id).await?.ok_or_else(|| ApiError::bad(2004))
}

/// recovery_channel resolves primary or recovery to a concrete address.
async fn recovery_channel(app: &App, body: &Value) -> Result<(User, String, String), ApiError> {
    let user = recovery_user(app, &json_str(body, "recovery_token")).await?;
    let channel = json_str(body, "channel").to_lowercase();
    let email = channel_email(&user, &channel)?;
    let confirm = norm_email(&json_str(body, "confirm_email"))?;
    if confirm != email {
        return Err(ApiError::bad(2008));
    }
    Ok((user, channel, email))
}

/// channel_email maps primary and recovery onto the stored address.
fn channel_email(user: &User, channel: &str) -> Result<String, ApiError> {
    match channel {
        "primary" => {
            if !user.has_email() {
                return Err(ApiError::bad(2013));
            }
            Ok(user.email.to_lowercase())
        }
        "recovery" => user.recovery_email.clone().filter(|e| !e.is_empty()).map(|e| e.to_lowercase()).ok_or_else(|| ApiError::bad(2020)),
        _ => Err(ApiError::bad(1001)),
    }
}

/// mask_email keeps the first character and the domain, never the full mailbox.
fn mask_email(email: &str) -> String {
    let Some((name, domain)) = email.split_once('@') else {
        return "***".into();
    };
    let head = name.chars().next().unwrap_or('*');
    format!("{head}***@{domain}")
}

/// revoke_all builds account_revoked pushes for every online device of the user.
async fn revoke_all(app: &App, user_id: &str, reason: &str) -> Result<Vec<Push>, ApiError> {
    app.db().delete_user_tokens(user_id).await?;
    let text = json!({"type":"account_revoked","reason": reason}).to_string();
    Ok(app.online_user_devices(user_id).await.into_iter().map(|device_id| Push { device_id, text: text.clone() }).collect())
}

/// quick_dtos joins shortcuts with device online flags.
async fn quick_dtos(app: &App, user_id: &str) -> Result<Vec<Value>, ApiError> {
    let rows = app.db().apps(user_id).await?;
    let mut out = Vec::new();
    for row in rows {
        let device = app.db().device_by_id(&row.device_id).await?;
        let presence = app.presence(&row.device_id).await?;
        let cached = device.is_some();
        let online = presence.as_ref().is_some_and(|p| p.online);
        let allow_remote = presence.as_ref().map(|p| p.allow_remote).unwrap_or_else(|| device.as_ref().is_some_and(|d| d.allow_remote != 0));
        let allow_quick = presence.as_ref().map(|p| p.allow_quick_launch).unwrap_or_else(|| device.as_ref().is_some_and(|d| d.allow_quick_launch != 0));
        let device_name = device.as_ref().map(|d| d.display_name()).unwrap_or_default();
        out.push(json!({
            "id": row.id,
            "device_id": row.device_id,
            "device_name": device_name,
            "device_cached": cached,
            "device_online": online,
            "allow_remote": allow_remote,
            "allow_quick_launch": allow_quick,
            "name": row.name,
            "exe_path": row.exe_path,
            "icon_data": row.icon_data,
            "created_at": rfc3339(row.created_at),
        }));
    }
    Ok(out)
}

/// quick_sync tells every online device to refetch the shortcut list.
async fn quick_sync(app: &App, user_id: &str) -> Result<Vec<Push>, ApiError> {
    let text = json!({"type":"quick_launch_apps_sync"}).to_string();
    Ok(app.online_user_devices(user_id).await.into_iter().map(|device_id| Push { device_id, text: text.clone() }).collect())
}

/// ensure_provider accepts google, qq, and wechat, and 5007 when OAuth is off.
fn ensure_provider(app: &App, provider: &str) -> Result<(), ApiError> {
    if !matches!(provider, "google" | "qq" | "wechat") {
        return Err(ApiError::bad(1014));
    }
    if !app.cfg().oauth_dev {
        return Err(ApiError::bad(5007));
    }
    Ok(())
}

/// provider_json is the flags object plus the provider name list.
fn provider_json(app: &App, bound: &[String]) -> Value {
    let _ = bound;
    let on = app.cfg().oauth_dev;
    json!({"google": on, "qq": on, "wechat": on, "providers": if on { vec!["google", "qq", "wechat"] } else { vec![] }})
}

/// provider_flags marks the channels present in the bound list.
fn provider_flags(bound: &[String]) -> Value {
    json!({
        "google": bound.iter().any(|p| p == "google"),
        "qq": bound.iter().any(|p| p == "qq"),
        "wechat": bound.iter().any(|p| p == "wechat"),
        "providers": bound,
    })
}

/// start_oauth stores a pending flow and returns the poll coordinates.
async fn start_oauth(app: &App, provider: &str, intent: &str, user_id: &str, device: Option<DeviceIn>, ip: &str) -> Result<Outcome, ApiError> {
    let id = crypto::random_id(18);
    let secret = crypto::random_token(24);
    let flow = OAuthFlow {
        id: id.clone(),
        secret: secret.clone(),
        provider: provider.to_string(),
        intent: intent.to_string(),
        user_id: user_id.to_string(),
        device,
        ip: ip.to_string(),
        phase: "pending".into(),
        bound: false,
        two_fa_token: None,
        session: None,
        exp_ms: util::now_ms() + 300_000,
    };
    app.cache().set_json(&key(&["oauth", &id]), &flow, 300).await?;
    Ok(Outcome::ok(json!({
        "provider": provider,
        "state": id,
        "poll_secret": secret,
        "authorize_url": format!("{}/api/auth/oauth/page/{id}", app.cfg().public_base),
        "poll_url": format!("/api/auth/oauth/poll/{id}"),
        "expires_in": 300,
        "poll_interval_ms": 1200,
    })))
}

/// verify_qr_sig recomputes the HMAC over the canonical QR parameter lines.
fn verify_qr_sig(app: &App, params: &HashMap<String, String>) -> Result<(), ApiError> {
    let v = params.get("v").map(String::as_str).unwrap_or("");
    let qid = params.get("qid").map(String::as_str).unwrap_or("");
    let ts = params.get("ts").map(String::as_str).unwrap_or("");
    let exp = params.get("exp").map(String::as_str).unwrap_or("");
    let nonce = params.get("nonce").map(String::as_str).unwrap_or("");
    let sig = params.get("sig").map(String::as_str).unwrap_or("");
    if v != "1" || qid.len() < 8 || nonce.len() < 8 || sig.is_empty() {
        return Err(ApiError::bad(3013));
    }
    let expected = crypto::hmac_b64(&app.cfg().hmac_key, &format!("v=1\n{qid}\n{ts}\n{exp}\n{nonce}"));
    if !eq(&expected, sig) {
        return Err(ApiError::bad(3013));
    }
    let exp_n: i64 = exp.parse().unwrap_or(0);
    if exp_n <= util::now_s() {
        return Err(ApiError::bad(3011));
    }
    Ok(())
}

/// verify_ext_sig checks the external-camera signature and a fresh ext_ts.
fn verify_ext_sig(app: &App, qid: &str, body: &Value) -> Result<(), ApiError> {
    let ext_ts = json_str(body, "ext_ts");
    let ext_nonce = json_str(body, "ext_nonce");
    let ext_sig = json_str(body, "ext_sig");
    let ts: i64 = ext_ts.parse().unwrap_or(0);
    if ext_nonce.len() < 8 || (util::now_s() - ts).abs() > 300 {
        return Err(ApiError::bad(3013));
    }
    let expected = crypto::hmac_b64(&app.cfg().hmac_key, &format!("{qid}|{ext_ts}|{ext_nonce}"));
    if !eq(&expected, &ext_sig) {
        return Err(ApiError::bad(3013));
    }
    Ok(())
}

/// query_pairs reads a URL query without requiring a full URL parser.
fn query_pairs(url: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some((_, query)) = url.split_once('?') else {
        return map;
    };
    let query = query.split('#').next().unwrap_or(query);
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        map.insert(k.to_string(), pct_decode(v));
    }
    map
}

/// pct_decode decodes %HH sequences and leaves other characters unchanged.
fn pct_decode(input: &str) -> String {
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
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// url_min percent-encodes an email for an otpauth label.
fn url_min(input: &str) -> String {
    let mut out = String::new();
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || b == b'@' || b == b'.' || b == b'-' || b == b'_' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

