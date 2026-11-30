//! model.rs is the shared shape of accounts, live presence, and remote sessions.
//! HTTP handlers and the signaling loop both clone these records, then write
//! the durable half to MySQL and the expiring half to Redis. Session phase is
//! the only ordering rule for a remote-control attempt.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// DeviceIn is the device block repeated on login, register, and QR create.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceIn {
    /// device_id is the 6-12 digit id the client currently believes it owns.
    pub device_id: String,
    /// device_name is the machine name shown until a custom name replaces it.
    pub device_name: String,
    /// os_version is stored for the device list and login history.
    pub os_version: String,
    /// device_secret is the base64url secret checked against the device row.
    pub device_secret: String,
}

/// User is one Osmium account row. Empty email means an OAuth account
/// that has not finished profile setup, while email_norm stays unique.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct User {
    /// id is the stable usr_ identifier returned to clients.
    pub id: String,
    /// email is the display address, empty when the account has none yet.
    pub email: String,
    /// email_norm is the uniqueness key, lowercase or an oauth placeholder.
    pub email_norm: String,
    /// password_hash is the Argon2 PHC string, absent for OAuth-only accounts.
    pub password_hash: Option<String>,
    /// username is the display name shown to the peer during connect.
    pub username: String,
    /// avatar_data is a data URL or base64 image, null when unset.
    pub avatar_data: Option<String>,
    /// recovery_email is the auxiliary address, null when unset.
    pub recovery_email: Option<String>,
    /// locked is 1 when the account may sign in but must not start remote control.
    pub locked: i8,
    /// locked_at is the timestamp string returned to the client, null when unlocked.
    pub locked_at: Option<String>,
    /// totp_secret is the base32 seed, present only while two-factor is enabled.
    pub totp_secret: Option<String>,
    /// two_fa_enabled is 1 after setup confirm and 0 after removal.
    pub two_fa_enabled: i8,
    /// username_changed_at is the Unix millisecond of the last username write.
    pub username_changed_at: Option<i64>,
    /// avatar_changed_at is the Unix millisecond of the last avatar write.
    pub avatar_changed_at: Option<i64>,
    /// email_changed_at is the Unix millisecond of the last primary-email write.
    pub email_changed_at: Option<i64>,
    /// password_reset_at is the Unix millisecond of the last recovery password change.
    pub password_reset_at: Option<i64>,
    /// recovery_email_changed_at is the Unix millisecond of the last auxiliary-email write.
    pub recovery_email_changed_at: Option<i64>,
    /// created_at is the Unix millisecond the row was inserted.
    pub created_at: i64,
}

impl User {
    /// has_email reports whether a real mailbox is stored, which remote power requires.
    pub fn has_email(&self) -> bool {
        !self.email.is_empty()
    }

    /// has_password reports whether an Argon2 hash is stored.
    pub fn has_password(&self) -> bool {
        self.password_hash.as_ref().is_some_and(|h| !h.is_empty())
    }

    /// profile_complete is the desktop definition used before remote power.
    pub fn profile_complete(&self) -> bool {
        self.has_email() && self.has_password()
    }

    /// is_locked reports the flag the client mirrors into account_status.
    pub fn is_locked(&self) -> bool {
        self.locked != 0
    }

    /// two_fa reports whether login must continue with a TOTP code.
    pub fn two_fa(&self) -> bool {
        self.two_fa_enabled != 0
    }
}

/// Device is the durable machine row. Online flags live in Redis presence,
/// because a crashed process must not keep advertising a live socket.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Device {
    /// id is the numeric device id the signaling register echoes back.
    pub id: String,
    /// secret is the current base64url device secret, replaced on reassignment.
    pub secret: String,
    /// user_id is the owning account, null before the first successful login.
    pub user_id: Option<String>,
    /// raw_name is the machine name from the client, not the custom label.
    pub raw_name: String,
    /// custom_name overrides raw_name in the device list when it is non-empty.
    pub custom_name: Option<String>,
    /// os_version is the last reported operating system string.
    pub os_version: String,
    /// last_ip is the full peer address; HTTP masks it before sending.
    pub last_ip: String,
    /// allow_remote is the last signaling value, used when the device is offline.
    pub allow_remote: i8,
    /// allow_quick_launch is the last signaling value for quick-launch forwarding.
    pub allow_quick_launch: i8,
    /// allow_remote_power is the last power-profile value.
    pub allow_remote_power: i8,
    /// wol_macs_json is a JSON array of MAC strings.
    pub wol_macs_json: String,
    /// wol_broadcasts_json is a JSON array of broadcast addresses.
    pub wol_broadcasts_json: String,
    /// wol_ready is 1 when the client says a magic packet can be sent.
    pub wol_ready: i8,
    /// client_version is the last register.clientVersion text.
    pub client_version: String,
    /// last_active_at is the Unix millisecond of the last signaling touch.
    pub last_active_at: i64,
}

impl Device {
    /// display_name prefers the custom label and otherwise the machine name.
    pub fn display_name(&self) -> String {
        self.custom_name
            .as_ref()
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| self.raw_name.clone())
    }

    /// macs parses the stored JSON array and yields an empty list on corruption.
    pub fn macs(&self) -> Vec<String> {
        serde_json::from_str(&self.wol_macs_json).unwrap_or_default()
    }

    /// broadcasts parses the stored JSON array of WoL destinations.
    pub fn broadcasts(&self) -> Vec<String> {
        serde_json::from_str(&self.wol_broadcasts_json).unwrap_or_default()
    }
}

/// Presence is the Redis record that makes a device look online to its account.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Presence {
    /// online is true while the signaling socket is attached and the TTL is fresh.
    pub online: bool,
    /// allow_remote mirrors the latest register or update_status flag.
    pub allow_remote: bool,
    /// allow_quick_launch mirrors the latest quick-launch permission.
    pub allow_quick_launch: bool,
    /// allow_remote_power mirrors the power profile flag.
    pub allow_remote_power: bool,
    /// wol_macs is the MAC list from the power profile.
    pub wol_macs: Vec<String>,
    /// wol_broadcasts is the broadcast list from the power profile.
    pub wol_broadcasts: Vec<String>,
    /// wol_ready mirrors the client's own readiness bit.
    pub wol_ready: bool,
    /// client_version is the text compared during version_check_result.
    pub client_version: String,
    /// observed_ip is the full TCP peer address of the signaling socket.
    pub observed_ip: String,
    /// user_id is the account bound by ltoken, empty when the socket is anonymous.
    pub user_id: String,
    /// controlled is true after session_confirm until session_end.
    pub controlled: bool,
    /// active_session_id is the in-progress remote session, null otherwise.
    pub active_session_id: Option<String>,
    /// controller_user_id is the controlling account during an active session.
    pub controller_user_id: Option<String>,
    /// controller_user_name is that account's username.
    pub controller_user_name: Option<String>,
    /// controller_device_id is the controlling device id.
    pub controller_device_id: Option<String>,
    /// controller_device_name is the controlling device's display name.
    pub controller_device_name: Option<String>,
    /// host_display_name is the controlled device's display name.
    pub host_display_name: Option<String>,
    /// session_started_at is the Unix millisecond session_confirm recorded.
    pub session_started_at: i64,
}

/// Phase is the remote-control state machine. A message that does not match
/// the current phase is rejected and does not move the session.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Incoming means the host has been told and has not challenged yet.
    Incoming,
    /// Challenged means the controller has the host nonce.
    Challenged,
    /// Authed means the host accepted connect_auth.
    Authed,
    /// Versioned means both peers received version_check_result.
    Versioned,
    /// Bridged means both peers have relay tickets and peer candidates.
    Bridged,
    /// Established means session_confirm was accepted and history is open.
    Established,
    /// Ended means history is closed and further session messages are ignored.
    Ended,
}

/// Session is one remote-control attempt shared by signaling and the relay.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Session {
    /// id is the client-generated 32-hex session id.
    pub id: String,
    /// controller_device is the device that sent connect_request.
    pub controller_device: String,
    /// host_device is the target device id.
    pub host_device: String,
    /// controller_user is the account that must stay logged in for the attempt.
    pub controller_user: String,
    /// controller_name is the username copied into incoming_connect.
    pub controller_name: String,
    /// controller_device_name is the display name sent to the host.
    pub controller_device_name: String,
    /// host_user is the account that owns the target, if the host is logged in.
    pub host_user: Option<String>,
    /// host_name is the target display name.
    pub host_name: String,
    /// view_only is copied from the request into history.
    pub view_only: bool,
    /// same_account is true only when both devices belong to controller_user.
    pub same_account: bool,
    /// same_secret is the one-time access-code stand-in, null for normal connects.
    pub same_secret: Option<String>,
    /// client_public_key is forwarded untouched to the host.
    pub client_public_key: String,
    /// enable_encryption is forwarded untouched.
    pub enable_encryption: bool,
    /// phase is the current state-machine step.
    pub phase: Phase,
    /// client_version is the controller register version, then the report.
    pub client_version: String,
    /// host_version is the host register version, then connect_auth_verified.
    pub host_version: String,
    /// controller_cands is the latest controller candidate array.
    pub controller_cands: Value,
    /// host_cands is the latest host candidate array.
    pub host_cands: Value,
    /// controller_audio is the latest controller audio candidate array.
    pub controller_audio: Value,
    /// host_audio is the latest host audio candidate array.
    pub host_audio: Value,
    /// controller_caps is the latest controller transportCaps list.
    pub controller_caps: Vec<String>,
    /// host_caps is the latest host transportCaps list.
    pub host_caps: Vec<String>,
    /// controller_sent is true after the controller's first bridge_candidates.
    pub controller_sent: bool,
    /// host_sent is true after the host's first bridge_candidates.
    pub host_sent: bool,
    /// video_client and video_host are the one-time video relay tickets.
    pub video_client: String,
    /// video_host is the host role ticket for /relay.
    pub video_host: String,
    /// audio_client is the controller ticket for /relay-audio.
    pub audio_client: String,
    /// audio_host is the host ticket for /relay-audio.
    pub audio_host: String,
    /// tickets_ready is true after the first pair of tickets is minted.
    pub tickets_ready: bool,
    /// webrtc is copied into version_check_result and incoming_connect.
    pub webrtc: bool,
    /// created_ms starts the bridge timeout.
    pub created_ms: i64,
    /// started_ms is the session_confirm timestamp, null before that.
    pub started_ms: Option<i64>,
    /// history_controller is the history row id for the controller, if written.
    pub history_controller: Option<String>,
    /// history_host is the history row id for the host account, if written.
    pub history_host: Option<String>,
}

/// Ticket binds one relay token to a session, role, and media channel.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ticket {
    /// session_id must match the relay query string.
    pub session_id: String,
    /// role is client for the controller and host for the controlled device.
    pub role: String,
    /// channel is video or audio, and the two never forward to each other.
    pub channel: String,
    /// used becomes true when the first socket presents the token.
    pub used: bool,
}

/// Otp is a short-lived email code stored only in Redis.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Otp {
    /// code is the six-digit value the confirm endpoint compares.
    pub code: String,
    /// attempts counts mismatches so the fifth failure burns the code.
    pub attempts: u32,
    /// user_id is set when the code belongs to an existing account.
    pub user_id: String,
    /// email is the address the code was notionally sent to.
    pub email: String,
    /// extra carries the pending new address or channel for confirm.
    pub extra: Value,
}

/// Action is what a captcha challenge will do after the page is submitted.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Action {
    /// RegisterOtp mints a code for an address that is not yet an account.
    RegisterOtp { email: String },
    /// Login checks the password after the captcha and may return code 102.
    Login {
        email: String,
        password: String,
        device: DeviceIn,
        ip: String,
    },
    /// SendOtp mints a code described by purpose and stores it under otp_key.
    SendOtp {
        purpose: String,
        otp_key: String,
        user_id: String,
        email: String,
        extra: Value,
    },
    /// RemoteQuota marks the account allowed to exceed the daily connect cap.
    RemoteQuota { user_id: String },
    /// QrVerify marks a scanned QR session ready for the phone confirm call.
    QrVerify { qr_id: String },
}

/// Challenge is the captcha object plus the deferred action and cached poll body.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Challenge {
    /// id is the path segment of captcha_url and poll_url.
    pub id: String,
    /// secret must be presented as X-Challenge-Secret.
    pub secret: String,
    /// exp_ms is the Unix millisecond after which poll returns 3001.
    pub exp_ms: i64,
    /// passed is set by the captcha submit handler.
    pub passed: bool,
    /// action runs once, on submit for quota and OTP, and on poll for login.
    pub action: Action,
    /// side_done is true after OTP generation or the quota flag write.
    pub side_done: bool,
    /// cached is the poll envelope after the first successful resolution.
    pub cached: Option<CachedBody>,
}

/// CachedBody replays one poll result so a second poll does not mint new tokens.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CachedBody {
    /// status is the HTTP status of the original result.
    pub status: u16,
    /// code is the envelope code.
    pub code: i32,
    /// data is the envelope data object.
    pub data: Value,
}

/// QrLogin is the PC-to-phone login record stored in Redis until it expires.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QrLogin {
    /// id is the qid query parameter.
    pub id: String,
    /// poll_secret is required on the PC poll and cancel calls.
    pub poll_secret: String,
    /// state is pending, scanned, awaiting_confirm, confirmed, cancelled, or expired.
    pub state: String,
    /// channel is in_app or external after the phone registers the scan.
    pub channel: String,
    /// device is the PC that should receive the session.
    pub device: DeviceIn,
    /// ip is the PC create request address, stored for login history.
    pub ip: String,
    /// scan_token is returned to the phone and reused as X-QR-Confirm-Token.
    pub scan_token: String,
    /// scan_nonce is the matching header value.
    pub scan_nonce: String,
    /// bind_header is an extra required header value for GET /qr/login.
    pub bind_header: String,
    /// user_id is the phone account that scanned, empty before that.
    pub user_id: String,
    /// username and avatar are shown on the PC while it waits.
    pub username: String,
    /// avatar is the scanning account's avatar, possibly null.
    pub avatar: Option<String>,
    /// scanned_ms starts the confirm cooldown.
    pub scanned_ms: i64,
    /// exp_ms is the hard expiry.
    pub exp_ms: i64,
    /// verified is true after GET /qr/login completes its captcha.
    pub verified: bool,
    /// session is filled when state becomes confirmed.
    pub session: Option<Value>,
}

/// OAuthFlow is one authorize-and-poll attempt, either login or bind.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OAuthFlow {
    /// id is the opaque state returned to the client.
    pub id: String,
    /// secret is the X-OAuth-Secret poll header.
    pub secret: String,
    /// provider is google, qq, or wechat.
    pub provider: String,
    /// intent is login or bind.
    pub intent: String,
    /// user_id is set for bind and empty until login completes.
    pub user_id: String,
    /// device is the machine that should receive a login session.
    pub device: Option<DeviceIn>,
    /// ip is stored for the login-history row.
    pub ip: String,
    /// phase is pending, completed, or two_fa_required. The Windows client
    /// treats those words as the poll state field.
    pub phase: String,
    /// bound is true after a bind intent finishes.
    pub bound: bool,
    /// two_fa_token is set instead of session when the account has TOTP.
    pub two_fa_token: Option<String>,
    /// session is the login body when phase is completed for a login intent.
    pub session: Option<Value>,
    /// exp_ms is the hard expiry.
    pub exp_ms: i64,
}

/// LoginKeyRow is one hashed login key without the plaintext.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct LoginKeyRow {
    /// id is the public key id used by delete.
    pub id: String,
    /// user_id owns the key.
    pub user_id: String,
    /// name is the label the account page shows.
    pub name: String,
    /// key_prefix is the short hint stored beside the hash.
    pub key_prefix: String,
    /// key_hash is the SHA-256 of the full plaintext key.
    pub key_hash: String,
    /// created_at is Unix milliseconds.
    pub created_at: i64,
    /// last_used_at is Unix milliseconds, null until the key logs in.
    pub last_used_at: Option<i64>,
}

/// QuickAppRow is one saved executable pinned to a device.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct QuickAppRow {
    /// id is the app id the delete and start calls use.
    pub id: String,
    /// user_id owns the shortcut.
    pub user_id: String,
    /// device_id is the machine whose path the host will launch.
    pub device_id: String,
    /// name is the label.
    pub name: String,
    /// exe_path is the host-local path, unchecked by the server.
    pub exe_path: String,
    /// icon_data is an optional image data URL.
    pub icon_data: Option<String>,
    /// created_at is Unix milliseconds, formatted as RFC3339 in HTTP.
    pub created_at: i64,
}
