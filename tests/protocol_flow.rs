//! protocol_flow.rs drives the desktop contract against MySQL and Redis.
//! It registers two accounts, completes a same-account remote session through
//! the video and audio relays, and then checks captcha, power, quick launch,
//! blacklist, QR, OAuth, and STUN. A failure names the step and prints the JSON.

use futures_util::{SinkExt, StreamExt};
use osmium_server::{spawn, totp_code, Config};
use reqwest::redirect::Policy;
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;
use tokio_tungstenite::{connect_async, tungstenite::Message};

struct Sig {
    write: futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
        Message,
    >,
    read: futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    >,
}

impl Sig {
    async fn connect(base: &str) -> Self {
        let url = base.replacen("http", "ws", 1);
        let (socket, _) = connect_async(format!("{url}/")).await.expect("signaling connect");
        let (write, read) = socket.split();
        Self { write, read }
    }

    async fn send(&mut self, value: Value) {
        self.write
            .send(Message::Text(value.to_string().into()))
            .await
            .expect("signaling send");
    }

    async fn wait(&mut self, kind: &str) -> Value {
        let step = kind.to_string();
        timeout(Duration::from_secs(8), async {
            loop {
                let message = self.read.next().await.expect("socket closed").expect("socket error");
                let Message::Text(text) = message else { continue };
                let value: Value = serde_json::from_str(&text).expect("json");
                if value["type"] == step {
                    return value;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {step}"))
    }
}

struct Http {
    client: Client,
    base: String,
}

impl Http {
    fn new(base: String) -> Self {
        let client = Client::builder().redirect(Policy::none()).timeout(Duration::from_secs(20)).build().unwrap();
        Self { client, base }
    }

    async fn call(&self, method: &str, path: &str, token: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
        let url = format!("{}{path}", self.base);
        let mut req = match method {
            "GET" => self.client.get(url),
            "POST" => self.client.post(url),
            _ => panic!("method"),
        };
        if let Some(token) = token {
            req = req.header("X-LToken", token);
        }
        if let Some(body) = body {
            req = req.json(&body);
        }
        let response = req.send().await.unwrap_or_else(|err| panic!("{method} {path}: {err}"));
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        let value = serde_json::from_str(&text).unwrap_or(json!({"raw": text}));
        (status, value)
    }

    async fn solve(&self, envelope: &Value) -> Value {
        let data = &envelope["data"];
        let id = data["challenge_id"].as_str().unwrap();
        let secret = data["challenge_secret"].as_str().unwrap();
        let poll = data["poll_url"].as_str().unwrap();
        let status = self
            .client
            .post(format!("{}/api/auth/captcha/{id}/submit", self.base))
            .header("X-Challenge-Secret", secret)
            .send()
            .await
            .unwrap()
            .status();
        assert!(status.is_redirection() || status.is_success(), "captcha submit {status}");
        let poll_url = if poll.starts_with("http") { poll.to_string() } else { format!("{}{poll}", self.base) };
        let response = self.client.get(poll_url).header("X-Challenge-Secret", secret).send().await.unwrap();
        let text = response.text().await.unwrap();
        serde_json::from_str(&text).unwrap_or_else(|_| panic!("poll body {text}"))
    }
}

fn expect(step: &str, value: &Value, code: i64) {
    assert_eq!(value["code"].as_i64(), Some(code), "{step}: {value}");
}

fn device(id: &str) -> Value {
    json!({
        "device_id": id,
        "device_name": format!("dev-{id}"),
        "os_version": "test",
        "device_secret": format!("secret-{id}-0123456789abcdef"),
    })
}

fn register_msg(id: &str, ltoken: &str, allow_remote: bool) -> Value {
    json!({
        "type": "register",
        "deviceId": id,
        "deviceSecret": format!("secret-{id}-0123456789abcdef"),
        "fallbackDeviceSecret": format!("fallback-{id}-0123456789abcdef"),
        "supportsDeviceIdReassign": true,
        "deviceName": format!("dev-{id}"),
        "allowRemote": allow_remote,
        "allowQuickLaunch": true,
        "clientVersion": "1.1.2",
        "osVersion": "test",
        "ltoken": ltoken,
        "powerProfile": {
            "allowRemotePower": true,
            "wolMacs": ["AA:BB:CC:DD:EE:FF"],
            "wolBroadcasts": ["127.0.0.1"],
            "wolReady": true
        }
    })
}

/// The full desktop path must succeed against the local MySQL and Redis services.
#[tokio::test]
async fn desktop_contract() {
    let running = spawn(Config::for_tests()).await.expect("server");
    let base = format!("http://{}", running.addr);
    let http = Http::new(base.clone());
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let prefix = format!("itest-{stamp}");
    let _ = http.call("POST", "/api/dev/purge", None, Some(json!({"email_prefix": "itest-"}))).await;

    let alice_email = format!("{prefix}-a@example.com");
    let bob_email = format!("{prefix}-b@example.com");
    let alice = signup(&http, &alice_email, "alice", "100000001").await;
    let bob = signup(&http, &bob_email, "bob", "100000002").await;
    let phone = signup_device(&http, &alice_email, "password-ok-1", "100000003").await;

    let (status, refreshed) = http.call("POST", "/api/auth/ltoken", None, Some(json!({}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refreshed}");
    let (status, refreshed) = {
        let response = http.client.post(format!("{base}/api/auth/ltoken")).header("X-SToken", &alice.stoken).json(&json!({})).send().await.unwrap();
        let status = response.status();
        let value: Value = response.json().await.unwrap();
        (status, value)
    };
    assert_eq!(status, StatusCode::OK, "{refreshed}");
    expect("ltoken", &refreshed, 0);
    let alice_ltoken = refreshed["data"]["ltoken"].as_str().unwrap().to_string();

    let mut host = Sig::connect(&base).await;
    host.send(register_msg("100000001", &alice_ltoken, true)).await;
    let registered = host.wait("registered").await;
    assert_eq!(registered["deviceId"], "100000001");
    assert_eq!(registered["accountAuthenticated"], true);
    host.send(json!({"type":"ping"})).await;
    assert_eq!(host.wait("pong").await["type"], "pong");

    let mut phone_sig = Sig::connect(&base).await;
    phone_sig.send(register_msg("100000003", &phone.ltoken, false)).await;
    let phone_reg = phone_sig.wait("registered").await;
    assert_eq!(phone_reg["accountAuthenticated"], true);

    let (status, devices) = http.call("GET", "/api/account/devices", Some(&alice_ltoken), None).await;
    assert_eq!(status, StatusCode::OK, "{devices}");
    let list = devices["data"]["devices"].as_array().unwrap();
    assert!(list.iter().any(|d| d["device_id"] == "100000001" && d["is_online"] == true), "{devices}");
    assert!(list.iter().any(|d| d["device_id"] == "100000003" && d["is_online"] == true), "{devices}");

    let session = format!("{stamp:032x}");
    let sid = |n: u128| format!("{:032x}", stamp.wrapping_add(n));
    phone_sig.send(json!({
        "type": "connect_request",
        "sessionId": session,
        "targetDeviceId": "100000001",
        "clientName": "phone",
        "clientPublicKey": "cHVibGlj",
        "enableEncryption": true,
        "ltoken": phone.ltoken,
        "sameAccountConnect": true,
        "viewOnly": false,
        "candidates": [{"ip": "127.0.0.1", "port": 40000, "type": "lan4"}]
    })).await;
    let incoming = host.wait("incoming_connect").await;
    let secret = incoming["sameAccountAuthSecret"].as_str().unwrap().to_string();
    assert!(incoming["sameAccountVerified"].as_bool().unwrap());
    host.send(json!({
        "type": "connect_challenge",
        "sessionId": session,
        "targetClientDeviceId": "100000003",
        "hostPublicKey": "aG9zdA",
        "hostChallengeNonce": "bm9uY2U",
        "enableEncryption": true
    })).await;
    let challenge = phone_sig.wait("connect_challenge").await;
    assert_eq!(challenge["sameAccountAuthSecret"], secret);
    phone_sig.send(json!({"type":"connect_auth","sessionId": session,"targetDeviceId":"100000001","authTag":"dGFn"})).await;
    let auth = host.wait("connect_auth").await;
    assert_eq!(auth["clientDeviceId"], "100000003");
    host.send(json!({"type":"connect_auth_verified","sessionId": session,"targetClientDeviceId":"100000003","hostVersion":"1.1.2"})).await;
    assert_eq!(phone_sig.wait("connect_auth_verified").await["hostDeviceId"], "100000001");
    phone_sig.send(json!({"type":"session_version_report","sessionId": session,"version":"1.1.2"})).await;
    let verdict = phone_sig.wait("version_check_result").await;
    assert_eq!(verdict["compatible"], true);
    let _ = host.wait("version_check_result").await;
    let caps = json!({
        "type": "bridge_candidates",
        "sessionId": session,
        "candidates": [{"ip":"127.0.0.1","port":41000,"type":"lan4"}],
        "audioCandidates": [{"ip":"127.0.0.1","port":41001,"type":"lan4"}],
        "transportCaps": ["kcp-v1", "audio-sep-v2"]
    });
    phone_sig.send(caps.clone()).await;
    host.send(caps).await;
    let bridge = phone_sig.wait("bridge_ready").await;
    let host_bridge = host.wait("bridge_ready").await;
    assert_eq!(bridge["kcpEnabled"], true);
    assert_eq!(bridge["relayPath"], "/relay");
    // Relay disconnect ends the session, so both sockets stay up through confirm.
    let video = relay_roundtrip(&base, &session, bridge["relayToken"].as_str().unwrap(), host_bridge["relayToken"].as_str().unwrap(), "relay").await;
    let audio = relay_roundtrip(&base, &session, bridge["audioRelayToken"].as_str().unwrap(), host_bridge["audioRelayToken"].as_str().unwrap(), "relay-audio").await;

    phone_sig.send(json!({"type":"session_confirm","sessionId": session})).await;
    assert_eq!(phone_sig.wait("session_established").await["hostDeviceId"], "100000001");
    assert_eq!(host.wait("session_established").await["clientDeviceId"], "100000003");
    let (_, devices) = http.call("GET", "/api/account/devices", Some(&alice_ltoken), None).await;
    assert!(devices["data"]["devices"].as_array().unwrap().iter().any(|d| d["device_id"] == "100000001" && d["is_being_controlled"] == true), "{devices}");
    let (_, history) = http.call("GET", "/api/account/remote-history", Some(&alice_ltoken), None).await;
    assert!(history["data"]["records"].as_array().unwrap().iter().any(|r| r["in_progress"] == true), "{history}");

    phone_sig.send(json!({"type":"session_end","sessionId": session,"reason":"done","role":"controller","failed": false})).await;
    let ended = host.wait("session_end").await;
    assert_eq!(ended["fromDeviceId"], "100000003");
    drop(video);
    drop(audio);

    phone_sig.send(json!({"type":"connect_request","sessionId": sid(1),"targetDeviceId":"100000003","clientName":"x","clientPublicKey":"aa","ltoken": phone.ltoken,"sameAccountConnect": false})).await;
    let rejected = phone_sig.wait("connect_reject").await;
    assert_eq!(rejected["code"], 4008);

    host.send(json!({"type":"update_status","allowRemote": false})).await;
    let _ = phone_sig.wait("account_devices_sync").await;
    phone_sig.send(json!({"type":"connect_request","sessionId": sid(2),"targetDeviceId":"100000001","clientName":"x","clientPublicKey":"aa","ltoken": phone.ltoken})).await;
    let rejected = phone_sig.wait("connect_reject").await;
    assert_eq!(rejected["code"], 4007);
    host.send(json!({"type":"update_status","allowRemote": true})).await;
    let _ = phone_sig.wait("account_devices_sync").await;

    phone_sig.send(json!({"type":"connect_request","sessionId":sid(3),"targetDeviceId":"100000001","clientName":"x","clientPublicKey":"aa","ltoken": phone.ltoken})).await;
    let _ = host.wait("incoming_connect").await;
    host.send(json!({"type":"connect_challenge","sessionId":sid(3),"hostPublicKey":"aG9zdA","hostChallengeNonce":"bm9uY2U"})).await;
    let _ = phone_sig.wait("connect_challenge").await;
    phone_sig.send(json!({"type":"connect_auth","sessionId":sid(3),"authTag":"dGFn"})).await;
    let _ = host.wait("connect_auth").await;
    host.send(json!({"type":"connect_auth_verified","sessionId":sid(3),"hostVersion":"1.1.2"})).await;
    let _ = phone_sig.wait("connect_auth_verified").await;
    phone_sig.send(json!({"type":"session_version_report","sessionId":sid(3),"version":"0.9.0"})).await;
    let bad = phone_sig.wait("version_check_result").await;
    assert_eq!(bad["compatible"], false);
    assert_eq!(bad["code"], "4023");
    let _ = host.wait("version_check_result").await;

    let (_, added) = http.call("POST", "/api/account/quick-launch/apps", Some(&alice_ltoken), Some(json!({
        "device_id": "100000001", "name": "Notepad", "exe_path": "C:\\\\Windows\\\\notepad.exe", "icon_data": null
    }))).await;
    expect("quick add", &added, 0);
    let _ = host.wait("quick_launch_apps_sync").await;
    phone_sig.send(json!({"type":"quick_launch_browse_req","requestId":"req1","targetDeviceId":"100000001","path":"C:\\\\"})).await;
    let browse = host.wait("quick_launch_browse_req").await;
    assert_eq!(browse["requesterDeviceId"], "100000003");
    host.send(json!({"type":"quick_launch_browse_res","requestId":"req1","requesterDeviceId":"100000003","ok": true,"code": 0,"currentPath":"C:\\\\","directories":[],"executables":[]})).await;
    assert_eq!(phone_sig.wait("quick_launch_browse_res").await["ok"], true);

    let (_, shutdown) = http.call("POST", "/api/account/devices/power", Some(&phone.ltoken), Some(json!({"device_id":"100000001","action":"shutdown"}))).await;
    expect("shutdown", &shutdown, 0);
    assert_eq!(shutdown["data"]["delivered"], true);
    let command = host.wait("power_command").await;
    assert_eq!(command["action"], "shutdown");
    assert_eq!(command["requesterUserId"], alice.user_id);

    let mut bob_sig = Sig::connect(&base).await;
    bob_sig.send(register_msg("100000002", &bob.ltoken, true)).await;
    assert_eq!(bob_sig.wait("registered").await["accountAuthenticated"], true);
    bob_sig.send(json!({"type":"connect_request","sessionId": sid(4),"targetDeviceId":"100000001","clientName":"bob","clientPublicKey":"aa","ltoken": bob.ltoken})).await;
    let _ = host.wait("incoming_connect").await;
    host.send(json!({"type":"account_blacklist_user","targetHostDeviceId":"100000001"})).await;
    let _ = bob_sig.wait("session_end").await;
    bob_sig.send(json!({"type":"connect_request","sessionId": sid(5),"targetDeviceId":"100000001","clientName":"bob","clientPublicKey":"aa","ltoken": bob.ltoken})).await;
    let blocked = bob_sig.wait("connect_reject").await;
    assert_eq!(blocked["code"], 2011);

    let (status, update) = http.call("GET", "/api/update?platform=windows", None, None).await;
    assert_eq!(status, StatusCode::OK, "{update}");
    assert_eq!(update["data"]["version"], "9.9.9");
    assert_eq!(update["data"]["versionCode"], 99);
    assert!(update["data"]["downloads"]["installer"].as_str().unwrap().starts_with("https://"));

    stun_binding(running.stun).await;

    let (_, quota) = http.call("POST", "/api/dev/quota", None, Some(json!({"user_id": alice.user_id, "count": 1000}))).await;
    expect("quota", &quota, 0);
    phone_sig.send(json!({"type":"connect_request","sessionId": sid(6),"targetDeviceId":"100000001","clientName":"x","clientPublicKey":"aa","ltoken": phone.ltoken})).await;
    let captcha = phone_sig.wait("connect_reject").await;
    assert_eq!(captcha["code"], 100, "{captcha}");
    let solved = http.solve(&json!({"data": captcha["challenge"].clone()})).await;
    expect("quota captcha", &solved, 0);
    let quota_sid = sid(7);
    phone_sig.send(json!({"type":"connect_request","sessionId": quota_sid,"targetDeviceId":"100000001","clientName":"x","clientPublicKey":"aa","ltoken": phone.ltoken})).await;
    let again = host.wait("incoming_connect").await;
    assert_eq!(again["sessionId"], quota_sid);
    host.send(json!({"type":"connect_reject","sessionId": quota_sid,"code":"USER_DECLINED"})).await;
    let _ = phone_sig.wait("connect_reject").await;

    two_fa(&http, &alice_email, &alice_ltoken).await;
    login_key(&http, &alice_email, &alice_ltoken).await;
    qr_login(&http, &base, &alice_ltoken).await;
    oauth_login(&http, &base).await;

    let (_, profile) = http.call("POST", "/api/account/profile", Some(&alice_ltoken), Some(json!({"username":"alice-2","avatar_data": null}))).await;
    expect("rename user", &profile, 0);
    let (_, cooled) = http.call("POST", "/api/account/profile", Some(&alice_ltoken), Some(json!({"username":"alice-3","avatar_data": null}))).await;
    expect("username cooldown", &cooled, 4014);

    let response = http.client.post(format!("{base}/api/auth/logout")).header("X-LToken", &alice_ltoken).json(&json!({"revoke_stoken": true, "device_id":"100000001"})).send().await.unwrap();
    assert!(response.status().is_success());
    assert_eq!(host.wait("account_revoked").await["type"], "account_revoked");
}

struct Account {
    user_id: String,
    ltoken: String,
    stoken: String,
}

async fn signup(http: &Http, email: &str, username: &str, device_id: &str) -> Account {
    let (status, sent) = http.call("POST", "/api/auth/register/send-code", None, Some(json!({"email": email}))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{sent}");
    expect("send code", &sent, 100);
    let polled = http.solve(&sent).await;
    expect("register poll", &polled, 0);
    let code = polled["data"]["dev_code"].as_str().unwrap();
    let mut body = device(device_id);
    body["email"] = json!(email);
    body["username"] = json!(username);
    body["password"] = json!("password-ok-1");
    body["code"] = json!(code);
    let (status, created) = http.call("POST", "/api/auth/register/confirm", None, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    expect("confirm", &created, 0);
    Account {
        user_id: created["data"]["user_id"].as_str().unwrap().into(),
        ltoken: created["data"]["ltoken"].as_str().unwrap().into(),
        stoken: created["data"]["stoken"].as_str().unwrap().into(),
    }
}

async fn signup_device(http: &Http, email: &str, password: &str, device_id: &str) -> Account {
    let mut body = device(device_id);
    body["email"] = json!(email);
    body["password"] = json!(password);
    let (status, started) = http.call("POST", "/api/auth/login", None, Some(body)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{started}");
    let polled = http.solve(&started).await;
    expect("login", &polled, 0);
    Account {
        user_id: polled["data"]["user_id"].as_str().unwrap().into(),
        ltoken: polled["data"]["ltoken"].as_str().unwrap().into(),
        stoken: polled["data"]["stoken"].as_str().unwrap().into(),
    }
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct HeldRelay {
    _client_write: futures_util::stream::SplitSink<Ws, Message>,
    _client_read: futures_util::stream::SplitStream<Ws>,
    _host_write: futures_util::stream::SplitSink<Ws, Message>,
    _host_read: futures_util::stream::SplitStream<Ws>,
}

async fn relay_roundtrip(base: &str, session: &str, client_token: &str, host_token: &str, path: &str) -> HeldRelay {
    let url = base.replacen("http", "ws", 1);
    let client_url = format!("{url}/{path}?sessionId={session}&role=client&token={client_token}&flow=1");
    let host_url = format!("{url}/{path}?sessionId={session}&role=host&token={host_token}&flow=1");
    let (client, _) = connect_async(client_url).await.expect("client relay");
    let (host, _) = connect_async(host_url).await.expect("host relay");
    let (mut cw, mut cr) = client.split();
    let (mut hw, mut hr) = host.split();
    let cready = next_text(&mut cr).await;
    let hready = next_text(&mut hr).await;
    assert_eq!(cready["type"], "relay_peer_ready", "{cready}");
    assert_eq!(hready["flowControl"], true, "{path} {hready}");
    cw.send(Message::Binary(vec![1, 2, 3, 4].into())).await.unwrap();
    match next_any(&mut hr).await {
        Message::Binary(bytes) => assert_eq!(&bytes[..], &[1, 2, 3, 4]),
        other => panic!("expected binary, got {other:?}"),
    }
    if path == "relay" {
        cw.send(Message::Text(json!({"type":"relay_ack","bytes":4}).to_string().into())).await.unwrap();
        let ack = next_text(&mut hr).await;
        assert_eq!(ack["type"], "relay_ack");
        assert_eq!(ack["bytes"], 4);
    }
    hw.send(Message::Binary(vec![9, 9].into())).await.unwrap();
    match next_any(&mut cr).await {
        Message::Binary(bytes) => assert_eq!(&bytes[..], &[9, 9]),
        other => panic!("expected binary, got {other:?}"),
    }
    HeldRelay { _client_write: cw, _client_read: cr, _host_write: hw, _host_read: hr }
}

async fn next_text(read: &mut futures_util::stream::SplitStream<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>>) -> Value {
    match next_any(read).await {
        Message::Text(text) => serde_json::from_str(&text).unwrap(),
        other => panic!("expected text, got {other:?}"),
    }
}

async fn next_any(read: &mut futures_util::stream::SplitStream<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>>) -> Message {
    timeout(Duration::from_secs(5), read.next()).await.expect("relay timeout").unwrap().unwrap()
}

async fn stun_binding(addr: std::net::SocketAddr) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = vec![0u8; 20];
    packet[1] = 1;
    packet[4..8].copy_from_slice(&0x2112A442u32.to_be_bytes());
    packet[8..20].copy_from_slice(b"0123456789ab");
    socket.send_to(&packet, addr).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await.expect("stun timeout").unwrap();
    assert_eq!(&buf[..2], &[0x01, 0x01]);
    assert!(n >= 32);
}

async fn two_fa(http: &Http, email: &str, ltoken: &str) {
    let (_, started) = http.call("POST", "/api/account/2fa/setup/start", Some(ltoken), Some(json!({"password":"password-ok-1"}))).await;
    expect("2fa start", &started, 0);
    let secret = started["data"]["secret"].as_str().unwrap();
    let code = totp_code(secret, std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()).unwrap();
    let (_, confirmed) = http.call("POST", "/api/account/2fa/setup/confirm", Some(ltoken), Some(json!({"setup_token": started["data"]["setup_token"], "code": code}))).await;
    expect("2fa confirm", &confirmed, 0);
    let mut body = device("100000009");
    body["email"] = json!(email);
    body["password"] = json!("password-ok-1");
    let (status, login) = http.call("POST", "/api/auth/login", None, Some(body)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{login}");
    let polled = http.solve(&login).await;
    expect("2fa challenge", &polled, 102);
    let code = totp_code(secret, std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()).unwrap();
    let (_, verified) = http.call("POST", "/api/auth/login/2fa/verify", None, Some(json!({"two_fa_token": polled["data"]["two_fa_token"], "code": code}))).await;
    expect("2fa verify", &verified, 0);
}

async fn login_key(http: &Http, email: &str, ltoken: &str) {
    let (status, sent) = http.call("POST", "/api/account/login-keys/send-code", Some(ltoken), Some(json!({"confirm_email": email}))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{sent}");
    let polled = http.solve(&sent).await;
    let code = polled["data"]["dev_code"].as_str().unwrap();
    let (_, created) = http.call("POST", "/api/account/login-keys/create", Some(ltoken), Some(json!({"code": code, "name": "desk"}))).await;
    expect("key create", &created, 0);
    let mut body = device("100000008");
    body["login_key"] = created["data"]["login_key"].clone();
    let (status, logged) = http.call("POST", "/api/auth/login/key", None, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{logged}");
    expect("key login", &logged, 0);
}

async fn qr_login(http: &Http, base: &str, ltoken: &str) {
    let (status, created) = http.call("POST", "/api/auth/qr/create", None, Some(device("100000007"))).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let qr_url = created["data"]["qr_url"].as_str().unwrap();
    assert!(qr_url.contains("/qr/login?"));
    let (_, registered) = http.call("POST", "/api/auth/qr/mobile/register", Some(ltoken), Some(json!({"qr_url": qr_url, "channel": "in_app"}))).await;
    expect("qr register", &registered, 0);
    let headers_needed = &registered["data"]["required_headers"]["X-Osmium-Qr-Bind"];
    let response = http
        .client
        .get(format!("{base}/qr/login"))
        .header("X-Osmium-QR-Mode", "app-verify")
        .header("X-QR-Scan-Token", registered["data"]["scan_token"].as_str().unwrap())
        .header("X-QR-Scan-Nonce", registered["data"]["scan_nonce"].as_str().unwrap())
        .header("X-QR-Channel", "in_app")
        .header("X-Osmium-Qr-Bind", headers_needed.as_str().unwrap())
        .send()
        .await
        .unwrap();
    let verify: Value = response.json().await.unwrap();
    expect("qr verify", &verify, 100);
    let solved = http.solve(&verify).await;
    expect("qr captcha", &solved, 0);
    let (_, confirmed) = http.call("POST", "/api/auth/qr/mobile/confirm", Some(ltoken), Some(json!({"qid": created["data"]["qr_id"], "action": "confirm"}))).await;
    // The confirm token header is required. Repeat with the header when the first call is rejected.
    let confirmed = if confirmed["code"].as_i64() == Some(3014) {
        let response = http
            .client
            .post(format!("{base}/api/auth/qr/mobile/confirm"))
            .header("X-LToken", ltoken)
            .header("X-QR-Confirm-Token", registered["data"]["scan_token"].as_str().unwrap())
            .json(&json!({"qid": created["data"]["qr_id"], "action": "confirm"}))
            .send()
            .await
            .unwrap();
        response.json().await.unwrap()
    } else {
        confirmed
    };
    expect("qr confirm", &confirmed, 0);
    let response = http
        .client
        .get(format!("{base}{}", created["data"]["poll_url"].as_str().unwrap()))
        .header("X-QR-Poll-Secret", created["data"]["poll_secret"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    let polled: Value = response.json().await.unwrap();
    expect("qr poll", &polled, 0);
    assert_eq!(polled["data"]["state"], "confirmed");
    assert!(polled["data"]["session"]["ltoken"].as_str().is_some(), "{polled}");
}

async fn oauth_login(http: &Http, base: &str) {
    let (status, started) = http.call("POST", "/api/auth/oauth/start", None, Some({
        let mut body = device("100000006");
        body["provider"] = json!("google");
        body["platform"] = json!("windows");
        body
    })).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let state = started["data"]["state"].as_str().unwrap();
    let complete = http
        .client
        .post(format!("{base}/api/auth/oauth/dev/complete"))
        .json(&json!({"state": state, "email": format!("oauth-{state}@example.com"), "username": "oauth-user"}))
        .send()
        .await
        .unwrap();
    assert!(complete.status().is_redirection() || complete.status().is_success(), "{}", complete.status());
    let response = http
        .client
        .get(format!("{base}{}", started["data"]["poll_url"].as_str().unwrap()))
        .header("X-OAuth-Secret", started["data"]["poll_secret"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    let polled: Value = response.json().await.unwrap();
    expect("oauth poll", &polled, 0);
    assert_eq!(polled["data"]["state"], "completed");
    assert!(polled["data"]["session"]["user_id"].as_str().is_some(), "{polled}");
}
