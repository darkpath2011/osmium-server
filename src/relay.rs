//! relay.rs forwards opaque media batches between the two roles of one channel.
//! Video and audio are separate WebSockets and never share bytes. relay_ack is
//! forwarded only from the controller (role client) to the host, and only on
//! the video socket, because the host's send window is the only side that
//! waits for those acknowledgements. The first socket to present a token marks
//! it used so a third connection cannot join the same ticket.

use crate::app::{relay_key, App, RelayOut};
use crate::session;
use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::mpsc;

/// Query is the relay connection string the desktop client appends to relayPath.
#[derive(Debug, Deserialize)]
pub struct Query {
    /// sessionId is the remote-control session the ticket was minted for.
    #[serde(rename = "sessionId")]
    pub session_id: String,
    /// role is client for the controller and host for the controlled device.
    pub role: String,
    /// token is the one-time relay or audio relay ticket.
    pub token: String,
    /// flow is "1" when the client wants host-to-client video acknowledgements.
    pub flow: Option<String>,
}

/// run joins one relay socket to its peer and copies frames until either side leaves.
/// When this task exits it asks the session layer to end the attempt. The session
/// layer drops both relay senders, so the peer task wakes, sees a closed channel,
/// and the second end_session call finds the phase already Ended.
pub async fn run(socket: WebSocket, app: App, query: Query, channel: &str) {
    if query.role != "client" && query.role != "host" {
        return;
    }
    if app.claim_ticket(&query.token, &query.session_id, &query.role, channel).await.is_err() {
        return;
    }
    let (mut write, mut read) = socket.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<RelayOut>();
    let map_key = relay_key(&query.session_id, channel, &query.role);
    {
        let mut live = app.live().await;
        live.relays.insert(map_key.clone(), out_tx);
    }
    let flow = query.flow.as_deref() == Some("1");
    let peer_role = if query.role == "client" { "host" } else { "client" };
    let peer_key = relay_key(&query.session_id, channel, peer_role);
    let ready = json!({"type":"relay_peer_ready","flowControl": flow}).to_string();
    let peer_present = {
        let live = app.live().await;
        live.relays.contains_key(&peer_key)
    };
    if peer_present {
        let _ = send_text(&app, &map_key, &ready).await;
        let _ = send_text(&app, &peer_key, &ready).await;
    }
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Message>();
    tokio::spawn(async move {
        while let Some(item) = read.next().await {
            match item {
                Ok(message) => {
                    if in_tx.send(message).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    loop {
        tokio::select! {
            incoming = in_rx.recv() => {
                let Some(message) = incoming else { break; };
                match message {
                    Message::Binary(bytes) => {
                        let _ = send_bin(&app, &peer_key, bytes.to_vec()).await;
                    }
                    Message::Text(text) => {
                        if channel == "video" && query.role == "client" && text.contains("relay_ack") {
                            let _ = send_text(&app, &peer_key, &text).await;
                        }
                    }
                    Message::Ping(payload) => {
                        let _ = write.send(Message::Pong(payload)).await;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            outgoing = out_rx.recv() => {
                let Some(frame) = outgoing else { break; };
                let sent = match frame {
                    RelayOut::Text(text) => write.send(Message::Text(text.into())).await,
                    RelayOut::Binary(bytes) => write.send(Message::Binary(bytes.into())).await,
                };
                if sent.is_err() {
                    break;
                }
            }
        }
    }
    {
        let mut live = app.live().await;
        live.relays.remove(&map_key);
    }
    let pushes = session::end_session(&app, &query.session_id, "", "relay closed", false, true).await;
    app.deliver(&pushes).await;
}

/// send_text queues a text frame onto a relay socket if that role is connected.
async fn send_text(app: &App, key: &str, text: &str) -> bool {
    let live = app.live().await;
    match live.relays.get(key) {
        Some(tx) => tx.send(RelayOut::Text(text.to_string())).is_ok(),
        None => false,
    }
}

/// send_bin queues one binary batch onto the peer relay socket.
async fn send_bin(app: &App, key: &str, bytes: Vec<u8>) -> bool {
    let live = app.live().await;
    match live.relays.get(key) {
        Some(tx) => tx.send(RelayOut::Binary(bytes)).is_ok(),
        None => false,
    }
}
