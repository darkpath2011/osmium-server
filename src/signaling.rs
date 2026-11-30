//! signaling.rs owns the WebSocket at `/` and the task that writes its text frames.
//! The read half is a separate task so a slow client cannot cancel a partially
//! read frame while a server push arrives. Register is the first text frame;
//! anything else closes the socket before a device id is attached.

use crate::app::App;
use crate::session::{self, on_message};
use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::net::SocketAddr;
use tokio::sync::mpsc;

/// run reads signaling JSON and writes queued frames until either side closes.
pub async fn run(socket: WebSocket, app: App, peer: SocketAddr) {
    let (mut write, mut read) = socket.split();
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
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<String>();
    let peer_ip = peer.ip().to_string();
    let first = loop {
        match in_rx.recv().await {
            Some(Message::Text(text)) => break text.to_string(),
            Some(Message::Ping(payload)) => {
                let _ = write.send(Message::Pong(payload)).await;
            }
            Some(Message::Close(_)) | None => return,
            _ => {}
        }
    };
    let Ok(msg) = serde_json::from_str::<Value>(&first) else {
        let _ = write.send(Message::Text(json!({"type":"error","code":4010,"message":"json"}).to_string().into())).await;
        return;
    };
    if json_type(&msg) != "register" {
        let _ = write.send(Message::Text(json!({"type":"error","code":4010,"message":"register first"}).to_string().into())).await;
        return;
    }
    let (device_id, generation) = match session::accept_register(&app, &peer_ip, &msg, out_tx).await {
        Ok(pair) => pair,
        Err(text) => {
            let _ = write.send(Message::Text(text.into())).await;
            return;
        }
    };
    loop {
        tokio::select! {
            incoming = in_rx.recv() => {
                let Some(message) = incoming else { break; };
                match message {
                    Message::Text(text) => {
                        if let Ok(value) = serde_json::from_str::<Value>(&text) {
                            let pushes = on_message(&app, &device_id, &value).await;
                            app.deliver(&pushes).await;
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
                let Some(text) = outgoing else { break; };
                if write.send(Message::Text(text.into())).await.is_err() {
                    break;
                }
            }
        }
    }
    session::on_disconnect(&app, &device_id, generation).await;
}

/// json_type reads the signaling type field.
fn json_type(value: &Value) -> String {
    value.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string()
}
