//! stun.rs answers classic Binding requests so the client can learn its mapped UDP port.
//! The response uses XOR-MAPPED-ADDRESS when the request carries the RFC 5389 magic
//! cookie, which is what current desktop stacks send. A request without that cookie
//! gets a plain MAPPED-ADDRESS so an older Binding client still sees its peer address.

use std::net::SocketAddr;
use tokio::net::UdpSocket;

const MAGIC: u32 = 0x2112_A442;

/// bind opens the configured UDP port, or an ephemeral port when that port is taken.
pub async fn bind(addr: SocketAddr) -> UdpSocket {
    match UdpSocket::bind(addr).await {
        Ok(socket) => socket,
        Err(err) => {
            tracing::warn!(error = %err, %addr, "stun port busy, binding ephemeral");
            UdpSocket::bind(SocketAddr::new(addr.ip(), 0)).await.expect("ephemeral stun")
        }
    }
}

/// serve reads one datagram at a time and writes a Binding response to the sender.
pub async fn serve(socket: UdpSocket) {
    let mut buf = vec![0u8; 1500];
    loop {
        let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        if let Some(response) = binding_response(&buf[..n], peer) {
            let _ = socket.send_to(&response, peer).await;
        }
    }
}

/// binding_response builds a success response for a Binding request, or None for other datagrams.
fn binding_response(packet: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
    if packet.len() < 20 || u16::from_be_bytes([packet[0], packet[1]]) != 0x0001 {
        return None;
    }
    let SocketAddr::V4(v4) = peer else {
        return None;
    };
    let magic = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    let xor = magic == MAGIC;
    let mut out = vec![0u8; 32];
    out[0] = 0x01;
    out[1] = 0x01;
    out[2] = 0;
    out[3] = 12;
    out[4..20].copy_from_slice(&packet[4..20]);
    if xor {
        out[20] = 0x00;
        out[21] = 0x20;
    } else {
        out[20] = 0x00;
        out[21] = 0x01;
    }
    out[22] = 0;
    out[23] = 8;
    out[25] = 0x01;
    let port = if xor { v4.port() ^ 0x2112 } else { v4.port() };
    out[26..28].copy_from_slice(&port.to_be_bytes());
    let ip = u32::from(*v4.ip());
    let ip = if xor { ip ^ MAGIC } else { ip };
    out[28..32].copy_from_slice(&ip.to_be_bytes());
    Some(out)
}
