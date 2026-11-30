//! crypto.rs creates passwords, tokens, QR signatures, and TOTP codes.
//! Password hashes use Argon2id so a copied MySQL dump does not reveal the
//! password. Tokens and device secrets are compared by their SHA-256 digests
//! or by a constant-time byte compare, and the raw token is never stored.

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;
type HmacSha1 = Hmac<Sha1>;

const B32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// random_bytes fills a new buffer from the process CSPRNG.
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

/// random_token returns a URL-safe secret with no padding, suitable for headers.
pub fn random_token(bytes: usize) -> String {
    URL_SAFE_NO_PAD.encode(random_bytes(bytes))
}

/// random_id returns an unpadded token restricted to the QR id alphabet.
pub fn random_id(len: usize) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
    let raw = random_bytes(len);
    raw.into_iter().map(|b| ABC[(b as usize) % ABC.len()] as char).collect()
}

/// random_digits returns a zero-padded numeric string of the requested width.
pub fn random_digits(width: usize) -> String {
    let raw = random_bytes(width);
    raw.into_iter().map(|b| char::from(b'0' + (b % 10))).collect()
}

/// sha256_hex returns the lowercase hex digest used as a token primary key.
pub fn sha256_hex(data: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data.as_bytes());
    hex::encode(hasher.finalize())
}

/// eq reports whether two secret strings match without leaking the mismatch index.
pub fn eq(a: &str, b: &str) -> bool {
    let left = a.as_bytes();
    let right = b.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    left.ct_eq(right).into()
}

/// hash_password blocks on Argon2id and returns the PHC string stored in MySQL.
/// Callers must run this through spawn_blocking because the default cost stalls
/// the async runtime when it is invoked on a worker thread.
pub fn hash_password(password: &str) -> Result<String, ()> {
    let salt = SaltString::generate(&mut rand::thread_rng());
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| ())
}

/// verify_password reports whether the presented password matches the stored PHC string.
pub fn verify_password(password: &str, stored: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored) else {
        return false;
    };
    Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok()
}

/// hmac_b64 signs data with the server key and returns unpadded URL-safe base64.
pub fn hmac_b64(key: &str, data: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key.as_bytes()).expect("hmac key");
    mac.update(data.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

/// base32_encode renders TOTP secrets the way authenticator apps import them.
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer = 0u32;
    let mut bits = 0;
    for byte in data {
        buffer = (buffer << 8) | (*byte as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let index = ((buffer >> bits) & 31) as usize;
            out.push(B32[index] as char);
        }
    }
    if bits > 0 {
        let index = ((buffer << (5 - bits)) & 31) as usize;
        out.push(B32[index] as char);
    }
    out
}

/// base32_decode accepts the unpadded alphabet used by otpauth URIs.
pub fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut buffer = 0u32;
    let mut bits = 0;
    let mut out = Vec::new();
    for ch in text.chars() {
        if ch == '=' || ch.is_whitespace() {
            continue;
        }
        let value = B32.iter().position(|c| *c == ch.to_ascii_uppercase() as u8)? as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

/// totp_code computes the 6-digit SHA-1 TOTP for a Unix timestamp and a base32 secret.
pub fn totp_code(secret_b32: &str, unix_seconds: u64) -> Option<String> {
    let key = base32_decode(secret_b32)?;
    Some(totp_raw(&key, unix_seconds / 30))
}

/// totp_raw is the RFC 6238 SHA-1 truncation for one counter step.
fn totp_raw(key: &[u8], counter: u64) -> String {
    let mut mac = HmacSha1::new_from_slice(key).expect("totp key");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let bin = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    format!("{:06}", bin % 1_000_000)
}

/// totp_matches accepts the current 30-second window and the previous one.
pub fn totp_matches(secret_b32: &str, code: &str, unix_seconds: u64) -> bool {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let step = unix_seconds / 30;
    let Some(key) = base32_decode(secret_b32) else {
        return false;
    };
    let current = totp_raw(&key, step);
    let previous = totp_raw(&key, step.saturating_sub(1));
    eq(&current, code) || eq(&previous, code)
}

#[cfg(test)]
/// The RFC 6238 SHA-1 vector at unix time 59 must stay stable if the truncation changes.
#[test]
fn rfc6238_vector() {
    let secret = base32_encode(b"12345678901234567890");
    assert_eq!(totp_code(&secret, 59).as_deref(), Some("287082"));
}
