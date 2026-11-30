//! util.rs holds clock, id, version, and JSON helpers shared by HTTP and signaling.
//! The version check follows the desktop rule that both peers must be at least
//! 1.1.1 when parsed as major.minor.patch, and a failed parse is incompatible.

use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

/// now_ms returns the current Unix time in milliseconds.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// now_s returns the current Unix time in seconds.
pub fn now_s() -> i64 {
    now_ms() / 1000
}

/// day_key is the UTC date used to bucket the daily remote-control counter.
pub fn day_key(ms: i64) -> String {
    let (y, m, d, _, _, _) = ymd_hms(ms);
    format!("{y:04}-{m:02}-{d:02}")
}

/// rfc3339 formats Unix milliseconds as a UTC timestamp the desktop DateTimeOffset parser accepts.
pub fn rfc3339(ms: i64) -> String {
    let (y, mo, d, h, mi, s) = ymd_hms(ms);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// ymd_hms converts Unix milliseconds into a UTC civil date and time of day.
fn ymd_hms(ms: i64) -> (i32, u32, u32, u32, u32, u32) {
    let secs = ms.div_euclid(1000);
    let z = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400) as u32;
    let (y, mo, d) = civil_from_days(z);
    (y, mo, d, tod / 3600, (tod % 3600) / 60, tod % 60)
}

/// civil_from_days converts a Unix day count into a Gregorian year, month, and day.
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    (y as i32, mo as u32, d as u32)
}

/// valid_device_id reports whether the id is 6 to 12 digits, the range the client accepts.
pub fn valid_device_id(id: &str) -> bool {
    let n = id.len();
    (6..=12).contains(&n) && id.bytes().all(|b| b.is_ascii_digit())
}

/// valid_email applies a small shape check; the client already rejects empty addresses.
pub fn valid_email(email: &str) -> bool {
    if email.len() < 3 || email.len() > 320 || email.contains(' ') {
        return false;
    }
    let Some((name, domain)) = email.split_once('@') else {
        return false;
    };
    !name.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
}

/// valid_password reports whether the password length is inside the client's 8-128 window.
pub fn valid_password(password: &str) -> bool {
    let n = password.chars().count();
    (8..=128).contains(&n)
}

/// valid_username rejects empty, overlong, and control-character display names.
pub fn valid_username(name: &str) -> bool {
    let n = name.chars().count();
    (1..=32).contains(&n) && name.chars().all(|c| !c.is_control())
}

/// valid_avatar accepts an empty clear, a data-image URL, or a bare base64 payload.
pub fn valid_avatar(data: &str) -> Result<(), i32> {
    if data.is_empty() {
        return Ok(());
    }
    if data.len() > 400_000 {
        return Err(1003);
    }
    if data.starts_with("data:image/") {
        return Ok(());
    }
    let ok = data.len() % 4 == 0
        && data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=');
    if ok {
        Ok(())
    } else {
        Err(1008)
    }
}

/// mask_ip hides the last IPv4 octet before the address is placed on a device DTO.
pub fn mask_ip(ip: &str) -> String {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| !p.is_empty()) {
        return format!("{}.{}.{}.*", parts[0], parts[1], parts[2]);
    }
    ip.to_string()
}

/// same_subnet24 reports whether two IPv4 addresses share the first three octets.
pub fn same_subnet24(a: &str, b: &str) -> bool {
    let ap: Vec<&str> = a.split('.').collect();
    let bp: Vec<&str> = b.split('.').collect();
    ap.len() == 4 && bp.len() == 4 && ap[0] == bp[0] && ap[1] == bp[1] && ap[2] == bp[2]
}

/// json_str reads a string field, trimming whitespace and returning an empty string when absent.
pub fn json_str(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string()
}

/// json_bool reads a bool field and returns the fallback when the field is missing.
pub fn json_bool(v: &Value, key: &str, default: bool) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(default)
}

/// Version is a parsed major.minor.patch triple used by the session compatibility check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    /// major is the first numeric component.
    pub major: u32,
    /// minor is the second component, zero when the text omitted it.
    pub minor: u32,
    /// patch is the third component, zero when the text omitted it.
    pub patch: u32,
}

/// parse_version reads up to three dotted numbers and stops at '+' or '-'.
pub fn parse_version(raw: &str) -> Option<Version> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['+', '-']).next().unwrap_or("").trim();
    if core.is_empty() {
        return None;
    }
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some(Version { major, minor, patch })
}

/// version_compatible reports whether both texts parse and each is at least minimum.
pub fn version_compatible(client: &str, host: &str, minimum: &str) -> bool {
    match (parse_version(client), parse_version(host), parse_version(minimum)) {
        (Some(c), Some(h), Some(min)) => c >= min && h >= min,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The epoch must format as the UTC civil date the QR and history clients parse.
    #[test]
    fn epoch_is_rfc3339() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
    }

    /// Versions below 1.1.1 and unparsable text stop the session before the bridge.
    #[test]
    fn minimum_version_gate() {
        assert!(version_compatible("1.1.2", "1.1.1", "1.1.1"));
        assert!(!version_compatible("1.1.0", "1.1.2", "1.1.1"));
        assert!(!version_compatible("nope", "1.1.2", "1.1.1"));
    }
}
