//! error.rs builds the JSON envelope every HTTP handler returns to the client.
//! Business failures stay on HTTP 200 with ok false so the desktop client can
//! map the integer code, while 202, 403, 423, and 429 keep the special cases
//! the client branches on before it reads the body.

use axum::body::Body;
use axum::http::{header, HeaderValue, Response, StatusCode};
use axum::response::IntoResponse;
use serde_json::{json, Value};

/// Push is one signaling text frame queued to a live device socket.
#[derive(Clone, Debug)]
pub struct Push {
    /// device_id selects the in-memory sender registered for that device.
    pub device_id: String,
    /// text is a complete UTF-8 JSON object with a type field.
    pub text: String,
}

/// ApiError is a finished failure envelope, including the HTTP status.
#[derive(Clone, Debug)]
pub struct ApiError {
    /// status is the HTTP status, 200 for ordinary business refusals.
    pub status: StatusCode,
    /// code is the Osmium integer from the protocol error table.
    pub code: i32,
    /// data is the optional object; null when the client only needs code.
    pub data: Value,
    /// retry_after seconds are copied to the Retry-After header when set.
    pub retry_after: Option<u64>,
}

impl ApiError {
    /// bad builds an HTTP 200 failure whose body code is the protocol integer.
    pub fn bad(code: i32) -> Self {
        Self {
            status: StatusCode::OK,
            code,
            data: Value::Null,
            retry_after: None,
        }
    }

    /// status builds a failure that also changes the HTTP status.
    pub fn status(status: StatusCode, code: i32) -> Self {
        Self {
            status,
            code,
            data: Value::Null,
            retry_after: None,
        }
    }

    /// with_data attaches a JSON object the client reads beside the code.
    #[allow(dead_code)]
    pub fn with_data(mut self, data: Value) -> Self {
        self.data = data;
        self
    }

    /// with_retry sets Retry-After and data.retry_after to the same seconds.
    pub fn with_retry(mut self, seconds: u64) -> Self {
        self.retry_after = Some(seconds.max(1));
        self.data = json!({ "retry_after": seconds.max(1) });
        self
    }

    /// forbidden is HTTP 403, which makes the client rotate or drop the session.
    pub fn forbidden() -> Self {
        Self::status(StatusCode::FORBIDDEN, 2001)
    }

    /// locked is HTTP 423 so the client treats the call as account code 2005.
    pub fn locked() -> Self {
        Self::status(StatusCode::LOCKED, 2005)
    }

    /// internal hides the database text and returns code 5001.
    pub fn internal() -> Self {
        Self::status(StatusCode::INTERNAL_SERVER_ERROR, 5001)
    }
}

impl IntoResponse for ApiError {
    /// into_response writes the ok-false envelope and the optional Retry-After header.
    fn into_response(self) -> Response<Body> {
        envelope(self.status, false, self.code, self.data, self.retry_after)
    }
}

/// Outcome is a successful or in-progress HTTP result plus signaling pushes.
#[derive(Clone, Debug)]
pub struct Outcome {
    /// status is 200, or 202 when the client must open the captcha page.
    pub status: StatusCode,
    /// code is 0, 100, 101, or 102 for the special auth results.
    pub code: i32,
    /// data is the documented success object, or null.
    pub data: Value,
    /// retry_after is set for cooldown successes that still carry a wait.
    pub retry_after: Option<u64>,
    /// pushes are signaling frames delivered before the HTTP body is returned.
    pub pushes: Vec<Push>,
}

impl Outcome {
    /// ok is the normal code-0 envelope.
    pub fn ok(data: Value) -> Self {
        Self {
            status: StatusCode::OK,
            code: 0,
            data,
            retry_after: None,
            pushes: Vec::new(),
        }
    }

    /// empty is a code-0 response with a JSON object, which the client accepts.
    pub fn empty() -> Self {
        Self::ok(json!({}))
    }

    /// challenge is HTTP 202 and code 100, which forces the captcha WebView.
    pub fn challenge(data: Value) -> Self {
        Self {
            status: StatusCode::ACCEPTED,
            code: 100,
            data,
            retry_after: None,
            pushes: Vec::new(),
        }
    }

    /// pending is the poll result while the captcha page has not been submitted.
    pub fn pending() -> Self {
        Self {
            status: StatusCode::OK,
            code: 101,
            data: Value::Null,
            retry_after: None,
            pushes: Vec::new(),
        }
    }

    /// two_fa is HTTP 200 and code 102 with the short-lived two_fa_token.
    pub fn two_fa(data: Value) -> Self {
        Self {
            status: StatusCode::OK,
            code: 102,
            data,
            retry_after: None,
            pushes: Vec::new(),
        }
    }
}

impl IntoResponse for Outcome {
    /// into_response writes ok true only for code 0. Codes 100-102 stay ok false
    /// because the desktop parser special-cases those codes before the ok flag.
    fn into_response(self) -> Response<Body> {
        let ok = self.code == 0;
        envelope(self.status, ok, self.code, self.data, self.retry_after)
    }
}

/// envelope serializes the shared {ok, code, data} body and content type.
fn envelope(
    status: StatusCode,
    ok: bool,
    code: i32,
    data: Value,
    retry_after: Option<u64>,
) -> Response<Body> {
    let body = serde_json::to_vec(&json!({ "ok": ok, "code": code, "data": data }))
        .unwrap_or_else(|_| b"{}".to_vec());
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8");
    if let Some(seconds) = retry_after {
        if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
            builder = builder.header(header::RETRY_AFTER, value);
        }
    }
    builder.body(Body::from(body)).unwrap_or_else(|_| {
        Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Body::from("{}"))
            .expect("empty body")
    })
}

/// html_response returns a small UTF-8 page for captcha, QR, and OAuth consent.
pub fn html_response(status: StatusCode, html: String) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from(html))
        .unwrap_or_else(|_| {
            Response::new(Body::from("error"))
        })
}

/// redirect sends the WebView to a same-origin path containing /api/auth/result.
pub fn redirect(location: &str) -> Response<Body> {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, location)
        .body(Body::from(""))
        .unwrap_or_else(|_| Response::new(Body::from("")))
}
