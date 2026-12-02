//! NUL (U+0000) in request text is a 400, never a 500. Postgres `text` and `jsonb`
//! can't hold it, so a field carrying one would fail the app's insert as a database
//! error. [`refuse`] answers 400 before a handler runs when a NUL would reach decoded
//! text from any of:
//!
//! - the path or the query: a `%00` escape;
//! - an `application/x-www-form-urlencoded` body: a NUL byte or a `%00` escape (a
//!   literal `%` is `%25`, so `%00` in the raw bytes always decodes to NUL);
//! - a JSON body (`application/json`, `…+json`): a NUL byte or a `\u0000` escape;
//! - a `multipart/form-data` body: a NUL byte in a field that is not a file (a part
//!   without `filename`); files carry any bytes.
//!
//! A body is read only when its `Content-Length` is within the cap the middleware is
//! given (`Stack` passes `Limits::body_bytes`); a larger or unsized body, such as an
//! upload under a route's raised limit, passes unread. The backstop for that and any
//! other way in is [`Error::Db`](crate::Error::Db): Postgres' own refusal of a NUL
//! (SQLSTATE `22021` naming the byte `0x00`, or `22P05` naming `\u0000` for `jsonb`)
//! maps to the same 400; either code with another cause stays a 500. The backstop
//! can't tell where the NUL came from: one in text the server itself produced (a
//! stored file, an upstream response) is answered 400 too, logged at WARN, so such a
//! source strips or refuses NUL where it enters.
//!
//! `Stack::apply` mounts it inside `Limits`; an app composing by hand:
//!
//! ```no_run
//! use axum::{Router, middleware::from_fn_with_state, routing::post};
//!
//! let app: Router = Router::new()
//!     .route("/notes", post(|| async { "saved" }))
//!     .layer(from_fn_with_state(1024 * 1024, owt_web::nul::refuse));
//! ```

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::Error;

/// The 400's body.
pub const MESSAGE: &str = "The request contains a NUL character, which text can't hold.";

/// Middleware body (`from_fn_with_state(max_body, owt_web::nul::refuse)`): see the
/// [module documentation](self). `max_body` is the largest body it reads.
pub async fn refuse(State(max_body): State<usize>, req: Request, next: Next) -> Response {
    if escaped(req.uri().path().as_bytes())
        || req.uri().query().is_some_and(|q| escaped(q.as_bytes()))
    {
        return Error::bad_request(MESSAGE).into_response();
    }
    let Some(kind) = Kind::of(&req) else {
        return next.run(req).await;
    };
    let sized = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
        .is_some_and(|n| n <= max_body);
    if !sized {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, max_body).await else {
        return Error::bad_request("The request body could not be read.").into_response();
    };
    let nul = match &kind {
        Kind::Form => bytes.contains(&0) || escaped(&bytes),
        Kind::Json => bytes.contains(&0) || json_escaped(&bytes),
        Kind::Multipart(boundary) => multipart_text_nul(&bytes, boundary),
    };
    if nul {
        return Error::bad_request(MESSAGE).into_response();
    }
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

enum Kind {
    Form,
    Json,
    Multipart(String),
}

impl Kind {
    fn of(req: &Request) -> Option<Self> {
        let ct = req.headers().get(header::CONTENT_TYPE)?.to_str().ok()?;
        let mime = ct.split(';').next()?.trim().to_ascii_lowercase();
        match mime.as_str() {
            "application/x-www-form-urlencoded" => Some(Self::Form),
            "multipart/form-data" => ct.split(';').skip(1).find_map(|p| {
                let (k, v) = p.split_once('=')?;
                k.trim()
                    .eq_ignore_ascii_case("boundary")
                    .then(|| Self::Multipart(v.trim().trim_matches('"').to_owned()))
            }),
            m if m == "application/json" || m.ends_with("+json") => Some(Self::Json),
            _ => None,
        }
    }
}

/// Whether percent-decoding `raw` yields a NUL: a `%00` escape. A `%` can't be a hex
/// digit of an escape before it, so every `%00` in the raw bytes decodes.
#[must_use]
pub fn escaped(raw: &[u8]) -> bool {
    raw.windows(3).any(|w| w == b"%00")
}

/// Whether a JSON text holds a `\u0000` escape. A backslash escape is two bytes (or
/// six for `\u`), so an escaped backslash before `u0000` is skipped whole.
fn json_escaped(raw: &[u8]) -> bool {
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' {
            if raw.get(i + 1) == Some(&b'u') && raw.get(i + 2..i + 6) == Some(b"0000".as_slice()) {
                return true;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    false
}

/// Whether a multipart body has a NUL byte in a part that is not a file.
fn multipart_text_nul(body: &[u8], boundary: &str) -> bool {
    let delimiter = format!("--{boundary}");
    let d = delimiter.as_bytes();
    let mut rest = body;
    while let Some(at) = find(rest, d) {
        rest = &rest[at + d.len()..];
        let end = find(rest, d).unwrap_or(rest.len());
        let part = &rest[..end];
        if let Some(split) = find(part, b"\r\n\r\n") {
            let (head, content) = (&part[..split], &part[split + 4..]);
            let head = String::from_utf8_lossy(head).to_ascii_lowercase();
            if !names_file(&head) && content.contains(&0) {
                return true;
            }
        }
    }
    false
}

/// Whether a part's lower-cased headers carry a `filename` (or `filename*`) parameter;
/// a field merely named `filename` is text.
fn names_file(head: &str) -> bool {
    head.split(';').any(|p| {
        let p = p.trim_start();
        p.starts_with("filename=") || p.starts_with("filename*=")
    })
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_found_and_lookalikes_left() {
        assert!(escaped(b"a=b%00c"));
        assert!(escaped(b"a=%0%000"));
        assert!(!escaped(b"a=%2500&b=%20"));
        assert!(json_escaped(br#"{"a":"x\u0000"}"#));
        assert!(!json_escaped(br#"{"a":"x\\u0000"}"#));
        assert!(json_escaped(br#"{"a":"x\\\u0000"}"#));
        assert!(!json_escaped(br#"{"a":"x\u000"#));
    }

    #[test]
    fn multipart_text_fields_refused_files_kept() {
        let body =
            b"--XX\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\0there\r\n--XX--\r\n";
        assert!(multipart_text_nul(body, "XX"));
        let file = b"--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.bin\"\r\n\r\n\0\0\r\n--XX\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--XX--\r\n";
        assert!(!multipart_text_nul(file, "XX"));
        let named =
            b"--XX\r\nContent-Disposition: form-data; name=\"filename\"\r\n\r\na\0b\r\n--XX--\r\n";
        assert!(
            multipart_text_nul(named, "XX"),
            "a text field named filename"
        );
        let star = b"--XX\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''x.bin\r\n\r\n\0\r\n--XX--\r\n";
        assert!(!multipart_text_nul(star, "XX"));
    }
}
