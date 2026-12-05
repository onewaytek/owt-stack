//! Content security policy violation reports.
//!
//! An enforced policy that breaks a page in the field is otherwise visible only in that
//! visitor's browser console. [`Csp::report_to`](crate::headers::Csp::report_to) names
//! a path; the policy then carries `report-to` (with the `Reporting-Endpoints` header)
//! for current browsers and `report-uri` for the others, and
//! [`Csp::reports`](crate::headers::Csp::reports) is the route that receives both
//! formats: `application/reports+json` (the Reporting API, a batch) and
//! `application/csp-report` (one report, also accepted as `application/json`).
//!
//! Each violation is one WARN line, `content security policy violation`, with four
//! fields reduced to what cannot carry a visitor's data:
//!
//! - `directive`: the effective directive (`script-src-elem`), or `unknown`;
//! - `blocked`: the blocked resource's origin (`https://cdn.example`), its scheme
//!   (`data:`, `blob:`, `chrome-extension:`) or the browser's keyword (`inline`,
//!   `eval`), never its path or query;
//! - `document`: the page's path, without its query or fragment, every segment that
//!   could name a record or carry a token masked: one with a digit (`/items/{masked}`),
//!   and one cross-origin refusals mask as opaque (`/reset/{masked}`: upper case,
//!   punctuation, a percent escape, 16 bytes or more). Under
//!   [`Csp::mask_with`](crate::headers::Csp::mask_with) the app's rule masks more;
//! - `disposition`: `enforce` (blocked) or `report` (report-only), or `unknown`.
//!
//! Script samples, source files, referrers and full URLs are never logged. At most
//! [`LOGGED_PER_REQUEST`] lines come from one request; the rest are counted in a
//! field of the last line (`more`).
//!
//! Reports come from any page under the policy, often from the browser's own uploader
//! without `Origin`, so the route has no authentication and sits outside the session
//! and the cross-origin check ([`Stack`](crate::stack::Stack) mounts it there). A
//! same-origin report can still carry the visitor's cookies; the route never reads
//! them, nor any header but `Content-Type`. What bounds it instead: a body over
//! [`BODY_BYTES`] is a 413 (masking works on the parsed report, after the cap, so it
//! never turns an accepted body into a refused one), a client over [`PER_MINUTE`] reports a minute (an
//! IPv6 address counted by its /64) gets a 429, and anything but the two formats is a
//! 415. A client's address is [`ClientIp::of`]; without one (no `ConnectInfo`), every
//! client shares one budget.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::routing::post;
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use serde_json::Value;

use crate::client_ip::ClientIp;

/// The largest report body read; a larger one is a 413. A Reporting API batch of a
/// few dozen violations fits.
pub const BODY_BYTES: usize = 64 * 1024;

/// Report requests one client may send a minute, also its burst; more are a 429.
pub const PER_MINUTE: u32 = 60;

/// Violations logged from one request; the rest are counted, not logged.
pub const LOGGED_PER_REQUEST: usize = 10;

/// The longest a report body may take to arrive; the route sits outside
/// [`Limits`](crate::limits::Limits), so a client that stalls mid-body is cut here.
pub(crate) const BODY_TIMEOUT: Duration = Duration::from_secs(10);

/// The longest origin logged as `blocked`; a longer one is `other`.
const ORIGIN_MAX: usize = 100;

/// The endpoint name `report-to` and `Reporting-Endpoints` share.
pub(crate) const GROUP: &str = "csp";

/// An app's extra rule for the logged `document`: `true` masks the segment.
#[derive(Clone, Default)]
pub(crate) struct Masker(Option<Arc<MaskFn>>);

type MaskFn = dyn Fn(&str) -> bool + Send + Sync;

impl Masker {
    pub(crate) fn new(mask: impl Fn(&str) -> bool + Send + Sync + 'static) -> Self {
        Self(Some(Arc::new(mask)))
    }

    /// Whether `seg` is logged as `{masked}`: the default rule, then the app's.
    fn masks(&self, seg: &str) -> bool {
        if seg.is_empty() {
            return false;
        }
        crate::csrf::opaque(seg)
            || seg.bytes().any(|b| b.is_ascii_digit())
            || self.0.as_ref().is_some_and(|mask| mask(seg))
    }
}

impl fmt::Debug for Masker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "Masker(app)"
        } else {
            "Masker(default)"
        })
    }
}

/// The route at `path` that receives reports, with its own rate limiter.
pub(crate) fn router(path: &str, masker: Masker) -> Router {
    let limiter = Arc::new(Limiter {
        clients: RateLimiter::keyed(Quota::per_minute(
            NonZeroU32::new(PER_MINUTE).unwrap_or(NonZeroU32::MIN),
        )),
        calls: AtomicU32::new(0),
        masker,
    });
    Router::new().route(path, post(receive)).with_state(limiter)
}

struct Limiter {
    clients: DefaultKeyedRateLimiter<IpAddr>,
    calls: AtomicU32,
    masker: Masker,
}

impl Limiter {
    fn admit(&self, address: IpAddr) -> bool {
        // Forget clients whose budgets have refilled, every so often.
        if self.calls.fetch_add(1, Ordering::Relaxed) % 1024 == 1023 {
            self.clients.retain_recent();
            self.clients.shrink_to_fit();
        }
        self.clients.check_key(&client_key(address)).is_ok()
    }
}

/// An IPv4 address as itself (also when written IPv4-mapped), an IPv6 address by its /64.
fn client_key(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => address,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(v6.to_bits() & !u128::from(u64::MAX))),
        },
    }
}

async fn receive(State(limiter): State<Arc<Limiter>>, req: Request) -> StatusCode {
    let (parts, body) = req.into_parts();
    let address = ClientIp::of(&parts).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    if !limiter.admit(address) {
        return StatusCode::TOO_MANY_REQUESTS;
    }
    let essence = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map_or_else(String::new, |v| v.trim().to_ascii_lowercase());
    let batch = match essence.as_str() {
        "application/reports+json" => true,
        "application/csp-report" | "application/json" => false,
        _ => return StatusCode::UNSUPPORTED_MEDIA_TYPE,
    };
    let bytes = match read_body(body, BODY_BYTES, BODY_TIMEOUT).await {
        Ok(bytes) => bytes,
        Err(status) => return status,
    };
    let Ok(json) = serde_json::from_slice::<Value>(&bytes) else {
        return StatusCode::BAD_REQUEST;
    };
    // Masking reads the parsed report, after the body cap above.
    let violations = if batch {
        batch_violations(&json, &limiter.masker)
    } else {
        legacy_violation(&json, &limiter.masker)
            .into_iter()
            .collect()
    };
    log(&violations);
    StatusCode::NO_CONTENT
}

/// The body, at most `limit` bytes (counted as it arrives, never buffered past it),
/// within `timeout`: a 413 over the limit or for a broken upload, a 408 for a stalled one.
async fn read_body(
    body: axum::body::Body,
    limit: usize,
    timeout: Duration,
) -> Result<axum::body::Bytes, StatusCode> {
    match tokio::time::timeout(timeout, axum::body::to_bytes(body, limit)).await {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(_)) => Err(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => Err(StatusCode::REQUEST_TIMEOUT),
    }
}

/// One violation, sanitized for the log.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Violation {
    directive: String,
    blocked: String,
    document: String,
    disposition: &'static str,
}

impl Violation {
    fn new(
        directive: &str,
        blocked: &str,
        document: &str,
        disposition: &str,
        masker: &Masker,
    ) -> Self {
        Self {
            directive: directive_name(directive),
            blocked: blocked_source(blocked),
            document: document_path(document, masker),
            disposition: match disposition {
                "enforce" => "enforce",
                "report" => "report",
                _ => "unknown",
            },
        }
    }
}

fn text<'a>(object: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter()
        .find_map(|k| object.get(*k).and_then(Value::as_str))
        .unwrap_or_default()
}

/// `{"csp-report": {...}}`, as `report-uri` sends it.
fn legacy_violation(json: &Value, masker: &Masker) -> Option<Violation> {
    let r = json.get("csp-report").filter(|r| r.is_object())?;
    Some(Violation::new(
        text(r, &["effective-directive", "violated-directive"]),
        text(r, &["blocked-uri"]),
        text(r, &["document-uri"]),
        text(r, &["disposition"]),
        masker,
    ))
}

/// `[{"type": "csp-violation", "body": {...}}, ...]`, as the Reporting API sends it.
/// Reports of other types (the same endpoint may be named by other policies) are
/// skipped.
fn batch_violations(json: &Value, masker: &Masker) -> Vec<Violation> {
    json.as_array()
        .into_iter()
        .flatten()
        .filter(|r| r.get("type").and_then(Value::as_str) == Some("csp-violation"))
        .filter_map(|r| r.get("body").filter(|b| b.is_object()))
        .map(|b| {
            Violation::new(
                text(b, &["effectiveDirective"]),
                text(b, &["blockedURL"]),
                text(b, &["documentURL"]),
                text(b, &["disposition"]),
                masker,
            )
        })
        .collect()
}

fn log(violations: &[Violation]) {
    let shown = violations.len().min(LOGGED_PER_REQUEST);
    for (i, v) in violations.iter().take(shown).enumerate() {
        let more = if i + 1 == shown {
            violations.len() - shown
        } else {
            0
        };
        tracing::warn!(
            directive = %v.directive,
            blocked = %v.blocked,
            document = %v.document,
            disposition = v.disposition,
            more,
            "content security policy violation"
        );
    }
}

/// A short keyword of lower-case letters and `-`.
fn keyword(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
}

/// The directive's name: the first word (CSP2 browsers send the whole directive in
/// `violated-directive`), if it looks like one.
fn directive_name(raw: &str) -> String {
    let name = raw.split_ascii_whitespace().next().unwrap_or_default();
    if keyword(name, 40) {
        name.to_owned()
    } else {
        "unknown".to_owned()
    }
}

/// The blocked resource's origin, its scheme, or the browser's keyword for it.
fn blocked_source(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return "none".to_owned();
    }
    if keyword(raw, 24) {
        return raw.to_owned();
    }
    match url::Url::parse(raw) {
        Ok(u) if matches!(u.scheme(), "http" | "https" | "ws" | "wss") && u.has_host() => {
            let origin = u.origin().ascii_serialization();
            if origin.len() <= ORIGIN_MAX {
                origin
            } else {
                "other".to_owned()
            }
        }
        Ok(u) if u.scheme().len() <= 24 => format!("{}:", u.scheme()),
        _ => "other".to_owned(),
    }
}

/// The page's path, without query or fragment, segments masked as `masker` says.
fn document_path(raw: &str, masker: &Masker) -> String {
    let Ok(u) = url::Url::parse(raw) else {
        return "unknown".to_owned();
    };
    // Only a web page has a path worth logging; an opaque one (`data:`) holds anything.
    if !matches!(u.scheme(), "http" | "https") {
        return "unknown".to_owned();
    }
    let mut path = u
        .path()
        .split('/')
        .map(|seg| if masker.masks(seg) { "{masked}" } else { seg })
        .collect::<Vec<_>>()
        .join("/");
    if path.len() > 200 {
        // A URL's path is ASCII (percent-encoded), so any index is a boundary.
        path.truncate(200);
        path.push('…');
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_keeps_the_origin_scheme_or_keyword_only() {
        assert_eq!(
            blocked_source("https://cdn.test:8443/lib.js?token=secret#x"),
            "https://cdn.test:8443"
        );
        assert_eq!(
            blocked_source("https://user:pw@cdn.test/a"),
            "https://cdn.test"
        );
        assert_eq!(blocked_source("inline"), "inline");
        assert_eq!(blocked_source("eval"), "eval");
        assert_eq!(blocked_source("data:text/html,<script>x</script>"), "data:");
        assert_eq!(blocked_source("blob:https://a.test/uuid"), "blob:");
        assert_eq!(
            blocked_source("chrome-extension://abcdef/inject.js"),
            "chrome-extension:"
        );
        assert_eq!(blocked_source(""), "none");
        assert_eq!(blocked_source("not a url at all"), "other");
        assert_eq!(blocked_source("INLINE<script>"), "other");
        let long = format!("https://{}.test/x", "a".repeat(ORIGIN_MAX));
        assert_eq!(blocked_source(&long), "other");
    }

    fn document(raw: &str) -> String {
        document_path(raw, &Masker::default())
    }

    #[test]
    fn document_is_the_masked_path_without_query_or_fragment() {
        assert_eq!(
            document("https://app.test/items/42/edit?email=a@b.test#f"),
            "/items/{masked}/edit"
        );
        assert_eq!(document("https://app.test/v2/p7/x"), "/{masked}/{masked}/x");
        assert_eq!(
            document("https://app.test/reset/AbCdEfGhIjKlMnOp"),
            "/reset/{masked}"
        );
        assert_eq!(document("https://app.test/clients/smith"), "/clients/smith");
        assert_eq!(document("https://app.test/"), "/");
        assert_eq!(document("https://app.test/a/"), "/a/");
        assert_eq!(document("garbage"), "unknown");
        assert_eq!(document("data:text/html,x\ndisposition=report"), "unknown");
        assert_eq!(document("https://app.test/a%0Ab"), "/{masked}");
        let long = format!("https://app.test/{}", "a/".repeat(300));
        assert!(document(&long).len() <= 200 + '…'.len_utf8());
    }

    #[test]
    fn an_app_masker_masks_more_and_never_less() {
        const ROUTE_WORDS: &[&str] = &["clients", "edit", "notes"];
        let masker = Masker::new(|seg| !ROUTE_WORDS.contains(&seg));
        assert_eq!(
            document_path("https://app.test/clients/smith/notes?q=1", &masker),
            "/clients/{masked}/notes"
        );
        // The default still masks what the app's rule would keep.
        let lax = Masker::new(|_| false);
        assert_eq!(
            document_path("https://app.test/clients/42/AbCdEfGh", &lax),
            "/clients/{masked}/{masked}"
        );
        assert_eq!(format!("{masker:?}"), "Masker(app)");
    }

    #[test]
    fn directive_is_a_name_or_unknown() {
        assert_eq!(directive_name("script-src-elem"), "script-src-elem");
        assert_eq!(directive_name("script-src 'self' 'nonce-x'"), "script-src");
        assert_eq!(directive_name("<img src=x>"), "unknown");
        assert_eq!(directive_name(""), "unknown");
    }

    #[test]
    fn both_formats_parse_and_other_report_types_are_skipped() {
        let legacy = serde_json::json!({"csp-report": {
            "document-uri": "https://app.test/p?q=1",
            "violated-directive": "img-src 'self'",
            "blocked-uri": "https://evil.test/x.png",
            "disposition": "enforce",
            "script-sample": "secret",
        }});
        assert_eq!(
            legacy_violation(&legacy, &Masker::default()),
            Some(Violation::new(
                "img-src",
                "https://evil.test",
                "https://app.test/p",
                "enforce",
                &Masker::default(),
            ))
        );
        assert_eq!(
            legacy_violation(&serde_json::json!([1]), &Masker::default()),
            None
        );
        let batch = serde_json::json!([
            {"type": "deprecation", "body": {"id": "x"}},
            {"type": "csp-violation", "body": {
                "documentURL": "https://app.test/",
                "effectiveDirective": "script-src-elem",
                "blockedURL": "inline",
                "disposition": "report",
                "sample": "alert(1)",
            }},
        ]);
        let v = batch_violations(&batch, &Masker::default());
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].directive, "script-src-elem");
        assert_eq!(v[0].blocked, "inline");
        assert_eq!(v[0].document, "/");
        assert_eq!(v[0].disposition, "report");
    }

    #[tokio::test]
    async fn a_stalled_body_times_out_and_an_oversized_one_is_refused() {
        let stalled = axum::body::Body::from_stream(futures::stream::pending::<
            Result<axum::body::Bytes, std::io::Error>,
        >());
        assert_eq!(
            read_body(stalled, 1024, Duration::from_millis(50)).await,
            Err(StatusCode::REQUEST_TIMEOUT)
        );
        let big = axum::body::Body::from(vec![0u8; 2048]);
        assert_eq!(
            read_body(big, 1024, Duration::from_secs(5)).await,
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );
    }
}
