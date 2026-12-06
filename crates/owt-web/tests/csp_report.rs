//! `Csp::report_to`: the headers it adds, and the report route as `Stack` mounts it:
//! both formats, the body cap, the rate limit, and what reaches the log. Its own
//! binary, as `client_ip_log.rs` explains: tracing caches a callsite's interest, and
//! every test here installs a subscriber.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use owt_web::csp_report::{BODY_BYTES, PER_MINUTE};
use owt_web::headers::Csp;
use owt_web::session::Sessions;
use owt_web::stack::Stack;
use tower::ServiceExt;

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Buf {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

fn subscriber(buf: &Buf) -> impl tracing::Subscriber + Send + Sync {
    let writer = buf.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish()
}

fn app(csp: Csp) -> Router {
    let sessions = Sessions::<()>::new(
        cookie::Key::generate(),
        "session",
        Duration::from_secs(3600),
        false,
    );
    Stack::new(sessions)
        .csp(csp)
        .apply(Router::new().route("/", get(|| async { "home" })))
}

async fn post(app: &Router, content_type: &str, body: impl Into<Body>) -> StatusCode {
    let req = Request::post("/csp-reports")
        .header("content-type", content_type)
        // What a browser's report upload looks like to the cross-origin check.
        .header("sec-fetch-site", "cross-site")
        .header("origin", "null")
        .body(body.into())
        .unwrap();
    app.clone().oneshot(req).await.unwrap().status()
}

const LEGACY: &str = r#"{"csp-report": {
    "document-uri": "https://app.test/account/settings?email=ann@private.test",
    "violated-directive": "script-src 'self' 'nonce-abc'",
    "effective-directive": "script-src-elem",
    "blocked-uri": "https://evil.test/steal.js?session=SECRET-TOKEN",
    "disposition": "enforce",
    "script-sample": "SECRET-SAMPLE"
}}"#;

const BATCH: &str = r#"[
  {"type": "csp-violation", "age": 1, "url": "https://app.test/p?q=SECRET-Q",
   "user_agent": "x", "body": {
     "documentURL": "https://app.test/reset/AbCdEfGhIjKlMnOpQrSt?q=SECRET-Q",
     "effectiveDirective": "style-src-attr",
     "blockedURL": "inline",
     "disposition": "report",
     "sample": "SECRET-SAMPLE",
     "referrer": "https://elsewhere.test/SECRET-REF"
  }}
]"#;

#[tokio::test]
async fn the_policy_names_the_endpoint_enforced_and_report_only() {
    for report_only in [false, true] {
        let app = app(Csp::new()
            .report_only(report_only)
            .report_to("/csp-reports"));
        let res = app
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let name = if report_only {
            "content-security-policy-report-only"
        } else {
            "content-security-policy"
        };
        let policy = res.headers()[name].to_str().unwrap();
        assert!(policy.contains("; report-uri /csp-reports"), "{policy}");
        assert!(policy.ends_with("; report-to csp"), "{policy}");
        assert_eq!(
            res.headers()["reporting-endpoints"],
            r#"csp="/csp-reports""#
        );
    }
}

#[tokio::test]
async fn without_report_to_there_is_no_endpoint_and_no_route() {
    let app = app(Csp::new());
    let res = app
        .clone()
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(
        !res.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("report")
    );
    assert!(res.headers().get("reporting-endpoints").is_none());
    // No route: the post meets the cross-origin check like any other page.
    assert_eq!(
        post(&app, "application/csp-report", LEGACY).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn both_formats_log_a_sanitized_line_and_nothing_else() {
    let buf = Buf::default();
    let _guard = tracing::subscriber::set_default(subscriber(&buf));
    let app = app(Csp::new().report_to("/csp-reports"));
    assert_eq!(
        post(&app, "application/csp-report", LEGACY).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        post(&app, "application/reports+json; charset=utf-8", BATCH).await,
        StatusCode::NO_CONTENT
    );
    let log = buf.text();
    assert_eq!(
        log.matches("content security policy violation").count(),
        2,
        "{log}"
    );
    assert!(log.contains("directive=script-src-elem"), "{log}");
    assert!(log.contains("blocked=https://evil.test "), "{log}");
    assert!(log.contains("document=/account/settings "), "{log}");
    assert!(log.contains("disposition=\"enforce\""), "{log}");
    assert!(log.contains("directive=style-src-attr"), "{log}");
    assert!(log.contains("blocked=inline"), "{log}");
    assert!(log.contains("document=/reset/{masked}"), "{log}");
    assert!(log.contains("disposition=\"report\""), "{log}");
    for secret in ["SECRET", "ann@private.test", "steal.js", "elsewhere.test"] {
        assert!(!log.contains(secret), "{secret} reached the log: {log}");
    }
}

#[tokio::test]
async fn other_types_oversized_bodies_and_bad_json_are_refused() {
    let buf = Buf::default();
    let _guard = tracing::subscriber::set_default(subscriber(&buf));
    let app = app(Csp::new().report_to("/csp-reports"));
    assert_eq!(
        post(&app, "text/plain", LEGACY).await,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    let huge = format!(
        r#"{{"csp-report": {{"script-sample": "{}"}}}}"#,
        "x".repeat(BODY_BYTES)
    );
    assert_eq!(
        post(&app, "application/csp-report", huge).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        post(&app, "application/json", "{not json").await,
        StatusCode::BAD_REQUEST
    );
    assert!(!buf.text().contains("violation"), "{}", buf.text());
}

fn legacy_at(document: &str) -> String {
    format!(
        r#"{{"csp-report": {{"document-uri": "{document}", "effective-directive": "img-src",
        "blocked-uri": "https://cdn.test/x.png", "disposition": "enforce"}}}}"#
    )
}

#[tokio::test]
async fn numbered_segments_are_masked_and_an_app_masker_masks_more() {
    const ROUTE_WORDS: &[&str] = &["clients", "notes"];
    let buf = Buf::default();
    let _guard = tracing::subscriber::set_default(subscriber(&buf));
    let plain = app(Csp::new().report_to("/csp-reports"));
    let body = legacy_at("https://app.test/clients/42/notes/smith?name=SECRET#SECRET");
    assert_eq!(
        post(&plain, "application/csp-report", body.clone()).await,
        StatusCode::NO_CONTENT
    );
    let strict = app(Csp::new()
        .mask_with(|seg| !ROUTE_WORDS.contains(&seg))
        .report_to("/csp-reports"));
    assert_eq!(
        post(&strict, "application/csp-report", body).await,
        StatusCode::NO_CONTENT
    );
    let log = buf.text();
    assert!(
        log.contains("document=/clients/{masked}/notes/smith "),
        "{log}"
    );
    assert!(
        log.contains("document=/clients/{masked}/notes/{masked} "),
        "{log}"
    );
    assert!(!log.contains("/42") && !log.contains("SECRET"), "{log}");
}

#[tokio::test]
async fn a_body_just_under_the_cap_is_accepted_however_much_masking_grows_it() {
    let buf = Buf::default();
    let _guard = tracing::subscriber::set_default(subscriber(&buf));
    let app = app(Csp::new().report_to("/csp-reports"));
    // One-digit segments: each becomes `{masked}`, eight times its length.
    let segments = "/7".repeat(BODY_BYTES / 2);
    let mut body = legacy_at(&format!("https://app.test{segments}"));
    while body.len() > BODY_BYTES {
        body = body.replacen("/7", "", 1);
    }
    assert!(body.len() > BODY_BYTES - 2, "{}", body.len());
    assert_eq!(
        post(&app, "application/csp-report", body).await,
        StatusCode::NO_CONTENT
    );
    assert!(
        buf.text().contains("document=/{masked}/{masked}"),
        "{}",
        buf.text()
    );
}

#[tokio::test]
async fn a_client_over_its_budget_gets_429() {
    let buf = Buf::default();
    let _guard = tracing::subscriber::set_default(subscriber(&buf));
    let app = app(Csp::new().report_to("/csp-reports"));
    for _ in 0..PER_MINUTE {
        assert_eq!(
            post(&app, "application/csp-report", LEGACY).await,
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(
        post(&app, "application/csp-report", LEGACY).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    let logged = buf
        .text()
        .matches("content security policy violation")
        .count();
    assert_eq!(logged, PER_MINUTE as usize);
}

#[test]
#[should_panic(expected = "CSP report path")]
fn a_report_path_that_could_break_the_header_panics() {
    let _ = Csp::new().report_to("/r\"; script-src *");
}

#[test]
fn a_report_path_on_another_origin_or_with_dot_segments_panics() {
    for path in ["//evil.test/r", "/a/../b", "/./r", "r"] {
        let caught = std::panic::catch_unwind(|| Csp::new().report_to(path));
        assert!(caught.is_err(), "{path} was accepted");
    }
}
