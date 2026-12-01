//! `request done` is INFO for a page and DEBUG for a probe, a static file or a response
//! marked quiet, unless that quiet response failed. Its own binary, as
//! `client_ip_log.rs` explains: tracing caches a callsite's interest.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::middleware::{from_fn, map_response};
use axum::routing::get;
use owt_web::assets::Assets;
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

/// The level of each `request done` line for `uri`.
async fn level(app: &Router, uri: &str) -> String {
    let buf = Buf::default();
    let writer = buf.clone();
    let sub = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(sub);
    let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
    app.clone().oneshot(req).await.unwrap();
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    let line = text
        .lines()
        .find(|l| l.contains("request done"))
        .unwrap_or_else(|| panic!("no request done line for {uri}: {text}"));
    if line.contains(" INFO ") {
        "INFO".into()
    } else if line.contains("DEBUG") {
        "DEBUG".into()
    } else {
        panic!("unexpected level: {line}")
    }
}

#[tokio::test]
async fn probes_static_files_and_marked_routes_are_debug_unless_they_fail() {
    let dir = std::env::temp_dir().join(format!("owt-web-request-log-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("css")).unwrap();
    std::fs::write(dir.join("css/app.css"), "body{}").unwrap();
    let assets = Assets::new(dir.clone(), "/static");
    let routes = Router::new()
        .route("/", get(|| async { "home" }))
        .route("/healthz", get(owt_web::healthz))
        .route("/readyz", get(|| async { StatusCode::SERVICE_UNAVAILABLE }))
        .route(
            "/metrics",
            get(|| async { "" }).layer(map_response(owt_web::trace::quiet)),
        );
    let app = assets
        .mount(routes)
        .layer(from_fn(owt_web::trace::request_span));

    assert_eq!(level(&app, "/").await, "INFO");
    assert_eq!(level(&app, "/healthz").await, "DEBUG");
    assert_eq!(level(&app, "/metrics").await, "DEBUG");
    assert_eq!(level(&app, "/static/css/app.css").await, "DEBUG");
    assert_eq!(
        level(&app, "/static/css/gone.css").await,
        "INFO",
        "a missing file stays INFO"
    );
    assert_eq!(
        level(&app, "/readyz").await,
        "INFO",
        "a failing probe stays INFO"
    );
    let _ = std::fs::remove_dir_all(dir);
}
