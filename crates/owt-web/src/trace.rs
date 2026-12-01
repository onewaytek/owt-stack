//! One INFO span per request, so every line a handler logs says which request it
//! belongs to without saying what the request carried.
//!
//! [`request_span`] opens the span `request` with `method`, `route` and `request_id`,
//! and, when the response is ready, logs one INFO event `request done` inside it with
//! `status` and `latency_ms`, so a plain log line says how each request ended, including ones that
//! logged nothing else. `route` is the matched route
//! template ([`MatchedPath`], e.g. `/login/link/{token}`), never the concrete path or
//! the query, so a token or an id in the URL never reaches the log; a request that
//! matched no route logs `route=unmatched`. `request_id` is generated for each request
//! (16 hex digits), answered as the `x-request-id` header and kept in the request's
//! extensions as [`RequestId`], so an error page can show it to quote. A client's own
//! `x-request-id` is not trusted and is replaced.
//!
//! `request done` is DEBUG instead for a quiet response that succeeded (status below
//! 400): the probes (routes `/healthz` and `/readyz`), [`Assets`](crate::assets::Assets)'
//! static files, and any response an app marks with [`Quiet`] (the middleware
//! [`quiet`]), so the INFO log is not one line per probe and stylesheet. A quiet
//! route that fails (a 404 for a file, a 503 from `/readyz`) stays INFO.
//!
//! Mount it with `Router::layer`, which runs it after routing, where [`MatchedPath`]
//! is known; a layer wrapped around the router from outside sees no route.
//!
//! ```no_run
//! use axum::{Router, middleware::from_fn, routing::get};
//!
//! let app: Router = Router::new()
//!     .route("/items/{id}", get(|| async { "item" }))
//!     .layer(from_fn(owt_web::trace::request_span));
//! ```
//!
//! It replaces `tower_http::trace::TraceLayer::new_for_http()`, whose span is DEBUG
//! and records the whole URI: enabling `tower_http=debug` in a deployment writes every
//! token and query string to the log.

use std::fmt::Write as _;
use std::time::Instant;

use axum::extract::{MatchedPath, Request};
use axum::http::HeaderValue;
use axum::middleware::Next;
use axum::response::Response;
use tracing::Instrument as _;

/// The response header carrying the request id.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Routes whose successful `request done` line is DEBUG: the probes.
pub const QUIET_ROUTES: [&str; 2] = ["/healthz", "/readyz"];

/// In a response's extensions: [`request_span`] logs its `request done` at DEBUG when
/// the status is below 400. [`quiet`] inserts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quiet;

/// Middleware body (`axum::middleware::map_response(owt_web::trace::quiet)`): marks
/// each response of the routes it wraps [`Quiet`].
///
/// ```no_run
/// use axum::{Router, middleware::map_response, routing::get};
///
/// let app: Router = Router::new()
///     .route("/metrics", get(|| async { "" }).layer(map_response(owt_web::trace::quiet)))
///     .layer(axum::middleware::from_fn(owt_web::trace::request_span));
/// ```
#[expect(clippy::unused_async, reason = "map_response takes an async fn")]
pub async fn quiet(mut res: Response) -> Response {
    res.extensions_mut().insert(Quiet);
    res
}

/// The id [`request_span`] gave this request, in the request's extensions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestId(pub String);

impl RequestId {
    fn generate() -> Self {
        let n: u64 = rand::random();
        let mut s = String::with_capacity(16);
        let _ = write!(s, "{n:016x}");
        Self(s)
    }
}

/// Middleware body: see the [module documentation](self).
pub async fn request_span(mut req: Request, next: Next) -> Response {
    let id = RequestId::generate();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str)
        .to_owned();
    let span = tracing::info_span!(
        "request",
        method = %req.method(),
        route = %route,
        request_id = %id.0,
    );
    req.extensions_mut().insert(id.clone());
    let started = Instant::now();
    let mut resp = next.run(req).instrument(span.clone()).await;
    let status = resp.status().as_u16();
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    // An event, not span fields: nothing prints a span's fields when it closes, and with
    // OTLP the event travels as an event of the span, so the pair is exported once.
    // Inside the span, the formatter prints method, route and request id with it.
    let quiet = status < 400
        && (QUIET_ROUTES.contains(&route.as_str()) || resp.extensions().get::<Quiet>().is_some());
    span.in_scope(|| {
        if quiet {
            tracing::debug!(status, latency_ms, "request done");
        } else {
            tracing::info!(status, latency_ms, "request done");
        }
    });
    if let Ok(v) = HeaderValue::from_str(&id.0) {
        resp.headers_mut().insert(REQUEST_ID_HEADER, v);
    }
    resp
}
