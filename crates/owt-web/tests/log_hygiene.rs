//! What reaches the log from a failing request: a database error's code and constraint,
//! never the row's values; the request's method, route template and id, never its
//! path or query. Its own binary, as `client_ip_log.rs` explains: tracing caches a
//! callsite's interest, and every test here installs a subscriber.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::middleware::from_fn;
use axum::response::IntoResponse;
use axum::routing::get;
use owt_web::Error;
use sqlx::{Connection, PgConnection};
use tower::ServiceExt;

const SECRET: &str = "ann.example@private.test";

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

async fn connect() -> Option<PgConnection> {
    let url = std::env::var("DATABASE_URL").ok()?;
    Some(
        PgConnection::connect(&url)
            .await
            .expect("DATABASE_URL connects"),
    )
}

/// A unique violation (`Key (email)=(…)`), a check violation (`Failing row contains
/// (…)`) and a cast whose message quotes the value, each through `Error::Db` and
/// through `Error::Internal` wrappers.
#[tokio::test]
async fn a_database_error_logs_its_code_not_the_row() {
    let Some(mut db) = connect().await else {
        return;
    };
    sqlx::query(
        "CREATE TEMP TABLE members (
            email text CONSTRAINT members_email_key UNIQUE,
            note text CONSTRAINT members_note_short CHECK (length(note) < 3)
        )",
    )
    .execute(&mut db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO members (email) VALUES ($1)")
        .bind(SECRET)
        .execute(&mut db)
        .await
        .unwrap();
    let [unique, check, cast] = failures(&mut db).await;
    // The data is there to leak: `Debug` carries it.
    assert!(format!("{unique:?}").contains(SECRET));
    assert!(format!("{check:?}").contains(SECRET));
    assert!(cast.to_string().contains(SECRET));

    let buf = Buf::default();
    let _guard = tracing::subscriber::set_default(subscriber(&buf));
    let stringified = failures(&mut db).await;
    let chained = failures(&mut db).await;
    for err in stringified {
        let text = err.to_string();
        let wrapped = Error::Internal(anyhow::anyhow!("saving a member: {text}"));
        assert_eq!(
            wrapped.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
    for err in chained {
        let wrapped = Error::Internal(anyhow::Error::new(err).context("saving a member"));
        assert_eq!(
            wrapped.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
    for e in [unique, check, cast] {
        assert_eq!(
            Error::Db(e).into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
    let out = buf.text();
    assert!(!out.contains(SECRET), "{out}");
    assert!(!out.contains("private.test"), "{out}");
    for want in [
        "code=23505",
        "constraint=members_email_key",
        "kind=UniqueViolation",
        "code=23514",
        "constraint=members_note_short",
        "code=22P02",
        "saving a member",
        "table=members",
    ] {
        assert!(out.contains(want), "{want} missing: {out}");
    }
}

async fn failures(db: &mut PgConnection) -> [sqlx::Error; 3] {
    let unique = sqlx::query("INSERT INTO members (email) VALUES ($1)")
        .bind(SECRET)
        .execute(&mut *db)
        .await
        .unwrap_err();
    let check = sqlx::query("INSERT INTO members (email, note) VALUES ('x', $1)")
        .bind(SECRET)
        .execute(&mut *db)
        .await
        .unwrap_err();
    let cast = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT '{SECRET}'::uuid")))
        .execute(&mut *db)
        .await
        .unwrap_err();
    [unique, check, cast]
}

#[tokio::test]
async fn a_request_logs_its_route_template_and_id() {
    let app = Router::new()
        .route(
            "/login/link/{token}",
            get(|| async {
                tracing::info!("inside the handler");
                Error::Internal(anyhow::anyhow!("it broke"))
            }),
        )
        .layer(from_fn(owt_web::trace::request_span));
    let buf = Buf::default();
    let _guard = tracing::subscriber::set_default(subscriber(&buf));
    let res = app
        .oneshot(
            Request::get("/login/link/tok-s3cr3t?next=q-s3cr3t")
                .header("x-request-id", "client-chosen")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let id = res.headers()["x-request-id"].to_str().unwrap().to_owned();
    assert_eq!(id.len(), 16, "{id}");
    let out = buf.text();
    assert!(!out.contains("s3cr3t"), "{out}");
    assert!(!out.contains("client-chosen"), "{out}");
    for line in out.lines() {
        assert!(line.contains("request{"), "no span: {line}");
        assert!(line.contains("method=GET"), "{line}");
        assert!(line.contains("route=/login/link/{token}"), "{line}");
        assert!(line.contains(&format!("request_id={id}")), "{line}");
    }
    assert!(out.contains("inside the handler"), "{out}");
    assert!(out.contains("request failed"), "{out}");
}

#[tokio::test]
async fn an_unmatched_request_logs_no_path() {
    let app = Router::new()
        .route("/", get(|| async { "home" }))
        .fallback(|| async {
            tracing::warn!("no such page");
            Error::NotFound
        })
        .layer(from_fn(owt_web::trace::request_span));
    let buf = Buf::default();
    let _guard = tracing::subscriber::set_default(subscriber(&buf));
    let res = app
        .oneshot(Request::get("/private/42").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let out = buf.text();
    assert!(out.contains("route=unmatched"), "{out}");
    assert!(!out.contains("/private/42"), "{out}");
}

#[tokio::test]
async fn readyz_answers_from_the_database() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let buf = Buf::default();
    let _guard = tracing::subscriber::set_default(subscriber(&buf));
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let app: Router = Router::new().route("/readyz", owt_web::readyz(pool.clone()));
    let get = || Request::get("/readyz").body(Body::empty()).unwrap();
    assert_eq!(
        app.clone().oneshot(get()).await.unwrap().status(),
        StatusCode::OK
    );
    // A closed pool fails, quietly: one warning, not one per probe.
    pool.close().await;
    let app: Router = Router::new().route("/readyz", owt_web::readyz(pool));
    for _ in 0..3 {
        assert_eq!(
            app.clone().oneshot(get()).await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    let out = buf.text();
    assert_eq!(out.matches("not ready").count(), 1, "{out}");
}

#[tokio::test]
async fn readyz_counts_a_busy_pool_as_ready() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let buf = Buf::default();
    let _guard = tracing::subscriber::set_default(subscriber(&buf));
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    // The only connection is in use, so the probe cannot take one in time.
    let held = pool.acquire().await.unwrap();
    let app: Router = Router::new().route("/readyz", owt_web::readyz(pool.clone()));
    let get = || Request::get("/readyz").body(Body::empty()).unwrap();
    let resp = app.clone().oneshot(get()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let out = buf.text();
    assert_eq!(out.matches("busy").count(), 1, "{out}");
    drop(held);
}

/// A handler's panic payload (here an `expect` on a unique violation's `Debug`) reaches
/// neither the log nor the 500's body; the ERROR line carries the request's span.
#[tokio::test]
async fn a_panic_logs_no_payload() {
    use axum::response::Html;
    use owt_web::session::Sessions;
    use owt_web::stack::Stack;

    #[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
    struct Data;

    fn boom() -> bool {
        std::hint::black_box(true)
    }

    let routes = Router::new().route(
        "/boom",
        get(|| async {
            // An `expect`-shaped payload: the error's `Debug`, quoting the row.
            assert!(
                !boom(),
                "insert: PgDatabaseError {{ detail: \"Key (email)=({SECRET})\" }}"
            );
            Html("unreachable")
        }),
    );
    let sessions: Sessions<Data> = Sessions::new(
        cookie::Key::generate(),
        "session",
        std::time::Duration::from_secs(3600),
        false,
    );
    let app = Stack::new(sessions).apply(routes);
    let buf = Buf::default();
    let _guard = tracing::subscriber::set_default(subscriber(&buf));
    let res = app
        .oneshot(Request::get("/boom").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = String::from_utf8_lossy(&body);
    let text = buf.text();
    assert!(text.contains("handler panicked"), "{text}");
    assert!(text.contains("request_id"), "{text}");
    for leak in [SECRET, "Key (email)", "PgDatabaseError"] {
        assert!(!text.contains(leak), "{leak} in the log: {text}");
        assert!(!body.contains(leak), "{leak} in the body: {body}");
    }
}

/// A cross-origin refusal logs the matched route template, or for an unmatched path the
/// path with its opaque segments masked; never the token in the URL.
#[tokio::test]
async fn a_cross_origin_refusal_logs_no_token() {
    use axum::middleware::from_fn_with_state;
    use axum::routing::post;
    use owt_web::csrf::CrossOrigin;

    let app = Router::new()
        .route("/login/link/{token}", post(|| async { "ok" }))
        .layer(from_fn_with_state(CrossOrigin::new(), CrossOrigin::layer));
    let buf = Buf::default();
    let _guard = tracing::subscriber::set_default(subscriber(&buf));
    for uri in [
        "/login/link/tok-s3cr3t-0123456789",
        "/elsewhere/tok-s3cr3t-0123456789",
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::post(uri)
                    .header("host", "app.test")
                    .header("origin", "https://evil.test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }
    let text = buf.text();
    assert!(text.contains("route=/login/link/{token}"), "{text}");
    assert!(text.contains("route=/elsewhere/{masked}"), "{text}");
    assert!(!text.contains("s3cr3t"), "{text}");
}
