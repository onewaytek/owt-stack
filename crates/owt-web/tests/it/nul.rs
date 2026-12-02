//! A NUL character in request text is a 400 through `Stack`, wherever it rides, and
//! Postgres' own refusal of one maps to the same 400.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use owt_web::session::Sessions;
use owt_web::stack::Stack;
use serde::{Deserialize, Serialize};
use sqlx::{Connection, PgConnection};
use tower::ServiceExt;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Data {}

fn app() -> Router {
    let routes = Router::new()
        .route("/echo", post(|body: String| async move { body }))
        .route("/items/{name}", get(|| async { "item" }));
    let sessions = Sessions::<Data>::new(
        cookie::Key::generate(),
        "session",
        std::time::Duration::from_secs(3600),
        false,
    );
    Stack::new(sessions).apply(routes)
}

async fn status(method: &str, uri: &str, ct: Option<&str>, body: &[u8]) -> StatusCode {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "example.test")
        .header("origin", "http://example.test")
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_LENGTH, body.len());
    if let Some(ct) = ct {
        req = req.header(header::CONTENT_TYPE, ct);
    }
    app()
        .oneshot(req.body(Body::from(body.to_vec())).unwrap())
        .await
        .unwrap()
        .status()
}

const FORM: Option<&str> = Some("application/x-www-form-urlencoded");
const JSON: Option<&str> = Some("application/json");
const MULTIPART: Option<&str> = Some("multipart/form-data; boundary=XX");

#[tokio::test]
async fn a_nul_is_a_400_in_every_place_text_comes_from() {
    let bad = StatusCode::BAD_REQUEST;
    assert_eq!(status("GET", "/items/a%00b", None, b"").await, bad, "path");
    assert_eq!(
        status("GET", "/items/a?q=%00", None, b"").await,
        bad,
        "query"
    );
    assert_eq!(
        status("POST", "/echo", FORM, b"a=b%00c").await,
        bad,
        "form escape"
    );
    assert_eq!(
        status("POST", "/echo", FORM, b"a=b\0c").await,
        bad,
        "form byte"
    );
    assert_eq!(
        status("POST", "/echo", JSON, br#"{"a":"\u0000"}"#).await,
        bad,
        "json"
    );
    let text = b"--XX\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\0y\r\n--XX--\r\n";
    assert_eq!(
        status("POST", "/echo", MULTIPART, text).await,
        bad,
        "multipart"
    );
}

#[tokio::test]
async fn text_without_nul_and_files_with_it_pass() {
    let ok = StatusCode::OK;
    assert_eq!(status("GET", "/items/a%2500?q=%20", None, b"").await, ok);
    assert_eq!(status("POST", "/echo", FORM, b"a=%2500&b=c").await, ok);
    assert_eq!(
        status("POST", "/echo", JSON, br#"{"a":"\\u0000"}"#).await,
        ok
    );
    let file = b"--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\n\0\0\r\n--XX--\r\n";
    assert_eq!(status("POST", "/echo", MULTIPART, file).await, ok);
}

/// The backstop: an insert of a NUL the middleware never saw.
#[tokio::test]
async fn postgres_refusing_a_nul_is_a_400() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let mut conn = PgConnection::connect(&url)
        .await
        .expect("DATABASE_URL connects");
    for sql in ["SELECT $1::text", "SELECT $1::jsonb"] {
        let value = if sql.ends_with("jsonb") {
            r#"{"a":"\u0000"}"#
        } else {
            "a\0b"
        };
        let err = sqlx::query(sql)
            .bind(value)
            .execute(&mut conn)
            .await
            .unwrap_err();
        let resp = owt_web::Error::Db(err).into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{sql}");
    }
    // The same SQLSTATE for bytes that are not a NUL is not the client's NUL: a 500.
    let err = sqlx::query("SELECT convert_from($1::bytea, 'UTF8')")
        .bind(&[0xff_u8][..])
        .execute(&mut conn)
        .await
        .unwrap_err();
    assert_eq!(
        err.as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .as_deref(),
        Some("22021")
    );
    let resp = owt_web::Error::Db(err).into_response();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

/// A body the middleware doesn't read (unsized, or over its cap) carries a NUL to the
/// handler; the handler's insert fails in Postgres, and `Error::Db` answers the 400.
#[tokio::test]
async fn an_unread_body_meets_the_backstop() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let save = move |body: String| {
        let url = url.clone();
        async move {
            let mut conn = PgConnection::connect(&url)
                .await
                .expect("DATABASE_URL connects");
            sqlx::query("SELECT $1::text")
                .bind(body)
                .execute(&mut conn)
                .await
                .map_err(owt_web::Error::Db)?;
            Ok::<_, owt_web::Error>("saved")
        }
    };
    let sessions = Sessions::<Data>::new(
        cookie::Key::generate(),
        "session",
        std::time::Duration::from_secs(3600),
        false,
    );
    let app = Stack::new(sessions).apply(Router::new().route("/save", post(save)));
    let send = |ct: &'static str, length: Option<usize>, body: &'static [u8]| {
        let mut req = Request::builder()
            .method("POST")
            .uri("/save")
            .header("host", "example.test")
            .header("origin", "http://example.test")
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, ct);
        if let Some(n) = length {
            req = req.header(header::CONTENT_LENGTH, n);
        }
        let app = app.clone();
        async move {
            app.oneshot(req.body(Body::from(body)).unwrap())
                .await
                .unwrap()
                .status()
        }
    };
    // A form without a length (chunked) passes the middleware unread, as does text of
    // a kind it doesn't read.
    let form = "application/x-www-form-urlencoded";
    assert_eq!(send(form, None, b"a\0b").await, StatusCode::BAD_REQUEST);
    assert_eq!(
        send("text/plain", Some(3), b"a\0b").await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(send(form, None, b"ab").await, StatusCode::OK);
}
