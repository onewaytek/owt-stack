//! The error every handler returns, and its HTTP mapping.
//!
//! Messages in the client-facing variants are shown to the person, so write them for
//! a person. Database and internal errors are logged and never shown: the client sees a
//! bare 500, and the log line goes through [`owt_runtime::logging::scrub`], so a
//! database error is logged by its kind, SQLSTATE code, constraint, table and column,
//! never by its message or detail (which carry the row's values).
//!
//! Site error pages are an app's business. A 404 or 500 built here carries the
//! [`ErrorPage`] marker extension; [`error_pages`] swaps the body of a marked response
//! for whatever the app renders, so a handler never needs the template engine to fail.

use std::borrow::Cow;

use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Redirect, Response};
use owt_runtime::logging::scrub;

/// `Result` with [`Error`] as the default error.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Handler-level error taxonomy. A variant may be added without a breaking release, so a
/// `match` on it ends with a `_` arm.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// 404.
    #[error("not found")]
    NotFound,
    /// 401: who you are is unknown, and this needs it.
    #[error("{0}")]
    Unauthorized(Cow<'static, str>),
    /// 403: who you are is known, and may not do this.
    #[error("{0}")]
    Forbidden(Cow<'static, str>),
    /// 400: the request is malformed.
    #[error("{0}")]
    BadRequest(Cow<'static, str>),
    /// 422: the request is well formed and its content is refused.
    #[error("{0}")]
    Unprocessable(Cow<'static, str>),
    /// 303 to this location: sign-in walls and the like.
    #[error("redirect to {0}")]
    Redirect(String),
    /// 503: the request was fine and the service could not answer it for now (a
    /// dependency is down). Unlike a 500 it says "try again shortly", and it is not
    /// a fault in the app's code.
    #[error("{0}")]
    Unavailable(Cow<'static, str>),
    /// A database error; `RowNotFound` maps to 404, Postgres refusing a NUL character
    /// (SQLSTATE `22021` for the byte `0x00`, `22P05` for `\u0000`) to 400 (see
    /// [`crate::nul`]), anything else to 500.
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    /// 500.
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl Error {
    /// 403 with the conventional body.
    #[must_use]
    pub fn forbidden() -> Self {
        Self::Forbidden(Cow::Borrowed("Forbidden"))
    }

    /// 400 with `msg`.
    pub fn bad_request(msg: impl Into<Cow<'static, str>>) -> Self {
        Self::BadRequest(msg.into())
    }

    /// 422 with `msg`.
    pub fn unprocessable(msg: impl Into<Cow<'static, str>>) -> Self {
        Self::Unprocessable(msg.into())
    }

    /// 503 with `msg`.
    pub fn unavailable(msg: impl Into<Cow<'static, str>>) -> Self {
        Self::Unavailable(msg.into())
    }

    /// 303 to `login` with `?next=<next>`. The sign-in handler must pass what comes
    /// back through [`crate::redirect::local`] before redirecting to it.
    #[must_use]
    pub fn login_required(login: &str, next: &str) -> Self {
        let mut url = String::from(login);
        url.push(if login.contains('?') { '&' } else { '?' });
        url.push_str("next=");
        url.extend(url::form_urlencoded::byte_serialize(next.as_bytes()));
        Self::Redirect(url)
    }

    /// The status this error answers with.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        match self {
            Self::NotFound | Self::Db(sqlx::Error::RowNotFound) => StatusCode::NOT_FOUND,
            Self::Db(e) if refused_nul(e) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unprocessable(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::Redirect(_) => StatusCode::SEE_OTHER,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Db(_) | Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// Whether Postgres refused text for a NUL character: `22021` naming the byte `0x00`
/// (a `text` value) or `22P05` whose detail names `\u0000` (`jsonb`). Either code
/// with another cause (bytes that are not UTF-8 in a conversion the app's SQL makes, a
/// character the server's encoding lacks) is the app's fault and stays a 500.
fn refused_nul(e: &sqlx::Error) -> bool {
    let Some(db) = e.as_database_error() else {
        return false;
    };
    match db.code().as_deref() {
        Some("22021") => db.message().contains("0x00"),
        Some("22P05") => db
            .try_downcast_ref::<sqlx::postgres::PgDatabaseError>()
            .and_then(sqlx::postgres::PgDatabaseError::detail)
            .is_some_and(|d| d.contains("\\u0000")),
        _ => false,
    }
}

/// Marker on a response whose body the app's error page should replace.
#[derive(Clone, Copy, Debug)]
pub struct ErrorPage;

fn marked(status: StatusCode, body: impl Into<String>) -> Response {
    let mut r = (status, plain(body.into())).into_response();
    r.extensions_mut().insert(ErrorPage);
    r
}

fn plain<B>(body: B) -> ([(header::HeaderName, &'static str); 1], B) {
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body)
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = self.status();
        match self {
            Self::NotFound | Self::Db(sqlx::Error::RowNotFound) => marked(status, "Not found"),
            Self::Db(e) if refused_nul(&e) => {
                tracing::warn!(error = %scrub(&e), "database refused a NUL character");
                (status, plain(crate::nul::MESSAGE)).into_response()
            }
            Self::Unauthorized(m)
            | Self::Forbidden(m)
            | Self::BadRequest(m)
            | Self::Unprocessable(m) => (status, plain(m.into_owned())).into_response(),
            Self::Redirect(to) => Redirect::to(&to).into_response(),
            // Marked, so the app's shell draws it like its 500; `Retry-After` so a
            // client that honours it (and a cache) comes back, not away.
            Self::Unavailable(m) => {
                // `why`, not `reason`: an app may redact `reason` as a word of its domain.
                tracing::warn!(why = %m, "service unavailable");
                let mut r = marked(status, m.into_owned());
                r.headers_mut()
                    .insert(header::RETRY_AFTER, header::HeaderValue::from_static("5"));
                r
            }
            Self::Db(e) => {
                tracing::error!(error = %scrub(&e), "database error");
                marked(status, "Server error")
            }
            Self::Internal(e) => {
                tracing::error!(error = %scrub(e.as_ref()), "request failed");
                marked(status, "Server error")
            }
        }
    }
}

/// Middleware body: replace a marked response's body with `page(status)`, if the app
/// draws one for that status. The response's other headers stay (a 503's
/// `Retry-After`, a cookie an inner layer set); only the body and its type change.
/// Wire it with `from_fn` and a closure:
///
/// ```ignore
/// .layer(from_fn(move |req, next| error_pages(req, next, draw)))
/// ```
pub async fn error_pages<F>(req: Request, next: Next, page: F) -> Response
where
    F: FnOnce(StatusCode) -> Option<Html<String>>,
{
    let resp = next.run(req).await;
    if resp.extensions().get::<ErrorPage>().is_none() {
        return resp;
    }
    let status = resp.status();
    match page(status) {
        Some(html) => {
            let mut drawn = (status, html).into_response();
            for (name, value) in resp.headers() {
                if name != header::CONTENT_TYPE && name != header::CONTENT_LENGTH {
                    drawn.headers_mut().append(name, value.clone());
                }
            }
            drawn
        }
        None => resp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses() {
        assert_eq!(Error::NotFound.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            Error::Db(sqlx::Error::RowNotFound).status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            Error::Db(sqlx::Error::PoolTimedOut).status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            Error::unprocessable("x").status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            Error::unavailable("x").status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn only_404_500_and_503_are_marked_for_pages() {
        let marked = |e: Error| e.into_response().extensions().get::<ErrorPage>().is_some();
        assert!(marked(Error::NotFound));
        assert!(marked(Error::Internal(anyhow::anyhow!("x"))));
        assert!(marked(Error::unavailable("later")));
        assert!(!marked(Error::forbidden()));
        assert!(!marked(Error::bad_request("no")));
    }

    #[test]
    fn unavailable_says_when_to_come_back() {
        let r = Error::unavailable("later").into_response();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            r.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );
    }

    #[test]
    fn login_required_carries_next() {
        let Error::Redirect(to) = Error::login_required("/accounts/login/", "/games/?a=1&b=2")
        else {
            panic!()
        };
        assert_eq!(to, "/accounts/login/?next=%2Fgames%2F%3Fa%3D1%26b%3D2");
    }
}
