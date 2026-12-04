//! The HTTP layer apps on owt-stack share.
//!
//! Server-rendered Axum: handlers return Askama pages, htmx requests get fragments,
//! and nothing here assumes a particular domain. Each module is independent; an app
//! takes the layers it wants and composes them in its own router.
//!
//! | module | what it gives an app |
//! |---|---|
//! | [`error`] | one handler error type and its HTTP mapping; error pages by marker |
//! | [`csp_report`] | the route that takes content security policy violation reports and logs a sanitized line |
//! | [`csrf`] | tokenless cross-origin protection (`Sec-Fetch-Site`, then `Origin`) |
//! | [`session`] | typed sessions sealed in an encrypted cookie; no server-side store |
//! | [`flash`] | messages shown once, on the next page, carried in the session |
//! | [`request`] | what a page template reads about its request: path, query, htmx |
//! | [`assets`] | content-fingerprinted static URLs with an `immutable` cache policy |
//! | [`cache`] | `Cache-Control` as a typed policy: immutable, public (browser and edge), until a moment, no-store |
//! | [`headers`] | security headers, a nonce-based content security policy, private-by-default caching, `noindex` |
//! | [`redirect`] | `?next=` targets that stay on this site; http(s)-only links people supply |
//! | [`client_ip`] | the client's address behind proxies, by configuration |
//! | [`trace`] | an INFO span per request: method, matched route template, request id |
//! | [`readyz`] | a readiness route that asks the database, beside the static [`healthz`] |
//! | [`limits`] | a response deadline and a request body cap |
//! | [`nul`] | a 400 for a NUL character in the path, query, form, JSON or multipart text |
//! | [`htmx`] | `axum-htmx`'s extractors and responders, re-exported |
//! | [`fragment`] | htmx fragments at their own URLs: `HX-Push-Url` or `HX-Replace-Url`, `HX-Reselect`, no `Vary` |
//! | [`sse`] | event framing and the stream response |
//! | [`stack`] | the layers above in the one correct order, as a builder |
//! | [`preference`] | a language or theme cookie: read from an allowed set, set `Secure`, apart from the session's |
//! | [`pager`], [`text`] | page arithmetic; slugs, word truncation, paragraphs, UTC dates, relative times, plurals, `LIKE` escaping |

pub mod assets;
pub mod cache;
pub mod client_ip;
pub mod csp_report;
pub mod csrf;
pub mod error;
pub mod flash;
pub mod fragment;
pub mod headers;
pub mod limits;
pub mod nul;
pub mod pager;
pub mod preference;
mod ready;
pub mod redirect;
pub mod request;
pub mod session;
pub mod sse;
pub mod stack;
pub mod text;
pub mod trace;
pub mod ui;

pub use error::{Error, ErrorPage, Result};
pub use ready::{READY_ACQUIRE, READY_CACHE, READY_TIMEOUT, readyz};

/// htmx request extractors and response headers (`HX-Request`, `HX-Push-Url`, ...).
pub mod htmx {
    pub use axum_htmx::*;
}

use askama::Template;
use axum::response::Html;

/// Render a compiled template as an HTML body; a failure is an [`Error::Internal`].
pub fn render(t: &impl Template) -> Result<Html<String>> {
    t.render().map(Html).map_err(|e| {
        Error::Internal(anyhow::anyhow!(
            "rendering {}: {e}",
            std::any::type_name_of_val(t)
        ))
    })
}

/// `GET /healthz`: the process answers. The target of the liveness and startup probes;
/// readiness that needs the database is [`readyz`].
#[expect(clippy::unused_async, reason = "an axum handler")]
pub async fn healthz() -> &'static str {
    "ok"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Template)]
    #[template(source = "<p>{{ name }}</p>", ext = "html")]
    struct Greeting<'a> {
        name: &'a str,
    }

    #[test]
    fn render_escapes_and_returns_the_body() {
        let html = render(&Greeting { name: "<b>" }).unwrap();
        assert_eq!(html.0, "<p>&#60;b&#62;</p>");
    }

    #[tokio::test]
    async fn healthz_answers_ok() {
        assert_eq!(healthz().await, "ok");
    }
}
