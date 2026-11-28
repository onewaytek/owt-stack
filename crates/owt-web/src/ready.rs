//! `GET /readyz`: the replica can serve, because its database answers.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use axum::routing::{MethodRouter, get};
use sqlx::PgPool;

/// How long the probe's query may take before the replica counts as not ready.
pub const READY_TIMEOUT: Duration = Duration::from_secs(1);
/// How long an answer is reused, so a burst of probes costs one query.
pub const READY_CACHE: Duration = Duration::from_secs(2);

#[derive(Default)]
struct Last {
    at: Option<Instant>,
    ready: bool,
}

/// The readiness route: `200 ok` while `SELECT 1` on `pool` answers within
/// [`READY_TIMEOUT`], `503 not ready` otherwise. An answer is reused for
/// [`READY_CACHE`]. A failure is answered quietly: one `warn` when the replica turns
/// not ready (the error through [`owt_runtime::logging::scrub`]) and one `info` when
/// it is ready again, not a line per probe.
///
/// Point the readiness probe here and keep liveness on [`crate::healthz`]: a liveness
/// probe that asks the database restarts every replica when the database is down,
/// which helps nothing.
///
/// ```no_run
/// # fn demo(pool: sqlx::PgPool) {
/// use axum::{Router, routing::get};
///
/// let app: Router = Router::new()
///     .route("/healthz", get(owt_web::healthz))
///     .route("/readyz", owt_web::readyz(pool));
/// # }
/// ```
pub fn readyz<S>(pool: PgPool) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    let last = Arc::new(Mutex::new(Last {
        at: None,
        ready: true,
    }));
    get(move || {
        let (pool, last) = (pool.clone(), last.clone());
        async move {
            if let Some(ready) = cached(&last) {
                return answer(ready);
            }
            let outcome =
                tokio::time::timeout(READY_TIMEOUT, sqlx::query("SELECT 1").execute(&pool)).await;
            let ready = matches!(outcome, Ok(Ok(_)));
            let mut l = last
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if l.ready && !ready {
                if let Ok(Err(e)) = &outcome {
                    tracing::warn!(
                        error = %owt_runtime::logging::scrub(e),
                        "not ready: the database did not answer"
                    );
                } else {
                    tracing::warn!(
                        timeout_s = READY_TIMEOUT.as_secs(),
                        "not ready: the database did not answer in time"
                    );
                }
            } else if !l.ready && ready {
                tracing::info!("ready: the database answers again");
            }
            *l = Last {
                at: Some(Instant::now()),
                ready,
            };
            answer(ready)
        }
    })
}

fn cached(last: &Mutex<Last>) -> Option<bool> {
    let l = last
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    l.at.filter(|at| at.elapsed() < READY_CACHE)
        .map(|_| l.ready)
}

fn answer(ready: bool) -> (StatusCode, &'static str) {
    if ready {
        (StatusCode::OK, "ok")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready")
    }
}
