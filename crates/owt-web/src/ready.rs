//! `GET /readyz`: the replica can serve, because its database answers.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use axum::routing::{MethodRouter, get};
use sqlx::PgPool;
use tokio::sync::Mutex;

/// How long the probe waits for a pooled connection before it counts the pool as
/// busy, which does not make the replica not ready.
pub const READY_ACQUIRE: Duration = Duration::from_millis(250);
/// How long the probe's query may take, on a connection it holds, before the replica
/// counts as not ready.
pub const READY_TIMEOUT: Duration = Duration::from_secs(1);
/// How long an answer is reused, so a burst of probes costs one query.
pub const READY_CACHE: Duration = Duration::from_secs(2);

/// What one probe found.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// `SELECT 1` answered.
    Ready,
    /// Every connection is in use and none came free within [`READY_ACQUIRE`]: the
    /// replica is loaded, which a probe that queues behind the load cannot tell from a
    /// dead database, so the answer is still ready.
    Busy,
    /// The database refused a connection, or did not answer the query in time.
    Down,
}

struct Last {
    at: Option<Instant>,
    state: State,
}

/// The readiness route: `200 ok` while the database answers, `503 not ready` when it
/// does not. The probe takes one pooled connection, waiting at most [`READY_ACQUIRE`],
/// and runs `SELECT 1` on it for at most [`READY_TIMEOUT`]. A pool whose connections
/// are all in use is *busy*, not down, and answers `200`: a spike of load on every
/// replica must not empty the Service of endpoints and send the same load back on the
/// replicas that return. A database that refuses the connection, or holds the query
/// past the timeout, is *down* and answers `503`.
///
/// One probe at a time queries; requests that arrive meanwhile wait for its answer,
/// and an answer is reused for [`READY_CACHE`]. Transitions are logged, not probes:
/// one `warn` when the replica turns not ready or busy (an error through
/// [`owt_runtime::logging::scrub`]) and one `info` when it is ready again.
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
    // Held across the probe: the first request to find the answer stale queries, and
    // the rest find it fresh when the lock frees.
    let last = Arc::new(Mutex::new(Last {
        at: None,
        state: State::Ready,
    }));
    get(move || {
        let (pool, last) = (pool.clone(), last.clone());
        async move {
            let mut l = last.lock().await;
            if l.at.is_some_and(|at| at.elapsed() < READY_CACHE) {
                return answer(l.state);
            }
            let state = probe(&pool, l.state).await;
            *l = Last {
                at: Some(Instant::now()),
                state,
            };
            answer(state)
        }
    })
}

/// Runs the probe and logs a change from `before`.
async fn probe(pool: &PgPool, before: State) -> State {
    let mut failure = None;
    let state = match tokio::time::timeout(READY_ACQUIRE, pool.acquire()).await {
        Err(_) | Ok(Err(sqlx::Error::PoolTimedOut)) => State::Busy,
        Ok(Err(e)) => {
            failure = Some(owt_runtime::logging::scrub(&e).to_string());
            State::Down
        }
        Ok(Ok(mut conn)) => {
            match tokio::time::timeout(READY_TIMEOUT, sqlx::query("SELECT 1").execute(&mut *conn))
                .await
            {
                Ok(Ok(_)) => State::Ready,
                Ok(Err(e)) => {
                    failure = Some(owt_runtime::logging::scrub(&e).to_string());
                    State::Down
                }
                Err(_) => State::Down,
            }
        }
    };
    if state != before {
        match state {
            State::Ready => tracing::info!("ready: the database answers again"),
            State::Busy => tracing::warn!(
                acquire_ms = u64::try_from(READY_ACQUIRE.as_millis()).unwrap_or(u64::MAX),
                "busy: no pooled connection came free, still ready"
            ),
            State::Down => {
                if let Some(error) = failure {
                    tracing::warn!(%error, "not ready: the database did not answer");
                } else {
                    tracing::warn!(
                        timeout_s = READY_TIMEOUT.as_secs(),
                        "not ready: the database did not answer in time"
                    );
                }
            }
        }
    }
    state
}

fn answer(state: State) -> (StatusCode, &'static str) {
    if state == State::Down {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready")
    } else {
        (StatusCode::OK, "ok")
    }
}
