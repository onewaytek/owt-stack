//! Background work across replicas.
//!
//! Every replica runs the same binary, so every periodic task runs on every replica
//! unless something says otherwise. Three ways to say it:
//!
//! | mode | runs on | for |
//! |---|---|---|
//! | [`Jobs::every_replica`] | each replica, each period | idempotent work: the task takes its rows with `FOR UPDATE SKIP LOCKED`, so replicas share it |
//! | [`Jobs::singleton`] | at most one replica at a time | work that must not overlap (a simulation driver): a Postgres advisory lock, tried and skipped, never waited on; a run whose lock's connection drops is stopped. [`Jobs::singleton_with`] holds the lock on a dedicated connection outside the app's pool |
//! | [`Jobs::leased`] (feature `redis`) | one replica, the same one while it lives | work whose owner should stick (a clock): a Redis lease with a TTL, renewed while held, taken over when its holder dies |
//!
//! All three share a loop:
//!
//! * **Jitter.** The first run waits a random part of the jitter, and each later run
//!   waits the period plus a random part of it, so replicas started together do not
//!   hit the database in lockstep.
//! * **Boundaries.** An [`Every::aligned`] job runs at fixed times by the wall clock
//!   instead ("at 03:00 UTC", "every Monday"), and an [`Every::daily_at`] job at a
//!   local time of day in a zone ("at 02:00 in Chicago"): each run waits for the next
//!   boundary, then a random part of the jitter, so replicas do not stampede it.
//! * **The clock.** Boundaries are read from the [`Jobs::clock`], an
//!   [`owt_time::Clock`]: the system clock unless [`Jobs::with_clock`] gives another,
//!   such as a test's manual clock. A task that derives a date (the day it closes, a
//!   deadline) reads the same clock, so a test can stand the whole app on a due date
//!   or a daylight-saving day. Queue timing and SQL `now()` stamps stay on the
//!   database's clock.
//! * **Isolation.** Each run is its own task. An error or a panic in one run is logged
//!   and counted (`failed`), and the loop goes on: one bad week must not stop the
//!   clock for good.
//! * **Shutdown.** Cancelling the [`CancellationToken`] stops every loop at its next
//!   wait; a run in progress finishes first. [`Jobs::stopped`] resolves when all have.
//!   A leased job releases its lease on the way out, so another replica takes over
//!   at once instead of after the TTL.
//! * **Removal.** [`Jobs::child`] gives jobs a token of their own, so a job registered
//!   at run time (a singleton per live channel or tenant) stops without the rest.
//! * **Metrics** (feature `metrics`): names are the app's ([`JobMetrics::prefixed`]),
//!   runs counted by `job` and `outcome` (`ran`, `skipped`, `failed`), run time timed
//!   by `job`.

#[cfg(feature = "redis")]
pub mod lease;

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use owt_time::{Clock, SystemClock, Zone};
use rand::RngExt;
use time::{Date, OffsetDateTime, PrimitiveDateTime, Time};
pub use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// How often a job runs: once per period from when its loop starts ([`Every::new`]),
/// at fixed boundaries by the wall clock ([`Every::aligned`]), or at a local time of
/// day in a zone ([`Every::daily_at`]).
#[derive(Clone, Debug)]
pub struct Every {
    period: Duration,
    jitter: Duration,
    at: At,
}

/// Where an [`Every`]'s runs fall.
#[derive(Clone, Debug)]
enum At {
    /// A period from the loop's start.
    Start,
    /// The UNIX epoch's multiples of the period, plus this offset.
    Aligned(Duration),
    /// This wall time each day in this zone.
    Daily(Time, Zone),
}

/// The most an aligned schedule's default jitter is.
const ALIGNED_JITTER: Duration = Duration::from_secs(10);

/// The longest an aligned wait sleeps before it reads the wall clock again: tokio's
/// clock is monotonic, so a wall clock stepped forward (a host resumed from suspend,
/// a corrected clock) would otherwise be noticed only at the end of a long sleep.
const ALIGNED_NAP: Duration = Duration::from_secs(60);

impl Every {
    /// Once per `period`, with a tenth of it as jitter. A zero period is raised to
    /// a millisecond: a loop with no wait would spin a core.
    #[must_use]
    pub fn new(period: Duration) -> Self {
        let period = period.max(Duration::from_millis(1));
        Self {
            period,
            jitter: period / 10,
            at: At::Start,
        }
    }

    /// At each boundary: every instant, by the wall clock in UTC, that is a whole
    /// number of periods after the UNIX epoch, plus `offset`; then a random part of
    /// the jitter, a tenth of the period up to 10 seconds by default. The first run
    /// waits for the first boundary after the loop starts, too.
    ///
    /// `aligned(Duration::from_secs(3600), Duration::ZERO)` runs at the top of each
    /// hour; `aligned(DAY, 3 * HOUR)` at 03:00 UTC. The epoch (1970-01-01) was a
    /// Thursday, so a weekly boundary on another day is that many days on:
    /// `aligned(7 * DAY, 4 * DAY)` is each Monday at 00:00 UTC, and
    /// `aligned(7 * DAY, 4 * DAY + 3 * HOUR)` each Monday at 03:00. Boundaries are in
    /// UTC: a local time that follows daylight saving time is not a fixed period.
    ///
    /// A run that lasts past one or more boundaries is followed by the next boundary
    /// after it ends: the missed ones are skipped, not caught up. The wall clock is
    /// read at least every minute while waiting, so a run waits for its boundary by
    /// the wall clock even when it is stepped. A replica runs each boundary once; a
    /// wall clock stepped back past a boundary already run runs it again, and
    /// replicas each wake at the same boundary (a [`Jobs::singleton`] keeps them from
    /// overlapping, not from running one after another), so the task does the
    /// boundary's work once by the app's own record of it, keyed by
    /// [`Every::latest_boundary`].
    ///
    /// An `offset` of a period or more is taken modulo the period. A zero period is
    /// raised to a millisecond, as in [`Every::new`].
    #[must_use]
    pub fn aligned(period: Duration, offset: Duration) -> Self {
        let period = period.max(Duration::from_millis(1));
        Self {
            period,
            jitter: (period / 10).min(ALIGNED_JITTER),
            at: At::Aligned(from_nanos(offset.as_nanos() % period.as_nanos())),
        }
    }

    /// Each day at the wall time `at` in `zone`, then a random part of the jitter (up
    /// to 10 seconds by default). For work meant to happen at a local hour that
    /// follows daylight saving time, which [`Every::aligned`] cannot express.
    ///
    /// A day on which `at` does not exist (it falls in the hour the clocks skip) runs
    /// once, at the instant `at` would have been had the clocks not moved, which the
    /// wall reads as the skip's length later: 02:30 on the spring day in Chicago runs
    /// at 03:30 CDT. A day on which `at` happens twice (the hour the
    /// clocks repeat) runs once, at its first occurrence: 01:30 on the fall day in
    /// Chicago runs at 01:30 CDT, not again at 01:30 CST. This is
    /// [`owt_time::Resolved::compatible`]; the 23- and 25-hour days each have exactly
    /// one run.
    ///
    /// Runs past boundaries skip them, the clock is read at least every minute while
    /// waiting, and a boundary's work keys on [`Every::latest_boundary`], as for
    /// [`Every::aligned`]. [`Every::period`] is a nominal day; [`Every::offset`] is
    /// `None`.
    #[must_use]
    pub fn daily_at(at: Time, zone: Zone) -> Self {
        Self {
            period: DAY,
            jitter: ALIGNED_JITTER,
            at: At::Daily(at, zone),
        }
    }

    /// Wait up to `jitter` extra before each run (zero for an exact period).
    #[must_use]
    pub fn jitter(mut self, jitter: Duration) -> Self {
        self.jitter = jitter;
        self
    }

    /// The period.
    #[must_use]
    pub fn period(&self) -> Duration {
        self.period
    }

    /// The offset of an aligned schedule's boundaries (less than the period); `None`
    /// for one from [`Every::new`] or [`Every::daily_at`].
    #[must_use]
    pub fn offset(&self) -> Option<Duration> {
        match self.at {
            At::Aligned(offset) => Some(offset),
            At::Start | At::Daily(..) => None,
        }
    }

    /// The latest boundary at or before `now`: the one a run that starts at `now`
    /// was woken for, as the key of its work (the week it closes, say). `None` for a
    /// schedule from [`Every::new`], or before the first boundary after the epoch.
    /// Pass the instant the job's clock reads (`jobs.clock().now().into()`).
    #[must_use]
    pub fn latest_boundary(&self, now: SystemTime) -> Option<SystemTime> {
        if let At::Daily(at, zone) = &self.at {
            let now = OffsetDateTime::from(now);
            let mut date = owt_time::local_date(now, zone).next_day()?;
            // A boundary pushed past midnight by a gap can belong to the day before.
            for _ in 0..4 {
                if let Some(boundary) = daily(*at, zone, date).filter(|b| *b <= now) {
                    return Some(boundary.into());
                }
                date = date.previous_day()?;
            }
            return None;
        }
        let offset = self.offset()?.as_nanos();
        let since = now.duration_since(UNIX_EPOCH).ok()?.as_nanos();
        let period = self.period.as_nanos();
        let after = since.checked_sub(offset)?;
        Some(UNIX_EPOCH + from_nanos(offset + after / period * period))
    }

    /// The first boundary strictly after `now`. `None` for a schedule from
    /// [`Every::new`].
    fn next_boundary(&self, now: SystemTime) -> Option<SystemTime> {
        if let At::Daily(at, zone) = &self.at {
            let now = OffsetDateTime::from(now);
            let first = owt_time::local_date(now, zone);
            let mut date = first.previous_day().unwrap_or(first);
            for _ in 0..4 {
                if let Some(boundary) = daily(*at, zone, date).filter(|b| *b > now) {
                    return Some(boundary.into());
                }
                let Some(next) = date.next_day() else { break };
                date = next;
            }
            // Past the last date `time` holds: never.
            return Some(UNIX_EPOCH + Duration::from_secs(1 << 40));
        }
        let offset = self.offset()?.as_nanos();
        let since = now
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let period = self.period.as_nanos();
        let next = match since.checked_sub(offset) {
            Some(after) => offset + (after / period + 1) * period,
            None => offset,
        };
        // Past what the platform's clock holds (a period of `Duration::MAX`): tens of
        // thousands of years on, which is never.
        Some(
            UNIX_EPOCH
                .checked_add(from_nanos(next))
                .unwrap_or(UNIX_EPOCH + Duration::from_secs(1 << 40)),
        )
    }

    fn spread(&self) -> Duration {
        if self.jitter.is_zero() {
            return Duration::ZERO;
        }
        self.jitter.mul_f64(rand::rng().random_range(0.0..1.0))
    }
}

/// A nominal day.
const DAY: Duration = Duration::from_hours(24);

/// The instant `at` shows on `date` in `zone`: the later side of a gap, the first
/// occurrence in a fold; `None` where the instant is outside `time`'s range.
fn daily(at: Time, zone: &Zone, date: Date) -> Option<OffsetDateTime> {
    owt_time::resolve(PrimitiveDateTime::new(date, at), zone).compatible()
}

/// A count of nanoseconds as a [`Duration`] (saturating, past any real time).
fn from_nanos(nanos: u128) -> Duration {
    const NANOS: u128 = 1_000_000_000;
    let secs = u64::try_from(nanos / NANOS).unwrap_or(u64::MAX);
    Duration::new(secs, u32::try_from(nanos % NANOS).unwrap_or_default())
}

/// What one tick of a job did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The task ran to completion.
    Ran,
    /// Another replica held the lock or lease; nothing ran here.
    Skipped,
    /// The task returned an error or panicked.
    Failed,
}

impl Outcome {
    /// The metric label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ran => "ran",
            Self::Skipped => "skipped",
            Self::Failed => "failed",
        }
    }
}

/// Where jobs record what they do.
#[cfg(feature = "metrics")]
#[derive(Clone, Debug)]
pub struct JobMetrics {
    runs: String,
    seconds: String,
}

#[cfg(feature = "metrics")]
impl JobMetrics {
    /// `<prefix>_job_runs_total{job,outcome}` and `<prefix>_job_seconds{job}`.
    #[must_use]
    pub fn prefixed(prefix: &str) -> Self {
        Self {
            runs: format!("{prefix}_job_runs_total"),
            seconds: format!("{prefix}_job_seconds"),
        }
    }

    /// Describe the metrics to the recorder.
    pub fn describe(&self) {
        metrics::describe_counter!(
            self.runs.clone(),
            "Background job ticks, by `job` and `outcome` (ran, skipped, failed)."
        );
        metrics::describe_histogram!(
            self.seconds.clone(),
            metrics::Unit::Seconds,
            "Time a background job's run took, by `job` (skipped ticks are not timed)."
        );
    }
}

/// This replica's background jobs. Cheap to clone; clones share the jobs and the
/// shutdown token.
#[derive(Clone)]
pub struct Jobs {
    shutdown: CancellationToken,
    tracker: TaskTracker,
    clock: Arc<dyn Clock>,
    #[cfg(feature = "metrics")]
    metrics: Option<Arc<JobMetrics>>,
}

impl Jobs {
    /// Jobs that stop when `shutdown` is cancelled.
    #[must_use]
    pub fn new(shutdown: CancellationToken) -> Self {
        Self {
            shutdown,
            tracker: TaskTracker::new(),
            clock: Arc::new(SystemClock),
            #[cfg(feature = "metrics")]
            metrics: None,
        }
    }

    /// Read boundaries from `clock` instead of the system clock: a test's manual
    /// clock, say, the same one the app's state holds. Set it before registering
    /// jobs; a [`Jobs::child`] shares its parent's.
    ///
    /// An aligned or daily wait reads the clock at least once a minute, so a test
    /// that moves a manual clock past a boundary sees the run within a minute of
    /// tokio's time (instantly with `start_paused`, which advances it).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The clock the jobs read: hand it to a task that derives a date, so the task
    /// and its schedule agree.
    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    fn now(&self) -> SystemTime {
        self.clock.now().into()
    }

    /// Record runs under these names.
    #[cfg(feature = "metrics")]
    #[must_use]
    pub fn metrics(mut self, metrics: JobMetrics) -> Self {
        self.metrics = Some(Arc::new(metrics));
        self
    }

    /// The shutdown token, for tasks that want to stop early themselves.
    #[must_use]
    pub fn shutdown(&self) -> &CancellationToken {
        &self.shutdown
    }

    /// Jobs of their own under these: cancelling the child's [`Jobs::shutdown`] stops
    /// its loops (a run in progress finishes first) and leaves the rest running. For
    /// jobs registered at run time and removed again, such as a singleton per live
    /// channel: keep the child beside the channel and cancel it when the channel ends.
    /// The parent's shutdown stops the child too, the parent's [`Jobs::stopped`] waits
    /// for its loops, and the child records into the same metrics. Give such jobs one
    /// static name for the family (it is the metrics' `job` label) and tell them apart
    /// by lock id, or by a span the task enters.
    #[must_use]
    pub fn child(&self) -> Self {
        let child = Self {
            shutdown: self.shutdown.child_token(),
            tracker: TaskTracker::new(),
            clock: self.clock.clone(),
            #[cfg(feature = "metrics")]
            metrics: self.metrics.clone(),
        };
        let (token, tracker) = (child.shutdown.clone(), child.tracker.clone());
        self.spawn(async move {
            token.cancelled().await;
            tracker.close();
            tracker.wait().await;
        });
        child
    }

    /// Resolves when every job's loop has stopped (after cancellation), a child's
    /// included.
    pub async fn stopped(&self) {
        self.tracker.close();
        self.tracker.wait().await;
    }

    #[cfg_attr(
        not(feature = "metrics"),
        expect(clippy::unused_self, reason = "records only with metrics")
    )]
    fn record(&self, name: &'static str, outcome: Outcome, took: Option<Duration>) {
        #[cfg(feature = "metrics")]
        if let Some(m) = &self.metrics {
            metrics::counter!(m.runs.clone(), "job" => name, "outcome" => outcome.as_str())
                .increment(1);
            if let Some(t) = took {
                metrics::histogram!(m.seconds.clone(), "job" => name).record(t.as_secs_f64());
            }
        }
        #[cfg(not(feature = "metrics"))]
        let _ = (name, outcome, took);
    }

    pub(crate) fn spawn<F>(&self, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        // The tracker forgets a loop once it ends, so jobs added and removed at run
        // time leave nothing behind.
        self.tracker.spawn(fut);
    }

    /// Run `task` on every replica, every period. For idempotent work.
    pub fn every_replica<F, Fut>(&self, name: &'static str, every: Every, task: F)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        let this = self.clone();
        let task = Arc::new(task);
        self.spawn(async move {
            let mut first = true;
            while this.wait(&every, std::mem::take(&mut first)).await {
                let task = task.clone();
                let outcome = this.run(name, move || task()).await;
                tracing::trace!(job = name, outcome = outcome.as_str(), "job tick");
            }
            tracing::debug!(job = name, "job stopped");
        });
    }

    /// Run `task` every period on whichever replica takes the Postgres advisory lock
    /// `lock_id` first; the others skip that tick. The lock is held on a connection of
    /// its own for exactly the run, and that connection is closed rather than pooled
    /// if the unlock fails, so a lock can never leak into the pool. The run holds that
    /// connection throughout, so a task that also takes connections from `pool` needs
    /// a pool of at least two, or it waits on itself; a run that lasts long keeps a
    /// slot of the app's pool for as long, which [`Jobs::singleton_with`] avoids.
    ///
    /// The lock lives as long as its session. If that connection drops mid-run (an
    /// idle-session timeout, a failover, a network reset), Postgres releases the lock
    /// and another replica may take it at its next tick; so the connection is checked
    /// every [`LOCK_CHECK`] (the lock seen held, within the check's own deadline), and
    /// a run whose check fails is aborted (at its next `.await`) and counted as failed,
    /// rather than left running beside the new holder. The guarantee has a window: up
    /// to two checks may pass between the lock's loss and the abort, and a statement
    /// the run already sent may still commit. Make overlapping work idempotent, or
    /// guard its writes (a fencing token), where that matters. A task must tolerate
    /// being stopped part-way, as it would a crash. Session advisory locks need a
    /// direct connection: a transaction-mode pooler (`PgBouncer`) gives no such
    /// guarantee at all.
    pub fn singleton<F, Fut>(
        &self,
        name: &'static str,
        every: Every,
        pool: sqlx::PgPool,
        lock_id: i64,
        task: F,
    ) where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        let this = self.clone();
        let task = Arc::new(task);
        self.spawn(async move {
            let mut first = true;
            while this.wait(&every, std::mem::take(&mut first)).await {
                let outcome = match try_lock(&pool, lock_id).await {
                    Ok(Some(mut conn)) => {
                        let (outcome, keep) = this.hold(name, &task, &mut conn, lock_id).await;
                        if !keep {
                            conn.close_on_drop();
                        }
                        outcome
                    }
                    Ok(None) => Outcome::Skipped,
                    Err(e) => {
                        tracing::warn!(job = name, error = %crate::logging::scrub(&e), "could not try the job's lock");
                        this.record(name, Outcome::Failed, None);
                        Outcome::Failed
                    }
                };
                if outcome == Outcome::Skipped {
                    this.record(name, outcome, None);
                }
                tracing::trace!(job = name, outcome = outcome.as_str(), "job tick");
            }
            tracing::debug!(job = name, "job stopped");
        });
    }

    /// [`Jobs::singleton`], with the advisory lock on a dedicated connection opened
    /// from `connect` outside the app's pool, so a long run never holds a pool slot
    /// and a task that uses the pool needs no spare connection for the lock. Pass
    /// the pool's own settings with `pool.connect_options().as_ref().clone()`.
    ///
    /// The connection is opened at the first tick and kept between ticks, so trying
    /// the lock costs no new connection each period; each replica keeps one idle
    /// server connection for the job, beyond the pool's cap. A kept connection that
    /// no longer answers (an idle-session timeout closed it) is dropped and replaced
    /// once in the same tick. If the connection drops during a run, its session's
    /// lock is gone: the run is stopped as [`Jobs::singleton`] describes, the
    /// connection is discarded, and the next tick opens a fresh one and contends for
    /// the lock again like any replica. A connection whose unlock fails is closed
    /// too, which ends its session and the lock with it.
    pub fn singleton_with<F, Fut>(
        &self,
        name: &'static str,
        every: Every,
        connect: sqlx::postgres::PgConnectOptions,
        lock_id: i64,
        task: F,
    ) where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        let this = self.clone();
        let task = Arc::new(task);
        self.spawn(async move {
            let mut first = true;
            let mut kept: Option<sqlx::PgConnection> = None;
            while this.wait(&every, std::mem::take(&mut first)).await {
                let locked = try_lock_dedicated(&mut kept, &connect, lock_id).await;
                let outcome = match locked {
                    Ok(Some(conn)) => {
                        let (outcome, keep) = this.hold(name, &task, conn, lock_id).await;
                        if !keep {
                            kept = None;
                        }
                        outcome
                    }
                    Ok(None) => Outcome::Skipped,
                    Err(e) => {
                        tracing::warn!(job = name, error = %crate::logging::scrub(e.as_ref()), "could not try the job's lock");
                        this.record(name, Outcome::Failed, None);
                        Outcome::Failed
                    }
                };
                if outcome == Outcome::Skipped {
                    this.record(name, outcome, None);
                }
                tracing::trace!(job = name, outcome = outcome.as_str(), "job tick");
            }
            tracing::debug!(job = name, "job stopped");
        });
    }

    /// Run one tick of a singleton whose lock `conn` holds, watching the lock, then
    /// unlock. The flag is false when the connection must not be used again: the lock
    /// was lost, or the unlock did not succeed, so closing the connection is what
    /// ends the session and any lock left on it.
    async fn hold<F, Fut>(
        &self,
        name: &'static str,
        task: &Arc<F>,
        conn: &mut sqlx::PgConnection,
        lock_id: i64,
    ) -> (Outcome, bool)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        let task = task.clone();
        let mut lost = false;
        let outcome = self
            .run_until(name, move || task(), async {
                lock_lost(&mut *conn, name, lock_id).await;
                lost = true;
            })
            .await;
        if lost {
            return (outcome, false);
        }
        // Bounded like the checks: a hung connection is closed, which ends the session
        // and its lock, rather than waited on.
        let unlocked = tokio::time::timeout(
            LOCK_CHECK,
            sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
                .bind(lock_id)
                .fetch_one(&mut *conn),
        )
        .await;
        if matches!(unlocked, Ok(Ok(true))) {
            (outcome, true)
        } else {
            tracing::warn!(job = name, "advisory unlock failed; closing its connection");
            (outcome, false)
        }
    }

    /// Run one tick of `task` as its own task, so a panic is a failed run, not a dead
    /// loop. The closure that builds the future runs inside that task too: a panic
    /// there (a config read, an `unwrap`) is the app's code failing like any other.
    /// Records the outcome and the time.
    async fn run<F, Fut>(&self, name: &'static str, make: F) -> Outcome
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        self.run_until(name, make, std::future::pending()).await
    }

    /// [`Jobs::run`], aborting the run if `stop` resolves first.
    async fn run_until<F, Fut>(
        &self,
        name: &'static str,
        make: F,
        stop: impl Future<Output = ()>,
    ) -> Outcome
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        let started = Instant::now();
        let mut handle = tokio::spawn(async move { make().await });
        let joined = tokio::select! {
            joined = &mut handle => joined,
            () = stop => {
                handle.abort();
                let _ = handle.await;
                tracing::error!(job = name, "background job stopped: it lost its lock");
                self.record(name, Outcome::Failed, Some(started.elapsed()));
                return Outcome::Failed;
            }
        };
        let outcome = match joined {
            Ok(Ok(())) => Outcome::Ran,
            Ok(Err(e)) => {
                tracing::error!(job = name, error = %crate::logging::scrub(e.as_ref()), "background job failed");
                Outcome::Failed
            }
            Err(join) => {
                tracing::error!(
                    job = name,
                    panic = join.is_panic(),
                    "background job panicked or was cancelled"
                );
                Outcome::Failed
            }
        };
        self.record(name, outcome, Some(started.elapsed()));
        outcome
    }

    /// Sleep until the next tick: a random part of the jitter first (`first`), else the
    /// period plus one; for an aligned schedule, the next boundary and then a random
    /// part of the jitter. False once shutdown is requested.
    async fn wait(&self, every: &Every, first: bool) -> bool {
        if let Some(boundary) = every.next_boundary(self.now()) {
            // Slept in naps by tokio's monotonic clock, each checked against the wall
            // clock, so the run never starts before its boundary by the wall clock.
            while let Ok(left) = boundary.duration_since(self.now()) {
                if left.is_zero() || !self.sleep(left.min(ALIGNED_NAP)).await {
                    break;
                }
            }
            return self.sleep(every.spread()).await;
        }
        let delay = if first {
            every.spread()
        } else {
            every.period.saturating_add(every.spread())
        };
        self.sleep(delay).await
    }

    /// Sleep for `delay`. False once shutdown is requested.
    async fn sleep(&self, delay: Duration) -> bool {
        tokio::select! {
            () = self.shutdown.cancelled() => false,
            () = tokio::time::sleep(delay) => !self.shutdown.is_cancelled(),
        }
    }
}

/// How often a singleton's run checks that its lock's connection is alive.
pub const LOCK_CHECK: Duration = Duration::from_secs(2);

/// How long a dedicated singleton connection may take to open and try its lock.
const CONNECT_DEADLINE: Duration = Duration::from_secs(10);

/// Resolves when the lock is not seen held within a check: the session ended, or its
/// connection hangs half-open (a lost node, a partition), which a check without a
/// deadline would wait out for as long as TCP takes to give up while another replica
/// takes the lock. The caller then closes the connection.
async fn lock_lost(conn: &mut sqlx::PgConnection, name: &'static str, lock_id: i64) {
    loop {
        tokio::time::sleep(LOCK_CHECK).await;
        let held = tokio::time::timeout(
            LOCK_CHECK,
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory'
                    AND pid = pg_backend_pid() AND granted
                    AND objsubid = 1
                    AND ((classid::bigint << 32) | objid::bigint) = $1)",
            )
            .bind(lock_id)
            .fetch_one(&mut *conn),
        )
        .await;
        match held {
            Ok(Ok(true)) => {}
            outcome => {
                tracing::warn!(job = name, ?outcome, "the job's lock is no longer held");
                return;
            }
        }
    }
}

/// Whether this session took the advisory lock.
async fn try_lock_on(conn: &mut sqlx::PgConnection, lock_id: i64) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(lock_id)
        .fetch_one(conn)
        .await
}

/// The advisory lock on a connection of its own, or `None` if another session holds it.
async fn try_lock(
    pool: &sqlx::PgPool,
    lock_id: i64,
) -> sqlx::Result<Option<sqlx::pool::PoolConnection<sqlx::Postgres>>> {
    let mut conn = pool.acquire().await?;
    let got = try_lock_on(&mut conn, lock_id).await?;
    Ok(got.then_some(conn))
}

/// The advisory lock on the dedicated connection in `kept`, or `None` if another
/// session holds it. A kept connection that fails to answer is dropped and replaced
/// once; a fresh one that fails is dropped too, and the error returned, so the next
/// tick starts from a new connection.
async fn try_lock_dedicated<'a>(
    kept: &'a mut Option<sqlx::PgConnection>,
    connect: &sqlx::postgres::PgConnectOptions,
    lock_id: i64,
) -> anyhow::Result<Option<&'a mut sqlx::PgConnection>> {
    use sqlx::ConnectOptions as _;

    let reused = match kept.as_mut() {
        Some(conn) => Some(tokio::time::timeout(LOCK_CHECK, try_lock_on(conn, lock_id)).await),
        None => None,
    };
    let got = if let Some(Ok(Ok(got))) = reused {
        got
    } else {
        if let Some(failed) = reused {
            tracing::debug!(?failed, "the singleton's connection failed; reconnecting");
        }
        *kept = None;
        let fresh = tokio::time::timeout(CONNECT_DEADLINE, async {
            let mut conn = connect.connect().await?;
            let got = try_lock_on(&mut conn, lock_id).await?;
            Ok::<_, sqlx::Error>((conn, got))
        })
        .await
        .map_err(|_| anyhow::anyhow!("opening the singleton's connection timed out"))??;
        let (conn, got) = fresh;
        *kept = Some(conn);
        got
    };
    Ok(if got { kept.as_mut() } else { None })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    /// A wall clock that moves with tokio's paused one: this time at this instant.
    #[derive(Debug)]
    struct Paused(Mutex<(SystemTime, tokio::time::Instant)>);

    impl Clock for Paused {
        fn now(&self) -> OffsetDateTime {
            let (wall, at) = *self.0.lock().unwrap();
            (wall + at.elapsed()).into()
        }
    }

    impl Paused {
        /// Set the wall clock to `since` the epoch, from now on the paused clock.
        fn set(&self, since: Duration) {
            *self.0.lock().unwrap() = (UNIX_EPOCH + since, tokio::time::Instant::now());
        }

        fn since(&self) -> Duration {
            since(self.now().into())
        }
    }

    /// Jobs on a paused wall clock standing at `since` the epoch, and that clock.
    fn paused(since: Duration) -> (Jobs, Arc<Paused>) {
        let clock = Arc::new(Paused(Mutex::new((
            UNIX_EPOCH + since,
            tokio::time::Instant::now(),
        ))));
        let jobs = Jobs::new(CancellationToken::new()).with_clock(clock.clone());
        (jobs, clock)
    }

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn since(t: SystemTime) -> Duration {
        t.duration_since(UNIX_EPOCH).unwrap()
    }

    /// 2026-10-12 11:00:00 UTC, a Monday.
    const ELEVEN: u64 = 1_791_802_800;

    /// The `n`th hour from 11:00, since the epoch.
    fn hour(n: u32) -> Duration {
        Duration::from_secs(ELEVEN) + HOUR * n
    }

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn the_next_boundary_is_strictly_after_now() {
        let hourly = Every::aligned(HOUR, Duration::ZERO);
        assert_eq!(hourly.next_boundary(at(ELEVEN - 1)), Some(at(ELEVEN)));
        assert_eq!(hourly.next_boundary(at(ELEVEN)), Some(at(ELEVEN + 3600)));
        assert_eq!(
            hourly.next_boundary(at(ELEVEN + 1)),
            Some(at(ELEVEN + 3600))
        );
        assert_eq!(hourly.latest_boundary(at(ELEVEN)), Some(at(ELEVEN)));
        assert_eq!(hourly.latest_boundary(at(ELEVEN + 3599)), Some(at(ELEVEN)));
        assert_eq!(Every::new(HOUR).next_boundary(at(ELEVEN)), None);
        assert_eq!(Every::new(HOUR).latest_boundary(at(ELEVEN)), None);

        // Before the first boundary after the epoch.
        let late = Every::aligned(DAY, 3 * HOUR);
        assert_eq!(late.next_boundary(UNIX_EPOCH), Some(at(3 * 3600)));
        assert_eq!(late.latest_boundary(at(3 * 3600 - 1)), None);
        // 03:00 UTC.
        assert_eq!(
            late.next_boundary(at(ELEVEN)),
            Some(at(ELEVEN - 11 * 3600 + DAY.as_secs() + 3 * 3600))
        );
    }

    #[test]
    fn a_boundary_past_any_clock_is_far_off_not_a_panic() {
        let never = Every::aligned(Duration::MAX, Duration::ZERO);
        let next = never.next_boundary(at(ELEVEN)).unwrap();
        assert!(next > at(ELEVEN) + 1000 * 365 * DAY);
    }

    #[test]
    fn an_offset_of_a_period_or_more_is_reduced() {
        let a = Every::aligned(HOUR, Duration::from_mins(90));
        assert_eq!(a.offset(), Some(Duration::from_mins(30)));
        assert_eq!(a.next_boundary(at(ELEVEN)), Some(at(ELEVEN + 1800)));
        assert_eq!(Every::aligned(HOUR, HOUR).offset(), Some(Duration::ZERO));
        assert_eq!(Every::new(HOUR).offset(), None);
        let zero = Every::aligned(Duration::ZERO, Duration::from_secs(1));
        assert_eq!(zero.period(), Duration::from_millis(1));
        assert_eq!(zero.offset(), Some(Duration::ZERO));
    }

    #[test]
    fn monday_is_four_days_after_the_epoch() {
        let mondays = Every::aligned(7 * DAY, 4 * DAY);
        // Wednesday 2026-10-14 12:00 UTC to Monday 2026-10-19 00:00 UTC.
        assert_eq!(
            mondays.next_boundary(at(1_791_979_200)),
            Some(at(1_792_368_000))
        );
        assert_eq!(
            mondays.latest_boundary(at(1_791_979_200)),
            Some(at(1_792_368_000 - 7 * 86_400))
        );
        // From the boundary itself, the next Monday.
        assert_eq!(
            mondays.next_boundary(at(1_792_368_000)),
            Some(at(1_792_368_000 + 7 * 86_400))
        );
    }

    #[test]
    fn the_default_jitter_is_small_for_an_aligned_schedule() {
        assert_eq!(
            Every::aligned(7 * DAY, Duration::ZERO).jitter,
            ALIGNED_JITTER
        );
        assert_eq!(
            Every::aligned(Duration::from_secs(10), Duration::ZERO).jitter,
            Duration::from_secs(1)
        );
    }

    fn chicago() -> Zone {
        Zone::parse("America/Chicago").unwrap()
    }

    fn st(t: OffsetDateTime) -> SystemTime {
        t.into()
    }

    #[test]
    fn a_daily_time_in_the_skipped_hour_runs_once_after_the_skip() {
        use time::macros::{datetime, time};
        let daily = Every::daily_at(time!(02:30), chicago());
        assert_eq!(daily.offset(), None);
        assert_eq!(daily.period(), DAY);
        // 2027-03-13 02:30 CST, then 2027-03-14 03:30 CDT (02:30 never happens), then
        // 2027-03-15 02:30 CDT: 24 hours, then 23.
        let at = |t| daily.next_boundary(st(t)).unwrap();
        assert_eq!(
            at(datetime!(2027-03-13 00:00 UTC)),
            st(datetime!(2027-03-13 08:30 UTC))
        );
        assert_eq!(
            at(datetime!(2027-03-13 08:30 UTC)),
            st(datetime!(2027-03-14 08:30 UTC))
        );
        assert_eq!(
            at(datetime!(2027-03-14 08:30 UTC)),
            st(datetime!(2027-03-15 07:30 UTC))
        );
        assert_eq!(
            daily.latest_boundary(st(datetime!(2027-03-15 07:29 UTC))),
            Some(st(datetime!(2027-03-14 08:30 UTC)))
        );
    }

    #[test]
    fn a_daily_time_in_the_repeated_hour_runs_once_at_its_first_occurrence() {
        use time::macros::{datetime, time};
        let daily = Every::daily_at(time!(01:30), chicago());
        let at = |t| daily.next_boundary(st(t)).unwrap();
        // 2027-11-07 01:30 CDT is 06:30 UTC; 01:30 CST at 07:30 UTC does not run.
        assert_eq!(
            at(datetime!(2027-11-06 07:00 UTC)),
            st(datetime!(2027-11-07 06:30 UTC))
        );
        for between in [
            datetime!(2027-11-07 06:30 UTC),
            datetime!(2027-11-07 07:15 UTC),
            datetime!(2027-11-07 07:30 UTC),
        ] {
            assert_eq!(
                at(between),
                st(datetime!(2027-11-08 07:30 UTC)),
                "{between}"
            );
        }
        assert_eq!(
            daily.latest_boundary(st(datetime!(2027-11-07 07:45 UTC))),
            Some(st(datetime!(2027-11-07 06:30 UTC)))
        );
        assert_eq!(
            daily.latest_boundary(st(datetime!(2027-11-07 06:29 UTC))),
            Some(st(datetime!(2027-11-06 06:30 UTC)))
        );
    }

    #[test]
    fn a_daily_time_follows_the_zone_not_utc() {
        use time::macros::{datetime, time};
        let utc = Every::daily_at(time!(03:00), Zone::utc());
        assert_eq!(
            utc.next_boundary(st(datetime!(2027-06-01 03:00 UTC))),
            Some(st(datetime!(2027-06-02 03:00 UTC)))
        );
        // Kiritimati is UTC+14: its 03:00 on 2027-06-02 is 13:00 UTC the day before.
        let ahead = Every::daily_at(time!(03:00), Zone::parse("Pacific/Kiritimati").unwrap());
        assert_eq!(
            ahead.next_boundary(st(datetime!(2027-06-01 12:00 UTC))),
            Some(st(datetime!(2027-06-01 13:00 UTC)))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_daily_job_runs_once_a_day_across_the_fall_change() {
        use time::macros::{datetime, time};
        // 2027-11-06 00:00 CDT.
        let (jobs, clock) = paused(since(st(datetime!(2027-11-06 05:00 UTC))));
        let (starts, task) = recorder(&clock);
        let daily = Every::daily_at(time!(01:30), chicago()).jitter(Duration::ZERO);
        jobs.every_replica("nightly", daily.clone(), task);
        until(|| starts.lock().unwrap().len() >= 3).await;
        jobs.shutdown().cancel();
        jobs.stopped().await;
        let expected = [
            datetime!(2027-11-06 06:30 UTC),
            datetime!(2027-11-07 06:30 UTC),
            datetime!(2027-11-08 07:30 UTC),
        ];
        for (&t, want) in starts.lock().unwrap().iter().zip(expected) {
            let want = since(st(want));
            assert!(
                (want..want + 10 * MS).contains(&t),
                "ran at {t:?}, want {want:?}"
            );
        }
        // The task's own clock is the jobs' clock.
        let now: SystemTime = jobs.clock().now().into();
        assert_eq!(
            daily.latest_boundary(now),
            Some(st(datetime!(2027-11-08 07:30 UTC)))
        );
    }

    /// Run the paused clock forward until `done` holds (or five days of virtual time).
    async fn until(done: impl Fn() -> bool) {
        for _ in 0..5 * 1440 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
        panic!("condition never held");
    }

    /// The wall times at which each run started.
    type Starts = Arc<Mutex<Vec<Duration>>>;

    /// A task that records when each run starts by `clock`, and those times.
    fn recorder(
        clock: &Arc<Paused>,
    ) -> (
        Starts,
        impl Fn() -> std::future::Ready<anyhow::Result<()>> + Send + Sync + 'static,
    ) {
        let starts = Arc::new(Mutex::new(Vec::new()));
        let s = starts.clone();
        let clock = clock.clone();
        let task = move || {
            s.lock().unwrap().push(clock.since());
            std::future::ready(Ok(()))
        };
        (starts, task)
    }

    #[tokio::test(start_paused = true)]
    async fn an_aligned_job_runs_at_each_boundary_and_not_before() {
        let (jobs, clock) = paused(hour(0).saturating_sub(500 * MS));
        let (starts, task) = recorder(&clock);
        jobs.every_replica(
            "hourly",
            Every::aligned(HOUR, Duration::ZERO).jitter(Duration::ZERO),
            task,
        );
        until(|| starts.lock().unwrap().len() >= 3).await;
        jobs.shutdown().cancel();
        jobs.stopped().await;
        let starts = starts.lock().unwrap();
        for (n, &t) in (0..).zip(starts.iter().take(3)) {
            let boundary = hour(n);
            assert!(
                (boundary..boundary + 10 * MS).contains(&t),
                "run {n} at {t:?}, boundary {boundary:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn jitter_comes_after_the_boundary() {
        let (jobs, clock) = paused(hour(0).saturating_sub(10_000 * MS));
        let (starts, task) = recorder(&clock);
        jobs.every_replica(
            "hourly",
            Every::aligned(HOUR, Duration::ZERO).jitter(Duration::from_secs(30)),
            task,
        );
        until(|| starts.lock().unwrap().len() >= 4).await;
        jobs.shutdown().cancel();
        jobs.stopped().await;
        for (n, &t) in (0..).zip(starts.lock().unwrap().iter().take(4)) {
            let boundary = hour(n);
            assert!(
                (boundary..boundary + 30_000 * MS).contains(&t),
                "run {n} at {t:?}, boundary {boundary:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_run_past_boundaries_skips_them() {
        let (jobs, clock) = paused(hour(0).saturating_sub(1000 * MS));
        let starts = Arc::new(Mutex::new(Vec::new()));
        let s = starts.clone();
        let runs = Arc::new(AtomicUsize::new(0));
        let r = runs.clone();
        let c = clock.clone();
        jobs.every_replica(
            "slow",
            Every::aligned(HOUR, Duration::ZERO).jitter(Duration::ZERO),
            move || {
                s.lock().unwrap().push(c.since());
                let first = r.fetch_add(1, SeqCst) == 0;
                async move {
                    if first {
                        // Past 12:00 and 13:00, to 13:30.
                        tokio::time::sleep(Duration::from_mins(150)).await;
                    }
                    Ok(())
                }
            },
        );
        until(|| runs.load(SeqCst) >= 3).await;
        jobs.shutdown().cancel();
        jobs.stopped().await;
        let starts: Vec<u64> = starts
            .lock()
            .unwrap()
            .iter()
            .map(Duration::as_secs)
            .collect();
        assert_eq!(
            &starts[..3],
            [hour(0), hour(3), hour(4)].map(|h| h.as_secs())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_wall_clock_is_waited_for_even_when_tokios_runs_ahead() {
        // The wall clock stepped back by an hour just before 11:00: the run waits for
        // 11:00 by the wall clock, though tokio's clock passed the hour it slept for.
        let (jobs, clock) = paused(hour(0).saturating_sub(1000 * MS));
        let (starts, task) = recorder(&clock);
        jobs.every_replica(
            "hourly",
            Every::aligned(HOUR, Duration::ZERO).jitter(Duration::ZERO),
            task,
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        clock.set(hour(0).saturating_sub(HOUR + 500 * MS));
        until(|| !starts.lock().unwrap().is_empty()).await;
        jobs.shutdown().cancel();
        jobs.stopped().await;
        let first = starts.lock().unwrap()[0];
        assert!(first >= hour(0), "ran at {first:?}, before its boundary");
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_ends_a_long_aligned_wait() {
        let (jobs, clock) = paused(hour(0));
        let (starts, task) = recorder(&clock);
        jobs.every_replica("weekly", Every::aligned(7 * DAY, 4 * DAY), task);
        tokio::time::sleep(Duration::from_secs(5)).await;
        let asked = tokio::time::Instant::now();
        jobs.shutdown().cancel();
        jobs.stopped().await;
        assert!(asked.elapsed() < Duration::from_secs(1));
        assert!(starts.lock().unwrap().is_empty());
    }

    /// A counter and a task that bumps it.
    fn counter() -> (
        Arc<AtomicUsize>,
        impl Fn() -> std::future::Ready<anyhow::Result<()>> + Send + Sync + 'static,
    ) {
        let n = Arc::new(AtomicUsize::new(0));
        let m = n.clone();
        (n, move || {
            m.fetch_add(1, SeqCst);
            std::future::ready(Ok(()))
        })
    }

    #[tokio::test(start_paused = true)]
    async fn a_child_stops_alone_and_with_its_parent() {
        let jobs = Jobs::new(CancellationToken::new());
        let minute = Every::new(Duration::from_mins(1)).jitter(Duration::ZERO);
        let (kept, task) = counter();
        jobs.every_replica("kept", minute.clone(), task);
        let channel = jobs.child();
        let (removed, task) = counter();
        channel.every_replica("removed", minute.clone(), task);
        until(|| removed.load(SeqCst) >= 2).await;

        // Removed: its loop ends and stays ended; the parent's goes on.
        channel.shutdown().cancel();
        channel.stopped().await;
        let (at, kept_at) = (removed.load(SeqCst), kept.load(SeqCst));
        until(|| kept.load(SeqCst) >= kept_at + 3).await;
        assert_eq!(removed.load(SeqCst), at);
        assert!(!jobs.shutdown().is_cancelled());

        // The parent's shutdown reaches a child, and `stopped` waits for its loops.
        let late = jobs.child();
        let (n, task) = counter();
        late.every_replica("late", minute, task);
        until(|| n.load(SeqCst) >= 1).await;
        jobs.shutdown().cancel();
        jobs.stopped().await;
        assert!(late.shutdown().is_cancelled());
        let stopped_at = n.load(SeqCst);
        tokio::time::sleep(Duration::from_mins(5)).await;
        assert_eq!(n.load(SeqCst), stopped_at);
    }
}
