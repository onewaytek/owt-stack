//! The Postgres pool and migrations.

use std::time::Duration;

use sqlx::PgPool;
use sqlx::migrate::Migrator;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use time::OffsetDateTime;

/// Pool sizing and the server-side limits each connection carries. The defaults suit
/// a small app on one replica; size a busy one from measurement (connections are the
/// scarcest resource a replica holds).
#[derive(Clone, Debug)]
pub struct PoolConfig {
    /// Most connections open at once.
    pub max: u32,
    /// Connections kept open when idle.
    pub min: u32,
    /// How long a caller waits for a connection before failing (5 s by default). A
    /// saturated pool then fails a request in seconds, as a 503, instead of holding
    /// it for the whole request deadline.
    pub acquire_timeout: Duration,
    /// Postgres's `statement_timeout` for every connection (30 s by default, the
    /// `owt_web::Limits` request deadline): a query whose request has timed out stops
    /// on the server too, instead of running on, holding its locks. `None` leaves the
    /// server's setting. Migrations through [`migrate_locked`] run without it; other
    /// long work sets its own with `SET LOCAL statement_timeout` in its transaction, or
    /// runs on a pool built with `None`.
    pub statement_timeout: Option<Duration>,
    /// Postgres's `idle_in_transaction_session_timeout` for every connection (60 s by
    /// default): a transaction left open while its task awaits something else ends,
    /// and so do its locks and its connection. `None` leaves the server's setting.
    pub idle_in_transaction_timeout: Option<Duration>,
    /// Whether the pool pings a connection before handing it out (`false` by default).
    /// The ping is a round trip on every acquire, doubling the cost of a request's
    /// single query; without it a connection that died while idle fails its query
    /// instead, which a request answers as a 503 and the pool replaces. `true` trades
    /// that round trip for fewer such errors after a database restart.
    pub test_before_acquire: bool,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max: 10,
            min: 1,
            acquire_timeout: Duration::from_secs(5),
            statement_timeout: Some(Duration::from_secs(30)),
            idle_in_transaction_timeout: Some(Duration::from_secs(60)),
            test_before_acquire: false,
        }
    }
}

/// The variable [`PoolConfig::from_env`] reads the pool's size from.
pub const POOL_MAX_VAR: &str = "DB_POOL_MAX";

impl PoolConfig {
    /// The defaults, with [`max`](Self::max) from `DB_POOL_MAX` ([`POOL_MAX_VAR`]) when
    /// it is set: one name for every app, so a deployment sizes any app's pool the
    /// same way.
    ///
    /// # Errors
    /// `DB_POOL_MAX` is set but is not a whole number above zero.
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_vars(&crate::env::Vars::Process)
    }

    /// [`from_env`](Self::from_env), reading `vars`: for tests.
    ///
    /// # Errors
    /// As [`from_env`](Self::from_env).
    pub fn from_vars(vars: &crate::env::Vars) -> anyhow::Result<Self> {
        let defaults = Self::default();
        let max = vars.parse_or(POOL_MAX_VAR, defaults.max)?;
        anyhow::ensure!(max > 0, "{POOL_MAX_VAR} must be above zero");
        Ok(Self {
            max,
            min: defaults.min.min(max),
            ..defaults
        })
    }

    /// The pool's sizing, and every new connection's session zone set to UTC.
    fn options(&self) -> PgPoolOptions {
        PgPoolOptions::new()
            .max_connections(self.max)
            .min_connections(self.min)
            .acquire_timeout(self.acquire_timeout)
            .test_before_acquire(self.test_before_acquire)
            .after_connect(|conn, _| Box::pin(pin_utc(conn)))
    }

    /// `opts` with this config's server-side limits as startup parameters, which win
    /// over the same ones in the URL's `options`.
    fn limits(&self, opts: PgConnectOptions) -> PgConnectOptions {
        let ms = |d: Duration| d.as_millis().to_string();
        let mut params = Vec::new();
        if let Some(t) = self.statement_timeout {
            params.push(("statement_timeout", ms(t)));
        }
        if let Some(t) = self.idle_in_transaction_timeout {
            params.push(("idle_in_transaction_session_timeout", ms(t)));
        }
        if params.is_empty() {
            opts
        } else {
            opts.options(params)
        }
    }

    /// Connect to `url` now, as [`connect_within`](Self::connect_within) does with
    /// [`STARTUP_PATIENCE`]: startup survives a database that is unreachable for a
    /// minute (an offline backup's fence, a switchover) and fails after that.
    pub async fn connect(&self, url: &str) -> sqlx::Result<PgPool> {
        self.connect_within(url, STARTUP_PATIENCE).await
    }

    /// Connect to `url` now, trying again while the database is unreachable until
    /// `patience` has passed since the first attempt; [`Duration::ZERO`] tries once.
    /// Unreachable is a network error, a connection attempt that timed out, or
    /// Postgres refusing connections while it starts or stops; each retry logs a
    /// warning. Anything else (a refused password, a database that does not exist, a
    /// certificate that does not verify) fails at once, as it would on every
    /// attempt. Each attempt also retries a refused connection within
    /// `acquire_timeout`, so the last can end that long after `patience`. Warns when
    /// the connection's TLS is not verified (see [`unverified_tls`]).
    ///
    /// Every connection's session zone is UTC (see [`assert_utc`]), and connecting
    /// fails, without retrying, when a connection says otherwise.
    pub async fn connect_within(&self, url: &str, patience: Duration) -> sqlx::Result<PgPool> {
        let opts = self.limits(url.parse()?);
        warn_if_unverified(&opts);
        let deadline = tokio::time::Instant::now() + patience;
        let mut wait = Duration::from_millis(500);
        loop {
            match self.options().connect_with(opts.clone()).await {
                Ok(pool) => {
                    if let Err(e) = assert_utc(&pool).await {
                        pool.close().await;
                        return Err(e);
                    }
                    return Ok(pool);
                }
                Err(error)
                    if unreachable(&error) && tokio::time::Instant::now() + wait < deadline =>
                {
                    tracing::warn!(%error, retry_in = ?wait, "the database is unreachable; trying again");
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(Duration::from_secs(5));
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// A pool that connects on first use: startup survives a slow database. Warns
    /// as [`PoolConfig::connect`] does. Its connections' session zone is pinned to
    /// UTC as well; nothing has connected yet to check it, so call [`assert_utc`]
    /// once the database answers (a readiness check, the migrations).
    pub fn connect_lazy(&self, url: &str) -> sqlx::Result<PgPool> {
        let opts = self.limits(url.parse()?);
        warn_if_unverified(&opts);
        Ok(self.options().connect_lazy_with(opts))
    }

    /// A second pool on the same database and settings as `pool`, with its own
    /// connections and this sizing and limits, connecting on first use. For work that
    /// must never queue behind the general traffic.
    #[must_use]
    pub fn reserve_beside(&self, pool: &PgPool) -> PgPool {
        let opts = self.limits((*pool.connect_options()).clone());
        self.options().connect_lazy_with(opts)
    }
}

/// Set a new connection's session zone to UTC.
async fn pin_utc(conn: &mut sqlx::PgConnection) -> sqlx::Result<()> {
    sqlx::query("SET TimeZone TO 'UTC'").execute(conn).await?;
    Ok(())
}

/// Check that the session zone is UTC: an error naming the zone otherwise.
///
/// Every pool [`PoolConfig`] builds sets `TimeZone` to UTC on each new connection, on
/// top of the `TimeZone=UTC` sqlx sends at startup (which wins over a URL's
/// `options` and a role's or database's default), so the pin does not rest on a
/// driver default; [`PoolConfig::connect`] runs this check before it returns the pool. With the session
/// zone pinned, `current_date`, `now()::date`, `date_trunc('day', ts)` and a
/// `timestamptz` printed as text are the UTC ones on every server, whatever its
/// `timezone` setting, the role's or the database's; a civil date in another zone is
/// always explicit (`ts AT TIME ZONE $zone`, or `owt_time::sql`). The check fails when
/// something between the app and Postgres overrides the pin: a pooler that hands
/// statements to sessions which never ran the `SET` (`PgBouncer` in transaction mode)
/// would let those expressions follow the server's default zone instead.
///
/// # Errors
/// The query fails, or the session zone is not `UTC` (`Etc/UTC` also passes).
pub async fn assert_utc<'e, E: sqlx::PgExecutor<'e>>(executor: E) -> sqlx::Result<()> {
    let zone: String = sqlx::query_scalar("SHOW TimeZone")
        .fetch_one(executor)
        .await?;
    if matches!(zone.as_str(), "UTC" | "Etc/UTC") {
        Ok(())
    } else {
        Err(sqlx::Error::Configuration(
            format!(
                "the database session's TimeZone is {zone:?}, not UTC: something overrides \
                 the pool's `SET TimeZone TO 'UTC'`, and the session's date would follow it"
            )
            .into(),
        ))
    }
}

/// The database's clock: `clock_timestamp()`, the moment the query runs, in UTC.
///
/// Read it for a comparison that decides an outcome (a window still open, a cut-off
/// passed, a link expired) where the rows it is compared with were stamped by the
/// database (`DEFAULT now()`, `SET closed_at = clock_timestamp()`). Every replica then
/// reads one clock, so two pods whose clocks drift apart cannot decide the same case
/// two ways, and the app's reading agrees with the stamps.
///
/// `clock_timestamp()` rather than `now()`: `now()` is the start of the transaction,
/// fixed for its length, so inside a transaction that has waited on a lock it reads a
/// time before the wait, and a cut-off that passed during the wait would not have
/// passed yet. `clock_timestamp()` is the time of the reading, as
/// [`OffsetDateTime::now_utc`] is in the app; read it after taking the locks the
/// decision depends on. On a pool (one statement per transaction) the two agree.
/// SQL that wants the transaction's own time writes `now()` itself.
///
/// # Errors
/// The query fails (the connection is lost, the transaction has aborted).
pub async fn now<'e, E: sqlx::PgExecutor<'e>>(executor: E) -> sqlx::Result<OffsetDateTime> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(executor)
        .await
}

/// How long [`PoolConfig::connect`] keeps trying an unreachable database at start: an
/// offline snapshot's fence lasts seconds, and the `OpenShift` template's startup
/// probe allows five minutes.
pub const STARTUP_PATIENCE: Duration = Duration::from_secs(60);

/// Whether `error` says the database could not be reached, rather than that it
/// refused this client: worth another attempt.
fn unreachable(error: &sqlx::Error) -> bool {
    use std::io::ErrorKind as K;
    match error {
        // The network's errors only: rustls reports a certificate that does not
        // verify as `InvalidData`, which no retry changes.
        sqlx::Error::Io(e) => matches!(
            e.kind(),
            K::ConnectionRefused
                | K::ConnectionReset
                | K::ConnectionAborted
                | K::NotConnected
                | K::BrokenPipe
                | K::TimedOut
                | K::UnexpectedEof
                | K::HostUnreachable
                | K::NetworkUnreachable
                | K::AddrNotAvailable
        ),
        sqlx::Error::PoolTimedOut => true,
        // Class 08, connection exception; 57P01-57P03, the server shutting down or
        // starting up.
        sqlx::Error::Database(db) => db
            .code()
            .is_some_and(|c| c.starts_with("08") || matches!(&*c, "57P01" | "57P02" | "57P03")),
        _ => false,
    }
}

/// Whether a connection to anywhere but this machine would go without TLS that
/// checks the server's certificate and name (`sslmode` other than `verify-full`, which
/// is also sqlx's default of `prefer`): on a network another workload shares, the
/// credentials and every query could be read or changed on the way. Set
/// `PGSSLMODE=verify-full` and `PGSSLROOTCERT` (the `OpenShift` template does).
#[must_use]
pub fn unverified_tls(opts: &PgConnectOptions) -> bool {
    use sqlx::postgres::PgSslMode;
    // sqlx keeps an IPv6 host in brackets, as it was written in the URL.
    let local = matches!(opts.get_host(), "localhost" | "127.0.0.1" | "::1" | "[::1]")
        || opts.get_host().starts_with('/');
    !local && !matches!(opts.get_ssl_mode(), PgSslMode::VerifyFull)
}

fn warn_if_unverified(opts: &PgConnectOptions) {
    if unverified_tls(opts) {
        tracing::warn!(
            host = opts.get_host(),
            "Postgres TLS is not verified (sslmode is not verify-full)"
        );
    }
}

/// How [`migrate_locked`] bounds waiting for a table lock. A migration's `ALTER TABLE`
/// queues behind any transaction that holds a lock on the table (a long export, an
/// idle session) and every later query on the table queues behind it, so the whole
/// table stalls. With a `lock_timeout` the statement gives up instead, the migration
/// rolls back, and the run is tried again after a pause, up to `attempts` times.
///
/// A migration that needs a different bound for itself starts with
/// `SET LOCAL lock_timeout = '30s';`: each migration runs in its own transaction, and
/// that setting replaces this one until the transaction ends.
///
/// It also says what the run does about migrations its ledger records but the
/// migrator does not know ([`UnknownApplied`]).
#[derive(Clone, Copy, Debug)]
pub struct MigrateLock {
    /// Postgres's `lock_timeout` while migrating (5 s by default); `None` waits
    /// without limit.
    pub timeout: Option<Duration>,
    /// Runs tried before giving up on a lock timeout (5 by default; at least 1). Any
    /// other failure is not retried.
    pub attempts: u32,
    /// Pause after the first timed-out run (1 s by default), doubling after each.
    pub backoff: Duration,
    /// Migrations the ledger records as applied that the migrator does not know
    /// ([`UnknownApplied::Tolerate`] by default, for rolling deploys).
    pub unknown: UnknownApplied,
}

/// What a run does about a version its ledger records as applied that the migrator
/// does not have: a newer release's migration, met by a pod of the release before it
/// that starts (or restarts) during or after a rolling deploy.
///
/// Either way, a migration the migrator does know must match the checksum the ledger
/// recorded for it: a shipped migration whose file changed fails every start
/// (`VersionMismatch`), in CI, under `just migrate` and in production alike.
///
/// Tolerating them is the rolling-deploy contract: each release's migrations must be
/// backward compatible with the release before it (add a column, table or index; drop
/// or rename only in a later release, once no running binary reads the old shape),
/// because pods of both releases run against the migrated schema.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UnknownApplied {
    /// Start anyway, logging the versions (the default). The migrator applies the
    /// migrations it knows that are pending, and leaves the newer ones as they are.
    #[default]
    Tolerate,
    /// Refuse them, as a bare `sqlx::migrate!()` does (`VersionMissing`), unless the
    /// migrator itself was told to ignore them (`set_ignore_missing(true)`). For a
    /// check that no release has applied migrations unknown to this one.
    Refuse,
}

impl std::str::FromStr for UnknownApplied {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s {
            "tolerate" => Ok(Self::Tolerate),
            "refuse" => Ok(Self::Refuse),
            _ => anyhow::bail!("{UNKNOWN_APPLIED_VAR} is not 'tolerate' or 'refuse': {s:?}"),
        }
    }
}

/// The variable [`MigrateLock::from_env`] reads [`MigrateLock::unknown`] from:
/// `tolerate` or `refuse`.
pub const UNKNOWN_APPLIED_VAR: &str = "MIGRATE_UNKNOWN_APPLIED";

impl Default for MigrateLock {
    fn default() -> Self {
        Self {
            timeout: Some(Duration::from_secs(5)),
            attempts: 5,
            backoff: Duration::from_secs(1),
            unknown: UnknownApplied::Tolerate,
        }
    }
}

impl MigrateLock {
    /// The defaults, with `MIGRATE_LOCK_TIMEOUT_MS` (`0` for no limit),
    /// `MIGRATE_LOCK_ATTEMPTS` and `MIGRATE_UNKNOWN_APPLIED` ([`UNKNOWN_APPLIED_VAR`])
    /// read when set; this is what [`migrate_locked`] uses.
    ///
    /// # Errors
    ///
    /// When a number is set and is not a whole number, or `MIGRATE_UNKNOWN_APPLIED`
    /// is set to anything but `tolerate` or `refuse`.
    pub fn from_env() -> anyhow::Result<Self> {
        let mut lock = Self::default();
        if let Some(ms) = crate::env::var("MIGRATE_LOCK_TIMEOUT_MS") {
            let ms: u64 = ms
                .parse()
                .map_err(|_| anyhow::anyhow!("MIGRATE_LOCK_TIMEOUT_MS is not a number: {ms:?}"))?;
            lock.timeout = (ms > 0).then(|| Duration::from_millis(ms));
        }
        if let Some(n) = crate::env::var("MIGRATE_LOCK_ATTEMPTS") {
            lock.attempts = n
                .parse()
                .map_err(|_| anyhow::anyhow!("MIGRATE_LOCK_ATTEMPTS is not a number: {n:?}"))?;
        }
        if let Some(v) = crate::env::var(UNKNOWN_APPLIED_VAR) {
            lock.unknown = v.parse()?;
        }
        Ok(lock)
    }
}

/// Apply `migrator` under the advisory lock `lock_id`, held on one connection for the
/// whole run, so replicas starting together (or a migrate Job racing a rollout)
/// migrate once and the rest wait. sqlx takes its own lock too; an explicit id lets
/// another migrator (a predecessor app on the same schema) exclude this one. When the
/// run fails, that connection is closed rather than pooled: sqlx's failed run leaves
/// its lock held on it, so the pool stays usable (to retry, or to ask what failed).
///
/// A statement that cannot get a lock on a table or a row within the [`MigrateLock`]
/// timeout (5 s; [`MigrateLock::from_env`] reads the overrides) fails, and the run is
/// retried with a growing pause, each retry logged. The advisory locks, `lock_id` and
/// sqlx's own (one per database, shared by every migrator on it), are waited for
/// without that limit: both are taken before the timeout is set. A run with a
/// `-- no-transaction` migration still to apply gets no timeout at all: such a
/// migration that fails leaves its ledger row dirty, which no retry gets past.
///
/// Versions the ledger records that `migrator` does not know (a newer release's, met
/// during a rolling deploy) are tolerated and logged, not refused as a bare
/// `sqlx::migrate!()` run refuses them; a known migration whose checksum changed still
/// fails. See [`UnknownApplied`] for the contract that makes this safe, and for
/// `MIGRATE_UNKNOWN_APPLIED=refuse`.
pub async fn migrate_locked(
    pool: &PgPool,
    migrator: &Migrator,
    lock_id: i64,
) -> anyhow::Result<()> {
    locked(pool, migrator, None, lock_id, MigrateLock::from_env()?).await
}

/// [`migrate_locked`], applying `migrator`'s migrations up to and including version
/// `target` only. For an app whose own migrations must partly run before a library's
/// (one that renames a table of its own out of the way of the library's), and the
/// rest after.
pub async fn migrate_locked_to(
    pool: &PgPool,
    migrator: &Migrator,
    target: i64,
    lock_id: i64,
) -> anyhow::Result<()> {
    locked(
        pool,
        migrator,
        Some(target),
        lock_id,
        MigrateLock::from_env()?,
    )
    .await
}

/// [`migrate_locked`] (or, with a `target`, [`migrate_locked_to`]) with an explicit
/// [`MigrateLock`] instead of the environment's.
pub async fn migrate_locked_with(
    pool: &PgPool,
    migrator: &Migrator,
    target: Option<i64>,
    lock_id: i64,
    lock: MigrateLock,
) -> anyhow::Result<()> {
    locked(pool, migrator, target, lock_id, lock).await
}

/// Whether `e` is Postgres refusing to wait longer for a lock (`lock_not_available`).
fn lock_timed_out(e: &anyhow::Error) -> bool {
    let db = |e: &sqlx::Error| matches!(e, sqlx::Error::Database(d) if d.code().is_some_and(|c| c == "55P03"));
    match e.downcast_ref::<sqlx::migrate::MigrateError>() {
        Some(
            sqlx::migrate::MigrateError::Execute(e)
            | sqlx::migrate::MigrateError::ExecuteMigration(e, _),
        ) => db(e),
        Some(_) => false,
        None => e.downcast_ref::<sqlx::Error>().is_some_and(db),
    }
}

async fn locked(
    pool: &PgPool,
    migrator: &Migrator,
    target: Option<i64>,
    lock_id: i64,
    lock: MigrateLock,
) -> anyhow::Result<()> {
    let tolerant;
    let migrator = if lock.unknown == UnknownApplied::Tolerate && !migrator.ignore_missing {
        tolerant = ignoring_missing(migrator);
        &tolerant
    } else {
        migrator
    };
    let attempts = lock.attempts.max(1);
    let mut pause = lock.backoff;
    for attempt in 1.. {
        match attempt_locked(pool, migrator, target, lock_id, lock.timeout).await {
            Err(e) if attempt < attempts && lock_timed_out(&e) => {
                tracing::warn!(
                    attempt,
                    attempts,
                    retry_in_ms = u64::try_from(pause.as_millis()).unwrap_or(u64::MAX),
                    error = %crate::logging::scrub(e.as_ref()),
                    "migration could not get its table lock in time; retrying"
                );
                tokio::time::sleep(pause).await;
                pause = pause.saturating_mul(2);
            }
            result => return result,
        }
    }
    unreachable!("the loop returns on its last attempt")
}

/// `migrator` as it is, but ignoring applied versions it does not have. sqlx's
/// `Migrator` is not `Clone`; its fields are public (for `migrate!()`), and naming
/// every one makes a field sqlx adds a compile error here rather than a setting lost.
fn ignoring_missing(migrator: &Migrator) -> Migrator {
    Migrator {
        migrations: migrator.migrations.clone(),
        ignore_missing: true,
        locking: migrator.locking,
        no_tx: migrator.no_tx,
        table_name: migrator.table_name.clone(),
        create_schemas: migrator.create_schemas.clone(),
    }
}

async fn attempt_locked(
    pool: &PgPool,
    migrator: &Migrator,
    target: Option<i64>,
    lock_id: i64,
    lock_timeout: Option<Duration>,
) -> anyhow::Result<()> {
    let mut conn = pool.acquire().await?;
    // Waiting on another replica's migration and building an index both outlast any
    // request's `statement_timeout`; the connection's own setting comes back with
    // `RESET` below, or the connection is closed.
    sqlx::query("SET statement_timeout = 0")
        .execute(&mut *conn)
        .await?;
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(lock_id)
        .execute(&mut *conn)
        .await?;
    // Everything after the first lock reports through `result`, so a failure anywhere
    // still unlocks (or closes) the connection below.
    let mut sqlx_lock = None;
    let result = run_held(&mut conn, migrator, target, lock_timeout, &mut sqlx_lock).await;
    let mut unlocked = Ok(());
    for id in sqlx_lock.into_iter().chain([lock_id]) {
        if let Err(e) = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(id)
            .execute(&mut *conn)
            .await
        {
            unlocked = Err(e);
        }
    }
    let reset = match sqlx::query("RESET statement_timeout")
        .execute(&mut *conn)
        .await
    {
        Ok(_) => sqlx::query("RESET lock_timeout").execute(&mut *conn).await,
        Err(e) => Err(e),
    };
    if result.is_err() || unlocked.is_err() || reset.is_err() {
        // A failed run returns before sqlx releases its own advisory lock (one per
        // database), and a failed unlock leaves this one: back in the pool, the
        // connection would hold them, and every later migration would wait on it. So
        // it is closed instead, which ends the session and its locks.
        let _ = tokio::time::timeout(Duration::from_secs(5), conn.close()).await;
    }
    result?;
    unlocked?;
    reset?;
    tracing::info!("migrations applied");
    Ok(())
}

/// [`attempt_locked`] once `lock_id` is held: sqlx's lock (recorded in `sqlx_lock`, for
/// the caller to release), the lock timeout, and the run.
async fn run_held(
    conn: &mut sqlx::PgConnection,
    migrator: &Migrator,
    target: Option<i64>,
    lock_timeout: Option<Duration>,
    sqlx_lock: &mut Option<i64>,
) -> anyhow::Result<()> {
    // sqlx's own lock too, which `run_direct` takes again (session advisory locks
    // nest, so that returns at once) and releases once.
    if migrator.locking {
        let db: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(&mut *conn)
            .await?;
        let id = sqlx_lock_id(&db);
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(id)
            .execute(&mut *conn)
            .await?;
        *sqlx_lock = Some(id);
    }
    // After both advisory locks: `lock_timeout` also bounds waiting for those, and a
    // replica waiting on another's long migration (or another app's tests migrating
    // the same database) is not a stalled table. Not for a pending no-transaction
    // migration, whose timeout would leave a dirty row instead of a retry.
    let lock_timeout = match lock_timeout {
        Some(t) if pending_no_tx(conn, migrator, target).await? => {
            tracing::info!(
                timeout_ms = u64::try_from(t.as_millis()).unwrap_or(u64::MAX),
                "a no-transaction migration is pending; migrating without a lock timeout"
            );
            None
        }
        t => t,
    };
    if let Some(t) = lock_timeout {
        sqlx::query("SELECT set_config('lock_timeout', $1, false)")
            .bind(format!("{}ms", t.as_millis().max(1)))
            .execute(&mut *conn)
            .await?;
    }
    if migrator.ignore_missing {
        let unknown = unknown_applied(conn, migrator).await?;
        if !unknown.is_empty() {
            tracing::info!(
                ?unknown,
                table = %migrator.table_name,
                "the ledger records migrations this binary does not know (a newer \
                 release's, or adopted copies); starting with them"
            );
        }
    }
    // On the connection itself, not through `Acquire`, so the future is `Send` for any
    // lifetime and a start can be spawned.
    migrator.run_direct(target, &mut *conn, false).await?;
    Ok(())
}

/// The advisory lock id sqlx's Postgres migrator takes for `database`
/// (sqlx-postgres' `generate_lock_id`): the CRC-32 (ISO-HDLC) of the name, times
/// `0x3d32ad9e`. A test pins it against sqlx's own lock.
fn sqlx_lock_id(database: &str) -> i64 {
    let mut crc = !0u32;
    for b in database.bytes() {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    0x3d32_ad9e * i64::from(!crc)
}

/// Whether `migrator` would apply a `-- no-transaction` migration (up to `target`)
/// that its ledger does not record as applied.
async fn pending_no_tx(
    conn: &mut sqlx::PgConnection,
    migrator: &Migrator,
    target: Option<i64>,
) -> sqlx::Result<bool> {
    let candidates: Vec<i64> = migrator
        .iter()
        .filter(|m| m.no_tx && !m.migration_type.is_down_migration())
        .filter(|m| target.is_none_or(|t| m.version <= t))
        .map(|m| m.version)
        .collect();
    if candidates.is_empty() {
        return Ok(false);
    }
    let table = &migrator.table_name;
    let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(table.as_ref())
        .fetch_one(&mut *conn)
        .await?;
    if !exists {
        return Ok(true);
    }
    let applied: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT version FROM {table} WHERE success"
    )))
    .fetch_all(&mut *conn)
    .await?;
    Ok(candidates.iter().any(|v| !applied.contains(v)))
}

/// The versions `migrator`'s ledger records as applied that `migrator` does not have.
async fn unknown_applied(
    conn: &mut sqlx::PgConnection,
    migrator: &Migrator,
) -> sqlx::Result<Vec<i64>> {
    let table = &migrator.table_name;
    let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(table.as_ref())
        .fetch_one(&mut *conn)
        .await?;
    if !exists {
        return Ok(Vec::new());
    }
    let known: Vec<i64> = migrator.iter().map(|m| m.version).collect();
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT version FROM {table} WHERE version <> ALL($1) ORDER BY version"
    )))
    .bind(&known)
    .fetch_all(&mut *conn)
    .await
}

/// `role` as a quoted SQL identifier, for a statement that cannot bind one (`GRANT`):
/// a Postgres role name of lowercase letters, digits and underscores, not starting
/// with a digit, at most 63 bytes.
///
/// # Errors
///
/// When `role` is anything else.
pub fn quoted_role(role: &str) -> anyhow::Result<String> {
    let ok = !role.is_empty()
        && role.len() <= 63
        && !role.starts_with(|c: char| c.is_ascii_digit())
        && role
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    anyhow::ensure!(ok, "not a role name of [a-z0-9_]: {role:?}");
    Ok(format!("\"{role}\""))
}

/// Grant the app's runtime `role` what serving needs in the current schema, as the
/// schema's owner, after the migrations: `USAGE` on the schema, `SELECT`, `INSERT`,
/// `UPDATE` and `DELETE` on every table, `USAGE` and `SELECT` on every sequence, and
/// only `SELECT` on the migration ledgers (`_sqlx_migrations`, `_owt_*_migrations`).
/// Never `TRUNCATE`, `TRIGGER`, `REFERENCES` or ownership, so the role cannot change
/// the schema or drop a trigger. Run it after every migration (it covers the tables
/// that exist when it runs); a crate with tables that need less (`owt_audit`) narrows
/// its own afterwards. Calling it again changes nothing.
///
/// # Errors
///
/// When `role` is not a role name ([`quoted_role`]) or a statement fails.
pub async fn grant_runtime(pool: &PgPool, role: &str) -> anyhow::Result<()> {
    let role = quoted_role(role)?;
    let mut tx = pool.begin().await?;
    let schema: String = sqlx::query_scalar("SELECT quote_ident(current_schema())")
        .fetch_one(&mut *tx)
        .await?;
    for sql in [
        format!("GRANT USAGE ON SCHEMA {schema} TO {role}"),
        format!("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {schema} TO {role}"),
        format!("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA {schema} TO {role}"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&mut *tx)
            .await?;
    }
    let ledgers: Vec<String> = sqlx::query_scalar(
        r"SELECT quote_ident(tablename) FROM pg_tables
          WHERE schemaname = current_schema()
            AND (tablename = '_sqlx_migrations' OR tablename LIKE '\_owt\_%\_migrations')",
    )
    .fetch_all(&mut *tx)
    .await?;
    for ledger in ledgers {
        let sql = format!("REVOKE INSERT, UPDATE, DELETE ON {schema}.{ledger} FROM {role}");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn unknown_applied_parses_its_two_words_only() {
        use super::UnknownApplied;
        assert_eq!(
            "tolerate".parse::<UnknownApplied>().unwrap(),
            UnknownApplied::Tolerate
        );
        assert_eq!(
            "refuse".parse::<UnknownApplied>().unwrap(),
            UnknownApplied::Refuse
        );
        assert!("Refuse".parse::<UnknownApplied>().is_err());
        assert_eq!(
            super::MigrateLock::default().unknown,
            UnknownApplied::Tolerate
        );
    }

    #[test]
    fn the_pool_size_comes_from_db_pool_max() {
        use crate::env::Vars;
        let config = |pairs: &[(&str, &str)]| {
            super::PoolConfig::from_vars(&pairs.iter().copied().collect::<Vars>())
        };
        assert_eq!(config(&[]).unwrap().max, 10);
        assert_eq!(config(&[("DB_POOL_MAX", "25")]).unwrap().max, 25);
        assert_eq!(config(&[("DB_POOL_MAX", "1")]).unwrap().min, 1);
        assert!(config(&[("DB_POOL_MAX", "0")]).is_err());
        assert!(config(&[("DB_POOL_MAX", "ten")]).is_err());
    }

    #[test]
    fn a_role_name_is_quoted_and_anything_else_refused() {
        assert_eq!(
            super::quoted_role("myapp_runtime").unwrap(),
            "\"myapp_runtime\""
        );
        for bad in ["", "1app", "My", "a\"b", "a;b", "a b", &"a".repeat(64)] {
            assert!(super::quoted_role(bad).is_err(), "{bad:?}");
        }
    }

    use super::*;

    #[test]
    fn the_server_side_limits_are_startup_parameters() {
        let opts: PgConnectOptions = "postgres://u@localhost/db".parse().unwrap();
        let set = PoolConfig::default().limits(opts.clone());
        assert_eq!(
            set.get_options(),
            Some("-c statement_timeout=30000 -c idle_in_transaction_session_timeout=60000")
        );
        let none = PoolConfig {
            statement_timeout: None,
            idle_in_transaction_timeout: None,
            ..PoolConfig::default()
        }
        .limits(opts);
        assert_eq!(none.get_options(), None);
    }

    #[test]
    fn the_pool_does_not_ping_before_acquire_unless_told_to() {
        assert!(!PoolConfig::default().options().get_test_before_acquire());
        let pinging = PoolConfig {
            test_before_acquire: true,
            ..PoolConfig::default()
        };
        assert!(pinging.options().get_test_before_acquire());
    }

    #[test]
    fn a_certificate_that_does_not_verify_is_not_unreachable() {
        use std::io::{Error, ErrorKind};
        let io = |kind| sqlx::Error::Io(Error::new(kind, "x"));
        assert!(
            !unreachable(&io(ErrorKind::InvalidData)),
            "rustls's InvalidCertificate"
        );
        assert!(!unreachable(&sqlx::Error::Configuration("x".into())));
        assert!(unreachable(&io(ErrorKind::ConnectionRefused)));
        assert!(unreachable(&io(ErrorKind::HostUnreachable)));
        assert!(unreachable(&sqlx::Error::PoolTimedOut));
    }

    #[tokio::test]
    async fn an_unreachable_database_is_tried_until_patience_runs_out() {
        // Port 1 on loopback refuses at once; sqlx retries that within its acquire
        // timeout, so keep that short.
        let config = PoolConfig {
            acquire_timeout: Duration::from_millis(100),
            ..PoolConfig::default()
        };
        let started = std::time::Instant::now();
        let error = config
            .connect_within(
                "postgres://u:p@127.0.0.1:1/app",
                Duration::from_millis(1_200),
            )
            .await
            .unwrap_err();
        let took = started.elapsed();
        assert!(unreachable(&error), "{error}");
        assert!(took >= Duration::from_millis(500), "retried: {took:?}");
        assert!(took < Duration::from_secs(5), "bounded: {took:?}");

        let started = std::time::Instant::now();
        config
            .connect_within("postgres://u:p@127.0.0.1:1/app", Duration::ZERO)
            .await
            .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "zero tries once"
        );
    }

    #[test]
    fn only_verify_full_counts_as_verified_off_this_machine() {
        let unverified = |url: &str| unverified_tls(&url.parse().unwrap());
        assert!(unverified("postgres://u:p@db.example/app"));
        assert!(unverified("postgres://u:p@db.example/app?sslmode=require"));
        assert!(unverified(
            "postgres://u:p@db.example/app?sslmode=verify-ca"
        ));
        assert!(!unverified(
            "postgres://u:p@db.example/app?sslmode=verify-full"
        ));
        assert!(!unverified("postgres://u:p@localhost/app"));
        assert!(!unverified("postgres://u:p@[::1]/app"), "IPv6 loopback");
        assert!(!unverified("postgres://u:p@127.0.0.1:5432/app"));
    }
}
