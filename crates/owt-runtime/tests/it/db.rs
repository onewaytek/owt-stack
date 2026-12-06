//! `owt_runtime::db` against a real Postgres (`DATABASE_URL`); skipped when it is
//! unset. The test takes a schema of its own and leaves nothing.

use sqlx::migrate::Migrator;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, PgPool};

/// A migration that fails stops `migrate_locked` without leaving an advisory lock
/// held: neither its own nor sqlx's, which sqlx's failed run never releases. Left on a
/// pooled connection, sqlx's would make every later migration of the database wait.
#[tokio::test]
async fn a_failed_migration_leaves_no_lock_held() {
    let Some(url) = owt_runtime::env::var("DATABASE_URL") else {
        return;
    };
    let name = format!("owt_db_{}_{}", std::process::id(), rand::random::<u32>());
    let admin = PgPool::connect(&url).await.expect("DATABASE_URL connects");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {name}")))
        .execute(&admin)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(&name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("0001_fails.sql"), "SELECT 1 / 0;").unwrap();
    let migrator = Migrator::new(dir.as_path()).await.unwrap();

    // One connection, so a lock left on it would still be held after the call; the
    // application name finds its session.
    let opts: PgConnectOptions = url.parse().unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(
            opts.options([("search_path", name.as_str())])
                .application_name(&name),
        )
        .await
        .unwrap();
    let lock_id = i64::from(rand::random::<u32>());
    assert!(
        owt_runtime::db::migrate_locked(&pool, &migrator, lock_id)
            .await
            .is_err()
    );
    // The session ends a moment after the connection's close.
    let mut held = i64::MAX;
    for _ in 0..50 {
        held = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a USING (pid)
             WHERE l.locktype = 'advisory' AND a.application_name = $1",
        )
        .bind(&name)
        .fetch_one(&admin)
        .await
        .unwrap();
        if held == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(held, 0, "an advisory lock outlived the failed migration");
    // The pool still serves.
    let one: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(one, 1);

    pool.close().await;
    std::fs::remove_dir_all(&dir).unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {name} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
}

/// A conflicting lock held in another connection makes `migrate_locked_with` time out
/// on the table lock and retry; it succeeds once the lock is released, and fails
/// cleanly (a `lock_not_available` error, the pool still usable) when the attempts run
/// out first.
#[tokio::test]
async fn a_migration_retries_when_it_cannot_get_its_table_lock() {
    use owt_runtime::db::{MigrateLock, migrate_locked_with};
    use std::time::Duration;

    let Some(url) = owt_runtime::env::var("DATABASE_URL") else {
        return;
    };
    let name = format!("owt_db_{}_{}", std::process::id(), rand::random::<u32>());
    let admin = PgPool::connect(&url).await.expect("DATABASE_URL connects");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {name}")))
        .execute(&admin)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(&name);
    std::fs::create_dir_all(&dir).unwrap();
    let opts: PgConnectOptions = url.parse().unwrap();
    let opts = opts.options([("search_path", name.as_str())]);
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(opts.clone())
        .await
        .unwrap();
    // The table exists first, so the migration's ALTER needs a lock on it.
    sqlx::query("CREATE TABLE held (id int)")
        .execute(&pool)
        .await
        .unwrap();
    std::fs::write(
        dir.join("0001_table.sql"),
        "ALTER TABLE held ADD COLUMN note text;",
    )
    .unwrap();
    let migrator = Migrator::new(dir.as_path()).await.unwrap();
    let lock_id = i64::from(rand::random::<u32>());
    let fast = MigrateLock {
        timeout: Some(Duration::from_millis(200)),
        attempts: 3,
        backoff: Duration::from_millis(50),
        ..MigrateLock::default()
    };

    // The holder reads the table inside a transaction, which excludes the ALTER.
    let mut holder = sqlx::PgConnection::connect_with(&opts).await.unwrap();
    sqlx::query("BEGIN").execute(&mut holder).await.unwrap();
    sqlx::query("LOCK TABLE held IN ACCESS SHARE MODE")
        .execute(&mut holder)
        .await
        .unwrap();

    // Held throughout: every attempt times out, and the call fails cleanly.
    let err = migrate_locked_with(&pool, &migrator, None, lock_id, fast)
        .await
        .expect_err("the lock is never released");
    assert!(
        format!("{err:#}").contains("lock timeout"),
        "not a lock timeout: {err:#}"
    );
    let one: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(one, 1);

    // Released while the migration is between attempts: a later attempt succeeds.
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        sqlx::query("COMMIT").execute(&mut holder).await.unwrap();
    });
    let slow = MigrateLock {
        attempts: 10,
        ..fast
    };
    migrate_locked_with(&pool, &migrator, None, lock_id, slow)
        .await
        .expect("the migration runs once the lock is released");
    release.await.unwrap();
    let has: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns
         WHERE table_schema = $1 AND table_name = 'held' AND column_name = 'note')",
    )
    .bind(&name)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(has);
    // The connection's settings are put back for the pool.
    let t: String = sqlx::query_scalar("SHOW lock_timeout")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_ne!(t, "200ms");

    pool.close().await;
    std::fs::remove_dir_all(&dir).unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {name} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
}

/// A database that becomes reachable while `connect` waits is connected to; one that
/// refuses the password is not retried.
#[tokio::test]
async fn connect_waits_for_a_database_that_comes_up() {
    use std::time::{Duration, Instant};
    let Some(url) = owt_runtime::env::var("DATABASE_URL") else {
        return;
    };
    let opts: PgConnectOptions = url.parse().unwrap();
    let upstream = format!("{}:{}", opts.get_host(), opts.get_port());
    // A port nothing listens on yet; a forwarder to the real server opens on it later.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let forwarder = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            let upstream = upstream.clone();
            tokio::spawn(async move {
                let mut server = tokio::net::TcpStream::connect(upstream).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    let config = owt_runtime::db::PoolConfig {
        max: 1,
        min: 0,
        acquire_timeout: Duration::from_millis(200),
        ..owt_runtime::db::PoolConfig::default()
    };
    let moved = opts.clone().host("127.0.0.1").port(port);
    let via = format!(
        "postgres://{}:{}@127.0.0.1:{port}/{}",
        moved.get_username(),
        url_password(&url),
        moved.get_database().unwrap_or("postgres"),
    );
    let started = Instant::now();
    let pool = config
        .clone()
        .connect_within(&via, Duration::from_secs(20))
        .await
        .expect("connected once the forwarder listened");
    assert!(started.elapsed() >= Duration::from_millis(1_000));
    let one: i32 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(one, 1);
    pool.close().await;

    // A wrong password is the server's refusal, never retried. The acquire timeout
    // is long, so a slow SCRAM exchange under load is not a timeout; a retry would
    // end in the timeout rather than the server's code.
    let wrong = format!(
        "postgres://{}:not-the-password@127.0.0.1:{port}/{}",
        moved.get_username(),
        moved.get_database().unwrap_or("postgres"),
    );
    let patient = owt_runtime::db::PoolConfig {
        acquire_timeout: Duration::from_secs(10),
        ..config
    };
    let error = patient
        .connect_within(&wrong, Duration::from_secs(20))
        .await
        .unwrap_err();
    let code = error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(std::borrow::Cow::into_owned);
    assert_eq!(code.as_deref(), Some("28P01"), "{error}");
    forwarder.abort();
}

/// The password in a `postgres://user:password@…` URL ("" when there is none).
fn url_password(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let userinfo = rest.split_once('@').map_or("", |(u, _)| u);
    userinfo.split_once(':').map_or("", |(_, p)| p).to_owned()
}

/// `db::now` reads the database's clock as it runs: it agrees with the server's own
/// reading, and inside a transaction it moves on while `now()` stays at the start.
#[tokio::test]
async fn now_reads_the_database_clock_as_it_runs() {
    let Some(url) = owt_runtime::env::var("DATABASE_URL") else {
        return;
    };
    let pool = PgPool::connect(&url).await.expect("DATABASE_URL connects");
    let before: time::OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let read = owt_runtime::db::now(&pool).await.unwrap();
    assert!(read >= before, "{read} is before {before}");
    assert_eq!(read.offset(), time::UtcOffset::UTC);

    let mut tx = pool.begin().await.unwrap();
    let started: time::OffsetDateTime = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SELECT pg_sleep(0.05)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let later = owt_runtime::db::now(&mut *tx).await.unwrap();
    assert!(
        later - started >= time::Duration::milliseconds(50),
        "{later} is not after the transaction's start {started} and the sleep"
    );
    tx.rollback().await.unwrap();
}

/// A schema of its own on `DATABASE_URL`, a two-connection pool in it, and a migrations
/// directory holding `files`; `None` without `DATABASE_URL`.
async fn lock_fixture(
    files: &[(&str, &str)],
) -> Option<(PgPool, PgPool, PgConnectOptions, String, std::path::PathBuf)> {
    let url = owt_runtime::env::var("DATABASE_URL")?;
    let name = format!("owt_db_{}_{}", std::process::id(), rand::random::<u32>());
    let admin = PgPool::connect(&url).await.expect("DATABASE_URL connects");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {name}")))
        .execute(&admin)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(&name);
    std::fs::create_dir_all(&dir).unwrap();
    for (file, sql) in files {
        std::fs::write(dir.join(file), sql).unwrap();
    }
    let opts: PgConnectOptions = url.parse().unwrap();
    let opts = opts.options([("search_path", name.as_str())]);
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(opts.clone())
        .await
        .unwrap();
    Some((admin, pool, opts, name, dir))
}

async fn drop_fixture(admin: PgPool, pool: PgPool, name: &str, dir: &std::path::Path) {
    pool.close().await;
    std::fs::remove_dir_all(dir).unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {name} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
}

/// sqlx's own advisory lock (one per database, shared by every migrator on it) is
/// waited for without the lock timeout: another migrator holding it past the timeout
/// delays the run, and does not fail it.
#[tokio::test]
async fn sqlx_s_own_lock_is_waited_for_without_the_lock_timeout() {
    use owt_runtime::db::{MigrateLock, migrate_locked_with};
    use sqlx::migrate::Migrate;
    use std::time::Duration;

    let Some((admin, pool, opts, name, dir)) =
        lock_fixture(&[("0001_table.sql", "CREATE TABLE t (id int);")]).await
    else {
        return;
    };
    let migrator = Migrator::new(dir.as_path()).await.unwrap();
    // Another migrator on the same database, taking sqlx's lock as sqlx does.
    let mut holder = sqlx::PgConnection::connect_with(&opts).await.unwrap();
    holder.lock().await.unwrap();
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(600)).await;
        holder.unlock().await.unwrap();
        holder
    });
    let fast = MigrateLock {
        timeout: Some(Duration::from_millis(100)),
        attempts: 1,
        backoff: Duration::from_millis(50),
        ..MigrateLock::default()
    };
    migrate_locked_with(&pool, &migrator, None, rand::random::<u32>().into(), fast)
        .await
        .expect("the run waits for sqlx's lock instead of timing out");
    drop(release.await.unwrap());
    drop_fixture(admin, pool, &name, &dir).await;
}

/// A pending `-- no-transaction` migration runs without the lock timeout: one that
/// timed out would leave its ledger row dirty, which no retry gets past.
#[tokio::test]
async fn a_no_transaction_migration_waits_for_its_lock() {
    use owt_runtime::db::{MigrateLock, migrate_locked_with};
    use std::time::Duration;

    let Some((admin, pool, opts, name, dir)) = lock_fixture(&[(
        "0001_note.sql",
        "-- no-transaction\nALTER TABLE held ADD COLUMN note text;",
    )])
    .await
    else {
        return;
    };
    sqlx::query("CREATE TABLE held (id int)")
        .execute(&pool)
        .await
        .unwrap();
    let migrator = Migrator::new(dir.as_path()).await.unwrap();
    let mut holder = sqlx::PgConnection::connect_with(&opts).await.unwrap();
    sqlx::query("BEGIN").execute(&mut holder).await.unwrap();
    sqlx::query("LOCK TABLE held IN ACCESS SHARE MODE")
        .execute(&mut holder)
        .await
        .unwrap();
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(600)).await;
        sqlx::query("COMMIT").execute(&mut holder).await.unwrap();
    });
    let fast = MigrateLock {
        timeout: Some(Duration::from_millis(100)),
        attempts: 1,
        backoff: Duration::from_millis(50),
        ..MigrateLock::default()
    };
    migrate_locked_with(&pool, &migrator, None, rand::random::<u32>().into(), fast)
        .await
        .expect("the no-transaction migration waits instead of timing out");
    release.await.unwrap();
    let dirty: i64 = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE NOT success")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(dirty, 0);
    drop_fixture(admin, pool, &name, &dir).await;
}

/// A rolling deploy: the newer release applies a migration, then a pod of the release
/// before it (a migrator without that file) starts. `migrate_locked` lets it start,
/// where a bare sqlx run refuses the unknown version; `UnknownApplied::Refuse` refuses
/// it too.
#[tokio::test]
async fn an_older_migrator_starts_after_a_newer_release_migrated() {
    use owt_runtime::db::{MigrateLock, UnknownApplied, migrate_locked, migrate_locked_with};

    let files = [(
        "0001_notes.sql",
        "CREATE TABLE notes (id bigint PRIMARY KEY);",
    )];
    let Some((admin, pool, opts, name, dir)) = lock_fixture(&files).await else {
        return;
    };
    let lock_id = i64::from(rand::random::<u32>());
    let older = Migrator::new(dir.as_path()).await.unwrap();
    std::fs::write(
        dir.join("0002_note_body.sql"),
        "ALTER TABLE notes ADD COLUMN body text;",
    )
    .unwrap();
    let newer = Migrator::new(dir.as_path()).await.unwrap();
    migrate_locked(&pool, &older, lock_id).await.unwrap();
    migrate_locked(&pool, &newer, lock_id).await.unwrap();

    migrate_locked(&pool, &older, lock_id)
        .await
        .expect("the older release starts against the newer schema");
    // On a connection of its own: a failed sqlx run keeps sqlx's advisory lock held on
    // its connection, which closing ends.
    let mut own = sqlx::PgConnection::connect_with(&opts).await.unwrap();
    let bare = older.run(&mut own).await.unwrap_err();
    own.close().await.unwrap();
    assert!(
        matches!(bare, sqlx::migrate::MigrateError::VersionMissing(2)),
        "{bare:?}"
    );
    let strict = MigrateLock {
        unknown: UnknownApplied::Refuse,
        ..MigrateLock::default()
    };
    let refused = migrate_locked_with(&pool, &older, None, lock_id, strict)
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused.downcast_ref::<sqlx::migrate::MigrateError>(),
            Some(sqlx::migrate::MigrateError::VersionMissing(2))
        ),
        "{refused:?}"
    );
    // The newer release still finds everything applied.
    migrate_locked(&pool, &newer, lock_id).await.unwrap();
    drop_fixture(admin, pool, &name, &dir).await;
}

/// A shipped migration whose file changed fails `migrate_locked` however unknown
/// versions are treated: tolerating a newer release's migrations is not tolerating an
/// edited one.
#[tokio::test]
async fn an_edited_known_migration_still_fails() {
    use owt_runtime::db::migrate_locked;

    let files = [
        (
            "0001_notes.sql",
            "CREATE TABLE notes (id bigint PRIMARY KEY);",
        ),
        (
            "0002_note_body.sql",
            "ALTER TABLE notes ADD COLUMN body text;",
        ),
    ];
    let Some((admin, pool, _, name, dir)) = lock_fixture(&files).await else {
        return;
    };
    let lock_id = i64::from(rand::random::<u32>());
    let shipped = Migrator::new(dir.as_path()).await.unwrap();
    migrate_locked(&pool, &shipped, lock_id).await.unwrap();

    // The older release's view (no 0002), with 0001 edited after it shipped.
    std::fs::remove_file(dir.join("0002_note_body.sql")).unwrap();
    std::fs::write(
        dir.join("0001_notes.sql"),
        "CREATE TABLE notes (id bigint PRIMARY KEY, title text);",
    )
    .unwrap();
    let edited = Migrator::new(dir.as_path()).await.unwrap();
    let failed = migrate_locked(&pool, &edited, lock_id).await.unwrap_err();
    assert!(
        matches!(
            failed.downcast_ref::<sqlx::migrate::MigrateError>(),
            Some(sqlx::migrate::MigrateError::VersionMismatch(1))
        ),
        "{failed:?}"
    );
    drop_fixture(admin, pool, &name, &dir).await;
}

/// `DATABASE_URL` asking for Chicago as the session zone at startup, as a URL's
/// `options` would; `None` without `DATABASE_URL`.
fn chicago_url() -> Option<String> {
    let mut url = url::Url::parse(&owt_runtime::env::var("DATABASE_URL")?).unwrap();
    url.query_pairs_mut()
        .append_pair("options", "-c TimeZone=America/Chicago");
    Some(url.into())
}

/// Every pooled connection's session zone is UTC, so `current_date` is the UTC date;
/// a session whose zone was changed fails the check, naming the zone.
#[tokio::test]
async fn every_pooled_connection_is_pinned_to_utc() {
    let Some(url) = chicago_url() else {
        return;
    };
    let mut raw = sqlx::PgConnection::connect(&url).await.unwrap();
    sqlx::query("SET TimeZone TO 'America/Chicago'")
        .execute(&mut raw)
        .await
        .unwrap();
    let error = owt_runtime::db::assert_utc(&mut raw).await.unwrap_err();
    assert!(error.to_string().contains("America/Chicago"), "{error}");
    raw.close().await.unwrap();

    let config = owt_runtime::db::PoolConfig {
        max: 2,
        min: 2,
        ..Default::default()
    };
    for pool in [
        config.connect(&url).await.unwrap(),
        config.connect_lazy(&url).unwrap(),
    ] {
        let mut held = Vec::new();
        for _ in 0..2 {
            let mut conn = pool.acquire().await.unwrap();
            owt_runtime::db::assert_utc(&mut *conn).await.unwrap();
            let utc_date: bool =
                sqlx::query_scalar("SELECT current_date = (now() AT TIME ZONE 'UTC')::date") // time-lint: allow checks the UTC pin itself
                    .fetch_one(&mut *conn)
                    .await
                    .unwrap();
            assert!(utc_date);
            held.push(conn);
        }
        drop(held);
        pool.close().await;
    }
}
