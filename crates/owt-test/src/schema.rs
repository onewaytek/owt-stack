//! A schema of a test's own, named for its checkout and process.
//!
//! `#[sqlx::test]` names each test database from a hash of the test's module path
//! alone, and creates it on the server `DATABASE_URL` points at. The same test run
//! from two worktrees, or from two apps whose tests share a path, therefore asks one
//! server for one name twice: the second run drops the first's database under it, or
//! fails with "database already exists". Pointing `DATABASE_URL` at another database
//! of the same server changes nothing, because database names are server-wide.
//!
//! [`TestSchema`] takes a schema named
//! `owt_test_<checkout>_<pid>_<nonce>_<sequence>`, where `<checkout>` is eight hex
//! digits of a hash of the host name and the app's `CARGO_MANIFEST_DIR` and `<nonce>`
//! is eight random hex digits drawn once per process, so two worktrees (two paths) or
//! two hosts never share a name and neither do two processes of one worktree or two
//! tests of one process. The nonce separates processes the rest cannot: containers
//! that share a host name and a path, whose pids are namespace-local, and hosts with
//! no readable host name. A schema costs a catalog entry where `DROP DATABASE`
//! forces a checkpoint, which on a server shared by many test runs is the slower and
//! the more contended of the two.
//!
//! Its pool's connections carry the schema's name as their `application_name` and
//! have `search_path` set to `<schema>, public`: the app's tables land in the schema,
//! and extensions installed in `public` resolve. `CREATE EXTENSION` installs into the
//! first schema on the path, so a migration that creates an extension names
//! `SCHEMA public` (or the extension is installed there beforehand); otherwise the
//! first test's schema holds it, other schemas miss its types, and dropping that
//! schema removes it.
//!
//! [`TestSchema::create_owned`] (or [`TestSchema::create`] with `OWT_TEST_OWNER=1`
//! in the environment) makes the schema's owner a role of its own, named as the
//! schema, that is neither a superuser nor `BYPASSRLS`, and its pool works as that
//! role (`SET ROLE` at connect), as a deployment's migrations run as the schema's
//! owner. Row-level security then applies to the migrations and the tests as it does
//! in production: a superuser skips every policy, `FORCE ROW LEVEL SECURITY`
//! included, so a migration that reads a forced table sees every row under a
//! superuser and none, or only its policy's, as the owner. The role can create in its
//! schema, and holds `CREATE` on the database, so a trusted extension installs
//! (`CREATE EXTENSION IF NOT EXISTS pgcrypto SCHEMA public`); a migration that needs a
//! superuser (an untrusted extension, a role) fails, as it would for a deployment's
//! owner. The role is dropped with the schema; an extension it installed outside the
//! schema passes to `DATABASE_URL`'s role and stays. A role left behind (its schema
//! never created) is swept with the schemas.
//!
//! The owner applies to `TestSchema` only: `#[sqlx::test]` connects as `DATABASE_URL`'s
//! role and ignores `OWT_TEST_OWNER`. A suite on `#[sqlx::test]` that wants the owner
//! takes a `TestSchema` in the test instead.
//!
//! [`TestSchema::close`] drops the schema; dropping the value does the same from a
//! thread of its own. Both end the pool's server sessions (found by
//! `application_name`) before `DROP SCHEMA`, under a `lock_timeout` and an overall
//! time limit, so a transaction left open, or a pool clone still held, cannot keep the
//! drop waiting. Creating a schema first drops one left under the same name, and the
//! schemas of this checkout whose process is no longer running (a test run that was
//! killed or aborted never drops its own). The process check reads `/proc`, so the
//! sweep of other processes' schemas runs on Linux only; the host name in the
//! checkout hash keeps it to schemas of this host.
//!
//! # Migrated once, cloned per test
//!
//! [`TestSchema::create_migrated`] takes a [`Template`]: the migrations a test needs
//! and the key that names their result. The first test to ask for a key migrates a
//! template database, `owt_tmpl_<key>`, under an advisory lock of that key, so
//! parallel test processes (and worktrees with the same migrations) build it once;
//! every test then gets a database of its own copied from it by `CREATE DATABASE …
//! TEMPLATE`, which copies the files whole, data, functions, triggers, policies,
//! grants and ownership included, in tens of milliseconds whatever the migrations
//! cost. The template migrates into a schema named `owt_template`, which each copy
//! renames to the test's name, so the copy's schema, `search_path` and
//! `current_schema()` are those of [`TestSchema::create`]. A migration therefore
//! never names its schema (no `SET search_path = …` inside a function); the rename
//! does not reach into function bodies; the build reads function bodies, `SET`s,
//! defaults and constraints for the name and fails, naming them, when one is there.
//!
//! The key hashes the migrators the template names ([`Template::migrator`]), any
//! further parts ([`Template::key`]), this crate's version and the owner mode: a
//! changed migration gives a new key and a new template, and a template's copies
//! need no check. Building a template sweeps the older templates of the same label
//! (and mode) from this checkout and those of any label older than a week. A copy
//! is dropped with `DROP DATABASE … WITH (FORCE)` from a thread the test does not
//! wait for; a process sweeps its checkout's leaked copies and schemas at its first
//! copy, so one left when a process exits goes with the next run's sweep.
//!
//! Under the owner mode the template's objects belong to a role of its own,
//! `owt_tmpl_<key>`, as unprivileged as [`TestSchema::create_owned`]'s, which the
//! copies share (a copy is its own database, so sharing the owner shares nothing
//! else), and each copy grants it `CREATE` on itself. The template database gets
//! every extension of `DATABASE_URL`'s database that sits in `public`, installed by
//! `DATABASE_URL`'s role before the migrations run, as the shared database offers
//! them to [`TestSchema::create`].
//!
//! `OWT_TEST_TEMPLATE=0` in the environment turns cloning off: each
//! `create_migrated` makes a schema in the shared database and runs the template's
//! migrations in it, as before cloning existed.

use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use sha2::{Digest, Sha256};
use sqlx::migrate::Migrator;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, PgConnection, PgPool};

/// Postgres truncates identifiers longer than this many bytes.
pub const MAX_NAME_LEN: usize = 63;

/// The longest a cleanup takes before it gives up: a drop's whole cleanup, and a
/// close's, including its wait for the pool.
const CLEANUP_LIMIT: Duration = Duration::from_secs(30);

/// How long [`TestSchema::close`] waits for the pool's connections to come back
/// before ending their sessions, out of its [`CLEANUP_LIMIT`].
const POOL_CLOSE_LIMIT: Duration = Duration::from_secs(5);

/// How often, and how many times, a drop checks that the sessions it ended have
/// exited before it drops the schema (5 seconds in all).
const EXIT_POLL: Duration = Duration::from_millis(100);
const EXIT_POLLS: u32 = 50;

static SEQUENCE: AtomicU32 = AtomicU32::new(0);

/// The checkouts whose leaked schemas and copies this process has swept.
static SWEPT: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Eight hex digits identifying a checkout by its host and manifest directory.
#[must_use]
pub fn checkout_tag(host: &str, manifest_dir: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(host.as_bytes());
    hasher.update([0]);
    hasher.update(manifest_dir.as_bytes());
    let digest = hasher.finalize();
    digest[..4].iter().fold(String::new(), |mut tag, byte| {
        use std::fmt::Write;
        let _ = write!(tag, "{byte:02x}");
        tag
    })
}

/// The name of the schema for the `sequence`-th test of process `pid` with random
/// `nonce`, in the checkout at `manifest_dir` on `host`: lower-case letters, digits
/// and underscores, at most [`MAX_NAME_LEN`] bytes, so it needs no quoting.
#[must_use]
pub fn schema_name(host: &str, manifest_dir: &str, pid: u32, nonce: u32, sequence: u32) -> String {
    format!(
        "owt_test_{}_{pid}_{nonce:08x}_{sequence}",
        checkout_tag(host, manifest_dir)
    )
}

/// This process's nonce: 32 random bits, drawn on first use. Should the OS refuse
/// random bytes, the clock's sub-second nanoseconds mixed with the pid stand in.
fn process_nonce() -> u32 {
    static NONCE: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *NONCE.get_or_init(|| {
        getrandom::u32().unwrap_or_else(|_| {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos();
            nanos ^ std::process::id().rotate_left(16)
        })
    })
}

/// This machine's host name, or empty when none can be read.
fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map_or_default(|h| h.trim().to_owned())
}

/// The process of a schema of checkout `tag`, or `None` when `name` is not one.
fn schema_pid(name: &str, tag: &str) -> Option<u32> {
    let rest = name.strip_prefix("owt_test_")?.strip_prefix(tag)?;
    let (pid, rest) = rest.strip_prefix('_')?.split_once('_')?;
    let (nonce, sequence) = rest.split_once('_')?;
    if nonce.len() != 8
        || !nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    sequence.parse::<u32>().ok()?;
    pid.parse().ok()
}

/// Whether process `pid` of this host may still be running. Without `/proc` every
/// process may be.
fn may_be_running(pid: u32) -> bool {
    if cfg!(target_os = "linux") {
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    } else {
        true
    }
}

/// A connection for creating and dropping schemas, whose statements give up on a
/// held lock instead of waiting for it.
async fn control(admin: &PgConnectOptions) -> Result<PgConnection, sqlx::Error> {
    let mut conn = PgConnection::connect_with(admin).await?;
    sqlx::raw_sql("SET lock_timeout = '5s'; SET statement_timeout = '20s'")
        .execute(&mut conn)
        .await?;
    Ok(conn)
}

/// Serializes owner-role changes across test processes for the transaction: every
/// `create_owned` and its drop update the database's ACL row (`GRANT CREATE ON
/// DATABASE`, `DROP OWNED`), and Postgres refuses concurrent updates of one catalog
/// tuple ("tuple concurrently updated").
const ROLE_LOCK: &str = "SELECT pg_advisory_xact_lock(7421983115203111)";

/// End the sessions whose `application_name` is `name`, then drop the schema.
async fn drop_schema(conn: &mut PgConnection, name: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
         WHERE application_name = $1 AND pid <> pg_backend_pid()",
    )
    .bind(name)
    .execute(&mut *conn)
    .await?;
    // Termination is a signal: an ended backend holds its locks until it has rolled
    // back and exited, which on a loaded server takes a while. The drop waits for
    // them to go rather than spending its `lock_timeout` on them.
    for _ in 0..EXIT_POLLS {
        let left: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE application_name = $1 AND pid <> pg_backend_pid()",
        )
        .bind(name)
        .fetch_one(&mut *conn)
        .await?;
        if left == 0 {
            break;
        }
        tokio::time::sleep(EXIT_POLL).await;
    }
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA IF EXISTS {name} CASCADE"
    )))
    .execute(&mut *conn)
    .await?;
    // The owner role of `create_owned`, when there is one. What it still owns outside
    // the schema (an extension it created in `public`) passes to the session user, so
    // it stays installed for other schemas as a superuser's would; then its grants go,
    // and the role. A failure leaves a role that owns nothing.
    let owned: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)")
            .bind(name)
            .fetch_one(&mut *conn)
            .await?;
    if owned {
        // One role change at a time across test processes: they all touch the
        // database's ACL row, and concurrent updates of one catalog tuple fail.
        sqlx::query("BEGIN").execute(&mut *conn).await?;
        let mut done = true;
        for sql in [
            ROLE_LOCK.to_owned(),
            format!("REASSIGN OWNED BY {name} TO CURRENT_USER"),
            format!("DROP OWNED BY {name}"),
            format!("DROP ROLE {name}"),
        ] {
            if let Err(e) = sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(&mut *conn)
                .await
            {
                eprintln!("owt-test: role {name} not dropped: {e}");
                done = false;
                break;
            }
        }
        let end = if done { "COMMIT" } else { "ROLLBACK" };
        sqlx::query(end).execute(&mut *conn).await?;
    }
    Ok(())
}

/// End the sessions of the database `name` and drop it.
async fn drop_database(conn: &mut PgConnection, name: &str) -> Result<(), sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
    )))
    .execute(&mut *conn)
    .await
    .map(drop)
}

/// Whether `e` is a statement that gave up waiting: on a lock (`55P03`, from
/// `lock_timeout`) or on the clock (`57014`, from `statement_timeout`).
fn gave_up(e: &sqlx::Error) -> bool {
    matches!(sqlstate(e).as_deref(), Some("55P03" | "57014"))
}

/// One attempt at dropping the schema `name`, or the database when `database`, on a
/// connection of its own.
async fn drop_once(
    admin: &PgConnectOptions,
    name: &str,
    database: bool,
) -> Result<(), sqlx::Error> {
    let mut conn = control(admin).await?;
    if database {
        drop_database(&mut conn, name).await?;
    } else {
        drop_schema(&mut conn, name).await?;
    }
    conn.close().await
}

/// Drop the schema `name`, or the database when `database`, within `limit`. An
/// attempt that gives up on a lock or its statement timeout (a loaded server: a
/// backend still exiting, a checkpoint) is retried on a fresh connection, after a
/// growing pause, until `limit` runs out.
async fn clean_up(admin: &PgConnectOptions, name: &str, database: bool, limit: Duration) {
    let run = async {
        let mut pause = Duration::from_millis(200);
        loop {
            match drop_once(admin, name, database).await {
                Err(e) if gave_up(&e) => {
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(Duration::from_secs(2));
                }
                other => return other,
            }
        }
    };
    match tokio::time::timeout(limit, run).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("owt-test: schema {name} not dropped: {e}"),
        Err(_) => eprintln!("owt-test: schema {name} not dropped within {limit:?}"),
    }
}

/// Drop `own` if a dead process left it, and the schemas of checkout `tag` whose
/// process is not running, in both cases only when no session uses them; likewise an
/// owner role whose schema was never created (or whose drop failed).
async fn sweep(conn: &mut PgConnection, tag: &str, own: &str) {
    let me = std::process::id();
    let found: Vec<String> = sqlx::query_scalar(
        "SELECT nspname::text FROM pg_namespace n WHERE nspname LIKE $1 \
         AND NOT EXISTS (SELECT 1 FROM pg_stat_activity a WHERE a.application_name = n.nspname) \
         UNION SELECT rolname::text FROM pg_roles r WHERE rolname LIKE $1 \
         AND NOT EXISTS (SELECT 1 FROM pg_namespace n WHERE n.nspname = r.rolname)",
    )
    .bind(format!("owt\\_test\\_{tag}\\_%"))
    .fetch_all(&mut *conn)
    .await
    .unwrap_or_default();
    for name in found {
        let leaked = name == own
            || schema_pid(&name, tag).is_some_and(|pid| pid != me && !may_be_running(pid));
        if leaked {
            // Another process may sweep the same schema at once; either drop suffices.
            let _ = drop_schema(conn, &name).await;
        }
    }
    // The databases `create_migrated` copied; `FORCE` ends a dead process's sessions.
    let databases: Vec<String> =
        sqlx::query_scalar("SELECT datname::text FROM pg_database WHERE datname LIKE $1")
            .bind(format!("owt\\_test\\_{tag}\\_%"))
            .fetch_all(&mut *conn)
            .await
            .unwrap_or_default();
    for name in databases {
        let leaked = name == own
            || schema_pid(&name, tag).is_some_and(|pid| pid != me && !may_be_running(pid));
        if leaked {
            let _ = drop_database(conn, &name).await;
        }
    }
}

/// The schema [`Template`]s migrate into, renamed to the test's name in each copy.
const TEMPLATE_SCHEMA: &str = "owt_template";

/// How old a template of another label or checkout gets before a build sweeps it.
const TEMPLATE_TTL: Duration = Duration::from_hours(7 * 24);

type Migrate =
    dyn Fn(PgPool) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> + Send + Sync;

/// The migrations a [`TestSchema::create_migrated`] schema starts with, and the key
/// that names their template database (see the [module documentation](self)).
///
/// The key covers what [`migrator`](Self::migrator) and [`key`](Self::key) are given,
/// not the closure's code: anything else the closure does that can change (rows it
/// seeds, a Rust step) goes into the key, or the template outlives the change.
#[derive(Clone)]
pub struct Template {
    label: String,
    key: Sha256,
    migrate: Arc<Migrate>,
}

impl std::fmt::Debug for Template {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Template")
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

impl Template {
    /// Migrations that `migrate` runs on a pool whose `search_path` is the schema
    /// and `public`, as a test would run them on [`TestSchema::pool`]. `label` names
    /// the migration set (the app's name, say) for the sweep of its older templates:
    /// a build drops the other templates this checkout built under the same label and
    /// mode, so two sets of one checkout take two labels.
    pub fn new<F, Fut, E>(label: &str, migrate: F) -> Self
    where
        F: Fn(PgPool) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), E>> + Send + 'static,
        E: std::fmt::Display,
    {
        let mut key = Sha256::new();
        key.update(b"owt-test template 1\0");
        key.update(env!("CARGO_PKG_VERSION").as_bytes());
        key.update([0]);
        key.update(label.as_bytes());
        key.update([0]);
        let migrate = Arc::new(move |pool: PgPool| {
            let run = migrate(pool);
            Box::pin(async move { run.await.map_err(|e| format!("{e:#}")) })
                as Pin<Box<dyn Future<Output = Result<(), String>> + Send>>
        });
        Self {
            label: label.to_owned(),
            key,
            migrate,
        }
    }

    /// Add each migration of `migrator` (version, description and checksum) to the
    /// key, so a new or changed migration builds a new template.
    #[must_use]
    pub fn migrator(mut self, migrator: &Migrator) -> Self {
        for m in migrator.iter() {
            self.key.update(m.version.to_le_bytes());
            self.key.update(m.description.as_bytes());
            self.key.update([0]);
            self.key.update(&m.checksum);
        }
        self.key.update(b"\0migrator\0");
        self
    }

    /// Add `part` to the key: whatever else decides what the migrations leave.
    #[must_use]
    pub fn key(mut self, part: &str) -> Self {
        self.key.update(part.as_bytes());
        self.key.update(b"\0key\0");
        self
    }

    /// Sixteen hex digits of the key, for the template's database (and owner) name.
    fn digest(&self, owned: bool) -> String {
        let mut key = self.key.clone();
        key.update(if owned { b"owned" } else { b"super" });
        key.finalize()[..8]
            .iter()
            .fold(String::new(), |mut hex, byte| {
                use std::fmt::Write;
                let _ = write!(hex, "{byte:02x}");
                hex
            })
    }
}

/// The SQLSTATE of a database error, when `e` is one.
fn sqlstate(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(std::borrow::Cow::into_owned)
}

/// Run `sql`, retrying while another session still holds the database it names
/// (`55006`): a pool's backends take a moment to exit after it closes.
async fn while_in_use(conn: &mut PgConnection, sql: &str) -> Result<(), sqlx::Error> {
    let mut tries = 0;
    loop {
        match sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&mut *conn)
            .await
        {
            Err(e) if tries < 50 && sqlstate(&e).as_deref() == Some("55006") => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            other => return other.map(drop),
        }
    }
}

/// Whether the database `name` exists.
#[cfg(test)]
#[cfg(all(test, target_os = "linux"))]
async fn database_exists(conn: &mut PgConnection, name: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)")
        .bind(name)
        .fetch_one(conn)
        .await
}

/// Whether the template `name` is finished: it exists and is marked a template, the
/// last step of a build (a build killed after its rename stops short of it).
async fn template_ready(conn: &mut PgConnection, name: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1 AND datistemplate)",
    )
    .bind(name)
    .fetch_one(conn)
    .await
}

/// The advisory lock key of the template `name`: its last fifteen hex digits.
fn template_lock(name: &str) -> i64 {
    i64::from_str_radix(&name[name.len().saturating_sub(15)..], 16).unwrap_or_default()
}

/// Make sure the template database `name` exists, building it under an advisory lock
/// of its name when it does not, so concurrent processes build it once.
async fn ensure_template(
    admin: &PgConnectOptions,
    template: &Template,
    name: &str,
    owner: Option<&str>,
    tag: &str,
) -> Result<(), String> {
    let mut conn = PgConnection::connect_with(admin)
        .await
        .map_err(|e| e.to_string())?;
    // A build of a large migration set takes a while; waiting on it is the point.
    sqlx::raw_sql("SET lock_timeout = '600s'")
        .execute(&mut conn)
        .await
        .map_err(|e| e.to_string())?;
    let lock = template_lock(name);
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(lock)
        .execute(&mut conn)
        .await
        .map_err(|e| format!("waiting for the build of {name}: {e}"))?;
    let built = match template_ready(&mut conn, name).await {
        Ok(true) => Ok(()),
        // Under the lock, a database of this name that is no template is a build
        // that was killed (or a template a sweep un-marked): it goes, and is rebuilt.
        Ok(false) => match drop_database(&mut conn, name).await {
            Ok(()) => build_template(&mut conn, admin, template, name, owner, tag).await,
            Err(e) => Err(e.to_string()),
        },
        Err(e) => Err(e.to_string()),
    };
    // Closing the session releases the lock as well, should the unlock fail.
    let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(lock)
        .execute(&mut conn)
        .await;
    let _ = conn.close().await;
    built
}

/// Run `sql` on `conn`, the error naming the statement.
async fn exec(conn: &mut PgConnection, sql: String) -> Result<(), String> {
    match sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
        .execute(conn)
        .await
    {
        Ok(_) => Ok(()),
        Err(e) => Err(format!("{sql}: {e}")),
    }
}

/// Make the template's owner `role`, unless it is there, grant it to
/// `DATABASE_URL`'s role and give it `CREATE` on the database `build`, all in one
/// transaction under the role lock (see `drop_schema`). Until the grant on `build`
/// commits nothing depends on the role, so the orphan sweep of another build
/// (`sweep_templates`) could drop it; from then on its `DROP ROLE` fails.
async fn owner_role(conn: &mut PgConnection, role: &str, build: &str) -> Result<(), String> {
    exec(conn, "BEGIN".to_owned()).await?;
    let made = async {
        exec(conn, ROLE_LOCK.to_owned()).await?;
        // The role outlives a template only while a copy holds its grant; one made
        // for an earlier build of this key may still be here.
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)")
                .bind(role)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| e.to_string())?;
        if !exists {
            exec(
                conn,
                format!(
                    "CREATE ROLE {role} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB"
                ),
            )
            .await?;
        }
        exec(conn, format!("GRANT {role} TO CURRENT_USER")).await?;
        exec(conn, format!("GRANT CREATE ON DATABASE {build} TO {role}")).await
    }
    .await;
    let end = if made.is_ok() { "COMMIT" } else { "ROLLBACK" };
    exec(conn, end.to_owned()).await?;
    made
}

/// Build the template `name`: a database `<name>_build`, migrated in its
/// [`TEMPLATE_SCHEMA`], then renamed, marked a template and closed to connections.
async fn build_template(
    conn: &mut PgConnection,
    admin: &PgConnectOptions,
    template: &Template,
    name: &str,
    owner: Option<&str>,
    tag: &str,
) -> Result<(), String> {
    let started = std::time::Instant::now();
    let build = format!("{name}_build");
    // A build a killed process left; the lock says no one else is on it.
    drop_database(conn, &build)
        .await
        .map_err(|e| e.to_string())?;
    exec(conn, format!("CREATE DATABASE {build}")).await?;
    let migrated = async {
        if let Some(role) = owner {
            owner_role(conn, role, &build).await?;
        }
        let on_build = admin.clone().database(&build);
        let mut setup = PgConnection::connect_with(&on_build)
            .await
            .map_err(|e| e.to_string())?;
        install_shared_extensions(conn, &mut setup).await;
        let authorization = owner.map_or_else(String::new, |r| format!(" AUTHORIZATION {r}"));
        exec(
            &mut setup,
            format!("CREATE SCHEMA {TEMPLATE_SCHEMA}{authorization}"),
        )
        .await?;
        let _ = setup.close().await;
        let mut options = on_build
            .application_name(&build)
            .options([("search_path", format!("{TEMPLATE_SCHEMA},public"))]);
        if let Some(role) = owner {
            options = options.options([("role", role)]);
        }
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await
            .map_err(|e| e.to_string())?;
        let ran = (template.migrate)(pool.clone()).await;
        pool.close().await;
        ran.map_err(|e| format!("the template's migrations failed: {e}"))
    }
    .await;
    if let Err(e) = migrated {
        let _ = drop_database(conn, &build).await;
        return Err(e);
    }
    if let Err(e) = reject_schema_names(admin, &build).await {
        let _ = drop_database(conn, &build).await;
        return Err(e);
    }
    while_in_use(conn, &format!("ALTER DATABASE {build} RENAME TO {name}"))
        .await
        .map_err(|e| e.to_string())?;
    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // The label and the mode together name the suite whose older templates go.
    let suite = format!(
        "{}/{}",
        template.label,
        if owner.is_some() { "owned" } else { "super" }
    )
    .replace([';', '\''], "_");
    let label = suite.as_str();
    for statement in [
        format!("ALTER DATABASE {name} WITH IS_TEMPLATE true ALLOW_CONNECTIONS false"),
        format!("COMMENT ON DATABASE {name} IS 'owt-test template;{label};{tag};{created}'"),
    ] {
        exec(conn, statement).await?;
    }
    eprintln!(
        "owt-test: built template {name} ({}) in {:.1?}",
        template.label,
        started.elapsed()
    );
    let _ = sqlx::raw_sql("SET lock_timeout = '5s'")
        .execute(&mut *conn)
        .await;
    sweep_templates(conn, &suite, tag, name, created).await;
    Ok(())
}

/// Fail when something the migrations made embeds [`TEMPLATE_SCHEMA`] as text: a
/// function's body or `SET`, a default or a constraint. Each copy renames the schema,
/// and the rename does not rewrite text, so a copy would reach the template's schema.
async fn reject_schema_names(admin: &PgConnectOptions, build: &str) -> Result<(), String> {
    // With the schema on the `search_path`, the catalog prints its own names
    // unqualified, so a mention left in the text is the migration's.
    let options = admin
        .clone()
        .database(build)
        .options([("search_path", format!("{TEMPLATE_SCHEMA},public"))]);
    let mut conn = PgConnection::connect_with(&options)
        .await
        .map_err(|e| e.to_string())?;
    let found: Result<Vec<String>, sqlx::Error> = sqlx::query_scalar(
        "SELECT format('function %s', p.oid::regprocedure) FROM pg_proc p \
         WHERE p.pronamespace = $1::regnamespace \
           AND (position($1 IN p.prosrc) > 0 \
                OR position($1 IN coalesce(array_to_string(p.proconfig, ','), '')) > 0) \
         UNION ALL \
         SELECT format('default of %s.%s', d.adrelid::regclass, a.attname) FROM pg_attrdef d \
         JOIN pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum \
         JOIN pg_class c ON c.oid = d.adrelid \
         WHERE c.relnamespace = $1::regnamespace \
           AND position($1 IN pg_get_expr(d.adbin, d.adrelid)) > 0 \
         UNION ALL \
         SELECT format('constraint %s', c.conname) FROM pg_constraint c \
         WHERE c.connamespace = $1::regnamespace \
           AND position($1 IN pg_get_constraintdef(c.oid)) > 0",
    )
    .bind(TEMPLATE_SCHEMA)
    .fetch_all(&mut conn)
    .await;
    let _ = conn.close().await;
    let found = found.map_err(|e| e.to_string())?;
    if found.is_empty() {
        return Ok(());
    }
    Err(format!(
        "the migrations name their schema `{TEMPLATE_SCHEMA}` in {}; a migration must not \
         name its schema, as each copy renames it",
        found.join(", ")
    ))
}

/// Install in the build's `public` each extension `DATABASE_URL`'s database has in
/// its `public`, as `DATABASE_URL`'s role; one that fails is reported and skipped.
async fn install_shared_extensions(shared: &mut PgConnection, build: &mut PgConnection) {
    let found: Vec<String> = sqlx::query_scalar(
        "SELECT e.extname::text FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace \
         WHERE n.nspname = 'public' ORDER BY e.oid",
    )
    .fetch_all(shared)
    .await
    .unwrap_or_default();
    for ext in found {
        let ext = ext.replace('"', "\"\"");
        let sql = format!("CREATE EXTENSION IF NOT EXISTS \"{ext}\" SCHEMA public CASCADE");
        if let Err(e) = sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&mut *build)
            .await
        {
            eprintln!("owt-test: extension {ext} not installed in the template: {e}");
        }
    }
}

/// Drop the templates other than `current` that this checkout built for `label` (a
/// [`Template`]'s label and its owner mode),
/// and any template built more than [`TEMPLATE_TTL`] before `now`. A template being
/// copied refuses the drop (its lock is held), and stays for the next sweep.
async fn sweep_templates(conn: &mut PgConnection, label: &str, tag: &str, current: &str, now: u64) {
    let found: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT d.datname::text, shobj_description(d.oid, 'pg_database') FROM pg_database d \
         WHERE d.datname LIKE 'owt\\_tmpl\\_%' AND d.datname <> $1",
    )
    .bind(current)
    .fetch_all(&mut *conn)
    .await
    .unwrap_or_default();
    for (name, comment) in found {
        let comment = comment.unwrap_or_default();
        let mut fields = comment.splitn(4, ';').skip(1);
        let (Some(of), Some(by), Some(created)) = (fields.next(), fields.next(), fields.next())
        else {
            // A build in progress (`_build`) has no comment yet; its builder owns it.
            continue;
        };
        let created: u64 = created.parse().unwrap_or(0);
        let stale =
            (of == label && by == tag) || now.saturating_sub(created) > TEMPLATE_TTL.as_secs();
        if !stale {
            continue;
        }
        let dropped = async {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER DATABASE {name} WITH IS_TEMPLATE false"
            )))
            .execute(&mut *conn)
            .await?;
            drop_database(conn, &name).await
        }
        .await;
        match dropped {
            // Its owner role goes once no copy holds a grant of it.
            Ok(()) => drop_role(conn, &name).await,
            Err(e) => {
                eprintln!("owt-test: stale template {name} not dropped: {e}");
                // A template in use stays one: a copy by a role that is not a
                // superuser needs the mark.
                let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "ALTER DATABASE {name} WITH IS_TEMPLATE true"
                )))
                .execute(&mut *conn)
                .await;
            }
        }
    }
    // Builds whose process died: a builder holds its template's lock, so a lock that
    // is free means no one is on the `_build` database.
    let builds: Vec<String> = sqlx::query_scalar(
        "SELECT datname::text FROM pg_database WHERE datname LIKE 'owt\\_tmpl\\_%\\_build'",
    )
    .fetch_all(&mut *conn)
    .await
    .unwrap_or_default();
    for build in builds {
        let base = build.trim_end_matches("_build");
        if base == current {
            continue;
        }
        let lock = template_lock(base);
        let free: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(lock)
            .fetch_one(&mut *conn)
            .await
            .unwrap_or(false);
        if free {
            let _ = drop_database(conn, &build).await;
            let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
                .bind(lock)
                .execute(&mut *conn)
                .await;
        }
    }
    // Owner roles of templates dropped while a copy still held a grant.
    let orphans: Vec<String> = sqlx::query_scalar(
        "SELECT rolname::text FROM pg_roles r WHERE rolname LIKE 'owt\\_tmpl\\_%' \
         AND NOT EXISTS (SELECT 1 FROM pg_database d WHERE d.datname = r.rolname)",
    )
    .fetch_all(&mut *conn)
    .await
    .unwrap_or_default();
    for role in orphans {
        drop_role(conn, &role).await;
    }
}

/// Drop the template owner `role` under the role lock; it stays while a copy
/// depends on it.
async fn drop_role(conn: &mut PgConnection, role: &str) {
    for sql in [
        "BEGIN".to_owned(),
        ROLE_LOCK.to_owned(),
        format!("DROP ROLE IF EXISTS {role}"),
        "COMMIT".to_owned(),
    ] {
        if sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&mut *conn)
            .await
            .is_err()
        {
            let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
            return;
        }
    }
}

/// A schema made for one test, dropped by [`close`](Self::close) or with the value.
///
/// Created in the database `DATABASE_URL` names; the role needs `CREATE` on it.
#[derive(Debug)]
pub struct TestSchema {
    pool: PgPool,
    name: String,
    admin: PgConnectOptions,
    /// Whether the test has a database of its own (a template's copy), not only a
    /// schema in `DATABASE_URL`'s.
    database: bool,
    closed: bool,
}

impl TestSchema {
    /// Create an empty schema named for `manifest_dir` (pass
    /// `env!("CARGO_MANIFEST_DIR")`), this host, this process and this call, after
    /// sweeping the schemas this checkout leaked. `None` when `DATABASE_URL` is
    /// unset, so a test can skip as the rest of the suite does.
    ///
    /// With `OWT_TEST_OWNER=1` in the environment it is
    /// [`create_owned`](Self::create_owned), so a suite moves to a non-superuser owner
    /// without a code change.
    ///
    /// # Panics
    /// When `DATABASE_URL` is not a Postgres URL or the server refuses the schema.
    pub async fn create(manifest_dir: &str) -> Option<Self> {
        let owned = std::env::var("OWT_TEST_OWNER").is_ok_and(|v| v == "1");
        Self::create_with(manifest_dir, owned).await
    }

    /// [`create`](Self::create), with the schema owned by a role of its own that is
    /// not a superuser, and the pool working as that role (see the
    /// [module documentation](self)), so row-level security applies to migrations
    /// and tests as it does to a deployment's owner. `DATABASE_URL`'s role needs
    /// `CREATEROLE` (a superuser has it).
    ///
    /// # Panics
    /// As [`create`](Self::create), or when the server refuses the role.
    pub async fn create_owned(manifest_dir: &str) -> Option<Self> {
        Self::create_with(manifest_dir, true).await
    }

    /// A schema holding what `template` migrates: a copy of its template database
    /// (built by the first test to ask, see the [module documentation](self)), with
    /// the schema, `search_path` and clean-up of [`create`](Self::create). `None`
    /// when `DATABASE_URL` is unset. With `OWT_TEST_OWNER=1` in the environment it
    /// is [`create_owned_migrated`](Self::create_owned_migrated); with
    /// `OWT_TEST_TEMPLATE=0` it is [`create`](Self::create) followed by the
    /// template's migrations on the pool.
    ///
    /// # Panics
    /// As [`create`](Self::create), or when the template's migrations fail.
    pub async fn create_migrated(manifest_dir: &str, template: &Template) -> Option<Self> {
        let owned = std::env::var("OWT_TEST_OWNER").is_ok_and(|v| v == "1");
        Self::migrated_with(manifest_dir, template, owned).await
    }

    /// [`create_migrated`](Self::create_migrated) under the owner mode of
    /// [`create_owned`](Self::create_owned): the template migrates as a role that
    /// owns its objects and is not a superuser, and the pool works as that role.
    ///
    /// # Panics
    /// As [`create_migrated`](Self::create_migrated), or when the server refuses the
    /// role.
    pub async fn create_owned_migrated(manifest_dir: &str, template: &Template) -> Option<Self> {
        Self::migrated_with(manifest_dir, template, true).await
    }

    async fn migrated_with(manifest_dir: &str, template: &Template, owned: bool) -> Option<Self> {
        if std::env::var("OWT_TEST_TEMPLATE").is_ok_and(|v| v == "0") {
            let db = Self::create_with(manifest_dir, owned).await?;
            if let Err(e) = (template.migrate)(db.pool.clone()).await {
                panic!("the template's migrations failed: {e}");
            }
            return Some(db);
        }
        Self::cloned(manifest_dir, template, owned).await
    }

    /// A copy of `template`'s database, its schema renamed to the test's name.
    async fn cloned(manifest_dir: &str, template: &Template, owned: bool) -> Option<Self> {
        let url = std::env::var("DATABASE_URL")
            .ok()
            .filter(|u| !u.is_empty())?;
        let admin = PgConnectOptions::from_str(&url).expect("DATABASE_URL is a Postgres URL");
        let host = host_name();
        let tag = checkout_tag(&host, manifest_dir);
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let name = schema_name(
            &host,
            manifest_dir,
            std::process::id(),
            process_nonce(),
            sequence,
        );
        let source = format!("owt_tmpl_{}", template.digest(owned));
        let role = owned.then_some(source.as_str());
        let mut conn = control(&admin).await.expect("DATABASE_URL connects");
        // Copies are many and quick, so their process sweeps once per checkout.
        let first = match SWEPT.lock() {
            Ok(mut swept) => swept.insert(tag.clone()),
            Err(_) => true,
        };
        if first {
            sweep(&mut conn, &tag, &name).await;
        }
        // A copy writes the whole template, which on a loaded server (parallel
        // copies, a build elsewhere) takes longer than `control`'s limit allows.
        sqlx::raw_sql("SET statement_timeout = '120s'")
            .execute(&mut conn)
            .await
            .expect("DATABASE_URL takes a setting");
        // A sweep elsewhere may drop the template between the check and the copy;
        // the copy then fails with `3D000` and the template is built again.
        let mut tries = 0;
        loop {
            let ready = template_ready(&mut conn, &source)
                .await
                .expect("the server lists its databases");
            if !ready && let Err(e) = ensure_template(&admin, template, &source, role, &tag).await {
                panic!("owt-test: template {source} not built: {e}");
            }
            match while_in_use(
                &mut conn,
                &format!("CREATE DATABASE {name} TEMPLATE {source}"),
            )
            .await
            {
                Ok(()) => break,
                Err(e) if tries < 2 && sqlstate(&e).as_deref() == Some("3D000") => tries += 1,
                Err(e) => panic!("owt-test: database {name} not copied from {source}: {e}"),
            }
        }
        // From here a failure leaves the copy to the next sweep of this checkout. A
        // database's ACL is its own, not the template's: the owner gets `CREATE` on it
        // (from here, as `pg_database` is shared), which renaming its schema needs.
        if let Some(role) = role {
            exec(
                &mut conn,
                format!("GRANT CREATE ON DATABASE {name} TO {role}"),
            )
            .await
            .unwrap_or_else(|e| panic!("owt-test: copy {name} not set up: {e}"));
        }
        let _ = conn.close().await;
        let mut options = admin
            .clone()
            .database(&name)
            .application_name(&name)
            .options([("search_path", format!("{name},public"))]);
        if let Some(role) = role {
            options = options.options([("role", role)]);
        }
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await
            .expect("the copy connects");
        // On the pool's first connection, which a new database is slow to open, as
        // the schema's owner (`DATABASE_URL`'s role or the template's).
        let mut first = pool.acquire().await.expect("the copy connects");
        exec(
            &mut first,
            format!("ALTER SCHEMA {TEMPLATE_SCHEMA} RENAME TO {name}"),
        )
        .await
        .unwrap_or_else(|e| panic!("owt-test: copy {name} not set up: {e}"));
        drop(first);
        Some(Self {
            pool,
            name,
            admin,
            database: true,
            closed: false,
        })
    }

    async fn create_with(manifest_dir: &str, owned: bool) -> Option<Self> {
        let url = std::env::var("DATABASE_URL")
            .ok()
            .filter(|u| !u.is_empty())?;
        let admin = PgConnectOptions::from_str(&url).expect("DATABASE_URL is a Postgres URL");
        let host = host_name();
        let tag = checkout_tag(&host, manifest_dir);
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let name = schema_name(
            &host,
            manifest_dir,
            std::process::id(),
            process_nonce(),
            sequence,
        );
        let mut conn = control(&admin).await.expect("DATABASE_URL connects");
        sweep(&mut conn, &tag, &name).await;
        let mut options = admin
            .clone()
            .application_name(&name)
            .options([("search_path", format!("{name},public"))]);
        if owned {
            // A role named as the schema, made before it so the schema is created
            // owned; the session user (`DATABASE_URL`'s) is granted it to `SET ROLE`.
            // `CREATE` on the database lets it install a trusted extension, as a
            // deployment's owner of its database can.
            let database: String = sqlx::query_scalar("SELECT current_database()::text")
                .fetch_one(&mut conn)
                .await
                .expect("the server names its database");
            let database = database.replace('"', "\"\"");
            // In one transaction under the role lock (see `drop_schema`).
            for sql in [
                "BEGIN".to_owned(),
                ROLE_LOCK.to_owned(),
                format!(
                    "CREATE ROLE {name} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB"
                ),
                format!("GRANT {name} TO CURRENT_USER"),
                format!("GRANT CREATE ON DATABASE \"{database}\" TO {name}"),
                format!("CREATE SCHEMA {name} AUTHORIZATION {name}"),
                "COMMIT".to_owned(),
            ] {
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .execute(&mut conn)
                    .await
                    .expect("the server creates the test schema's owner and schema");
            }
            options = options.options([("role", name.as_str())]);
        } else {
            sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {name}")))
                .execute(&mut conn)
                .await
                .expect("the server creates the test schema");
        }
        let _ = conn.close().await;
        // A failure to connect leaves the schema to the next sweep of this checkout.
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await
            .expect("DATABASE_URL connects");
        Some(Self {
            pool,
            name,
            admin,
            database: false,
            closed: false,
        })
    }

    /// A pool whose connections have `search_path` set to `<schema>, public`.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// The schema's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Close the pool and drop the schema; a test ends with this. It waits on the
    /// test's own runtime, where sqlx returns connections (rolling back transactions
    /// dropped open), and after a few seconds ends the sessions of any connection
    /// still out. It gives up after 30 seconds in all. Errors are printed, not
    /// returned, as a drop's are.
    ///
    /// A copy of a [`Template`] is dropped from a thread of its own that the test
    /// does not wait for (`DROP DATABASE` takes a few hundred milliseconds); one the
    /// process exits before dropping goes with the next sweep of its checkout.
    pub async fn close(mut self) {
        self.closed = true;
        let started = std::time::Instant::now();
        let _ = tokio::time::timeout(POOL_CLOSE_LIMIT, self.pool.close()).await;
        if self.database {
            drop_detached(self.admin.clone(), self.name.clone());
            return;
        }
        let left = CLEANUP_LIMIT.saturating_sub(started.elapsed());
        clean_up(&self.admin, &self.name, false, left).await;
    }
}

/// Drop the database `name` from a thread of its own, not waited for.
fn drop_detached(admin: PgConnectOptions, name: String) {
    std::thread::spawn(move || {
        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            rt.block_on(clean_up(&admin, &name, true, CLEANUP_LIMIT));
        }
    });
}

impl Drop for TestSchema {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        let admin = self.admin.clone();
        let name = self.name.clone();
        if self.database {
            // `DROP DATABASE … WITH (FORCE)` ends the pool's sessions itself.
            drop_detached(admin, name);
            return;
        }
        // Drop cannot await, and the caller's runtime may be single-threaded (and
        // blocked here), so a thread of its own runs the cleanup and is joined. The
        // cleanup ends the pool's sessions rather than waiting for the caller's
        // runtime to return their connections, and gives up after `CLEANUP_LIMIT`.
        let _ = std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(clean_up(&admin, &name, false, CLEANUP_LIMIT));
        })
        .join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "host-a";

    #[test]
    fn checkouts_and_hosts_get_different_names() {
        let a = schema_name(HOST, "/home/u/wt-a/app", 10, 1, 0);
        let b = schema_name(HOST, "/home/u/wt-b/app", 10, 1, 0);
        let c = schema_name("host-b", "/home/u/wt-a/app", 10, 1, 0);
        assert_ne!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn processes_and_tests_get_different_names() {
        let dir = "/home/u/wt-a/app";
        assert_ne!(
            schema_name(HOST, dir, 10, 1, 0),
            schema_name(HOST, dir, 11, 1, 0)
        );
        assert_ne!(
            schema_name(HOST, dir, 10, 1, 0),
            schema_name(HOST, dir, 10, 1, 1)
        );
    }

    #[test]
    fn one_pid_in_two_containers_gets_different_names() {
        // Same host name (or none) and path, pid 1 in each: only the nonce differs.
        let dir = "/app";
        assert_ne!(
            schema_name("", dir, 1, 0xdead_beef, 0),
            schema_name("", dir, 1, 0x1234_5678, 0)
        );
    }

    #[test]
    fn a_name_is_stable_and_fits_an_identifier() {
        let dir = "/a/very/long/path/".repeat(50);
        let name = schema_name(HOST, &dir, u32::MAX, u32::MAX, u32::MAX);
        assert_eq!(name, schema_name(HOST, &dir, u32::MAX, u32::MAX, u32::MAX));
        assert!(name.len() <= MAX_NAME_LEN, "{name}");
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        );
    }

    #[test]
    fn a_swept_name_yields_its_process() {
        let tag = checkout_tag(HOST, "/d");
        assert_eq!(
            schema_pid(&schema_name(HOST, "/d", 42, 0xab, 7), &tag),
            Some(42)
        );
        assert_eq!(
            schema_pid(&schema_name(HOST, "/d", 42, u32::MAX, 7), &tag),
            Some(42)
        );
        assert_eq!(
            schema_pid(&schema_name(HOST, "/e", 42, 0xab, 7), &tag),
            None
        );
        assert_eq!(schema_pid(&format!("owt_test_{tag}_42"), &tag), None);
        assert_eq!(schema_pid(&format!("owt_test_{tag}_42_7"), &tag), None);
        assert_eq!(
            schema_pid(&format!("owt_test_{tag}_42_000000ab"), &tag),
            None
        );
        assert_eq!(
            schema_pid(&format!("owt_test_{tag}_42_xyz000ab_7"), &tag),
            None
        );
        assert_eq!(
            schema_pid(&format!("owt_test_{tag}_x_000000ab_1"), &tag),
            None
        );
    }

    #[cfg(target_os = "linux")]
    fn admin() -> Option<PgConnectOptions> {
        let url = std::env::var("DATABASE_URL")
            .ok()
            .filter(|u| !u.is_empty())?;
        Some(PgConnectOptions::from_str(&url).unwrap())
    }

    #[cfg(target_os = "linux")]
    async fn role_count(conn: &mut PgConnection, name: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM pg_roles WHERE rolname = $1")
            .bind(name)
            .fetch_one(conn)
            .await
            .unwrap()
    }

    async fn schema_count(admin: &PgConnectOptions, name: &str) -> i64 {
        let mut conn = PgConnection::connect_with(admin).await.unwrap();
        sqlx::query_scalar("SELECT count(*) FROM pg_namespace WHERE nspname = $1")
            .bind(name)
            .fetch_one(&mut conn)
            .await
            .unwrap()
    }

    /// Run `body` on a current-thread runtime of its own, as `#[tokio::test]` does,
    /// failing when it takes longer than `limit`.
    fn within(limit: Duration, body: impl Future<Output = ()> + Send + 'static) {
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(body);
            let _ = done.send(());
        });
        match finished.recv_timeout(limit) {
            Ok(()) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("hung past {limit:?}"),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("the body panicked"),
        }
    }

    #[tokio::test]
    async fn a_schema_exists_while_held_and_not_after() {
        let Some(db) = TestSchema::create(env!("CARGO_MANIFEST_DIR")).await else {
            return;
        };
        let name = db.name().to_owned();
        let other = TestSchema::create(env!("CARGO_MANIFEST_DIR"))
            .await
            .expect("set");
        assert_ne!(name, other.name());
        let current: String = sqlx::query_scalar("SELECT current_schema()")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(current, name);
        let admin = other.admin.clone();
        drop(db);
        other.close().await;
        assert_eq!(schema_count(&admin, &name).await, 0);
    }

    /// The owner is no superuser: a forced table without a policy shows it no rows,
    /// where the superuser of `create` sees them all. Its role goes with the schema.
    #[tokio::test]
    async fn an_owned_schema_meets_forced_row_level_security() {
        let read = |pool: PgPool| async move {
            for sql in [
                "CREATE TABLE t (x int)",
                "INSERT INTO t VALUES (1)",
                "ALTER TABLE t ENABLE ROW LEVEL SECURITY",
                "ALTER TABLE t FORCE ROW LEVEL SECURITY",
            ] {
                sqlx::query(sql).execute(&pool).await.unwrap();
            }
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM t")
                .fetch_one(&pool)
                .await
                .unwrap()
        };
        let Some(owned) = TestSchema::create_owned(env!("CARGO_MANIFEST_DIR")).await else {
            return;
        };
        let (name, admin) = (owned.name().to_owned(), owned.admin.clone());
        let (user, schema_owner): (String, String) = sqlx::query_as(
            "SELECT current_user::text, nspowner::regrole::text FROM pg_namespace WHERE nspname = $1",
        )
        .bind(&name)
        .fetch_one(owned.pool())
        .await
        .unwrap();
        assert_eq!(
            (user.as_str(), schema_owner.as_str()),
            (name.as_str(), name.as_str())
        );
        assert_eq!(
            read(owned.pool().clone()).await,
            0,
            "the owner meets the policy"
        );
        owned.close().await;
        let mut conn = PgConnection::connect_with(&admin).await.unwrap();
        let roles: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_roles WHERE rolname = $1")
            .bind(&name)
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(roles, 0, "the role is dropped with the schema");
        let Some(superuser) = TestSchema::create_with(env!("CARGO_MANIFEST_DIR"), false).await
        else {
            return;
        };
        assert_eq!(
            read(superuser.pool().clone()).await,
            1,
            "a superuser skips it"
        );
        superuser.close().await;
    }

    #[test]
    fn dropping_an_open_transaction_then_the_schema_finishes() {
        within(Duration::from_secs(60), async {
            let Some(db) = TestSchema::create(env!("CARGO_MANIFEST_DIR")).await else {
                return;
            };
            let (name, admin) = (db.name().to_owned(), db.admin.clone());
            sqlx::query("CREATE TABLE t (x int)")
                .execute(db.pool())
                .await
                .unwrap();
            let mut tx = db.pool().begin().await.unwrap();
            sqlx::query("INSERT INTO t VALUES (1)")
                .execute(&mut *tx)
                .await
                .unwrap();
            drop(tx);
            drop(db);
            assert_eq!(schema_count(&admin, &name).await, 0);
        });
    }

    #[test]
    fn closing_with_a_transaction_still_held_finishes() {
        within(Duration::from_secs(60), async {
            let Some(db) = TestSchema::create(env!("CARGO_MANIFEST_DIR")).await else {
                return;
            };
            let (name, admin) = (db.name().to_owned(), db.admin.clone());
            sqlx::query("CREATE TABLE t (x int)")
                .execute(db.pool())
                .await
                .unwrap();
            let mut tx = db.pool().begin().await.unwrap();
            sqlx::query("INSERT INTO t VALUES (1)")
                .execute(&mut *tx)
                .await
                .unwrap();
            db.close().await;
            drop(tx);
            assert_eq!(schema_count(&admin, &name).await, 0);
        });
    }

    #[tokio::test]
    async fn public_follows_the_schema_on_the_search_path() {
        let Some(db) = TestSchema::create(env!("CARGO_MANIFEST_DIR")).await else {
            return;
        };
        let path: String = sqlx::query_scalar("SHOW search_path")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(path.replace(' ', ""), format!("{},public", db.name()));
        db.close().await;
    }

    #[tokio::test]
    async fn the_library_migrations_land_in_the_schema() {
        let Some(db) = TestSchema::create(env!("CARGO_MANIFEST_DIR")).await else {
            return;
        };
        owt_accounts::migrations::start(db.pool(), || async { Ok::<(), std::io::Error>(()) })
            .await
            .unwrap();
        let tables: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_tables WHERE schemaname = $1 AND tablename = 'accounts'",
        )
        .bind(db.name())
        .fetch_one(db.pool())
        .await
        .unwrap();
        assert_eq!(tables, 1);
        db.close().await;
    }

    #[tokio::test]
    async fn a_ledger_later_on_the_search_path_is_not_the_schemas() {
        // A second schema stands in for `public`, so no other test sees the decoy.
        let Some(db) = TestSchema::create(env!("CARGO_MANIFEST_DIR")).await else {
            return;
        };
        let decoy = TestSchema::create(env!("CARGO_MANIFEST_DIR"))
            .await
            .expect("set");
        let ledger = owt_accounts::migrations::LEDGER;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE TABLE {ledger} (version bigint, success bool, checksum bytea); \
             INSERT INTO {ledger} SELECT v, true, '' FROM generate_series(1, 1000) v"
        )))
        .execute(decoy.pool())
        .await
        .unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(db.admin.clone().application_name(db.name()).options([(
                "search_path",
                format!("{},{},public", db.name(), decoy.name()),
            )]))
            .await
            .unwrap();
        owt_accounts::migrations::start(&pool, || async { Ok::<(), std::io::Error>(()) })
            .await
            .unwrap();
        let tables: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_tables WHERE schemaname = $1 \
             AND tablename IN ('accounts', $2)",
        )
        .bind(db.name())
        .bind(ledger)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(tables, 2);
        pool.close().await;
        decoy.close().await;
        db.close().await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn creating_sweeps_a_dead_process_schema() {
        let Some(admin) = admin() else {
            return;
        };
        // Above any pid_max, so no process of this host has it.
        let leaked = schema_name(
            &host_name(),
            env!("CARGO_MANIFEST_DIR"),
            u32::MAX - 1,
            process_nonce(),
            0,
        );
        let mut conn = PgConnection::connect_with(&admin).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE SCHEMA IF NOT EXISTS {leaked}"
        )))
        .execute(&mut conn)
        .await
        .unwrap();
        let db = TestSchema::create(env!("CARGO_MANIFEST_DIR"))
            .await
            .expect("set");
        assert_eq!(schema_count(&admin, &leaked).await, 0);
        db.close().await;
    }

    /// A role whose schema was never created (a refused `CREATE SCHEMA`, a process
    /// killed in between) goes with the next sweep.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn creating_sweeps_a_dead_process_role() {
        let Some(admin) = admin() else {
            return;
        };
        let leaked = schema_name(
            &host_name(),
            env!("CARGO_MANIFEST_DIR"),
            u32::MAX - 2,
            process_nonce(),
            0,
        );
        let mut conn = PgConnection::connect_with(&admin).await.unwrap();
        if role_count(&mut conn, &leaked).await == 0 {
            sqlx::query(sqlx::AssertSqlSafe(format!("CREATE ROLE {leaked} NOLOGIN")))
                .execute(&mut conn)
                .await
                .unwrap();
        }
        let db = TestSchema::create(env!("CARGO_MANIFEST_DIR"))
            .await
            .expect("set");
        assert_eq!(role_count(&mut conn, &leaked).await, 0);
        db.close().await;
    }

    /// The owner installs a trusted extension in `public`; it outlives the owner's
    /// schema and role, as one a superuser installed does.
    #[tokio::test]
    async fn an_owner_installs_a_trusted_extension_that_stays() {
        let Some(owned) = TestSchema::create_owned(env!("CARGO_MANIFEST_DIR")).await else {
            return;
        };
        let admin = owned.admin.clone();
        let mut conn = PgConnection::connect_with(&admin).await.unwrap();
        // An extension is one per database, not per schema, so concurrent runs take
        // turns on it: one's DROP would otherwise land between another's CREATE and
        // its check. The lock goes with the connection.
        sqlx::query("SELECT pg_advisory_lock(hashtext('owt-test seg extension'))")
            .execute(&mut conn)
            .await
            .unwrap();
        let installed = "SELECT count(*) FROM pg_extension WHERE extname = 'seg'";
        let before: i64 = sqlx::query_scalar(installed)
            .fetch_one(&mut conn)
            .await
            .unwrap();
        sqlx::query("CREATE EXTENSION IF NOT EXISTS seg SCHEMA public")
            .execute(owned.pool())
            .await
            .expect("the owner installs a trusted extension");
        owned.close().await;
        let after: i64 = sqlx::query_scalar(installed)
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(after, 1, "the extension stays");
        if before == 0 {
            // Another test's run may hold it now; IF EXISTS and a refusal both suffice.
            let _ = sqlx::query("DROP EXTENSION IF EXISTS seg")
                .execute(&mut conn)
                .await;
        }
    }

    /// Objects beyond the library's that a migration may make: an enum, a sequence,
    /// a view, a trigger function and its trigger, a forced policy and grants.
    const EXTRA: &str = r"
        CREATE TYPE mood AS ENUM ('ok', 'meh');
        CREATE SEQUENCE ticket_seq START 100;
        CREATE TABLE notes (
            id bigserial PRIMARY KEY,
            account_id bigint REFERENCES accounts (id) ON DELETE CASCADE,
            body text NOT NULL CHECK (body <> ''),
            m mood NOT NULL DEFAULT 'ok',
            ticket bigint NOT NULL DEFAULT nextval('ticket_seq'),
            tenant text DEFAULT current_setting('app.tenant', true)
        );
        CREATE INDEX notes_body ON notes (lower(body)) WHERE m = 'ok';
        CREATE FUNCTION notes_trim() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN NEW.body := btrim(NEW.body); RETURN NEW; END $$;
        CREATE TRIGGER notes_trim BEFORE INSERT OR UPDATE ON notes
            FOR EACH ROW EXECUTE FUNCTION notes_trim();
        INSERT INTO notes (body, tenant) VALUES ('  seeded  ', NULL);
        ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
        ALTER TABLE notes FORCE ROW LEVEL SECURITY;
        CREATE POLICY notes_tenant ON notes
            USING (tenant = current_setting('app.tenant', true));
        CREATE VIEW note_bodies AS SELECT id, body FROM notes;
        GRANT SELECT, INSERT ON notes TO PUBLIC;
        REVOKE EXECUTE ON FUNCTION notes_trim() FROM PUBLIC;
    ";

    fn template(label: &str) -> Template {
        Template::new(label, |pool: PgPool| async move {
            owt_accounts::migrations::start(&pool, || async {
                sqlx::raw_sql(EXTRA).execute(&pool).await.map(drop)
            })
            .await
            .map(drop)
        })
        .migrator(&owt_accounts::migrations::migrator())
        .key(EXTRA)
    }

    /// The schema's catalog as sorted lines, with its name and owner both replaced by
    /// `<x>` (an owned schema in place is named as its owner, a copy's owner is the
    /// template's role), read
    /// with an empty `search_path` so every name comes out qualified.
    async fn catalog(db: &TestSchema) -> Vec<String> {
        let mut options = db.admin.clone();
        if db.database {
            options = options.database(db.name());
        }
        let mut conn = PgConnection::connect_with(&options).await.unwrap();
        sqlx::raw_sql("SET search_path = ''")
            .execute(&mut conn)
            .await
            .unwrap();
        let owner: String = sqlx::query_scalar(
            "SELECT nspowner::regrole::text FROM pg_namespace WHERE nspname = $1",
        )
        .bind(db.name())
        .fetch_one(&mut conn)
        .await
        .unwrap();
        let queries = [
            // Schema, relations (tables, views, sequences, indexes) and their ACLs.
            "SELECT format('schema %s %s', nspowner::regrole, nspacl) FROM pg_namespace WHERE nspname = $1",
            "SELECT format('rel %s %s %s %s %s %s', c.relname, c.relkind, c.relrowsecurity, \
             c.relforcerowsecurity, c.relowner::regrole, c.relacl) FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1",
            "SELECT format('col %s.%s %s %s %s', c.relname, a.attname, \
             format_type(a.atttypid, a.atttypmod), a.attnotnull, pg_get_expr(d.adbin, d.adrelid)) \
             FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
             WHERE n.nspname = $1 AND a.attnum > 0 AND NOT a.attisdropped",
            "SELECT format('con %s %s %s', conrelid::regclass, conname, pg_get_constraintdef(oid)) \
             FROM pg_constraint WHERE connamespace = $1::regnamespace",
            "SELECT format('idx %s', pg_get_indexdef(i.indexrelid)) FROM pg_index i \
             JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relnamespace = $1::regnamespace",
            "SELECT format('trg %s', pg_get_triggerdef(t.oid)) FROM pg_trigger t \
             JOIN pg_class c ON c.oid = t.tgrelid \
             WHERE c.relnamespace = $1::regnamespace AND NOT t.tgisinternal",
            "SELECT format('pol %s %s %s %s %s %s %s', tablename, policyname, permissive, roles, \
             cmd, qual, with_check) FROM pg_policies WHERE schemaname = $1",
            "SELECT format('fn %s %s %s', pg_get_functiondef(p.oid), p.proowner::regrole, p.proacl) \
             FROM pg_proc p WHERE p.pronamespace = $1::regnamespace AND p.prokind IN ('f', 'p')",
            "SELECT format('type %s %s %s', t.typname, t.typtype, \
             (SELECT string_agg(enumlabel, ',' ORDER BY enumsortorder) FROM pg_enum \
              WHERE enumtypid = t.oid)) FROM pg_type t WHERE t.typnamespace = $1::regnamespace",
            "SELECT format('seq %s %s %s %s %s %s', schemaname, sequencename, data_type, start_value, \
             increment_by, last_value) FROM pg_sequences WHERE schemaname = $1",
            "SELECT format('owned-by %s %s', d.objid::regclass, d.refobjid::regclass) FROM pg_depend d \
             JOIN pg_class c ON c.oid = d.objid WHERE c.relkind = 'S' AND d.deptype IN ('a', 'i') \
             AND c.relnamespace = $1::regnamespace",
            "SELECT format('grant %s %s %s %s', grantor, grantee, table_name, privilege_type) \
             FROM information_schema.role_table_grants WHERE table_schema = $1",
        ];
        let mut lines = Vec::new();
        for query in queries {
            let found: Vec<Option<String>> = sqlx::query_scalar(query)
                .bind(db.name())
                .fetch_all(&mut conn)
                .await
                .unwrap_or_else(|e| panic!("{query}: {e}"));
            lines.extend(found.into_iter().flatten());
        }
        for ledger in [
            owt_accounts::migrations::LEDGER,
            "_sqlx_migrations",
            "notes",
        ] {
            let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT format('row {ledger} %s', t) FROM {}.{ledger} t",
                db.name()
            )))
            .fetch_all(&mut conn)
            .await
            .unwrap_or_default();
            // Ledgers record when and how long; the rest of a row must match.
            lines.extend(rows.iter().map(|r| blank_times(r)));
        }
        let _ = conn.close().await;
        let mut lines: Vec<String> = lines
            .into_iter()
            .map(|l| l.replace(&owner, "<x>").replace(db.name(), "<x>"))
            .collect();
        lines.sort();
        lines
    }

    /// A ledger row with its timestamps and durations blanked.
    fn blank_times(row: &str) -> String {
        let re = regex::Regex::new(r#""\d{4}-\d\d-\d\d [^"]*"|,\d+\)$"#).unwrap();
        re.replace_all(row, "<t>").into_owned()
    }

    /// A copy of the template holds what migrating a schema in place leaves, under
    /// both modes: every table, column, default, constraint, index, trigger, policy,
    /// function, type, sequence, grant and ledger row.
    #[tokio::test]
    async fn a_copy_matches_a_schema_migrated_in_place() {
        for owned in [false, true] {
            let t = template("owt-test-catalog");
            let Some(cloned) = TestSchema::cloned(env!("CARGO_MANIFEST_DIR"), &t, owned).await
            else {
                return;
            };
            let in_place = TestSchema::create_with(env!("CARGO_MANIFEST_DIR"), owned)
                .await
                .expect("set");
            (t.migrate)(in_place.pool().clone()).await.unwrap();
            let (a, b) = (catalog(&in_place).await, catalog(&cloned).await);
            assert!(a.len() > 100, "{a:#?}");
            // A ledger that failed to read comes back empty on both sides; these rows
            // and the sequence's position must be in the comparison.
            for needle in ["row notes", "row _sqlx_migrations", "seq ", "type mood"] {
                let prefix = if needle == "row _sqlx_migrations" {
                    format!("row {}", owt_accounts::migrations::LEDGER)
                } else {
                    needle.to_owned()
                };
                assert!(a.iter().any(|l| l.starts_with(&prefix)), "{prefix}: {a:#?}");
            }
            let only_in_place: Vec<_> = a.iter().filter(|l| !b.contains(l)).collect();
            let only_cloned: Vec<_> = b.iter().filter(|l| !a.contains(l)).collect();
            assert!(
                only_in_place.is_empty() && only_cloned.is_empty(),
                "owned {owned}: in place only {only_in_place:#?}\ncopy only {only_cloned:#?}"
            );
            let current: String = sqlx::query_scalar("SELECT current_schema()")
                .fetch_one(cloned.pool())
                .await
                .unwrap();
            assert_eq!(current, cloned.name());
            in_place.close().await;
            cloned.close().await;
        }
    }

    /// Copies taken at once share one template, each a database of its own that goes
    /// with the test; the owner of an owned copy meets its forced policy.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_copies_share_a_template_and_go_with_their_tests() {
        let Some(admin) = admin() else {
            return;
        };
        let mut tasks = Vec::new();
        for i in 0..6 {
            tasks.push(tokio::spawn(async move {
                let t = template("owt-test-concurrent");
                let db = TestSchema::cloned(env!("CARGO_MANIFEST_DIR"), &t, i % 2 == 1)
                    .await
                    .expect("set");
                let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM notes")
                    .fetch_one(db.pool())
                    .await
                    .unwrap();
                // The seeded row has no tenant: the owner sees none, a superuser one.
                assert_eq!(seen, i64::from(i % 2 == 0), "copy {i}");
                let name = db.name().to_owned();
                db.close().await;
                name
            }));
        }
        let mut conn = PgConnection::connect_with(&admin).await.unwrap();
        for task in tasks {
            let name = task.await.unwrap();
            // The drop runs on a thread of its own, within `CLEANUP_LIMIT` of the
            // close; on a loaded server each `DROP DATABASE` waits for a checkpoint.
            // The wait covers the whole limit plus the thread's start.
            let mut gone = false;
            for _ in 0..(CLEANUP_LIMIT + Duration::from_secs(5)).as_millis() / 100 {
                gone = !database_exists(&mut conn, &name).await.unwrap();
                if gone {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(gone, "{name}");
        }
    }

    /// A migration that names the template's schema in text is reported by the build,
    /// not copied into a test that reaches the wrong schema.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_migration_naming_its_schema_fails_the_build() {
        let Some(_) = admin() else {
            return;
        };
        let t = Template::new("owt-test-names", |pool: PgPool| async move {
            sqlx::raw_sql(
                "CREATE TABLE t (a int);
                 CREATE FUNCTION f() RETURNS int LANGUAGE sql
                   SET search_path = owt_template AS $$ SELECT 1 $$;",
            )
            .execute(&pool)
            .await
            .map(drop)
        });
        let failed = tokio::spawn(async move {
            TestSchema::cloned(env!("CARGO_MANIFEST_DIR"), &t, false).await;
        })
        .await
        .expect_err("the build fails");
        let message = failed.into_panic();
        let message = message
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(message.contains("must not name its schema"), "{message}");
        assert!(message.contains("function f()"), "{message}");
    }

    /// The owner role of a build in progress has a dependent once `owner_role`
    /// returns, so the sweep of another build, which drops the `owt_tmpl_*` roles
    /// with no template of their name, leaves it to the build that is about to use it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_building_templates_role_survives_another_builds_sweep() {
        let Some(admin) = admin() else {
            return;
        };
        // Per process, so concurrent runs against one server keep apart; the low
        // digits keep its lock apart from the other fixed-shape names here.
        let name = &format!("owt_tmpl_{:012x}def", std::process::id());
        let build = format!("{name}_build");
        // The builder holds the template's lock, which keeps its `_build` from the sweep.
        let mut builder = PgConnection::connect_with(&admin).await.unwrap();
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(template_lock(name))
            .execute(&mut builder)
            .await
            .unwrap();
        for sql in [
            format!("DROP DATABASE IF EXISTS {build}"),
            format!("CREATE DATABASE {build}"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(&mut builder)
                .await
                .unwrap();
        }
        owner_role(&mut builder, name, &build).await.unwrap();
        let mut other = PgConnection::connect_with(&admin).await.unwrap();
        sweep_templates(&mut other, "owt-test-other/owned", "none", "owt_tmpl_0", 0).await;
        assert_eq!(role_count(&mut other, name).await, 1);
        drop_database(&mut builder, &build).await.unwrap();
        drop_role(&mut builder, name).await;
        assert_eq!(role_count(&mut other, name).await, 0);
    }

    /// A template left unmarked (a build killed after its rename) is rebuilt, and a
    /// `_build` database of a dead builder is swept by the next build.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_unfinished_template_is_rebuilt_and_a_stale_build_swept() {
        let Some(admin) = admin() else {
            return;
        };
        // A label per process: another run's rebuild of a shared template would race
        // this one's. The template is dropped at the end, since no later run of this
        // label sweeps it.
        let t = template(&format!("owt-test-unfinished-{}", std::process::id()));
        let source = format!("owt_tmpl_{}", t.digest(false));
        let first = TestSchema::cloned(env!("CARGO_MANIFEST_DIR"), &t, false)
            .await
            .expect("set");
        first.close().await;
        let mut conn = PgConnection::connect_with(&admin).await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER DATABASE {source} WITH IS_TEMPLATE false ALLOW_CONNECTIONS true"
        )))
        .execute(&mut conn)
        .await
        .unwrap();
        let second = TestSchema::cloned(env!("CARGO_MANIFEST_DIR"), &t, false)
            .await
            .expect("rebuilt");
        assert!(template_ready(&mut conn, &source).await.unwrap());
        second.close().await;
        // A build of another key whose process died, then a build that sweeps it.
        let dead = &format!("owt_tmpl_{:012x}abc_build", std::process::id());
        for sql in [
            format!("DROP DATABASE IF EXISTS {dead}"),
            format!("CREATE DATABASE {dead}"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(&mut conn)
                .await
                .unwrap();
        }
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER DATABASE {source} WITH IS_TEMPLATE false"
        )))
        .execute(&mut conn)
        .await
        .unwrap();
        let third = TestSchema::cloned(env!("CARGO_MANIFEST_DIR"), &t, false)
            .await
            .expect("rebuilt");
        third.close().await;
        assert!(!database_exists(&mut conn, dead).await.unwrap());
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER DATABASE {source} WITH IS_TEMPLATE false"
        )))
        .execute(&mut conn)
        .await
        .unwrap();
        drop_database(&mut conn, &source).await.unwrap();
        drop_role(&mut conn, &source).await;
    }
}
