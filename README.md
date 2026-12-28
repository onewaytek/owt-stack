# owt-stack

**The builder pin, and adopting it.** `image.yml` and `image-check.yml` pin the builder by
digest (`container`), and the pin must carry the `SCCACHE_VERSION` they pin and `tar`: a
pin older than that makes the image build's sccache install fail in this container (no
curl, jq, tar or package manager). `ci.yml`'s `builder` job runs in the pinned image and
fails a pull request whose pin lacks either, and `scripts/builder-pin-test.sh` (in `just
ci-config`) keeps one digest and one version across the workflows. After
`rust-builder.yml` publishes a new `1` it dispatches the Renovate run, which repins at any
time (not only Monday and Thursday). To raise sccache: change the Containerfile, merge,
and let the repin pull request carry the new digest and `SCCACHE_VERSION` together.
**An app gets working image builds only by adopting the release that carries the new
pin** (`pin-releases` or its own bump to the release's tag): an app on an earlier tag
still runs the old builder and fails at "Install sccache".

An opinionated stack used as a base for One Way Tek projects:
Rust, Axum, SQLx on Postgres, Redis, Askama, htmx and Tailwind, deployed to OpenShift.

| Crate | What an app gets |
|---|---|
| `owt-web` | the handler error type and its HTTP mapping; tokenless cross-origin protection; typed sessions sealed in an encrypted cookie; flash messages; the request as page chrome reads it; htmx fragments at their own URLs; fingerprinted static URLs; `Cache-Control` as a typed policy; security headers and a nonce-based content security policy; a response deadline and body cap; safe `?next=` redirects and http(s)-only links people supply; preference cookies (an allowed set, `Secure`, apart from the session's); the client's address behind proxies; htmx extractors (re-exported `axum-htmx`); SSE framing; pager and text helpers; shared page components (alerts, form fields, pagination, a destructive-action confirmation, an error body) styled by semantic tokens |
| `owt-runtime` | configuration from the environment; logging (JSON in production) and OTLP export (feature `otel`); Prometheus (feature `metrics`, default); a Redis read-through cache that never fails a request (feature `redis`); background jobs on every replica, on one at a time or on a Redis lease's holder (feature `redis`), at UTC boundaries or a local hour, on an injectable `owt_time::Clock`; the Postgres pool with every session pinned to UTC, migrations under an advisory lock, and the database's clock for outcome-deciding comparisons; serving with graceful shutdown |
| `owt-auth` | sign-in throttling by address and account; a guard for anonymous forms (honeypot, Turnstile, a budget per address); Argon2id hashing off the runtime with bounded concurrency and a decoy check for unknown accounts; OAuth 2 sign-in with PKCE (Google, Discord, Twitch, any OIDC); JWT bearer verification against a JWKS |
| `owt-accounts` | the `accounts` table and its migration; create and authenticate (decoy check, rehash, username or email); sessions revoked by epoch (sign out everywhere, password change, deactivation); the `Signed`, `Staff` and `Maybe` extractors over one load per request; provider identities linked to accounts; local and system accounts an app reaches by a key of its own, with no password; one-time sign-in links, and the addresses an account has proven by one (`confirmed_emails`); roles (user, staff, and the app's own, with the `Holds<R>` extractor); the staff accounts admin; the operator's account commands as a clap subcommand (feature `cli`); sign-in with a provider (routes, configuration, buttons, connections) |
| `owt-crypt` | envelope field encryption: XChaCha20-Poly1305 field seals under data keys per tenant wrapped by a KEK, ciphertexts bound to their table, column and row, key versions with rotation, re-encryption and rewrap jobs, HMAC blind indexes for equality search, zeroized keys; a local KEK for development and staging, and a YubiHSM 2 KEK (feature `yubihsm`) |
| `owt-storage` | objects in an S3-compatible bucket (B2, R2, MinIO): client-side encryption through `owt-crypt` in bounded memory, streaming multipart uploads, presigned URLs, verified deletion |
| `owt-mail` | outgoing email: one `Mailer` over SMTP (lettre), Resend or SES, plain text with an HTML alternative, recipients parsed as mailboxes (no header injection), a timeout, credentials kept out of `Debug`; an in-memory outbox and a failing transport for tests; an allowlist for demo deployments; a not-configured mode callers report instead of failing |
| `owt-llm` | model APIs: Anthropic Messages (typed requests, prompt-cache breakpoints, structured output, streaming) OpenAI text (Responses API: structured output, conversation chaining) and OpenAI image generation and edits; `from_env` with the SDKs' variable names; retries honouring `retry-after`, timeouts, a host allow-list with no redirects, an observer for budgets and ledgers, logs and `Debug` without prompts or answers; a fake transport for tests |
| `owt-audit` | an append-only, hash-chained audit log: one chain per tenant, SHA-256 over a canonical encoding, triggers that refuse changes, a verifier (and its clap subcommand, feature `cli`), and anchoring of the chain heads to external write-once storage |
| `owt-time` | civil time: validated IANA zones (`Zone`, as sqlx `text` and serde), an injectable `Clock`, a zone's today and half-open day bounds (23, 24 or 25 hours), DST gaps and folds resolved by named policy, deadlines due through local midnight, business days over a `Calendar` of open weekdays and closures (US federal holidays on request), canonical `AT TIME ZONE` SQL fragments, zone-labelled formatting; the tz database compiled in |
| `owt-change` | change requests from a site's own pages: a floating "Request a change" button for signed-in admins, and the endpoint that forwards what they ask, with who asked, to a work tracker under the site's key |
| `owt-bus` | topic fan-out to a replica's sockets and streams, across replicas over Redis pub/sub, with heartbeat, resubscription and resync |
| `owt-test` | an in-process client with a cookie jar, signed in as an account without Argon2; account fixtures; the router on an ephemeral port; golden-page snapshots; page/fragment agreement; the browser fetches nothing from another origin, vendored files match their pins, and every class a template names is defined; a `ManualClock`, zones either side of UTC and DST days, and a check that no column stores a timestamp without a zone |

Outside the crates:

| Path | What it is |
|---|---|
| `.github/workflows/rust-ci.yml` | the reusable check workflow on ARC: the app's `just check`, or built-in fmt, audit, sqlx metadata, clippy and tests; the stylesheet build |
| `.github/workflows/release-please.yml` | this repository's releases: versions and the changelog by release-please |
| `.github/workflows/conventional-commits.yml` | Conventional Commits checked on every pull request, here and, as a reusable workflow, in an app: the title and every commit but a merge of the base into the branch (a squash merge drops it), with one commitlint and one configuration |
| `.github/workflows/release.yml` | reusable releases from conventional commits: stable on `main`, prereleases on `rc`, optional version write-back and changelog |
| `.github/workflows/image.yml` | reusable image build for a released tag, daemonless on ARC (or the Dockerfile, GitHub-hosted), pushed to ghcr with the channel's floating tags |
| `.github/workflows/image-check.yml` | reusable, opt-in: the same image built and verified between releases (a dispatch, a weekly schedule, or a pull request), pushing nothing, for a caller that grants only `contents: read` |
| `.github/workflows/rust-builder.yml` | builds and publishes `ghcr.io/onewaytek/owt-rust-builder`, the build jobs' container (`images/rust-builder/Containerfile`) |
| `.github/workflows/promote-rc.yml` | reusable rc channel: merge a PR (or `main`) into `rc` and start its prerelease, or into `rc-candidate` for checking first |
| `.github/workflows/publish-rc.yml` | reusable: move `rc` to a checked `rc-candidate` and start its prerelease |
| `.github/workflows/requeue-rc.yml` | reusable: re-run a PR's promotion that was cancelled while waiting or refused because `rc` moved |
| `.github/workflows/pin-releases.yml` | reusable, called on a schedule by the deployments repository: pin the newest verified release of each app in ghcr through a pull request, which merges itself for rc environments and waits for the owner for production ("Deploying with GitOps") |
| `.github/workflows/actions-cleanup.yml` | reusable: delete the `image-layer` artifacts of an app's completed image runs, so they stop counting against the Actions storage ("Actions storage") |
| `.github/workflows/ghcr-prune.yml` | reusable, a dry run unless told to delete: remove the app's untagged ghcr versions, old rcs and old releases, never a floating tag, a recent rc, a newest release or a digest the deployments repository pins on any branch ("Actions storage") |
| `renovate/default.json` | the Renovate preset an app extends: `fix(deps)` pull requests to `main` for its crates, npm packages and owt-stack release pins, a monthly `ci(deps)` one for its action pins, and the base images below ("Dependency updates") |
| `renovate/base-images.json` | a Renovate preset `default.json` extends: the base images pinned by digest in the Dockerfile and the `base-image` input, grouped, digest-only bumps automerged after 24 hours; in owt-stack, the `hi/rust` digest of `rust-toolchain.toml`, whose bump also sets the channel ("Toolchain") |
| `.github/workflows/renovate.yml` | reusable: run the self-hosted Renovate on the ARC runners over the repositories its GitHub App is installed on ("Dependency updates") |
| `scripts/toolchain.sh` | the toolchain standard: the rustc of the recorded `hi/rust` image, `sync` (the Renovate postUpgradeTask), `check`, the hold line and an app Dockerfile's builder ("Toolchain") |
| `scripts/bao-set.sh` | `env.sh` for OpenBao: writes an app environment's secrets from an `env.env` where `charts/owt-app`'s ExternalSecrets read them |
| `templates/owt.just`, `templates/justfile`, `templates/compose.yaml` | the commands every app answers to (`just check`, `just audit`, `just db`, `just dev-db`, `just dev`, `just hooks`, `just drift`), vendored verbatim as `owt.just` and imported by the app's own `justfile`, and Postgres and Redis for them ("Scaffolding") |
| `templates/githooks/pre-push` | an app's `.githooks/pre-push`: `cargo fmt --check`, CI's commit-message rules and the app's own `.githooks/pre-push.d/*` before every push |
| `templates/rust-toolchain.toml`, `templates/owt-audit.toml`, `templates/lints.toml`, `templates/crypto-profile.toml` | the toolchain pin (owt-stack's own), the advisories owt-stack's crates bring (owt-stack's `.cargo/audit.toml`, vendored as `.cargo/owt-audit.toml`), the lint table every app's `Cargo.toml` carries, and the optimised cryptography crates of its dev profile |
| `templates/time-lint`, `templates/clippy.toml` | the time rules as checks ("Time and dates"): the SQL lint every app vendors as `scripts/time-lint`, on a per-file baseline that may only fall, and the disallowed methods (the server's zone, an instant's date or wall time without a zone, a fixed offset) every app's `clippy.toml` carries; owt-stack's own `clippy.toml` is the template |
| `templates/workflows/` | the app's workflow callers (`ci`, `pr`, `rc`, `rc-nightly`, `release`, `image`, `requeue-rc`, `housekeeping`): verbatim but for lines ending in `# owt:app` and the owt-stack pin |
| `templates/build.rs` | the build script of an app crate with `migrations/`: rebuilds when a migration file is added, so `sqlx::migrate!()` embeds it ("Rolling deploys" and the paragraph after it) |
| `templates/CLAUDE.md` | the skeleton of an app's `CLAUDE.md`: one heading set for every repository's orientation for agents |
| `scripts/template-drift.sh` | the drift check `rust-ci.yml` runs (`template-drift`): an app's vendored scaffolding, migrations' rerun trigger, lint table and shared dependency majors against the owt-stack commit its `Cargo.lock` pins |
| `templates/vendor-js` | downloads the vendored browser files `vendor.pins` lists, refusing any hash mismatch |
| `templates/renovate.json` | an app's `renovate.json`: `renovate/default.json` at a release tag ("Dependency updates") |
| `templates/Dockerfile` | Red Hat Hummingbird images throughout: cargo-chef, an npm Tailwind stage, a minimal non-root glibc runtime that keeps a shell (with `templates/dockerignore`) |
| `charts/owt-app` | the app's deploy as a Helm chart for Argo CD ("Deploying with GitOps"): the templates below with the image pinned by digest, stateful objects never pruned, and Secrets from OpenBao through External Secrets; `just chart` proves its renders match the templates' |
| `templates/openshift/app.yaml` | deprecated for `charts/owt-app`, supported until its removal: an OpenShift Template: ImageStream following a ghcr channel, Deployment with an image trigger, a `migrate` init container as the schema's owner and the app serving as a runtime role that owns nothing, the app's environment from a Secret, Service, Route, CNPG Postgres over verified TLS with nightly volume-snapshot backups and their pruning, NetworkPolicies |
| `templates/openshift/redis.yaml` | an optional Redis for the cache, the bus and leases: in memory, bounded, LRU-evicted, behind a password, reachable by the app alone, connecting to nothing |
| `templates/openshift/egress.yaml` | where the app's pods (or a task's) may connect: its database, its Redis, the cluster's DNS and port 443 of the internet, and nothing else |
| `templates/openshift/tunnel.yaml` | the public address on a private cluster: a locally managed Cloudflare named tunnel of the app's own, two `cloudflared` connectors forwarding its host to the app's Service, and their NetworkPolicies |
| `templates/openshift/apply.sh` | renders every template present from the app's `params.env` (and `jobs/*.env`), plus an optional `pre-render` hook, `oc diff` by default, `--apply` to apply; `apply-test.sh` proves it against a stand-in `oc` |
| `templates/openshift/cronjob.yaml` | a scheduled task in the app's image, with the app's database, TLS, environment and NetworkPolicies |
| `templates/openshift/env.sh` | creates and patches the app's `myapp-env` Secret from an `env.env` of its settings: literals, keys generated once, keys taken from the caller's environment; `env-test.sh` proves it |
| `templates/openshift/restore-drill.sh` | proves a backup restores, on throwaway clusters, and rehearses a Postgres major upgrade |
| `templates/openshift/monitoring.yaml` | Prometheus scraping for the app's metrics and its Postgres (needs `monitoring-edit`) |
| `tailwind/owt.css` | font stacks, htmx state variants (`htmx-request:opacity-50`), and the `owt-*` classes the shared components and the change-request button use |
| `js/owt-time.js` | in the npm package: rewrites each `owt_web::text::time_tag` element into the viewer's own zone, labelled ("Text in pages") |

Every Rust example below is compiled by `cargo test` (the `readme` crate includes this
file as its docs), so an API change that breaks these instructions fails CI.

## Adding it to an app

<!-- x-release-please-start-version -->
```toml
[dependencies]
owt-web = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6" }
owt-runtime = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6" }
# As needed:
owt-auth = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6" }
owt-bus = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6" }
owt-accounts = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6" }
owt-change = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6" }
owt-crypt = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6" }
owt-storage = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6" }
owt-audit = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6" }
owt-mail = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6" }
owt-llm = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6" }
owt-time = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6" }

# The app's own: static files, compression. Request logs are owt_web::trace's.
tower-http = { version = "0.7", features = ["fs", "compression-gzip", "compression-br"] }

[dev-dependencies]
owt-test = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6" }
```
<!-- x-release-please-end -->

`owt-runtime`'s features: `metrics` (default) for Prometheus, `otel` for trace export,
`redis` for leases and leased jobs.
`owt-crypt`'s: `yubihsm` for `YubiHsmKek` (it builds libusb from source when the system has none, so it needs a C compiler).
`owt-time`'s: `sqlx` for `Zone` as a `text` column, `serde` for `Zone` as a string.
`owt-change`'s: `accounts` (default) for `owt_accounts::Staff` as its admin.
`owt-accounts`' `test-util` (off by default, for `[dev-dependencies]`) gives the admin's
view models an `example()` each, for an app's tests of its own templates, and
`policies::agree_to_current` for fixtures (`owt-test` turns it on).
`owt-auth`'s: `jwt` (default) for bearer-token verification, which brings `jsonwebtoken`
and `rsa`; `redis` for a sign-in throttle counted in Redis, so
its budgets hold across replicas (see "Authentication"). The TOTP, recovery-code and
password-policy modules need no feature.

A shared crate is only shared while the majors agree: an app that names `axum`, `sqlx`,
`askama` or `redis` directly must use the major in this workspace's `Cargo.toml`.

An app that names `sqlx` uses its `tls-rustls-aws-lc-rs` feature, not `tls-rustls`
(which means ring). With both rustls backends compiled in (or none), rustls cannot pick
one, and the first `rediss://` connection would panic; `Bus::redis` installs aws-lc-rs
as the process's provider if none is set, and an app that connects to a `rediss://`
Redis before or without the bus (a lease's `ConnectionManager`, say) calls
`owt_bus::ensure_crypto_provider()` first.

Cargo.lock lists `sqlx-sqlite` and `libsqlite3-sys` even in a Postgres-only app: Cargo
resolves the lockfile with every optional dependency, and `sqlx` and `sqlx-macros-core`
both name `sqlx-sqlite` as one. Nothing compiles it unless a crate turns on an sqlx
SQLite feature (`cargo tree -i libsqlite3-sys --target all` prints nothing), but
`cargo audit` reads the lockfile. sqlx 0.9.0 capped `libsqlite3-sys` below 0.38, so
RUSTSEC-2026-0459 (SQLite CVE-2026-119375, fixed in 0.39) failed every lockfile;
sqlx-sqlite 0.9.1 accepts the fixed release, and `cargo update` clears the advisory.
An app whose lockfile still holds `libsqlite3-sys` below 0.39 updates it; it checks
that the tree is empty and has no need to ignore the advisory.

**Developing against a local checkout:** patch the git source in the app's
`.cargo/config.toml` (not committed) instead of editing `Cargo.toml`:

```toml
[patch."https://github.com/onewaytek/owt-stack"]
owt-web = { path = "../owt-stack/crates/owt-web" }
owt-runtime = { path = "../owt-stack/crates/owt-runtime" }
```

**The repository is public:** `cargo fetch` needs no token in CI, in image builds or
on a workstation, and an app that still passes an `OWT_STACK_TOKEN` secret to the
reusable workflows can drop it. The crates are not on crates.io; the tagged git
source above is the way to depend on them, and the lockfile pins the commit.

## Wiring an app

`main` reads its configuration, starts logging, connects and migrates, and serves until
SIGTERM. A variable that is set but malformed stops startup with its name.

```rust,no_run
use owt_runtime::{db::PoolConfig, env, logging, serve};

// In the app: `sqlx::migrate!()`.
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate::Migrator::DEFAULT;
# fn router(_: sqlx::PgPool) -> axum::Router { axum::Router::new() }

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _logging = logging::init(&logging::Options {
        service: "myapp",
        default_filter: "warn,myapp=info,owt_web=info,owt_runtime=info,owt_accounts=info".into(),
        json: !env::flag("DEBUG", false)?,
        otel_endpoint: env::var("OTEL_EXPORTER_OTLP_ENDPOINT"),
        ..logging::Options::default()
    });
    // DB_POOL_MAX sizes the pool (10 when unset): the one name every app reads.
    let pool = PoolConfig::from_env()?.connect(&env::required("DATABASE_URL")?).await?;
    // Replicas starting together migrate once; the rest wait on the lock.
    owt_runtime::db::migrate_locked(&pool, &MIGRATOR, 8_531_207).await?;
    let bind = env::var("BIND_ADDR").unwrap_or_else(|| "0.0.0.0:8000".into());
    // Kept-alive connections idle up to 310 s, above the OpenShift router's 300 s
    // (see "Bounds" below).
    serve::serve(&bind, router(pool), serve::shutdown_signal()).await
}
```

A filter's bare level (`warn` above) is the level for every target it does not name.
The shared crates are named at `info` because their INFO events are the request
log: `owt_web`'s `request done` per request (below, "Request context in logs"),
`owt_runtime`'s startup, migration and job lines, `owt_accounts`' admin and MFA
actions; under a bare `warn` they all vanish. Set the same filter as the deployment's
`RUST_LOG` (`params.env`, `rustLog`), whose value replaces `default_filter` rather than
adding to it. `tower_http` needs no entry: `owt_web::trace` replaces its `TraceLayer`.

`logging::init` puts `warn,` in front of a `default_filter` or `RUST_LOG` that names
none (`myapp=info` becomes `warn,myapp=info`, `logging::with_default_level`), because a
filter of targets alone turns off the rest, and with them the warnings and errors the
shared crates log: owt-web's 500 causes and cross-origin refusals, owt-audit's
failures, the panic hook's line. A bare level the operator writes is kept, `off`
included, wherever it stands in the list; spaces around a directive are removed, so
`myapp=debug, info` means what it says (`EnvFilter` alone reads ` info` as a target). A
blank `RUST_LOG` falls back to `default_filter`. A directive that does not parse
(`myapp=inof`) is left out and the rest are kept (`info,myapp=inof` filters by
`info`), and once the subscriber is up `init` logs a warning naming each one left out
and the filter in use, in the log's own format (JSON included), as it does a failed
OTLP exporter.

A credential is read with `env::secret`, which returns a
`logging::Sensitive<String>` that prints as `[redacted]` (`expose()` reads it), so
a derived `Debug` of the config that keeps it does not print it. `env::Vars`, a map
of variables for tests, prints its names and never its values.

`serve::serve` is `serve_with` and `ServeOptions::default()`: a request head must arrive
within 310 s (an idle kept-alive connection closes then too, just after the OpenShift
router's 300 s), at most 4096 connections are open at once, and a stop drains for up to
20 s. `ServeOptions` is built from its default and changed field by field:

```rust,no_run
# async fn run(app: axum::Router) -> anyhow::Result<()> {
use owt_runtime::serve::{self, ServeOptions};
let mut options = ServeOptions::default();
options.max_connections = 1024;
// For a listener nothing like `Limits` fronts: no connection outlives a minute.
options.max_connection_age = Some(std::time::Duration::from_secs(60));
serve::serve_with("0.0.0.0:8000", app, serve::shutdown_signal(), options).await
# }
```

The server speaks HTTP/1.1 only (the router in front speaks HTTP/2 to browsers);
a bare `axum::serve` also answers HTTP/2 without TLS (h2c) when axum's `http2`
feature is on.

**Bounds.** What each bound counts:

- **Keep-alive.** `header_read_timeout` is the wait for each request head, the first
  on a connection and every one after, so it is also how long a kept-alive
  connection may sit idle before the app closes it. A proxy that keeps idle
  connections to the app for reuse longer than that sends, now and then, a request
  on a connection the app has just closed, and answers it with a 502. The OpenShift
  router's HAProxy waits up to 300 s by default (`timeout http-keep-alive`), so the
  default is 310 s; an app with a different proxy in front sets it above that
  proxy's. The router reads request heads itself, so the longer wait costs an idle
  socket, not protection from slow clients.
- **Connections.** `max_connections` counts every connection from its accept to its
  close: one idle between kept-alive requests, and one holding a Server-Sent Events
  stream, which is an ordinary HTTP/1.1 response that does not end. A WebSocket
  leaves the count at its upgrade. At the cap, new connections (readiness probes
  among them) wait in the kernel's accept queue, so an app with many SSE clients
  can reach it long before it runs out of CPU: raise it with `serve_with`, and the
  open-files limit with `serve::raise_open_files_limit()`.
- **Drain.** A stop closes idle connections at once and gives a response in flight
  until `drain` (20 s). An SSE stream never finishes, so every one still open is cut
  at the deadline, on each rollout: its client must reconnect (to another pod) and
  catch up. `EventSource` reconnects on its own; a page that keeps state from the
  stream asks for it again on `open`. A stop does not close a WebSocket: its
  handler ends it, or the process exiting does.

`PoolConfig::connect` keeps trying an unreachable database for a minute
(`db::STARTUP_PATIENCE`), with a warning each time, so a pod that starts while the
database is fenced for a nightly offline snapshot, or switching over, waits rather
than crash-restarting; a refused password, a missing database or a certificate that
does not verify fails at once. Each attempt also waits out `acquire_timeout` (5 s)
for a refused connection, so the worst case is a little over a minute, inside the
template's five-minute startup probe. `connect_within(url, patience)` sets another
bound (`Duration::ZERO` tries once).

Every connection's session `TimeZone` is UTC: the pool runs `SET TimeZone TO 'UTC'`
on each new connection (sqlx also asks for UTC at startup), and `connect` fails,
without retrying, when `SHOW TimeZone` on a connection says anything else
(`db::assert_utc`, which a `connect_lazy` pool calls once the database answers). So
`current_date`, `now()::date` and a `timestamptz` cast to text are the UTC ones on every
server, whatever its or the role's `timezone`; a local date is always explicit (see
"Time and dates"). A pooler that sends statements to sessions that never ran the `SET`
(`PgBouncer` in transaction mode) fails that check at start-up instead of shifting
dates by the server's zone.

`PoolConfig` also bounds what one request can hold. `acquire_timeout` is 5 s, so a
saturated pool fails a request in seconds instead of holding it to the request
deadline. Every connection carries Postgres's `statement_timeout` (30 s, the `Limits`
request deadline: a query whose request timed out stops on the server too) and
`idle_in_transaction_session_timeout` (60 s: a transaction left open while its task
awaits something else ends, with its locks), as startup parameters that win over the
URL's `options`. `migrate_locked` runs without the statement timeout (and with a lock
timeout, below); other long work
uses `SET LOCAL statement_timeout` in its transaction, or a pool with
`statement_timeout: None` (`reserve_beside` builds one beside the main pool). `None`
leaves either to the server. A connection pooler in transaction mode that refuses
startup parameters needs both `None`, and the timeouts set on the database role.
The pool does not ping a connection before handing it out (`test_before_acquire:
false`, unlike sqlx's default): the ping is a round trip on every acquire, doubling a
signed-in request's account load. A connection that died while idle (a database
restart, a switchover) then fails its one query, which the request answers as a 503,
and the pool replaces it; `test_before_acquire: true` brings the ping back for an app
that would rather pay the round trip.

```rust,no_run
# async fn demo(url: &str) -> anyhow::Result<()> {
use owt_runtime::db::PoolConfig;
let pool = PoolConfig { test_before_acquire: true, ..PoolConfig::from_env()? }
    .connect(url)
    .await?;
# let _ = pool; Ok(()) }
```

`connect` also warns at start when the database is not
on this machine and its TLS is not verified (`db::unverified_tls(&options)` asks the
same of any `PgConnectOptions`): give the pod `PGSSLMODE=verify-full` and
`PGSSLROOTCERT` (the OpenShift template does), since sqlx's default (`prefer`)
neither requires TLS nor checks the server.

**Decide by the database's clock.** A comparison that decides an outcome (an answer
inside its round's window, a vote before the cut-off, a link not yet expired) reads
`db::now(executor)`, the database's `clock_timestamp()`, rather than
`OffsetDateTime::now_utc()`. Every replica then reads one clock, so two pods whose
clocks drift apart cannot decide one case two ways, and the reading agrees with the
stamps the database wrote (`DEFAULT now()`, `SET closed_at = clock_timestamp()`). Read it
after taking the row locks the decision depends on: `clock_timestamp()` is the moment of
the reading, where `now()` is the transaction's start and would read a time before a
lock wait, when a cut-off that passed during the wait had not yet passed. The app's
clock stays right for what decides nothing: input validation (a date of birth not in
the future), display ("closes in 3 minutes"), logging, and timeouts within the process.

```rust
# async fn answer(pool: &sqlx::PgPool, round: i64, text: &str) -> anyhow::Result<bool> {
use owt_runtime::db;

let mut tx = pool.begin().await?;
// The lock first, so a close that holds it has stamped `closes_at` before the reading.
let closes_at: time::OffsetDateTime =
    sqlx::query_scalar("SELECT closes_at FROM rounds WHERE id = $1 FOR SHARE")
        .bind(round)
        .fetch_one(&mut *tx)
        .await?;
if db::now(&mut *tx).await? >= closes_at {
    return Ok(false); // too late, on every replica alike
}
sqlx::query("INSERT INTO answers (round_id, text) VALUES ($1, $2)")
    .bind(round)
    .bind(text)
    .execute(&mut *tx)
    .await?;
tx.commit().await?;
# Ok(true)
# }
```

The router composes the layers. Order matters: a layer added later wraps the ones
before it, so cross-origin refusal runs before the session is opened, and the outer
headers see every response.

```rust
use axum::{Router, middleware::{from_fn, from_fn_with_state}, routing::get};
use owt_web::{assets::Assets, csrf::CrossOrigin, headers::{self, Csp}, limits::Limits};
use owt_web::session::{Presented, Sessions, Verdict};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct SessionData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<i64>,
    /// The account's epoch at sign-in; bumping the account's signs it out everywhere.
    #[serde(default)]
    pub epoch: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub messages: Vec<owt_web::flash::Flash>,
}

/// One indexed read of `owt-accounts`' table. `None`: no such account any more.
async fn account_epoch(pool: &sqlx::PgPool, user_id: i64) -> sqlx::Result<Option<i32>> {
    sqlx::query_scalar("SELECT session_epoch FROM accounts WHERE id = $1")
        .bind(user_id)
        .fetch_optional(pool)
        .await
}

pub fn router(key: cookie::Key, assets: Assets, cross_origin: CrossOrigin, pool: sqlx::PgPool) -> Router {
    let ready_pool = pool.clone();
    // `__Host-`: browsers refuse a copy set over plain HTTP or by a sibling subdomain.
    let sessions = Sessions::<SessionData>::new(key, "__Host-session", Duration::from_hours(12), true)
        .validate_with(move |s: Presented<SessionData>| {
            let pool = pool.clone();
            async move {
                let Some(user_id) = s.data.user_id else { return Verdict::Valid };
                match account_epoch(&pool, user_id).await {
                    // Valid, or Revoked: signed out everywhere, or the account is gone.
                    Ok(epoch) => (epoch == Some(s.data.epoch)).into(),
                    // An outage must neither admit a revoked session nor sign everyone out.
                    Err(_) => Verdict::Unknown,
                }
            }
        });
    // Report-only while the violation reports are read; enforcing (drop `report_only`)
    // is a step before launch, since report-only blocks nothing. `report_to` keeps the
    // reports coming once enforced, so breakage in the field reaches the log.
    let csp = Csp::new().report_only(true).report_to("/csp-reports");
    // The report route: outside the session and `CrossOrigin`, since reports may come
    // from a browser's own uploader without `Origin` (a same-origin one can carry
    // cookies; the route never reads them).
    let reports = csp.reports();
    let routes = Router::new()
        .route("/healthz", get(owt_web::healthz))
        .route("/readyz", owt_web::readyz(ready_pool));
    // ... the app's routes ...
    let pages = Limits::default()
        .apply(routes)
        .layer(from_fn_with_state(sessions, Sessions::<SessionData>::layer))
        .layer(from_fn_with_state(cross_origin, CrossOrigin::layer));
    // `/static`, outside the session: immutable for a fingerprinted URL, `no-cache` else.
    assets.mount(Router::new())
        .merge(pages)
        .merge(reports)
        .layer(from_fn_with_state(csp, Csp::layer))
        .layer(from_fn(headers::private_by_default))
        .layer(from_fn(headers::security))
        .layer(from_fn(owt_web::trace::request_span))
}
```

**Idle timeout and lifetimes.** Three limits end a session: `max_age` (how long a
cookie lives without being resealed), `absolute_lifetime` (from sign-in, however
active: `session::ABSOLUTE_LIFETIME`, 24 hours, unless set, or `max_age` if longer),
and `idle_timeout` (since the person's last activity: `session::IDLE_TIMEOUT`, 30
minutes, unless set). The 24 hours is NIST SP 800-63B-4's reauthentication bound at
AAL2; the 30 minutes is inside its AAL2 inactivity bound (1 hour) and OWASP's 15 to
30 minutes for low-risk applications. An app handling health data sets AAL3's (12
hours, 15 minutes). Revocation is the epoch above:
`sign_out_everywhere`, a password change or a deactivation moves the account's
`session_epoch`, and the validator refuses every session sealed under the old one on
its next request, on every replica.

**The idle timeout is on by default, at 30 minutes.** A person who leaves a tab for
half an hour is signed out, whatever `max_age` says, and each refresh of the
last-active time sends a `Set-Cookie`, which makes that response private to shared
caches. That suits staff areas and health data; a public or low-risk app (a game, a
reading site) usually wants days, at most 7 (`session::MAX_IDLE_TIMEOUT`): every
session has an idle timeout, and lives at most 30 days (`session::MAX_ABSOLUTE_LIFETIME`)
however active. `Sessions::from_env` and `from_vars` read
it from the environment:

| Variable | Value | Unset |
|---|---|---|
| `SESSION_IDLE_TIMEOUT` | Whole seconds, minutes, hours or days (`90s`, `30m`, `8h`, `7d`), at most `7d`. Zero, `off`, over 7 days, a bare number or another unit is an error at startup. | 30 minutes (`session::IDLE_TIMEOUT`); blank is unset |
| `SESSION_ABSOLUTE_LIFETIME` | Whole seconds, minutes, hours or days (`12h`, `14d`), above zero, at most `30d` and at least the idle timeout in force. Zero, a bare number, `off`, another unit, over 30 days or a lifetime shorter than the idle timeout is an error at startup, naming the variable. | 24 hours (`session::ABSOLUTE_LIFETIME`); blank is unset |

The OpenShift template passes it as a parameter (default `30m`), so an app sets
`SESSION_IDLE_TIMEOUT=7d` in `params.env`. A builder call after `from_env`
(`idle_timeout(d)`) wins over the variable, so an app that
must keep a short timeout (staff-only, health data) calls it in code and the setting
cannot loosen it. The first request through `Sessions::layer` logs the idle timeout
in force and what set it at `info` (`session idle timeout idle_timeout=1800s
source=default`; the source is `default`, `SESSION_IDLE_TIMEOUT` or `builder`) and, in a second line, the absolute lifetime the same way
(`session absolute lifetime absolute_lifetime=86400s source=default`; the source is
`default`, `SESSION_ABSOLUTE_LIFETIME` or `builder`), so a manifest's value that the
app's code overrode shows in the log. `absolute_lifetime(d)` after `from_env` wins over
`SESSION_ABSOLUTE_LIFETIME` as the idle builder calls win over theirs. A mixed app keeps the app-wide session long and puts
`StepUpGate::new(window)` on its staff router instead. The builders refuse values
outside the bounds too: `idle_timeout` over 7 days, and `absolute_lifetime` or
`Sessions::new`'s `max_age` over 30 days, panic as the app starts, naming the bound.

```rust
# fn main() -> anyhow::Result<()> {
use std::time::Duration;
use owt_web::session::{IDLE_TIMEOUT, Sessions};
# #[derive(Clone, Default, serde::Serialize, serde::Deserialize)] struct SessionData;
# let secret = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==".to_owned();
let env = |idle: &'static str| {
    let secret = secret.clone();
    move |name: &str| match name {
        "SESSION_SECRET" => Some(secret.clone()),
        "SESSION_IDLE_TIMEOUT" => Some(idle.to_owned()),
        "SESSION_ABSOLUTE_LIFETIME" => Some("30d".to_owned()),
        _ => None,
    }
};
let max_age = Duration::from_secs(14 * 86_400);
let reading = Sessions::<SessionData>::from_vars("myapp", "__Host-session", max_age, true, env("7d"))?;
assert_eq!(reading.idle(), Duration::from_secs(7 * 86_400));
assert_eq!(reading.absolute(), Duration::from_secs(30 * 86_400));
// No session goes without an idle timeout, nor idles past a week.
assert!(Sessions::<SessionData>::from_vars("myapp", "__Host-session", max_age, true, env("off")).is_err());
assert!(Sessions::<SessionData>::from_vars("myapp", "__Host-session", max_age, true, env("14d")).is_err());
let unset = Sessions::<SessionData>::from_vars("myapp", "__Host-session", max_age, true, env(""))?;
assert_eq!(unset.idle(), IDLE_TIMEOUT, "30 minutes");
// Code wins: a staff app pins its own window whatever the environment says.
let staff = Sessions::<SessionData>::from_vars("myapp", "__Host-session", max_age, true, env("7d"))?
    .idle_timeout(Duration::from_mins(15));
assert_eq!(staff.idle(), Duration::from_mins(15));
let capped = staff.absolute_lifetime(Duration::from_hours(12));
assert_eq!(capped.absolute(), Duration::from_hours(12));
// Expiry, the idle timeout and `Session::idle_remaining` read the system clock unless
// `with_clock` gives another: the app's one injected clock, or a test's ManualClock.
let clock = owt_test::clock::ManualClock::new(time::macros::datetime!(2027-03-14 12:00 UTC));
let timed = capped.with_clock(clock.clone());
let cookie = timed.seal("id", &SessionData);
clock.advance(time::Duration::minutes(14));
assert!(timed.unseal(&cookie).is_some());
clock.advance(time::Duration::minutes(1));
assert!(timed.unseal(&cookie).is_none(), "15 minutes idle");
# Ok(()) }
```

With an idle timeout, the cookie also carries the last-active time. Activity (a
request that carries the session, is not passive and does not fail) refreshes it at
most once per `idle_refresh` (a tenth of the timeout, at least 15 s, by default;
never more than half the timeout), so a busy page does not rewrite a cookie on every
request, and a session ends between the timeout less one refresh and the timeout
after the last activity, give or take the replicas' clock skew. An activity-only
refresh sets a second cookie (`<name>-seen`), sealed and bound to the session's id,
and leaves the session cookie alone: a slow request in one tab cannot put back a
session another tab has since signed out of. Activity alone does not extend `max_age`: the
session cookie's own expiry moves only when a handler changes the session, so set
`max_age` to the longest working day the app allows, and let the idle timeout end
sessions sooner.

A session past the timeout is no session: its cookies are removed, and
`Session::idle_expired()` is true for that request, so a guard on the app's pages
can redirect to `/login?reason=idle` (the next request carries no cookie to tell).
A request with `owt-passive: 1` (`session::PASSIVE_HEADER`), or whose handler calls
`Session::passive()`, is not activity, so a poll cannot keep an unattended screen
signed in. An app marks its server-sent-event and long-poll routes the same way: an
`EventSource` reconnects on its own and a long poll returns and is reissued, so left
unmarked each reconnect counts as activity and the idle timeout never fires. An
`EventSource` cannot set request headers, so its route calls `Session::passive()`;
a `fetch`-based long poll may send `owt-passive: 1` instead. Every response to a
request whose session stands carries
`owt-idle-remaining: <seconds>` (`session::IDLE_REMAINING_HEADER`), with
`Cache-Control: no-store` and `Vary: cookie`, since the value is one person's.

Turning the timeout on (an upgrade to a build where it is the default included) ends
every session older than it (a cookie sealed without the last-active time counts from
its sign-in), and replicas without it drop the time when they reseal: enable it once
every replica runs a build that knows it.

```rust,no_run
use std::time::Duration;
use axum::{Router, routing::get};
use owt_web::session::{Session, Sessions};

# #[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
# struct SessionData {}
# fn demo(key: cookie::Key) -> (Sessions<SessionData>, Router) {
let sessions = Sessions::<SessionData>::new(key, "__Host-session", Duration::from_hours(12), true)
    .absolute_lifetime(Duration::from_hours(12))
    .idle_timeout(Duration::from_mins(15));

// The page polls this (passively) and shows a warning in the last two minutes.
let routes = Router::new().route("/session/idle", get(|session: Session<SessionData>| async move {
    session.passive();
    match session.idle_remaining() {
        Some(left) if left <= Duration::from_mins(2) => format!(
            r#"<div role="alert">Signing you out in {} s for inactivity.
               <button hx-post="/session/stay" hx-swap="none">Stay signed in</button></div>"#,
            left.as_secs()
        ),
        _ => String::new(),
    }
}))
// Any request that is not passive extends the session; this one does nothing else.
.route("/session/stay", axum::routing::post(|| async { "" }));
# (sessions, routes) }
```

The poller is a sibling of the warning it fills, so the "Stay signed in" button
does not inherit its passive header (htmx inherits `hx-headers` from ancestors), and
its click counts as activity. Cross-origin protection needs no token here (see
"Decisions").

```html
<span hx-get="/session/idle" hx-trigger="every 30s" hx-target="#idle-warning"
      hx-headers='{"owt-passive": "1"}'></span>
<div id="idle-warning" aria-live="polite"></div>
```

**The same stack as a builder.** `owt_web::stack::Stack` applies these layers, and the
rest of the order the prose above implies, in the one correct order, so an app does not
re-derive it (axum runs the layers in the reverse of the order they are written, and a
mistake is silent). Innermost first: a marked `NotFound` fallback; the account loader,
inside `Limits` so its database read counts against the deadline; `Limits`; the panic
catcher, which answers a panic in a handler or the loader with a marked 500 instead of
dropping the connection, and logs one ERROR line, `handler panicked; payload not
logged`, inside the request's span (its request id; the JSON panic hook logs the
location), never the payload, which can carry an `unwrap`ped error's `Debug`; the metrics
timer, outside the limits and the catcher so a timed-out or panicked request is
recorded as the 503 or 500 it is; the error pages, which draw that 500 like any other; the session layer, which seals nothing for a 5xx;
`CrossOrigin`; then, around the routes and `/static` together, `Csp` (so error pages
and refusals carry the nonce and the policy), the default cache policy, the security
headers, when asked, `noindex`, and outermost the request span
(`owt_web::trace::request_span`, see "Request context in logs"). `/static` sits beside the routes, outside the
session and the error pages, and so outside `Limits` and the timer: a static request
has no deadline of its own and is absent from the duration metric. The session
validator also runs outside the `Limits` deadline. Only the
sessions are required. The account loader and
the timer are closures over the router because `owt-accounts` depends on `owt-web`
(and the timer lives in `owt-runtime`); `with_state` goes before `apply`.

```rust,no_run
use axum::{Router, middleware::from_fn_with_state, response::Html};
use owt_accounts::{Accounts, session};
use owt_runtime::metrics::{self, HttpTimer};
use owt_web::{assets::Assets, csrf::CrossOrigin, headers::Csp, limits::Limits};
use owt_web::{session::Sessions, stack::Stack};

fn router(
    routes: Router,
    sessions: Sessions<session::Data>,
    assets: Assets,
    cross_origin: CrossOrigin,
    pool: sqlx::PgPool,
) -> Router {
    Stack::new(sessions)
        .limits(Limits::default())
        .cross_origin(cross_origin)
        // `Stack` mounts the report route outside the session and `CrossOrigin`.
        .csp(Csp::new().report_only(true).report_to("/csp-reports"))
        .timer(|r| r.layer(from_fn_with_state(HttpTimer("myapp_http_request_seconds"), metrics::http)))
        .accounts(move |r| {
            r.layer(from_fn_with_state(Accounts::new(pool, "/login"), Accounts::load::<session::Data>))
        })
        .error_pages(|status| Some(Html(format!("<h1>{status}</h1>"))))
        .assets(assets)
        .noindex(false) // true on staging hostnames
        .apply(routes)
}
```

`no_store_by_default()` swaps `headers::private_by_default` (HTML only) for
`headers::no_store_by_default` (every response); `apply` installs the marked
`NotFound` fallback, **replacing** a fallback the routes already have (a sign-in
redirect, a catch-all page); `keep_fallback()` leaves the router's own.

Templates put the request's nonce on inline scripts: take `owt_web::headers::Nonce` in
the handler and write `<script nonce="{{ nonce }}">`.

- **Session key:** `owt_web::session::key_for(&env::required("SESSION_SECRET")?, &purpose)`,
  from at least 64 random bytes, base64 on one line (`openssl rand 64 | base64 -w0`;
  `openssl rand -base64 64` wraps its output, and a newline inside is refused), where `purpose` names the app and its environment
  (`myapp/production`, or `myapp/` plus the pod's namespace from the downward API).
  Whoever holds the key seals a session for any account, so the secret is unique to
  each app and environment, and the purpose makes a copied secret (staging given
  production's) a different key anyway: otherwise a staging account's cookie opens
  production as the account with the same id. Changing either signs everyone out.
  The purpose is taken exactly (surrounding whitespace or a control character is an
  error, not trimmed), and a secret that is a pattern rather than random bytes (all
  zeros, a repeated word) is refused. `key_from_base64` uses the secret as the key
  directly; moving to `key_for` with `also_open_with(key_from_base64(…))` for a while
  keeps everyone signed in, but keeps a shared secret's cross-environment cookies
  opening for that while too. After a leak, rotate without `also_open_with`: the old
  key must open nothing.

  `Sessions::from_env("myapp", cookie, max_age, secure)` does the usual: the secret
  from `SESSION_SECRET` (required), the purpose `SESSION_KEY_PURPOSE` when it is set
  (the whole purpose, taken exactly), else `myapp/` plus `SESSION_PURPOSE`, else
  `POD_NAMESPACE`, else `local` (`session::purpose_from`); `local` is for
  development, and in a pod (`KUBERNETES_SERVICE_HOST` set) without any of the three
  variables it is an error. It also reads `SESSION_IDLE_TIMEOUT` (30 minutes when
  unset) and `SESSION_ABSOLUTE_LIFETIME` (24 hours when unset; see "Idle timeout and lifetimes"). `Sessions::from_vars` reads a map
  instead, for tests.

  **The cookie's name.** With `secure`, a name without a `__Host-` or `__Secure-`
  prefix becomes `__Host-<name>` (`Secure`, `Path=/`, no `Domain`): a sibling
  subdomain can then neither plant a session of its own nor shadow the real one.
  `cookie_name()` returns the name in force. A session still under the bare name
  opens, and the layer re-issues it under the prefixed name (same id, start and
  last-active time) and removes the bare cookie, so the prefix signs no one out; a
  prefixed cookie always wins over a bare one. `legacy_cookie_name()` returns the bare
  name while it is read. One `max_age` after the release that adds the prefix, end
  the transition with `without_legacy_cookie()`: until then a sibling can still
  plant a bare cookie on a browser that has no prefixed one. A name that already has
  a prefix (`"__Host-session"`) is kept as given and has no legacy name, and without
  `secure` (plain-HTTP development) the name is kept as well, so
  `if secure { "__Host-myapp" } else { "myapp" }` and `"myapp"` name the same cookie.
  Code that writes the session's `Cookie` header itself (tests, load generators)
  takes the name from `cookie_name()`, never a literal.

  ```rust
  # fn main() -> anyhow::Result<()> {
  use owt_web::session::{Sessions, key_for};
  # #[derive(Clone, Default, serde::Serialize, serde::Deserialize)] struct SessionData;
  # let key = key_for("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==", "myapp/test")?;
  let max_age = std::time::Duration::from_secs(14 * 86_400);
  let sessions = Sessions::<SessionData>::new(key.clone(), "myapp_session", max_age, true);
  assert_eq!(sessions.cookie_name(), "__Host-myapp_session");
  assert_eq!(sessions.legacy_cookie_name(), Some("myapp_session")); // read, re-issued, removed
  let later = sessions.without_legacy_cookie(); // one max_age after the release
  assert_eq!(later.legacy_cookie_name(), None);
  let dev = Sessions::<SessionData>::new(key, "myapp_session", max_age, false);
  assert_eq!(dev.cookie_name(), "myapp_session"); // plain HTTP: no prefix
  # Ok(()) }
  ```

  **Moving onto `from_env` without signing anyone out.** The key must stay the one
  the app derives today, so first read the purpose actually in effect, from the live
  configuration rather than the code's defaults: an app whose unset purpose meant
  `myapp/development` changes key once `POD_NAMESPACE` reaches its pods, because
  `from_env` reads that next. Then keep it: an old purpose `myapp/<rest>` is
  `SESSION_PURPOSE=<rest>`, and one of another shape (`myapp https://myapp.example`)
  is `SESSION_KEY_PURPOSE` set to the whole of it. `SESSION_KEY_PURPOSE` replaces the
  `myapp/` and the environment both, so it is only for reproducing a key that
  already exists, set per environment (each environment's own `myapp-env`), never in
  configuration two environments share: there, with a copied secret, it would make
  their keys one. When the purpose must change
  anyway, open the old key's sessions for one `max_age` and drop it after: assert it
  in a test with `Sessions::opens`, which seals a session under a key and reports
  whether these sessions open it.

  ```rust
  # fn main() -> anyhow::Result<()> {
  use owt_web::session::{Sessions, key_for};
  # #[derive(Clone, Default, serde::Serialize, serde::Deserialize)] struct SessionData;
  # let secret = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==".to_owned();
  # let vars = |name: &str| match name {
  #     "SESSION_SECRET" => Some(secret.clone()),
  #     "POD_NAMESPACE" => Some("myapp-prod".to_owned()),
  #     _ => None,
  # };
  let max_age = std::time::Duration::from_secs(14 * 86_400);
  let old = key_for(&secret, "myapp https://myapp.example")?;
  let sessions = Sessions::<SessionData>::from_vars("myapp", "__Host-session", max_age, true, vars)?
      .also_open_with(old.clone()); // for one max_age after the change, then removed
  assert!(sessions.opens(&old));
  # Ok(()) }
  ```

  ```rust,no_run
  # fn main() -> anyhow::Result<()> {
  use owt_web::session::Sessions;
  let _sessions = Sessions::<owt_accounts::session::Data>::from_env(
      "myapp",
      "__Host-session",
      std::time::Duration::from_secs(14 * 86_400),
      true,
  )?;
  # Ok(()) }
  ```

  ```rust,no_run
  # fn main() -> anyhow::Result<()> {
  use owt_web::session::{Sessions, key_for, key_from_base64};
  # #[derive(Clone, Default, serde::Serialize, serde::Deserialize)] struct SessionData;
  // `secret`, not `required`: a `Sensitive<String>`, which prints as `[redacted]`.
  let secret = owt_runtime::env::secret("SESSION_SECRET")?;
  let purpose = format!("myapp/{}", owt_runtime::env::required("POD_NAMESPACE")?);
  let sessions = Sessions::<SessionData>::new(
      key_for(secret.expose(), &purpose)?,
      "__Host-session",
      std::time::Duration::from_secs(14 * 86_400),
      true,
  )
  // For one `max_age` after the move, then drop it (never after a leak).
  .also_open_with(key_from_base64(secret.expose())?);
  # Ok(()) }
  ```
- **Failed requests change no session:** a 5xx response (the `Limits` timeout's
  included, with `Limits` inside the session layer as above) carries no
  `Set-Cookie`, so a handler that signed someone in and then failed leaves them as
  they were. A sign-out (`flush`) stands whatever follows: a 5xx after one seals an
  empty session, dropping a sign-in made after it.
- **A slow route** (a staff action that runs a batch inline, a first request that
  builds something expensive) gets its own `Limits`, layered on the route itself
  (or with `.route_layer` on a router before `apply`). The bounds nearest the
  handler win, longer or shorter than the router's: the route's timeout moves the
  deadline the outer one waits on, still counted from when the request reached it,
  and its body limit replaces the router's. No second router is needed.

  ```rust
  use axum::{Router, routing::{get, post}};
  use owt_web::limits::Limits;
  use std::time::Duration;
  # async fn page() {}
  # async fn reindex() {}
  let slow = Limits { request_timeout: Duration::from_secs(120), ..Limits::default() };
  let routes: Router = Router::new()
      .route("/", get(page))
      .route("/staff/reindex", post(reindex).layer(slow)); // 120 s; `/` keeps 30 s
  let _pages = Limits::default().apply(routes);
  ```

  A timeout answers 503 and drops the handler's future where it stands: what it was
  awaiting is abandoned and its open transaction rolls back, but work it handed to
  `tokio::spawn` (or a job queue) runs on. The client then sees a failure for work
  that completes, and a retry does it again; such a route is idempotent, or answers
  before the long part and lets the page poll for the result.
- **A refusal is logged** at WARN with its reason, the method and the matched route
  template (`/login/link/{token}`), or, for a path no route matched, the path with its
  opaque segments shown as `{masked}`, so a token or an address in the URL stays out
  of the log. A segment stays readable only as a short word (under 16 bytes of
  lower-case letters, `-`, `_`, `.`) or with digits under 8 bytes (`/items/42`);
  a lower-case token under 16 bytes without a digit is not told from a word, so a
  secret belongs in a routed path parameter, where the template is what is logged.
- **Trusted origins** are `scheme://host[:port]`; anything else (`null`, a wildcard,
  a bare host, a path, or `https://` from `https://$HOST` with `HOST` blank) is
  refused at start rather than trusting every sandboxed frame or silently nothing.
  `CrossOrigin::try_trust` returns a `BadOrigin` naming the entry, so origins from the
  environment fail start-up with a config error; `trust` panics with the same
  message, for origins written in the code. Blank entries are skipped.

  ```rust
  # fn main() -> anyhow::Result<()> {
  use anyhow::Context;
  use owt_web::csrf::CrossOrigin;
  let cross_origin = CrossOrigin::new()
      .try_trust(owt_runtime::env::list("CSRF_TRUSTED_ORIGINS"))
      .context("CSRF_TRUSTED_ORIGINS")?;
  # Ok(()) }
  ```
- **Static URLs:** `Assets::new("static", "/static").watch(cfg!(debug_assertions))`,
  served by `assets.mount(router)` (or `assets.service()`, nested where the app
  likes): a request whose `?v=` is the file's current hash is `immutable`, any other
  is `no-cache`, a missing file included. Templates call a function that returns
  `assets.url("css/app.css")`, which carries the content hash. Call `assets.warm()`
  at startup, before binding the listener: it hashes every file up front, so no
  request reads a file for its hash (a miss in the static service is read off the
  async executor, but `url` in a handler's template blocks on one). The macro
  `owt_web::static_assets!("static", "/static")` defines both in one module:
  `assets()` (the `Assets`, rehashing on every call in a debug build) and
  `url(path)`.

  A `.css` file is served with the relative URLs inside it versioned too: each
  `url(...)` and `@import` that names a file in the directory (`url(../fonts/a.woff2)`,
  `url('b.woff2#id')`) gains `?v=<hash>` of that file, so fonts and images a
  stylesheet loads are `immutable` like the stylesheet. Absolute and root-relative
  URLs, `data:` URLs, fragments, URLs that already have a query, percent-encoded
  paths and files that are not there are left as written. The stylesheet's own hash
  folds in the hashes of the files it names, so changing a font changes the
  stylesheet's URL, and it is served with an `ETag` (its hash) and a `Content-Length`
  of the rewritten bytes. Nothing changes in the file on disk; the vendored font
  files need no hash in their names.

  ```rust,no_run
  mod assets {
      owt_web::static_assets!("static", "/static");
  }
  # fn main() {
  assets::assets().warm(); // before binding the listener
  let app = assets::assets().mount(axum::Router::new());
  # let _: axum::Router = app;
  let stylesheet = assets::url("css/app.css"); // /static/css/app.css?v=<hash>
  # let _ = stylesheet;
  # }
  ```
- **Metrics:** `owt_runtime::metrics::install(&[], describe)` once, the
  `metrics::http` layer with an `HttpTimer("myapp_http_request_seconds")` on the routed
  router, and the metrics listener on its own port (9464 in the OpenShift template),
  never through the Route: `metrics::spawn_listener(addr, sample).await?` binds `addr`
  (so a taken port fails the start), logs it, serves `/metrics` from a task and returns
  the bound address and the task's handle. It refuses `0.0.0.0`, `::` and `::ffff:0.0.0.0`, so an address
  from an unset variable cannot expose the endpoint on every interface: pass
  `127.0.0.1:9464` on a workstation, and in a pod, where the scraper reaches the pod's
  address, `metrics::spawn_listener_on_all_interfaces(9464, sample)`, which says what it
  does. `metrics::serve` stays for an app that owns its listener.
  The app's own `metrics` dependency is the version `owt-runtime` builds with (0.25): the
  macros record to the recorder `install` sets, and a second `metrics` version in the
  tree has a recorder of its own, which records nothing.
  `/metrics` also carries the standard `process_*` series (CPU, memory, file descriptors,
  threads, start time), read from `/proc/self` on Linux; there is nothing to add.

### Keeping sensitive values out of logs

`logging::init` redacts by field name: a `tracing` event or span field whose name
matches the denylist is logged as `[redacted]`, in the JSON and the text output and, with
feature `otel`, in the span, event and link attributes exported over OTLP. The value is
replaced before it is formatted, so the original never reaches the writer or the
exporter. This includes fields added later with `span.record(..)`.

A name is normalized before it is compared, so `passwordHash`, `Set-Cookie` and
`access.token` are judged as `password_hash`, `set_cookie` and `access_token`, and each
segment of a dotted name is judged on its own (`password.value`). Redacted by default:

* the names `password`, `passwd`, `pwd`, `secret`, `token`, `access_token`,
  `refresh_token`, `id_token`, `authorization`, `cookie`, `set_cookie`, `api_key`,
  `apikey`, `private_key`, `ssn`, `dob`, `date_of_birth`, `email`, `phone`, `address`,
  `name`, `first_name`, `last_name` and `content`;
* a name ending `_secret`, `_token` or `_password`, and one that is or ends in `_` and
  `api_key`, `private_key`, `secret_key`, `access_key`, `signing_key` or
  `encryption_key` (`cache_key` and `idempotency_key` are not);
* a name starting `ssn` or `authorization`, and a name with a `_`-separated word
  (trailing digits ignored) `password`, `passwd`, `pwd`, `secret`, `token`,
  `authorization`, `cookie`, `apikey`, `ssn`, `dob`, `email`, `phone`, `address` or
  `name`, so `user_email`, `phone_number` and `password1` are caught.

The defaults are credentials and personal identifiers any app has. A domain's vocabulary
is the app's to add: `Options::redact_words` takes `_`-separated words that redact a name
wherever they appear, like the default words, and applies whether or not the defaults
do. An app handling health records adds `logging::HEALTH_WORDS` (`diagnosis`, `note`,
`notes`, `transcript`, `mrn`), so `diagnosis_code` and `visit_notes` are caught.

The word rule catches operational names too (`bind_address`, `file_name`), so a name can be
allowed. The defaults never redact the attributes the tracing layers write, by exact
name (`code.filepath`, `code.lineno`, `code.module.name`, `otel.name`, `otel.kind`,
`otel.status_code`, `thread.id`, `thread.name`, ...), nor `target`, `level`, `message`,
`server.address`, `host.name`, `db.name`, `service.name`, `token_count` and
`max_tokens`; any other name under `code.` or `otel.` is judged like the rest, so
`otel.secret` is redacted. `Options::redact_allow` lists names that are never
redacted and wins over every other rule; a dotted name is judged segment by segment,
skipping allowed segments. `Options::redact_fields` adds names to redact,
and wins over the defaults' allowlist. `redact_defaults: false` drops the defaults (and
every rule above) so that exactly `redact_fields` applies.

`logging::Sensitive<T>` wraps a value whose `Debug` and `Display` print `[redacted]`,
also inside a derived `Debug`. It has no `Deref`: `expose()` and `into_inner()` are the
only reads, so each is visible in review. `Deserialize` is transparent, so a form or
configuration struct can hold one. There is no `Serialize`: storing `"[redacted]"` in a
cache or a queue would corrupt the value silently, so persisting one is a compile
error and the code that stores it calls `expose()`.

```rust,no_run
use owt_runtime::logging::{self, Sensitive};

# #[derive(serde::Deserialize)]
struct Login {
    email: String,
    password: Sensitive<String>,
}

# fn run(login: Login) {
let _logging = logging::init(&logging::Options {
    service: "myapp",
    // Redacted in addition to the defaults.
    redact_fields: vec!["nickname".into()],
    // A health-records app's vocabulary.
    redact_words: logging::HEALTH_WORDS.iter().map(|w| (*w).to_owned()).collect(),
    ..logging::Options::default()
});
// `email` is denied by name; `credential` is not, so `Sensitive` keeps the password out.
tracing::info!(email = %login.email, credential = ?login.password, "login attempt");
let password: &str = login.password.expose();
# let _ = password;
# }
```

Redaction is a safety net, not a policy. An app must still not log PHI or credentials
on purpose, and the list is a floor: a field named for something it does not know is
logged. Only names are judged:

* A value inside a message, as in `info!("saw {}", name)`, is not a field and is
  logged as it is. A bridged `log` record is only a message, so it is logged as it is
  too.
* With feature `otel`, span names, event names (a tracing event's message) and status
  descriptions are exported as written, like a message, so they must never carry data.
* A `Debug` or `Display` value is not inspected. `info!(req = ?login)` prints every
  member of `login`, because the field is named `req`; wrap the members in `Sensitive`.
  An error's message prints whatever it contains (a unique violation names the
  duplicate value), so log an error through `logging::scrub` (below).

**Logging an error.** A Postgres error's `Debug` prints its DETAIL (`Key
(email)=(…)`, `Failing row contains (…)`, every column of the row), and its message can
quote a value (`invalid input syntax for type uuid: "…"`). `logging::scrub(&e)` wraps
an error for a field: it prints the error and its causes like `anyhow`'s `{:#}`, except
that a database error prints its kind, SQLSTATE code, constraint, schema, table and
column and never its text, a decode, encode or protocol error prints its class only, a
cause that repeats a database message further down the chain has it replaced, and text
holding a `sqlx::Error` formatted into a string (`anyhow!("…: {e}")`) prints up to
sqlx's `error returned from database: ` and no further. Any
other error prints as its `Display` does, so it suits an error of unknown origin.
`owt_web::Error`'s `Db` and `Internal` arms, the readiness route, and owt-stack's own
jobs, queue, migrations and account code log through it.

```rust,no_run
use owt_runtime::logging::scrub;

# async fn demo(pool: sqlx::PgPool) -> anyhow::Result<()> {
if let Err(e) = sqlx::query("INSERT INTO members (email) VALUES ($1)")
    .bind("ann@example.org")
    .execute(&pool)
    .await
{
    // database error: kind=UniqueViolation code=23505 constraint=members_email_key ...
    tracing::warn!(error = %scrub(&e), "could not add a member");
}
let job: anyhow::Result<()> = Err(anyhow::anyhow!("boom").context("the nightly job"));
if let Err(e) = job {
    tracing::error!(error = %scrub(e.as_ref()), "job failed");
}
# Ok(()) }
```

Other text built before it is logged (`anyhow!("saving {row:?}")`, a value put in a
message with `format!`) is out of its reach.

### Request context in logs

`owt_web::trace::request_span` opens one INFO span per request, `request`, with
`method`, `route` and `request_id`, so every line logged inside the request (a
`database error`, a refusal, the app's own) says which request it belongs to. `route`
is the matched route template (`/login/link/{token}`), never the concrete path or the
query, so a token or an id in the URL never reaches the log; an unmatched request logs
`route=unmatched`. `request_id` is 16 hex digits generated per request (a client's
`x-request-id` is replaced, not trusted), answered as the `x-request-id` header and put
in the request's extensions as `owt_web::trace::RequestId`, so a 500 page can show it to
quote. When the response is ready it logs one INFO event, `request done` (target
`owt_web::trace`, so the filter keeps `owt_web=info`), inside the span
with `status` and `latency_ms`, so a plain log shows how each request ended (a 403, a 404
or a timeout that logs nothing else included) next to its method, route and id. The
fields are on the event, not the span, so an OTLP export carries them once, as an event
of the span.

`request done` is DEBUG instead of INFO for a quiet response that succeeded (status
below 400): the probes (routes `/healthz` and `/readyz`, `owt_web::trace::QUIET_ROUTES`),
static files served by `Assets`, and any response marked `owt_web::trace::Quiet`, which
the middleware `owt_web::trace::quiet` adds to the routes it wraps. A quiet route that
fails (a missing file's 404, `/readyz`'s 503) stays INFO.

```rust,no_run
use axum::{Router, middleware::map_response, routing::get};

let app: Router = Router::new()
    .route("/metrics", get(|| async { "" }).layer(map_response(owt_web::trace::quiet)))
    .layer(axum::middleware::from_fn(owt_web::trace::request_span));
```

`Stack::apply` mounts it outermost. An app composing by hand adds it last with
`Router::layer` (after routing, where the matched route is known), and drops
`tower_http::trace::TraceLayer::new_for_http()`: its span is DEBUG and records the
whole URI, so `tower_http=debug` in a deployment writes every token and query string to
the log. Never enable it outside development.

### Readiness

`owt_web::readyz(pool)` is a `GET` route answering `200 ok` while the database answers
and `503 not ready` when it does not. The probe takes one connection from the app's own
pool, waiting at most `READY_ACQUIRE` (250 ms), and runs `SELECT 1` on it for at most
`READY_TIMEOUT` (1 s). It tells two failures apart:

* **Busy:** every connection is in use and none came free within `READY_ACQUIRE`. The
  replica is loaded, not cut off, and the answer is `200` (one `warn`, `busy`). A probe
  that queued behind the load would read a spike as a dead database on every replica at
  once, empty the Service of endpoints, and send the same load back to the replicas that
  return.
* **Down:** the pool cannot open a connection (the database refuses it, or the pool is
  closed), or the query does not answer in time. The answer is `503`.

The probe does not use a reserved connection, so a pool with no free connection for
250 ms on every probe stays ready while it serves nothing; watch the pool's own metrics
for that. One probe at a time queries: the others wait for its answer, which is reused
for `READY_CACHE` (2 s), so a burst of requests to the public route costs one connection,
not one each. A failure is quiet: one `warn` when the replica turns not ready or busy
and one `info` when it recovers, not a line per probe. The template's `readinessProbe` (and the chart's `probes.readinessPath`) point at
`/readyz`; liveness and startup stay on the static `owt_web::healthz`, because a
liveness probe that asks the database restarts every replica while the database is
down. An app adopts it with one route:

```rust,no_run
use axum::{Router, routing::get};

# fn demo(pool: sqlx::PgPool) -> Router {
Router::new()
    .route("/healthz", get(owt_web::healthz))
    .route("/readyz", owt_web::readyz(pool))
# }
```

An app whose copy of `app.yaml` or whose chart values predate this keeps `/healthz` for
readiness until it serves `/readyz`; one on the chart that serves no `/readyz` sets
`probes.readinessPath: /healthz`.

With JSON output (production), `logging::init` also replaces the panic hook: a panic is
logged as one `error` event with its `panic.location` and `thread.name`, and its payload
is left out, because an `expect` message or an unwrapped error's `Debug` can carry data
and the default hook writes it to stderr, the log stream. Text output keeps the default
hook, payload and all, for development.

### Handlers, errors and pages

Handlers return `owt_web::Result`. `NotFound` and internal errors carry a marker that
the `error::error_pages` middleware swaps for the app's own pages; database errors are
logged through `logging::scrub` (code and constraint, never the row) and never shown. `Error::unavailable(..)` is the 503 for a request the app
could not answer *for now* (a dependency down), distinct from a 500 fault in its code;
it is marked for the app's page too and carries `Retry-After`, and is logged as
`warn` with the message in the field `why` (not `reason`, a word an app may redact).
An app may keep its own error enum in its domain's words and convert it with
`impl From<AppError> for owt_web::Error`.

`owt_accounts::session::Data` (and `social::Data`, which holds it) carries flash
messages already, as `flashes`; an app whose session holds more implements
`HasFlashes` on its own type, as below.

A page's context carries the request (`RequestInfo`) and the flash messages, and
derefs to the request, so templates write `layout.path` and `layout.url_with(..)` (a
link to this page with one query parameter changed, the rest kept).

```rust
use askama::Template;
use axum::response::Html;
use owt_web::{flash::{Flash, HasFlashes, Level}, request::RequestInfo, session::Session};
# #[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
# pub struct SessionData { messages: Vec<Flash> }

impl HasFlashes for SessionData {
    fn flashes(&self) -> &[Flash] { &self.messages }
    fn flashes_mut(&mut self) -> &mut Vec<Flash> { &mut self.messages }
}

pub struct Layout {
    pub request: RequestInfo,
    pub messages: Vec<Flash>,
}

impl std::ops::Deref for Layout {
    type Target = RequestInfo;
    fn deref(&self) -> &RequestInfo { &self.request }
}

#[derive(Template)]
#[template(ext = "html", source = r#"
{%- for m in layout.messages %}<p class="{{ m.level().as_str() }}">{{ m.text() }}</p>{% endfor -%}
<a href="{{ layout.url_with("page", Some("2")) }}">Next</a>"#)]
struct Games { layout: Layout }

async fn games(request: RequestInfo, session: Session<SessionData>) -> owt_web::Result<Html<String>> {
    owt_web::render(&Games { layout: Layout { request, messages: session.take_flashes() } })
}

async fn save(session: Session<SessionData>) -> axum::response::Redirect {
    session.flash(Level::Success, "Saved.");
    axum::response::Redirect::to("/games/")
}
```

With `owt-accounts`, `owt_accounts::PageCtx` is that context, extracted: the viewer
(`viewer`, `None` when anonymous; the app's `load_with` read as `extra`), the
`request`, the CSP `nonce`, and `flashes()`. The flashes are taken from the session
once, by the first call to `flashes()` (when the page is drawn), so a handler that
draws the page shows each exactly once and one whose later extractor rejects (a
`Form`, say) leaves them for the next page; a request htmx sent for a fragment takes
none (they wait for the next full page; a boosted navigation and a history restore are
full pages). Extract it once per request: a second `PageCtx` finds the session empty
once the first has taken the messages; clones share them.
`PageCtx<T>` names the app's session data when it is not `session::Data`; it must be
`HasFlashes` and the type the session layer holds (another type, or no layer, reads an
empty session and logs at `debug`). Install the session layer outside `Accounts::load`;
without either the context reads as anonymous with no messages, and the CSP layer is what
gives the nonce meaning. `.at("/games/")` is the context for another address (an
error page's "you are here"); `.bare()` is the context for a fragment drawn within or
beside the page, without the flashes, so they are shown once. An app with fields of
its own wraps it and extracts a `PageCtx` first:

```rust
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use owt_accounts::PageCtx;

pub struct Layout {
    page: PageCtx,
    pub theme: &'static str,
}

impl std::ops::Deref for Layout {
    type Target = PageCtx;
    fn deref(&self) -> &PageCtx { &self.page }
}

impl<S: Send + Sync> FromRequestParts<S> for Layout {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self { page: PageCtx::from_request_parts(parts, state).await?, theme: "light" })
    }
}

async fn games(layout: Layout) -> String {
    // `layout.viewer`, `layout.flashes()`, `layout.nonce`, and the request's `path` and
    // `url_with(..)` through the `Deref`s.
    let _fragment = layout.bare();
    format!("{} {}", layout.path, layout.theme)
}
```

### Text in pages

`owt_web::text` holds the small renderings pages repeat. A moment is a `SystemTime`
(a `time::OffsetDateTime` or `chrono::DateTime<Utc>` converts with `.into()`); every
rendering rounds down, so two pages show one moment alike. `utc_minute` and `iso_date`
are UTC; `minute`, `date` and `time_tag` take the `owt_time::Zone` whose day the page
means and label it ("Time and dates").

| function | gives |
|---|---|
| `utc_minute(t)`, `iso_date(t)` | `2026-10-20 14:05 UTC`, `2026-10-20` |
| `minute(t, &zone)`, `date(t, &zone)` | `2026-10-20 9:05 AM CDT`, and the moment's date in `zone` (near midnight not UTC's) |
| `time_tag(t, &zone, Show::Minute)` (or `Show::Date`) | `<time datetime="2026-10-20T14:05:00.000000Z" data-owt-local="minute">2026-10-20 9:05 AM CDT</time>`, markup Askama renders as it is (no `\|safe`) |
| `ago(t, &words)`, `until(t, &words)` | `5 minutes ago`, `in 2 days`: the largest whole unit (a month is 30 days, a year 365); under a minute, or the wrong way round, is `words.now` |
| `ago_at(t, now, &words)`, `until_at(..)` | the same from a `now` the caller holds (tests, a page rendered once) |
| `plural(n, "game", "games")` | the first word for 1, else the second |
| `like_escape(term)` | `term` with `%`, `_` and `\` literal in a `LIKE`/`ILIKE` pattern |
| `slugify`, `truncate_words`, `linebreaks` | slugs, word truncation, escaped paragraphs |
| `escape(text)` | `text` safe in HTML, XHTML, SVG or XML text and quoted attributes, for markup written by hand (an SVG drawing, a feed, an export): `& < > " '` become entities and the characters XML 1.0 forbids are dropped. A template escapes by itself |

`Words::ENGLISH` is the default `Words`; an app in another language builds its own
(`now`, the `ago` and `until` patterns with `{}` for the span, and a `Unit` for each of
minute, hour, day, month and year). The functions are plain paths in Askama.

```rust
use std::time::SystemTime;
use askama::Template;
use owt_web::text::{like_escape, Words};

#[derive(Template)]
#[template(ext = "html", source = r#"
<time>{{ owt_web::text::utc_minute(self.at) }}</time>
{{ owt_web::text::ago(self.at, words) }}
{{ self.n }} {{ owt_web::text::plural(self.n, "game", "games") }}"#)]
struct Row<'a> { at: SystemTime, n: u64, words: &'a Words<'a> }

# fn pattern(q: &str) -> String {
// Search with the term's own `%` and `_` taken literally:
//   WHERE name ILIKE '%' || $1 || '%'
like_escape(q.trim())
# }
```

Pass the escaped term as a bound parameter, never spliced into the SQL.

**Times in the viewer's zone.** A consumer app, where the person's own clock is the
right one, renders its moments with `time_tag` in a sensible default zone (the
account's, or UTC) and serves the npm package's `js/owt-time.js` (copy it from
`node_modules/@onewaytek/owt-stack/js/` into `static/js/` beside the vendored scripts,
and load it with `defer`). The script rewrites each element's text into the browser's
zone in the same shape (`2026-10-20 9:05 AM CDT`, or the date alone), keeps the
server's rendering as the `title`, and runs again on every htmx swap; without it the
server's labelled rendering stays. A zone the browser has no abbreviation for reads as
an offset (`GMT+14`). A page whose times follow an owner's zone (a practice, a
location, a deadline) renders them with `minute`/`date` in that zone and does not use
the script.

```rust
use std::time::SystemTime;
use askama::Template;
use owt_time::Zone;

#[derive(Template)]
#[template(ext = "html", source = r#"
<li>{{ owt_web::text::time_tag(self.at, self.zone, owt_web::text::Show::Minute) }}</li>"#)]
struct Item<'a> { at: SystemTime, zone: &'a Zone }

let item = Item { at: SystemTime::UNIX_EPOCH, zone: &Zone::utc() };
assert!(item.render().unwrap().contains(r#"<time datetime="1970-01-01T00:00:00.000000Z""#));
```

**Links people supply** (a profile's website, an event's page) go through
`owt_web::redirect::web_url` before they become an `href`: it returns the parsed URL
only when it is absolute `http` or `https`, with a host and no user or password, so a
`javascript:`, `data:` or relative link never reaches a page. Check at the form, and
again where the page renders the link, so rows saved before the check are covered;
render the parsed form, which the template escapes as any text.

```rust
use askama::Template;
use owt_web::redirect::web_url;

#[derive(Template)]
#[template(ext = "html", source = r#"{% if let Some(url) = website %}<a href="{{ url }}" rel="nofollow ugc noopener">website</a>{% endif %}"#)]
struct Profile { website: Option<String> }

// At the form: refuse what is not a web page.
assert!(web_url("javascript:alert(1)").is_none());
assert!(web_url("data:text/html,<script>alert(1)</script>").is_none());
// At the page: a stored value that would not pass today shows no link.
let page = |stored: &str| Profile { website: web_url(stored).map(String::from) }.render().unwrap();
assert_eq!(page("javascript:alert(1)"), "");
assert_eq!(
    page(" https://Example.com/me "),
    r#"<a href="https://example.com/me" rel="nofollow ugc noopener">website</a>"#
);
```

### htmx fragments

A fragment lives at a URL of its own, never the page's URL negotiated on
`HX-Request`: a CDN that ignores `Vary` (Cloudflare) would serve one variant for the
other. Render both from one loader, and have the page `{% include %}` the fragment's
partial. The fragment handler re-paths its request to the page once
(`request.for_page("/map")`) and renders from that: the links the loader builds
(pagination, `url_with`), navigation's "you are here" and the URL pushed to history
then all name the page, never the bare fragment, and `Fragment::page` takes that
re-pathed request so there is no second copy of the page's URL to keep in step.

```rust
use askama::Template;
use axum::{http::HeaderValue, response::{IntoResponse, Response}};
use owt_web::{fragment::{Fragment, reselect}, request::RequestInfo};

#[derive(Template)]
#[template(ext = "html", source = r#"<section id="viewport">{{ x }},{{ y }}</section>"#)]
struct Viewport { x: i64, y: i64 }

/// The one loader: `request` is the page's, whichever URL asked.
fn viewport(request: &RequestInfo) -> Viewport {
    let at = |k| request.query_value(k).and_then(|v| v.parse().ok()).unwrap_or(0);
    Viewport { x: at("x"), y: at("y") }
}

/// `GET /map?x=..&y=..`: the whole page.
async fn page(request: RequestInfo) -> owt_web::Result<Response> {
    let body = owt_web::render(&viewport(&request))?;
    // A stale client that htmx-requests this URL swaps only #viewport out of it.
    Ok(([reselect("#viewport")], body).into_response())
}

/// `GET /map/view?x=..&y=..`: the fragment, recorded in history as `/map?x=..&y=..`.
async fn view(request: RequestInfo) -> owt_web::Result<Fragment> {
    let request = request.for_page("/map");
    Fragment::render(&viewport(&request), HeaderValue::from_static("no-store"))?.page(&request)
}
```

`Fragment::page` pushes a history entry, for a step a person would want Back to undo.
A fragment fetched while someone types or adjusts a filter uses `Fragment::replace`
with the same re-pathed request, so the address bar follows the typing while Back
leaves the page rather than retracing every request. htmx reads these headers before
the element's `hx-push-url` and `hx-replace-url`, so the choice is the handler's.

The fragment's cache policy is a required argument; use `no-store` for anything that
differs per person. A response that sets the session cookie is `no-store` whatever it
asked for, so a public fragment never hands one person's session to a cache. Test that page and fragment agree with `owt_test::fragment`
(below).

### Preference cookies

A language, a theme or a reading mode is a choice from a closed set, kept in an
unsealed cookie for months. `owt_web::preference::Preference` fixes what goes wrong
with a hand-written `Set-Cookie`: it is always `Secure`, `SameSite=Lax`, `Path=/`, with
no `Domain` and a `Max-Age` capped at 400 days (a browser's limit). It reads only a
value in the allowed set (markup or a smuggled second cookie reads as unset), sets
only such a value, and refuses an empty or non-cookie-value allowed set, and a name that is not a
cookie token or that is the session's (with or without `__Host-`), so a preference never shares the session's name.
Name it `__Host-<name>`.

```rust
use std::time::Duration;
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Redirect};
use owt_web::preference::Preference;

# fn demo(headers: &HeaderMap) -> Result<(), owt_web::preference::BadName> {
// Once, at start, with the session's cookie name (`Sessions::cookie_name`).
let theme = Preference::new(
    "__Host-theme", &["light", "dark"], Duration::from_secs(365 * 86_400), "__Host-session",
)?;

// Per request: `None` when unset or not an allowed value.
let current = theme.read(headers).unwrap_or("light");
# let _ = current;

// Saving the choice: `set` is `None` for a value outside the set.
let mut response = Redirect::to("/settings/").into_response();
if let Some(cookie) = theme.set("dark") {
    response.headers_mut().append(header::SET_COOKIE, cookie);
}
// `theme.clear()` is the `Set-Cookie` that removes it.
# Ok(())
# }
```

### Caching

Every response falls in one cache class, chosen with `CachePolicy` rather than written
as a string. A public policy never goes on per-person content or on a response that
sets a cookie: the edge would serve it to everyone.

```rust,no_run
use std::time::{Duration, SystemTime};
use axum::response::{Html, IntoResponse, Response};
use owt_runtime::cache::{Cache, Expiry, Options};
use owt_web::cache::CachePolicy;

# fn render(_: &[u8]) -> String { String::new() }
# fn compute() -> Vec<u8> { Vec::new() }
/// A world map that changes only when the simulation ticks.
async fn map(cache: Cache, next_tick: SystemTime) -> Response {
    let key = "map:v3:world-7";
    let bytes = match cache.get(key).await {
        Some(hit) => hit,
        None => {
            let fresh = compute();
            // Never awaited: the response isn't held up by the cache write.
            cache.set_detached(vec![(key.into(), fresh.clone())], Expiry::At(next_tick));
            fresh
        }
    };
    let until = next_tick.duration_since(SystemTime::now()).unwrap_or_default();
    // The edge keeps it to the tick; browsers a minute at most.
    (CachePolicy::public_until(until, Duration::from_secs(60)), Html(render(&bytes))).into_response()
}

# async fn demo() -> anyhow::Result<()> {
// At startup: connects in the background; unset REDIS_URL means no cache at all.
// Keys live under `myapp:c:`, apart from the leases and once-markers under `myapp:`.
let cache = match owt_runtime::env::var("REDIS_URL") {
    Some(url) => Cache::connect(&url, "myapp", Options::default())?,
    None => Cache::disabled(),
};
# let _ = cache; Ok(()) }
```

**A route of public pages.** HTML that sets no `Cache-Control` stays `private` /
`no-store` (`headers::private_by_default`, and `Stack` installs it): a shared cache must
never keep a signed-in page. A route whose pages are the same for everyone (an about
page, a public article, a map that changes on a tick) opts in with the route layer
`headers::public(max_age)`, rather than each handler writing the header. It sets
`public, max-age=N` on a `200` that sets no cookie and has no `Cache-Control` of its own;
`headers::public_with(policy)` takes a whole `CachePolicy` (an edge lifetime, say). The
session layer runs outside it, so a response that carries a cookie or a signed-in
person's idle time is still marked private.

```rust
use std::time::Duration;
use axum::{Router, response::Html, routing::get};
use owt_web::{cache::CachePolicy, headers};

let public = Router::<()>::new()
    .route("/about", get(|| async { Html("<h1>About</h1>") }))
    .route_layer(headers::public(Duration::from_mins(5)));
let articles = Router::<()>::new()
    .route("/articles/{slug}", get(|| async { Html("<article>…</article>") }))
    .route_layer(headers::public_with(
        CachePolicy::public(Duration::from_secs(60)).edge(Duration::from_hours(1)),
    ));
let _app: Router = public.merge(articles);
```

- **Policies:** `immutable()` for fingerprinted bytes, `public(d)` with `.edge(s_maxage)`
  and `.stale_while_revalidate(w)`, `public_until(remaining, browser_cap)`, and
  `no_store()`. A policy is a response part, and `Fragment::new` takes one through
  `.into()`.
- **Keys never need deleting:** a key carries what produced the value (a fingerprint,
  a format version: `Expiry::Lru`) or expires when the value stops being true
  (`Expiry::At`); `Expiry::For` is for values that may merely be a little stale. A
  Redis that is absent, slow (over 100 ms) or failing is a miss.
- **One prefix per deployment:** `Cache::connect`, `Leases::new` and `Bus::redis` take
  the same one and refuse any but ASCII letters, digits, `_`, `.` and `-`. A `:` in
  it could make one prefix's cache key another's lease.

### Authentication

```rust,no_run
# async fn demo(
#     headers: axum::http::HeaderMap, peer: std::net::IpAddr, account: &str, given: &str,
#     stored_hash: Option<&str>, next: Option<&str>,
#     pending: owt_auth::oauth::Pending, state: &str, code: &str,
# ) -> anyhow::Result<()> {
use owt_auth::{jwt, oauth, password, throttle::Throttle};
use owt_web::{client_ip::Source, redirect};

// Passwords. Throttle first: a sign-in over budget checks no password. The address
// is the client's as the proxies in front of the app report it (one: the router).
let throttle = Throttle::default(); // in the app's state, behind an Arc
let ip = Source::ForwardedFor { proxies: 1 }.client_ip(&headers, peer);
if !throttle.sign_in(ip, account) {
    return Ok(()); // answer 429
}
// Argon2id on the blocking pool, a bounded number at once. An unknown account
// (`None`) costs a real check too, so timing does not tell which accounts exist.
// A check that finds no permit within `password::DEFAULT_PERMIT_TIMEOUT` (5 s) fails
// with `password::Busy`: answer 503 (`owt_web::Error::unavailable`), not a mismatch.
// A stored hash asking for more than `password::MAX_M_COST` (64 MiB),
// `MAX_T_COST` (8 passes) or `MAX_P_COST` (8 lanes) is never computed: it matches
// nothing and costs only the decoy's check, so a hostile row cannot run a check away.
let checked = match password::check_or_decoy(given, stored_hash).await {
    Ok(checked) => checked,
    Err(busy) => return Err(owt_web::Error::unavailable(busy.to_string()).into()),
};
if checked.matched() {
    // A hash made with weaker parameters than today's, or of the password as typed
    // before passwords were normalized (`Check::MatchRaw`): store a fresh one.
    if checked == password::Check::MatchRaw || stored_hash.is_some_and(password::needs_rehash) {
        let _new_hash = password::hash(given).await?;
    }
    // Then `session.cycle_id()` before storing who signed in: a session id fixed
    // on this browser by someone else must not become a signed-in one.
    let _to = redirect::local_or(next, "/"); // `?next=` never leaves this site
}

// The protocol underneath `owt_accounts::social`, which is what an app mounts (see
// "Sign-in with a provider"): `begin` makes the redirect and the pending login;
// `complete` checks the state and the provider, then trades the code.
let google = oauth::Client {
    provider: oauth::google(),
    client_id: "id".into(),
    client_secret: "secret".into(),
    redirect_uri: "https://app.example/auth/google/callback".into(),
};
let (_url, _pending) = google.begin()?;
let http = oauth::http_client()?; // timeouts, no redirects followed
let who = google.complete(&http, &pending, state, code).await?;
// The person is (`google.provider.key()`, `who.uid`). `who.email` is contact data:
// never look an account up by it (see "Accounts" below).
println!("{} <{:?}>", who.uid, who.email);
// Any OIDC issuer: its subjects are keyed by the issuer, not the `sso` id. The
// issuer and endpoints must be https (http only on localhost); `complete` refuses an
// ID token whose `iss`, `aud`, `azp` or `sub` is not this issuer, this client and
// the user-info subject, or whose `exp` has passed.
let _sso = oauth::oidc("sso", "SSO", "https://sso.example/realms/x",
    "https://sso.example/realms/x/protocol/openid-connect/auth",
    "https://sso.example/realms/x/protocol/openid-connect/token",
    "https://sso.example/realms/x/protocol/openid-connect/userinfo")?;
// Or from its discovery document, which must be the issuer's own; `end_session`
// is its RP-Initiated Logout endpoint, if it has one.
let found = oauth::discover(&http, "sso", "SSO", "https://sso.example/realms/x").await?;
// A provider asks for its preset's scopes; set others with a literal or a `String`
// from configuration (`offline_access` for a refresh token, at some issuers).
let mut provider = found.provider;
provider.scope = "openid profile email offline_access".into();
let sso = oauth::Client {
    provider,
    client_id: "myapp".into(),
    client_secret: "secret".into(),
    redirect_uri: "https://app.example/auth/callback".into(),
};

// The ID token's `exp` is held to the system clock; `with_clock` reads another (the
// app's injected clock, a ManualClock in tests) for `complete`, `complete_with_tokens`
// and `refresh`.
let clock = owt_time::SystemClock;
let _who = sso.with_clock(&clock).complete(&http, &pending, state, code).await?;

// An app that calls the provider's APIs as the person keeps what the token endpoint
// granted, after every check `complete` makes. Store the tokens sealed, never in
// the clear; turn the relative lifetimes into instants at once.
let (who, tokens) = sso.complete_with_tokens(&http, &pending, state, code).await?;
let _expires = std::time::SystemTime::now() + tokens.access_lifetime();
if let Some(refresh) = &tokens.refresh {
    match sso.refresh(&http, refresh, &who.uid).await {
        // No refresh token in the answer: the one held stays good.
        Ok(fresh) => { let _ = fresh.refresh.as_ref().unwrap_or(refresh); }
        // The grant is gone (`invalid_grant`: expired, revoked): forget it and sign
        // in again.
        Err(e) if e.is_rejected() => {}
        // The provider is unavailable, or the app's client is misconfigured
        // (`invalid_client`, a moved endpoint): keep the grant, try again later.
        Err(e) => return Err(e.into()),
    }
}
// A token for the app itself, with no person behind it.
let _own = sso.client_credentials(&http, Some("api")).await?;

// Machine clients with an IdP's token: the keys are refetched once they are an hour
// old (`jwt::KEYS_MAX_AGE`), so a key the IdP withdrew stops verifying within the
// hour; keys published for encryption verify nothing. Signature, algorithm, issuer, audience,
// expiry and not-before.
let verifier = jwt::Verifier::discover(http, "https://sso.example/realms/x", "myapp").await?;
let claims: jwt::Claims = verifier.verify("eyJ...").await?;
# let _ = claims; Ok(()) }
```

**A saturated hasher answers 503.** Argon2 checks run a bounded number at once
(`password::set_concurrency`; the CPU count, at most 8). A check waits for a permit
at most `password::DEFAULT_PERMIT_TIMEOUT`, five seconds, then fails with
`password::Busy` instead of queueing for as long as the burst lasts; change the wait
at startup with `password::set_permit_timeout`. `verify`, `check`, `verify_or_decoy`,
`check_or_decoy` and `recovery::find_match` return `Result<_, Busy>`, and `hash`'s
`anyhow::Error` downcasts to `Busy`. `owt_accounts` turns it into
`SignInRefused::Unavailable`, `MfaError::Unavailable` or `Error::Busy`, each a 503
with `Retry-After` through `owt_web::Error::Unavailable`; it is never counted as a
wrong password.

**The client's address** is configuration, never a guess. `Source::from_env()` reads
`CLIENT_IP` (`forwarded-for:N`, `header:NAME` or `peer`), else `TRUSTED_PROXIES` (a
count: `0` is the peer), else the peer; behind the OpenShift router alone it is
`CLIENT_IP=forwarded-for:1`. `forwarded-for:N` counts N entries from the right of
`X-Forwarded-For`, the ones the app's own proxies appended: everything to the left
is the client's to write, so a proxy at the edge appends (or replaces the header),
and the leftmost entry is never believed. `header:NAME` is for one proxy that sets
the header itself and that nothing can bypass. Add the source to every request as
an `Extension`, serve with `into_make_service_with_connect_info::<SocketAddr>()`, and
a handler takes `ClientIp`; without the peer and a header to read, it answers 500
rather than key every client alike. A router tested in-process takes its peer from
axum's `MockConnectInfo<SocketAddr>` layer, as axum's own `ConnectInfo` does, and
`owt_test::Client` supplies one by default. `Policies::client_ip` takes its own copy: pass
it the same source (`.client_ip(source.clone())`), so the two never disagree.
To confirm a setting against the real proxies, raise the filter to
`RUST_LOG=info,owt_web::client_ip=debug`: each extraction logs the source, the header
values it weighed (quoted, being the client's to forge), the peer and the address
chosen.

```rust,no_run
# async fn demo() -> anyhow::Result<()> {
use std::net::SocketAddr;
use axum::{Extension, Router, routing::post};
use owt_web::client_ip::{ClientIp, Source};

async fn sign_in(ClientIp(ip): ClientIp) -> String { ip.to_string() } // throttle on `ip`

let source = Source::from_env()?; // a typo in CLIENT_IP stops the app here
let app = Router::new().route("/login", post(sign_in)).layer(Extension(source));
let listener = tokio::net::TcpListener::bind("0.0.0.0:8000").await?;
axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
# Ok(()) }
```

**`jwt` is a feature** of `owt-auth`, on by default. It brings `jsonwebtoken` and,
through its RustCrypto backend, `rsa` 0.10, which carries no advisory: an app that
verifies bearer tokens needs no audit ignore on its account. `oauth` does not need the
feature: it reads the ID token the token endpoint answered over TLS and
checks its claims (OIDC Core 3.1.3.7), not its signature. An app that names `owt-auth`
only for passwords, throttles or `oauth` still turns the feature off, to build less:

<!-- x-release-please-start-version -->
```toml
owt-auth = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6", default-features = false }
```
<!-- x-release-please-end -->

### Anonymous forms

A form anyone can post (a contact form, a public intake) is a free write into the
app's database or an operator's inbox. `owt_auth::bots::Guard` decides each post:

- no Turnstile, `Guard::require_sign_in_without_turnstile()` set and the poster
  anonymous: `Verdict::SignInRequired`, redirect to sign in (nothing is charged);
- over its address's budget: `Verdict::TooMany`, answer 429;
- the honeypot filled: `Verdict::Pretend`, answer **exactly as for a person** (same
  redirect, same thanks) and store or send nothing, so a bot learns nothing to adapt to;
- Turnstile on and the token missing, refused or unverifiable (Cloudflare down fails
  closed): `Verdict::Failed`, show the form again; this is a person's expired token as
  often as a bot, so it is not pretended away;
- otherwise `Verdict::Accept`.

The budget is checked first and the honeypot before Turnstile, so a flood costs a
lookup and a bot costs no Cloudflare request. Give the guard a `Throttle` of its own with
form-sized budgets (`attempts_per_address` a few a minute), so forms and sign-ins do not
spend each other's. Turnstile is configured by `TURNSTILE_SITE_KEY` and
`TURNSTILE_SECRET_KEY`: neither set is off (a honeypot and a budget), one without the
other fails at start, as does an HTTP client that cannot be built. Verification calls
`challenges.cloudflare.com` over TLS, so the runtime image needs CA certificates (the
templates' images have them). `Turnstile::expect_hostname("app.example")` also refuses
a token Cloudflare issued for another site.

`Turnstile::verify` (which `Guard` calls) answers `Result<Outcome, VerifyError>`:
`Outcome::Passed`, `Outcome::Refused { codes }` with siteverify's `error-codes` (empty
for a blank or oversized token), or `Outcome::WrongHostname { got }`.
`Outcome::is_misconfigured()` is true for `missing-input-secret` and
`invalid-input-secret`: the deployment's secret is wrong and every post is refused, so
log those at `warn` or `error` and the rest at `debug`. `Guard` does exactly that
(`error` for a wrong secret, `warn` for a wrong hostname, `debug` for the rest) and
still answers `Verdict::Failed`.

A form that allows "5 an hour" sets `Budgets { attempts_per_address: 5, attempt_window:
Duration::from_secs(3600), .. }` (the window defaults to a minute; the budget refills
evenly across it). A signed-in poster goes through `guard.check_signed_in(ip, honeypot)`:
the budget and the honeypot apply, Turnstile does not, and the answer is `Accept`,
`Pretend` or `TooMany`. With Turnstile off, a guard is open to anyone unless it is built
with `.require_sign_in_without_turnstile()`, so the form can say "only signed-in people
can send" when the keys are missing.

Pick the honeypot's field name so browsers will not autofill it: not `website`,
`email`, `phone` or `name`, which password managers fill for people, and a person
who trips the honeypot is silently dropped. `Honeypot::new("company_url")`, say.

`Verdict::Failed` is a person's problem to fix: render the form again with their input
kept and a message such as "The check did not complete; please try again", and a fresh
widget (a token is single use). Do not say the post was received.

```rust,no_run
use std::sync::Arc;
use owt_auth::bots::{Guard, Honeypot, Turnstile, Verdict};
use owt_auth::throttle::{Budgets, Throttle};
use owt_web::client_ip::ClientIp;

#[derive(serde::Deserialize)]
struct Contact {
    message: String,
    #[serde(default)] company_url: String, // the honeypot's field
    #[serde(default, rename = "cf-turnstile-response")] token: String,
}

# async fn demo(ClientIp(ip): ClientIp, form: Contact) -> anyhow::Result<()> {
// Once, at start; keep it in the app's state.
let guard = Guard::new(
    Honeypot::new("company_url"),
    Turnstile::from_env()?,
    Arc::new(Throttle::new(Budgets { attempts_per_address: 5, ..Budgets::default() })),
);
// In the form's template: `guard.honeypot().markup()` (safe to emit unescaped) and,
// when `guard.turnstile()` is `Some(t)`, Turnstile's widget with `t.site_key()`.

match guard.check(ip, &form.company_url, &form.token).await {
    Verdict::Accept => { /* store or send `form.message`, then redirect */ }
    Verdict::Pretend => { /* the same redirect, nothing stored or sent */ }
    Verdict::TooMany => { /* 429 */ }
    Verdict::SignInRequired => { /* redirect to sign in */ }
    _ => { /* render the form again: "please try the check again" */ }
}
# let _ = form.message;
# Ok(())
# }
```

#### A password policy, a second factor and a throttle across replicas

`password::Policy` is NIST SP 800-63B-4's rules for a new password (a sign-up, a change,
a reset), not for a sign-in: a stored password that no longer passes is not refused.
Revision 4 sets the minimum by use: **15 characters** when the password is the only
authenticator (`Policy::single_factor()`), **8** only as one factor of a pair. `Policy::new()`
is 8, so use it only where every account it covers must have a second factor; raise
either with `min_len`. At most 128, counted in Unicode code points after NFKC
normalization (`password::hash` and `verify` normalize too, so a composed and a decomposed
`é` are one password, and hashes made before that still open and are reported by
`password::check` as `Check::MatchRaw`, to be rehashed); every character allowed,
spaces included; **no composition rules and no expiry** (see "Decisions"). It refuses a
password that contains the username, the email's name part or a word the app lists, and
one in a breached-password corpus the app supplies. The check is offline: no password,
and no prefix of its hash, ever leaves the process.

```rust,no_run
# fn demo(new_password: &str) -> anyhow::Result<()> {
use owt_auth::password::{Bloom, Context, Policy, Refusal, SortedHashes};

// The corpus is a file of SHA-1 hex lines, `HASH` or `HASH:count`: the Pwned Passwords
// download (sorted, ~30 GB for all of it), or the top of it. `SortedHashes` reads the
// file into memory at 20 bytes a hash and answers exactly (200 MB for 10 million
// passwords). `Bloom` is 3.6 bytes a hash at a one in a million false-positive rate (a
// good password sometimes refused, a breached one never accepted); build it once, offline.
Bloom::build_from_file("pwned-sha1.txt", 1e-6)?.save("pwned.bloom")?;
let _exact = SortedHashes::open("pwned-sha1.txt")?;

// At start, then in the app's state.
let policy = Policy::new().min_len(12).breached(Bloom::load("pwned.bloom")?);

let ctx = Context::new()
    .username("ann")
    .email("ann.lee@example.com")
    .word("Sunrise Clinic");
if let Err(refusals) = policy.check(new_password, &ctx) {
    // Each `Refusal` displays as a sentence a form can show.
    let messages: Vec<String> = refusals.iter().map(ToString::to_string).collect();
    let _too_short = refusals.contains(&Refusal::TooShort { min: 12 });
    println!("{}", messages.join(" "));
}
# Ok(())
# }
```

`totp` is the six-digit code an authenticator app shows (RFC 6238: HMAC-SHA1, 30
seconds, the parameters every app implements). `Secret::generate()` is 20 bytes from
the operating system, zeroed on drop, with a `Debug` that prints nothing; store its
bytes sealed. `verify` accepts the current step and one either side, compares in
constant time, and refuses any step at or before `last_used_step`: it returns the
matched step, which the app stores with the sign-in so that a code works once. Throttle
the attempts per account (below): six digits are a one in a million guess.

```rust,no_run
# fn demo(now: std::time::SystemTime, typed: &str, stored: &[u8], last_step: Option<u64>) {
use owt_auth::totp::{self, Secret};

// Enrollment: show the secret once (QR code of the URI, or the base32 to type in),
// and store `secret.as_bytes()` only after a first code verifies.
let secret = Secret::generate().unwrap();
let _uri = totp::otpauth_uri("Acme Health", "ann@example.com", &secret);
let _typed_in = secret.to_base32();

// Sign-in: the matched step is stored as `last_used_step`, in the transaction that
// signs the person in; a replay of the same code finds it spent.
let secret = Secret::from_bytes(stored).unwrap();
if let Some(step) = totp::verify(&secret, typed, now, last_step) {
    let _store_this = step;
}
# }
```

`recovery` makes the codes for a lost authenticator: ten characters of Crockford
base32 (50 bits), shown once as `XXXXX-XXXXX`, stored as Argon2id hashes through the
password hasher. Argon2id rather than a peppered HMAC: at 50 bits a bare fast hash is too weak
to store, a pepper is one more secret to hold and rotate, and the memory-hard hash
needs nothing beyond the table. `find_match` normalizes what was typed (case, hyphens,
spaces, `I` and `L` as `1`, `O` as `0`) and says which stored hash it matches. **Single use is the
caller's:** pass only unused hashes, and mark the row used with a conditional update
(`UPDATE … SET used_at = now() WHERE id = $1 AND used_at IS NULL`), signing in only if it
changed a row.

```rust,no_run
# async fn demo(typed: &str, unused: Vec<(i64, String)>) -> anyhow::Result<()> {
use owt_auth::recovery;

// Enrollment: show `code`s once; store the `hash`es.
let codes = recovery::generate(recovery::DEFAULT_COUNT).await?;
let _show_once: Vec<&str> = codes.iter().map(|c| c.code.as_str()).collect();
let _store: Vec<&str> = codes.iter().map(|c| c.hash.as_str()).collect();

// Sign-in: which unused code, if any, was typed. `password::Busy` (no hashing
// permit in time) is a 503, not a wrong code.
let hashes: Vec<&str> = unused.iter().map(|(_, hash)| hash.as_str()).collect();
if let Some(i) = recovery::find_match(typed, &hashes).await? {
    let _row_to_mark_used = unused[i].0;
}
# Ok(())
# }
```

`Throttle` keys an account's budget on the login as the account store matches it
(NFKC, lower case, trimmed), so `admin` and `ａｄｍｉｎ` spend one budget; a username and
its account's email are two logins and two budgets. Its counts live in the process, and
its first sign-in warns when `POD_NAMESPACE` is set (a pod, likely one of several).
`throttle::shared::SharedThrottle` (the `redis` feature) is `Throttle` counted in Redis, so
a budget holds across replicas instead of multiplying by their number. It has the same
budgets and keys, in the same order, charged before the password is checked; its calls
are async and return a `Refusal`. Counters are fixed windows in one Lua script (a window never slides, and a budget spent
at the end of one and again at the start of the next gives twice it within moments), and an
account's name is stored as a hash. Keys carry `{prefix}` as a hash tag, so it works on Redis
Cluster; the counters expire, so the Redis needs `maxmemory-policy noeviction` (or to be
its own), as the leases do. **When Redis
fails, sign-in fails closed** (`Refusal::Unavailable`: answer 503, not "too many
attempts"): the throttle is all that bounds online guessing, and an outage that locks
people out is a better failure for health records than one that lets an attacker guess;
`FailMode::Open` reverses it. `FailMode::Local` is the posture between: during an
outage it counts in the process, against the same budgets, as `Throttle` does, so
sign-ins go on and guessing stays bounded (at N times each budget with N replicas). Use
it for a budget guarding a mailbox or a form rather than a password (an emailed sign-in
link, a sign-up), where an outage should neither stop sign-ins nor stop counting; keep
`Closed` for passwords on sensitive data. A refusal counted locally never has
`just_locked` set and does not call the hook. `on_lockout` is called once per window
when an account crosses its limit, the moment to email its owner.

| `FailMode` | Redis down |
|---|---|
| `Closed` (default) | Every sign-in and attempt refused, `Refusal::Unavailable` (503) |
| `Local` | Counted in this process against the same budgets; refused as usual when spent |
| `Open` | Every sign-in and attempt allowed, uncounted; each error logged |

```rust,no_run
# async fn demo(url: &str, ip: std::net::IpAddr, account: &str) -> anyhow::Result<()> {
use owt_auth::throttle::{Budgets, shared::{FailMode, Refusal, SharedThrottle}};

// The prefix is the deployment's, as for `Cache`, `Leases` and `Bus`.
let throttle = SharedThrottle::connect(url, "myapp", Budgets::default())
    .await?
    .fail_mode(FailMode::Closed) // the default
    .on_lockout(|lockout| {
        // Queue "someone is trying to sign in to your account" for `lockout.account`.
        eprintln!("sign-ins locked: {}", lockout.account);
    });

match throttle.sign_in(ip, account).await {
    Ok(()) => { /* check the password */ }
    Err(Refusal::Unavailable) => { /* 503, and page whoever runs Redis */ }
    Err(_) => { /* 429 */ }
}

// An emailed sign-in link's budget: keep counting, per replica, through an outage.
let links = SharedThrottle::connect(url, "myapp-links", Budgets::default())
    .await?
    .fail_mode(FailMode::Local);
if links.attempt(ip).await.is_err() { /* 429 */ }
# Ok(())
# }
```

### Accounts

`owt-accounts` is the sign-in every app wrote over the pieces above: an `accounts`
table with a session epoch, `authenticate` with the decoy check and rehash, a
walled extractor, sign-out everywhere. The app keeps its pages (the sign-in form is
its template), its extra columns (`ALTER TABLE accounts ADD COLUMN …` in a migration
of its own) and the choice of flows (self-signup or not, which providers, whether
links are minted).

It builds `owt-auth` without the `jwt` feature, so an app on it has neither
`jsonwebtoken` nor `rsa` of its own, unless the app turns `jwt` on itself (an `owt-auth`
dependency with default features does; see above).

**Tables:** the library migrates its own tables. At every start, before the app's
own migrator (its tables reference `accounts(id)`), the app awaits
`owt_accounts::migrations::run(&pool)`. It applies `owt_accounts::migrations::ALL`
with a sqlx migrator whose ledger is a table of its own, `_owt_accounts_migrations`,
beside the app's `_sqlx_migrations` in the same schema, under an advisory lock of its
own (`migrations::LOCK_ID`) held on one connection, so replicas starting together
migrate once. The app's `migrations/` holds none of the library's files, its
`sqlx migrate run` never touches the library's tables, and a release that adds a
table changes nothing the app writes. Calling `run` again changes nothing; it
returns what it adopted and applied, and logs it.

A shipped migration never changes: every database that ran it records its checksum,
and sqlx refuses to start against a recorded migration whose text differs (an
error, `MigrationError::Migrate(VersionMismatch)`). A later release appends a new
entry to `ALL`, and a test here pins each file's SHA-256. A migration moves the rows
already there along with the schema, so a database that has run the library for
years ends in the state a new one starts in. The constraints hold what the library
assumes (names in stored form, Argon2 hashes or none, no hash where password sign-in
is off, links of 720 hours at most, non-empty subjects), so a row written around it
(an import, a console) cannot be one it would misread. After the migrations run, at
every start and before serving, the app awaits
`owt_accounts::migrations::complete(&pool)`: it moves rows made before a migration
to the stored form (in Rust, as sign-in normalizes) and validates the constraints
the migration added; once done it reads an index and the catalog.

`owt_accounts::migrations::start(&pool, || app_step)` is that sequence once: `run`,
then the app's step (its migrator, under its own lock), then `complete`. `run` and
`complete` log what they did; a failure stops the sequence and is returned, its context
naming the step (`owt-accounts migrations`, `the app's migrations`, `completing the
accounts tables`), so `main` reports it once (`{err:#}` prints the chain).
The binary's `migrate` subcommand and its start-up both call it, so the order cannot
differ between them. Deployed from the OpenShift template, only the `migrate`
subcommand does, in the init container, as the schema's owner; the app serves as a
role that cannot migrate (see "Database roles").

```rust,no_run
# async fn start(pool: sqlx::PgPool, app_migrator: &sqlx::migrate::Migrator) -> anyhow::Result<()> {
let done = owt_accounts::migrations::start(&pool, || {
    owt_runtime::db::migrate_locked(&pool, app_migrator, 8_531_207) // the app's own
})
.await?;
for r in &done.renamed {
    eprintln!("account {} is now {:?} (was {:?}): tell its owner", r.id, r.to, r.from);
}
// ... then serve.
# Ok(()) }
```

An app whose own migrations must partly run first (one that renames an `accounts` of
its own out of the way, say) runs its migrator to that version, then the library's,
then the rest: `migrate_locked_to(&pool, &MIGRATOR, <the rename's version>, id)`,
`migrations::run`, `migrate_locked`, then `migrations::complete`, in place of `start`. Each
is a no-op once applied.

CI and a developer's `just migrate` create a database from nothing, where the app's
migrations need the library's tables first, so the app's binary takes a `migrate`
subcommand that runs this sequence and exits, and both run it instead of `sqlx migrate
run`: the template justfile's `migrate` recipe runs `SQLX_OFFLINE=true cargo run
--locked -- migrate` (the offline build needs the committed `.sqlx/`), and
`rust-ci.yml` takes `migrate-command: SQLX_OFFLINE=true cargo run --locked -- migrate`.
A test's database is made the same way: a schema of its own (`TestSchema`, under
"A schema per test" below), then the test awaits that sequence on its pool before
anything else.

**Names the migrations take**, in the schema they run in (the first on the
`search_path`, usually `public`):

| Migration | Tables | Indexes and sequences | Functions | Added to an earlier table |
|---|---|---|---|---|
| `owt_accounts` | `accounts`, `account_identities`, `sign_in_links` | `accounts_pkey`, `accounts_id_seq`, `accounts_username_key`, `accounts_email_key`, `account_identities_pkey`, `account_identities_id_seq`, `account_identities_provider_subject_key`, `account_identities_account`, `sign_in_links_pkey`, `sign_in_links_account` | | |
| `owt_accounts_roles` | `account_roles` | `account_roles_pkey`, `account_roles_role` | | |
| `owt_accounts_constraints` | | `accounts_username_skeleton_key` | | `accounts.username_skeleton`; constraints `accounts_username_skeleton_form`, `accounts_password_hash_form`, `accounts_username_nfkc`, `accounts_email_form`, `accounts_session_epoch_check` on `accounts`, `account_identities_named` on `account_identities`, `sign_in_links_lifetime` and `sign_in_links_digest` on `sign_in_links` |
| `owt_accounts_policies` | `policy_versions`, `policy_acceptances`, `policy_acceptance_events` | `policy_versions_pkey`, `policy_versions_id_seq`, `policy_versions_kind_version_key`, `policy_acceptances_pkey`, `policy_acceptances_version`, `policy_acceptance_events_pkey`, `policy_acceptance_events_id_seq`, `policy_acceptance_events_account` | `policy_versions_immutable()`, `policy_versions_keep_current()` | |
| `owt_accounts_local` | `account_local_identities` | `account_local_identities_pkey`, `account_local_identities_account` | | `accounts.password_sign_in`; constraint `accounts_password_sign_in_hash` on `accounts` |
| `owt_accounts_link_next` | | | | `sign_in_links.next` |
| `owt_accounts_mfa` | `account_totp`, `account_recovery_codes` | `account_totp_pkey`, `account_recovery_codes_pkey`, `account_recovery_codes_id_seq`, `account_recovery_codes_account` | | |
| `owt_accounts_recovery_codes_index` | | `account_recovery_codes_account_all` | | |
| `owt_accounts_revoked_sessions` | `revoked_sessions` | `revoked_sessions_pkey`, `revoked_sessions_expires_at` | | |
| `owt_accounts_confirmed_emails` | | | | `sign_in_links.sent_to`, `account_identities.verified_email` |
| `owt_accounts_passkeys` | `account_webauthn_users`, `account_passkeys`, `account_passkey_ceremonies` | `account_webauthn_users_pkey`, `account_webauthn_users_user_handle_key`, `account_passkeys_pkey`, `account_passkeys_id_seq`, `account_passkeys_credential_id_key`, `account_passkeys_account`, `account_passkey_ceremonies_pkey`, `account_passkey_ceremonies_expiry` | | |
| `owt_accounts_link_lifetime_hours` | | | | constraint `sign_in_links_lifetime` on `sign_in_links` again, in hours (`720 hours`, the same span in every session zone) |

Each table is also a type of its name, and its triggers and constraints are its own.
An app that already has any of these names (a table, view, index, sequence, type or
function, or a column or constraint of that name on the table named) renames its own
first, in a migration of its own that runs before the library's (the paragraph on
`migrate_locked_to`, above). A taken table or index name fails the migration at `CREATE`; a
taken key index or sequence name is worse: Postgres gives the library's a suffix
silently, and the library no longer recognizes a taken username. Renaming a table
keeps the names of its indexes and sequences, so rename those
too (`ALTER INDEX accounts_pkey RENAME TO holdings_pkey`, and so on). When the
migrations fail, `owt_accounts::migrations::conflicts(&pool)` names each name
something else holds, skipping migrations sqlx's ledger records as applied; a test
can call it against a copy of the app's schema before adopting the crate. Migrate with
`migrate_locked`, not `Migrator::run` on the pool: a failed `run` keeps sqlx's
database-wide advisory lock on the connection it returns to the pool, where every later
migration waits on it, while `migrate_locked` closes that connection.

`migrate_locked` also sets Postgres's `lock_timeout` to 5 s, so a migration's `ALTER TABLE`
that queues behind a long transaction (an export, an idle session) fails instead of
stalling every query on the table behind it (a data migration's `UPDATE` that waits on a
locked row does the same). The run rolls back and is tried again after
a pause that doubles from 1 s, up to 5 runs, logging each retry as a warning; only a lock
timeout is retried. `MIGRATE_LOCK_TIMEOUT_MS` (`0` for no limit) and
`MIGRATE_LOCK_ATTEMPTS` override the defaults, and `migrate_locked_with` takes a
`MigrateLock` for code that sets them itself. A single migration that needs longer starts
with `SET LOCAL lock_timeout = '30s';`, which holds for that migration's transaction. The
advisory locks, the app's and sqlx's own (one per database, which every migrator on it
shares, other apps' tests on a shared server included), are taken before the timeout is
set, so a replica waiting on another's migration is not cut short. A run with a
`-- no-transaction` migration still to apply sets no timeout at all: such a migration
cannot roll back, and one that failed would leave its row in `_sqlx_migrations` dirty,
which no retry (nor any later start) gets past until it is repaired by hand.

```rust,no_run
# async fn start(pool: sqlx::PgPool, migrator: &sqlx::migrate::Migrator) -> anyhow::Result<()> {
use owt_runtime::db::{MigrateLock, migrate_locked_with};
use std::time::Duration;

let lock = MigrateLock {
    timeout: Some(Duration::from_secs(10)),
    attempts: 8,
    ..MigrateLock::default()
};
migrate_locked_with(&pool, migrator, None, 8_531_207, lock).await?;
# Ok(())
# }
```

```rust,no_run
# async fn start(pool: sqlx::PgPool, migrator: &sqlx::migrate::Migrator) -> anyhow::Result<()> {
if let Err(e) = owt_runtime::db::migrate_locked(&pool, migrator, 8_531_207).await {
    for clash in owt_accounts::migrations::conflicts(&pool).await? {
        // "public.accounts is already a table, and owt-accounts' `owt_accounts`
        // migration creates accounts: rename the app's ..."
        eprintln!("{clash}");
    }
    return Err(e);
}
# Ok(()) }
```

**Rolling deploys: a newer release's migrations are tolerated.** During a rolling
deploy the new release's first pod migrates while pods of the previous release keep
serving, and any of those that restarts (a probe, an eviction, a rollback) runs its
migrator against a ledger holding versions its binary does not have. A bare
`sqlx::migrate!()` run refuses that (`VersionMissing`) and the pod never starts again.
`migrate_locked` (and `migrate_locked_to`, `migrate_locked_with`, and owt-accounts',
owt-audit's, owt-crypt's and the queue's own migrators, which go through it or do the
same) leaves those versions as they are, logs them at INFO, and applies only the
pending migrations it knows. An app that migrates through `migrate_locked` needs no
`set_ignore_missing(true)` of its own. What stays strict: a migration the binary does
know must match the checksum the ledger recorded, so an edited shipped migration fails
every start (`VersionMismatch`), in CI, under `just migrate` and in production. The
contract this rests on is the apps' practice already: **each release's migrations are
backward compatible with the release before it.** Add a table, a nullable column or a
column with a default, an index (`CREATE INDEX CONCURRENTLY` in a `-- no-transaction`
migration); drop, rename or tighten (`NOT NULL`, a narrower type) only in a later
release, once no running binary reads or writes the old shape. A check that no other
release has migrated the database sets `MIGRATE_UNKNOWN_APPLIED=refuse` (or
`MigrateLock { unknown: UnknownApplied::Refuse, .. }`), which refuses them as sqlx does,
unless the migrator itself was set to ignore them.

```rust,no_run
# async fn check(pool: sqlx::PgPool, migrator: &sqlx::migrate::Migrator) -> anyhow::Result<()> {
use owt_runtime::db::{MigrateLock, UnknownApplied, migrate_locked_with};

let strict = MigrateLock {
    unknown: UnknownApplied::Refuse,
    ..MigrateLock::from_env()?
};
migrate_locked_with(&pool, migrator, None, 8_531_207, strict).await?;
# Ok(())
# }
```

**A new migration file rebuilds the binary.** `sqlx::migrate!()` embeds `migrations/`
when the crate compiles, and nothing tells cargo that adding a file there changes the
crate: without a rerun trigger the new migration stays out of the binary (and out of
`just migrate`) until some source file changes. Each app crate with a `migrations/`
directory carries `templates/build.rs`, whose one line is
`println!("cargo:rerun-if-changed=migrations");`, or adds that line to a build script
of its own; the drift check refuses a crate without it ("Scaffolding"). owt-stack's
own crates list their migrations with `include_str!` (adding one is an edit to the
crate's source, and cargo tracks each included file), so they need none.

**Provider identities are found by subject, never by email.** `identities::arrive`
looks up the provider's key and the identity's subject, and nothing else. An address
changes at the provider and can pass to someone else (a recycled workplace mailbox, a
re-registered domain, an issuer that vouches loosely), so a newcomer whose verified
email matches an account is still a stranger: they get a new account without the
address (or `Unknown` without self-signup). A person adds a provider to their account
by signing in to it first and calling `identities::link` from that session. Two first
sign-ins with one identity at once (a callback opened twice) wait for each other and
resolve to one account. A created account takes the provider's verified address as
its own sign-in email only with `Welcome::record_email`, for providers whose
verification the app trusts; otherwise the address stays in the identity's claims,
and no loosely vouched address can be taken before its owner registers.

An OIDC issuer is operator configuration, never a tenant's or a visitor's input: it
is the namespace its subjects are trusted in, so two configurations naming one issuer
share people. `identities::list` returns `Linked::provider` as stored, the issuer's
URL for an OIDC provider and the id (`google`) for a preset; match it against
`Provider::key()`, not `Provider::id`. An issuer is written in canonical form (a
lower-case host, no default port, no trailing `/`); `oidc` refuses another spelling,
since it would match no token's `iss`.

**Local and system accounts have no provider and no password.** An app that vouches
for someone itself (its own check: a kiosk's code, a device it enrolled) or keeps an
account its jobs act as reaches it with `identities::arrive_as(&pool, key, subject,
create)`: `key` is a namespace of the app's own and `subject` an id in it. These
local identities are stored apart from providers' identities, so no provider's
subject ever matches one (a key of `google` is not Google's), and `identities::list`,
`unconfigured` and the connections page never show one. Given a username, an unknown
pair creates an account under it (a number after it when taken) with no email and
**password sign-in off**; given `None`, it finds only. With password sign-in off,
`store::authenticate` never finds the account, by username or email, `store::by_email`
does not either (so a reset by email cannot reach it; an app's own emailed-link sign-in
looks the address up with `store::active_by_email`, which finds any active account), and `store::set_password`
refuses it with `Refused::NoPasswordSignIn` (the admin's generated password too).
`store::set_password_sign_in(&pool, id, false)` turns it off for any account,
clearing its password and signing it out everywhere (its sessions end and its unused
sign-in links are void); turning it back on sets no password. A sign-in link an
operator mints after that still opens such an account. A local identity is a way in,
so `identities::unlink` lets a provider beside one go. `identities::forget_as(&pool,
key, subject)` retires one (a device lost or re-enrolled): the pair reaches nothing
after, and the account it reached is signed out everywhere, links voided, but kept
(deactivate it too to retire it whole). `arrive_as_in` works in the app's
transaction, as `arrive_in` does.

```rust,no_run
# async fn demo(
#     pool: sqlx::PgPool, session: owt_web::session::Session<owt_accounts::session::Data>,
#     device: &str, id: i64,
# ) -> anyhow::Result<()> {
use owt_accounts::{identities, session, store};
// The app's own check passed for this device: its account, made at first use.
let arrival = identities::arrive_as(&pool, "kiosk", device, Some("kiosk")).await?;
if let Some(account) = arrival.account() {
    session::sign_in(&session, account);
}
// The account the app's jobs act as, found or made at start.
let jobs = identities::arrive_as(&pool, "system", "jobs", Some("jobs")).await?;
// An existing account that no password opens any more.
store::set_password_sign_in(&pool, id, false).await?;
// The device was lost: its pair reaches nothing now, and its sessions are over.
let _retired: Option<i64> = identities::forget_as(&pool, "kiosk", device).await?;
# let _ = jobs; Ok(()) }
```

**Logins:** a username is one token without `@`; an email always has one. So a login
is never both, and nobody can register a username equal to someone else's email to
shadow their sign-in. The table's `CHECK` enforces it on writes made around the
library. An email is a sign-in name too (with the password), not only contact data.

**Usernames cannot pass for one another.** Logins are stored NFKC-normalized and
lower-cased (`ＡＤＭＩＮ` is `admin`; a composed and a decomposed `é` are one name). A new
username is letters, digits and combining marks that Unicode's identifier profile
allows (UTS #39), or `-`, `.` and `_`, starting with a letter or digit, in one
script: no zero-width or filler characters, no bidirectional controls, no Cyrillic
`а` inside a Latin `admin`. `store::username_problem` checks that rule alone, without
the database, so a sign-up form can show it beside the field with the others. And no
new name may look like an existing one: each account stores its username's confusable
skeleton (`store::skeleton`, Unicode TS #39), unique, so `paypa1` beside `paypal`, the
all-Cyrillic `сосо` beside `coco`, or `modem` beside `modern` is refused
(`Refused::UsernameLookalike`); a provider sign-up moves on to another name. The
skeleton is deliberately broad: `rn` is `m`, `0` is `o`, `1` is `l`. Accounts older
than the rule that already look like an earlier one keep their names; the rule holds
every name made after.

**Revocation, and what it does not reach:**

- `session::sign_out` revokes this session alone: its id goes into
  `revoked_sessions` (migration 0009) until its cookie would have expired anyway,
  and the per-request account load checks it by primary key in the same query, so a
  copy of the cookie taken earlier opens nothing. Expired rows are deleted by later
  sign-outs. `sign_out_everywhere` bumps the epoch and ends every session of the
  account. A database error from `sign_out` still replaces the cookie, but the
  copy stays good until it expires.
- A password change, deactivation or a demotion ends every session at its next
  request, but a stream opened before (SSE, a WebSocket) was checked at its start:
  an app that streams to signed-in people re-checks `store::by_id_in_epoch` on
  each event, or closes streams on a schedule.
- `store::authenticate` stands only if the hash it checked is still the account's,
  so a sign-in with the old password that finishes after a change fails.
- The sign-in throttle counts each login string: an account's username and its
  email are two budgets. An app that wants one per account also charges the
  throttle with the account's id once the login resolves.
- Everything that revokes an account's sessions moves `accounts.session_epoch`
  (`sign_out_everywhere`, `set_password` and `change_password`, deactivating,
  revoking staff, turning password sign-in off), and nothing else does. An app that keeps something per account
  that must go with the sessions (a provider's tokens, sealed) puts a trigger on
  that column in a migration of its own, so it goes in the same transaction
  whichever path revoked, the staff pages and a console included. The `WHEN` clause
  matters: `set_active`, `set_staff` and `set_password_sign_in` write the column
  even when it does not change.

```sql
-- migrations/0009_provider_tokens.sql (the app's next unused version)
CREATE TABLE provider_tokens (
    account_id bigint PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    sealed text NOT NULL
);

CREATE FUNCTION forget_provider_tokens() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM provider_tokens WHERE account_id = NEW.id;
    RETURN NULL;
END $$;

CREATE TRIGGER forget_provider_tokens
    AFTER UPDATE OF session_epoch ON accounts
    FOR EACH ROW WHEN (NEW.session_epoch <> OLD.session_epoch)
    EXECUTE FUNCTION forget_provider_tokens();
```

```rust,no_run
# async fn demo(
#     pool: sqlx::PgPool, session: owt_web::session::Session<owt_accounts::session::Data>,
#     ip: std::net::IpAddr, login: &str, given: &str, who: owt_auth::oauth::Identity,
#     discord_who: owt_auth::oauth::Identity,
# ) -> anyhow::Result<()> {
use axum::{Router, middleware::from_fn_with_state, routing::get};
use owt_accounts::{Accounts, Maybe, New, Signed, Staff, identities, links, session, store};
use owt_auth::throttle::Throttle;

// Once per request, inside the session layer (`Sessions::layer`, above): load the
// signed-in account if its epoch still matches. The extractors read it from the
// request, so a handler and a page-chrome helper cost one query between them. That
// query also reads whether the account holds a second factor and which policy
// versions it accepted, so `require_mfa` and `Policies::gate` add no query of their own.
let accounts = Accounts::new(pool.clone(), "/login");
// `?next=` is the URL the client asked for, prefix included under `Router::nest`. An
// app whose pages sit under prefixes with a sign-in page each (`/en/login`,
// `/es/login`) installs the layer on each nested router with its own path.
async fn home(Maybe(me): Maybe) -> String { me.map_or("hello".into(), |a| a.username) }
async fn settings(Signed(me): Signed) -> String { me.username } // anonymous: 303 /login?next=…
// An htmx request (not a boosted one) meets the wall as a 204 with `HX-Redirect` instead:
// htmx would follow a 303 and swap the sign-in page into its target. Its `?next=` is the
// page the visitor was on (`HX-Current-URL`, when it is this site's: the same host as the
// request), not the fragment. A fragment polling a page still open after a sign-out
// takes the whole page to sign-in, and back to that page after.
async fn admin(Staff(me): Staff) -> String { me.username } // signed in, not staff: 403
// Database down: `Maybe` reads as anonymous, `Signed` and `Staff` answer 503 (the
// sign-in page could not help), and the cookie keeps its signature for when it is back.
let app: Router = Router::new()
    .route("/", get(home))
    .route("/settings", get(settings))
    .route("/admin", get(admin))
    .layer(from_fn_with_state(accounts, Accounts::load::<session::Data>));

// Sign-in: throttle, authenticate (by username or email; an unknown login costs a
// real check; an old hash is replaced; `last_sign_in` is stamped), then the session:
// new id, account and epoch. A refusal's message is the form's error, its status the
// answer's: 429 throttled (`Retry-After: SignInRefused::RETRY_AFTER`), 422 a mismatch
// that says neither which part was wrong nor whether the account exists (also a login
// with a control character, refused before the throttle is charged), 500 a fault
// (whose message says only that; log its source).
let throttle = Throttle::default(); // in the app's state
match session::password_sign_in(&pool, &throttle, &session, ip, login, given).await {
    Ok(account) => { let _ = account; /* redirect to `next` */ }
    Err(refused) => { let _ = (refused.status(), refused.to_string()); /* the form again */ }
}
// A deployment-wide password (one Argon2 hash in the environment) opening a fixed
// account, which needs no password of its own: the same refusals, throttle and
// `last_sign_in` stamp. The account must be active; a wrong password, a hash that
// opens nothing and a deactivated account all answer `Mismatch`. Everyone shares the
// one account, so its budget is shared by every client: give the gate a `Throttle` of
// its own with a larger `sign_ins_per_account` (and not the one ordinary logins use,
// which it would loosen), and the per-address budgets limit.
# let (shared_hash, desk) = (String::new(), 1_i64);
let gate_throttle = Throttle::new(owt_auth::throttle::Budgets {
    sign_ins_per_account: 1_000,
    ..Default::default()
});
let gate = session::Gate { hash: &shared_hash, account: desk };
match session::password_gate(&pool, &gate_throttle, &session, ip, given, gate).await {
    Ok(account) => { let _ = account; /* redirect */ }
    Err(refused) => { let _ = (refused.status(), refused.to_string()); /* the form again */ }
}
session::sign_out(&pool, &session).await?; // this session, copies of its cookie too
session::sign_out_everywhere(&pool, &session).await?; // every session: the epoch moves

// Accounts: normalized, password rules checked (`owt_accounts::password`), a taken
// username or email refused by the constraint, so two racing sign-ups cannot both win.
// A sign-up form shows every problem at once: `store::problems` lists each refusal
// `create` would give (shapes, password rules, a name or email taken or too alike),
// after `throttle.attempt(ip)`, since it says which names have accounts.
// `store::username_problem` is the username rule alone, without the database.
assert_eq!(store::username_problem("Ada"), None);
let new = New {
    username: "Ada", email: "ada@example.com", password: Some("correct horse battery"), is_staff: false,
};
if !throttle.attempt(ip) {
    return Ok(()); // 429
}
if !store::problems(&pool, &new).await?.is_empty() {
    return Ok(()); // the form again, with every problem
}
// `create_in` instead, inside the transaction that makes the app's own rows.
let ada = store::create(&pool, new).await?;
store::set_password(&pool, &ada, "a different passphrase").await?; // staff or a link's reset: signs out everywhere
// The account's own change asks for the current password (Refused::CurrentPassword),
// so whoever holds a session cannot also take the password; throttle it like a sign-in.
store::change_password(&pool, &ada, "a different passphrase", "yet another passphrase").await?;
store::set_staff(&pool, ada.id, true).await?; // revoking signs out; granting does not

// A provider's identity (from `oauth::Client::complete`) becomes an account per policy:
// linked already (by subject), created, or unknown.
// `record_email`: a created account takes the provider's verified address.
let welcome = identities::Welcome { create: true, record_email: false };
let google = owt_auth::oauth::google();
if let Some(account) = identities::arrive(&pool, &google, &who, welcome).await?.account() {
    session::sign_in(&session, account);
}
// Or in the app's transaction, so what it keeps beside the account (the provider's
// tokens, sealed) commits with the arrival or not at all.
let mut tx = pool.begin().await?;
let arrival = identities::arrive_in(&mut tx, &google, &who, welcome).await?;
if let Some(account) = arrival.account() {
    sqlx::query("INSERT INTO provider_tokens (account_id, sealed) VALUES ($1, $2)")
        .bind(account.id).bind("…").execute(&mut *tx).await?;
}
tx.commit().await?;
// Adding a provider: only from a session signed in to the account (`Signed(me)`).
identities::link(&pool, ada.id, &owt_auth::oauth::discord(), &discord_who).await?;

// A one-time sign-in link, minted by an operator; only its SHA-256 is stored. The
// lifetime is capped at `links::MAX_TTL` (30 days), and `Minted`'s Debug leaves the
// token out. It travels in the URL, so it reaches access logs and link scanners that
// open it: the app's route shows a page with a button that POSTs it, and redeems on
// that POST, not on the GET.
let minted = links::mint(&pool, ada.id, std::time::Duration::from_secs(900), "new account").await?;
let _url = format!("https://app.example/login/link/{}", minted.token);
let _opened = links::redeem(&pool, &minted.token, &ip.to_string()).await; // Refused::Link when spent
// A link can name where to land: `mint_with` takes a local path (`links::valid_next`:
// one `/`, no `//host`, backslash, whitespace or scheme; else `Refused::Next`), and
// `redeem_with` returns it for the handler to redirect to after `session::sign_in`.
let minted = links::mint_with(&pool, ada.id, std::time::Duration::from_secs(900), "outage", Some("/admin/")).await?;
let opened = links::redeem_with(&pool, &minted.token, &ip.to_string()).await?;
let _land_on = opened.next.as_deref().unwrap_or("/"); // opened.account signs in
// A link the app emails records the address (`mint_emailed`, normalized as
// `accounts.email` is; `Refused::Email` when it is not one address). Redeeming it
// proves the account holds that address: `owt_accounts::confirmed_emails` lists every
// address proven so, with the email of each linked identity whose provider checked it
// (Google's `email_verified`, Discord's `verified`), normalized and sorted. The
// account's own email is not assumed: a staff change of it proves nothing until a
// link emailed there is redeemed, and a link minted with `mint`/`mint_with` (or before
// the address was recorded) proves no address. Compare an invitation's address with
// it inside the transaction that accepts, the account's row held `FOR SHARE`.
let minted = links::mint_emailed(&pool, ada.id, "ada@example.com", std::time::Duration::from_secs(1800), "emailed sign-in", Some("/invites")).await?;
let opened = links::redeem_with(&pool, &minted.token, &ip.to_string()).await?;
assert_eq!(opened.sent_to.as_deref(), Some("ada@example.com"));
let proven: Vec<String> = owt_accounts::confirmed_emails(&pool, ada.id).await?;
let _may_accept = proven.contains(&owt_accounts::normalize("Ada@Example.com"));
# let _ = app; Ok(()) }
```

A refusal (`owt_accounts::Refused`) carries the sentence the person reads; a handler
matches `Error::Refused` to re-render the form with it, and the `From` into
`owt_web::Error` answers 422 with the same text.

**Account commands for the operator** (feature `cli`, so clap is built only when asked
for): `owt_accounts::cli::AccountCommand` is a clap `Subcommand` with `create`,
`set-password`, `link`, `staff`, `unstaff` and `hash`, the recovery path for an app
with no staff or a lost password. No password rides in argv: `create` and
`set-password` read one line from stdin when something is piped and generate a
password otherwise (`--generate` forces it); `hash` reads one and prints its Argon2
hash, for a deployment-wide password (`session::password_gate`). A generated password
and a sign-in link are printed once, to stdout, and logged nowhere; `link` takes
`--minutes` (60, at most 30 days), `--reason` (kept with the link for the audit trail,
`cli` unless given) and `--next` (a path on the site to land on after signing in,
`/admin/` say; a host, scheme or backslash is refused), and needs the URL of the app's
`links::redeem_with` route, which returns the `--next` to redirect to. `login` is a username or an email; `create --no-password` makes an account
that a link or a provider opens. The hash begins `$argon2id$…`: quote it with single
quotes in a shell or env file, and double each `$` in a compose file, or it is expanded
and opens nothing. A generated password is shown after the account is made; if the
output fails, the error says the account exists and to set another. The futures are
`Send` and hold no lock on stdin or stdout across an await. `run_with` takes the input
and output explicitly, for a test.

An app with command names or flags of its own (`create-user --host`, a `login-link` that
lives 15 minutes by default) keeps its own clap enum and reuses the handlers:
`#[command(flatten)]` `cli::CreateArgs` or `cli::LinkArgs` into a variant beside its
flags, then call `cli::create(pool, stdin, out, &args)`, which returns the new
`Account` for the app to go on with, or `cli::link(pool, out, &args, default_minutes,
link_url)`. `AccountCommand::Create` and `Link` hold the same two structs.

```rust
use std::io::{self, BufRead, BufReader, IsTerminal};
use clap::Subcommand;
use owt_accounts::cli::{self, CreateArgs, LinkArgs};

#[derive(Subcommand)]
enum Command {
    CreateUser {
        #[command(flatten)]
        account: CreateArgs,
        /// The app's own flag.
        #[arg(long)]
        host: bool,
    },
    LoginLink(LinkArgs),
}

async fn run(command: Command, pool: sqlx::PgPool) -> anyhow::Result<()> {
    let mut piped = (!io::stdin().is_terminal()).then(|| BufReader::new(io::stdin()));
    let piped = piped.as_mut().map(|input| input as &mut (dyn BufRead + Send));
    let mut out = io::stdout();
    match command {
        Command::CreateUser { account, host } => {
            let made = cli::create(&pool, piped, &mut out, &account).await?;
            if host {
                // The app's own step, now that `made.id` exists.
            }
        }
        // A quarter of an hour unless `--minutes` says otherwise.
        Command::LoginLink(args) => {
            cli::link(&pool, &mut out, &args, 15, |t| format!("https://myapp.example/login/link/{t}")).await?;
        }
    }
    Ok(())
}
```

```toml
owt-accounts = { git = "…", tag = "…", features = ["cli"] }
```

```rust
use clap::{Parser, Subcommand};
use owt_accounts::cli::{self, AccountCommand};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve,
    #[command(subcommand)]
    Account(AccountCommand),
}

async fn main_with(cli: Cli, pool: sqlx::PgPool) -> anyhow::Result<()> {
    match cli.command {
        Command::Serve => Ok(()),
        Command::Account(command) => {
            cli::run(command, &pool, |token| format!("https://myapp.example/login/link/{token}")).await
        }
    }
}
// $ printf '%s\n' "$PASSWORD" | myapp account create ada --email ada@example.com --staff
// $ myapp account link ada --minutes 15
```

**More about the viewer on every request** (a display name, a profile flag): implement
`store::Extra` for a `sqlx::FromRow` type of the app's and install
`Accounts::load_with::<session::Data, Viewer>` in place of `Accounts::load`. Its
`QUERY` is a `SELECT` that names the account's row as `accounts`; the layer runs it as
a `LEFT JOIN LATERAL` in the one query that loads the account and checks the session's
epoch, so it costs no second round trip and a revoked session reads nothing. A
handler names `SignedWith<Viewer>` (walled as `Signed`) or `MaybeWith<Viewer>`;
`Maybe`, `Signed`, `Staff` and `roles::Holds` work unchanged beside them. `QUERY` is SQL pasted
as it is, so it is a constant in the app's code, never built from a request; it binds
no parameters. Its columns are named apart from the account's (`id`, `username`,
`email`, `is_staff`, `is_active`, `session_epoch`, `roles`) and the layer's own
(`owt_has_factor`, `owt_accepted`): a row with a name twice
(`SELECT p.*` of a table with an `id`, an extra `roles`) is refused, never read in
place of the account's. That refusal, and a column that fails to decode, fail the
load as a database outage would, on every walled page, so an app sees it at once. A
viewer with no joined row reads `NULL` in each column (make the field an `Option`).
`QUERY` yields at most one row: several fail the load too, rather than pass one off
as the viewer's. Join on a key or end with `LIMIT 1`, and never name `accounts` in
its own `FROM` (that reads the whole table, not the viewer's row).
`store::by_id_in_epoch_with` is the same query outside the
layer (a stream re-checking its viewer).

```rust,no_run
use axum::{Router, middleware::from_fn_with_state, routing::get};
use owt_accounts::{Accounts, SignedWith, session, store};

#[derive(Clone, sqlx::FromRow)]
struct Viewer {
    display_name: Option<String>, // from the app's `profiles`, if the viewer has one
    beta: bool,                   // the app's own column on `accounts`
}

impl store::Extra for Viewer {
    const QUERY: &'static str = "SELECT accounts.beta, (SELECT p.display_name
        FROM profiles p WHERE p.account_id = accounts.id) AS display_name";
}

async fn home(SignedWith(me, viewer): SignedWith<Viewer>) -> String {
    viewer.display_name.unwrap_or(me.username)
}

# fn demo(accounts: Accounts) {
let app: Router = Router::new()
    .route("/", get(home))
    .layer(from_fn_with_state(accounts, Accounts::load_with::<session::Data, Viewer>));
# let _ = app; }
```

#### Multi-factor sign-in and step-up

`owt_accounts::mfa` adds a second factor after the password: an authenticator app (TOTP,
`owt_auth::totp`) and passkeys (WebAuthn, [below](#passkeys)), with single-use recovery
codes behind them (`owt_auth::recovery`), a policy that can require one, and step-up
re-authentication for sensitive actions. Like the sign-in functions above, they are
library functions an app wires to its own routes.

`Mfa::password_sign_in` is `session::password_sign_in` plus the question *what does this
account need next?* It answers `Next::Done` (signed in), `Next::Challenge` (it has a
factor) or `Next::Enroll` (the policy requires one and it has none). In the last two the
session holds only a **pending** sign-in: it carries no signature, so `Signed`, `Staff`
and `Maybe` all see an anonymous visitor until `Mfa::challenge` (or, for enrollment,
`Mfa::confirm_totp`) signs it in with a new session id. A pending sign-in lasts ten
minutes, and every answer is charged to the throttle under a key of the account's, so
six digits cannot be guessed. A code works once: a TOTP step at or before the last
accepted is refused (replay), and a recovery code is marked used by the same statement
that checks it is unused.

**Every door is closed where the session is read.** Build the layer's `Accounts` with
`.require_mfa::<T>(mfa)` (`T` the session data type): `Accounts::load::<T>` and `load_with`
then enforce it, with no second layer to remember (installing `load` with another data type
logs an error and answers 503 to anyone signed in, rather than run single-factor). A
signature for an account that has a factor (a confirmed authenticator or a passkey), or that
the policy requires to have one, then counts as signed in only when the session shows a second factor passed for that
account and epoch (whether the account holds a factor is read in the query that loads it,
so the gate costs no round trip); until then the request is anonymous and the session becomes the pending
sign-in above, so a challenge or enrollment page can continue it
(`Mfa::pending_account`). A provider sign-in (`social`), a sign-in link, `password_gate` and
an old `/login` route left in place are all held; none can skip the second factor. Without
that layer only the doors that call `Mfa::first_factor_passed` enforce it. Session data
needs the state: `session::Data` and `social::Data` have it; an app with its own session type
implements `mfa::MfaSession` beside `session::Signed` and clears the state in
`Signed::on_sign_in`. `Mfa::password_sign_in` does not stamp `last_sign_in` until the second
factor passes.

```rust,no_run
use axum::extract::{Form, State};
use owt_accounts::mfa::{Answer, Mfa, Next};
use owt_accounts::session::{Data, SignInRefused};
use owt_auth::throttle::Throttle;
use owt_web::client_ip::ClientIp;
use owt_web::session::Session;

#[derive(Clone)]
struct AppState { pool: sqlx::PgPool, mfa: Mfa, throttle: std::sync::Arc<Throttle> }

#[derive(serde::Deserialize)]
struct Login { login: String, password: String }

async fn sign_in(
    State(app): State<AppState>, ClientIp(ip): ClientIp, session: Session<Data>,
    Form(form): Form<Login>,
) -> Result<&'static str, SignInRefused> {
    let next = app
        .mfa
        .password_sign_in(&app.pool, &*app.throttle, &session, ip, &form.login, &form.password)
        .await?;
    Ok(match next {
        Next::Done => "redirect to the page asked for",
        Next::Challenge => "redirect to the code form",
        _ => "redirect to enrollment",
    })
}

#[derive(serde::Deserialize)]
struct Code { totp: Option<String>, recovery: Option<String> }

async fn challenge(
    State(app): State<AppState>, ClientIp(ip): ClientIp, session: Session<Data>,
    Form(form): Form<Code>,
) -> Result<&'static str, owt_web::Error> {
    let answer = match (&form.totp, &form.recovery) {
        (Some(code), _) => Answer::Totp(code),
        (_, Some(code)) => Answer::Recovery(code),
        _ => return Err(owt_web::Error::bad_request("Enter a code.")),
    };
    // A wrong or replayed code is `MfaError::Invalid`: show it, keep the form, and
    // write the failure to the audit log. A used recovery code is an event to tell the
    // owner about.
    let (_account, events) = app.mfa.challenge(&app.pool, &*app.throttle, &session, ip, answer).await?;
    for event in events {
        println!("audit {} account {}", event.name(), event.account);
    }
    Ok("redirect to the page asked for")
}
```

Enrolling an authenticator is `begin_totp` (a fresh secret, stored unconfirmed, with the
`otpauth://` URI and a QR code as SVG, to show once with `Cache-Control: no-store`) then
`confirm_totp` with the first code, which turns it on and returns ten recovery codes
**once** (only their hashes are stored). `Mfa::factors` lists what an account holds,
`remove_totp` removes the authenticator and its codes (refused with `MfaError::LastFactor`
when the policy requires one), and `regenerate_recovery_codes` replaces the codes.
**Each takes a `ChangeProof`**, which only `Mfa::authorize_change` makes: for an account
that has a factor it requires a second factor used lately (a recovery code counts), for the
first enrollment a recent sign-in, and for a pending enrollment under `Required` it allows
it. A handler that forgets the step-up does not compile. Each change moves the account's
session epoch on, so its *other* sessions end at their next request, and reseals the
current one. Each returns `Event`s with stable names (`mfa.totp.enrolled`, `mfa.totp.removed`,
`mfa.recovery_codes.issued`, `mfa.recovery_code.used`, `mfa.factor.unlocked`,
`mfa.challenge.passed`) for the app's audit log. **Email the account's owner** on a removal,
on a used recovery code, and on any event with `while_pending` set (a factor enrolled from a
pending sign-in, on a password alone). Ten wrong authenticator codes in a row lock it for 15 minutes
(`MfaError::Locked { until, just_locked }`, counted in the database; the answer that locked it
has an event, `err.locked_event(account_id)`, to email the owner about); a recovery code or
`Mfa::unlock_totp` (for staff) unlocks it at once. `Mfa::lockout(after, for_)` tunes both
(a practice that wants five codes and an hour, say), but cannot turn the lockout off: `after`
is clamped to 3..=100 (NIST SP 800-63B-4 caps consecutive failures at 100) and `for_` to
at least a minute.

```rust
use std::time::Duration;
use owt_accounts::mfa::Mfa;

let mfa = Mfa::new("Acme Health").lockout(5, Duration::from_hours(1));
assert_eq!(mfa.lockout_policy(), (5, Duration::from_hours(1)));
// Zero is not "off": the floor holds.
assert_eq!(Mfa::new("Acme").lockout(0, Duration::ZERO).lockout_policy(), (3, Duration::from_mins(1)));
```
 A `SharedThrottle`'s `on_lockout` hook gets the throttle key of a
second-factor lockout; `mfa::lockout_account(&lockout.account)` is the account id to email.

**The policy and the secret.** `MfaPolicy::Optional` challenges only accounts that
enrolled; `Required` is every account; `MfaPolicy::when(|a| a.is_staff)` is the accounts
the closure names. An account the policy requires, and without a factor, is sent to
enrollment and gets nothing else until it enrolls. Whoever knows its password can
enroll their own authenticator at that point, so the policy protects accounts that
have a factor from a stolen password, not a never-enrolled account from one: give new
accounts a one-time sign-in link, or have staff enroll them. The TOTP secret in
`account_totp.secret` lets whoever reads it make that account's codes for ever:
supply a `SecretSealer` that encrypts it with a key the database does not hold
(`owt-crypt`'s, say). The stored value carries a format byte and the sealer's key id, so
keys rotate (a secret sealed under an older id is opened with it and resealed at its next
use). The default, `Unsealed`, stores it in the clear, marked plain, and logs a warning the first time it seals or opens a
secret (not when `Mfa::new` runs, so a service that sets a real sealer never sees it); it is
for development, and a release build (no `debug_assertions`) refuses it: enrolling, and
signing in with a factor it stored, fail as a fault until a real sealer is set. A plain row is
accepted and sealed at its next use once one is, so adopting one later locks nobody out. Then turn `Mfa::accept_plaintext(false)` on once
none remain (`SELECT count(*) FROM account_totp WHERE get_byte(secret, 0) = 0` is 0): until
then anyone who can write to the table can plant a known secret in a plain row, which the
sealer's authentication would have stopped. A sealer must treat the key id it is handed as
untrusted input (a lookup, never a path).

```rust,no_run
use owt_accounts::mfa::{Mfa, MfaPolicy, SecretSealer};

struct Sealer; // wraps the app's `owt-crypt` key
impl SecretSealer for Sealer {
    // The id of the key `seal` uses now; stored with the ciphertext.
    fn key_id(&self) -> &str { "2026-10" }
    // `context` binds the ciphertext to the account's row: pass it as the associated data.
    fn seal(&self, plaintext: &[u8], context: &[u8]) -> anyhow::Result<Vec<u8>> {
        # let _ = context;
        Ok(plaintext.to_vec()) // encrypt here
    }
    // `key_id` names the key it was sealed under, which may be an older one.
    fn open(&self, key_id: &str, sealed: &[u8], context: &[u8]) -> anyhow::Result<Vec<u8>> {
        # let _ = (key_id, context);
        Ok(sealed.to_vec()) // and decrypt here
    }
}

# fn demo(pool: sqlx::PgPool) {
use axum::{Router, middleware::from_fn_with_state};
use owt_accounts::{Accounts, session::Data};

// Staff must use a second factor; everyone else may.
let mfa = Mfa::new("Acme Health")
    .sealer(Sealer)
    .policy(MfaPolicy::when(|account| account.is_staff));

// The layer that reads sessions holds every signature to it, wherever it came from.
let accounts = Accounts::new(pool, "/login")
    .reauth_at("/reauth")
    .enroll_at("/mfa/enroll")
    .require_mfa::<Data>(mfa);
let _app: Router = Router::new()
    .layer(from_fn_with_state(accounts, Accounts::load::<Data>));
# }
```

**Step-up.** The session records when the account last proved who it is, and when it last
used a second factor, tied to the account and epoch it signed in under. `Recent<SECS>`
is an extractor: the handler runs only if the proof is under `SECS` seconds old, and
otherwise the visitor is sent to `Accounts::reauth_at(path)` (`/reauth` by default) with
`?next=` set. `RecentMfa<SECS>` asks for a second factor in that time, for what must not
be done on a password alone. `require_recent` and `require_recent_mfa` are the same
check as a function returning a typed `StepUp` (never recorded, stale, no second factor)
for an app that answers in its own way. An account with no second factor gets
`StepUp::NoSecondFactor` from `RecentMfa` (under `require_mfa`) and is sent to
`Accounts::enroll_at(path)` (`/mfa/enroll`), not to a re-authentication that cannot help. A
session signed in by a way that records nothing (`session::sign_in`, a link, a provider)
counts as *unrecorded* until `mfa::mark_authenticated` stamps it (for the account the
session is signed in as, and only that), so step-up fails closed; it refreshes recency only,
and records no second factor, which the layer still demands of an account that has one. Call
it straight after a credential was checked, never as a keep-alive. `last_sign_in` is stamped
at the password by the older doors (`session::password_sign_in`, links, providers) and after
the second factor by `Mfa::password_sign_in`. The re-authentication page
calls `Mfa::begin_reauth` (the password, for an account that has one), then
`Mfa::challenge` if the account has a factor; both renew the times. Use it before
exporting records, changing or removing a factor or regenerating recovery codes,
changing the password or email, and break-glass access.

```rust,no_run
use std::time::Duration;
use owt_accounts::mfa::{Recent, RecentMfa, require_recent_mfa};
use owt_accounts::session::Data;
use owt_accounts::Signed;
use owt_web::session::Session;

// Ordinary sensitive action: signed in within the last 15 minutes.
async fn export(_: Recent<900>, Signed(me): Signed) -> String {
    format!("export for {}", me.username)
}

// Changing the factors: a second factor within the last 5 minutes.
async fn remove_authenticator(_: RecentMfa<300>, Signed(me): Signed) -> String {
    format!("removing the authenticator of {}", me.username)
}

// The same check, answered in the app's own way.
async fn break_glass(session: Session<Data>) -> Result<&'static str, &'static str> {
    require_recent_mfa(&session, Duration::from_secs(120)).map_err(|_| "re-authenticate")?;
    Ok("access granted and logged")
}
```

**Step-up for a group of routes.** `mfa::StepUpGate` is the same check as a middleware, so
every route under it is covered, including ones added later. For every request, reads
included, it checks who first (any signed-in account; `.staff()`; or `.role(ROLE)`; the
sign-in wall for an anonymous visitor and a 403 for anyone else), so the gate authorizes the
whole group. A change then needs the proof within the window (`.second_factor()` for
`RecentMfa`'s); reads (`GET`, `HEAD`, `OPTIONS`) need it too only with `.reads()`, for pages
whose content is itself sensitive. A redirect cannot repeat a `POST`,
so `?next=` names the page the change came from: `HX-Current-URL` for htmx, else the
`Referer`, each only when it is this site's (`owt_web::redirect::htmx_current_page`,
`redirect::referer_page`), else the request's path. The person re-authenticates, lands back
on the form and sends it again. An htmx request (not a boosted one) gets a 204 with
`HX-Redirect` and `Cache-Control: no-store` instead of the 303, so the re-authentication
page loads whole rather than into a fragment. Add the layer before `Accounts::load` (so it
runs after it); an app with its own session data names it with `.with_session::<MyData>()`
and `StepUpGate::<MyData>::guard`.

```rust,no_run
use std::time::Duration;
use axum::{Router, middleware::from_fn_with_state, routing::{get, post}};
use owt_accounts::mfa::StepUpGate;
use owt_accounts::session::Data;

// Everything under /staff is for staff only; every change also needs a second factor
// used in the last 5 minutes. Add `.reads()` to ask for it on page loads too.
let gate = StepUpGate::new(Duration::from_secs(300)).staff().second_factor();
let staff: Router = Router::new()
    .route("/staff/refunds", get(|| async { "refunds" }).post(|| async { "refunded" }))
    .layer(from_fn_with_state(gate, StepUpGate::<Data>::guard));
```

#### The second-factor pages

`owt_accounts::mfa::pages::MfaPages` mounts the pages the functions above need, so an app
does not write them: enrolling an authenticator (a QR code and the secret as text; the
first code turns it on and shows the recovery codes once), the sign-in challenge (a TOTP
code or a recovery code), step-up re-authentication that honours `?next=`, and a page to
see, remove or set up again the authenticator and make new recovery codes. It is built
like the accounts admin: the app supplies its layout as a `Chrome` closure (or an
`AsyncChrome` that awaits), the bodies are `owt-*` markup from `tailwind/owt.css`, and an
app with its own design implements `pages::Views` for the pages it draws itself (the view
models carry each form's URL; the fields are `code`, `recovery_code`, `password`,
`next`, and for passkeys `name`, `passkey_token` and `passkey_credential`).

| Route | Page |
|---|---|
| `GET /mfa` | the account's factors: set up, remove, set up again, new recovery codes |
| `GET, POST /mfa/challenge?next=` | the code a pending sign-in (`Next::Challenge`) waits for |
| `GET, POST /mfa/enroll?next=` | enrolling; also where `RecentMfa` sends an account with no factor |
| `POST /mfa/remove`, `/mfa/reenroll`, `/mfa/recovery-codes` | changes, each behind step-up |
| `GET, POST /reauth?next=` | step-up: the password (if the account has one) and a code or a passkey (if it has a factor) |
| `GET, POST /mfa/passkeys/add?next=` | names and creates a passkey, behind step-up (or for a pending enrollment); `passkeys` feature only |
| `POST /mfa/passkeys/{id}/rename`, `/mfa/passkeys/{id}/remove` | renames one; removes one, behind step-up |
| `GET /mfa/passkey.js` | the script the passkey buttons run (same origin: `script-src 'self'` allows it); `passkeys` feature only |

`MfaPages::at("/account/mfa")` and `.reauth_at("/account/confirm")` move them; tell
`Accounts::enroll_at` (`{base}/enroll`) and `Accounts::reauth_at` the same. What they hold
to: `?next=` is followed only when it is a path on this site (`https://evil.example`,
`//evil.example` and `/\evil.example` go to `/`); a change of factor needs a second factor
used within 15 minutes (`MfaPages::change_within`), and without one the person is sent to
`/reauth` and back; a provider's sign-in or a link never counts as that factor; every code,
the enrollment's first included, is charged to the app's throttle under a key of the
account's; every response is `no-store` and unframed; and a cross-origin `POST` is refused.
The `Event`s the operations return (and the lock event of the answer that locked the
authenticator) go to the app's `pages::Recorder` after the change: email the owner on the
ones the previous section names.

**What the app provides:** a real `SecretSealer` on its `Mfa` (`Mfa::sealer`, above; a
release build refuses `Unsealed`), its layout, its sign-in throttle (`Throttle`, or
`SharedThrottle` with the `redis` feature, shared with `Mfa::password_sign_in`), the
client's address (serve with `into_make_service_with_connect_info`, as `ClientIp` reads
it), and its own sign-in page, which redirects `Next::Challenge` to
`/mfa/challenge?next=…` and `Next::Enroll` to `/mfa/enroll?next=…`. Merge the routes
inside the session and accounts layers.

- **The sealer over `owt-crypt`.** Wrap an `owt_crypt::Sealer` for one scope, loaded once
  at start from the app's `LocalKek` keyring (`Crypt::sealer_max_age` set very long, since
  a `SecretSealer` cannot refresh it per request: a key rotation then takes effect at the
  next restart). `key_id` is the sealer's `version()` as text; `seal`/`open` use a `Field`
  built from `context`. Run `owt_crypt::migrate` before the runtime grants are applied
  (`grant_runtime`), like the accounts migrations.
- **Sign-in by link or provider.** A door other than `Mfa::password_sign_in` (a one-time
  link, as in link-only apps, or a provider) calls `Mfa::first_factor_passed` right after
  the credential checks out, and redirects as its `Next` says: it signs in and stamps the
  time of the sign-in, or makes the sign-in pending. A door that calls `session::sign_in`
  alone must follow it with `mfa::mark_authenticated`; without that stamp a link-only
  account has no recent sign-in, and can never enroll its first factor. Neither a link nor a
  provider ever satisfies
  `RecentMfa`: only a code entered on these pages does.

```rust,no_run
use std::sync::Arc;
use axum::Router;
use axum::middleware::from_fn_with_state;
use axum::response::{Html, IntoResponse, Response};
use owt_accounts::mfa::Mfa;
use owt_accounts::mfa::pages::{MfaPages, Page};
use owt_accounts::{Accounts, session::Data};
use owt_auth::throttle::Throttle;
use owt_web::session::Sessions;

# fn demo(pool: sqlx::PgPool, sessions: Sessions<Data>, mfa: Mfa, recorder: impl owt_accounts::mfa::pages::Recorder) {
let throttle = Arc::new(Throttle::default());

// The app's layout. An Askama layout escapes the title and embeds the body as it is.
let chrome = |page: Page<'_>| -> owt_web::Result<Response> {
    Ok(Html(format!("<title>{}</title><main>{}</main>", page.title, page.body)).into_response())
};
let pages = MfaPages::new(pool.clone(), mfa.clone(), Arc::clone(&throttle), chrome)
    .audit(recorder);

let accounts = Accounts::new(pool, "/login").require_mfa::<Data>(mfa);
let _app: Router = Router::new()
    // .route("/login", ...) — the app's own, calling Mfa::password_sign_in with `throttle`
    .merge(pages.routes())
    .layer(from_fn_with_state(accounts, Accounts::load::<Data>))
    .layer(from_fn_with_state(sessions, Sessions::layer));
# }
```

An app with its own session type adds `.session::<MySession>()`. Under
`MfaPolicy::Required` the last factor cannot be removed, and so cannot be set up again
here either: staff unlock a locked one (`Mfa::unlock_totp`).

#### Passkeys

A passkey (WebAuthn, through `webauthn-rs` 0.6 on RustCrypto, no OpenSSL) is a second
factor beside the authenticator app: an account may hold the authenticator and any number
of passkeys, any one of them answers the challenge and step-up, and a passkey satisfies
`RecentMfa` as a code does.

**Passkeys are a cargo feature of `owt-accounts`, `passkeys`, off by default.** Only an
app that offers them turns it on:

<!-- x-release-please-start-version -->
```toml
owt-accounts = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6", features = ["passkeys"] }
```
<!-- x-release-please-end -->

Without it `webauthn-rs` is neither built nor in the app's `Cargo.lock`, and with it
go serde_with's optional `chrono` (RUSTSEC-2026-0543, unmaintained), so an app that
offers no passkeys needs no such advisory in its `.cargo/audit.toml` on its
account. The build without the
feature is the build with it and no relying party: the passkey tables are migrated
all the same (an app may turn the feature on later without a migration), the factor
counts read them, the settings page still lists an account's passkeys for renaming and
removal (`Mfa::list_passkeys`, `Mfa::rename_passkey` and `Mfa::remove_passkey` stay),
and the view models keep their passkey fields, empty. What the feature adds is
`passkey::RelyingParty`, `Mfa::passkeys`, the registration and challenge ceremonies
(`Mfa::begin_passkey_registration`, `Mfa::finish_passkey_registration`,
`Mfa::begin_passkey_challenge`, `Mfa::challenge_passkey`), and the
`{base}/passkeys/add` and `{base}/passkey.js` routes of `MfaPages`. An app that turns
it on keeps both advisories ignored and says why: webauthn-rs only verifies
signatures, a public-key operation.

With the feature on, passkeys are still off until the app names its site:

| Variable | Production | Local development |
|---|---|---|
| `PASSKEY_RP_ID` | `example.com` (the domain; a passkey works only for the id it was made for, so pick it once) | `localhost` |
| `PASSKEY_ORIGIN` | `https://example.com` (several, comma-separated, each the id or a subdomain of it) | `http://localhost:3000` |
| `PASSKEY_RP_NAME` | the name an authenticator shows (the id if unset) | |

An origin is `https`, except `http://localhost` with any port, which browsers treat as
secure; so develop on `localhost`, not `127.0.0.1` or a LAN address. A configuration whose
origin is not the id or a subdomain of it fails at start with `RelyingPartyError`, which
names both. A browser answering from another origin (a site reached by a name the
variables leave out) is refused with `MfaError::PasskeyOrigin`, and the log says which
origin. Passkeys made against `localhost` do not work in production, and the reverse.

```rust,no_run
use owt_accounts::mfa::Mfa;
use owt_accounts::mfa::passkey::RelyingParty;

# fn demo() -> anyhow::Result<()> {
let mut mfa = Mfa::new("My App");
// From PASSKEY_RP_ID, PASSKEY_ORIGIN and PASSKEY_RP_NAME; None (off) when the id is unset.
if let Some(rp) = RelyingParty::from_env()? {
    mfa = mfa.passkeys(rp);
}
// Or in code:
let _local = RelyingParty::new("localhost", "http://localhost:3000")?.name("My App")?;
# Ok(()) }
```

With the relying party set, `MfaPages` does the rest: the settings page lists the
account's passkeys (rename, remove, add), the challenge and re-authentication pages show a
"Use a passkey" button beside the code fields, and the enrollment page offers a passkey
instead of an authenticator. The button runs `{base}/passkey.js` and needs JavaScript;
without WebAuthn it stays hidden and the codes remain. An app that draws its own pages
uses the functions:

- **Register:** `Mfa::begin_passkey_registration(pool, session, account, &proof)` (the
  `ChangeProof` of `authorize_change`, as for TOTP) returns a `Ceremony`: `options` for
  `navigator.credentials.create()` (`options_json()`) and an opaque `token`. Post the
  browser's answer (a `RegisterPublicKeyCredential`, as JSON) with the token and a name to
  `Mfa::finish_passkey_registration`.
- **Answer a challenge or step-up:** `Mfa::begin_passkey_challenge(pool, session, account)` (the
  pending account, or the one signed in on a re-authentication page; `None` when it has no
  passkey) and `Mfa::challenge_passkey(pool, limiter, session, ip, token, credential)`,
  which does everything `Mfa::challenge` does. For step-up, `begin_reauth` checks the
  password first, as it does before a code.
- **Manage:** `Mfa::list_passkeys`, `Mfa::rename_passkey` (a label: no step-up),
  `Mfa::remove_passkey` (behind a `ChangeProof`).

What holds:

- **The ceremony state stays on the server**, in `account_passkey_ceremonies`, bound to the
  account, the purpose and the session that began it (the SHA-256 of its id); the browser
  holds only the token. A ceremony answers once (its row is deleted as it is read), only in
  that session, and expires after five minutes. An answer for another account's ceremony,
  from another account's passkey, or with a token carried to another session (another
  browser, or a session signed in since) is refused (`MfaError::PasskeyExpired`), so begin
  and finish a ceremony with the same `Session`.
- **Recovery codes are per account, not per factor.** The first factor (a passkey or the
  authenticator) issues them; adding another keeps them; removing a factor keeps them while
  another remains, and the last factor takes them with it. `Factors::count` counts the
  authenticator and each passkey that is not disabled.
- **Removal is TOTP's rule:** behind step-up, and never the last usable factor under a
  required policy (`MfaError::LastFactor`); a disabled passkey is never that, so it can
  always be removed. Every change moves the session epoch on, so the
  account's other sessions end.
- **A counter that does not rise past the stored one is refused**
  (`MfaError::PasskeyCloned`), checked against the stored row when the answer arrives (not
  when the ceremony began): the credential may exist twice. A synced passkey reports no
  counter, so it is never refused for this. The passkey is disabled at once
  (`account_passkeys.disabled_at`, `PasskeyInfo::disabled_at`): it is no longer offered,
  accepted or counted as a factor (`Factors::passkeys` leaves it out,
  `Factors::passkeys_disabled` counts it), and the settings page shows it as "Disabled:
  suspected copy" with its Remove button. Every session of the account ends in the same
  transaction (its session epoch moves on, as at a password change), so a session the copy
  opened ends too; the owner signs in again with another factor or a recovery code.
  `MfaError::event` gives the audit event,
  `mfa.passkey.clone_suspected` (`MfaPages` records it), and the same event goes to the
  notifier below, to tell the owner. The other events are `mfa.passkey.enrolled`,
  `mfa.passkey.renamed`, `mfa.passkey.removed` and `mfa.challenge.passed` with
  `Event::passkey` naming the row.
- **A disabled passkey does not turn the second factor off.** An account whose only factor
  was the disabled passkey is still challenged while it has recovery codes left
  (`Factors::any`, and the layer's gate, count a disabled passkey with codes left), and
  signs in with a recovery code, then removes the copy and adds a new factor. With no codes
  left, what follows is the app's choice, `Mfa::after_suspected_copy` (below).
- **Passkey failures do not count toward `Mfa::lockout`.** That lockout protects six-digit
  codes, which can be guessed; a passkey answer is a signature over a fresh challenge, which
  cannot. Every passkey answer is still charged to the throttle (`Key::SecondFactor`) as a
  code is, and a suspected copy disables the passkey instead of locking the account.
- **Passkeys are counted whether or not they are on**, so turning `PASSKEY_RP_ID` off never
  lets a password alone through for an account that has one: it signs in with its
  authenticator or a recovery code until passkeys are on again.

The owner hears of a suspected copy through the notifier the app gives `Mfa`, wired to its
mailer (`owt-mail`, say). It is handed each event that warrants telling the owner, whichever
page or handler caused it, after the change is committed; a failure is logged at `error`
and changes nothing. Without one, the event is logged at `warn` and still returned.

```rust
use std::future::Future;
use std::pin::Pin;
use owt_accounts::mfa::{Event, Mfa, Notifier};

struct EmailOwner; // holds the app's mailer and pool

impl Notifier for EmailOwner {
    fn notify<'a>(
        &'a self,
        event: &'a Event,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            // Look up `event.account`'s email; send "a passkey on your account was
            // disabled" when `event.name()` is "mfa.passkey.clone_suspected", and how to
            // recover the account when it is "mfa.account.recovery_locked".
            let _ = (event.account, event.name(), event.passkey);
            Ok(())
        })
    }
}

let mfa = Mfa::new("My App").on_security_event(EmailOwner);
# let _ = mfa;
```

When a suspected copy leaves an account with no usable factor and no recovery code, the
app chooses what follows with `Mfa::after_suspected_copy`:

- **`AfterSuspectedCopy::LockUntilRecovery`, the default.** The disable records the lock on
  the account (`accounts.mfa_recovery_locked_at`, in migration 0011) in the same
  transaction as the disable and the epoch bump, so it survives restarts. Every sign-in is
  refused, by any door: `Mfa::password_sign_in` answers `Next::Locked` (send it to
  `{base}/challenge` as a challenge), and the layer holds a link, a provider or a password
  gate the same way, even without `require_mfa`. `MfaPages`' challenge route shows a page
  that says the account is locked pending recovery (`Views::locked`, `LockedView`: tell the
  person how the app recovers accounts). The notifier hears `mfa.account.recovery_locked`
  after `mfa.passkey.clone_suspected`; `Factors::recovery_locked` reads the state.
- **`AfterSuspectedCopy::AllowReenrolment`.** The account signs in on what remains: a
  password alone under an optional policy, a forced enrollment under a required one.

Whoever holds the copy may hold the password too, so the lock is the safer default. While
another factor or a recovery code remains, neither choice changes anything: the account is
challenged. A lock already recorded stands if the app later allows re-enrolment.

The app's recovery is its own: staff, or a flow that proves the owner by the app's own
means (identity documents, a call back to a number on file). Once it has, it calls
`Mfa::clear_recovery_lock(pool, account, actor)`, where `actor` is the member of staff or
the account itself. It returns the `mfa.account.recovery_lock_cleared` event for the audit
log (`None` if the account was not locked), tells the notifier, and the account then signs
in as one without a factor does, adding a new passkey or authenticator. Whoever holds the
copy may hold the password too, and the first sign-in after the lock clears is the one that
enrolls a factor: replace the password first (`store::set_password`, with one the owner
chose through the recovery), or turn password sign-in off and let the owner in by a link
or a provider the recovery proved.

```rust
use owt_accounts::mfa::{AfterSuspectedCopy, Mfa};

// The default: locked until recovery.
let strict = Mfa::new("My App");
// Opting in to re-enrolment instead.
let lenient = Mfa::new("My App").after_suspected_copy(AfterSuspectedCopy::AllowReenrolment);
# let _ = (strict, lenient);

async fn recover(mfa: &Mfa, pool: &sqlx::PgPool, account: i64, staff: i64) -> anyhow::Result<()> {
    if let Some(event) = mfa.clear_recovery_lock(pool, account, staff).await? {
        // Record `event.name()` in the app's audit log.
        let _ = event;
    }
    Ok(())
}
# let _ = recover;
```

#### Roles

Three tiers, and the third is the app's:

| Tier | Held by | Extractor |
|---|---|---|
| user | every active, signed-in account | `Signed` |
| staff | `accounts.is_staff` (`store::set_staff`) | `Staff` |
| a role the app declares | a row of `account_roles` (`roles::grant`), or staff too when the role is `held_by_staff()` | `roles::Holds<R>` |

A role is a constant in the app's code; the database holds only who has it (with who
granted it). `Account::roles` is read with the account on every request, so a revoked
role is refused at the holder's next request, without signing them out.

```rust,no_run
# async fn demo(pool: sqlx::PgPool, ada: owt_accounts::Account, boss: owt_accounts::Account) -> anyhow::Result<()> {
use owt_accounts::roles::{self, Holds, Named, Role};

/// May run a live session. Staff may too, without a grant.
pub struct Host;
impl Named for Host {
    const ROLE: Role = Role::new("host", "Host", "May run a live session.").held_by_staff();
}

async fn start_session(Holds(me, _): Holds<Host>) -> String { me.username } // others: 403

roles::grant(&pool, ada.id, &Host::ROLE, Some(boss.id)).await?; // `false` when already held
let _hosts = roles::holders(&pool, &Host::ROLE).await?; // active holders, staff included here
let _may_host = ada.holds(&Host::ROLE); // from the loaded account, no query
roles::revoke(&pool, ada.id, &Host::ROLE).await?;
// Page chrome, from a request's extensions: show the link only to hosts.
# let req: axum::extract::Request = axum::extract::Request::default();
let _show_host_link = roles::signed_in_holds(req.extensions(), &Host::ROLE);
# Ok(()) }
```

A role name is lower-case letters, digits and `_`, a letter first, and none of
`roles::RESERVED` (`user`, `staff`, `inactive`); `Role::new` checks it at compile time
(and is the only way to make a `Role`), and the table's `CHECK` on writes. A role the
app stops declaring keeps its rows, and `Account::holds` matches by name: the admin
shows such a role on the account's page so staff can revoke it, and a name declared
again later grants whatever it means then to whoever still holds it.
An app moving a boolean column onto a role (`can_host`, say) copies it in its own
migration: `INSERT INTO account_roles (account_id, role) SELECT id, 'host' FROM
accounts WHERE can_host`, then drops the column.

#### The accounts admin

`owt_accounts::admin` is the staff pages for accounts, mounted once: find (search by
username, email or the app's own columns; filter by staff, each role, or deactivated;
paged), create (username, email, staff, roles; no password), and change (email,
active, staff, each role; a generated password or a sign-in link, shown once; sign out
everywhere; remove a sign-in connection; turn password sign-in on or off; retire a
local identity). Lists show `admin::PER_PAGE` accounts a page.

An account with password sign-in off (a local or system account from
`identities::arrive_as`, say) carries a "Password sign-in off" badge in the list, and
its page says so and offers no password, only a button to turn it on. Turning it off
there removes the password and signs the account out everywhere, as
`store::set_password_sign_in` does. The page lists the account's local identities
(key, subject, when added and last used), each with a button that retires it through
`identities::forget_as`, which signs the account out everywhere too.

- **Who:** only `Staff` who used a second factor within `admin::STEP_UP` (15
  minutes) for every change (any `POST`): a member of staff without one is sent to
  the re-authentication page (`Accounts::reauth_at`), or to enrollment when the
  account has no factor under `require_mfa`, with `?next=` the account's page. Pages
  that only show still open on `Staff` alone. `Admin::step_up_within(window)` sets
  another window (whole seconds, at least one): shorter where the admin reaches money
  or clinical records, longer where staff work long sessions and a prompt every 15
  minutes costs more than it protects. `Admin::without_step_up()` turns the check
  off, so a staff session alone makes changes: for an app whose staff cannot enrol a
  factor yet, or that puts its own re-authentication in front of the admin. The
  risk is that anyone holding a staff session (a stolen cookie, an unlocked laptop)
  can reset passwords, issue sign-in links and grant staff access with nothing more
  asked, so `Admin::routes` warns once at startup. Either works with
  `Admin::session::<T>()` in any order, and the last of the two wins. Each change re-checks inside its
  transaction that its
  author is still active staff (locking both rows, so two staff removing each other at
  once cannot leave none). It refuses your own staff access, deactivating yourself,
  turning your own password sign-in off, retiring your own local identity, unlinking
  an account's last way in and a password for an account whose password sign-in is
  off.
- **From where:** the routes refuse a cross-origin `POST` themselves, with
  `owt_web::csrf::CrossOrigin`, whatever the app layers: `SameSite=Lax` alone lets a
  sibling subdomain post.
- **What a revocation takes:** a generated password, deactivation and "sign out
  everywhere" end every session and void the account's unused sign-in links (in the
  same statement); removing a sign-in connection, retiring a local identity and
  turning password sign-in off sign the account out everywhere too.
  A link is not issued to a deactivated account, and lives at most
  `admin::MAX_LINK_TTL` (24 hours), whatever `Admin::sign_in_links` asks.
- **What is kept:** every response is `no-store` and never framed, a refusal (a 403,
  a 404, a 422) included; a password or link is shown once; each change is logged at
  `info` with who made it and what changed.
- **What is recorded:** each change is an `admin::Event` (actor, account, an
  `EventKind`, a dotted `name()` such as `admin.password.reset`) handed to the app's
  `admin::Recorder` (`Admin::audit`) on the change's own transaction, so the change
  and its audit record commit together; a recorder that fails rolls the change back
  and answers 500. Without a recorder `Admin::routes` warns at startup. An app with
  its own session type names it with `Admin::session::<T>()`, where the step-up
  proof is read.

```rust,no_run
use std::pin::Pin;
use owt_accounts::admin::{Admin, Event, Recorder};
use owt_audit::{ActorKind, Event as AuditEvent};

/// The admin's changes, into the audit chain, in the change's transaction.
struct Audited;

impl Recorder for Audited {
    fn record<'a>(
        &'a self,
        conn: &'a mut sqlx::PgConnection,
        event: &'a Event,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let audit = AuditEvent::new(ActorKind::Account, event.actor.to_string(), event.name(), "account")
                .resource_id(event.account.to_string());
            owt_audit::record_in(conn, &audit).await?;
            Ok(())
        })
    }
}
# fn demo(pool: sqlx::PgPool, chrome: fn(owt_accounts::admin::Page<'_>) -> owt_web::Result<axum::response::Response>) {
let _admin = Admin::new(pool, "/staff/accounts", chrome).audit(Audited);
# }
```

The app gives it a layout and, optionally, its roles, a sign-in-link route, a link
to its own page about each account (what the admin does not show: a nickname, what
they own) and a search of its own columns. The layout is a `Chrome` (a closure from
`Page` to a response, as below) or, where it reads something per page before it
wraps the body (an inbox count, the viewer's display name), an `admin::AsyncChrome`:
a type whose `page` returns a boxed future borrowing the `Page`, awaited by the admin.
`policies::AsyncChrome` is the same for the policy pages. Every `Chrome` is an
`AsyncChrome` too, so a layout that awaits nothing changes nothing.

```rust,no_run
use std::pin::Pin;
use axum::response::{Html, IntoResponse, Response};
use owt_accounts::admin::{AsyncChrome, Page};

struct Shell { pool: sqlx::PgPool }

impl AsyncChrome for Shell {
    fn page<'a>(&'a self, page: Page<'a>) -> Pin<Box<dyn Future<Output = owt_web::Result<Response>> + Send + 'a>> {
        Box::pin(async move {
            let unread: i64 = sqlx::query_scalar("SELECT count(*) FROM inbox WHERE account_id = $1")
                .bind(page.me.id)
                .fetch_one(&self.pool)
                .await?;
            // The app's Askama layout escapes the title and embeds the body as it is.
            Ok(Html(format!("<title>{}</title><nav>{unread}</nav>{}", page.title, page.body)).into_response())
        })
    }
}
# fn demo(pool: sqlx::PgPool) {
let _admin = owt_accounts::admin::Admin::new(pool.clone(), "/staff/accounts", Shell { pool });
# }
```

`Admin::search` names what it searches (the box reads "Username, email or nickname")
and gets the trimmed term, never an empty one; it answers the ids of the accounts it
matches, which the list shows with
the username and email matches, once each, under the same filters, order and pages.
An id with no account is ignored. Bind the term, never format it into SQL (and in a
`LIKE` its `%` and `_` are wildcards; `strpos` takes it as text). When it fails, the
admin logs the error at `warn` and lists the username and email matches alone, saying
so on the page.

```rust,no_run
# fn demo(pool: sqlx::PgPool, accounts: owt_accounts::Accounts) {
# use owt_accounts::roles::{Named, Role};
# pub struct Host;
# impl Named for Host { const ROLE: Role = Role::new("host", "Host", "May run a live session."); }
use askama::Template;
use axum::response::{Html, IntoResponse};
use owt_accounts::admin::{Admin, Body, Page};

// The app's shell around the admin's body: its own Askama layout, which escapes the
// title (an account's username, which its owner chose) and embeds the body, already
// escaped by the admin, as it is. Never `format!` the title into HTML. The request's
// extensions hold what the layout reads (session, nonce, account), and its `uri` is
// the page's own (`/staff/accounts?q=ada`), not the nested router's stripped path.
#[derive(Template)]
#[template(source = "<!doctype html><title>{{ title }}</title><main>{{ body }}</main>", ext = "html")]
struct Shell<'a> { title: &'a str, body: Body }
let chrome = |page: Page<'_>| -> owt_web::Result<axum::response::Response> {
    let html = Shell { title: page.title, body: page.body }.render().map_err(|e| owt_web::Error::Internal(e.into()))?;
    Ok(Html(html).into_response())
};
let profiles = pool.clone();
let admin = Admin::new(pool, "/staff/accounts", chrome)
    .roles(&[Host::ROLE])
    .sign_in_links(std::time::Duration::from_secs(86_400), |token| {
        format!("https://myapp.example/login/link/{token}") // the app's `links::redeem` route
    })
    .more("Profile", |a| format!("/staff/profiles/{}", a.id))
    // A second factor within 5 minutes for each change (default 15); or
    // `.without_step_up()`, which warns at startup.
    .step_up_within(std::time::Duration::from_secs(300))
    .search("nickname", move |term| {
        let pool = profiles.clone();
        async move {
            let ids: Vec<i64> = sqlx::query_scalar(
                "SELECT account_id FROM profiles WHERE strpos(lower(nickname), lower($1)) > 0",
            )
            .bind(term)
            .fetch_all(&pool)
            .await?;
            Ok(ids)
        }
    });
let _app: axum::Router = axum::Router::new()
    .merge(admin.routes()) // at /staff/accounts; `Staff` only, same-origin posts only
    .layer(axum::middleware::from_fn_with_state(accounts, owt_accounts::Accounts::load::<owt_accounts::session::Data>));
# }
```

Its markup (`admin::Tailwind`, the default) carries only `owt-*` classes from
`tailwind/owt.css` (buttons, tables, badges, checkboxes), so it takes the app's tokens
with no CSS of the app's. A test here fails if a template names a class the stylesheet
lacks.

**Its words** are `admin::Words`: what staff are called, the headings, hints, buttons,
badges, filters and the one-line outcomes, English (`Words::ENGLISH`) unless the app
passes its own to `Admin::words`. Build them from the English with struct update
syntax, so a word added later needs nothing from the app; a `{what}`, `{name}`,
`{username}`, `{lifetime}` or `{n}` in a sentence stands for what the admin fills in. The
view models carry the words (`ListView::words`, and the others'), so an app's own
`Views` draws its markup with the same ones, and `Words::duration` writes a lifetime
in them.

```rust,no_run
use owt_accounts::admin::{Admin, Words};
# fn demo(pool: sqlx::PgPool, chrome: fn(owt_accounts::admin::Page<'_>) -> owt_web::Result<axum::response::Response>) {
let words = Words {
    staff: "Team",
    staff_hint: "May use the team pages, this one included. Removing it signs the account out.",
    staff_hint_new: "May use the team pages, this one included.",
    cannot_remove_own_staff: "You cannot take away your own team access.",
    ..Words::ENGLISH
};
let admin = Admin::new(pool, "/staff/accounts", chrome).words(words);
# let _: axum::Router = admin.routes();
# }
```

An app with another design system draws the pages itself: it implements
`admin::Views` and passes it to `Admin::views`. Each method gets a page's view model
(`ListView`, `NewView`, `AccountView`: what the page shows, the URLs its links and
forms use, and on each type's docs the fields its forms post) and answers the body,
which the app's `Chrome` then wraps as before. A method left out draws the `owt-*`
page. The routes, the staff check, the cross-origin refusal, the locking, the
refusals and the log stay in the admin whatever the markup: a page that leaves out
the "Staff" box on your own account is the app's choice, and a post that takes it
away is still refused.

The body is embedded as it is, so render the view models only through a template
Askama escapes HTML in: a file ending `.html`, or a `source` with `ext = "html"`.
Usernames, emails and provider labels are their owners' text; a `.txt` or `.md`
template, `escape = "none"` or a `|safe` prints them as markup on a staff page. If
the app's account page fails while showing a new password or sign-in link (already
made, and shown once), the admin logs the error and shows it on the `owt-*` page
instead.

```rust,no_run
use askama::Template;
use axum::http::request::Parts;
use owt_accounts::admin::{Body, ListView, Views};
use owt_web::ui::Kind; // what each pager item is, for the `match` below

#[derive(Template)]
#[template(source = r#"<table class="pf-table">
{% for r in v.rows %}<tr><td><a href="{{ r.href }}">{{ r.username }}</a></td>
<td>{% for b in r.badges %}<span class="pf-label">{{ b.text }}</span>{% endfor %}</td></tr>
{% endfor %}</table>
{% if v.pagination.pager.is_paginated() %}<nav class="pf-pagination" aria-label="Pages">
{% for i in v.pagination.items() %}{% match i.kind %}
{% when Kind::Previous %}<a href="{{ i.href }}" rel="prev">Previous</a>
{% when Kind::Next %}<a href="{{ i.href }}" rel="next">Next</a>
{% when Kind::Current %}<span aria-current="page">{{ i.label }}</span>
{% when Kind::Gap %}<span aria-hidden="true">…</span>
{% when _ %}<a href="{{ i.href }}">{{ i.label }}</a>{# a page link, and whatever kind comes later #}
{% endmatch %}{% endfor %}</nav>{% endif %}"#, ext = "html")]
struct AccountList<'a, 'b> { v: &'a ListView<'b> }

struct MyViews;

impl Views for MyViews {
    // The request's extensions hold the locale, nonce and session, as for `Chrome`.
    fn list(&self, _request: &Parts, view: &ListView<'_>) -> owt_web::Result<Body> {
        Body::render(&AccountList { v: view })
    }
    // `new_account` and `account` likewise, from `NewView` and `AccountView`.
}
# fn demo(pool: sqlx::PgPool, chrome: fn(owt_accounts::admin::Page<'_>) -> owt_web::Result<axum::response::Response>) {
let admin = owt_accounts::admin::Admin::new(pool, "/staff/accounts", chrome).views(MyViews);
# let _: axum::Router = admin.routes();
# }
```

**Testing your templates.** With `owt-accounts`' `test-util` feature in the app's
dev-dependencies (`owt-accounts = { git = "…", tag = "…", features = ["test-util"] }`
under `[dev-dependencies]`, beside the plain one under `[dependencies]`),
`ListView::example()`, `NewView::example()` and `AccountView::example()` are filled-in
view models: every field holds a value, with one of each badge, a notice, a secret, a
refused email, a declared and an undeclared role, a connection and a local identity,
so a template that prints every field is exercised with no database and no sign-in.
A username in them holds a `<`, so a template that stops escaping fails its test.
Render each page through the app's `Views` and snapshot the body with
`owt_test::golden`, or assert on it:

```rust
use axum::http::Request;
use owt_accounts::admin::{AccountView, ListView, NewView, Views};
# struct MyViews;
# impl Views for MyViews {}

let parts = Request::get("/staff/accounts").body(()).unwrap().into_parts().0;
let list = MyViews.list(&parts, &ListView::example()).unwrap();
assert!(list.to_string().contains("ada"));
let _new = MyViews.new_account(&parts, &NewView::example()).unwrap();
let account = MyViews.account(&parts, &AccountView::example()).unwrap();
assert!(account.to_string().contains("correct-horse-battery-staple")); // the secret shown once
```

#### Site policies

`owt_accounts::policies` tracks which version of each of the app's policies (its
terms, its privacy notice) each account has agreed to. It asks again when one
changes. The app declares the documents and writes their text, and supplies its
layout as for the admin. The tables come from the `owt_accounts_policies` migration
(above), and they start empty.

- **Versions:** staff write a draft, preview it and publish it. Publishing numbers
  it (1, 2, 3… per document), fixes its text for good (a trigger refuses any change)
  and records the SHA-256 of that text. A document with no published version is
  not asked for.
- **The gate:** a signed-in account that has not accepted the current version of
  each document is sent to the page that asks (`/agree?next=…`) before any other
  page. This includes an account just made through a provider, and someone already
  signed in when a new version is published. Only a document load is sent (a `GET`
  made for a `Sec-Fetch-Dest: document` or, from a browser that sends no such
  header, asking for `text/html`; an htmx request only when it is a boosted
  navigation, which swaps in a whole page), so what a page loads for itself (an
  image, a script, a fetch), a socket, a stream or a fragment is never interrupted,
  nor a non-browser client that asks for no HTML. If the database can't say, the
  request goes through.
  The gate reads
  the account loaded for the request and caches nothing in the session, so a second
  person signing in on the same browser is asked for themselves.
- **The page that asks** shows only what is outstanding. For a document agreed to
  before, it shows the version agreed to and what changed (the draft's summary,
  required to publish any version after the first). It records exactly the versions
  it showed: if one is published while the person reads, they are asked again.
- **What is kept:** each account's latest acceptance per document, and an
  append-only record of every acceptance (version, hash, time, address, browser).
  An older version stays on record (at `/{slug}/v/{n}`) while it is somebody's
  latest acceptance. `policies::prune` removes the rest; run it on a schedule, or
  from the staff pages.
- **Where:** each document at `/{slug}` (or below a prefix, `documents_at`), the
  page that asks at `/agree` (`agree_at`), and the staff pages wherever `admin`
  puts them. They carry only `owt-*` classes and refuse a cross-origin `POST`
  themselves. With `sign_out`, the page that asks also offers a button posting to the
  app's sign-out route, for someone who would rather not agree.

```rust,no_run
# fn demo(pool: sqlx::PgPool, accounts: owt_accounts::Accounts) {
use askama::Template;
use axum::middleware::from_fn_with_state;
use axum::response::{Html, IntoResponse};
use owt_accounts::policies::{self, Document, Page, Policies};

#[derive(Template)]
#[template(source = "<!doctype html><title>{{ title }}</title><main>{{ body }}</main>", ext = "html")]
struct Shell<'a> { title: &'a str, body: owt_accounts::admin::Body }
let chrome = |page: Page<'_>| -> owt_web::Result<axum::response::Response> {
    let html = Shell { title: page.title, body: page.body }.render().map_err(|e| owt_web::Error::Internal(e.into()))?;
    Ok(Html(html).into_response())
};
// `TERMS` is at /terms and `PRIVACY` at /privacy; an app may declare others.
let cookies = Document::new("cookies", "Cookie Policy");
let policies = Policies::new(pool, chrome, &[policies::TERMS, policies::PRIVACY, cookies])
    .admin("/staff/policies") // staff only
    .agreement("I have read and agree to these, and I am at least 13 years old.")
    .exempt(&["/static/", "/ws/"]) // never sent to the page that asks
    .client_ip(owt_web::client_ip::Source::ForwardedFor { proxies: 1 }); // the address recorded
let _app: axum::Router = axum::Router::new()
    .merge(policies.routes())
    // Inside the accounts layer, which loads the account the gate reads, and what the
    // account accepted in the same query: the gate adds no query per request.
    .layer(from_fn_with_state(policies, Policies::gate))
    .layer(from_fn_with_state(accounts, owt_accounts::Accounts::load::<owt_accounts::session::Data>));
# }
```

The first versions can be published from the staff pages, or in code (a one-off
command, a seed) with the same functions the staff pages use. `accept` records an
acceptance outside the page that asks, for a seeded account for example:

```rust,no_run
# async fn demo(pool: sqlx::PgPool, seeded: &[i64]) -> anyhow::Result<()> {
use owt_accounts::policies::{self, Draft};
let draft = policies::draft(&pool, "terms", Draft {
    title: "Terms of Service",
    effective_date: "2026-10-16",
    summary: "",
    body_markdown: "## Using the site\n\n…",
}, None).await?;
let v1 = policies::publish(&pool, draft.id).await?.expect("a draft with text");
for &id in seeded {
    policies::accept(&pool, id, &[v1.id], None, Some("seed")).await?;
}
let removed = policies::prune(&pool).await?; // nightly: versions nobody holds
# let _ = removed; Ok(()) }
```

Each replica keeps the current versions for 30 seconds (`refresh`). A version
published from the staff pages is asked for at once on that replica, and on others
within that time.

**Their words and markup** are the app's to give. `policies::Words` holds every word of
the pages everyone reads (a document and the page that asks), English unless the app
passes its own to `words`, built from `Words::ENGLISH` with struct update syntax; a
sentence's `{n}`, `{date}` and `{version}` go wherever the language puts them, and a
linked `{version}` stays a link. `dates` formats the `YYYY-MM-DD` dates those pages
show. An app with a design of its own implements `policies::Views`: each method
(`document`, `agree`, `admin_list`, `admin_form`) gets the page's view model, with
its URLs worked out and its words, and answers the body its `Chrome` wraps. The
methods default to the Tailwind pages (`policies::Tailwind`), so it overrides only
what it draws, and the staff pages stay in English unless it draws them. With the
`test-util` feature, each view model has an `example()` for the app's tests of its
templates.

```rust,no_run
# fn demo(policies: owt_accounts::policies::Policies) {
use axum::http::request::Parts;
use owt_accounts::admin::Body;
use owt_accounts::policies::{DocumentView, Views, Words};

#[derive(askama::Template)]
#[template(source = r#"<article class="prose"><h1>{{ v.version.title }}</h1>
<p>{{ v.date }}</p>{{ v.body }}</article>"#, ext = "html")]
struct Doc<'a, 'b> { v: &'a DocumentView<'b> }

struct Mine;
impl Views for Mine {
    fn document(&self, _: &Parts, view: &DocumentView<'_>) -> owt_web::Result<Body> {
        Body::render(&Doc { v: view }) // an .html template: it escapes the title
    }
}

let _policies = policies
    .views(Mine)
    .documents_at("/legal") // /legal/terms, /legal/terms/v/2
    .sign_out("/logout") // "Sign out instead" on the page that asks
    .words(Words { agree: "Accepter et continuer", ..Words::ENGLISH })
    .dates(|d: &str| d.split('-').rev().collect::<Vec<_>>().join("/")); // 01/10/2026
# }
```

### Sign-in with a provider

`owt_accounts::social` is the whole "Continue with Google" feature: the start,
callback and remove routes, their configuration, the sign-in buttons and the
connections list. The app writes no OAuth handler. It supplies four things:
credentials and its public URL (environment), a registration at each provider, a
session type that can hold a sign-in in progress, and two pages that embed the
pieces (its sign-in page and a settings page).

It keeps who signed in and nothing the provider granted. An app that calls the
provider's APIs as the person gets the tokens from its hooks (`on_arrival` and
`on_connect`, under "3. Wiring the app") and stores them itself. An app that needs
other routes writes its own callback over `oauth::Client::complete_with_tokens` (see
"Authentication"), then hands the identity to `identities::arrive` (or `arrive_in`,
to keep the tokens in the same transaction) or `link` as `social` does. Like
`social`'s, such a callback takes the pending sign-in out of the session first and answers every
failure after that, the database's included, with a redirect, never a 5xx: a 5xx
seals no session change, so the pending sign-in would outlive the callback that was
meant to use it up.

**What it does, and refuses:**

- A person is the provider's key plus its subject, never an email (see "Accounts").
  A first sign-in creates an account when `Welcome { create: true }`; otherwise it
  is turned away with `?social=unknown`.
- The start and remove are `POST` forms: layer the app's `CrossOrigin` around them
  (below). The pending sign-in (state, PKCE verifier, where to land) lives in the
  session and is used up by the first callback, whatever it brings, so a replayed or
  forged callback lands on `?social=expired` and so does the real one after it. It
  lapses after `social::PENDING_FOR` (10 minutes) and finishes only in the session
  it began in: one begun on a shared browser before its owner signed in (which
  replaces the session's id) finishes nothing. Sessions are sealed cookies, so a
  copy of the cookie made while a sign-in was pending still holds it; within those
  10 minutes such a copy is a stolen session, which can sign in as its owner anyway.
  And someone at an unlocked browser already signed in who starts a sign-in there
  can, for those 10 minutes, send its owner a link that signs the browser in to
  the starter's account: hands on a signed-in browser are beyond what this guards.
- A callback for one provider cannot finish a sign-in begun with another. `next` is
  followed only when it is a path on this site, and dropped when longer than
  `social::MAX_NEXT` bytes (it rides in the session cookie, which a browser drops
  past about 4 KB). Signing in cycles the session id.
- Connecting a provider (`connect=1` on the start form) needs a session signed in
  within the last 15 minutes (`SocialSignIn::connect_within`; older lands on
  `?social=sign-in-again`, so the sign-in page must let a signed-in person sign in
  again), checked when it starts and again when it comes back, and links only to the
  account that began it, even if someone else signs in on the browser meanwhile. A
  session that is not fresh therefore cannot quietly add a provider that outlives a
  password reset. Remove never removes the last way in,
  and never another account's connection (404).
- An identity linked to a deactivated account signs nobody in and creates nothing:
  `?social=unknown`.
- Every outcome redirects with `?social=<code>`, to the sign-in page or, for a
  connect or remove, the connections page; a database failure in the callback is
  logged at error level and lands on `?social=failed`. `social::outcome` turns the code into a
  message for `owt_web::ui::Alerts`.

#### 1. Configuration

`Providers::from_env(callback)` reads these at start and fails start-up, naming the
variable, when one is wrong (a credential in `PUBLIC_BASE_URL` is left out of the
message). A deployment never discovers a typo at a user's first sign-in.
`Providers::from_values(lookup, callback)` reads the same names through `lookup`
instead of the environment: a secrets manager, or a test.

| Variable | Required | Value |
|---|---|---|
| `PUBLIC_BASE_URL` | when any provider is set | The origin people reach the site at, exactly: `https://myapp.example`. No path, query, fragment or credentials, and no trailing slash (one is trimmed). `https` only, except `http://localhost:<port>`, `http://127.0.0.1:<port>` or `http://[::1]:<port>` for development. Behind a CDN or the OpenShift router, this is the public host, not the pod's. |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | both or neither | From the Google Cloud console (below). Neither: no Google button. |
| `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET` | both or neither | From the Discord developer portal. |
| `TWITCH_CLIENT_ID`, `TWITCH_CLIENT_SECRET` | both or neither | From the Twitch developer console. |

With no provider configured, `Providers` is empty: start and callback answer 404
(remove still answers, as for an account with no connections) and the buttons render
nothing, so one build serves a deployment with and without sign-in by
provider. Blank values count as unset. Setting one variable of a pair is an error.

An OpenID Connect issuer (Keycloak, an Entra tenant) is added in code, with its
issuer URL and endpoints from its discovery document
(`<issuer>/.well-known/openid-configuration`). Its identities are keyed by the
issuer, so pointing `sso` at a different realm later starts a fresh set of
identities rather than mixing two realms' users. The issuer and endpoints must be
`https` (`oidc` refuses others), and every sign-in must bring an ID token from that
issuer for this client. An app configuring providers without the environment uses
`Providers::new(public_base_url, callback)` and `.with(…)` for each:

```rust,no_run
# fn demo() -> anyhow::Result<()> {
use owt_accounts::social::{Providers, DEFAULT_CALLBACK};
use owt_auth::oauth;

let issuer = "https://sso.example/realms/staff";
let providers = Providers::from_env(DEFAULT_CALLBACK)?.with(
    oauth::oidc("sso", "Staff SSO", issuer,
        &format!("{issuer}/protocol/openid-connect/auth"),
        &format!("{issuer}/protocol/openid-connect/token"),
        &format!("{issuer}/protocol/openid-connect/userinfo"))?,
    owt_runtime::env::required("SSO_CLIENT_ID")?,
    owt_runtime::env::required("SSO_CLIENT_SECRET")?,
)?;
# let _ = providers; Ok(()) }
```

**The callback path** is `/auth/{provider}/callback` (`social::DEFAULT_CALLBACK`).
An app whose providers are already registered with another path passes that instead
(`"/accounts/{provider}/login/callback/"`), so existing registrations keep working;
it must start with `/` and name `{provider}` once, with no other capture, wildcard,
query or fragment. Start and remove are always
`/auth/{provider}/start` and `/auth/connections/{id}/remove`.

#### 2. Registering at each provider

Each provider needs the **redirect URI** exactly as the app sends it:
`PUBLIC_BASE_URL` followed by the callback path with the provider's id, for example
`https://myapp.example/auth/google/callback`. `Providers::redirect_uri("google")`
prints it. Scheme, host, port, path and trailing slash must all match, or the
provider refuses with "redirect_uri_mismatch" before the person sees a consent
screen. Register one URI per environment (production, staging,
`http://localhost:8000/...` for development), or one client per environment.

| Provider | Where | What to set |
|---|---|---|
| Google (id `google`) | Google Cloud console → APIs & Services → Credentials → Create credentials → OAuth client ID | Application type **Web application**. **Authorized redirect URIs**: the redirect URI above. The OAuth consent screen needs the `openid`, `.../auth/userinfo.profile` and `.../auth/userinfo.email` scopes (the app asks for `profile email`), and must be **published** (not "Testing") for people outside the test-user list. |
| Discord (id `discord`) | discord.com/developers → Applications → your app → OAuth2 | **Redirects**: the redirect URI. Copy the client id and reset to get the secret. Scopes requested: `identify email`. |
| Twitch (id `twitch`) | dev.twitch.tv/console → Applications → Register | **OAuth Redirect URLs**: the redirect URI (Twitch allows `http` only for `localhost`). Category: Website Integration. **Client type: Confidential** (a public client gets no secret). Scope requested: `user:read:email`. |
| OIDC issuer (id of your choice) | The issuer's admin console (Keycloak: Clients → Create) | A **confidential** client with the authorization-code ("standard") flow. **Valid redirect URIs**: the redirect URI. PKCE method **S256** allowed. Scopes: `openid profile email`. |

The client secret belongs in a secret store, never in the repository or the image.
It is never logged: `oauth::Client`'s `Debug` leaves it out.

#### 3. Wiring the app

```rust,no_run
# use std::time::Duration;
# async fn demo(pool: sqlx::PgPool, key: cookie::Key) -> anyhow::Result<()> {
use axum::{Router, middleware::from_fn_with_state};
use owt_accounts::identities::Welcome;
use owt_accounts::social::{self, Providers, SocialSignIn, DEFAULT_CALLBACK};
use owt_accounts::Accounts;
use owt_auth::oauth;
use owt_web::csrf::CrossOrigin;
use owt_web::headers::Csp;
use owt_web::session::Sessions;

let providers = Providers::from_env(DEFAULT_CALLBACK)?; // fails start-up on bad config
// Configure fully before `routes()`: the routes keep the configuration they were made with.
let social = SocialSignIn::new(pool.clone(), oauth::http_client()?, providers, Welcome { create: true, ..Welcome::default() })
    .sign_in_page("/login")                  // failures land here with ?social=
    .connections_page("/account/connections") // connects and removals land here
    .after_sign_in("/")                      // when the form gave no `next` on this site
    .connect_within(Duration::from_mins(15)) // how recent a sign-in a connect needs
    // The pending sign-in's window, `connect_within` and the ID token's expiry read
    // this clock: the one the app's `Sessions::with_clock` has (a ManualClock in tests).
    .with_clock(owt_time::SystemClock);

// The start form's redirect goes to the provider: allow its origin in form-action.
let mut form_action = vec!["'self'".to_owned()];
form_action.extend(social.providers().form_action_sources());
let _csp = Csp::new().directive("form-action", &form_action.join(" "));

// Session data that can hold a sign-in in progress: `social::Data`, or the app's
// own type implementing `social::Social` (below). Lax cookies (the default) are
// required: the provider's redirect back is a cross-site navigation, and a Strict
// cookie would not come with it. A `__Host-` name keeps a sibling subdomain from
// planting a cookie of its own for these paths.
let sessions: Sessions<social::Data> =
    Sessions::new(key, "__Host-session", Duration::from_secs(14 * 86_400), true);
let app: Router = Router::new()
    .merge(social.routes::<social::Data, ()>()) // merge: the paths are absolute
    .layer(from_fn_with_state(Accounts::new(pool, "/login"), Accounts::load::<social::Data>))
    .layer(from_fn_with_state(sessions, Sessions::layer))
    // Outermost: a cross-origin POST (a sibling subdomain is same-site, so Lax
    // cookies come with it) is refused before it reaches start or remove.
    .layer(from_fn_with_state(CrossOrigin::new(), CrossOrigin::layer));
# let _ = app; Ok(()) }
```

An app with its own session type adds one field and the trait:

```rust
use owt_accounts::mfa::{MfaSession, State};
use owt_accounts::session::{Signature, Signed};
use owt_accounts::social::{Social, Started};

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
struct MySession {
    #[serde(flatten)]
    signed: owt_accounts::session::Data,
    #[serde(rename = "o", default, skip_serializing_if = "Option::is_none")]
    started: Option<Started>,
    // ...the app's own fields
}
impl Signed for MySession {
    fn signature(&self) -> Option<Signature> { self.signed.signature() }
    fn set_signature(&mut self, s: Option<Signature>) { self.signed.set_signature(s) }
    fn on_sign_in(&mut self) { self.signed.on_sign_in() }
}
// A provider's sign-in is recorded here as a recent sign-in (`Recent`), never as a
// second factor (`RecentMfa` takes the app's own TOTP or a recovery code).
impl MfaSession for MySession {
    fn mfa(&self) -> &State { &self.signed.mfa }
    fn mfa_mut(&mut self) -> &mut State { &mut self.signed.mfa }
}
impl Social for MySession {
    fn started(&self) -> Option<&Started> { self.started.as_ref() }
    fn set_started(&mut self, s: Option<Started>) { self.started = s }
}
```

**The two pages** embed the pieces; the app writes the rest of each page.
`?social=` codes are shown with `outcome`:

```rust,no_run
# async fn demo(social: owt_accounts::social::SocialSignIn, me: owt_accounts::Account, info: owt_web::request::RequestInfo) -> anyhow::Result<()> {
// Sign-in page: `{{ alerts }}` and `{{ buttons }}` in its template.
let flashes: Vec<_> = owt_accounts::social::outcome(info.query_value("social")).into_iter().collect();
let _alerts = owt_web::ui::Alerts { flashes: &flashes };
let next = info.query_value("next").unwrap_or("");
let _buttons = social.buttons(next); // "Continue with Google", one form each

// Settings page (behind `Signed`): `{{ alerts }}` and `{{ connections }}`.
let _connections = social.connections(me.id).await?; // each with Remove, then "Connect …"
# Ok(()) }
```

A page in another language passes the words: `{provider}` stands for the provider's
name. `outcome` is English; such an app shows each of `social::CODES` in its own words,
and a test of its own can check it has them all.

```rust,no_run
# async fn demo(social: owt_accounts::social::SocialSignIn, me: owt_accounts::Account) -> anyhow::Result<()> {
use owt_accounts::social::{ButtonWords, CODES, ConnectionWords};

let _buttons = social.buttons("/es/inicio").words(ButtonWords {
    continue_with: "Continuar con {provider}",
    connect: "Conectar {provider}",
});
let _connections = social.connections(me.id).await?.words(ConnectionWords {
    none: "Aún no hay conexiones.",
    provider: "Proveedor",
    account: "Cuenta allí",
    actions: "Acciones",
    remove: "Quitar",
    connect: "Conectar {provider}",
});

// The app's own messages, one per code.
fn mensaje(code: &str) -> Option<&'static str> {
    Some(match code {
        "connected" => "Conectado.",
        // …one arm per code in `CODES`
        _ => return None,
    })
}
let _missing: Vec<_> = CODES.iter().filter(|c| mensaje(c).is_none()).collect();
# Ok(()) }
```

**An app with a design of its own** draws the buttons and the table itself:
`SocialSignIn::views` takes a `social::Views` whose `buttons` and `connections`
answer from a view model (`ButtonsView`, `ConnectionsView`: each form's action, the
provider's name, its label in the page's words, `next`, whether it connects), and
`{{ buttons }}` and `{{ connections }}` then print the app's markup. Both default to
the Tailwind forms (`social::Tailwind`). `Buttons::view` and `Connections::view`
hand the same view model to a template that draws them in place. Either way the
routes check what is posted.

```rust,no_run
# fn demo(social: owt_accounts::social::SocialSignIn) {
use owt_accounts::admin::Body;
use owt_accounts::social::{ButtonsView, Views};

#[derive(askama::Template)]
#[template(source = r#"{% for b in v.buttons %}<form method="post" action="{{ b.action }}">
{% if !v.next.is_empty() %}<input type="hidden" name="next" value="{{ v.next }}">{% endif %}
<button class="btn btn-{{ b.provider|lower }}">{{ b.label }}</button></form>{% endfor %}"#, ext = "html")]
struct Providers<'a, 'b> { v: &'a ButtonsView<'b> }

struct Mine;
impl Views for Mine {
    fn buttons(&self, view: &ButtonsView<'_>) -> owt_web::Result<Body> {
        Body::render(&Providers { v: view })
    }
}
let social = social.views(Mine);
let _sign_in = social.buttons("/games"); // `{{ buttons }}` draws Mine's forms
# }
```

**The app's own code at each arrival:** `on_arrival` runs after the account is found
or created and before the session is signed in, with the account, whether this
sign-in created it, the provider's id, and the tokens the provider granted
(`Arrived::tokens`, an `oauth::Tokens`). It is for what every new account gets (a
profile, a default setting), the app's own sign-in bookkeeping, and keeping the
tokens of an app that calls the provider's APIs as the person. An error is
logged and signs nobody in: the person lands on the sign-in page with the `failed`
outcome. An account it created stays, and arrives with `created` false next time, so
set-up that must happen should also be done where it is found missing later.
Connecting a provider signs nobody in and does not call it. A second `on_arrival`
replaces the first. To unit-test a hook, build its argument with `Arrived::new`
(account, created, provider), and `.with_tokens(oauth::Tokens::bearer("…"))`.

`on_connect` is the same for connecting a provider to the signed-in account, after
the identity is linked, with the account, the provider's id and the tokens
(`Connected`; `Connected::new(account, provider)` in a test): a person who signed
up with a password hands the app a provider's tokens here. An error is logged and
lands on the connections page with `failed`; the identity stays linked, and the
next sign-in with it brings fresh tokens to `on_arrival`.

```rust,no_run
# fn demo(
#     social: owt_accounts::social::SocialSignIn, pool: sqlx::PgPool,
#     seal: fn(&owt_auth::oauth::Tokens) -> String,
# ) {
let social = social.on_arrival(move |arrived| {
    let pool = pool.clone();
    async move {
        if arrived.created {
            sqlx::query("INSERT INTO profiles (account_id) VALUES ($1) ON CONFLICT DO NOTHING")
                .bind(arrived.account.id)
                .execute(&pool)
                .await?;
        }
        // Sealed by the app (with the expiry as an instant: the lifetime is relative),
        // never in the clear. Each sign-in replaces what the last one granted.
        sqlx::query("INSERT INTO provider_tokens (account_id, sealed) VALUES ($1, $2)
                     ON CONFLICT (account_id) DO UPDATE SET sealed = EXCLUDED.sealed")
            .bind(arrived.account.id)
            .bind(seal(&arrived.tokens))
            .execute(&pool)
            .await?;
        Ok(())
    }
});
# let _ = social; }
```

#### 4. Deploying

- **OpenShift:** keep the credentials in the app's environment Secret, `myapp-env`
  ("The app's environment" under "Commands, CI, releases and deployment"), with
  `PUBLIC_BASE_URL` beside them, listed in `env.env` for `env.sh`, which makes the
  Secret and patches a changed key, and restart to read them:

  ```sh
  # env.env: GOOGLE_CLIENT_ID=@env, GOOGLE_CLIENT_SECRET=@env, PUBLIC_BASE_URL=https://...
  read -rs GOOGLE_CLIENT_SECRET && export GOOGLE_CLIENT_SECRET   # not in argv or history
  deploy/openshift/env.sh --apply
  oc rollout restart deployment/myapp
  ```

- **Development:** the app's `.env` (which `just` loads) holds
  `PUBLIC_BASE_URL=http://localhost:8000` and a development client's credentials,
  registered with `http://localhost:8000/auth/<provider>/callback`. Sessions there
  need `secure: false` in `Sessions::new`, since the browser will not send a `Secure`
  cookie over `http`.
- **Before going live,** for each provider: sign in, sign out, connect a second
  provider from settings, remove it, and confirm the browser lands where expected each
  time.

#### Troubleshooting

| Symptom | Cause |
|---|---|
| The provider says `redirect_uri_mismatch` (or "invalid redirect") | The registered URI differs from `Providers::redirect_uri(id)`: scheme, host, port, path or trailing slash. Check `PUBLIC_BASE_URL` against the address bar. |
| Every sign-in lands on `?social=expired` | The session cookie did not survive the trip: `PUBLIC_BASE_URL`'s host differs from the one the person started on (`www.` or not), the cookie is `Secure` over `http`, the session layer is not around the routes, or the cookie was made `SameSite=Strict`. |
| Pressing the button does nothing; the console shows a `form-action` violation | The CSP's `form-action` lacks the provider's origin: add `form_action_sources()`. |
| `?social=failed` | The code exchange or user-info request failed: a wrong secret, a Twitch client that is not Confidential, or the provider unreachable. The server log has a `warn` naming the provider. |
| `?social=unknown` | `Welcome { create: false }` and no account is linked to that identity, or the linked account is deactivated. The person signs in another way and connects the provider from settings. |
| Connect always lands on `?social=sign-in-again` | The session began longer ago than `connect_within`; the person signs in again first. If it repeats right after signing in, the sign-in page is not signing a signed-in person in again (it redirects them away instead). |
| Start-up fails naming a variable | A pair half-set, `PUBLIC_BASE_URL` missing or not an `https` origin, a callback path without `{provider}` (or with another capture), or an OIDC issuer or endpoint that is not `https`. |

### Field encryption

`owt-crypt` encrypts the columns that hold health or other sensitive data, so the
database, its backups and its replicas hold only ciphertext. Each tenant (a
*scope*) has its own AES-256 data keys, stored only wrapped by a key-encryption key
(KEK). A value is sealed with XChaCha20-Poly1305, and its associated data binds it to
its `Field`: scope, table, column and row. A ciphertext copied into another row, column
or tenant does not decrypt there.

**Ciphertext format.** `format (1 byte) || key version (u32, big-endian) || nonce ||
sealed bytes (plaintext + 16-byte tag)`. Format `0x02`, which every seal writes, is
XChaCha20-Poly1305 with a random 24-byte nonce; format `0x01` is AES-256-GCM with a
random 12-byte nonce, which `owt-crypt` only reads. The format byte is in the
associated data and picks the cipher, so a value relabelled as the other format does
not open. The same data keys serve both, so values sealed before format `0x02` keep
opening with no migration; `reencrypt` and `reencrypt_column` seal them again as
`0x02` (a value under the current key in format `0x01` counts as not yet moved). A
release that writes `0x02` must be on every replica before the first `0x02` value is
read: a build that knows only `0x01` refuses it as `CryptError::Malformed`.
`owt_crypt::format` has the parser (`Sealed::parse`, `Format`).

```rust,no_run
use std::sync::Arc;
use owt_crypt::kek::{KekProvider, LocalKek};
use owt_crypt::{Crypt, Field};

# async fn demo(pool: sqlx::PgPool, note_id: &str) -> anyhow::Result<()> {
owt_crypt::migrate(&pool).await?;

// Production: the YubiHSM (below). Everywhere else: a software keyring.
let kek: Arc<dyn KekProvider> = Arc::new(LocalKek::from_env("MYAPP_KEK")?);
let hardware = owt_runtime::env::flag("MYAPP_REQUIRE_HARDWARE_KEK", false)?;
let crypt = Crypt::new(pool.clone(), kek).require_hardware_kek(hardware)?;
if hardware {
    // No key may still be wrapped by a software KEK (a chain's old provider, say).
    crypt.check_keys_hardware().await?;
}

// The row id is the app's, made before the insert (a UUID), and never changes.
let field = Field::new("practice-3", "notes", "body", note_id);
let sealed: Vec<u8> = crypt.encrypt_str(&field, "Reports sleeping better.").await?;
sqlx::query("INSERT INTO notes (id, tenant, body) VALUES ($1, $2, $3)")
    .bind(note_id).bind("practice-3").bind(&sealed)
    .execute(&pool).await?;

// Decrypted values are zeroized when dropped.
let body = crypt.decrypt_string(&field, &sealed).await?;
# let _ = body; Ok(()) }
```

Store ciphertexts as `bytea`. A value's row reference must be known before the
insert and never change: an id the app makes (a UUID as text), not a sequence the
database assigns on insert.

**Length padding.** A ciphertext is its plaintext's length plus a fixed overhead, so
a short value tells itself apart from a long one (a three-character diagnosis code
from a five-character one). For a field where that matters, seal it padded: the
plaintext is padded to a multiple of a bucket (`Padding::DEFAULT`, 64 bytes, or
`Padding::new(n)`) inside the AEAD, ISO/IEC 7816-4 style (`0x80`, then zeros), as
format `0x03`. Every value whose length falls in one bucket has a ciphertext of one
length; a value on a boundary takes the next bucket. `decrypt` and `Sealer::open`
remove the padding, and the format byte (in the associated data) says it is there,
so a padded value relabelled as unpadded, or the reverse, does not open. Unpadded
seals are unchanged; `reencrypt` keeps a padded value padded, at the same length.
A build without format `0x03` refuses such a value as `CryptError::Malformed`: roll
the release out everywhere before sealing padded.

```rust,no_run
use owt_crypt::{Crypt, Field, Padding};
# async fn demo(crypt: Crypt, sealer: owt_crypt::Sealer) -> anyhow::Result<()> {
let field = Field::new("practice-3", "diagnoses", "code", "4b2e");
let sealed = crypt.encrypt_str_padded(&field, "F32.1", Padding::DEFAULT).await?;
let other = sealer.seal_str_padded(&field, "F33.40", Padding::DEFAULT)?;
assert_eq!(sealed.len(), other.len());
assert_eq!(&*crypt.decrypt_string(&field, &sealed).await?, "F32.1");
# Ok(()) }
```

**Equality search.** A blind index is HMAC-SHA256 of the value under the tenant's
index key (not its data key), stored beside the ciphertext and searched instead of
it. It shows which rows hold equal values, so index only what must be found by
exact match (an email, a record number), never free text, and normalize first:

```rust,no_run
# async fn demo(pool: sqlx::PgPool, crypt: owt_crypt::Crypt) -> anyhow::Result<()> {
let email = "Ann@Example.com".trim().to_lowercase();
let idx = crypt.blind_index("practice-3", "patients", "email", email.as_bytes()).await?;
let found: Option<String> = sqlx::query_scalar("SELECT id FROM patients WHERE tenant = $1 AND email_idx = $2")
    .bind("practice-3").bind(&idx[..])
    .fetch_optional(&pool).await?;
# let _ = found; Ok(()) }
```

**Rotation.** `crypt.rotate(scope, Purpose::Data)` adds a data key version: new
values use it, old ones still decrypt, and `reencrypt_column` moves a column onto it
in batches, beside live writes (each row is updated only if it still holds the value
read). Rotating the index key changes every index: search with
`blind_index_candidates` (`= ANY($1)`) until the column's indexes are recomputed. A
KEK rotation touches no data: put the new KEK first (a keyring entry, or a
`KekChain` of the new provider and the old) and run `rewrap`, which wraps every data
key under the new KEK, checking that each rewrapped key unwraps to the same bytes
before replacing the old; then retire the old one. Rotating to a new HSM wrap key is
a new object id, so a new KEK id: chain the two providers and rewrap.

```rust,no_run
use owt_crypt::{Column, Purpose, Scope};
# async fn demo(crypt: owt_crypt::Crypt) -> anyhow::Result<()> {
crypt.rotate("practice-3", Purpose::Data).await?;
let column = Column { table: "notes", id: "id", column: "body", scope: Scope::Column("tenant") };
let moved = crypt.reencrypt_column(&column, 500).await?;
let rewrapped = crypt.rewrap().await?; // after a KEK change
# let _ = (moved, rewrapped); Ok(()) }
```

```rust,no_run
use std::sync::Arc;
use owt_crypt::Crypt;
use owt_crypt::kek::{KekChain, KekProvider};
use owt_crypt::yubihsm::YubiHsmKek;

# async fn demo(pool: sqlx::PgPool, password: &str) -> anyhow::Result<()> {
// Rotating from wrap key 0x0064 to 0x0065: the new one wraps, the old one still unwraps.
let old: Arc<dyn KekProvider> = Arc::new(YubiHsmKek::http("127.0.0.1", 12345, 0x0002, password.as_bytes(), 0x0064)?);
let new: Arc<dyn KekProvider> = Arc::new(YubiHsmKek::http("127.0.0.1", 12345, 0x0002, password.as_bytes(), 0x0065)?);
let crypt = Crypt::new(pool, Arc::new(KekChain::new(new, vec![old])));
crypt.rewrap().await?;
// Nothing may stay under a software KEK in production: alarm on a non-empty list.
assert!(crypt.software_wrapped_keys().await?.is_empty());
# Ok(()) }
```

`reencrypt_column` returns a `Reencrypted` (non-exhaustive) with `moved`, `failed`,
`no_key` and `complete`. A row that does
not decrypt (malformed, an older key version shredded, refused) is listed in `failed`
by id and skipped, and the job stops after 10,000 failures or a pass that moves
nothing (a trigger or policy swallowing the update, or live writers winning every
race), so a bad row cannot wedge it. Rows whose scope has no data key cannot be
visited at all: they are counted in `no_key`, not listed. Those two stops, and any
`no_key`, return `complete: false`:
retire an old key version only after a run that is `complete` with nothing in
`failed`, never on `moved: 0` alone. A KEK id no provider knows aborts the job with an
error. A data key seals with random 192-bit nonces, so the number of seals per key
is not a limit (a repeated nonce is expected only after about 2^96 seals): rotate data
keys for a suspected leak or a policy, not for a nonce budget. Two concurrent `rotate`
calls may each add a version; that is harmless.

**Synchronous sealing.** `encrypt` and `decrypt` are `async`, because they may ask the
database or the KEK for a key. Code that cannot `.await` (serde and template paths,
`FromRow` decoding) uses a `Sealer`: `crypt.sealer(scope).await?` loads and unwraps the
scope's current data key, every older data key version and every index key version
once, and `seal`, `open`, `blind_index` and `blind_index_candidates` (for `= ANY($1)`
during an index rotation) are then plain functions. Load it once per request or
job and pass it down. Its ciphertexts and blind indexes are exactly `Crypt`'s, so the
two read each other's values, and a `Sealer` clones cheaply. It refuses a `Field` of
another scope with `CryptError::Invalid`.

```rust,no_run
use owt_crypt::{Crypt, CryptError, Field};

# async fn demo(crypt: Crypt, note_id: &str) -> anyhow::Result<()> {
let sealer = crypt.sealer("practice-3").await?;

// Synchronous from here on.
let field = Field::new("practice-3", "notes", "body", note_id);
let sealed: Vec<u8> = sealer.seal_str(&field, "Reports sleeping better.")?;
let body = sealer.open_string(&field, &sealed)?;
let idx = sealer.blind_index("patients", "email", b"ann@example.com")?;
# let _ = (body, idx);

// A long-lived sealer reloads when told it is stale.
let sealer = match sealer.seal(&field, b"x") {
    Err(CryptError::Stale(_)) => sealer.refresh(&crypt).await?,
    _ => sealer,
};
# let _ = sealer; Ok(()) }
```

A `Sealer` is a snapshot, so it has rules. After `rotate` or `shred` on the same
`Crypt` (or a clone) it is stale: `seal` and `blind_index` return `CryptError::Stale`,
so a new value never uses an old key (`blind_index_candidates` refuses too, as the
sealer may lack the new index version), while `open` still reads old ciphertexts. After
a shred it refuses everything with `CryptError::Shredded`. A rotation or shred on
*another replica* is invisible to this process, so every `Sealer` also has a maximum
age, `Crypt::sealer_max_age` (by default `cache_ttl`, five minutes, counted from
before the load starts): past it, every
method, `open` included, returns `Stale`, which bounds how long a replica misses a
rotation or keeps opening a shredded scope. `open` of a version made after loading
returns `CryptError::NotLoaded`. In each case `sealer.refresh(&crypt).await?` (or
`crypt.sealer(scope)`) loads a new one; `sealer.is_stale()` asks without trying.
A `Sealer` shares its keys with the key cache: a key is zeroized when its last holder
drops, the last clone of every sealer holding it and its cache entry (expired, or
`forget_keys`). Its `Debug` shows no key.

**Shredding.** `crypt.shred(scope)` deletes a tenant's keys and records a tombstone
in `owt_crypt_shredded`, in one transaction, so everything encrypted for the tenant is
unreadable and the scope can never get keys again (the tombstone is permanent, so a
shredded scope id is never reusable: do not shred ids the app recycles) (`encrypt` and `rotate` fail with
`CryptError::Shredded`). Each `Crypt` caches unwrapped keys for `cache_ttl` (default
five minutes, `Crypt::new(..).cache_ttl(Duration::from_secs(60))`), so another
replica can still decrypt for up to that long after a shred, or notice a `rewrap`:
the TTL is the shred latency, and a shorter one asks the HSM more often. Shredding
does not reach WAL archives, replicas, logical-decoding slots or backups; they hold
the wrapped keys until they expire, so set their retention with that in mind.

**The software KEK** (`LocalKek`) is for development, CI and staging: a keyring of
`name:base64key` entries, the current first, from an environment variable
(`LocalKek::from_env`) or a mounted file (`from_file`). Make an entry with
`LocalKek::generate_entry("2026-10")`; to rotate, put a new entry first, deploy, run
`rewrap`, then drop the old entry. Anyone who can read the variable can read every
key it wraps, so production sets `require_hardware_kek(true)` and starts only with a
hardware KEK. `require_hardware_kek` checks the current KEK only: a `KekChain` from a
software KEK to an HSM passes it while rows are still software-wrapped. So production
runs `require_hardware_kek(true)` and then `crypt.check_keys_hardware().await?` at
start-up, which fails while any stored key is wrapped by a KEK that is not hardware
(`software_wrapped_keys()` lists those ids). Treat a non-empty list after `rewrap` as
an alarm.

**The YubiHSM KEK** (feature `yubihsm`). The KEK is an AES-256-CCM wrap key inside
a YubiHSM 2 on the node (the YubiHSM 2 FIPS model where FIPS 140-2 validation is required, which adds restrictions on algorithms and authentication keys); it never leaves the device. Data keys are sent to it
to be wrapped and unwrapped, and unwrapped keys are cached in memory (zeroized when
dropped) for `cache_ttl`, so the HSM is asked once per key per interval. The app reaches it through
`yubihsm-connector` on the node (HTTP, `127.0.0.1:12345` by default) or USB, with an
authentication key that has only the `wrap-data` and `unwrap-data` capabilities over
the wrap key's domain, never the factory default key. `YubiHsmKek` refuses, at start,
a wrap key that is not AES-256-CCM, lacks `wrap-data` or `unwrap-data`, or has
`export-wrapped` or `import-wrapped`, and wraps and unwraps 32 random bytes as a
self-test, so a wrongly provisioned authentication key fails at startup. It also
refuses an authentication key that holds `export-wrapped`, `import-wrapped`,
`put-wrap-key`, `generate-wrap-key` or `delete-wrap-key`. An unwrap is `Refused` only
when the device reports the message as invalid or unauthentic; connection, session
and every other device error are `Unavailable`. These checks are unit-tested against
`MockHsm` and a fake device; `tests/it/yubihsm.rs` runs them against real hardware when
`OWT_YUBIHSM_CONNECTOR` is set:

```rust,no_run
use std::sync::Arc;
use owt_crypt::kek::KekProvider;
use owt_crypt::yubihsm::YubiHsmKek;

# fn demo() -> anyhow::Result<()> {
let password = owt_runtime::env::required("MYAPP_HSM_PASSWORD")?;
// Authentication key 0x0002, wrap key 0x0064; checks the wrap key at startup.
let kek: Arc<dyn KekProvider> = Arc::new(YubiHsmKek::http("127.0.0.1", 12345, 0x0002, password.as_bytes(), 0x0064)?);
# let _ = kek; Ok(()) }
```

Provision once, with Yubico's `yubihsm-shell`, on an offline machine: an AES-256-CCM
wrap key (`aes256-ccm-wrap`) with the capabilities `wrap-data`, `unwrap-data` and
`exportable-under-wrap` (for the backup, below), and an authentication key for the
app with `wrap-data` and `unwrap-data` only, and without `export-wrapped`. Change or
delete the factory authentication key. `exportable-under-wrap` stays on the KEK only
while a backup copy is being made.

**Backup and disaster recovery.** The wrap key exists only inside HSMs, so losing the
HSM without a second copy loses every key it wraps, and so all encrypted data.
Before production holds any, keep a second YubiHSM 2, offline and in a safe away
from the node, holding the same wrap key under the same object id (so the KEK id,
`yubihsm:0x0064`, matches):

0. Create the app's authentication key on the backup HSM as well, with the same id
   and password (and capabilities and domains): authentication keys are not exported,
   and without it the backup cannot be used.
1. Put the same *transport* wrap key on both devices (`yubihsm-shell`, `put wrapkey`):
   key material generated on the offline machine, imported into each HSM as a wrap key
   with `export-wrapped` and `import-wrapped`, and with *delegated* capabilities that
   include `exportable-under-wrap`, `wrap-data` and `unwrap-data` (the ceiling on what
   it may carry; without `exportable-under-wrap` the KEK cannot be exported again on
   the next rotation). The transport key itself needs no `wrap-data` or `unwrap-data`.
   Then destroy the material, or keep it as split custody: key shares held by
   different officers.
2. Export the KEK from the primary under the transport key (`get wrapped`) and
   import it on the backup (`put wrapped`). The KEK leaves an HSM only encrypted.
3. Test the backup: plug it into a staging node, point a staging app at a copy of
   production's `owt_crypt_keys`, and decrypt a known value. Repeat after every KEK
   rotation, which needs the same export to the backup.

To recover, move the backup HSM to the replacement node, start its connector, and
start the app; nothing in the database changes.

### Object storage

`owt-storage` keeps files (recordings, documents, images) in an S3-compatible bucket:
one inside the cluster (MinIO, or OpenShift Data Foundation's object gateway, through
`Storage::s3_in_cluster`), Cloudflare R2, Backblaze B2, or MinIO in development. Objects that hold health data
are **encrypted in the app** before they leave it, under a fresh content key per
object that `owt-crypt` seals for the tenant and the object's key. The bucket, its
replicas and anyone holding its credentials see only ciphertext.

```rust,no_run
use std::time::Duration;
use owt_storage::{S3Config, Storage};

# async fn demo<R: tokio::io::AsyncRead + Unpin + Send>(crypt: owt_crypt::Crypt, upload: R) -> anyhow::Result<()> {
let storage = Storage::s3(&S3Config {
    endpoint: owt_runtime::env::required("MYAPP_S3_ENDPOINT")?, // https://s3.us-west-004.backblazeb2.com
    bucket: owt_runtime::env::required("MYAPP_S3_BUCKET")?,
    region: owt_runtime::env::required("MYAPP_S3_REGION")?,
    access_key_id: owt_runtime::env::required("MYAPP_S3_KEY_ID")?,
    secret_access_key: owt_runtime::env::required("MYAPP_S3_SECRET")?,
})?
.encrypted(crypt);

// A recording of any length, from the request body: encrypted 1 MiB at a time into
// a multipart upload before anything reaches the bucket.
let bytes = storage.upload_sealed("practice-3", "recordings/7f3a.webm", upload).await?;

// Read it back (it refuses an object altered, truncated, or copied to another key).
let audio = storage.get_sealed("practice-3", "recordings/7f3a.webm").await?;

// Gone, and checked gone.
storage.delete_verified("recordings/7f3a.webm").await?;

// Non-sensitive files: a short-lived URL the browser reads directly.
let url = storage.presign_get("public/logo.png", Duration::from_mins(10)).await?;
# let _ = (bytes, audio, url); Ok(()) }
```

- **Encrypted format.** A header (magic, format, chunk size, the sealed content key,
  a nonce prefix), then 1 MiB chunks, each AES-256-GCM sealed with the header as
  associated data and a nonce of the prefix, the chunk's index and a last-chunk flag
  (the STREAM construction). Any edited byte, a chunk dropped from the end, swapped
  chunks, or the object copied under another key or tenant fails to open.
  `download_sealed` streams into a writer and writes each chunk only once it
  authenticates; on an error, discard what it wrote. A reader rejects any chunk size
  but the writer's.
- **Rotating data keys.** The sealed content key is in the header, and the header is
  every chunk's associated data, so an object cannot move to a newer `owt-crypt`
  data-key version without being rewritten. `storage.reencrypt(scope, key)` does that:
  it streams the object through `download_sealed` into `upload_sealed` at the same key
  (the object's key is part of what the content key is bound to, so a copy from a
  temporary key would not open), replacing it only after the last chunk verified. Run
  it per object after `rotate` and `reencrypt_column`, before retiring an old version.
  Readers see the old version until the replacement lands. Hold an app-level lock on
  the key (no concurrent writer) while it runs: it checks the object's size and etag
  before and just before completing and fails with `StorageError::Conflict` on a
  change, but a store's multipart completion has no `If-Match`, so only the lock closes
  the race. The plaintext passes through a 1 MiB in-process pipe that is not zeroized
  when freed.
- **Size limit.** Uploads use 5 MiB parts and a multipart upload has at most 10,000, so
  an object is limited to about 48 GiB; a larger limit needs a larger part size.
- **Health data streams through the app.** Upload it with `upload_sealed` straight
  from the request body, so it is encrypted before it touches storage, and serve it
  with `download_sealed` into the response. Presigned URLs are for data that may sit
  in the bucket as it is.
- **Presigned URLs** live at most `MAX_PRESIGN` (an hour) and move bytes between the
  browser and the bucket without passing through the app, so the app cannot encrypt
  them. **Not for health data:** the pattern below leaves plaintext in the bucket
  until it is sealed. For other large uploads, the browser `PUT`s to a presigned URL
  under an `incoming/` prefix and the app then calls
  `seal_uploaded(scope, "incoming/…", "files/…")`, which encrypts it into its final key
  and deletes the upload, verified. Give
  `incoming/` a lifecycle rule that expires objects after a day, so an upload never
  sealed does not linger. A presigned URL is only as reachable as the endpoint it
  signs: for an in-cluster bucket, sign against the endpoint browsers reach (a Route
  to the gateway), not the Service name. A presigned URL limits neither size nor content type, and
  stays valid until its TTL ends even after the object is sealed and deleted, so
  whoever holds it can upload plaintext again: keep upload TTLs to minutes, use an
  unguessable key per upload, and seal after the URL has expired. A zero TTL is
  refused.
- **Use an unversioned bucket for anything `delete_verified` must remove.** Verified
  deletion deletes, then requires a `HEAD` of 404. On an unversioned bucket (the
  default for MinIO, ODF and R2) that 404 means the bytes are gone. On a versioned
  bucket a delete only *hides* the object: its bytes stay recoverable with the
  bucket's credentials, the 404 proves nothing, and no S3-API call `owt-storage`
  makes can delete a specific version. So keep media and presigned uploads in a bucket
  with versioning and Object Lock off, and check that setting when the bucket is
  made.
- **Backups on Backblaze B2.** B2 buckets are versioned by default. When a backup
  of the bucket (or of anything holding ciphertext) goes to B2, give that bucket the
  lifecycle rule "keep only the last version" (`daysFromHidingToDeleting: 1`), and
  count deletions as complete only after the backup's own retention ends: B2 applies
  lifecycle rules about once a day, so a hidden object stays recoverable for at least
  a day and up to about two.
- **Interrupted uploads.** A failed `upload_sealed` aborts its multipart upload, but a
  dropped future (a client disconnect, a timeout) leaves an incomplete one that is
  billed and invisible to listing. Give the bucket the lifecycle rule "abort incomplete
  multipart uploads after 1 day".
- **Configuration.** The endpoint is `https`; plain `http` is accepted only for the IP
  literals `127.0.0.1` and `[::1]`, not the name `localhost`; an in-cluster Service over
  plain `http` uses `Storage::s3_in_cluster`. `S3Config`'s `Debug`
  redacts the secret.
- **Verified deletion** deletes, then requires the store to answer that the object is
  gone, which proves deletion on an unversioned bucket only (above).
- `Storage::from_store` takes any `object_store` store: `InMemory` in tests, a
  directory in development (neither presigns).

### Outgoing email

`owt-mail` sends an app's email (sign-in links, invitations, notices) through one
handle, `Mail`, kept in the app's state. The transport comes from the environment:

| Variables | Transport |
|---|---|
| `MAIL_URL=smtps://user:pass@host:465` (TLS) or `smtp://user:pass@host:587` (STARTTLS, required), and `MAIL_FROM` | any provider's SMTP relay, through lettre |
| `RESEND_API_KEY` and `MAIL_FROM` | Resend's HTTP API |
| `SES_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `MAIL_FROM` (`AWS_SESSION_TOKEN`, `SES_ENDPOINT` optional) | SES's v2 `SendEmail`, signed with SigV4 |
| `MAIL_URL=memory:` | the outbox: kept in memory, delivered to nobody |
| none of them | what the app passes: `Unconfigured::Off` (nothing is sent; `send` answers `Delivery::NotConfigured`) or `Unconfigured::Outbox` (the outbox, logging each text so a workstation reads its links from the log: **never in production**, where it writes live sign-in links and personal data to the log) |

SMTP credentials never travel in plaintext. `smtps://` is TLS from the first byte;
`smtp://` is STARTTLS, required (lettre itself reads a bare `smtp://` as plaintext,
so owt-mail adds `?tls=required`), and a relay that doesn't offer STARTTLS fails the
delivery. A local mail catcher (Mailpit and the like) takes `smtp://host:1025?tls=none`,
with no credentials or credentials towards `localhost`, `127.0.0.1` or `::1` only.
`tls=opportunistic`, which falls back to plaintext, and any other `tls` value fail
start-up; `Smtp::tls` answers which `SmtpTls` mode a transport uses.

Two transports configured at once fail start-up, as do a `MAIL_FROM` that is not an
address and a `MAIL_URL` lettre can't read (the error never quotes the URL, which
carries the relay's password). Each delivery, over SMTP or HTTP, is bounded by
`DEFAULT_TIMEOUT` (10 s).
Every recipient is parsed as one mailbox and a subject may not hold a line break, so
no caller's input becomes a header. An `Email`'s `Debug` shows its subject only.

```rust,no_run
use owt_mail::{Delivery, Email, Mail, MailAllow, Unconfigured};

# async fn demo(link: &str) -> anyhow::Result<()> {
let mut mail = Mail::from_env(Unconfigured::Off)?;
// A demo deployment mails only its testers.
if let Some(list) = owt_runtime::env::var("MYAPP_MAIL_ALLOW") {
    mail = mail.allow_only(MailAllow::parse(&list)?);
}
// A deployment that sends sign-in links refuses to start without delivery.
anyhow::ensure!(mail.delivers() || !owt_runtime::env::flag("MYAPP_REQUIRE_MAIL", false)?, "set MAIL_URL, RESEND_API_KEY or SES_REGION");

let email = Email::new("Ana <ana@example.com>", "Your sign-in link", format!("Sign in: {link}"))
    .with_html(format!("<p><a href=\"{link}\">Sign in</a></p>"));
if mail.send(&email).await? == Delivery::NotConfigured {
    tracing::warn!("no email sent: mail isn't configured");
}
# Ok(()) }
```

`send` fails with `Error::Address` or `Error::Header` for input it refuses,
`Error::Refused` for an address off the allowlist, `Error::Rejected` when the
provider answered no, and `Error::Unreachable` when it could not be reached in time.
A transport of the app's own implements `Mailer`; `Mail::new` takes it.

**Errors never carry an address, so log them whole.** A refusal's text and `Debug`
hold the HTTP status (or SMTP reply code) and the provider's machine error code
only: `ses refused the message (400 MessageRejected)`, `resend refused the message
(422 validation_error)`, `smtp refused the message (550 5.1.1)`. The provider's own
words, which often repeat the recipient ("Email address is not verified: ana@…", a
550 reply), are left out. An operator debugging a refusal by hand reads them from
`Error::provider_text`, with every address masked as `[address]`; apps must not log
that text, since masking is best effort and the words may hold other personal data.
An unreachable provider's error is masked the same way. A transport of the app's
own builds a refusal from `owt_mail::error_code` and `ProviderText::new`.

```rust
use owt_mail::{Email, Error, Mail};

# #[tokio::main(flavor = "current_thread")] async fn main() {
let mail = Mail::new(owt_mail::Failing);
let err = mail.send(&Email::new("ana@example.com", "Sign in", "…")).await.unwrap_err();
tracing::warn!(error = %err, "sign-in link not sent"); // status and code, no address
assert!(matches!(err, Error::Rejected { .. }));
assert_eq!(err.to_string(), "test refused the message (MessageRejected)");
assert_eq!(err.provider_text(), Some("the sender domain is not verified"));
# }
```

In tests, `Mail::outbox()` returns the handle and its `Outbox`, and `first_link`
pulls the link out of a message's text; `Mail::new(Failing)` is a provider that
refuses everything:

```rust
use owt_mail::{Delivery, Email, Mail, first_link};

# #[tokio::main(flavor = "current_thread")] async fn main() {
let (mail, outbox) = Mail::outbox();
let sent = mail.send(&Email::new("ana@example.com", "Sign in", "Go to https://myapp.example/l/abc")).await.unwrap();
assert_eq!(sent, Delivery::Kept);
let last = outbox.last_to("ana@example.com").unwrap();
assert_eq!(first_link(&last.text), Some("https://myapp.example/l/abc"));
# }
```

**Adopting it in an app with a mailer of its own.** Add the dependency, then:

1. Replace the app's mail configuration with `Mail::from_env(...)` at start-up
   (`Unconfigured::Off` where the app reports "mail isn't configured",
   `Unconfigured::Outbox` where it printed links offline). The variable names are
   the ones above; an app whose names differ renames them in its deployment's
   Secret, or builds `Smtp`, `Resend` or `Ses` itself and passes it to `Mail::new`.
2. Swap its message type for `Email` (`text`, and `html` where it sent both) and its
   `Mailer` trait or `send(to, subject, body)` for `Mail::send`. Code that checked
   `Ok(false)` matches `Delivery::NotConfigured`; code that asked for the outbox
   calls `Mail::outbox_ref` or `Mail::sent`, and "does mail reach anyone"
   becomes `Mail::delivers`.
3. A demo allowlist moves to `MailAllow` and `Mail::allow_only`; the app keeps its
   own refusal text and maps `Error::Refused` to it.
4. Tests take `Mail::outbox()` (or `MAIL_URL=memory:`) and `first_link`; a test of a
   provider's refusal takes `Failing`. Delete the app's mail module.

### Model APIs

`owt-llm` calls Anthropic's Messages API (`Anthropic`), OpenAI's Responses API for
text (`OpenAiResponses`) and OpenAI's Images API (`OpenAiImages`). The clients are
built once, kept in the app's state, and share the same transport rules:

- **Closed endpoints.** `POST /v1/messages`, `POST /v1/responses`,
  `POST /v1/images/generations` and `POST /v1/images/edits`, nothing else (no
  Batches, no Files).
- **Host allow-list.** The base URL is an https origin (no path) on an allowed host:
  `api.anthropic.com` or `api.openai.com` unless `allowed_hosts` replaces the list.
  `allow_loopback_http()` admits `http://127.0.0.1:port` for a local stand-in (also
  one named by `ANTHROPIC_BASE_URL` or `OPENAI_BASE_URL`: without the call, `build`
  refuses it). Redirects are never followed.
- **Retries.** 408, 409, 429, 529, 5xx and transport errors, `Retry::default()` (two
  retries, jittered exponential backoff from 500 ms to 8 s). `retry-after` and
  `retry-after-ms` are honoured up to `max_retry_after` (60 s); a longer wait comes
  back as the error, with `Error::retry_after()` set, for a job queue to reschedule.
  `x-should-retry` is obeyed. A stream is retried only until it starts. An app whose
  queue retries jobs builds with `Retry::none()`.
- **Timeouts.** `Timeouts::messages()` (10 s connect, 10 min an attempt, 2 min idle
  between stream chunks; Messages and Responses) and `Timeouts::images()` (5 min an
  attempt); `MessagesRequest::timeout` and `ResponsesRequest::timeout` tighten one
  call.
- **Logging without bodies.** One event per call at target `owt_llm`: provider, model,
  label, request id, message id, attempts, latency, tokens and stop reason. Prompts,
  answers, images and the key are never logged, and `Debug` of every request and
  response type shows counts only. `Error`'s `Display` is the status and the
  provider's error type (`429 rate_limit_error`), kept only when it is a short
  identifier; the provider's own message, which may echo the request, is behind
  `Error::provider_message()` and in neither `Display` nor `Debug`.
- **Hooks for the app's policy.** An `Observer` can refuse a call before it is sent
  (`admit`: budgets, quotas, consent; the call fails with `Error::Denied`) and gets a
  `CallRecord` after every call (`record`: ledgers, audit). `Usage::cost_usd` prices a
  call at rates the app supplies, with one `cache_write` rate for all of a call's
  cache writes (the 5-minute and 1-hour lifetimes are priced differently).

Each client's `from_env()` returns its builder configured from the variables the
providers' own SDKs read, so the rest of the builder stays available
(`Anthropic::from_env()?.observer(..).build()?`):

| Variable | Client | Meaning |
|---|---|---|
| `ANTHROPIC_API_KEY` | `Anthropic` | The key. Required. |
| `ANTHROPIC_BASE_URL` | `Anthropic` | The origin, in place of `https://api.anthropic.com`. |
| `OPENAI_API_KEY` | `OpenAiResponses`, `OpenAiImages` | The key. Required. |
| `OPENAI_BASE_URL` | `OpenAiResponses`, `OpenAiImages` | The origin, in place of `https://api.openai.com`; a trailing `/v1` is dropped. |
| `OPENAI_ORG_ID` | `OpenAiResponses`, `OpenAiImages` | Sent as `OpenAI-Organization`. |
| `LLM_ALLOWED_HOSTS` | all | Comma-separated hosts replacing the provider's allow-list. |

A base URL on another host (a proxy) also needs that host in `LLM_ALLOWED_HOSTS`. An
empty variable counts as unset, and an error names the variable, never its value
(`configuration: OPENAI_API_KEY is not set`).

The request carries no `temperature`, `top_p` or `top_k` (the API version it sends,
`anthropic::API_VERSION`, refuses them). A refusal or an answer cut off at
`max_tokens` is an answer, not an error: the app reads `stop_reason` and decides.

```rust,no_run
use std::sync::Arc;

use owt_llm::anthropic::{Block, Effort, Message, Role, StopReason};
use owt_llm::{Anthropic, CallInfo, CallRecord, MessagesRequest, Observer};

/// The app's ledger and budget.
struct Ledger;
impl Observer for Ledger {
    fn admit(&self, call: &CallInfo<'_>) -> Result<(), String> {
        // Refuse with the app's own words when its budget is spent.
        let _ = call;
        Ok(())
    }
    fn record(&self, record: &CallRecord) {
        tracing::debug!(tokens = record.usage.input_tokens, "ledger row");
    }
}

# async fn demo(key: String, photo: &[u8]) -> anyhow::Result<()> {
let claude = Anthropic::builder(key).observer(Arc::new(Ledger)).build()?;

// A cached system prompt, structured output, low effort.
let request = MessagesRequest::new("claude-opus-5-5", 2048)
    .system_cached("You summarise chapters. The style guide follows: ...")
    .user("Summarise this chapter: ...")
    .json_schema(serde_json::json!({
        "type": "object",
        "properties": {"summary": {"type": "string"}},
        "required": ["summary"],
        "additionalProperties": false,
    }))
    .effort(Effort::Low)
    .label("summarise");
let answer = claude.messages(&request).await?;
match answer.stop_reason {
    Some(StopReason::EndTurn) => {
        let summary: serde_json::Value = answer.json()?;
        tracing::info!(cache_read = answer.usage.cache_read_input_tokens, "{}", summary["summary"]);
    }
    Some(StopReason::Refusal) => tracing::warn!(category = ?answer.refusal(), "declined"),
    other => anyhow::bail!("unfinished answer: {other:?}"),
}

// Vision, streamed: each piece of text as it is written.
let look = MessagesRequest::new("claude-opus-5-5", 1024).message(Message::new(
    Role::User,
    vec![Block::image_base64("image/jpeg", photo), Block::text("What is drawn here?")],
));
let mut shown = String::new();
let whole = claude.stream(&look, &mut |piece: &str| shown.push_str(piece)).await?;
assert_eq!(whole.text(), shown);
# Ok(()) }
```

An app that handles data which may only reach generally available endpoints builds
with `.no_betas()` (any `anthropic-beta`, the client's or a request's, is then
`Error::Config`) and `.allowed_hosts(&["api.anthropic.com"])`. `MessagesRequest::field`
sets a top-level field the typed request does not name (`fallbacks`, say), and
`Block::Raw` carries any block it does not type (thinking, server-tool results), so an
assistant turn sent back with `MessagesResponse::to_message` is unchanged.

Text from OpenAI goes through the Responses API. `json_schema(name, schema)` sends a
strict schema (`text.format`), `previous(id)` continues the conversation of an earlier
response, and `instructions` is the system prompt. An `incomplete` answer or a
refusal is an answer, not an error (`incomplete_reason()`, `refusal()`):

```rust,no_run
use std::time::Duration;

use owt_llm::{OpenAiResponses, ResponsesRequest};

#[derive(serde::Deserialize)]
struct Nicknames {
    nicknames: Vec<String>,
}

# async fn demo(previous: Option<String>) -> anyhow::Result<()> {
let openai = OpenAiResponses::from_env()?.build()?;
let request = ResponsesRequest::new("gpt-4o-mini", "Five nicknames for a quiz night.")
    .instructions("Short, playful, family-friendly nicknames.")
    .previous(previous)
    .json_schema("nicknames", serde_json::json!({
        "type": "object",
        "properties": {"nicknames": {"type": "array", "items": {"type": "string"}}},
        "required": ["nicknames"],
        "additionalProperties": false,
    }))
    .timeout(Duration::from_secs(10))
    .label("nicknames");
let answer = openai.responses(&request).await?;
if let Some(reason) = answer.incomplete_reason() {
    anyhow::bail!("cut off: {reason}");
}
let Nicknames { nicknames } = answer.json()?;
// `answer.id` continues the conversation: "those are taken, five more".
tracing::info!(count = nicknames.len(), next = ?answer.id, "nicknames");
# Ok(()) }
```

Images:

```rust,no_run
use owt_llm::openai::InputImage;
use owt_llm::{Error, ImageRequest, OpenAiImages};

# async fn demo(key: String, drawing: Vec<u8>) -> anyhow::Result<()> {
let images = OpenAiImages::builder(key).build()?;
let request = ImageRequest::new("gpt-image-1", "Redraw this as clean line art")
    .edit(InputImage::png(drawing))
    .quality("low")
    .size("1024x1024")
    .output_format("jpeg")
    .label("tidy");
match images.images(&request).await {
    Ok(answer) => tracing::info!(bytes = answer.images[0].bytes.len(), "redrawn"),
    // The safety system declined (`moderation_blocked`, …), or a billed 200 held no
    // image (`no_image`, carrying the usage it reported).
    Err(Error::Blocked { code, usage }) => {
        tracing::warn!(%code, billed = usage.is_some(), "use the original");
    }
    Err(e) => return Err(e.into()),
}
# Ok(()) }
```

A safety decline is any 4xx whose code, type or message names the safety system or
the content policy (`moderation_blocked`, `content_policy_violation`,
`safety_violations`, "rejected by the safety system"); `image_generation_user_error`
alone is not one. `Error::Blocked` keeps the code, never the message.
`openai::is_safety_decline` applies the same rule to errors an app reads elsewhere:

```rust,no_run
use owt_llm::openai::is_safety_decline;

# fn demo(e: &owt_llm::Error) {
let declined = e.status().is_some_and(|status| {
    is_safety_decline(status, e.kind().as_slice(), e.provider_message())
});
# let _ = declined; }
```

In tests, `Fake` stands in for either API behind the real client, so retries, hooks
and logging run as in production and nothing touches the network. Each request is
answered with the next scripted `FakeReply` (`text`, `json`, `refusal`, `max_tokens`,
`response_text`, `response_json`, `response_refusal`, `overloaded`, `rate_limited`,
`error`, `image`, `moderation_blocked`), or by the
`otherwise` closure, and recorded with its path, body and headers (never the key):

```rust
use owt_llm::{Anthropic, CallLog, Fake, FakeReply, MessagesRequest, Usage};

# #[tokio::main(flavor = "current_thread")] async fn main() {
let fake = Fake::new();
fake.push(FakeReply::overloaded())
    .push(FakeReply::text("Hello.").usage(Usage { input_tokens: 9, ..Usage::default() }));
let log = CallLog::new();
let claude = Anthropic::builder("test-key")
    .fake(&fake)
    .observer(std::sync::Arc::new(log.clone()))
    .build()
    .unwrap();

let answer = claude
    .messages(&MessagesRequest::new("claude-opus-5-5", 64).user("Hi").label("greet"))
    .await
    .unwrap();
assert_eq!(answer.text(), "Hello.");
assert_eq!(fake.seen().len(), 2); // the 529 was retried
assert_eq!(fake.last().unwrap().body["messages"][0]["content"][0]["text"], "Hi");
let record = &log.records()[0];
assert_eq!((record.attempts, record.usage.input_tokens), (2, 9));
# }
```

`Anthropic::fake(&fake)`, `OpenAiResponses::fake(&fake)` and `OpenAiImages::fake(&fake)`
are the same with a 1 ms
backoff. `docs/owt-llm-DESIGN.md` says what the crate owns and what stays in the app.

### Audit log

`owt-audit` records who did what to which record, why, and how it went, in an
append-only table where any later change shows. Each event joins its tenant's chain
(events with no tenant share the chain `""`): its `seq` follows the chain's last,
its `prev` is that event's hash, and its `hash` is SHA-256 over a canonical encoding
of all its fields (`owt_audit::canonical`). The database assigns all four as the row
is inserted, whoever inserts it, and `record_in` checks the database's hash against
the crate's. Triggers refuse `UPDATE`, `DELETE` and `TRUNCATE` while they stand; only
the tables' owner can drop or disable them, which anchoring (below) exposes. A role
that may insert can still record false events, as it can make false changes; the log
shows what was recorded, and that nothing recorded was altered since.

```rust,no_run
use owt_audit::{ActorKind, Audit, Event, Outcome};

# async fn demo(pool: sqlx::PgPool, ip: std::net::IpAddr) -> anyhow::Result<()> {
owt_audit::migrate(&pool).await?; // as the migration role, at start
let audit = Audit::new(pool.clone());

// A clinician opens a chart: references and codes only.
audit
    .record(
        &Event::new(ActorKind::Account, "17", "record.view", "chart")
            .tenant("practice-3")
            .subject("patient:4821")
            .resource_id("4821")
            .purpose("treatment")
            .client(Some(ip), Some("Mozilla/5.0 …"), Some("req-7f3a")),
    )
    .await?;

// With the change it records: both commit, or neither.
let mut tx = pool.begin().await?;
// ... sign the note in `tx` ...
let signed = Event::new(ActorKind::Account, "17", "note.sign", "note")
    .tenant("practice-3")
    .subject("patient:4821")
    .resource_id("note:991");
owt_audit::record_in(&mut tx, &signed).await?;
tx.commit().await?;

// A refused request: undo its work, then record the refusal on its own connection.
let mut tx = pool.begin().await?;
// ... the request's reads and writes in `tx`, then the access check refuses ...
let denied = Event::new(ActorKind::Account, "23", "record.view", "chart")
    .tenant("practice-3")
    .subject("patient:4821")
    .outcome(Outcome::Denied);
owt_audit::record_refusal(&mut tx, &denied).await?;
drop(tx); // a fresh, empty transaction: nothing to roll back

// A failure outside any request (a job): a transaction of its own.
let failed = Event::new(ActorKind::System, "system", "key.rotate", "kek")
    .outcome(Outcome::Failure);
audit.record(&failed).await?;
# Ok(()) }
```

**What goes in an event.** Ids, never content: an account id, the patient's record
id, a resource's id, and codes (`[a-z0-9_.:-]`, up to 100) for the action, the
resource type and the purpose of use. Never a name, a diagnosis, a note's text or a
search term; the log is kept for years and erases nothing. The fields are short (200
characters, a user agent 512) and `Event::check` refuses control characters and
malformed codes; the table's own constraints refuse control characters and malformed
addresses too. `record_in` holds its tenant's chain until the transaction ends, so
call it last in the transaction, and the transaction must be READ COMMITTED (the
default; the database refuses others, whose snapshot could miss the chain's last
event).

**Locks and refusals.** The chain lock is per tenant and lasts until commit, so:

- Record for one tenant per transaction. Two transactions that record for tenants
  `a` and `b` in opposite orders deadlock; Postgres aborts one of them
  (`40P01`). If one transaction must record for several tenants, record them in a
  fixed order (sorted by tenant).
- Never call `audit.record` for a tenant while your own open transaction has already
  run `record_in` for that tenant. `record` takes another pool connection, which
  waits for your transaction's lock while your task waits for `record`. Postgres
  cannot see that wait, so it lasts until a statement timeout ends it, or forever
  without one.
- Record a refused request (`Outcome::Denied`) with `owt_audit::record_refusal`
  on the request's own transaction, as in the example above. An event recorded with
  `record_in` rolls back with its transaction, and a refused request's transaction
  rolls back. `record_refusal` rolls the request's work back whole (`ROLLBACK AND
  CHAIN`), appends the event and commits it (`COMMIT AND CHAIN`) on the same
  connection, and leaves `tx` a fresh, empty transaction. So it takes no second
  connection (a burst of refused requests holds no more than the requests do), and
  it never waits on the request's own chain lock, which the rollback releases. The
  rollback also discards `SET LOCAL` settings: when the app's role or row-level
  security needs them for the insert, use `record_refusal_with`, whose closure sets
  them, calls `record_in` and writes any rows of the app's own that belong with the
  event, all on the request's connection:

  ```rust,no_run
  # async fn demo(
  #     mut tx: sqlx::Transaction<'static, sqlx::Postgres>,
  #     denied: owt_audit::Event,
  # ) -> Result<(), owt_audit::RecordError> {
  use sqlx::Executor;
  owt_audit::record_refusal_with(&mut tx, async |conn: &mut sqlx::PgConnection| {
      conn.execute("SET LOCAL ROLE myapp_app").await?;
      owt_audit::record_in(&mut *conn, &denied).await?;
      Ok::<_, owt_audit::RecordError>(())
  })
  .await?;
  # Ok(()) }
  ```

  If the refusal cannot be recorded, it returns the error with nothing recorded and
  `tx` again a fresh transaction; the request is still refused, and the app decides
  how that failure shows (an error log, a metric, a 5xx).
- Record failures outside a request (a job, a failure with no request transaction)
  with `audit.record`, in a transaction of their own.

**Roles.** Run the migrations as the role that owns the schema. Give the app's role
`INSERT` and `SELECT` on the events and `SELECT` on the anchors; it then cannot drop
or disable the triggers, which takes ownership. Only the role that runs the anchoring
job inserts anchors, so the app cannot record a manifest of its own. The OpenShift
template does this for the app's role (`owt_audit::grant_runtime`, from its
`migrate` init container; see "Database roles"); by hand it is:

```sql
GRANT USAGE ON SCHEMA public TO myapp_app, myapp_anchor;
GRANT SELECT, INSERT ON owt_audit_events TO myapp_app;
GRANT SELECT ON owt_audit_anchors TO myapp_app;
GRANT SELECT ON owt_audit_events TO myapp_anchor;
GRANT SELECT, INSERT ON owt_audit_anchors TO myapp_anchor;
-- Nothing else: no UPDATE, DELETE, TRUNCATE, TRIGGER or ownership.
```

`owt_audit::privileges(&pool)` reports what the role a pool connects as may do to
the audit tables: whether it owns them (or is a member of their owner), is a
superuser, or holds `UPDATE`, `DELETE`, `TRUNCATE` or `TRIGGER` on them. Check it at
startup, on the pool that serves requests. `templates/openshift/app.yaml`
runs migrations as the database's owner and serves as a runtime role that
`owt_audit::grant_runtime` grants as above, so a deployment from it passes this
check.

```rust,no_run
# async fn demo(pool: sqlx::PgPool) -> anyhow::Result<()> {
let p = owt_audit::privileges(&pool).await?;
if !p.least() {
    // Refuse instead where the log must hold: `anyhow::bail!("{p}")`.
    tracing::warn!(%p, "the audit log is not append-only for this role");
}
# Ok(()) }
```

**Anchoring.** The schema's owner can still drop the triggers and rewrite a chain
from some event on, recomputing every hash after it; the chain still verifies on its
own. So, on a schedule, write every chain's head to storage the database's owner
cannot change: `anchor::anchor(&pool, &store)` verifies each chain since the previous
manifest (so a broken chain is never anchored), builds a manifest of the heads
(naming the previous manifest's digest), stores it through an `anchor::Anchor`, and
records it in `owt_audit_anchors`; runs are serialized by an advisory lock. `verify_anchor` then fails for any chain that no longer
holds an anchored head. `NoAnchor` records manifests in the database only, for
development and tests; production uses `S3ObjectLock` (feature `s3`, below),
or implements `Anchor` over another write-once store. The database's copy of a manifest is checked against its recorded
digest, but it is only as trustworthy as the roles that may insert anchors; the
independent check is the store's copy (`anchor::verify_store`, which `myapp audit
verify` runs; "Verifying", below). An `Anchor` reads manifests back as well as storing
them: `get(Stored::Version { key, receipt })` for the one `put` stored,
`get(Stored::Latest)` for the newest it holds.

```rust,no_run
use std::time::Duration;
use owt_audit::anchor::{self, NoAnchor};
use owt_runtime::jobs::{CancellationToken, Every, Jobs};

# async fn demo(pool: sqlx::PgPool) {
let jobs = Jobs::new(CancellationToken::new());
let p = pool.clone();
jobs.singleton("audit_anchor", Every::new(Duration::from_hours(1)), pool.clone(), 7_210_010, move || {
    let p = p.clone();
    async move {
        anchor::anchor(&p, &NoAnchor).await?; // the app's WORM store in production
        Ok(())
    }
});
# }
```

**Anchoring to S3 Object Lock.** With feature `s3`, `anchor::S3ObjectLock` PUTs each
manifest to a bucket with `x-amz-object-lock-mode: COMPLIANCE` and a
`retain-until-date` of now plus the retention you configure (one day to 100 years;
seven years covers HIPAA's six, with a margin), a `Content-MD5` and
`If-None-Match: *`. Until the date passes, nothing can overwrite or delete the
object, the bucket owner included. The requests are signed in the crate (AWS
Signature V4, path-style).

`put` does not trust the PUT's success. A missing `x-amz-version-id` is an error
(Object Lock implies versioning, so a store that returns none is not locking), and
it then reads the stored version's retention back and fails unless the mode is
COMPLIANCE and the retain-until date is no earlier than the one requested. The
first `put` also runs `verify_bucket()`, which fails unless the bucket reports
Object Lock enabled; it tells a bucket without Object Lock (404) from a refused
credential or a server error, and names the S3 error code. The receipt is the
version id.

The retain-until date follows this host's clock, so a clock set back shortens the
lock: every response's `Date` header is compared with the local clock, a response
without a valid one is refused, and a difference over five minutes fails the
request. On a `put` that error can arrive after the object is locked, to a date that
follows the wrong clock; write a new key once the clock is fixed. Keep the host on
NTP.

The readback proves the store reports the lock, not that it enforces it: the
retention document is parsed structurally (a `Retention` root with `Mode` and
`RetainUntilDate` children), so a store that returns the object or any other body
fails, but a store that fabricates a well-formed one cannot be detected from the
client. Use a store you trust to honor Object Lock.

Tested against MinIO only (`bitnamilegacy/minio`, a bucket made with
`mc mb --with-lock`). Backblaze B2 and AWS S3 follow the same API and the signer is
checked against AWS's published examples, but neither was exercised.

Set the bucket up once:

1. Create it with Object Lock enabled (it enables versioning). AWS can also enable
   Object Lock on an existing versioned bucket; B2: "Object Lock" at creation;
   MinIO: `mc mb --with-lock <alias>/<bucket>`.
2. Give the anchoring job a credential of its own, restricted to this bucket and to
   `s3:PutObject`, `s3:PutObjectRetention` (a PUT carrying lock headers needs it; it
   can only extend a COMPLIANCE retention, never shorten it), `s3:GetObject`,
   `s3:GetObjectVersion`, `s3:GetObjectRetention` and
   `s3:GetBucketObjectLockConfiguration`. Grant no `s3:DeleteObject`,
   `s3:DeleteObjectVersion`, `s3:BypassGovernanceRetention` or
   `s3:PutBucketObjectLockConfiguration`. On B2 the application key's capabilities
   are `writeFiles`, `readFiles`, `writeFileRetentions`, `readFileRetentions` and
   `readBucketRetentions`, and not `deleteFiles`. Keep it out of the app's
   environment and the database host's reach.
3. Use `https://`. A plain `http://` endpoint is refused unless its host is a
   loopback IP literal or `allow_insecure_http` is set, which is for a MinIO on the
   cluster's own network only. Redirects are not followed; a 3xx is an error that
   usually means the wrong region or endpoint. The endpoint is an origin: no path,
   userinfo or query.
4. Give `audit verify` a read-only credential of its own for the bucket:
   `s3:ListBucket` (to find the newest manifest), `s3:GetObject`,
   `s3:GetObjectVersion` and `s3:GetObjectRetention`, and nothing that writes. On B2:
   `listFiles`, `readFiles` and `readFileRetentions`. The `retention` it is
   configured with is not used for reading.

`If-None-Match: *` keeps a second `put` of a key from replacing the first, where the
store honors it: AWS and MinIO do, B2's S3 API does not document it. Do not rely on
it; the version check above and `fetch` by version id are the guarantee. A `put`
retried after a lost response gets a 412 (the key exists) although the object is
anchored; `anchor` mints a new key on each run, so only a caller that retries `put`
itself sees this. Keys must be non-empty, not start with `/`, and have no empty, `.`
or `..` segment.

`fetch(key, version_id)` reads a manifest back (at most 16 MiB); `get` is built on it,
and it saves the file `audit verify --manifest` takes. Pass the receipt: without a version id the latest
version is read, which a credential that can write the key again could have replaced.
With a version id, `fetch` fails unless the response is a 200 whose
`x-amz-version-id` equals it and the version's retention reads back as COMPLIANCE
with a valid retain-until date, checked before the body is read, so only a version
that was locked is trusted. An expired date is accepted: a version id names immutable
content and a COMPLIANCE date cannot be shortened. Once it passes, though, nothing
prevents deleting the version, so set the retention beyond your audit horizon.

`get(Stored::Version { key, receipt })` is `fetch(key, Some(receipt))`.
`get(Stored::Latest)` lists the bucket (`ListObjectsV2` under `owt-audit/`, every
page) for the greatest manifest key, which is the newest since keys start with the
manifest's time, and reads that key's latest version, failing unless it is the
manifest the key names (the key holds its digest).

Requests go straight to the endpoint: the HTTP client ignores `HTTPS_PROXY`,
`HTTP_PROXY` and `ALL_PROXY`, so the environment cannot route signed requests
through a third party. Reaching a store through a proxy is not supported.

```rust,no_run
use std::time::Duration;
use owt_audit::anchor::{self, S3Config, S3ObjectLock};

# async fn demo(pool: sqlx::PgPool) -> anyhow::Result<()> {
let store = S3ObjectLock::new(S3Config {
    endpoint: "https://s3.us-west-004.backblazeb2.com".into(),
    bucket: "myapp-audit-anchors".into(),
    region: "us-west-004".into(),
    access_key: owt_runtime::env::required("MYAPP_ANCHOR_KEY_ID")?,
    secret_key: owt_runtime::env::required("MYAPP_ANCHOR_KEY")?.into(),
    allow_insecure_http: false,
    retention: Duration::from_hours(7 * 365 * 24),
})?;
store.verify_bucket().await?;

let anchored = anchor::anchor(&pool, &store).await?;
// Later, for `myapp audit verify --manifest m.json`:
let key = anchored.manifest.key();
std::fs::write("m.json", store.fetch(&key, Some(&anchored.receipt)).await?)?;
# Ok(()) }
```

**Verifying.** `owt_audit::verify(&pool, tenant)` walks a chain and names the first
event that was edited (`Broken::Hash`), removed (`Broken::Gap`) or swapped
(`Broken::Link`); `verify_anchor(&pool, &manifest)` checks a manifest's heads.
`anchor::history(&pool)` reads every manifest the database records and fails, rather
than skipping, on one that does not match its digest or does not name the one before
it; `anchor::age(&pool)` is how old the latest is, for an alert when anchoring stops
(a store credential rotated, a job not running).

`anchor::verify_store(&pool, &store)` is the check the database's owner cannot
defeat. The database's anchors must chain (`history`), and the latest must have been
recorded by this store (its provider is the store's `name()`), be the store's copy
read by its receipt, and be the newest manifest the store holds; then its heads must
still be in their chains. Each manifest names the digest of the one before it, so the
store's copy of the latest vouches for every earlier row too. An owner who rewrites
events and the anchors after them consistently, or removes the newest anchors,
passes `history` but fails here: the store does not hold the forged manifest, or
holds a newer one. A store that cannot be read, a missing copy and a copy that
differs are failures (`VerifyError::Store`), not warnings. If an anchoring run's
store write succeeds and its database insert fails, the store is a manifest ahead
and this fails until the next run anchors again.

With the `cli` feature the app gets these as operator commands, and passes
`cli::run` the store the anchoring job writes to, built from the read-only
credential (step 4 above):

- `myapp audit verify` walks every chain (`--tenant t` for one) and runs
  `verify_store` against the store.
- With no store (`None::<&NoAnchor>`), or with `--db-only` for offline or development
  use, it checks the database's own anchors (`history`, and the latest one's heads)
  and prints `cli::UNANCHORED`, a warning that the result is not tamper-evident
  against the database's owner.
- `--manifest m.json`, a manifest fetched from the store, is checked as well and must
  be one the database records.
- `--max-age 2h` fails when the latest anchor is older (schedule it a margin above the
  anchoring interval), or when nothing is anchored.
- `myapp audit heads` prints every chain's head.

`cli::run_to` is `run` writing to a given `Write` instead of stdout.

```rust,no_run
use std::time::Duration;
use clap::{Parser, Subcommand};
use owt_audit::anchor::{NoAnchor, S3Config, S3ObjectLock};
use owt_audit::cli::AuditCommand;

#[derive(Parser)]
struct Cli { #[command(subcommand)] command: Command }

#[derive(Subcommand)]
enum Command {
    /// The audit log.
    #[command(subcommand)]
    Audit(AuditCommand),
}

# async fn demo(pool: sqlx::PgPool) -> anyhow::Result<()> {
match Cli::parse().command {
    Command::Audit(cmd) => match owt_runtime::env::var("MYAPP_ANCHOR_READ_KEY_ID") {
        Some(access_key) => {
            let store = S3ObjectLock::new(S3Config {
                endpoint: "https://s3.us-west-004.backblazeb2.com".into(),
                bucket: "myapp-audit-anchors".into(),
                region: "us-west-004".into(),
                access_key,
                secret_key: owt_runtime::env::required("MYAPP_ANCHOR_READ_KEY")?.into(),
                allow_insecure_http: false,
                retention: Duration::from_hours(7 * 365 * 24),
            })?;
            owt_audit::cli::run(&pool, Some(&store), cmd).await?;
        }
        // A development database with no store: verified unanchored, with a warning.
        None => owt_audit::cli::run(&pool, None::<&NoAnchor>, cmd).await?,
    },
}
# Ok(()) }
```

**Upgrading to the store-backed `audit verify`** (breaking):

- `cli::run(&pool, cmd)` is `cli::run(&pool, store, cmd)`: pass `Some(&store)` with
  the anchor store, or `None::<&NoAnchor>` where there is none (the command then
  warns that it is unanchored).
- Give the command the read-only credential in step 4; the anchoring job's
  credential lacks `s3:ListBucket`, and the verifier should not hold write access.
- An `Anchor` implemented outside owt-audit adds `get(&self, which: Stored<'_>)`:
  the version `put` returned for a key, or the newest manifest stored (`None` when it
  holds none).
- `VerifyError` has a `Store` variant; a `match` on it adds an arm.
- A deployment whose anchors were recorded with `NoAnchor` fails the default verify
  (the provider is not the store's); verify with `--db-only` until the job anchors
  with the store.
- `--manifest` now adds to the latest anchor's check rather than replacing it.

### Change requests

`owt-change` lets a site's signed-in admins ask for a change from the page itself. A
floating "Request a change" button lets them point at the part of the page they mean
and say what should change. The site's server forwards that, with who asked, to a
work tracker.

- **The browser never holds a credential.** It posts to the site, same origin, with
  the admin's session; the site's server forwards under its key from a Secret. The
  routes refuse a cross-origin `POST` themselves, as the accounts admin's do, so a
  sibling subdomain (same-site, whose forms come with `Lax` cookies) cannot file a
  request as the admin whatever the app layers around them.
- **Who asked comes from the session.** `requested_by` is filled by the server
  (`Admin::requester`), so a browser cannot name somebody else.
- **Only the page's origin and path are sent.** Its query and fragment, which can
  carry a search or a sign-in token, stay in the browser.
- **Off unless configured.** With neither `CHANGE_REQUESTS_URL` nor
  `CHANGE_REQUESTS_KEY` set, the routes answer 404 and the button renders nothing.
  One without the other fails at start.
- **The key travels encrypted.** `CHANGE_REQUESTS_URL` must be `https`, except to
  `localhost` or a cluster service by its absolute name, final dot included
  (`http://tracker.tools.svc.cluster.local.:8080/…`), and may not carry credentials,
  a query or a fragment. Without the dot, a pod's resolver (`ndots:5`) tries the
  name under each search domain first, and one of those could answer for it.

```rust,no_run
# fn demo(http: reqwest::Client) -> Result<(), owt_change::ConfigError> {
use askama::Template;
use axum::Router;
use owt_change::{ChangeRequests, Config};

let changes = ChangeRequests::new(Config::from_env()?, http); // in the app's state
// `POST /change-requests` and `GET /change.js`, for staff (`owt_accounts::Staff`).
// Merge them into a router the accounts layer wraps (where the app's staff pages
// are): outside the layer nobody is signed in, and every request is walled. They
// refuse a cross-origin POST on their own, inside or outside the app's `CrossOrigin`.
let staff_pages: Router = Router::new(); // the app's own, under the accounts layer
let app: Router = Router::new().nest("/staff", staff_pages.merge(changes.routes::<owt_accounts::Staff, ()>()));

// In the page shell, for a staff viewer: `{{ change_button }}` is the script tag.
#[derive(Template)]
#[template(source = "<body>…{{ change_button }}</body>", ext = "html")]
struct Shell<'a> { change_button: owt_change::Button<'a> }
let viewer_is_staff = true;
let _ = Shell { change_button: changes.button("/staff", viewer_is_staff) };
# let _ = app; Ok(()) }
```

An app without `owt-accounts` implements `owt_change::Admin` on its own extractor,
names it in `routes::<MyAdmin, _>()`, and can leave out the `Staff` implementation
and the dependency it brings: `owt-change = { …, default-features = false }`.

**The button** is `change.js`, served by the routes, immutable under its `?v=` hash. It
runs under the default Content-Security-Policy: no inline script, no style
attributes, its DOM built with `textContent`, styled by `owt-change-*` classes in
`tailwind/owt.css`. A press enters pick mode: the element under the pointer is
outlined, a click or tap picks it, and Esc cancels. It works on phones, where there
is no right-click. A dialog then asks for a title and the detail.

**The protocol** is `owt_change::ChangeRequest`, posted as JSON with
`Authorization: Bearer <key>`:

```json
{
  "title": "Show prices at 20px on phones",
  "description": "They are hard to read on my phone.",
  "page_url": "https://myapp.example/menu",
  "element": { "selector": "main > h1", "text": "Opening hours" },
  "selection": "",
  "viewport": "390x844",
  "user_agent": "Mozilla/5.0 …",
  "requested_by": { "username": "ana", "email": "ana@myapp.example" }
}
```

The tracker answers `2xx` when it filed the request. Otherwise it answers with
`{"error": "<a sentence for the admin>"}`:

| The tracker answers | The admin sees |
|---|---|
| 422 or 503 | the tracker's sentence |
| 401 or 403 | a sentence saying the site's key was refused (the site logs a warning) |
| anything else, or no answer within 10 s | "Try again in a minute" |

### Realtime fan-out

The app names its topics and its message type; the bus moves text between replicas
and decodes each message once per replica.

```rust,no_run
use std::{fmt, sync::Arc};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Topic { Room(i64) }

impl fmt::Display for Topic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self { Topic::Room(id) => write!(f, "room-{id}") }
    }
}

impl owt_bus::Topic for Topic {
    fn parse(channel: &str) -> Option<Self> {
        channel.strip_prefix("room-")?.parse().ok().map(Topic::Room)
    }
}

struct Msg(String);

impl owt_bus::Message for Msg {
    fn decode(text: String) -> Option<Self> { Some(Msg(text)) }
    fn text(&self) -> &str { &self.0 }
    // What a subscriber gets when broadcasts may have been lost: after a resubscribe,
    // and after its own full queue dropped messages, once it has room again.
    fn resync() -> Option<Self> { Some(Msg(r#"{"type":"resync"}"#.into())) }
}

# async fn demo(redis_url: &str) -> anyhow::Result<()> {
owt_bus::ensure_crypto_provider(); // before any rediss:// connection
let publisher = redis::aio::ConnectionManager::new(redis::Client::open(redis_url)?).await?;
let options = owt_bus::Options { metrics: Some(owt_bus::MetricNames::prefixed("myapp")), ..Default::default() };
let bus: owt_bus::Bus<Topic, Msg> = owt_bus::Bus::redis(redis_url, publisher, "myapp", options)?;
let mut socket = bus.subscribe();
socket.join(Topic::Room(7));
bus.publish(Topic::Room(7), Arc::new(Msg("hello".into()))).await;
let _first = socket.recv().await;
# Ok(()) }
```

A subscriber that falls behind loses messages rather than stalling the publisher.
The first loss marks it lagged (`Subscription::is_lagged`) and logs one warning, not
one per message; the drop counter counts each. It gets `resync()` once it has room:
from `recv` when it has read what was queued, or ahead of its next message when the
loop reads `rx` directly. So a slow tab replays its state instead of staying stale.

`Bus::local` is the same API in one process, for tests. Channel names are a wire
format between replicas: change them only with every replica. The prefix is ASCII
letters, digits, `_`, `.` and `-` (`Bus::redis` refuses others): the subscription is
the pattern `<prefix>:*`, so a `*`, `?`, `[` or `:` in it would hear other
deployments' channels.

### Time and dates

`owt-time` holds the stack's one rule for civil time: **an instant becomes a date
only through an explicit zone, and "now" becomes "today" only through an explicit
zone.** Instants are `time::OffsetDateTime` in `timestamptz` columns; civil dates
(`due_on`, a date of birth) are `time::Date` in `date` columns; a zone is an
`owt_time::Zone` in a `text` column. Rules stated in days ("due in 30 days", "a
business day", "this week", an age) are computed on civil dates in the owner's zone,
never by adding hours to an instant or by taking UTC's date. The zone rules are jiff's
bundled copy of the tz database, compiled into the binary (no `tzdata` in the image);
a test checks that they agree with Postgres's. `docs/owt-time-DESIGN.md` gives the
model and the reasons.

<!-- x-release-please-start-version -->
```toml
[dependencies]
owt-time = { git = "https://github.com/onewaytek/owt-stack", tag = "v0.20.6", features = ["sqlx", "serde"] }
```
<!-- x-release-please-end -->

Features: `sqlx` (`Zone` as a Postgres `text` value, decoded with validation) and
`serde` (`Zone` as a string).

```rust
use owt_time::{Calendar, Clock, Deadline, DeadlineStatus, SystemClock, Zone};
use owt_time::{day_bounds, resolve, today, Occurrence, Resolved};
use time::macros::{date, datetime};

// A zone is a geographic IANA name or UTC: not `CST`, not `+05:00`. Legacy names
// of a place (`US/Central`, `Australia/NSW`) parse to its current name.
let zone: Zone = "America/Chicago".parse().unwrap();
assert!("CST".parse::<Zone>().is_err());
assert_eq!("US/Central".parse::<Zone>().unwrap(), zone);

// The owner's today, from an injected clock (the app state holds an Arc<dyn Clock>).
let clock = SystemClock;
let _today = today(&clock, &zone);

// The instants of a local day, half-open, for `at >= $1 AND at < $2`: 23 hours on
// the spring change, 25 in the fall. Never `start + 24 h`.
let day = day_bounds(date!(2027 - 03 - 14), &zone);
assert_eq!(day.start, datetime!(2027-03-14 06:00 UTC));
assert_eq!(day.end - day.start, time::Duration::hours(23));

// A typed wall time must happen exactly once: a gap (never happens) and a fold
// (happens twice) are refused with a message the form can show, and `choose` takes
// the occurrence the person then picks. `compatible()` is the policy
// for computed times: it gives an instant for every wall time that has one.
assert!(resolve(datetime!(2027-03-14 02:30), &zone).for_entry(&zone).is_err());
let fold = resolve(datetime!(2027-11-07 01:30), &zone);
assert!(matches!(fold, Resolved::Fold { .. }));
assert_eq!(
    fold.for_entry(&zone).unwrap_err().to_string(),
    "2027-11-07 01:30 happens twice in America/Chicago: CDT (-05:00) or CST (-06:00)"
);
assert_eq!(fold.choose(Occurrence::Later), Some(datetime!(2027-11-07 07:30 UTC)));

// A wall time past the range `time` can hold is `OutOfRange`: no instant, never UTC.
let last = resolve(datetime!(9999-12-31 23:30), &zone);
assert!(matches!(last, Resolved::OutOfRange { .. }));
assert_eq!(last.compatible(), None);
assert!(matches!(last.for_entry(&zone), Err(owt_time::EntryError::OutOfRange { .. })));

// Calendar days from a civil start; due through 23:59 local, overdue from 00:00.
let deadline = Deadline::after(date!(2027 - 01 - 01), 30);
assert_eq!(deadline.due(), date!(2027 - 01 - 31));
assert_eq!(deadline.status(date!(2027 - 01 - 31)), DeadlineStatus::DueToday);
assert_eq!(deadline.overdue_from(&zone), datetime!(2027-02-01 06:00 UTC));

// Business days: open weekdays minus closures the app keeps; federal holidays only
// when the app asks for them. Exclusive of the start day, inclusive of the end.
let calendar = Calendar::weekdays()
    .with_closures([date!(2027 - 03 - 17)])
    .with_us_federal_holidays(2027..=2027);
assert_eq!(calendar.business_days_between(date!(2027 - 03 - 12), date!(2027 - 03 - 19)), 4);
assert_eq!(calendar.add_business_days(date!(2027 - 07 - 02), 1), date!(2027 - 07 - 06));
```

| function | gives |
|---|---|
| `today(clock, &zone)` | the civil date now in `zone` |
| `local_date(t, &zone)`, `local_date_time(t, &zone)`, `in_zone(t, &zone)` | an instant's civil date, wall time, or the instant at the zone's offset |
| `day_bounds(d, &zone)`, `range_bounds(from, to_inclusive, &zone)` | half-open `Range<OffsetDateTime>` in UTC |
| `resolve(wall, &zone)` | `Resolved::Unique`, `Gap { earlier, later }`, `Fold { earlier, later }` or `OutOfRange { wall }` (the instant is outside `time`'s years ±9999; never read as UTC); `.unique()`, `.for_entry(&zone)` (refuses gaps, folds and out-of-range times with an `EntryError` naming the problem), `.choose(Occurrence::Earlier \| Later)` (the occurrence a person picked), `.compatible()` (`Option`: gap moves forward, first of a fold, `None` out of range) |
| `Deadline::after(start, days)`, `.on(due)`, `.extended(days)` | a civil due date; `.status(today)` is `OnTime { days_left }`, `DueToday` or `Overdue { days }`; `.overdue_from(&zone)` is the instant it is missed |
| `Calendar::weekdays()`, `Calendar::new(weekdays)` | `.with_closures(..)`, `.with_us_federal_holidays(years)`, `.is_business_day(d)`, `.business_days_between(from, to)`, `.add_business_days(d, n)` |
| `calendar::us_federal_holidays(year)` | the eleven holidays of 5 U.S.C. 6103 with their observed dates |
| `week_of(d, first_weekday)`, `age_on(dob, on)` | a week as `Range<Date>`; whole years, rising on the birthday |
| `Zone::offset_at(t)`, `Zone::abbreviation_at(t)`, `Zone::all()` | the offset and abbreviation in force; every accepted name (for a select box or a CHECK list) |
| `fmt::minute(t, &zone)`, `fmt::date(d)`, `fmt::rfc3339(t)` | `2027-03-14 3:05 PM CDT`, `2027-03-14`, `2027-03-14T20:05:00.000000Z` |

**In SQL.** Compute "today" in Rust and bind it; never use `CURRENT_DATE`, `ts::date`
or two-argument `date_trunc`, which read the session's `TimeZone` (UTC on an owt-runtime
pool, so they give the UTC date, which is the wrong one for most owners). `owt_time::sql`
writes the canonical fragments from SQL expressions (a placeholder or a column, never
user input), for a statement that spans owners in several zones or filters by local
day:

```rust,no_run
# async fn f(pool: sqlx::PgPool, zone: owt_time::Zone, day: time::Date) -> sqlx::Result<()> {
use owt_time::sql;

// Uses a plain b-tree index on `at`.
let query = format!("SELECT count(*) FROM events WHERE {}", sql::on_day("at", "$1", "$2"));
let (n,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(query))
    .bind(day)
    .bind(&zone)
    .fetch_one(&pool)
    .await?;
// Each practice's own today, in one statement over many zones.
let _per_owner = format!("SELECT id FROM practices WHERE due_on < {}", sql::today("timezone"));
# let _ = n; Ok(()) }
```

Postgres resolves a typed wall time in a fold to its *second* occurrence and a gap
like `compatible()`, silently: `'2027-11-07 01:30'::timestamp AT TIME ZONE
'America/Chicago'` is 01:30 CST, where `compatible()` gives 01:30 CDT, an hour
earlier, and `for_entry(&zone)` asks which. Resolve a time a person enters in Rust with
`resolve(..).for_entry(&zone)`, show the error on the form when it refuses, and bind
the instant (after `choose` for a fold). For day bounds use `sql::day_start`/`sql::day_end` (or bind `day_bounds`),
not a hand-written `d::timestamp AT TIME ZONE z`, which starts a day at the second
midnight where clocks fall back onto midnight (Atlantic/Azores).

**In tests.** `owt_test::clock::ManualClock` is a `Clock` the test sets and advances;
clones share one instant, so the test keeps one and the app holds another as its
`Arc<dyn Clock>`. Sessions (`Sessions::with_clock`), sign-in with a provider
(`SocialSignIn::with_clock`) and OAuth's ID-token check (`oauth::Client::with_clock`)
take the same clock, so a test moves session expiry, idle timeouts and sign-in
windows without waiting. `owt_test::zones` has `AHEAD` (Pacific/Kiritimati, UTC+14), `BEHIND`
(Pacific/Pago_Pago, UTC-11), `CHICAGO`, `NEW_YORK`, `UTC`, `for_each_zone`, and the
DST days `dst::CHICAGO_SPRING_2027` (23 hours, 02:00 skipped) and
`dst::CHICAGO_FALL_2027` (25 hours, 01:00 repeated). After migrating, an app's test
calls `owt_test::time_columns::assert_time_columns(pool, &[])`, which fails on any
`timestamp without time zone` or `timetz` column (a deliberate civil date-time goes in
the allow-list as `table.column`).

```rust
use owt_test::clock::ManualClock;
use owt_test::zones::{for_each_zone, dst, CHICAGO};
use owt_time::{today, Deadline};

let due = dst::CHICAGO_SPRING_2027.date;
let clock = ManualClock::at_local(due, 23, 59, &CHICAGO);
assert!(!Deadline::on(due).is_overdue(today(&clock, &CHICAGO)));
clock.advance(time::Duration::minutes(1));
assert!(Deadline::on(due).is_overdue(today(&clock, &CHICAGO)));

for_each_zone(|zone| {
    let clock = ManualClock::at_local(due, 0, 0, zone);
    assert_eq!(today(&clock, zone), due);
});
```

**Checks.** Three keep an app to the rule, each from the scaffolding ("Scaffolding"):

- **clippy** (`templates/clippy.toml`, in the app's `clippy.toml`): `disallowed-methods`
  refuses whatever turns an instant into a civil date or a wall time without a named
  zone: the server's zone (`OffsetDateTime::now_local`, `UtcOffset::current_local_offset`,
  chrono's `Local`, `Utc::today`, jiff's `Zoned::now`, `TimeZone::system`), an
  instant's calendar fields in the offset it carries (`OffsetDateTime::date`, `time`,
  `weekday`, `year`, `month`, `day`, `hour`, `to_calendar_date` and the rest, the same
  on `UtcDateTime`, chrono's `date_naive`, `naive_utc`, `naive_local`), and a fixed
  offset standing in for a zone (`to_offset`, `checked_to_offset`, chrono's
  `with_timezone`). Instants are not restricted: `now_utc()`, `SystemTime::now()` and
  SQL's `now()` stay for bookkeeping (a TTL, a token's expiry, `created_at`), and a
  date taken from the OS clock (`now_utc().date()`) is caught at `.date()`; civil-date
  logic takes the injected `owt_time::Clock`, so a test can stand on any day. A
  deliberate exception is `#[expect(clippy::disallowed_methods, reason = "...")]` with
  why. owt-time itself is the one crate exempt.
- **`scripts/time-lint`** (`just time-lint`, part of `check`): SQL in the tracked
  `*.sql` and `*.rs` files that takes a date or a wall time from the session's zone
  (`current_date`, `localtimestamp`, `x::date` and `to_char(`/`extract(dow ...` without
  `AT TIME ZONE` on the line, two-argument `date_trunc`, `+ interval '30 days'`) or
  stores a time without one (`timestamp`, `timestamp without time zone`, `timetz`). A
  deliberate line carries `-- time-lint: allow <reason>`. It is a heuristic; the clippy
  rules and the schema check are the hard ones.
- **The schema** (`owt_test::time_columns::assert_time_columns`, above), in the app's
  migration test.

The SQL lint and clippy go on a ratchet while an app adopts them, then hard-fail.
`just time-lint --update` writes `.time-lint-baseline` (`<count> <path>` per file with
findings); a file with more findings than its line fails, and so does one with fewer
until the line is lowered, so the counts only fall. A clippy site the app has not fixed
yet takes `#[expect(clippy::disallowed_methods, reason = "time baseline: ...")]`, which
the lint counts against the same file, once, also when rustfmt wraps the attribute over
several lines (it is read whole, up to 12 lines, and reported at its first). An applied migration keeps its line for good; a
new file starts at zero. When `--update` finds nothing it removes the file, and from
then on every finding fails.

```sql
-- A civil date the statement means: bound from owt_time::today(&clock, &zone).
SELECT id FROM requests WHERE due_on < $1;
-- Or, across owners, in each one's zone (owt_time::sql::today("p.timezone")).
SELECT r.id FROM requests r JOIN practices p ON p.id = r.practice
 WHERE r.due_on < (now() AT TIME ZONE p.timezone)::date;
-- Deliberate, on the line itself: an export's UTC day.
SELECT count(*) FROM events WHERE at::date = $1; -- time-lint: allow the export is UTC
```

### Background jobs

Every replica runs the same binary, so a periodic task runs everywhere unless it
says otherwise. `owt_runtime::jobs` gives three modes, all with jitter, a period or
fixed times ("At fixed times", below), a loop that survives a failed or panicking
run, and graceful shutdown:

- `every_replica`: idempotent work; the task takes its rows with `SKIP LOCKED`.
- `singleton`: at most one replica at a time, by a Postgres advisory lock that is
  tried and skipped, never waited on. The lock lasts as long as its connection, which
  is checked every `jobs::LOCK_CHECK`: a run whose connection drops (a failover, an
  idle timeout) is aborted at its next `.await`, as a crash would stop it, before
  another replica's run can overlap it. It needs a direct connection, not a
  transaction-mode pooler, behind which every run longer than a check is aborted;
  a check that itself takes longer than `LOCK_CHECK` aborts the run too. By default
  the lock's connection comes from the app's pool and is held for the whole run, so a
  task that also uses the pool needs a pool of two. `singleton_with` takes
  `PgConnectOptions` instead and holds the lock on a dedicated connection outside the
  pool, kept between ticks (one idle server connection per replica): an hour-long
  singleton then holds no pool slot. If that connection drops, the run is stopped as
  above and the next tick reconnects and contends for the lock again.
- `leased` (feature `redis`): one replica, the same one while it lives, by a Redis
  lease renewed while held; on shutdown it is released, so another replica takes over
  at once.

A job registered at run time (a singleton per live channel or tenant) goes on a
`jobs.child()`: cancelling the child's `shutdown()` token stops its loops and nothing
else, the parent's shutdown stops it too, and the parent's `stopped()` waits for it.
Keep the child beside what it serves, and give the family one `&'static str` name, not
one leaked name per instance: the name is the metrics' `job` label, so a per-instance
name grows the label set without bound. A run that lasts longer than a tick belongs on
`singleton_with`, so it never holds a slot of the app's pool; a long task that should
stop at removal, not at its end, watches the child's `shutdown()` itself.

Choosing: `singleton` for periodic work that one replica at a time does and that
needs only Postgres; `leased` when the work wants a sticky owner and a fast handover
at shutdown, or the app sits behind a transaction-mode pooler; the durable queue
("Durable job queue", below) for work items that must each run, survive a crash and
retry, rather than a tick that may be skipped.

```rust,no_run
use std::time::Duration;
use owt_runtime::jobs::{CancellationToken, Every, JobMetrics, Jobs, lease::Leases};

# async fn demo(pool: sqlx::PgPool, redis: redis::aio::ConnectionManager) -> anyhow::Result<()> {
let shutdown = CancellationToken::new();
let jobs = Jobs::new(shutdown.clone()).metrics(JobMetrics::prefixed("myapp"));

// Each replica sweeps, taking rows with FOR UPDATE SKIP LOCKED.
let p = pool.clone();
jobs.every_replica("weekly_pass", Every::new(Duration::from_secs(60)), move || {
    let p = p.clone();
    async move { sqlx::query("SELECT 1").execute(&p).await?; Ok(()) }
});

// One replica at a time drives the bots; the others skip that tick.
jobs.singleton("bots", Every::new(Duration::from_secs(30)), pool.clone(), 7_210_001, || async { Ok(()) });

// A long singleton on a connection of its own, outside the app's pool.
let opts = pool.connect_options().as_ref().clone();
jobs.singleton_with("rebuild", Every::new(Duration::from_hours(1)), opts, 7_210_003, || async { Ok(()) });

// A singleton per live channel, removed when the channel ends: its own child of `jobs`.
// One static name for the family (the metrics' `job` label); the lock id tells them apart.
let channel_id: i64 = 42;
let channel = jobs.child();
channel.singleton_with("channel_run", Every::new(Duration::from_secs(5)), pool.connect_options().as_ref().clone(), 7_220_000 + channel_id, || async { Ok(()) });
// ...when the channel ends: its loop stops (a run in progress finishes); the rest go on.
channel.shutdown().cancel();
channel.stopped().await;

// One replica owns the clock; the TTL outlasts the period so ownership sticks.
let leases = Leases::new(redis, Leases::new_holder_id(), "myapp")?;
jobs.leased("clock", Every::new(Duration::from_secs(1)), leases, "clock", Duration::from_secs(5), |held| async move {
    tokio::select! {
        () = held.lost() => {}  // another replica took over mid-run: stop owner-only work
        () = tokio::time::sleep(Duration::from_millis(200)) => {}
    }
    Ok(())
});

// At SIGTERM: stop the loops (runs in progress finish), then exit.
owt_runtime::serve::shutdown_signal().await;
shutdown.cancel();
jobs.stopped().await;
# Ok(()) }
```

Name each advisory lock id once, in one place in the app: two jobs sharing an id
exclude each other. Record runs with `JobMetrics::prefixed("myapp")`
(`<prefix>_job_runs_total{job,outcome}`, `<prefix>_job_seconds{job}`), and call its
`describe()` inside the closure passed to `owt_runtime::metrics::install`.

A leased job keeps its lease while its replica lives as long as the TTL outlasts the
period plus jitter: the lease is renewed at each tick, during a run, and when the run
ends. A lease is a Redis key: a Redis that evicts under memory pressure (as a cache
does) can drop it, and until the holder's next renewal fails (a third of the TTL) two
replicas may run the job. Work that must never run twice gets a `noeviction` Redis,
and checks `held.is_lost()` before each owner-only step.

`Leases::new` refuses the prefixes the cache refuses (see "Caching").

A run's panic, in the future or in the closure that builds it, is one failed tick;
the loop goes on.

**At fixed times.** `Every::new(period)` counts the period from when the loop starts.
`Every::aligned(period, offset)` runs at boundaries by the wall clock instead: each
instant a whole number of periods after the UNIX epoch, plus `offset`, in UTC. Jitter
comes after the boundary (a tenth of the period, at most 10 seconds, by default), and
it works with all three modes. The epoch was a Thursday, so a weekly boundary on
Monday is `aligned(7 * DAY, 4 * DAY)` (Monday 00:00 UTC), and Monday 03:00 is
`4 * DAY + 3 * HOUR`. An offset of a period or more is taken modulo the period. A run
that lasts past boundaries is followed by the next boundary after it ends; the missed
ones are skipped, not run in a burst. Every replica wakes at each boundary, and a
`singleton` keeps them from overlapping, not from running one after another, so the
task records the boundary it did (`Every::latest_boundary`) and does nothing for one
already done:

```rust,no_run
use std::time::{Duration, SystemTime};
use owt_runtime::jobs::{CancellationToken, Every, Jobs};
use owt_time::Clock;

# async fn demo(pool: sqlx::PgPool) {
const HOUR: Duration = Duration::from_hours(1);
const DAY: Duration = Duration::from_hours(24);
let jobs = Jobs::new(CancellationToken::new());

// Each Monday at 03:00 UTC, once, whichever replica gets there first.
let weekly = Every::aligned(7 * DAY, 4 * DAY + 3 * HOUR);
let (p, key, clock) = (pool.clone(), weekly.clone(), jobs.clock().clone());
jobs.singleton("close_week", weekly, pool.clone(), 7_210_002, move || {
    let (p, key, clock) = (p.clone(), key.clone(), clock.clone());
    async move {
        let now = SystemTime::from(clock.now());
        let Some(week) = key.latest_boundary(now) else { return Ok(()) };
        let week = week.duration_since(SystemTime::UNIX_EPOCH)?.as_secs() as i64;
        let mut tx = p.begin().await?;
        let fresh = sqlx::query("INSERT INTO closed_weeks (starts) VALUES (to_timestamp($1)) ON CONFLICT DO NOTHING")
            .bind(week)
            .execute(&mut *tx)
            .await?
            .rows_affected() == 1;
        if fresh {
            // ... close the week, in `tx`.
        }
        tx.commit().await?;
        Ok(())
    }
});
# }
```

**At a local hour.** `Every::daily_at(time, zone)` runs each day at a wall time in an
`owt_time::Zone`, following daylight saving time, where `aligned` boundaries are UTC.
The 23- and 25-hour days each run once: a time the clocks skip runs at the instant it
would have been (02:30 on the spring day in Chicago runs at 03:30 CDT), and a time the
clocks repeat runs at its first occurrence only (01:30 CDT, not 01:30 CST again). The
rest is as for `aligned`: jitter after the boundary (up to 10 seconds), missed
boundaries skipped, `latest_boundary` as the key of the day's work.

**The clock.** Boundaries are read from `Jobs::clock()`, an `Arc<dyn owt_time::Clock>`:
`SystemClock` unless `Jobs::with_clock` sets another. Give it the clock the app state
holds, and hand that clock to any task that derives a date (the day it closes, a
deadline it checks), so a test that moves an `owt_test::clock::ManualClock` moves the
schedule and the task together. An aligned or daily wait reads the clock at least once
a minute, so a test that sets the clock past a boundary sees the run within a minute of
tokio's time (at once under `start_paused`). Bookkeeping instants stay on the
database's clock: queue timing, `DEFAULT now()` stamps, `db::now`.

```rust,no_run
use std::sync::Arc;
use owt_runtime::jobs::{CancellationToken, Every, Jobs};
use owt_time::{Clock, SystemClock, Zone};

# fn demo() -> anyhow::Result<()> {
let clock: Arc<dyn Clock> = Arc::new(SystemClock); // a ManualClock in tests
let jobs = Jobs::new(CancellationToken::new()).with_clock(clock.clone());
let chicago: Zone = "America/Chicago".parse()?;
let at_two = time::Time::from_hms(2, 0, 0)?;
let c = clock.clone();
let z = chicago.clone();
jobs.every_replica("reminders", Every::daily_at(at_two, chicago), move || {
    let today = owt_time::today(&c, &z);
    async move {
        // ... send the reminders due `today`, idempotently.
        let _ = today;
        Ok(())
    }
});
# Ok(())
# }
```

### Durable job queue

`jobs` runs periodic work; `owt_runtime::queue` runs work items that must survive
crashes and deploys (a message to send, a file to process). Delivery is **at least
once**: a crash, a stale recovery, a heartbeat lost to a database blip or a put-back at
shutdown runs a job again, perhaps after the first run had its side effects. Handlers
must be idempotent; the enqueue key deduplicates enqueues, not executions.
Each job is a row of `owt_jobs`, a table the library migrates into its own ledger
(`_owt_runtime_migrations`): await `queue::migrate(&pool)` at start, before the first
enqueue.

- **Enqueue** with `Queue::enqueue`, or `enqueue_in(&mut tx, ..)` inside the app's
  own transaction, so the job exists exactly when the change that wants it commits.
  `Job::key` is an idempotency key: enqueueing the same key again returns the first
  job (`Enqueued { fresh: false, .. }`) for as long as its row lasts, a dead job's
  included: nothing new is queued until the dead job is discarded or redriven.
  `Job::delay` and `Job::run_at` schedule it. A keyed `enqueue_in` needs a
  `READ COMMITTED` transaction (the default); under `REPEATABLE READ` or
  `SERIALIZABLE` it returns an error saying so.
- **Claims** take due jobs oldest first with `FOR UPDATE SKIP LOCKED`, so replicas
  never take the same job or wait on each other. Each claim counts an attempt and
  takes the next number of the job's claim counter, which only rises. That number
  fences the claim (`Claimed::claim`): a claim that went stale and was given to
  another worker can no longer complete, fail, release or heartbeat the job. Fencing
  stops a stale worker from recording a result, not from running, hence the
  idempotence above; a `lost` outcome means the side effect may have happened twice.
- **Retries** back off exponentially with jitter (`Retry`, default 5 attempts from
  about 10 s, capped at an hour). After the last attempt, or when the handler returns
  `JobError::permanent(..)`, the job is **dead**: kept with its payload and last error
  for `Queue::dead`, `Queue::redrive` (queued again with fresh attempts) or
  `Queue::discard_dead`. `redrive_in(&mut tx, id)` and `discard_dead_in(&mut tx, id)`
  do the same inside the app's own transaction, so a change and its audit row commit
  together.
- **The worker** polls: it claims while it has free slots (`concurrency`) and, after
  a claim that finds nothing due, waits `Worker::poll` (default 5 s) before claiming
  again. A job that becomes due, a freshly enqueued one included, may therefore wait
  up to that interval before it starts; a queue that needs a quicker start sets
  `.poll(Duration::from_millis(500))` or so, at one claim query per interval per
  replica. There is no `LISTEN/NOTIFY` (see "Decisions"). The worker runs each job in its
  own task (a panic is a failed attempt), renews running jobs' heartbeats every third
  of `stale_after` (aborting a handler whose claim the heartbeat finds taken over, so
  a lost claim does not run on beside its replacement), and puts back jobs whose heartbeat went stale on any replica (a
  replica that died). Heartbeats and housekeeping run in tasks of their own, so a slow
  claim or purge never delays a heartbeat. Done jobs are purged after `retain_done`
  (7 days) in batches, which frees their keys. On shutdown it claims nothing more,
  gives running jobs `shutdown_grace` to finish, then aborts the rest and queues them
  again. The aborted attempt stays counted, so a handler that never returns reaches
  `max_attempts` and the job goes dead.

```rust,no_run
use std::time::Duration;
use owt_runtime::jobs::{CancellationToken, Jobs};
use owt_runtime::queue::{self, Claimed, Job, JobError, Queue, QueueMetrics, Retry};

#[derive(serde::Serialize, serde::Deserialize)]
struct SendReminder { appointment: i64 }

async fn send_reminder(job: Claimed) -> Result<(), JobError> {
    // A payload that never parses will not parse next time either.
    let r: SendReminder = job.json().map_err(JobError::permanent)?;
    let _ = r.appointment; // look the appointment up, send, ... (`?` retries)
    Ok(())
}

# async fn demo(pool: sqlx::PgPool) -> anyhow::Result<()> {
queue::migrate(&pool).await?;
let reminders = Queue::new(pool.clone(), "reminders")?.retry(Retry {
    max_attempts: 8,
    base: Duration::from_secs(30),
    cap: Duration::from_hours(2),
});

// In the transaction that books the appointment: one job per appointment.
let mut tx = pool.begin().await?;
let job = Job::json(&SendReminder { appointment: 42 })?
    .key("reminder:42")
    .delay(Duration::from_hours(23));
reminders.enqueue_in(&mut tx, job).await?;
tx.commit().await?;

// Redriving a dead job together with the app's own audit row.
# let dead_job_id = 7_i64;
let mut tx = pool.begin().await?;
reminders.redrive_in(&mut tx, dead_job_id).await?;
// ... insert the audit row on `&mut *tx` here ...
tx.commit().await?;

let shutdown = CancellationToken::new();
let jobs = Jobs::new(shutdown.clone());
reminders
    .worker(send_reminder)
    .concurrency(8)
    .metrics(QueueMetrics::prefixed("myapp"))
    .spawn(&jobs);

owt_runtime::serve::shutdown_signal().await;
shutdown.cancel();
jobs.stopped().await; // running jobs finish, or go back to the queue
# Ok(()) }
```

**Payloads are not encrypted.** The table, its backups and its replicas hold them as
they are. A payload carries references (an id the handler looks up), not personal or
health data; one that must carry such data is encrypted by the app before it is
enqueued. A done job's payload is emptied at once; a dead job's is kept for
redriving, so discard dead jobs the app will not redrive. The last error is stored
(cut to `queue::MAX_ERROR_CHARS`) and logged, so a handler keeps personal data out of
its error messages too.

`QueueMetrics::prefixed("myapp")` records `<prefix>_queue_jobs_total{queue,outcome}`
(`done`, `retried`, `dead` (a released job on its last attempt included), `lost`,
`released`, `recovered`),
`<prefix>_queue_job_seconds{queue}`, and, at each housekeeping pass,
`<prefix>_queue_depth{queue,state}` and `<prefix>_queue_lag_seconds{queue}` (how long
the oldest due job has waited); call its `describe()` inside the closure passed to
`owt_runtime::metrics::install`. Alert on lag and on dead jobs.

A worker without `Jobs` is `worker.run(shutdown).await`; `Queue::claim`,
`complete`, `fail` and `heartbeat` are there for an app that drives jobs itself.

### Front-end assets

The browser fetches nothing from another origin: whatever another origin serves runs
with the page's authority, and a page that needs public internet from the browser
breaks where there is none. Every asset is served by the app, by one of two routes:

- **From a CDN, hash-pinned:** list each file in `vendor.pins` at the repository root
  (`path url sha384-…`) and run `templates/vendor-js`, the only thing that downloads.
  It refuses any mismatch; to upgrade, change the URL and paste the hash it reports.
- **Built from npm:** `package-lock.json` is the integrity record, and the gate
  rebuilds and diffs the output.

Three tests hold it, one call each:

```rust
# fn main() {
# let d = std::env::temp_dir().join(format!("owt-readme-assets-{}", std::process::id()));
# std::fs::create_dir_all(d.join("templates")).unwrap();
# std::fs::create_dir_all(d.join("static")).unwrap();
# std::fs::write(d.join("templates/base.html"), "<script src=\"/static/htmx.min.js\"></script>").unwrap();
# std::fs::write(d.join("static/htmx.min.js"), "htmx").unwrap();
# let pin = owt_test::assets::sri(b"htmx");
# std::fs::write(d.join("vendor.pins"), format!("static/htmx.min.js https://unpkg.com/htmx.org {pin}\n")).unwrap();
# std::env::set_current_dir(&d).unwrap();
use owt_test::assets;

// No template loads a script, style, font or image from elsewhere.
assets::assert_no_remote_assets("templates");
// Every vendored file is byte-for-byte what its pin says.
assets::assert_vendored_files_match_pins("vendor.pins");
// No shipped script names a source map that isn't shipped.
assets::assert_no_dangling_source_maps("static");
# }
```

This is what makes a strict Content-Security-Policy (`headers::Csp`) enforceable:
nothing legitimate is left for it to block.

**Every class a template names is defined.** Tailwind writes rules only for utilities
it recognises, so a class it does not know (`btn`, `badge`, a typo) renders unstyled
while every golden passes. `owt_test::css::assert_template_classes_defined` reads the
`.html`, `.svg` and `.xml` templates and the **built** stylesheet, and fails on each
class no selector defines. Classes inside `{% if %}` count; one built around an
expression (`owt-alert-{{ level }}`) is skipped. The allowlist names script and test
hooks that nothing styles on purpose, exactly or as a prefix ending in `*`. A missing
stylesheet fails rather than passes, so the test runs where the stylesheet is built
(`just test` builds it first when `package.json` defines `css:build`, and says to run `npm ci` if `node_modules` is missing); `undefined_classes` returns the list instead of failing. In CI the
`css` job builds the stylesheet apart from the job that runs the tests, so an app that
calls this check sets `css-for-tests: true` on `rust-ci.yml`: the test job then runs
`npm ci` and the `css-script` before the checks (off by default; ignored when
`css-script` is empty).

```rust
# fn main() {
# let d = std::env::temp_dir().join(format!("owt-readme-css-{}", std::process::id()));
# std::fs::create_dir_all(d.join("templates")).unwrap();
# std::fs::create_dir_all(d.join("static/css")).unwrap();
# std::fs::write(d.join("templates/base.html"), r#"<button class="owt-button js-copy">Copy</button>"#).unwrap();
# std::fs::write(d.join("static/css/app.css"), ".owt-button{color:red}").unwrap();
# std::env::set_current_dir(&d).unwrap();
owt_test::css::assert_template_classes_defined("templates", "static/css/app.css", &["js-*"]);
# }
```

### Shared components

The pieces every page renders the same way are Askama templates compiled into
`owt-web`, embedded in a page as values: `{{ alerts }}`, `{{ field }}`. Their markup
carries only `owt-*` classes, which `tailwind/owt.css` defines over semantic tokens
(`--color-owt-ink`, `--color-owt-accent`, `--color-owt-danger`, `--radius-owt`…) with
plain defaults; an app redeclares any of them in its own `@theme` after the import and
the components take its look. Nothing to copy, and the app's stylesheet need not scan
the library (it cannot: Tailwind sees the app's templates only, which is why the
components name no utility class).

```rust
# fn main() -> askama::Result<()> {
use askama::Template;
use owt_web::flash::{Flash, Level};
use owt_web::pager::Pager;
use owt_web::request::RequestInfo;
use owt_web::ui::{Alerts, ErrorBody, Errors, Field, Pagination};

// A page names the components as fields and writes `{{ alerts }}` where they go.
#[derive(Template)]
#[template(source = r#"<form method="post">{{ alerts }}{{ errors }}{{ username }}{{ password }}{{ state }}</form>{{ pages }}"#, ext = "html")]
struct SignIn<'a> {
    alerts: Alerts<'a>,
    errors: Errors<'a, String>,
    username: Field<'a>,
    password: Field<'a>,
    state: Field<'a>,
    pages: Pagination<'a>,
}

let flashes = [Flash(Level::Info, "You were signed out.".into())];
let refused = vec!["That username and password don't match an account.".to_owned()];
let request = RequestInfo::at("/people?page=2");
let page = SignIn {
    alerts: Alerts { flashes: &flashes },
    errors: Errors { errors: &refused },
    username: Field::text("username", "Username").value("ada").autocomplete("username").required().autofocus(),
    // A password field never echoes its value.
    password: Field::password("password", "Password", "current-password").required(),
    // A `<select>` of (value, label) pairs; `value` picks the selected one. An empty
    // value with `required` is a placeholder the browser refuses. `Field::textarea`
    // is a `<textarea>` holding its value.
    state: Field::select("state", "State", &[("", "Choose…"), ("ar", "Arkansas"), ("tn", "Tennessee")])
        .value("tn")
        .required(),
    pages: Pagination::new(Pager { number: 2, pages: 7 }, &request), // links keep the rest of the query
};
let html = page.render()?;
assert!(html.contains(r#"<div class="owt-alert owt-alert-info" role="status">"#));
assert!(html.contains(r#"<option value="tn" selected>Tennessee</option>"#));
assert!(html.contains(r#"href="/people?page=3""#)); // root-relative: the same link in a fragment
assert!(html.contains(r#"href="/people""#)); // page 1 has one URL, not `/people?page=1`

// The body of a 404 or 500, for the app's error shell (see `error_pages`).
let body = ErrorBody::for_status(axum::http::StatusCode::NOT_FOUND).render()?;
assert!(body.contains("<h1>Page not found</h1>"));
# Ok(()) }
```

**Confirming a destructive POST.** `ui::Confirm` is the page between a link and the
deed: a heading, a sentence on what will happen, and a form that posts only when the
person presses the button, with a link back that changes nothing. It runs no script.
The app serves it from a GET and does the work in the POST; `hidden` carries the values
the POST needs. It adds no token: cross-origin posts are refused by the `CrossOrigin`
layer. It is styled by `owt-confirm*` and `owt-button*`, over the same tokens.

```rust
# fn main() -> askama::Result<()> {
use askama::Template;
use owt_web::ui::Confirm;

#[derive(Template)]
#[template(source = r#"<main>{{ confirm }}</main>"#, ext = "html")]
struct DeleteTerm<'a> {
    confirm: Confirm<'a>,
}

// GET /terms/7/delete renders this; the app's POST handler at the same URL deletes.
let page = DeleteTerm {
    confirm: Confirm::new("/terms/7/delete", "Delete \"Spring term\"?", "/terms/7")
        .detail("Its lessons go too. This cannot be undone.")
        .labels("Delete", "Keep it")
        .hidden(&[("next", "/terms")]),
};
let html = page.render()?;
assert!(html.contains(r#"method="post" action="/terms/7/delete""#));
assert!(html.contains(r#"<a class="owt-button owt-button-quiet" href="/terms/7">Keep it</a>"#));
# Ok(()) }
```

**In another language**, the app passes the words. A label, a hint, a message and an
error page's heading are the app's text already; what a component writes itself has
English defaults the app replaces: `Pagination::words` (`PagerWords`, read by screen
readers), and for sign-in with a provider `Buttons::words` and `Connections::words`
(see "Sign-in with a provider" above). `ErrorBody::for_status` is English: a page in
another language fills the fields itself.

```rust
# fn main() -> askama::Result<()> {
use askama::Template;
use owt_web::pager::Pager;
use owt_web::request::RequestInfo;
use owt_web::ui::{ErrorBody, PagerWords, Pagination};

let request = RequestInfo::at("/es/people?page=2");
let pages = Pagination::new(Pager { number: 2, pages: 7 }, &request).words(PagerWords {
    nav: "Páginas",
    previous: "Página anterior",
    next: "Página siguiente",
});
assert!(pages.render()?.contains("Página siguiente"));

let body = ErrorBody {
    title: "Página no encontrada",
    detail: "No hay nada en esta dirección.",
    home: "/es",
    home_label: "Volver al inicio",
    ..ErrorBody::for_status(axum::http::StatusCode::NOT_FOUND)
};
assert!(body.render()?.contains("<h1>Página no encontrada</h1>"));
# Ok(()) }
```

An app with a look of its own sets the tokens once. A dark theme is the same tokens
again under a media query or a class: `@theme` emits them as custom properties on
`:root`, and the components read the properties, so whatever redeclares them nearer
the element wins.

```css
@import "tailwindcss" source(none);
@import "@onewaytek/owt-stack/tailwind/owt.css";
@source "../templates";
@theme {
  --color-owt-ink: var(--color-slate-900);
  --color-owt-accent: var(--color-emerald-700);
  --color-owt-on-accent: white;
  --radius-owt: 0.75rem;
}
/* Dark: follow the system, or `:root[data-theme="dark"]` for a switch the app owns. */
@media (prefers-color-scheme: dark) {
  :root {
    --color-owt-ink: var(--color-slate-100);
    --color-owt-muted: var(--color-slate-400);
    --color-owt-surface: var(--color-slate-900);
    --color-owt-line: var(--color-slate-700);
    --color-owt-accent: var(--color-emerald-400);
    --color-owt-on-accent: var(--color-slate-950);
    --color-owt-success-soft: var(--color-green-950);
    --color-owt-info-soft: var(--color-blue-950);
    --color-owt-warning-soft: var(--color-yellow-950);
    --color-owt-danger-soft: var(--color-red-950);
  }
}
```

**Buttons** come in four weights. `owt-button` is the primary (accent fill);
`owt-button owt-button-secondary` is outlined; `owt-button owt-button-danger` is a
filled red for the one destructive action a form exists for; and
`owt-button owt-button-quiet` is a low-emphasis, underlined button in the ink colour
for harmless actions (Pin, Hide, Cancel, Sign out). A quiet button that destroys
something adds `owt-button-quiet-danger`, which turns it red, so red always means
danger: `<button class="owt-button owt-button-quiet owt-button-quiet-danger">Remove</button>`.
Every weight shows a 2 px ink outline, offset 2 px, on keyboard focus
(`:focus-visible`); a mouse click draws none.

Two forms on one page with a field of the same name give each its own `id`
(`Field::text("email", "Email").id("invite-email")`), so labels and
`aria-describedby` stay attached to the right input. Page links drop `?page=1`, so
the first page of a list has one URL.

### Tests

```rust
use axum::{Router, routing::get};
use owt_test::{Client, fragment, golden::{Golden, Normalizer}};

# #[tokio::main(flavor = "current_thread")]
# async fn main() {
let app = Router::new().route("/", get(|| async { "<main id=\"m\"><p>Hi</p></main>" }));
// Carries cookies between requests, and sends a body of known size with the
// `Content-Length` a browser sends, so `owt_web::nul` and `Limits` read it.
let browser = Client::new(app);
let page = browser.get_page("/").await; // a page load: Sec-Fetch-Dest: document
assert_eq!(page.status, 200);

// A page and its fragment render one region alike.
fragment::assert_same_element(&page.text(), "<main id=\"m\"> <p>Hi</p></main>", "#m");

// Golden pages: compared modulo layout, with what changes per run masked.
// `UPDATE_GOLDEN=1 cargo test` rewrites the snapshots; review the diff.
// `asset_versions` drops the `?v=…` fingerprint from URLs under `/static/` (and only
// those: a page link like `/watch?v=abc` keeps it), so a snapshot recorded with the
// stylesheet built matches a test job that builds no CSS. Assets under another prefix:
// `asset_versions_under("/assets")`. `minutes` masks `owt_web::text::minute`'s
// `2026-12-06 1:49 PM CST` (any zone's label), so the snapshot survives the clock and DST.
let normalize = Normalizer::new()
    .uuids("<uuid>")
    .asset_versions()
    .minutes("<when>");
# if false { // no snapshots beside the README
let mut golden = Golden::new("tests/golden/pages");
golden.take("home", normalize.normalize(&page.text()));
golden.check(); // a Golden dropped unchecked fails the test
# }
# }
```

`Client::get_page` loads a page as a browser does (`Sec-Fetch-Dest: document`,
`Sec-Fetch-Mode: navigate`, `Accept: text/html`), which is what the accounts' policy
gate interrupts: test a gate, or anything else that tells page loads from fetches,
with it. `Client::get` sends no fetch metadata, as a non-browser client.

A `Client`'s requests come from a fixed peer, `owt_test::PEER` (`192.0.2.1:40000`),
as axum's `MockConnectInfo` gives it, so a handler taking `ConnectInfo<SocketAddr>` or
`ClientIp` (and code reading `owt_web::client_ip::peer`) answers in-process without a
peer extension of the app's own; code that reads `Extension<ConnectInfo<SocketAddr>>`
or the `ConnectInfo` extension directly sees none;
`Client::with_peer(Some(addr))` picks another, `with_peer(None)` none. A
`MockConnectInfo` or `Extension(ConnectInfo(..))` layer on the router still decides,
so an app that adds one keeps its address.

**Accounts in tests.** Seal the session directly instead of signing in through the form,
which costs an Argon2 round per test, and keep the helper out of the production crate:
`owt-test` is a `[dev-dependencies]` entry and nothing else, because
`Client::sign_in_as` seals a session for any account. `owt_test::accounts::test_key()`
is a fixed, public session key for the test's `Sessions`; `accounts::create` (and
`create_staff`, `create_with_password`, the one that hashes) makes an account;
`Client::sign_in_as(&sessions, &account)` sets the cookie `owt_accounts::session::sign_in`
would, for any session type that implements `owt_accounts::session::Signed`;
`accounts::agree_to_current` records the account's agreement to the current version of
every published policy, so the gate lets it through; and `Client::sign_in_new` does all
three for a fresh account.

```rust,no_run
use std::time::Duration;
use axum::Router;
use owt_accounts::session::Data;
use owt_test::{Client, accounts};
use owt_web::session::Sessions;

# async fn run(app: impl FnOnce(&Sessions<Data>) -> Router, pool: sqlx::PgPool) {
let sessions = Sessions::<Data>::new(accounts::test_key(), "s", Duration::from_hours(1), false);
let client = Client::new(app(&sessions));
let ada = client.sign_in_new(&pool, &sessions, "ada").await; // signed in, policies agreed
assert_eq!(client.get_page("/me").await.status, 200);
# let _ = ada;
# }
```

`just dev-only` (part of `just check`) fails if a crate of the workspace depends on
`owt-test`, or turns on `owt-accounts`' `test-util`, outside `[dev-dependencies]`; an app
can run `cargo tree --edges normal,build -i owt-test` and `cargo tree --edges
normal,build -e features -i owt-accounts` (looking for `feature "test-util"`) on its own
workspace.

**A schema per test.** `#[sqlx::test]` names its database from a hash of the test's
module path alone and creates it on the server `DATABASE_URL` names, so the same test
run from two worktrees, or from two apps with tests at one path, asks the shared server
for the same name twice: one run drops the other's database, or fails with "database
`_sqlx_test_…` already exists". A per-worktree `DATABASE_URL` does not help, because
database names are server-wide, and sqlx offers no way to rename them. Tests that
share a server use `owt_test::schema::TestSchema` instead, in a plain `#[tokio::test]`
(it replaces `#[sqlx::test(migrations = false)]`): it creates
`owt_test_<checkout>_<pid>_<nonce>_<sequence>` (eight hex digits of a hash of the host
name and the `CARGO_MANIFEST_DIR` you pass, the process id, eight random hex digits
drawn once per process, and a counter; under 63 bytes; the nonce keeps apart processes
with one pid in containers that share a host name and path)
in the database `DATABASE_URL` names, and gives its pool `search_path = <schema>,
public`. It needs `CREATE` on the database, not `CREATEDB`, and avoids the checkpoint
each `DROP DATABASE` forces. It returns `None` when `DATABASE_URL` is unset, so the
test skips. Queries that name `public.` bypass the `search_path`; leave the schema out
of the app's SQL.

The test ends with `db.close().await`, which closes the pool and drops the schema with
its contents. Dropping the value does the same as a fallback, from a thread of its own.
Both first end the pool's server sessions (they carry the schema's name as
`application_name`), so a transaction dropped open or a pool clone still held in app
state cannot keep `DROP SCHEMA` waiting, and both give up after 30 seconds in all. A run that
is killed or aborted leaves its schema behind; the next `create` in the same checkout
drops it, along with any schema of that checkout whose process is no longer running
on this host (Linux only, as the check reads `/proc`).

`CREATE EXTENSION` installs into the first schema on the `search_path`, which is the
test's. A migration that creates an extension names the schema
(`CREATE EXTENSION IF NOT EXISTS citext SCHEMA public`), or the extension is installed
in `public` beforehand; otherwise the first test's schema holds it, concurrent schemas
fail with `type "citext" does not exist`, and dropping that schema removes it. Each
schema runs its migrations in full, and the advisory locks behind them
(`owt_accounts::migrations::LOCK_ID`, the app's `migrate_locked` id) are database-wide,
so the migrations of every test, worktree and app sharing the database queue behind
one another: correct, and slower under parallel load.

```rust,no_run
use owt_test::schema::TestSchema;

# static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate::Migrator::DEFAULT;
// static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!(); // the app's migrations/
# async fn run() {
let Some(db) = TestSchema::create(env!("CARGO_MANIFEST_DIR")).await else {
    return; // no DATABASE_URL: skip
};
owt_accounts::migrations::start(db.pool(), || {
    owt_runtime::db::migrate_locked(db.pool(), &MIGRATOR, 8_531_207)
})
.await
.unwrap();
// ... test against `db.pool()`, then:
db.close().await;
# }
```

**Migrations as the owner, not a superuser.** `DATABASE_URL`'s role is usually a
superuser, and a superuser skips row-level security entirely, `FORCE ROW LEVEL
SECURITY` included: a migration that reads a forced table (a backfill joining a
tenant table, say) sees every row in the tests and none in a deployment, where it runs
as the schema's owner. `TestSchema::create_owned` makes the schema's owner a role of
its own (named as the schema; `NOSUPERUSER NOBYPASSRLS`, dropped with it) and runs the
pool as that role, so the migrations and the test meet the policies as a deployment
does. `OWT_TEST_OWNER=1` in the environment turns every `TestSchema::create` into
`create_owned`, so a suite switches without a code change (an app's `just test`
recipe or CI's `extra-env`). The role holds `CREATE` on the database, as a
deployment's owner of its database does, so a trusted extension installs (`CREATE
EXTENSION IF NOT EXISTS pgcrypto SCHEMA public`) and stays installed after the role
is dropped. It is opt-in: a migration that needs a superuser (an untrusted extension,
a role, a `public` table) or a test that inspects other sessions fails under it, as the
migration would in a deployment. `DATABASE_URL`'s role needs `CREATEROLE`; the shared
test server's superuser has it. A role whose schema was never made is swept with the
leaked schemas.

`OWT_TEST_OWNER` reaches `TestSchema` only. `#[sqlx::test]` connects as
`DATABASE_URL`'s role, runs the migrations before the test body, and drops only the
database it made, so a role made for it would outlive it; owt-test offers no owner
mode for it. A suite on `#[sqlx::test]` that needs the owner moves those tests to
`TestSchema::create_owned`.

```rust,no_run
use owt_test::schema::TestSchema;

# async fn run() {
let Some(db) = TestSchema::create_owned(env!("CARGO_MANIFEST_DIR")).await else {
    return;
};
// migrations and queries on `db.pool()` run as the schema's owner, under its RLS
db.close().await;
# }
```

**Migrated once, copied per test.** Running every migration in every test's schema is
most of a suite's time once it has a few dozen migrations, and the advisory locks behind
them queue the tests of every process on the database. `TestSchema::create_migrated`
takes a `Template` instead: the migrations as a closure over a pool, and a key built from
the migrators they apply. The first test to ask for a key migrates a template database,
`owt_tmpl_<16 hex digits of the key>`, under an advisory lock of the key, so parallel
test processes (and worktrees with the same migrations) build it once; every test then
gets a database of its own copied from it by `CREATE DATABASE … TEMPLATE`, a file copy of
some tens of milliseconds whatever the migrations cost, which carries every table, row,
function, trigger, policy, grant and owner over unchanged. The template migrates in a
schema named `owt_template`, which each copy renames to the test's name, so `name()`,
`search_path` and `current_schema()` are as under `create`; a migration therefore never
names its schema (no `SET search_path = …` in a function); the build reads the
function bodies and `SET`s, defaults and constraints for the name and fails, naming
them, when one is there. `close()` drops the copy
from a thread of its own that the test does not wait for, and a process sweeps its
checkout's leaked copies (and schemas) once, at its first copy, so a copy left when the
process exits goes with the next run's sweep. Postgres 13
or later is needed (`DROP DATABASE … WITH (FORCE)`), and `DATABASE_URL`'s role needs
`CREATEDB` (and `CREATEROLE` for the owner mode); the shared test server's superuser has
both.

The key covers each migration's version, description and checksum (`.migrator(&m)`),
any `.key(part)`, owt-test's version and the owner mode, not the closure's code: a step
in Rust or seed rows that can change go into `.key(…)`, or the template outlives them. A
new key builds a new template, and the build drops the templates the same checkout built
under the same label before it, and any older than a week. `OWT_TEST_OWNER=1` (or
`create_owned_migrated`) builds the template as a role of its own, `NOSUPERUSER
NOBYPASSRLS`, which owns the schema and its objects and which every copy's pool works as,
so the migrations and the tests meet row-level security as under `create_owned`. The
template database gets each extension `DATABASE_URL`'s database has in `public` before
the migrations run, as the shared database offers them to `create`. `OWT_TEST_TEMPLATE=0`
turns copying off: `create_migrated` is then `create` followed by the closure on the pool,
for comparing the two or for a server where the role lacks `CREATEDB`.

```rust,no_run
use owt_test::schema::{Template, TestSchema};

# static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate::Migrator::DEFAULT;
// static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!(); // the app's migrations/
fn template() -> Template {
    Template::new("my-app", |pool: sqlx::PgPool| async move {
        owt_accounts::migrations::start(&pool, || {
            owt_runtime::db::migrate_locked(&pool, &MIGRATOR, 8_531_207)
        })
        .await
        .map(drop)
    })
    .migrator(&owt_accounts::migrations::migrator())
    .migrator(&MIGRATOR)
}

# async fn run() {
let Some(db) = TestSchema::create_migrated(env!("CARGO_MANIFEST_DIR"), &template()).await
else {
    return; // no DATABASE_URL: skip
};
// the app's tables are in `db.pool()`'s schema already; test, then:
db.close().await;
# }
```

A suite on `#[sqlx::test]` migrates a database per test and cannot be pointed at a
template, so it moves to `create_migrated` in a plain `#[tokio::test]`: the test takes
its pool from `db.pool()` where it took the macro's `PgPool` argument, and ends with
`db.close().await`. That also gives it the per-checkout names (above) and the owner
mode, which `#[sqlx::test]` lacks.

Tests that keep `#[sqlx::test]` need a server of their own per checkout.

`owt_test::Server::spawn(router)` serves on an ephemeral port for WebSocket and SSE
tests. Test requests carry no `Origin`, so cross-origin protection lets them through;
set `Sec-Fetch-Site: cross-site` on one to test the protection itself.

## Commands, CI, releases and deployment

**Day to day:** vendor the scaffolding (below) and copy `templates/compose.yaml` into the app,
and `templates/renovate.json` as `renovate.json`, so the app's crates, npm packages,
owt-stack release pins, action and workflow pins and base images move by Renovate's
pull requests instead of by hand at the next adoption ("Dependency updates", below).

**Dependency updates.** A self-hosted Renovate (`.github/workflows/renovate.yml`)
opens the update pull requests, as the GitHub App it runs as. An app takes part with
a `renovate.json` at its root; a repository without one is skipped, and none gets an
onboarding pull request:

```json
{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": ["github>onewaytek/owt-stack//renovate/default#vX.Y.Z"]
}
```

`#vX.Y.Z` is the release the app adopts (`renovate/default.json` extends
`base-images.json` at the same tag); the owt-stack pull requests below move it with
the rest. `renovate/default.json` gives:

- **Every pull request targets `main`,** also in an app whose default branch is `rc`:
  a bump reaches `rc` through `promote-rc.yml` like any other pull request, and review
  before `main` stays where it was. Renovate reads `renovate.json` from the default
  branch, though: such an app is renovated once the file is on `rc`, and skipped until
  then.
- **Crates and npm packages** as `fix(deps):`, a patch release once merged; minors and
  patches grouped per ecosystem (`Rust crates (minor and patch)`, `npm packages (minor
  and patch)`), each major alone, and a release only once it is three days old
  upstream. A Cargo range that already admits the new version (`tokio = "1.47"`) moves
  only `Cargo.lock`. Each Monday, `fix(deps): refresh lock files` updates what no
  manifest names.
- **An owt-stack release** in one `fix(deps)` pull request (`owt-stack`), whatever
  the update type: every crate pinned with `git = "https://github.com/onewaytek/owt-stack",
  tag = "vX.Y.Z"` in `Cargo.toml`, the stylesheet's
  `"@onewaytek/owt-stack": "github:onewaytek/owt-stack#vX.Y.Z"` in `package.json`,
  and the reusable workflows pinned by commit, with no minimum age. Renovate reads
  both git pins natively (by GitHub tag, with the `v` kept), and rewrites `Cargo.lock`
  and `package-lock.json`; check the lock's `resolved` commit of the stylesheet as
  **Tailwind:** says. The pull request is the release's adoption: its upgrade notes
  are the app's work on that branch.
- **Action pins** (`uses: …@<commit> # vX.Y.Z`, a job's `container:` image) in one
  `ci(deps):` pull request on the first Monday of the month: no release, so no rc or
  main image. Renovate moves the commit and rewrites the comment with it, and leaves
  the `# owt:app` markers of an app's own lines alone; third-party actions wait three
  days. Minor, patch and digest updates automerge; a major is a pull request of its
  own (`GitHub Actions (major)`). A job container image's digest-only bump comes on
  its own twice a week and automerges after its checks once the digest is 24 hours
  old; a tag change waits for review.
- **Automerge** is on for patch and minor updates and for digest-only bumps, once the
  checks are green (Renovate merges the pull request itself, not GitHub's auto-merge).
  A major update and an owt-stack release open a pull request and never automerge.
- **The Rust toolchain** (owt-stack only): the `hi/rust` digest recorded in
  `rust-toolchain.toml`, and both toolchain files' channel, move in one `Red Hat
  hardened images` pull request ("Toolchain"). An app's copy moves with an owt-stack
  release.
- **Base images** as `base-images.json` says (**Base images**, under "Deploying with
  GitOps"): a digest-only bump automerges, as a CI container image's does.
- Monday and Thursday mornings (UTC), at most six open pull requests per repository,
  no dependency dashboard. A vulnerability alert (the repository's "Dependabot
  alerts" setting stays on) gets its pull request as soon as Renovate sees it, outside
  the schedule; Dependabot's own version and security-update pull requests are off,
  and the app keeps no `.github/dependabot.yml`.

An app adds rules after the `extends`. One that must never automerge (regulated
data) turns the base-image digests off too:

```json
{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": ["github>onewaytek/owt-stack//renovate/default#vX.Y.Z"],
  "automerge": false,
  "packageRules": [{"matchPackageNames": ["*"], "automerge": false}]
}
```

**The Renovate run.** `renovate.yml` runs the Renovate container (pinned by digest,
moved by Renovate itself) on the ARC runners, with an installation token minted from
the GitHub App's `app-client-id` and `app-key` secrets for contents, pull requests,
issues, workflows and commit statuses (write), checks and Dependabot alerts (read); it
asks the workflow token for nothing and commits through the API, signed as the App. The
container runs as root (`options: --user root`): the image's own user cannot write the
runner's file-command files, so even the first step would fail. It
renovates every repository the App is installed on that `autodiscover-filter` (a JSON
list of globs or `/regex/`, `!` negating) admits, one run at a time per calling
repository, and does nothing (a notice) without the secrets. Renovate's log names
every repository and dependency it visits, so a public repository's caller renovates
public repositories only and names them in `repositories` (names without the owner,
comma separated), which mints the token for those alone; left empty, the token reaches
every repository the App is installed on. This repository's `renovate-run.yml`
renovates itself with a token for itself (its action pins ship to apps, so they are
`fix(deps)` here, twice a week), and the apps are renovated from a caller in a private
repository:

```yaml
name: Renovate
on:
  schedule: [{cron: "17 1,5 * * 1,4"}]   # twice inside the preset's schedule
  workflow_dispatch:
permissions: {}
jobs:
  renovate:
    uses: onewaytek/owt-stack/.github/workflows/renovate.yml@<commit>  # vX.Y.Z
    with:
      autodiscover-filter: '["onewaytek/*", "!onewaytek/owt-stack"]'
    secrets:
      app-client-id: ${{ secrets.RENOVATE_APP_CLIENT_ID }}
      app-key: ${{ secrets.RENOVATE_APP_KEY }}
```

The second run of a morning is the one that automerges an update whose checks
passed after the first. `dry-run: true` logs what would change and changes nothing.
A lock-file update runs cargo and npm with package scripts off (`allowScripts`), and
those processes see Renovate's short list of environment variables, not the job's. The one
command a configuration may run is `bash scripts/toolchain.sh sync` (the toolchain rule).
`just renovate-validate` runs Renovate's validator, at `renovate.yml`'s version, over
the presets; `just ci-config` checks their rules without the network.
Every app then answers to the same commands, with `just` 1.58 or newer (`owt.just`
marks its default recipe with the `[default]` attribute, which older releases fail to
parse; CI installs a newer one):

```sh
just setup        # npm ci, sqlx-cli and cargo-audit at CI's versions
just hooks        # git uses .githooks/: pre-push checks formatting and commit messages
just db           # Postgres 18 and Redis 8 (compose.yaml), then the migrations
eval "$(just dev-db)"  # or: a migrated database of this worktree's own on a shared server
just dev          # the app, with the stylesheet rebuilt on change
just check        # the gate: fmt, time-lint, audit, clippy, rustdoc, .sqlx freshness, tests
just test --test worlds  # builds the stylesheet first when package.json has css:build (npm ci before)
just prepare      # regenerate .sqlx/ after changing a query
just drift        # the vendored scaffolding against the owt-stack release Cargo.lock pins
just time-lint --update  # rewrite .time-lint-baseline after fixing findings ("Time and dates")
```

**Scaffolding:** the files every app shares are vendored from `templates/` at the
release the app pins, verbatim, and checked: `rust-ci.yml`'s `template-drift` step
(on by default) fetches owt-stack at the commit the app's `Cargo.lock` pins and runs
`scripts/template-drift.sh` from it, which refuses every difference it finds;
`just drift` runs the same check locally. An app adopting a release copies them again:

| From `templates/` | To the app | Checked |
|---|---|---|
| `owt.just` | `owt.just` | byte for byte |
| `githooks/pre-push` | `.githooks/pre-push` | byte for byte |
| `rust-toolchain.toml` | `rust-toolchain.toml` | byte for byte (owt-stack's channel), or but for its `channel`, `# image:` and `# hold:` lines under a hold ("Toolchain") |
| `owt-audit.toml` | `.cargo/owt-audit.toml` | byte for byte |
| `time-lint` | `scripts/time-lint` | byte for byte |
| `clippy.toml` | `clippy.toml` (or `.clippy.toml`) | every `path` of its `disallowed-methods` present; the app keeps its own settings and entries beside them |
| `crypto-profile.toml` | the root `Cargo.toml`'s `[profile.dev.package.*]` | each section whose package is in the app's `Cargo.lock`, with `opt-level = 3` (a package the lockfile lacks is left out) |
| `workflows/<name>.yml` | `.github/workflows/<name>.yml` (or `.yaml`) | but for lines ending in `# owt:app`, and every owt-stack `uses:` (in any `*.yml` or `*.yaml` workflow) pinned at the `Cargo.lock` commit; `ci.yml` required, the others when present |
| `lints.toml` | `Cargo.toml`'s `[lints.*]` or `[workspace.lints.*]` | every line present with its value; the app may add single-lint allows of its own, never a group-level one (`all`, `pedantic`, `correctness`, `suspicious`, `style`, `complexity`, `perf`, `cargo`, `nursery`, `restriction`, rust's `warnings`), in any `Cargo.toml`; with `[workspace.lints.*]`, every member crate (and a root package) carries `[lints] workspace = true` |
| `build.rs` | `build.rs` beside each crate's `migrations/` | the crate's `build.rs` prints `cargo:rerun-if-changed=migrations` (an app's own build script adds that line) |
| `justfile`, `CLAUDE.md`, `renovate.json` | `justfile`, `CLAUDE.md`, `renovate.json` | starting points, not checked |

The check also refuses a dependency the app names directly (in any `Cargo.toml`
outside `target/`) at another major than owt-stack's `[workspace.dependencies]`
(`0.x` counts the minor; a renamed dependency, `package = "..."`, counts as the
package it names), so `sha2`, `hmac`, `base64`, `rand` and the rest stay one
version per lockfile.

**Toolchain.** The Rust toolchain every repository builds with is the rustc shipped in
the newest `registry.access.redhat.com/hi/rust:1`. owt-stack records that image as
`name:tag@sha256` in a `# image:` line of `rust-toolchain.toml` (and its copy,
`templates/rust-toolchain.toml`), and `channel` is the image's `rustc` version. The
Renovate preset moves the digest under the schedule and automerge rules of the other
`hi/*` images, and a self-hosted Renovate's postUpgradeTask, `scripts/toolchain.sh sync`,
sets `channel` in both files in the same pull request. (A workflow on the Renovate branch
would push with a token whose commits start no checks; the task commits as Renovate, so
the pull request is checked.) The host lists `bash scripts/toolchain.sh sync` in its
`allowedCommands`. The script reads the rustc from the image's config in the registry
(`RUST_VERSION`), so it needs `curl` and no container runtime. `just check` runs
`scripts/toolchain.sh check`, which fails when the channel differs from the recorded
image's rustc, naming both versions and the fix. The preset's toolchain rule applies to
owt-stack alone: an app's `rust-toolchain.toml` is a copy that changes with an owt-stack
release.

An app does nothing for a new channel beyond the usual bump of the owt-stack pin and the
re-vendoring of the template ("Scaffolding"): the template carries the channel, and the
drift check holds the app to the channel of the release it pins.

A repository whose update to the newest rustc causes trouble keeps an older channel and
records why, with one line in its `rust-toolchain.toml`:

```toml
# hold: 1.100.0 because a new lint fails the build (card 123)
channel = "1.100.0"
```

The line is `# hold: <channel> because <reason> (card <id>)`, and its channel is the file's.
A hold without a reason or a card, a hold for another channel than the file's, and a
hold on the channel the release already carries fail the drift check. A held file
otherwise equals the template but for its `channel`, `# image:` and `# hold:` lines, and
the check prints a warning naming the reason on every run. The hold comes off when the
app adopts the channel.

An app whose Dockerfile builds `FROM registry.access.redhat.com/hi/rust:1@sha256:…`
compiles with that image's rustc. `rust-ci.yml`'s `Builder image toolchain` step (it runs
with `template-drift`) reads the rustc from the image's config, without pulling it, and
fails unless it equals the app's channel or the channel is held. The message says to adopt
the owt-stack release that carries the channel. `image.yml`'s default builder
(`rust:1-trixie`) is unchanged.

The app's `justfile` imports the shared recipes and holds only its own. A variable or
recipe it defines replaces `owt.just`'s (`set allow-duplicate-variables` and
`set allow-duplicate-recipes`, as `templates/justfile` sets them). A setting is not
replaceable: `set shell` and `set dotenv-load` are `owt.just`'s, and setting either
again in the app's `justfile` is an error. A bare `just` lists the recipes, whichever
recipe the app defines first:

```just
set allow-duplicate-recipes := true
set allow-duplicate-variables := true

import 'owt.just'

migrate_command := "SQLX_OFFLINE=true cargo run --locked -- migrate"  # an app on owt-accounts' ledger
test_threads := "4"  # RUST_TEST_THREADS for `just test`, where pools time out under more
css_watch := "npm run css:watch"  # `just dev`'s stylesheet watcher: Tailwind's CLI by default, "" for none

# ---- app recipes ----
```

A workflow caller's app-specific values (the database, the binary, a cron minute of the
app's own) sit on lines ending in `# owt:app`, and an input of the app's own is added
the same way; everything else, comments included, is the template's.

**Concurrency groups:** the callers cancel what a newer run supersedes and queue what
must finish. `pr.yml` groups its checks and commit lint by pull request number with
`cancel-in-progress: true`, so a newer push cancels the older run (the rc promotion keeps
the queued `promote-rc` group, which never cancels); `housekeeping.yml` groups its artifact
cleanup by branch and cancels (the six-hourly sweep catches a cleanup skipped), cancels a
pull request's ghcr dry run, and queues a scheduled prune and `ghcr-delete`; `release.yml`,
`rc-nightly.yml`, `image.yml` and `requeue-rc.yml` queue and never cancel, so no half-published
image or tag results. owt-stack's own `ci.yml` and `chart.yml` cancel a superseded pull
request run and queue main's; `again` runs in the same run as `ci`, so a group never
cancels it. The groups are verbatim template lines, not `# owt:app` ones; an app gets them
by re-vendoring at its next owt-stack bump, and `scripts/template-drift-test.sh` asserts them.

**Cron slots:** the templates' schedules (`release.yml` `30 0`, `rc-nightly.yml`
`45 1`, `requeue-rc.yml` `23 7,19`, `housekeeping.yml` `41 */6` and `17 5 * * 1`) are
one app's slot, not a default to keep: every app that keeps them starts its jobs in the
same minute and queues behind the others on the shared runners. Give each app a row of
its own in an allocation the organization keeps (one table, every app's minutes for
every caller), with a few minutes between apps (rc-nightly merges main into rc and
needs no order against `release.yml`); keep each cron's hour and day fields (`*/6`, `7,19`, the weekly one's
`* * 1`), so only the minute, and rc-nightly's and the weekly job's hour, move.
An app that releases only by hand deletes `release.yml`'s two schedule lines (`schedule:`
and its cron, both `# owt:app`) and keeps `workflow_dispatch`; an empty `schedule: []`
is an invalid workflow on GitHub.

`just audit` passes an id in `.cargo/owt-audit.toml` to cargo-audit, beside the app's
own `.cargo/audit.toml`, only for a lockfile where the crate the id names
(`"RUSTSEC-…", # crate`) is a dependency, direct or not, of an owt-stack package (one
whose `source` is the owt-stack repository): each reason there is about the path
through owt-stack. A crate the app gains some other way, or that its lockfile never
had, gets the advisory, and the app's `.cargo/audit.toml` keeps only the advisories of
its own dependencies, with its own reasons. With the owt-* crates patched to a local
path (no `source`), none of owt-stack's ignores apply.
An app's extra pre-push checks are executables in `.githooks/pre-push.d/` (below), not
edits to the hook.

`just check` is the gate before every commit, and CI runs the same command, so the
two lists of checks can't drift. Its first step, `just migrate`, applies the app's
migrations to `DATABASE_URL`, before clippy, rustdoc and the tests compile the
`query!` macros against that schema and before the `.sqlx` check compares the
committed query metadata with it. So point `DATABASE_URL` at a database of the app's
own (`just db`'s, or a scratch one on a shared server, `createdb myapp_check`), never
at one another app migrates: outside CI, the recipe refuses a server's shared
`postgres` or `template1` database, and a URL that names none (the user's name is
then the database).
**Hooks:** copy `templates/githooks/pre-push` to the app's `.githooks/pre-push` and run
`just hooks` once per clone or worktree (`git config core.hooksPath .githooks`). Before
every push it runs `cargo fmt --check` and lints each commit the push adds by the
rules CI's commitlint applies (an allowed type, a lower-case subject unless it opens
with a code identifier, a header of at most 120 characters), so what CI would refuse
for either never leaves the machine. `git push --no-verify` skips it; `pre-push --lint`
lints one message on stdin. Then it runs each executable file in
`.githooks/pre-push.d/`, in name order, with the hook's arguments and the same ref
lines on stdin; one that fails refuses the push (the rest still run). An app's own
checks go there (`just doc`, a migration test), so the hook itself stays verbatim.
The commits a push adds are, for each ref it updates, those between the remote's object
and the local one (a push to `rc` never lints what `rc` already holds), and for a new
ref those on no remote-tracking ref; run by hand, the current branch's commits on no
remote-tracking ref. The `pre-push.d/` scripts start at the top of the work tree
without the repository-scoped variables git exports to a hook (`GIT_DIR`,
`GIT_INDEX_FILE`, `GIT_WORK_TREE` and the rest of `git rev-parse --local-env-vars`), so
a script that builds a throwaway repository in a temporary directory (a lint's
self-test) commits and configures there, never in the repository being pushed. This
repository runs the same file from its own `.githooks/`, and `just ci-config` keeps the
two copies identical and tests the lint and the extensions.

**A database per worktree:** `just dev-db` creates a database named after the
repository, the worktree's directory and a hash of the worktree's path (so same-named
worktrees of two repositories get two databases, within 63 characters) on a shared server (`DEV_DB_SERVER`, by default
`postgres://postgres:pw@127.0.0.1:55432`), migrates it, and prints
`export DATABASE_URL=…`, so `eval "$(just dev-db)"` points the shell at it and parallel
worktrees never migrate one another's schema. It works when the branch adds a query
that `.sqlx/` does not hold yet: when `migrate_command` fails (an app on owt-accounts'
ledger builds its binary to migrate, offline), it builds the binary at the merge base
with origin/main in a detached worktree at `tree/` inside a target directory of its
own, `DEV_DB_TARGET` (default `target/dev-db-base`), so the branch's build is left
alone. The path is fixed, so the app's own crates stay compiled as well as the
dependencies: a later run only moves the worktree to the new merge base and rebuilds
what changed. It stays warm across runs, `cargo clean` removes it, and a cold build needs several GB of disk. That build runs
the libraries' migrations and main's, and then the branch's own are applied with
`sqlx migrate run`. A removed worktree's database stays on the server: drop it with
`dropdb`.

`just audit` audits every tracked `Cargo.lock`; in an export without `.git` (`git
archive`), every `Cargo.lock` outside `target/` and `node_modules/`.

App-specific recipes go below `templates/justfile`'s `---- app recipes ----` line. The
compose ports and database name come from the app's `.env` (`POSTGRES_PORT`,
`POSTGRES_DB`, ...), so two apps' stacks can run side by side.

**Fast tests:** a debug build runs password hashing and the ciphers 20 to 50 times
slower than a release one, and a suite that signs users in or seals a cookie spends
most of its time there. This repository's root `Cargo.toml` builds the cryptography
dependencies at `opt-level = 3` in the dev profile (which `cargo test` inherits), and
the workspace's own crates stay unoptimised, so recompiling after an edit stays quick.
An app copies `templates/crypto-profile.toml`'s sections into its root `Cargo.toml`
for the crates its `Cargo.lock` has (cargo warns about an override for a package that is
absent; `cargo tree -i <crate>` shows whether one is), and the template drift check
refuses a missing or changed section for a locked package.

It changes nothing about the lockfile, `cargo audit` or sccache (the optimised
artifacts are cached under their own key). Put `opt-level` on these packages only, never
under `[profile.test]`: that optimises the app crate and every test binary too, so each
edit recompiles slower.

**Test layout and debug info:** every file in `tests/` is its own binary, and each one
links the whole app crate, sqlx, the TLS stack and owt-stack. Twenty such files make
twenty large executables, which is what fills a CI runner's disk: ARC runners have a
10 GiB work volume, and one app's test executables went from 4.8 GiB to 0.9 GiB by
merging them into one and trimming debug info. An app has one integration-test binary,
`tests/it/main.rs`, with a `mod` per area (`tests/it/accounts.rs`, ...) and shared helpers
in `tests/it/support.rs`; `cargo test --test it accounts::` runs one area. And the dev
profile (which `cargo test` inherits) keeps line tables only, enough for a backtrace's
file and line, not a debugger's variables. A test that needs process state of its own
stays a file of its own: a setting that takes only once per process (owt-stack's
`password::set_concurrency` tests), or a thread-scoped tracing subscriber that a
concurrent test could race to a callsite (owt-web's `client_ip_log.rs`); its header
says why.

```toml
[profile.dev]
debug = "line-tables-only"
[profile.dev.package."*"]
debug = "line-tables-only"
```

This repository does the same in its root `Cargo.toml`, and each crate has one
`tests/it` binary beside those exceptions.

**CI:** call the reusable check workflow with the app's gate. It runs on ARC, with
Postgres and Redis as services, installs `just` and `cargo-audit` (and `sqlx-cli`
for an app with a `.sqlx/`, or with `migrations/` and no `migrate-command`: an app that
migrates through its binary never needs it), migrates, then runs `check-command`.
Without `check-command`, it runs its own fmt, audit, sqlx, clippy and test steps. The
tools are pinned (`templates/justfile`'s `setup` installs the same versions), and
`sqlx-cli`, which has no prebuilt binary, is built once per job image and kept in the
GitHub cache. The job runs in `container` (default
`mirror.gcr.io/library/rust:1-trixie`), and the services come from the same mirror of
Docker Hub's official images, out of reach of Docker Hub's anonymous pull limit.

The cargo registry comes from GitHub's cache. Compiled crates come from
[sccache](https://github.com/mozilla/sccache) through one Redis shared by every job on
the runners. sccache keys a Rust compile by its inputs: the source, its absolute paths,
the toolchain's own files, the flags, the features and the `CARGO_*` variables, so a
hit needs the same crate built the same way at the same paths by the same toolchain:
jobs in one image share registry crates across repositories, and a repository's own
crates hit its earlier runs. It is on when the app passes the `SCCACHE_REDIS_PASSWORD`
secret to the workflow, by name as below (an organization secret reaches a private
repository only on a paid plan, so a private repository on GitHub Free sets it as a
repository secret), and `sccache-redis` names the Redis (default
`redis://sccache-redis.sccache.svc:6379`, a Service in the cluster the runners run
in). The password is handed to the sccache server alone, never into the environment
of the gate, build scripts or tests; a password with a control character in it (a
newline pasted into the secret) is refused with a warning and the job compiles
uncached. Without the secret the job compiles without a cache. If the Redis cannot be
used (unreachable, or the password is wrong), the job warns after about ten seconds
and compiles without it; it does not fail. Off the scale set (`RUNS_ON` naming other
runners) a cluster-internal endpoint (a `.svc` or `.cluster.local` host, as the
default is) is skipped at once. The job summary shows sccache's hit and
miss counts. The Redis is bounded (`maxmemory`, least recently used evicted) and
entries expire after a month unused.

**One dependency profile in every app.** The flags are part of an entry's key, so a
registry crate built at `opt-level = 3` by one app and at 0 by another is stored twice,
and the shared Redis holds every app's dev, check, test and release objects: an app
whose dev profile differs from the others' evicts theirs and starts cold itself. Keep
the dependency half of the dev profile to what this repository's root `Cargo.toml`
has: `[profile.dev.package."*"] debug = "line-tables-only"`, no `opt-level` there, and
`opt-level = 3` only on the cryptography crates listed under "Tests" below. Something
that needs optimised dependencies outside the tests (a simulator, a load generator)
gets a named profile (`[profile.sim] inherits = "release"`, run with `--profile sim`)
rather than a faster `dev`, so the gate's builds stay shared.

**Who to give the secret to.** Every repository given the secret trusts every other
repository given it, as with a shared cache volume: the password keeps the Redis from
the network, not from a job. Any code a job runs can reach the job's own sccache
server, which writes entries without the password, and an entry's key comes from
what `rustc` reports about itself rather than the binary's hash, so a job's code can
store an object under a registry crate's real key for every other job to read. Give
the secret to the repositories whose code may run on the scale set at all (the same
judgement `RUNS_ON` makes), and keep a public repository, whose pull requests anyone
can open, on GitHub-hosted runners with `sccache-redis: ""`. `image.yml` takes the
same secret and `sccache-redis` input for its release build.

**Job time limits.** Every job in these workflows sets `timeout-minutes`, so a hung
job (a stalled `setup-node` download, say) is cancelled instead of holding a runner of
a small self-hosted pool for GitHub's 360 minutes while every other repository's CI
queues behind it. The setup steps (toolchains, node, tool installs, cache restores)
carry their own limit of 10 minutes, so a stalled download fails in minutes. The jobs
that compile (`rust` in `rust-ci.yml`, `build` and `docker` in `image.yml` and
`image-check.yml`) take a `timeout-minutes` input, default 30; an app whose build runs
longer passes more, to `image-check.yml` as well as `image.yml`:

```yaml
    with:
      timeout-minutes: 60
```

**Dependabot and the cache.** A Dependabot pull request's run reads the repository's
Dependabot secrets, not its Actions secrets, so it compiles uncached (5 to 10 minutes
more per run) unless `SCCACHE_REDIS_PASSWORD` is set as a Dependabot secret too, under
the same name; the workflows need no change, since `secrets.SCCACHE_REDIS_PASSWORD`
resolves to it in such a run. Setting it extends the trust above to the code a
dependency bump brings: a new crate version's build script runs with the job's
sccache server and can write entries every other job reads. It is the same judgement
as giving the secret to the repository at all (the bump's code runs in the gate
either way); the job log says when a Dependabot run compiled uncached for want of it.

A developer machine can use the
same Redis; its paths differ from the runners', so its entries are its own (its
registry crates hit across its clean rebuilds and worktrees, not CI's). It joins with
`~/.config/sccache/config`:

```toml
[cache.redis]
endpoint = "redis://<host>:<port>"   # the Service's NodePort from the lab network
password = "<the SCCACHE_REDIS_PASSWORD secret>"
expiration = 2592000
```

and `rustc-wrapper = "sccache"` under `[build]` in `~/.cargo/config.toml`.

<!-- x-release-please-start-version -->
```yaml
# .github/workflows/ci.yml, called by pr.yml and release.yml
on:
  workflow_call:
    outputs:
      code:   # "false" when the change builds nothing (skip-unbuilt); pr.yml's rc reads it
        value: ${{ jobs.checks.outputs.code }}
jobs:
  checks:
    uses: onewaytek/owt-stack/.github/workflows/rust-ci.yml@<commit>  # v0.20.6
    with:
      check-command: just check
      skip-unbuilt: true     # a change of only docs or workflow pins skips the checks
      workflow-lint: true    # actionlint over .github/workflows/ (the default; false to skip)
      database: myapp        # empty for no Postgres
      postgres-major: "18"   # the major the CNPG cluster runs
      redis: true
      css-script: css:build  # empty to skip the stylesheet job
      css-for-tests: true    # also build it in the test job, for owt_test::css
      extra-env: |           # test-only values, never real secrets
        SESSION_SECRET=...
    secrets:                 # the one secret it declares, never `inherit`
      SCCACHE_REDIS_PASSWORD: ${{ secrets.SCCACHE_REDIS_PASSWORD }}
```
<!-- x-release-please-end -->

**What a reusable workflow is given is what it can leak.** A reusable workflow runs
inside the app's job, so pass it the secrets it declares, by name, and never call an
owt-stack workflow with `secrets: inherit`, which hands it every secret the app holds
(the app's own `ci.yml` is another matter, below); the same for
`release.yml`, `promote-rc.yml`, `publish-rc.yml` and `requeue-rc.yml` below, which
declare none and need only their job's token, and `image.yml`, which declares the
sccache secret as `rust-ci.yml` does. And pin each `uses:` by
commit rather than by tag, with the tag in a comment
(`uses: onewaytek/owt-stack/.github/workflows/rust-ci.yml@<commit> # vX.Y.Z`): GitHub
resolves a tag on every run, and a tag can be moved, while a commit cannot; Renovate
(the app's `renovate.json`, "Dependency updates") keeps such a pin moving with the
releases: it reads the tag in the comment, moves the commit to the release after it
and rewrites the comment, for an action and for a reusable workflow alike (this
repository's own pins move that way, in its `fix(deps):` pull requests). `Cargo.lock` and
`package-lock.json` already pin the crates and the stylesheet to a commit. A workflow
in the app's own repository (`ci.yml` called from `pr.yml`, `rc.yml` and `release.yml`)
is the app's own code: the templates call it with `secrets: inherit`, the intended
pattern, and `ci.yml` passes `rust-ci.yml` the one secret by name.

The checks run on the `arc-openshift-k8s` scale set unless the repository or
organization variable `RUNS_ON` names other runners, as JSON (`"ubuntu-latest"`). A
public repository should: self-hosted runners in the cluster are no place for code
anyone can propose. Off the cluster the Redis's Service name does not resolve, so such
rust-ci.yml skips the default endpoint there by itself (a `.svc` host off ARC); an
endpoint that is not cluster-internal but unreachable from those runners still costs
about ten seconds and a warning, so such an app passes `sccache-redis: ""`. Off ARC the services are at their
names (`postgres`, `redis`) rather than localhost; `DATABASE_URL` and `REDIS_URL`
follow, so build on those rather than naming a host.

The release flow's light jobs follow the same `RUNS_ON`: `release.yml`'s release job,
`promote-rc.yml`, `publish-rc.yml`, `requeue-rc.yml` and `conventional-commits.yml`.
They assume nothing on the runner but git (Node and uv come from their setup
actions), so they run in the runner pod itself, with no job container. A fork's
`pull_request` never reaches the scale set: `rust-ci.yml` skips it, and
`conventional-commits.yml` checks it (and any repository outside the organization)
on GitHub-hosted runners instead. The jobs whose
token can write (the release, a promotion, a publish, a requeue) also refuse every
event but the repository's own: a push or a dispatch for a release, or the schedule
on main; a push, a dispatch, a schedule or a same-repository pull request for the rc
jobs. A
`pull_request_target`, `workflow_run` or `issue_comment` caller runs none of them.
An app's `version-command` runs in that runner pod too, which has git, curl, jq,
tar, perl, Node and (with `uv: true`) uv, but no cargo and no gh: a command that needs
more installs it itself, or the app runs its releases GitHub-hosted with `RUNS_ON`.

**Releasing an app:** this is how an *app* releases, with semantic-release through the
reusable `release.yml`. owt-stack releases itself differently, with release-please
(see "Working on owt-stack"). Conventional commits decide an app's version: `feat` is
a minor release, `fix` and `perf` are a patch, `!` or a `BREAKING CHANGE` footer is
major (from 0.x too: a breaking change in 0.4.2 releases 1.0.0), and anything else
releases nothing. `main` cuts stable releases, nightly and on a dispatch (not on every
merge; see "Running CI less often"); an `rc` branch, if the app has one, cuts
`X.Y.Z-rc.N` prereleases nightly when it moved, and on a dispatch
(`templates/workflows/rc-nightly.yml`, "The rc channel" below). Each release is a `vX.Y.Z` tag, a GitHub release with
generated notes, and an image in ghcr. An app with its own `.releaserc` must keep the
`publishCmd` that writes `version` and `channel` to `$GITHUB_OUTPUT`, or no image is
built.

<!-- x-release-please-start-version -->
```yaml
# .github/workflows/release.yml
name: Release
on:
  schedule: [{cron: "0 4 * * *"}]   # the stable release, nightly, on main; 4 is this
                                    # app's own hour (see below), no other app's
  workflow_dispatch:          # rc-nightly.yml (promote-rc.yml) and release.yml start rc
                              # releases this way; a person dispatches a stable release
                              # on main, or an rc one with --ref rc
# One run at a time per branch, none cancelled. The release job serialises itself;
# this keeps a second push's ci and image jobs from running beside the first's release.
concurrency: {group: "release-${{ github.ref_name }}", cancel-in-progress: false}
jobs:
  due:   # the schedule runs only when main moved since its last stable release run
    runs-on: ${{ fromJSON(vars.RUNS_ON || '"arc-openshift-k8s"') }}
    permissions: {contents: read, actions: read}
    outputs: {due: "${{ steps.due.outputs.due }}"}
    steps:
      - id: due
        env: {TOKEN: "${{ github.token }}", EVENT: "${{ github.event_name }}"}
        run: |
          set -uo pipefail
          # A push, a dispatch, and any failed read here run the release.
          due() { echo "due=$1" >> "$GITHUB_OUTPUT"; echo "$2"; exit 0; }
          [ "$EVENT" = schedule ] || due true "a ${EVENT}: the release runs"
          auth=$(printf 'x-access-token:%s' "$TOKEN" | base64 -w0)
          tags=$(git -c "http.extraHeader=Authorization: basic ${auth}" ls-remote --tags \
            "${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}" 'v*') || due true "tags unread: the release runs"
          grep -qE "^${GITHUB_SHA}[[:space:]]+refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(\^\{\})?$" <<<"$tags" &&
            due false "main is at a stable release (${GITHUB_SHA}): nothing to release"
          file=${GITHUB_WORKFLOW_REF%@*}; file=${file##*/}
          last=$(curl -fsS -H "Authorization: Bearer ${TOKEN}" \
            "${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}/actions/workflows/${file}/runs?branch=main&status=success&per_page=1" |
            jq -r '.workflow_runs[0].head_sha // ""') || due true "runs unread: the release runs"
          [ "$last" != "$GITHUB_SHA" ] || due false "the last successful run was at ${GITHUB_SHA}: nothing new"
          due true "main moved since its last stable release run: the release runs"
  ci:
    needs: due
    if: needs.due.outputs.due == 'true'
    uses: ./.github/workflows/ci.yml   # the app's own: it passes the sccache secret on
    secrets: inherit
  release:
    needs: ci
    permissions: {contents: write, issues: write, pull-requests: write, actions: write}
    uses: onewaytek/owt-stack/.github/workflows/release.yml@<commit>  # v0.20.6
  image:
    needs: release
    # IMAGE_BUILDS=off (a repository variable) pauses the image while Actions storage is
    # full: the version is tagged with no image, and nothing deploys it (see below).
    if: needs.release.outputs.version != '' && vars.IMAGE_BUILDS != 'off'
    permissions: {contents: read, packages: write, id-token: write}
    uses: onewaytek/owt-stack/.github/workflows/image.yml@<commit>  # v0.20.6
    with: {version: "${{ needs.release.outputs.version }}", bin: myapp}  # see "Image"
    secrets: {SCCACHE_REDIS_PASSWORD: "${{ secrets.SCCACHE_REDIS_PASSWORD }}"}
```

- **Pick an hour unique to the app** for the schedule; do not copy the one above.
  GitHub starts a scheduled run late, by minutes to hours under load (on 2026-11-22,
  eight hours), and starts the delayed ones together, so a stagger by minutes (`30 4`
  here, `50 3` there) vanishes and every app's release queues for the same ARC scale
  set at once. Whole hours apart (`0 1`, `0 2`, `0 3`, ...) keeps them apart.
- **An app whose code reads its version** writes it into its files with the release:
  `with: {version-command: 'uv version "$VERSION" && uv lock', version-files:
  "pyproject.toml uv.lock", changelog: true, uv: true}`. The files are committed back
  as `chore(release): vX.Y.Z [skip ci]`. The command runs in bash on main only,
  with `GITHUB_TOKEN` unset; it is a child of the process that holds the token,
  though, and could read it from there, so only reviewed code and dependencies the
  app trusts (a `uv lock` builds sdists) belong in it.
- **rc is unreviewed code,** so on rc the release removes everything in the checkout
  that could configure semantic-release (`.releaserc*`, `release.config.*`, `.config/`,
  `package.yaml`, `node_modules`; a `release` or `cosmiconfig` key in package.json
  fails the run), runs no `version-command` and commits nothing back, installs its
  tooling away from the checkout's `.npmrc`, and fails unless the version is a
  prerelease; `image.yml` builds a stable image only
  from a tag on `main`, naming every ref in full (so neither a branch named like a
  release nor a tag named `origin/main` stands in). Add a tag ruleset on `v*` in the
  repository settings so tags are created by the release job alone, and a branch
  ruleset refusing new `v*` branches. A credential that can change
  `.github/workflows` can bypass all of this (a branch's push runs its own workflow
  files): keep that permission to people, never to automation.
- **Commit messages may use `#N` freely.** The release leaves no comment or label on
  the issues and PRs its commits mention, so a number that names something other
  than a GitHub issue (an app's own register) never fails a release.
- **Images** are tagged `X.Y.Z`, plus `X.Y` and `latest` (and `X` from 1.0) for a
  stable release, or `rc` for a prerelease. Rebuild an existing tag (a base image
  rebuilt for a fix, a registry that lost it) from a `workflow_dispatch` of the app's
  own, with `floating-tags` off unless the tag is the newest in its channel, since
  the floating tags would otherwise move back to it:

  ```yaml
  # .github/workflows/image.yml
  on:
    workflow_dispatch:
      inputs:
        version: {description: "The released version (0.20.6, v0.2.0-rc.1)", required: true}
        floating-tags: {description: "Also move the channel's floating tags", type: boolean, default: false}
  jobs:
    image:
      permissions: {contents: read, packages: write, id-token: write}
      uses: onewaytek/owt-stack/.github/workflows/image.yml@<commit>  # v0.20.6
      with: {version: "${{ inputs.version }}", floating-tags: "${{ inputs.floating-tags }}", bin: myapp}
      secrets: {SCCACHE_REDIS_PASSWORD: "${{ secrets.SCCACHE_REDIS_PASSWORD }}"}
  ```
- **rc releases nightly, or when dispatched** (`templates/workflows/rc-nightly.yml`):
  once a night, at a minute of the app's own, `promote-rc.yml` merges `main` into `rc`
  and dispatches the release on `rc` when the merge changed `rc`'s code or `rc`'s
  tree differs from that of the highest release tag it contains (rc or stable, as
  semantic-release measures), and only when a releasable commit (`feat`, `fix`,
  `perf`, `revert`, any `!` or a `BREAKING CHANGE` footer) is among those since that
  tag: a night whose only new commits are `chore(release)`, `docs`, `ci` or `test`
  dispatches nothing and spends no CI minutes; otherwise nothing is built. The nightly job holds a concurrency group of
  its own (`rc-nightly`), not `promote-rc`, so a PR's promotion can't cancel it while
  it waits; a candidate it moves `rc` under is refused and requeued. PR promotions
  (`templates/workflows/rc.yml`) pass `dispatch-release: false` to `publish-rc.yml`,
  so a busy day of merges costs one rc image, not one per PR, and `release.yml` no
  longer runs on a push to `rc`. To test on the cluster now, cut one by hand:
  `gh workflow run rc-nightly.yml` (the same rules), `gh workflow run rc-nightly.yml -f
  force=true` (dispatch even when nothing moved or nothing is releasable; semantic-release still needs a
  releasable commit since the last rc tag), or `gh workflow run release.yml --ref rc`.
  The `rc` branch must exist: an app starting the channel creates it from `main`
  (`git push origin origin/main:refs/heads/rc`).
- **The rc channel** (optional): on each same-repository PR into `main`, once its
  checks pass, merge the PR into `rc` (with the nightly flow above, the prerelease
  waits for the night or a dispatch; without it, each promotion cuts one). After each stable
  release, merge `main` back into `rc` (`sync-rc`). When the merge changes `rc`'s tree
  (a fix committed straight to `main`) it also releases `rc`; when it only joins the
  histories (the usual case: `rc` already carries its PRs, squashed into `main`) it
  releases nothing. That rule belongs to `sync-rc` as written below; a sync through the
  candidate flow releases on every publish. The test is the whole tree: `-X theirs`
  can pull `rc`'s tree toward `main` where an in-flight feature edits the same lines,
  and an app whose release commits `chore(release)` files back to `main` has a
  changed tree at every sync. Such a release run publishes nothing (no releasable
  commit, no image) and costs one run. Every sync, even one that finds `rc` already
  holding `main`, also releases `rc` when its tree differs from the newest `rc`
  prerelease tag it contains: `rc` left unreleased by a release run that failed is
  released by the next stable release's sync. A release run that is behind its
  branch when it runs (re-run after the branch moved, or queued while it moved)
  can't release, since semantic-release will not release from a commit behind its
  branch; on `rc` it dispatches the release workflow again so a fresh run releases
  the head (which is why `release` grants `actions: write`), and on `main` it says
  so in a notice, since the push that moved `main` started its own run. An app that
  passed `dispatch-release: false` to `sync-rc` drops it to get the rule. A PR's
  checks run on the PR alone, so two PRs in flight can each pass and break `rc`
  together: two migrations taking one number merge without a conflict. Checking the
  merge first closes that. The merge goes to `rc-candidate`, the app's checks run on
  it, and `rc` fast-forwards to it only if they pass and `rc` hasn't moved since.
  `rust-ci.yml` also fails on two migrations with one version.
- **The candidate check is skipped when it would repeat the PR's.** When `rc` holds
  nothing beyond `main` (no other PR in flight, `main` unmoved), the candidate merge
  has the same tree as the PR's merge commit, which `ci` checked earlier in the same
  run. `rust-ci.yml`'s `tested` job reads the tree of the commit it is asked to check
  and looks for a record, which its `record` job leaves after `rust` and `css` pass,
  of that tree passing in this run attempt with the same inputs (all but `ref`) and
  runner selector. On a match `rust` and `css` are skipped; the called workflow still
  concludes in success (`tested` passed), so `promote`'s `needs:` holds, and a
  required check on the skipped names counts as passing. A different tree, a failed
  lookup or a re-run attempt runs the checks, unless the first check passed again in
  that attempt (a re-run of failed jobs runs it and its `record` again). `check-rc` must pass the same inputs as
  `ci` (only `ref` may differ), or nothing matches. It
  needs the promotion to need `ci` in one workflow run, as below (a reusable workflow
  the run calls is the same run); an app that checks the candidate in a workflow run of
  its own gets no skip. Nothing to adopt beyond the pin;
  `reuse-passed: false` on the call turns it off.
- **rc's release does not check again the commit its promotion just checked.**
  `publish-rc.yml` given `gate: ${{ needs.check-rc.outputs.gate }}` (rust-ci.yml's
  output: a hash of the checked tree, the inputs but `ref`, `diff-base` and
  `reuse-rc-checked`, and `RUNS_ON`, set only
  when the checks passed or were reused) leaves the ref
  `refs/owt/rc-checked/<gate>/<unix time>` on the commit it moves `rc` to, replacing
  every earlier one, and only when the run's `.github/` is the candidate's own (so the
  release calls the same checks at the same pins). The ref is an annotated tag whose
  message is a GitHub Actions OIDC token the job mints for the audience
  `owt-rc-checked:<commit>:<gate>`, so the promoting job grants `id-token: write`
  (as in the example below). When the release it dispatches on
  `rc` calls `rust-ci.yml` with no `ref`, `tested` looks the ref up and verifies the
  token: GitHub's signature (the issuer's published keys), the audience naming the
  event's own commit and the same gate, this repository, a `job_workflow_ref` naming
  `onewaytek/owt-stack`'s `publish-rc.yml` at the ref the released commit's own
  workflows call it at (a `uses:` line under `.github/workflows/`; a copy on another
  branch or in a fork of owt-stack does not count), and an age under 12 hours. On a match `rust`
  and `css` are skipped (`skipped: rc-checked`); anything else runs them: no record, a
  bare ref, a token that fails any of those checks, the issuer's keys out of reach, and
  a release whose `ci.yml` passes inputs that differ from the candidate check's.
  `reuse-rc-checked: false` on the release's `rust-ci.yml` call always runs them.

  Why the token and not the ref: anyone or anything that can push (a collaborator, a
  deploy key, a token with `contents: write` in any workflow) can create a ref under
  `refs/owt/`, and no rule protects refs outside `refs/heads` and `refs/tags`, so a
  bare ref would let them make rc's release skip its checks. A signature from GitHub's
  issuer naming `publish-rc.yml` cannot be pushed; it exists only where that workflow
  ran after the candidate's checks passed and moved `rc` to it. A writer who can change
  workflows could call `publish-rc.yml` from a workflow of their own, but it records
  only a candidate whose `.github/` is that very workflow, which is then in the
  released commit for anyone to see, as an edit of the release workflow would be. The
  trade: `cargo audit` in rc's release reads
  the advisory database as of the promotion. The image is still built, scanned,
  verified, signed and attested on `rc` as before, and main's release still checks its
  merge commit, which no PR checked.
- **A workflow file that does not load fails the pull request.** `rust-ci.yml`'s `workflows` job
  runs actionlint (a pinned release binary, checked against its SHA-256; shellcheck on the
  `run:` steps where the runner has it) over `.github/workflows/` and fails on any finding,
  so a YAML error shows as a failed check (`ci / workflows`) rather than a 0-job run named by
  the file's path. It is on by default; `workflow-lint: false` on the call turns it off. A
  finding that is a false positive is ignored with actionlint's `-ignore` in that job, with
  the reason beside it.
- **A change that builds nothing skips the checks** with `skip-unbuilt: true` on the
  `rust-ci.yml` call: Markdown and licence files outside a `templates/` directory that
  no other file or symlink names, by file name or by a directory they sit in (a README
  that `include_str!` or `readme =` reads is code, and so is `content/*.md` in an app
  that embeds `content/`), `.github/dependabot.yml`, `renovate.json`, and
  workflow files that call neither the checks, the image, the release nor a local
  workflow (a pin bump in `housekeeping.yml`). Every other path is code: sources,
  templates, migrations, `.sqlx/`, `Cargo.*`, the justfile, and the CI workflows
  themselves. A pull request compares with its base, a push with its previous head,
  and a `ref` with `diff-base` (`check-rc` passes `${{ needs.candidate.outputs.base }}`);
  with no base, or any failed read, the checks run. The reads fetch what the blobless
  checkout lacks with the job's token, so the skip works in a private repository too. Skipped jobs report success, so
  a required check neither blocks nor waits; a check the app runs as a job of its own
  (owt-ehr's compliance lint) runs regardless. The skip passes no `gate`, so rc's
  release checks such a commit.
- **A promotion can be lost** in the candidate flow, two ways. GitHub keeps one
  *pending* run or job per concurrency group, so a third PR updated while one promotion
  runs and another waits cancels the waiting one, not queues it. And `publish-rc.yml`
  refuses a candidate when `rc` moved while it was checked (a `sync-rc`, say): that
  run fails at "Move rc to the candidate" rather than publish a merge nobody checked.
  Either way the PR is left out of `rc` until it is pushed again, unless
  `requeue-rc.yml` re-runs it. It looks for open PRs whose head isn't in `rc` and
  whose latest promoting run was cancelled or failed at that step, and re-runs the
  oldest one (a person's PR before a bot's; see "Dependabot on the rc channel" below),
  one at a time and only while no run is waiting (a re-run is itself a new arrival in
  the group; a waiting run a bot started is the exception). A run that succeeded
  without running "Merge into rc" (an `edited` or `labeled` trigger whose candidate
  job was skipped, or a PR that merged or closed, or whose branch was deleted, while its
  checks ran: promote-rc.yml skips the merge with a notice and posts no comment) doesn't count, so it
  can't hide a lost promotion of the same head. A cancelled run always counts, since
  one cancelled before its candidate job ran can't be told from one that would have
  skipped it: a non-promoting one is re-run, succeeds having merged nothing, and the
  next pass looks beneath it. A run that timed out, failed to start or awaits
  approval is left for a person. Keeping the workflow's
  `pull_request` types to the default (`opened`, `synchronize`, `reopened`) plus
  `ready_for_review` (a draft marked ready is promoted then, not at its next push)
  avoids those wasted re-runs; `labeled` (for `ci:run`, see "Running CI less often")
  re-runs a ready PR's checks and promotion on any label added, which costs a run
  but loses nothing.
  A run that failed its checks is left alone, and so is one already on
  its fifth attempt (`max-attempts`). Run it after each promotion, so one hands on to
  the next, and on a schedule, for when none follows. The scheduled one sits outside
  the group, so both can pick the same run: the run's status and attempt are read
  before the re-run and again if GitHub refuses it, and a run that is going again, or
  whose attempt moved since the list was read (re-run by the other and finished
  again), is logged and passes, whatever the refusal's wording; a run deleted in
  between is skipped. Any other refusal of a run (one over a
  month old, say) is a warning, and the next PR is tried; a refusal for want of
  `actions: write` fails the job once every PR is walked.

  Put the `promote-rc` concurrency group on one job, `rc` below, that calls a
  workflow of the app's own holding the candidate, its check and the publish, and pass
  that job's id as `requeue-rc.yml`'s `job`. Not on the workflow: there a waiting
  run is cancelled whole, so a burst of PRs on busy runners cancels other PRs' `ci`
  and `commits` and leaves them with no checks until a re-run. On the job, only the
  promotion is cancelled; `requeue-rc.yml` then also treats a run in progress whose
  `rc` job (or a job it calls, "rc / ...") is held or queued as waiting, and a failed
  run whose `rc` job was cancelled as lost, so a promotion cancelled beside an
  unrelated failing check (an image check, say) is still re-run. The cost is a
  second workflow file, and that a re-run repeats the run's checks, as before.

  **Dependabot on the rc channel.** A Dependabot pull request is promoted like any
  other, and `rc` is where a bump is tried: merged into `rc`, released as a
  prerelease and deployed wherever the app deploys `rc`, with no review. Review stays
  required before `main` and production. It reaches `rc` only under these conditions,
  which are GitHub's for a run Dependabot triggers (it gets a read-only `GITHUB_TOKEN`
  and only Dependabot secrets, and a re-run keeps both): the `permissions:` the
  promotion jobs declare (`contents: write`, `actions: write`, and `id-token: write` on
  the `publish-rc.yml` call, as in the example below) raise the
  token, which is what lets the merge push `rc` and dispatch the release, so the
  calling jobs must declare them and the repository must not cap the token below
  them; and every secret the checks and the candidate's checks use (the sccache
  password, a database URL) must also exist as a *Dependabot* secret, or those steps
  run without it. Absent either, the bump's promotion fails at "Merge into rc" or
  checks without its secrets, and the PR waits for a person.

  Dependabot opens its pull requests in bursts, and the group admits one promotion
  with one waiting, so a burst cancels waiting promotions. A person's pull request is not
  left behind it: `requeue-rc.yml` re-runs every person's lost promotion before any
  bot's, and a person's re-run may cancel a run *pending* in the group that a bot
  started (that PR is requeued after every person's); a bot's re-run cancels nothing.
  A bot is an author or actor whose account type is `Bot`: Dependabot, but also any
  GitHub App, release-please's pull requests and one an app opens among them. A
  person's PR waits for the run in progress, not for the bumps behind it. Renovate's
  pull requests are a bot's too, but come from the repository's own branches with the
  Actions secrets and the usual token, so none of the Dependabot secrets above apply.

```yaml
# pr.yml
on:
  pull_request:
    # The defaults plus ready_for_review: a draft marked ready is checked and promoted
    # then, not at its next push; and labeled, for the `ci:run` label on a draft. Not
    # `edited` (see "A promotion can be lost" above).
    types: [opened, synchronize, reopened, ready_for_review, labeled]
jobs:
  ci:   # not on a draft, unless it carries the `ci:run` label
    if: ${{ !github.event.pull_request.draft || contains(github.event.pull_request.labels.*.name, 'ci:run') }}
    # A newer push cancels this PR's checks still running for an older head; never the
    # promotion, which holds a group of its own (see "Running CI less often").
    concurrency: {group: "pr-ci-${{ github.event.pull_request.number }}", cancel-in-progress: true}
    uses: ./.github/workflows/ci.yml   # the app's own; it passes rust-ci.yml's `code` on
    secrets: inherit
  commits:   # the title and every commit follow Conventional Commits (release.yml reads
    permissions: {contents: read, pull-requests: read}  # them); one check, "commits / commits",
    concurrency: {group: "pr-commits-${{ github.event.pull_request.number }}", cancel-in-progress: true}
    uses: onewaytek/owt-stack/.github/workflows/conventional-commits.yml@<commit>  # v0.20.6
    # with: {title: false}   # an app that checks titles another way: the commit lint alone
    # outputs: `commits` ("true" when every commit passed) and `title`; a promotion that
    # waits on the commits but not the title has `needs: [ci, commits]` and `if: ${{ !cancelled()
    # && needs.ci.result == 'success' && needs.commits.outputs.commits == 'true' && ... }}`
  rc:   # one promotion at a time; only this job waits in the group, never the checks
    needs: ci
    # Not for a draft, nor for a change that builds nothing (`code`: docs, workflow pins,
    # renovate.json), which reaches rc at the next stable release's sync-rc instead.
    if: >-
      github.event.pull_request.head.repo.full_name == github.repository
      && !github.event.pull_request.draft && needs.ci.outputs.code != 'false'
    concurrency: {group: promote-rc, cancel-in-progress: false}
    permissions: {contents: write, actions: write, pull-requests: write}
    uses: ./.github/workflows/rc.yml
    with: {source: "${{ github.event.pull_request.head.ref }}", pr: "${{ github.event.pull_request.number }}"}
    secrets: {SCCACHE_REDIS_PASSWORD: "${{ secrets.SCCACHE_REDIS_PASSWORD }}"}
  requeue:
    needs: rc
    if: always() && github.event.pull_request.head.repo.full_name == github.repository
    permissions: {actions: write, contents: read, pull-requests: read}
    uses: onewaytek/owt-stack/.github/workflows/requeue-rc.yml@<commit>  # v0.20.6
    with: {workflow: pr.yml, job: rc}  # this file, and the job holding the group
# rc.yml
on:
  workflow_call:
    inputs:
      source: {type: string, required: true}
      pr: {type: string, required: true}
    secrets:
      SCCACHE_REDIS_PASSWORD: {required: false}
jobs:
  candidate:
    permissions: {contents: write, actions: write, pull-requests: write}
    uses: onewaytek/owt-stack/.github/workflows/promote-rc.yml@<commit>  # v0.20.6
    with: {source: "${{ inputs.source }}", pr: "${{ inputs.pr }}", candidate: true}
  check-rc:
    needs: candidate
    if: needs.candidate.outputs.changed == 'true'
    uses: onewaytek/owt-stack/.github/workflows/rust-ci.yml@<commit>  # v0.20.6
    with: {ref: "${{ needs.candidate.outputs.sha }}", database: myapp}  # as the app's CI
    # with skip-unbuilt: also diff-base: "${{ needs.candidate.outputs.base }}"
    secrets: {SCCACHE_REDIS_PASSWORD: "${{ secrets.SCCACHE_REDIS_PASSWORD }}"}
  promote:
    needs: [candidate, check-rc]
    # id-token signs the record of the checked commit (`gate`)
    permissions: {contents: write, actions: write, id-token: write}
    uses: onewaytek/owt-stack/.github/workflows/publish-rc.yml@<commit>  # v0.20.6
    with:
      sha: "${{ needs.candidate.outputs.sha }}"
      base: "${{ needs.candidate.outputs.base }}"
      gate: "${{ needs.check-rc.outputs.gate }}"   # rc's release skips the checks of this commit
# in requeue-rc.yml, on {schedule: [{cron: "23 7,19 * * *"}], workflow_dispatch: {}}
# (a backstop: the requeue job above hands each promotion on): that job, without its
# needs and if
# in release.yml
  sync-rc:
    needs: release
    if: github.ref_name == 'main'
    permissions: {contents: write, actions: write, pull-requests: write}
    uses: onewaytek/owt-stack/.github/workflows/promote-rc.yml@<commit>  # v0.20.6
    with: {source: main}
```
<!-- x-release-please-end -->

**Running CI less often.** The callers above run each check where it can stop a bad
change and nowhere else; none of these trades away a check before anything deploys:

- **Superseded checks are cancelled.** `ci` and `commits` in `pr.yml` each hold a
  per-PR concurrency group with `cancel-in-progress`, so a push cancels the previous
  head's checks still running. The newest head is still checked in full. The
  group is on those jobs, never on the workflow, on `rc`, or on a release: a cancelled
  check skips the promotion behind it (`rc` needs `ci`), while cancelling a promotion
  mid-run would leave a stale `rc-candidate` and a half-pushed release would leave tags
  without an image.
- **Drafts run `commits` only.** `ci` runs once the PR is marked ready
  (`ready_for_review`) and at every push after, or on a draft that carries the
  `ci:run` label. `rc` already refused drafts, so every PR still passes `ci` in the run
  that promotes it, and `requeue-rc.yml` passes drafts over. Open a PR as a draft, push
  freely, and mark it ready when it should be checked and promoted.
- **A change that builds nothing is not promoted.** With `skip-unbuilt`, `rust-ci.yml`
  outputs `code: false` for a change of only docs, workflow pins or `renovate.json`
  (and `true` for anything else, any failed comparison included), and `pr.yml`'s `rc`
  skips on it. Such a change reaches `rc` at the next stable release's `sync-rc`. An
  app's `ci.yml` passes the output on (`on.workflow_call.outputs.code`); without it the
  output is empty and `rc` promotes as before.
- **The stable release is nightly.** `release.yml` runs on main on a schedule and on a
  dispatch, not at every merge. The `due` job skips the scheduled run when main's head
  is a stable tag's commit or the head of the last successful run; any read that fails
  runs it. Each stable release still runs `ci` on main's head before the release job,
  and `image.yml` still builds and scans the image before it pushes or tags anything,
  then signs and attests it, as before. Production (`latest`) trails `rc` by a day at most; dispatch the
  workflow on main to release at once. rc releases are unchanged: each promotion
  dispatches one.
- **The image check is weekly.** No pull request builds the image ("Checking the image
  between releases" below): every release, rc's first, builds and scans it before any
  image tag moves, and the weekly check finds a new vulnerability in an unchanged image.
- **Lost promotions are requeued twice a day** by the schedule; each promotion's own
  `requeue` job, which runs after every promotion, stays the main path. A promotion
  lost with nothing after it waits at most 12 hours.
- **Action pins move monthly,** in one Renovate pull request, committed as
  `ci(deps):` (`renovate/default.json`): no release, so no rc or main image. The
  reusable workflows move with the owt-stack release that ships them.
- **`IMAGE_BUILDS=off` pauses image builds** (a repository variable; the `image` jobs
  of `release.yml` and `image-check.yml` test it) while Actions storage is full, when
  each build would fail at its quota probe anyway. A release still tags its version,
  with no image, so no image tag moves and nothing deploys it: the deployments
  repository's `pin-releases.yml` finds no tag to pin. Once the variable is cleared,
  rebuild a version that should run with the app's `image.yml` dispatch (above): its
  tag is in ghcr, and the next scheduled `pin-releases` run pins it. Clear the variable
  before relying on a release again.

An app moving to these callers changes: `pr.yml` (`labeled` in the types, the `if:` and
`concurrency:` on `ci`, the `concurrency:` on `commits`, the `code` test in `rc`'s
`if:`), `ci.yml` (the `code` output, and `skip-unbuilt: true` if it lacks it),
`release.yml` (`push` on `rc` only, the schedule, the `due` job and `ci`'s `needs`
and `if:`, the `IMAGE_BUILDS` test on `image`), `requeue-rc.yml` (the cron),
`image-check.yml` (dispatch and schedule in place of `pull_request`, the
`IMAGE_BUILDS` test; an `image-check` job in `pr.yml` moves there), and
`renovate.json` (from `templates/renovate.json`). Agents open their pull requests
as drafts.

**Image:** `image.yml` builds the image on the ARC scale set (`RUNS_ON`, as the checks)
with no Docker daemon and no privileges, from inputs rather than a Dockerfile, and
makes what `templates/Dockerfile`'s runtime stage makes. Its `build` job compiles
`cargo build --release --locked --bin <bin>` in the work directory (`/app`, where the
Dockerfile builds too, so a path baked in with `env!("CARGO_MANIFEST_DIR")` holds in
the image) in a Rust job container (`container`, default `ghcr.io/onewaytek/owt-rust-builder`, see
"The builder image"; through sccache when the app passes the secret), runs `npm ci` and
`npm run <assets-script>`, and hands its binary and `files` to the `scan` job, which
packs one layer on the runner (the builder image has no tar):
`/usr/local/bin/server` (root, 0755), any `bin-links` to it, the work directory
(0755, owned by `workdir-owner`), and the `files` under it, owned by `files-owner`.
Before the compile, the `build` job uploads a few bytes as the `artifact-quota-probe`
artifact, so a full Actions storage fails the job in seconds rather than at the
layer's upload after the compile. The read-only `scan` job first checks the layer's
paths and modes and that the base has `base-requires` and a glibc at least as new as
the binary needs, and only then scans the image (below), in one pod. The `push` job
confirms the layer is the one checked and runs none of the app's code; of the
`crane` builder's jobs it alone holds `packages: write` (the `docker` builder's job
and `attest` hold it too): with
[crane](https://github.com/google/go-containerregistry/tree/main/cmd/crane) (pinned
by version and SHA-256) appends the layer to the base pinned by its linux/amd64
digest, sets the configuration, pushes by digest, reads the version label back and
only then tags. The image carries `org.opencontainers.image.version` and the base's
`org.opencontainers.image.base.name` and `.base.digest` as labels (and as manifest
annotations). A template-shaped app needs no input beyond `bin`; the defaults are
the template's:

| input | default | the Dockerfile's |
| --- | --- | --- |
| `bin` | (required) | `ARG BIN` |
| `bin-links` | none | names linked to `server` in `/usr/local/bin` |
| `cargo-args` | none | extra `cargo build` arguments |
| `cargo-profile` | `release` | the profile `cargo build` uses (`--release`, else `--profile <name>`; `dev` installs from `target/debug`); meant for `image-check.yml`, see below |
| `assets-script` | `css:build` (empty: no npm) | `ARG CSS_SCRIPT` |
| `node-version` / `node-version-file` | `22` / none | the assets stage's `hi/nodejs` |
| `container` | `ghcr.io/onewaytek/owt-rust-builder:1@sha256:…` | the build job's container; override only as "The builder image" says |
| `files` | `static` | `COPY` into the work directory |
| `files-owner` | `65532:0` | `--chown` |
| `base-image` | `registry.access.redhat.com/hi/core-runtime:2` | the runtime `FROM` (a digest is used as given, also as `name:tag@sha256:…`) |
| `base-requires` | `/usr/bin/sh /usr/bin/env /usr/bin/timeout` | `RUN timeout 5 env` |
| `workdir` / `user` | `/app` / `65532` | `WORKDIR` / `USER` |
| `workdir-owner` | `65532:65532` | `WORKDIR` made as core-runtime's user |
| `port` | `8000` (empty: neither) | `ENV BIND_ADDR=0.0.0.0:<port>`, `EXPOSE <port>` |
| `entrypoint` / `cmd` | `["/usr/local/bin/server"]` / `[]` | `ENTRYPOINT` / `CMD` (JSON arrays) |
| `env` / `labels` | none | more `ENV` / `LABEL` lines, `KEY=VALUE` each |
| `vuln-fail-on` | `critical` | none (the scan below); `negligible`, `low`, `medium`, `high`, `critical`, or `none` to report only |
| `vuln-ignore-file` | none | none; a grype configuration file in the repository whose `ignore:` rules waive findings |
| `attest` | `true` | none; `false` skips the signature and the SBOM (`image.yml` only) |
| `image-name` | none (the repository's name) | none; a second image's package name under the owner (`image.yml` only, below) |

**A second image of one repository:** `image.yml` pushes to `ghcr.io/<owner>/<repository>`.
A repository that also ships a helper image built from its own Containerfile calls
`image.yml` a second time with `image-name`, the package name under the same owner
(lower case; `/` may nest it). Every push, tag (`X.Y.Z`, `X.Y.Z-rc.N` and the floating
tags), scan tag, signature and SBOM attestation then uses `ghcr.io/<owner>/<image-name>`,
so `pin-releases` finds its tags and the stable/rc channels as for the app's own. Both
builders take it (`docker` with `context` and `dockerfile`; `crane` builds `bin`, so a
second `crane` image is a second binary). A name that is not a lower-case package name
fails the job before anything is pushed. Pull requests push nothing, with or without
it: `image-check.yml` takes none of the inputs that shape the push.

```yaml
# .github/workflows/release.yml
jobs:
  image:
    permissions: {contents: read, packages: write, id-token: write}
    uses: onewaytek/owt-stack/.github/workflows/image.yml@<commit>  # vX.Y.Z
    with: {version: "${{ inputs.version }}", bin: myapp}
    secrets: {SCCACHE_REDIS_PASSWORD: "${{ secrets.SCCACHE_REDIS_PASSWORD }}"}
  helper-image:
    permissions: {contents: read, packages: write, id-token: write}
    uses: onewaytek/owt-stack/.github/workflows/image.yml@<commit>  # vX.Y.Z
    with:
      version: "${{ inputs.version }}"
      builder: docker
      image-name: myapp-helper
      dockerfile: helper/Containerfile
      context: helper
```

The signature is still `image.yml`'s: the certificate's identity is the reusable
workflow and its source repository is the calling repository, whatever the package is
called, so the `cosign verify` below, and `pin-releases`' identity regexp, apply to
`ghcr.io/<owner>/myapp-helper@<digest>` unchanged. `scripts/image-name-test.sh` proves
the name each job pushes, signs and attests; the signature itself can only be checked on
a real run, with that `cosign verify` command. The second package is a package of its
own in ghcr: after its first push, check its settings on GitHub, and grant the
repository that deploys it read access, as for the first package.

**Supply chain:** each image is scanned, signed and given an SBOM.

- **Scan:** grype runs before anything is pushed, so a finding of `vuln-fail-on`
  severity or worse (`critical` by default) pushes and tags nothing. With `crane`, a
  `scan` job assembles the image as `push` would make it (the base pinned by digest,
  the layer on top) and `push` waits for it. With `docker`, the image is pushed
  once under a temporary tag (`scan-<run id>-<attempt>`), scanned there by digest, and only then given its
  version and floating tags (the same digest, retagged); a failing scan leaves
  the temporary tag and no other. `vuln-fail-on: none` still prints the
  findings and never fails; any other value than `negligible`, `low`, `medium`,
  `high`, `critical` or `none` fails the job. grype reads exactly the configuration
  `vuln-ignore-file` names, and none when it is empty: a `.grype.yaml` in the
  repository is not picked up unasked. Every scan downloads grype's vulnerability
  database (about 200 MB) and grype checks the archive against the checksum in its
  listing; nothing comes from the Actions cache, which any job of the run can write on
  its branch, the build that runs the app's code included. grype refuses a database
  built more than 48 hours ago (`GRYPE_DB_MAX_ALLOWED_BUILT_AGE`), so a stale listing
  fails the scan rather than passing it. A finding with no fix, or a false positive,
  is waived in that file:

  ```yaml
  # .grype.yaml, named by vuln-ignore-file
  ignore:
    - vulnerability: CVE-2026-0001   # a finding id
    - fix-state: not-fixed           # or every finding that has no fix yet
  ```
- **Signature:** the `attest` job signs the pushed digest, never a tag, with
  [cosign](https://github.com/sigstore/cosign) keyless: the run's OIDC token, which
  Sigstore exchanges for a short-lived certificate, and a record in the public
  transparency log. The certificate's identity is the reusable workflow, not the
  app's workflow, and the app's repository is its source repository:

  ```sh
  cosign verify ghcr.io/<owner>/<app>@<digest> \
    --certificate-identity 'https://github.com/onewaytek/owt-stack/.github/workflows/image.yml@<commit>' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-github-workflow-repository <owner>/<app>
  ```

  The identity ends in the ref the app's workflow calls `image.yml` at: with the
  commit SHA the adoption examples pin (`image.yml@<commit>  # vX.Y.Z`), it is that
  SHA, so `<commit>` above is the same 40-character SHA, and the image verifies only
  if it was signed by that reviewed revision of the workflow. A caller that pins a
  tag instead uses `@refs/tags/vX.Y.Z`. Never match a pattern that ends at `@`: it
  also verifies an image signed by a workflow run from an unreviewed branch.
- **SBOM:** the same job runs [syft](https://github.com/anchore/syft) on the pushed
  digest and attaches the SPDX JSON to the image as a signed attestation (`cosign verify-attestation --type
  spdxjson ...`, with the same identity flags). No workflow artifact is made, so the
  signature and the attestation never depend on the Actions storage quota.

The caller's job therefore grants `id-token: write` besides `packages: write`
(`permissions: {contents: read, packages: write, id-token: write}`): a reusable
workflow cannot take a permission its caller withholds, and a caller that grants
less fails to start, `attest: false` or not. `attest: false` skips the signature and
the SBOM, not the scan.

**Base images float on purpose.** The template's `FROM` lines name tags (`rust:1`,
`core-runtime:2`), not digests, so every build picks up the base's latest patches
without a bot bumping pins. Two builds of one commit can therefore differ. What a
given image was built from is still on record: the signature binds its digest, and
the SBOM attestation lists the base's packages and versions. An app that needs a
rebuild to be byte-reproducible passes `base-image` as a digest (used as given). An
app deployed with GitOps pins it as `name:tag@sha256:…` and lets Renovate move the
digest ("Deploying with GitOps": "Base images").

The two builders make equivalent images, not byte-identical ones. The binary differs in
bytes and in size, by a few percent: the crane builder compiles it in Debian's Rust
image and the Dockerfile in Hummingbird's. The template Dockerfile owns `/app/static`
as `65532:0`, as `files-owner` does; an app whose Dockerfile is an older copy
(`COPY --from=css /app/static ./static`, no `--chown`) has it owned `0:0`, and recopies
the template's line to match. Compare the two by layout (paths, owners, modes,
configuration), not by digest.

Files are taken from the checkout after the assets build, less what
`templates/dockerignore` keeps out of a context (`.git`, `node_modules`, `target`,
`.env*`, `*.pem`, `*.key`, `.npmrc`, `.netrc`, `.git-credentials`, cargo
credentials). A symlink among them fails the build (the push job takes only files
and directories under the work directory, so no entry can write through a link
elsewhere in the image); hard links are packed as files. The push job also checks
that the tag still names the commit the build job checked out. The release build
reads and writes the same sccache as the checks, so it trusts every repository given
the secret as they do ("Who to give the secret to"); `sccache-redis: ""` builds a
release uncached. An app with more than one runtime directory lists them, and one whose
binary has a second name links it:

```yaml
    with:
      version: ${{ needs.release.outputs.version }}
      bin: myapp
      bin-links: myapp           # /usr/local/bin/myapp -> server
      assets-script: build:prod
      node-version-file: .nvmrc
      files: data static_compiled
      cmd: '["serve"]'
      labels: |
        environment=production
```

**Comparing a crane-built image** with the one the Dockerfile made, when adopting
`builder: crane`, needs no read access to ghcr. A GitHub App token without the
`packages` permission is refused there (`crane config` answers `DENIED`), but the
cluster already pulls the app's images, and two things show the whole image:

- Its configuration (entrypoint, user, environment, labels): a non-persisting import
  in the app's namespace, which the cluster answers from the registry with that
  namespace's ghcr pull secret and stores nothing. It needs `create` on
  `imagestreamimports` there, which the `edit` role has. An empty answer is a failed
  import: the reason is in `.status.images[0].status.message`.

  ```sh
  oc create -o jsonpath='{.status.images[0].image.dockerImageMetadata.Config}' -f - <<'YAML'
  apiVersion: image.openshift.io/v1
  kind: ImageStreamImport
  metadata: {name: myapp-inspect}
  spec:
    import: false
    images:
      - from: {kind: DockerImage, name: ghcr.io/onewaytek/myapp:v1.2.3}
  YAML
  ```

- Its files: the `scan` job's `image-layer` artifact is the exact layer pushed
  (`gh run download <run-id> --repo <the app's repository> -n image-layer && tar -tvf
  layer.tar` lists paths, owners and modes, with `actions: read` there). It is kept
  for a day, or until `actions-cleanup.yml` deletes it ("Actions storage"): download it
  from a run whose verify, scan or push failed, or before the app's housekeeping runs.

The binary is built in `owt-rust-builder` (Hummingbird's Rust, not the runtime base, whose
glibc can be older), so the `scan` job checks the newest `GLIBC_` version the
binary needs against the base's libc and fails rather than push an image that
would not start. A test build of a released tag goes to a tag of its own with
`tag: arc-test` (never `latest`, `rc` or a version). `builder: docker` builds the
app's `dockerfile` with BuildKit on a GitHub-hosted runner instead, for an image the
inputs cannot describe; it bills GitHub-hosted minutes to a private app.

**The Dockerfile** stays for local builds and `builder: docker`: copy
`templates/Dockerfile` (and `templates/dockerignore` as `.dockerignore`) and set
`BIN` and `PORT`. The build fetches owt-stack like any other git dependency; no
secret is mounted. Every stage starts from a Red Hat Hummingbird image on
`registry.access.redhat.com` (`hi/nodejs:22`, `hi/rust:1`, `hi/core-runtime:2`),
which needs no login. The runtime runs as uid 65532 and keeps `sh` and coreutils for
`oc exec`; the build fails if `sh`, `timeout` or `env` stop running. The names are
fully qualified, so a local `podman build` works without a registry prompt.
`core-runtime` runs non-root from its first step: its default user is 65532 from the
first instruction, not root until a `USER` line, so a `RUN` in the runtime stage that
needs root (a package install, a write outside `/app`) fails there. Do that work in an earlier
stage and `COPY` the result in, with `--chown=65532:0` for what the app writes.

**npm 12 and git dependencies.** npm 12 (the one in `hi/nodejs:22` and so in the builder
image) refuses every git dependency by default (`EALLOWGIT`), and an app depends on
this repository's stylesheet package as `"@onewaytek/owt-stack": "github:onewaytek/owt-stack#<tag>"`.
Its `allow-git` setting needs the value `root`, which allows the git dependencies declared in the
root `package.json` and still refuses a transitive one. `image.yml`, `image-check.yml` and
`rust-ci.yml` set `npm_config_allow_git: root` on their `npm ci` steps, the builder image
sets it as an `ENV`, `templates/Dockerfile`'s `css` stage sets it and `just setup` sets it. **An
app with its own Dockerfile adds `ENV npm_config_allow_git=root` before its `npm ci`**
(a template copy adds the line from the new template). npm 10 and 11 ignore the setting.

**The builder image, `owt-rust-builder`.** The build jobs of `image.yml`, `image-check.yml`
and `rust-ci.yml` run in a Rust job container. Red Hat's hardened Rust image
(`registry.access.redhat.com/hi/rust:1`, whose rustc is `rust-toolchain.toml`'s channel)
has no package manager, tar, curl, gzip or awk, and no hardened image ships them, so owt-stack
builds its own on top of it: `images/rust-builder/Containerfile` adds node and npm (from
`hi/nodejs:22`, the major of the workflows' `node-version` default), sccache 0.21.0 and
tar, gzip and xz (copied from `ubi9/ubi-minimal`, for `actions/setup-node`'s download of
another node major), nothing else, sets `npm_config_allow_git=root`, and runs as root like `hi/rust`, because GitHub job containers need it.
Every `FROM` is pinned by digest; Renovate moves the `hi/*` digests with the other base
images. `rust-builder.yml` builds it on a pull request touching the image (build, smoke
test and grype, no push), and on a push to main, weekly and on dispatch publishes
`ghcr.io/onewaytek/owt-rust-builder` with the tags `1` and `1.<run>`, after grype passes
(a fixable high or critical vulnerability fails it; `images/rust-builder/grype.yaml` ignores
only the tar, glob and minimatch that npm bundles under its own `node_modules`, until npm
accepts tar 8, and the image never ships in an app), signed with cosign. The
Containerfile's last `RUN` is the smoke test: it fails the build unless node and sccache
resolve their libraries, node, npm, sccache, rustc and cargo answer `--version`, and git,
cp, find, install, ln, stat, sha256sum, tar, gzip and xz are there, tar unpacks a gzip and an
xz archive, `npm ci` installs `images/rust-builder/fixtures/root` (one root `github:`
dependency) and refuses `fixtures/transitive` (a git dependency of a dependency). A job that needs curl
or awk cannot run in this container: move that step to the runner.

The `container` input of `image.yml` and `image-check.yml` defaults to this image, pinned by
digest (a regex manager in `renovate/base-images.json` moves the digest when the image is
rebuilt). Their steps need no tar: the build job copies the checkout with `find` and `cp`,
and hands the binary and `files` to the `scan` job, which packs the layer on the runner.
The node and sccache steps run only when the container lacks them: `actions/setup-node`
unless `node --version` is the major asked for, and the sccache install unless
`sccache --version` is 0.21.0. So an override of `container` is justified when an app's
build needs more than the default has (a C library or a tool its `build.rs` runs, say): use
an image with bash, git, coreutils and find, that works as the job's root user and has
the Rust toolchain of `rust-toolchain.toml`; node and sccache are installed when missing,
which needs `curl` and `tar` there. Without such a need, leave the default.
`rust-ci.yml` keeps its Debian default.

**Checking the image between releases** (opt-in): the Dockerfile or the build
inputs can break only in the image, and without a check that shows after a version is
tagged, as a release with no image. `image-check.yml` builds the event's commit (a
dispatch's branch, main on the schedule, or a pull request's merge commit) the way a
release does and verifies all but the push: with `builder: crane`
(the default) the compile, the npm assets, the packed layer, and the base's tools and
glibc, by the same `build` and `scan` jobs as `image.yml`'s (`just image-check`
keeps them identical); with `builder: docker` the Dockerfile is built with BuildKit
and pushed nowhere. It also scans the image with grype, as `image.yml` does, with the
same `vuln-fail-on` and `vuln-ignore-file` inputs: this is where a vulnerable base image
is most useful to learn of, before the release. Nothing is signed and no SBOM is made
here, and the caller still grants `contents: read` only. It takes `image.yml`'s inputs that shape the build (`bin`,
`cargo-args`, `files`, `base-image`, ...) and none that shape the push.
`cargo-profile` makes the check cheaper: a check can build with `dev`, which compiles with the flags the gate's own dev build uses, so
with a warm sccache it is mostly cache hits, or with a
profile of the app's own that turns off fat LTO and sets many codegen units
(`[profile.ci] inherits = "release"`), instead of the release link. The check then does
not prove that the release profile's link succeeds, so a release still builds with
`release`. It is a workflow of its own because no job in it writes: the caller grants `contents: read`
only, which a Dependabot pull request's token can. (A called workflow that asks for
`packages: write`, as `image.yml`'s `push` does, fails to start for a caller that
grants less, skipped job or not.) Call it from a workflow of its own, on a dispatch
and a weekly schedule, not on pull requests: the release's `image.yml` builds, checks
and scans every image before any tag moves, so a bad image still never ships, and a
pull request need not build one too. The weekly run on main, with the release profile,
proves the release link and reads grype's newest database against an unchanged image,
so a base image's new vulnerability shows within a week, not at the next release:

<!-- x-release-please-start-version -->
```yaml
# .github/workflows/image-check.yml
name: Image check
on:
  workflow_dispatch:                 # any branch, before a risky merge
  schedule: [{cron: "37 6 * * 1"}]   # weekly, on main; pick an hour and weekday unique to the app
permissions: {}
jobs:
  image:
    if: vars.IMAGE_BUILDS != 'off'   # paused with the release's image job
    permissions: {contents: read}
    uses: onewaytek/owt-stack/.github/workflows/image-check.yml@<commit>  # v0.20.6
    with: {bin: myapp}   # as the release's image job
    secrets: {SCCACHE_REDIS_PASSWORD: "${{ secrets.SCCACHE_REDIS_PASSWORD }}"}
```
<!-- x-release-please-end -->

- **Pick an hour and weekday unique to the app** for the schedule, as for the release's
  (above); do not copy `37 6 * * 1`, which would queue every app's image build for the
  same ARC scale set at once.

An app can still call it on `pull_request` (with a `paths:` filter on what the image
reads, and `if: github.event.pull_request.head.repo.full_name == github.repository`),
at one build per push to a matching pull request; it should not be a required status,
since a workflow a `paths:` filter skips never reports.

The cost is one release build per run. With `crane` it
runs on the ARC scale set, which bills no GitHub-hosted minutes (it takes the
cluster's capacity), and sccache shortens the compile (a Dependabot pull request
reads Dependabot's secrets, not Actions', so it compiles without it). With
`builder: docker` it runs on `ubuntu-latest`, so a private app pays minutes for every
such push, and the build is cold: a pull request restores the Actions cache only from
its own ref, its base branch and the default branch, and the release builds write
theirs under tag refs, so none is read (a cold BuildKit build of a Rust app takes
ten minutes or more).

**Actions storage.** An account's Actions storage is its artifacts, billed by the hour
(GB-hours) against the plan's allowance; the Actions cache is a separate 10 GB per
repository, billed only when a repository's cache limit is raised past it. The large
artifact is `image-layer`: the crane build's job hands its layer (15 to 45 MB) to the
jobs after it, and the jobs stay apart so the one running the app's code never holds a
write token. It is kept a day; `actions-cleanup.yml` deletes it as soon as its run has
completed, whatever the run's conclusion: an app's pull request run also carries checks
and rc jobs that fail far more often than the image, and a layer kept for each of those
fills a small plan's storage within a day. It keeps the layer only when a job that reads
it (`consumers`, default `scan push`, matched against the last ` / ` part of the
job's name) failed or timed out in the run's latest attempt, so "Re-run failed jobs"
still finds it; a cancelled run's layer goes too, and a full re-run builds it again.
Deletions show in the plan's storage figure 6 to 12 hours later. The SBOM goes into
the image's attestation and nowhere else, the quota probe is a few bytes kept a day,
and the docker builder uploads no build record. `ghcr-prune.yml` keeps the package itself in bounds. One caller does
both, `.github/workflows/housekeeping.yml`, with the release and image-check workflows'
`name:`s:

<!-- x-release-please-start-version -->
```yaml
name: Housekeeping
on:
  workflow_run:
    workflows: [Release, Image check]
    types: [completed]
  schedule:
    - cron: "41 */6 * * *"   # the artifact sweep
    - cron: "17 5 * * 1"     # the ghcr prune, weekly
  pull_request:
    paths: [.github/workflows/housekeeping.yml]   # a dry run of the prune
  workflow_dispatch:
    inputs:
      delete: {type: boolean, default: false, description: Delete the listed versions}
permissions: {}
jobs:
  artifacts:
    if: github.event_name == 'workflow_run' || github.event.schedule == '41 */6 * * *'
    permissions: {actions: write}
    uses: onewaytek/owt-stack/.github/workflows/actions-cleanup.yml@<commit>  # v0.20.6
    with:
      run-id: ${{ github.event.workflow_run.id || '' }}
  ghcr:   # a dry run: read-only, and the only one a pull request or the schedule runs
    if: >-
      (github.event_name == 'workflow_dispatch' && !inputs.delete)
      || github.event.schedule == '17 5 * * 1'
      || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository)
    permissions: {contents: read, packages: read}
    uses: onewaytek/owt-stack/.github/workflows/ghcr-prune.yml@<commit>  # v0.20.6
    secrets:
      DEPLOY_APP_CLIENT_ID: ${{ secrets.DEPLOY_APP_CLIENT_ID }}
      DEPLOY_APP_KEY: ${{ secrets.DEPLOY_APP_KEY }}
  ghcr-delete:   # the only job holding packages: write
    if: github.event_name == 'workflow_dispatch' && inputs.delete
    permissions: {contents: read, packages: write}
    uses: onewaytek/owt-stack/.github/workflows/ghcr-prune.yml@<commit>  # v0.20.6
    with:
      delete: true
    secrets:
      DEPLOY_APP_CLIENT_ID: ${{ secrets.DEPLOY_APP_CLIENT_ID }}
      DEPLOY_APP_KEY: ${{ secrets.DEPLOY_APP_KEY }}
```
<!-- x-release-please-end -->

Two guards keep a bad run harmless. The artifact cleanup treats a 404 on a delete as
success (the sweep and a `workflow_run` cleanup can reach the same artifact, and the
second finds it gone), any other error fails the job, and its jobs queue per repository
and run id without cancelling one another. The prune refuses to delete when the
deployments checkout yields no pins (no digest and no `version:` tag): with
`delete: true` it fails with "pins read: 0 digests", and a dry run warns and proceeds.
It reads every branch of the deployments repository, not only the default one, and the
`version:` of each `apps/*/*/image.yaml`, so a release or an rc a pin names by tag, not
digest, keeps the version carrying that tag. Digests and `version:` tags in
the diffs of the deployments repository's open pull requests (pins in flight, rollback
targets) are pins too, so the deployments app needs `pull requests: read` beside
`contents: read`; a deletion run that cannot list them fails. A manifest it cannot read
fails closed: a deletion run stops before deleting anything, a dry run keeps the
version. Each version's tags are read again just before its deletion, and a version
that has since gained a kept tag is skipped. Only the `ghcr-delete` job holds
`packages: write`; the pull request and the schedule run read-only.

The prune deletes untagged versions and versions tagged only `scan-<run>` older than a
day, rc versions but the newest 10 of each variant (`keep-rc`) and any younger than 14
days (`keep-rc-days`), release versions (tagged only `X.Y.Z`, a variant suffix such as
`-hsm` counted apart) but the newest 10 of each variant (`keep-releases`), and cosign
signature versions whose image is gone. It never deletes a version with any other tag
(`latest`, `rc`, `X.Y`, a test tag: a floating tag is on what it points at now), a digest
named anywhere in the deployments repository, on any branch or in an open pull request
(read with a contents-read token from `DEPLOY_APP_CLIENT_ID`), so a release an
environment runs stays however old it is, or what a kept version needs: an index's children, its signature
and attestation, a manifest whose `subject` it is. It lists what it would delete in the
job summary and deletes only with `delete: true`: leave the schedule a dry run until a
listing has been read, then run it from `workflow_dispatch` with `delete` ticked (or set
`delete: true` for the schedule). It needs `packages: write`, and the package's
"Manage Actions access" giving the repository Admin, which ghcr gives the repository
that first pushed it. Neither reusable workflow names permissions of its own: each
takes the caller's grant, so a Dependabot pull request that edits the caller still
starts. The jobs run on `RUNS_ON` (the ARC scale set by default), so they bill no
GitHub-hosted minutes.

**OpenShift:** the templates are deprecated: a new deploy uses `charts/owt-app` through
Argo CD ("Deploying with GitOps"), and an existing one moves to it. Until it does,
the app keeps its copies of the templates in `deploy/openshift/`, with
`apply.sh` beside them and its parameters in `params.env`, one `KEY=VALUE` a line
(`NAME`, `NAMESPACE`, `IMAGE`, `CHANNEL`, `PORT`, `POSTGRES_MAJOR`, and whatever else
it sets). The script renders each template present with the parameters it declares,
`oc diff`s by default and applies with `--apply`:

```sh
deploy/openshift/apply.sh            # what an apply would change (exit 1 when something)
deploy/openshift/apply.sh --apply
```

`app.yaml` is always rendered; `redis.yaml` and `egress.yaml` (for the app's pods,
then each task's) when present; `tunnel.yaml` when `params.env` sets `TUNNEL_HOST`
and `TUNNEL_ID` (below); `cronjob.yaml` once per
`deploy/openshift/jobs/<JOB>.env`, whose lines (`JOB`, `SCHEDULE`, `ARGS`, and any
override such as `INTERNET_CIDR` or the task's `MEMORY_LIMIT`) are read over
`params.env`; `monitoring.yaml` with `--monitoring`, since it needs monitoring-edit
(see "Monitoring"). One pair of quotes comes off a value (`BACKUP_SCHEDULE="0 0 2 * *
*"`); the parameters reach `oc process` in a `--param-file`, so a comma in a value
(`RUST_LOG=info,myapp=debug`) is not read as a list. A name two templates declare
means one thing in both (`NAME`, `NAMESPACE`, `CHANNEL`, `DB_SUFFIX`); Redis's image and memory limit are `REDIS_IMAGE` and
`REDIS_MEMORY_LIMIT`, apart from the app's. Upgrading owt-stack is: copy the templates
again, keep `params.env`. Exit status 1 means the diff found changes, 2 a refusal or
a failed `oc`.

A parameter `params.env` cannot hold (a checksum of a ConfigMap, a value derived from
the cluster) comes from an optional executable `deploy/openshift/pre-render`. It runs
once, in that directory, in a diff as in an apply, so it only reads; the `params.env`
parameters are its environment, its stdin is empty, and its stdout is `KEY=VALUE`
lines (read as `params.env`'s are) that join the parameters over `params.env`'s,
under a task's own file. `NAME` and `NAMESPACE` stay `params.env`'s: a hook that sets
either to another value is refused. Its stderr shows, and a failure, a line that is
no pair, or a `pre-render` that is not an executable file (a dangling link, no x bit)
exits 2 before anything renders. The output becomes template parameters, applied into
the cluster's objects and shown in a diff, so it must not hold a secret. Assign
before echoing: in `echo "K=$(cmd)"` a failing `cmd` is swallowed by `echo`'s status.

```sh
#!/usr/bin/env bash
# deploy/openshift/pre-render
set -euo pipefail
level=$(oc get configmap myapp-log -o jsonpath='{.data.level}')
echo "RUST_LOG=info,myapp=$level"
```

The script writes no Secret: the app's environment is `env.sh`'s, below, and a Redis
password is made by hand. `templates/openshift/apply-test.sh` proves the script against a
stand-in `oc` (`just templates` runs it here).

The ImageStream polls ghcr for the channel's tag (`rc` or `latest`), and the
Deployment's trigger rolls out each new digest. By hand, the same is one
`oc process … | oc apply -f -` per template:

```sh
oc process -f templates/openshift/app.yaml -p NAME=myapp -p NAMESPACE=myapp \
  -p DB_ROLE_PREFIX=myapp \
  -p IMAGE=ghcr.io/onewaytek/myapp -p CHANNEL=rc -p PORT=8000 | oc apply -f -
```

**Database roles.** The app serves as a runtime role, `myapp_runtime`, that owns
nothing; the schema's owner (`myapp`, CNPG's `myapp-db-app` Secret) runs only in each
pod's `migrate` init container, which runs the binary's `migrate` subcommand and exits
before the app starts. So an injection or a compromised replica cannot drop the audit
tables' triggers or rewrite their chain (see "Roles" under the audit log). CNPG
manages the runtime role (`managed.roles`) from a Secret made once, by hand, before
the first apply (a hex password needs no escaping in the URL the Deployment builds):

```sh
pw=$(openssl rand -hex 32)
oc create secret generic myapp-db-runtime -n myapp --type=kubernetes.io/basic-auth \
  --from-literal=username=myapp_runtime --from-literal=password="$pw"
oc label secret myapp-db-runtime -n myapp cnpg.io/reload=true
```

The role's name is `<DB_ROLE_PREFIX>_runtime`, and the Secret's `username` must be
the same. `apply.sh` sets `DB_ROLE_PREFIX` to `NAME` with each hyphen as an
underscore, so an app named `my-app` serves as `my_app_runtime` (its Secret is still
`my-app-db-runtime`: object names take hyphens, unquoted role names do not). Set
`DB_ROLE_PREFIX` in `params.env` to keep another name; `apply.sh` refuses one that is
not `a-z`, `0-9` and `_`. A hyphenated app deployed from an earlier template had a
managed role `my-app_runtime` that its Secret's `my_app_runtime` never matched: copy
the templates again, check the Secret's `username` is `my_app_runtime`, and apply;
CNPG creates that role, the next pod's init container grants it, and the owner may
`DROP ROLE "my-app_runtime"`.

The init container sets `DATABASE_URL` to the owner's and `DB_RUNTIME_ROLE` to the
runtime role's name. The `migrate` subcommand runs the migration sequence (see
"Tables" under accounts), then grants the runtime role what serving needs, and the
app's serve path no longer migrates (it would fail: the runtime role cannot `CREATE`):

```rust,no_run
# async fn migrate(pool: sqlx::PgPool, app_migrator: &sqlx::migrate::Migrator) -> anyhow::Result<()> {
owt_accounts::migrations::start(&pool, || {
    owt_runtime::db::migrate_locked(&pool, app_migrator, 8_531_207)
})
.await?;
owt_audit::migrate(&pool).await?;
if let Ok(role) = std::env::var("DB_RUNTIME_ROLE") {
    // Every table: SELECT, INSERT, UPDATE, DELETE; sequences; ledgers read-only.
    owt_runtime::db::grant_runtime(&pool, &role).await?;
    // Then the audit tables narrowed: SELECT, INSERT on events, SELECT on anchors.
    owt_audit::grant_runtime(&pool, &role).await?;
}
# Ok(()) }
```

Tasks from `cronjob.yaml` connect as the runtime role too. A task that needs more
gets a role of its own, never the owner's: the anchoring job inserts anchors, which
the runtime role may only read, so it runs as `myapp_anchor`, a second managed role
in the Cluster, its Secret `myapp-db-anchor` made like `myapp-db-runtime`, given the
grants under "Roles" (Audit log) once by the owner, and the task processed
with `-p DB_ROLE=anchor`.

**Upgrading an app to the two roles:** add the `migrate` subcommand above (or the
grants to the one it has) and stop migrating in the serve path; create the
`myapp-db-runtime` Secret; apply. The first pod's init container grants the existing
tables, and the role owns nothing to hand back.

**The app's environment** (`SESSION_SECRET`, a provider's credentials, its own
tuning) lives in a Secret named `myapp-env`, which the Deployment reads whole. It is
optional: until it exists, the app starts without it. A variable the template sets
(`DATABASE_URL`, `PGSSLMODE`, `BIND_ADDR`, `RUST_LOG`, …) wins over the Secret's;
`RUST_LOG` is the template's `RUST_LOG` parameter (default `info`), so a narrower
filter goes in `params.env` (`RUST_LOG=info,myapp=debug`), or in a task's
`jobs/<JOB>.env` for that task alone. `SESSION_IDLE_TIMEOUT` is a parameter too
(default `30m`): a low-risk app sets up to `SESSION_IDLE_TIMEOUT=7d` in
`params.env`. A
Secret's change reaches pods only when they start, so restart after one.

`env.sh`, beside `apply.sh`, makes the Secret idempotently from `env.env`, one
`KEY=VALUE` a line (read as `params.env`'s are), with `NAME` and `NAMESPACE` from
`params.env`:

```sh
# deploy/openshift/env.env, committed: it holds no secret value
# Written as given; a changed value is patched in.
PUBLIC_BASE_URL=https://myapp.example
# 64 random bytes as base64 text, made once and never regenerated.
SESSION_SECRET=@generate
# The caller's $PROVIDER_TOKEN; kept when unset.
PROVIDER_TOKEN=@env
```

```sh
deploy/openshift/env.sh               # what would change (exit 1 when something)
read -rs PROVIDER_TOKEN && export PROVIDER_TOKEN   # not in argv or shell history
deploy/openshift/env.sh --apply
oc rollout restart deployment/myapp
```

It reports each key (`created`, `set`, `kept`, `unchanged`) and never a value, which
reach `oc` in a file rather than on a command line. A key the Secret holds that the
file does not list (one set by hand with `oc set data`) is left alone. A value with a
newline is refused, and so is an `@env` key that is neither set (an empty variable
counts as unset) nor already in the Secret; `@env` reads the exported environment
only. Two runs at once race, the last patch winning. `templates/openshift/env-test.sh` proves it against a stand-in `oc`.

A generated value is stored like every other: its base64 text is encoded once more in
the Secret's `data`, so the pod reads the text (`SESSION_SECRET` is base64). The
`env.sh` of v0.10.0 and v0.11.0 stored the 64 bytes themselves, which the app refuses
as not base64. To replace such a key, remove it and apply again (this signs everyone
out, as any new `SESSION_SECRET` does):

```sh
oc set data secret/myapp-env SESSION_SECRET-
deploy/openshift/env.sh --apply && oc rollout restart deployment/myapp
```

**Moving from `oc set env` to `myapp-env`.** An entry added to the Deployment with
`oc set env` lives outside the template, and `apply.sh` applies client-side, so the
entry is in neither its diff nor its apply: the diff comes out clean while the stale
entry, which wins over the Secret, still sets the value. Take the steps in this
order, so that no pod starts without a value:

```sh
# 1. The patched entries, as they stand.
oc set env deployment/myapp --list
# 2. The Secret, from those values: only the app's own, never one the template sets
#    (DATABASE_URL, RUST_LOG, ...).
#    List them in env.env (a literal, or @env for a secret exported without argv, as
#    "The app's environment" shows), then make the Secret:
deploy/openshift/env.sh --apply
# 3. envFrom on the live Deployment. The explicit entries still win: no value changes.
deploy/openshift/apply.sh --apply
# 4. Every moved entry off, in one command: one rollout, after which the Secret answers.
oc set env deployment/myapp SESSION_SECRET- PUBLIC_BASE_URL-
# 5. Only the template's entries are left, and the diff is clean.
oc set env deployment/myapp --list
deploy/openshift/apply.sh
```

Step 3 rolls the pods once and step 4 once more; `oc rollout pause deployment/myapp`
before step 3 and `oc rollout resume deployment/myapp` after step 4 make them one.
Removing the entries before step 3 starts pods with neither.

**Redis** is a template of its own, for an app that uses the cache, the bus across
replicas, leases or the shared sign-in throttle. It runs as compose does: nothing on
disk, `MAXMEMORY` (128mb) with `MAXMEMORY_POLICY` (`allkeys-lru`), one pod replaced
rather than surged so the replicas never split across two. A password protects it, and a NetworkPolicy admits
the app's pods alone. The password is a Secret made once by hand, since a generated
one would change on every apply. The Deployment reads `REDIS_URL` from that Secret
when it exists, so the app picks Redis up at its next restart:

```sh
pw=$(openssl rand -hex 24)
oc create secret generic myapp-redis --from-literal=password="$pw" \
  --from-literal=url="redis://:$pw@myapp-redis:6379"
oc process -f templates/openshift/redis.yaml -p NAME=myapp -p NAMESPACE=myapp | oc apply -f -
oc rollout restart deployment/myapp
```

**Eviction defeats leases and the shared throttle.** An evicted lease lets leased work
run twice ("Background jobs"), and an evicted `SharedThrottle` counter hands a password
guesser a fresh budget. An app using either gives its Redis
`-p MAXMEMORY_POLICY=noeviction`, so a full Redis refuses writes instead (the throttle
then fails closed). Under `noeviction` the cache's `Expiry::Lru` entries, which carry no
TTL, never leave and fill it: such an app caches only with `Expiry::For` or `Expiry::At`,
or gives the cache a Redis of its own. `allkeys-lru`, the default, suits a Redis that
holds only the cache and the bus.

**Scheduled tasks** run the app's image with other arguments, one `cronjob.yaml` per
task. The image's entrypoint is the binary, so `ARGS` picks the subcommand:

```sh
oc process -f templates/openshift/cronjob.yaml -p NAME=myapp -p NAMESPACE=myapp \
  -p JOB=digest -p SCHEDULE="0 6 * * *" -p ARGS='["send-digest"]' | oc apply -f -
```

It follows the app's channel through the same image trigger, and has the Deployment's
database access: `DATABASE_URL` as the runtime role from `myapp-db-runtime` (or the
role `DB_ROLE` names, from `myapp-db-<DB_ROLE>`), `PGSSLMODE=verify-full` with
`PGSSLROOTCERT` at the mounted `myapp-db-ca`, `POD_NAMESPACE`, `REDIS_URL` and
`myapp-env`. A credential only the task needs goes in a Secret of its own,
`myapp-<JOB>-env` (`myapp-digest-env`), which the task reads after `myapp-env` (its
keys win) and the web pods never read. It is optional, like `myapp-env`, so a
misspelt name starts the task without the credential: check
`oc get secret myapp-digest-env`. Make it from a file, not the command line:

```sh
oc create secret generic myapp-digest-env --from-env-file=digest-secret.env
```

The template takes the same `DB_SUFFIX` as `app.yaml` (default `db`), which names the
database cluster and those Secrets. Its pods are labelled `app: myapp-<JOB>`, never
`app: myapp`, which the app's Service sends traffic to. The database's and Redis's NetworkPolicies admit the
app's pods only, so the template brings two more admitting that label (policies add
up). A worker that runs all the time is the same pod spec in a Deployment, with
`app.yaml`'s strategy and image trigger (`fieldPath` naming its container), and the
same label and policies.

**Where the app may connect** is a template of its own, `egress.yaml`, applied once
per set of pods: the app's, and each task's. `app.yaml`'s policies say who may reach
the app; this one says where it may go, and nothing else. A pod that is compromised
(a dependency's bug, a request forged through one of the app's own routes) can then
open connections to the app's database, its Redis, the cluster's DNS and port 443 of
`INTERNET_CIDR`, and to nothing else: not the cluster API, not another port
anywhere. `INTERNET_CIDR` bounds the last: `0.0.0.0/0` (the default) is anywhere on
443 (a sign-in provider, a tracker for change requests, an OTLP collector over the
public web, and the cluster's own Routes, which the router answers at a node address;
also any pod or node that listens on 443, since an `ipBlock` matches those addresses
too), `0.0.0.0/32` is nowhere, for a task that sends no mail and calls no API. The
cluster's resolvers are `DNS_NAMESPACE` on `DNS_PORT` (OpenShift's CoreDNS answers on
5353).
Anything else the app calls (a cluster service in another namespace, another port) is
a further NetworkPolicy of the app's own with the same `podSelector`: policies add up.

```sh
oc process -f templates/openshift/egress.yaml -p NAME=myapp -p NAMESPACE=myapp \
  -p POD=myapp | oc apply -f -
oc process -f templates/openshift/egress.yaml -p NAME=myapp -p NAMESPACE=myapp \
  -p POD=myapp-digest -p INTERNET_CIDR=0.0.0.0/32 | oc apply -f -
```

The selected pods lose every other egress the moment it applies, so read the rules
against what the app calls, and apply it in a staging namespace first; a wrong rule
looks like a DNS failure, and deleting the policy (`oc delete networkpolicy
myapp-egress`) restores the open egress. The database's instances get no egress
policy: the CloudNativePG instance manager talks to the cluster API. `redis.yaml`'s
Redis gets one of its own there, admitting no egress at all.

**The public address, through a Cloudflare tunnel.** On a cluster the internet
cannot reach, `tunnel.yaml` gives the app a Cloudflare named tunnel of its own: two
`cloudflared` connectors in its namespace dial out to Cloudflare's edge, and requests
for `TUNNEL_HOST` come back down those connections to the app's Service (port 80),
the browser's `Host` passed through. The tunnel is locally managed: its ingress rules
are the template's, in git, and the Cloudflare account holds only the tunnel and its
DNS record. Each app has its own tunnel and connectors, never another app's: a
connector restart drops every WebSocket and SSE stream it carries ("Decisions").

Made once, where `cloudflared` is logged in to the account (`cloudflared tunnel
login`): the tunnel, whose credentials file goes into a Secret and nowhere else, and
the DNS record, a proxied CNAME to `<id>.cfargotunnel.com`:

```sh
cloudflared tunnel create myapp                       # prints the id, writes ~/.cloudflared/<id>.json
oc create secret generic myapp-tunnel -n myapp \
  --from-file=credentials.json=$HOME/.cloudflared/<id>.json
cloudflared tunnel route dns myapp myapp.example.com  # --overwrite-dns replaces a record
```

Then `params.env` names the host and the tunnel, and `apply.sh` renders `tunnel.yaml`
beside `app.yaml`:

```sh
TUNNEL_HOST=myapp.example.com
TUNNEL_ID=<id>                    # cloudflared tunnel list; not a secret
# CREDENTIALS_SECRET=myapp-tunnel # the default, <NAME>-tunnel
```

`TUNNEL_HOST` without `TUNNEL_ID`, or the reverse, is refused, as is a `TUNNEL_HOST`
that is not a bare host name (a wildcard, `*.example.com`, is one), a `TUNNEL_ID` that
is no UUID, or a `TUNNEL_HOST` with no `tunnel.yaml` beside the script. The objects'
names are fixed (`cloudflared`, `cloudflared-config`), whatever `NAME` is: one tunnel
per namespace, as one app per namespace.
`cloudflared` reads its config once, at start, so `apply.sh` puts a checksum of the
rendered config in the connectors' pod template (`TUNNEL_CONFIG_CHECKSUM`): a new host
or tunnel rolls them, one at a time, each new connector registered with the edge
before an old one stops. A rotated credentials Secret is not in the checksum: `oc
rollout restart deployment/cloudflared` after it. The image is pinned by tag and
digest (`CLOUDFLARED_IMAGE`), with no self-update, so the connectors restart only when
an upgrade of owt-stack or the app changes it; each one requests 10m CPU and 48Mi
(about what one uses idle), with a `TUNNEL_MEMORY_LIMIT` of 256Mi for the streams it
carries. There is no PodDisruptionBudget: on a single node a drain takes both pods
whatever it says; on several, the two spread across nodes when they can. Liveness
reads `/ready` but waits five minutes of failures, so an edge or network outage that
`cloudflared` rides out by reconnecting does not restart it into CrashLoopBackOff.

The NetworkPolicies come with it: `myapp-from-tunnel` admits the connectors to the
app's HTTP port, beside `app.yaml`'s policy, which admits the router alone, and
`cloudflared` admits nothing to the connectors and lets them open only the cluster's
DNS (`DNS_NAMESPACE`, `DNS_PORT`, as `egress.yaml`'s), Cloudflare's edge on 7844 (QUIC
over UDP, HTTP/2 over TCP), HTTPS (IPv4 and IPv6 alike), and the app's HTTP port.
Removing the tunnel is by hand, since `apply.sh` renders and never deletes: drop the
two keys, then `oc delete deployment,configmap,networkpolicy -l app=cloudflared` and
`oc delete networkpolicy myapp-from-tunnel`.

Every request through the tunnel carries the client's address in `CF-Connecting-IP`,
which Cloudflare sets, so the app's environment (`env.env`, below) has
`CLIENT_IP=header:CF-Connecting-IP` ("The client's address"). That header is believed
from anyone who can reach the app: the app's Route still answers on the cluster's own
network, and a client there could write the header itself, so this setting is for an
app whose Route only trusted machines reach. The Route stays for them; the tunnel is
the public way in. By hand, without `apply.sh`, the render names the Secret, and a
config change needs the restart:

```sh
oc process -f templates/openshift/tunnel.yaml -p NAME=myapp -p NAMESPACE=myapp \
  -p TUNNEL_HOST=myapp.example.com -p TUNNEL_ID=<id> \
  -p CREDENTIALS_SECRET=myapp-tunnel | oc apply -f -
```

**An app whose database already exists passes the major it runs**, on every apply:
`-p POSTGRES_MAJOR=16` if
`oc get cluster.postgresql.cnpg.io myapp-db -o jsonpath='{.spec.imageName}'` ends in
`:16`. Compose's `postgres` image and CI's `postgres-major` stay on the same major.
The default (18) is for a new app: given to a cluster on another major, it changes
the Cluster's image, which CNPG 1.26 and later carry out as an in-place major upgrade
and earlier versions refuse. Moving up is a step of its own ("Upgrading Postgres",
below). Read what an apply will change before making it:

```sh
oc process -f templates/openshift/app.yaml -p NAME=myapp -p NAMESPACE=myapp \
  -p IMAGE=ghcr.io/onewaytek/myapp -p POSTGRES_MAJOR=16 | oc diff -f -
```

**The `migrate` init container's `DATABASE_URL` is the `uri` key of `myapp-db-app`**
(`myapp-<DB_SUFFIX>-app`). CloudNativePG creates that Secret,
`uri` included, only when the Cluster's bootstrap (`initdb`, `recovery` or
`pg_basebackup`) names no `secret:` of its own, as the template's `initdb` and the
restore under "Restoring" below do. A Cluster made elsewhere with `secret:` gets no
`myapp-db-app` from CNPG: the pods fail to start with `secret "myapp-db-app" not
found`, or, when the app's own Secret has that name, with `couldn't find key uri in
Secret`. So before adopting the template for an existing Cluster, check: an empty first
answer means CNPG's own Secret, and the second then shows its `uri`, password masked.

```sh
oc get cluster.postgresql.cnpg.io myapp-db -o jsonpath='{.spec.bootstrap.*.secret.name}'; echo
oc get secret myapp-db-app -o jsonpath='{.data.uri}' | base64 -d | sed 's/:[^:@]*@/:***@/'; echo
```

With a `secret:`, give the pods a Secret named `myapp-db-app` whose `uri` is in the
form CNPG writes, `postgresql://myapp:<password>@myapp-db-rw.<namespace>:5432/myapp`
(the password percent-encoded, no `sslmode`, which `PGSSLMODE` supplies). When the
password changes, change `uri` in the same edit: CNPG applies a new `password` from
the Secret named in `secret:` to the database's owner at once, but never rewrites
`uri`.

The Route sends traffic through the router (HAProxy), which keeps idle connections to
the pod for reuse for up to 300 s (`timeout http-keep-alive`). `ServeOptions`' default
`header_read_timeout` (310 s) is above that; an app that lowers it below the router's
gets an occasional 502 on a connection the app has just closed. Each rollout also cuts
the app's SSE streams after the 20-second drain; their clients reconnect to the new pods
("Bounds" under "Wiring an app").
The router also cuts a response that sends nothing for `ROUTE_TIMEOUT` (its
`timeout server`, set by the Route's `haproxy.router.openshift.io/timeout`; default
`30s`, the router's own), so a quiet SSE stream sends `sse::HEARTBEAT` more often
than that. An app with a slow export or upload sets a longer one in `params.env`
(`ROUTE_TIMEOUT=2m`, always with a unit, `us`, `ms`, `s`, `m`, `h` or `d`: the router
reads a bare number as milliseconds and ignores, without a word, a value it cannot
parse, so `apply.sh` refuses one without a unit) rather than annotating the Route by
hand, outside the template; an existing Route's value goes in `params.env` before
the first apply, or the apply resets it ("Upgrading from 0.8"). (An upgraded WebSocket answers to
the router's `timeout tunnel` instead, an hour by default.)

**Backups come with it.** The database takes a volume snapshot nightly
(`BACKUP_SCHEDULE`, CNPG's six-field cron, seconds first) and once at first apply.
They are offline by default (`BACKUP_ONLINE=false`): Postgres stops for the seconds an
LVM snapshot takes, because an online snapshot is only consistent with a WAL archive,
which these clusters don't have. With one instance (`DB_INSTANCES=1`, the default)
the app sees that pause: requests needing the database fail for a few seconds each
night, and once at the first apply, when the immediate backup overlaps the rollout
that same apply starts (apply outside busy hours, or expect a few errors then). The
choices: accept the pause (a pod starting during it waits, since `PoolConfig::connect`
retries for a minute); run two instances (`-p DB_INSTANCES=2`: CNPG snapshots the
standby and the primary keeps serving, for twice the space in the volume group, and
no help with a drain: on a single node the standby goes down with the primary); or
take online backups (`BACKUP_ONLINE=true`), only once the cluster has a WAL archive
(below), since an online snapshot without one doesn't restore.

**Draining the node** waits on CNPG's PodDisruptionBudgets whatever `DB_INSTANCES`
is: a single instance can't switch over, and on a single node neither can two. For
planned node maintenance, accept the downtime: before the drain, put the Cluster in
a maintenance window, which keeps its local volume for when the node returns and
lifts the budget, and take it out afterwards (`inProgress: false`):

```sh
oc patch cluster.postgresql.cnpg.io myapp-db --type merge \
  -p '{"spec": {"nodeMaintenanceWindow": {"inProgress": true, "reusePVC": true}}}'
```

A CronJob (`PRUNE_SCHEDULE`, after the backup) prunes
snapshots older than `BACKUP_KEEP_DAYS` (14) but always keeps the newest
`BACKUP_KEEP_AT_LEAST` (3) completed ones, so backups that silently stop are not all
aged out on schedule; a prune that fails fails its Job. **Its image comes from the
internal image registry** (`PRUNE_IMAGE`, the cluster's own `openshift/cli`). On a
cluster with that registry removed the image never pulls, nothing is pruned, and the
snapshots fill the volume group until the database stops. Check before relying on it
that the registry runs and holds the image:

```sh
oc get pods -n openshift-image-registry -l docker-registry=default  # one Running
oc get istag cli:latest -n openshift
```

and, after the first night, that a prune succeeded
(`oc get cronjob myapp-backup-prune -o jsonpath='{.status.lastSuccessfulTime}'` prints
a time). A cluster without the registry passes `-p PRUNE_IMAGE=<image>`: any image the
namespace can pull that has `bash`, `oc` and `python3`. The default names the image
by digest (`…/openshift/cli:latest@sha256:…`, the tag is for reading), as the chart's
`redis.image` does for Redis (`mirror.gcr.io/library/redis:8-alpine@sha256:…`, kept
current by the Renovate preset). Renovate cannot read the internal registry, so after
a cluster upgrade set the new `cli` digest by hand
(`oc get istag cli:latest -n openshift -o jsonpath='{.image.metadata.name}'`).

These snapshots live in the same volume group, on the same node: they undo a bad
migration or a dropped table, not the loss of the disk. Off-node copies need object
storage and a WAL archive (CNPG's barman plugin), app by app.

**Restoring:** delete the broken Cluster (`oc delete cluster <name>-db`; its Backups
and their snapshots survive, since nothing owns them), then re-create it from a
Backup with the same name, so the Deployment's secrets and the NetworkPolicy still
fit:

```yaml
bootstrap:
  recovery:
    backup: {name: <name>-db-nightly-20261007020000}
    database: <name>
    owner: <name>
```

`templates/openshift/restore-drill.sh <namespace>` proves the arrangement end to end
on throwaway clusters: it backs one up, restores it into another and checks the data.
Run it (it needs a namespace admin) whenever how backups are taken changes. A Backup
restores only at the major it was taken at: re-create the Cluster with that
`POSTGRES_MAJOR`.

**Upgrading Postgres** to a new major is planned downtime, never a side effect of
re-applying the template. Rehearse it first, at the app's majors:

```sh
POSTGRES_MAJOR=16 UPGRADE_TO=18 templates/openshift/restore-drill.sh myapp
```

On throwaway clusters, this proves a backup taken at 16 restores, then upgrades the
restored cluster in place and checks its data survived. It fails at the upgrade if the
operator cannot do one. Then take one of two paths.

*In place,* with CloudNativePG 1.26 or later (`oc get csv -A | grep cloudnative-pg`
shows the version), keeping every name. CNPG stops Postgres, runs `pg_upgrade --link`
in a Job and starts the new major. The app is unavailable until that finishes, which
the drill timed. Both images must be built on the same Debian release. The template's
`ghcr.io/cloudnative-pg/postgresql:<major>` tags are, so moving from one to another
qualifies. A cluster moved to other tags (`18-minimal-trixie`) upgrades only within
their flavour.

1. Take a backup and wait for it. Like the nightly ones, it is pruned after
   `BACKUP_KEEP_DAYS`. A Backup needs the Cluster's `backup.volumeSnapshot` stanza,
   which an apply of this template puts there. A cluster that predates it
   (`oc get cluster.postgresql.cnpg.io myapp-db -o jsonpath='{.spec.backup}'` prints
   nothing) gets it only from an apply at its *current* major, since an apply at the
   new one starts the upgrade at once. So in that order: apply the template rendered
   with `-p POSTGRES_MAJOR=<current>`; take the Backup below and see it `completed`
   (without the stanza it fails, and `oc wait` waits out its timeout); only then go
   on to step 2. That first apply also starts the nightly schedule and its immediate
   backup, which pauses a single instance for a few seconds ("Backups come with it").

   ```sh
   oc create -f - <<EOF
   apiVersion: postgresql.cnpg.io/v1
   kind: Backup
   metadata: {name: myapp-db-before-18}
   spec: {cluster: {name: myapp-db}, method: volumeSnapshot}
   EOF
   oc wait backup.postgresql.cnpg.io/myapp-db-before-18 \
     --for=jsonpath='{.status.phase}'=completed --timeout=10m
   ```

2. Apply the template with `-p POSTGRES_MAJOR=18`, and pass it on every apply from
   then on.
3. If the upgrade Job fails, apply again with the old major: the operator deletes the
   Job and starts the old one again. Once the upgrade succeeds, the only way back is
   that backup, restored at the old major ("Restoring", above).
4. `pg_upgrade` carries no planner statistics, so gather them:
   `oc exec myapp-db-1 -c postgres -- vacuumdb -U postgres --all --analyze-in-stages`.
5. Move compose's image and CI's `postgres-major` to the new major. The local volume
   is new (`pgdata18`); `just db` makes and migrates it.

*Into a new cluster* works with any CNPG version and leaves the old cluster as it was,
to switch back to. The new cluster imports the app's database with `pg_dump` (`bootstrap.initdb.import`),
and the template's `DB_SUFFIX` then moves the app onto it (`DATABASE_URL`'s Secret, the
CA, the backups and the NetworkPolicy follow the name):

1. Stop the app, since writes after the dump would be lost:
   `oc scale deployment/myapp --replicas=0`, and suspend its CronJobs
   (`oc patch cronjob/myapp-digest -p '{"spec": {"suspend": true}}'`).
2. Let the new cluster's pods reach the old database, which admits only the app:

   ```yaml
   apiVersion: networking.k8s.io/v1
   kind: NetworkPolicy
   metadata: {name: myapp-db-import, namespace: myapp}
   spec:
     podSelector: {matchLabels: {cnpg.io/cluster: myapp-db}}
     policyTypes: [Ingress]
     ingress:
       - from: [{podSelector: {matchLabels: {cnpg.io/cluster: myapp-db18}}}]
         ports: [{port: 5432}]
   ```

3. Render the template with `-p POSTGRES_MAJOR=18 -p DB_SUFFIX=db18 -o yaml`, take its
   `Cluster` (`myapp-db18`), add the import to its spec, and create it with
   `oc create -f` (not `apply`, so the template's later applies leave the import
   alone). The import connects as the app's own user, which owns its database:

   ```yaml
   bootstrap:
     initdb:
       database: myapp
       owner: myapp
       import:
         type: microservice
         databases: [myapp]
         source: {externalCluster: previous}
   externalClusters:
     - name: previous
       connectionParameters:
         host: myapp-db-rw
         user: myapp
         dbname: myapp
         sslmode: verify-full
       password: {name: myapp-db-app, key: password}
       sslRootCert: {name: myapp-db-ca, key: ca.crt}
   ```

4. When `oc wait cluster.postgresql.cnpg.io/myapp-db18 --for=condition=Ready` returns,
   apply the template with `-p POSTGRES_MAJOR=18 -p DB_SUFFIX=db18`, as every apply
   will from now on (and `monitoring.yaml` and each `cronjob.yaml` with the same
   `DB_SUFFIX`). The Deployment is back at `REPLICAS`, reading the new cluster's
   Secret; resume any CronJob suspended in step 1 (`suspend: false`).
5. To switch back, apply with the old major and no `DB_SUFFIX`. Once the app is
   settled, delete the old `myapp-db` Cluster, its `myapp-db-nightly` ScheduledBackup
   and the `myapp-db` and `myapp-db-import` NetworkPolicies. The pruning follows the
   new cluster, so the old cluster's Backups stay until deleted by hand.
6. Move compose and CI as in step 5 above.

An app that already has hand-written backup objects under the same names
(`<name>-db-nightly`, `<name>-backup-prune`) replaces them by applying this template.

**Monitoring** needs more than the namespace (`monitoring-edit`, and user-workload
monitoring enabled on the cluster), so it is a template of its own, for a cluster
admin to apply:

```sh
oc process -f templates/openshift/monitoring.yaml -p NAME=myapp -p NAMESPACE=myapp | oc apply -f -
```

It scrapes the app's `/metrics` and the CNPG instances' Postgres exporter, and opens
the exporter's port to Prometheus alone.

**Tailwind:** depend on the npm half and import it after Tailwind:

<!-- x-release-please-start-version -->
```json
"devDependencies": { "@onewaytek/owt-stack": "github:onewaytek/owt-stack#v0.20.6" }
```
<!-- x-release-please-end -->

```css
@import "tailwindcss" source(none);
@import "@onewaytek/owt-stack/tailwind/owt.css";
@source "../templates";
```

Move to a release with the package named in the command:

```sh
npm install -D @onewaytek/owt-stack@github:onewaytek/owt-stack#vX.Y.Z
grep -A3 '"node_modules/@onewaytek/owt-stack"' package-lock.json   # resolved: …#<the tag's commit>
```

Editing the tag in `package.json` and running `npm install` keeps the old commit in
`package-lock.json`: the stylesheet stays at the old release while the manifest names
the new one. An app has also seen the unnamed form (`npm install -D
github:onewaytek/owt-stack#vX.Y.Z`) leave a locked dependency where it was, so name
the package, and check either way: the lock's `resolved` URL ends in the commit that
was installed, to compare with the tag's (`git ls-remote
https://github.com/onewaytek/owt-stack vX.Y.Z 'vX.Y.Z^{}'`: the `^{}` line if there is
one, otherwise the only line).
Renovate's `owt-stack` pull request moves this dependency with the crates; check
its `resolved` commit there the same way, and run this command on that branch if the
lock kept the old one.

### Filing cards on a board

`board-file-cards.yml` is a reusable workflow that files cards on a kanban board over
the board's MCP endpoint, for the events that should become work: a release every app
must adopt, a red run on main, a Renovate major. It runs on the ARC scale set (the
`RUNS_ON` variable overrides it, as for `rust-ci.yml`) because the board's endpoint is on a
private network.

```yaml
jobs:
  file:
    permissions: {id-token: write}
    uses: onewaytek/owt-stack/.github/workflows/board-file-cards.yml@<commit>  # vX.Y.Z
    with:
      audience: myboard
      stage_id: 12
      cards: '[{"title": "adopt myapp v1.2.3", "description": "…", "fields": {"version": "v1.2.3"}}]'
      dedupe_key: adopt myapp v1.2.3
```

| Input | |
|---|---|
| `audience` | Required, no default: the OIDC audience the board expects. The caller names it. |
| `stage_id` | Required: the stage every card is created in. |
| `cards` | Required: a JSON array of `{"title", "description", "fields"}` (the title is required; `fields` maps names to strings). |
| `depends_on` | A card id each new card then waits on (`add_dependency`). Empty for none. |
| `dedupe_key` | Skips the call when a card that is not archived has this text in its title, ignoring case (`find_cards`; a finished card counts). Empty to always create. Make it specific to the board: the search covers every board. |

The board is read from the caller's repository variables: `BOARD_URL` (its origin, such
as `https://board.example`; the workflow calls `<origin>/mcp`) and `BOARD_CA` (the PEM of
the CA that signed it, when it is not a public one). The job requests an OIDC token for
`audience` and presents it as the Bearer credential. The board knows the caller by the
token's subject, `repo:<owner>/<repo>:ref:refs/heads/main`, so the step **refuses to run
from any other ref**: call it from a job on the push to main (a push, a schedule or a
`workflow_run`), never from a pull request, a tag or a `release: published` event. The
calling job needs `id-token: write`. The workflow sets no environment. It prints card ids
and counts only: never the token, a title, a body or the board's reply, since this
repository's logs are public.

**What a person does once:**

1. Have the board trust GitHub's OIDC issuer (`https://token.actions.githubusercontent.com`)
   for `audience` and the subject prefix `repo:<owner>/`.
2. Set `BOARD_URL` and `BOARD_CA` as variables in each calling repository.
3. After the first run enrols it, approve the repository's agent (named for the repository
   and `refs/heads/main`) on the board's Agents page with `create_cards`, `find_cards`,
   `add_note`, and `add_dependency` when `depends_on` is used.

**This repository's own release** files one "adopt owt-stack <tag> for <app>" card per app
after a release is published (`release-please.yml`'s `adopt` job), when the variables
`BOARD_APPS` and `BOARD_AUDIENCE` are set (with `BOARD_URL`): no app is named in the
repository. `BOARD_APPS` is a JSON array with one object per app, its board's stage for
new cards:

```json
[{"name": "myapp", "stage_id": 12}, {"name": "otherapp", "stage_id": 31}]
```

`scripts/board-file-cards-test.sh` (in `just templates`) proves the step against a
stand-in MCP endpoint: the requests, the dedupe skip, the refusal outside `main`, and that
nothing secret is printed.

## Deploying with GitOps

`charts/owt-app` is the app's deploy as a Helm chart, for Argo CD to render and sync
from a deployments repository. It renders what `templates/openshift` renders, with
three differences on purpose:

- **The image is pinned by digest.** The app container, the `migrate` init container
  and every job run `image.repository@image.digest`. There is no ImageStream and no
  `image.openshift.io/triggers` annotation: a release reaches the cluster when CI
  writes its digest into the deployments repository, and Argo syncs the commit.
- **Stateful objects are never pruned or deleted by Argo.** The CNPG `Cluster`, the
  app's PersistentVolumeClaims, the ExternalSecrets and the Secrets they write carry
  `argocd.argoproj.io/sync-options: Prune=false,Delete=false`.
- **Secrets can come from OpenBao** through External Secrets' `vault` provider, in
  place of `env.sh`, `set-secret.sh` and Secrets made by hand.

Argo renders the chart with `helm template`, so there is no Helm release state in the
cluster, and nothing installs it with `helm install`. An Application names the chart
at an owt-stack tag and takes its values from the deployments repository:

```yaml
sources:
  - repoURL: https://github.com/onewaytek/owt-stack.git
    targetRevision: vX.Y.Z
    path: charts/owt-app
    helm:
      releaseName: myapp
      valueFiles:
        - $values/apps/myapp/common.yaml
        - $values/apps/myapp/rc/values.yaml
        - $values/apps/myapp/rc/image.yaml   # written by CI: repository, digest, version
  - repoURL: git@github.com:onewaytek/deployments.git
    targetRevision: main
    ref: values
```

`values.schema.json` checks every key, and a render without `name`,
`image.repository`, `image.digest` (`sha256:` and 64 hex digits, never a tag) or
`postgresMajor` fails, as does a tunnel host without its id, a route timeout without
a unit or a role prefix Postgres would need quoted. The chart has no default for
`postgresMajor`: a wrong one changes the Cluster's `imageName`, which CNPG carries out
as an in-place major upgrade, so each environment states the major it runs.

**Values.** Each key replaces the `params.env` parameter in the comment beside it in
`charts/owt-app/values.yaml`:

| Value | Default | params.env |
|---|---|---|
| `name` | required | `NAME` |
| `namespace` | the Application's destination | `NAMESPACE` |
| `image.repository`, `image.digest` | required | `IMAGE` (with `CHANNEL`, which the chart no longer needs) |
| `image.version` | (not rendered) | the release the digest names |
| `port`, `replicas` | `8000`, `1` | `PORT`, `REPLICAS` |
| `routeTimeout` | `30s` | `ROUTE_TIMEOUT` |
| `terminationGracePeriodSeconds` | `30` | `TERMINATION_GRACE_PERIOD` |
| `memoryLimit`, `cpuLimit` | `512Mi`, none | `MEMORY_LIMIT` |
| `rustLog`, `sessionIdleTimeout` | `info`, `30m` | `RUST_LOG`, `SESSION_IDLE_TIMEOUT` |
| `metricsNamespace`, `cnpgNamespace` | `openshift-user-workload-monitoring`, `openshift-operators` | `METRICS_NAMESPACE`, `CNPG_NAMESPACE` |
| `postgresMajor` | required | `POSTGRES_MAJOR` |
| `database.suffix`, `.instances`, `.size`, `.storageClass` | `db`, `1`, `2Gi`, `lvms-vg1` | `DB_SUFFIX`, `DB_INSTANCES`, `DB_SIZE`, `STORAGE_CLASS` |
| `database.rolePrefix` | `name` with `-` as `_` | `DB_ROLE_PREFIX` |
| `backup.snapshotClass`, `.schedule`, `.keepDays`, `.keepAtLeast`, `.pruneSchedule`, `.online`, `.pruneImage` | as app.yaml's | `SNAPSHOT_CLASS`, `BACKUP_SCHEDULE`, `BACKUP_KEEP_DAYS`, `BACKUP_KEEP_AT_LEAST`, `PRUNE_SCHEDULE`, `BACKUP_ONLINE`, `PRUNE_IMAGE` |
| `redis.enabled`, `.image`, `.maxmemory`, `.maxmemoryPolicy`, `.memoryLimit` | off | `redis.yaml` present; `REDIS_IMAGE`, `MAXMEMORY`, `MAXMEMORY_POLICY`, `REDIS_MEMORY_LIMIT` |
| `tunnel.host`, `.id`, `.credentialsSecret`, `.image`, `.memoryLimit` | no tunnel | `TUNNEL_HOST`, `TUNNEL_ID`, `CREDENTIALS_SECRET`, `CLOUDFLARED_IMAGE`, `TUNNEL_MEMORY_LIMIT` |
| `egress.enabled`, `.internetCIDR` | off, `0.0.0.0/0` | `egress.yaml` present; `INTERNET_CIDR` |
| `dns.namespace`, `dns.port` | `openshift-dns`, `5353` | `DNS_NAMESPACE`, `DNS_PORT` |
| `jobs[]`: `name`, `schedule`, `args`, `dbRole`, `memoryLimit`, `rustLog`, `internetCIDR` | none | one `jobs/<JOB>.env` each: `JOB`, `SCHEDULE`, `ARGS` (a list here, not JSON text), `DB_ROLE`, `MEMORY_LIMIT`, `RUST_LOG`, `INTERNET_CIDR` |
| `monitoring.enabled`, `.interval` | off, `30s` | `--monitoring`; `INTERVAL` |

A job's `memoryLimit` defaults to `256Mi` and its `rustLog` to the app's. Under
`apply.sh`, params.env's `MEMORY_LIMIT` reached the jobs too, so an app that set it
there and kept no `MEMORY_LIMIT` in a job's file sets the job's `memoryLimit` to the
same value. A `pre-render` hook's computed parameters become plain values (a checksum
the chart computes itself, as the tunnel's, needs nothing).

What only the chart has:

- `extraEnv`, `extraEnvFrom`, `extraVolumes`, `extraVolumeMounts` and
  `probes.{startupPath,readinessPath,livenessPath}`: the app container's additions,
  for an app whose copy of app.yaml added variables, a mounted CA or other health
  paths (`readinessPath` is `/readyz`, `owt_web::readyz`, by default; the others
  `/healthz`). Variables come after the template's own; Secrets and ConfigMaps read whole
  come after `<name>-env`.
- `persistence[]` (`name`, `size`, `storageClass`, `accessModes`, `mountPath`): a
  PersistentVolumeClaim `<name>-<entry>`, mounted in the app container at
  `mountPath` when one is given.
- `podAnnotations`: annotations on the app's pod template. Bump
  `podAnnotations.rotation` in git to roll the pods after rotating a secret, since a
  Secret's change reaches pods only when they start.
- `settings.configMap` and `settings.values`: plain settings in a ConfigMap
  `<name>-settings`, read last (after `<name>-env`) by the app, the `migrate` init
  container and every job, so git wins over the Secret. Off by default; turning it on
  changes the pod template and rolls the pods once.
- `externalSecrets`: below.
- For an app whose own template grew past the chart's, each optional and unset by
  default, so nothing renders differently until an app sets one:
  - `minReadySeconds`: on the Deployment (empty sets none).
  - `extraInitContainers[]` (`name`, `args`, optionally `command`): init containers
    run after `migrate`, in the app image, with `migrate`'s environment, volume mounts,
    resources and security context (an idempotent seeding step, for example).
  - `lifecycle.preStop`: the app container's hook as Kubernetes has it (an exec that
    signals a socket drain and then sleeps, for example). It runs before SIGTERM and
    counts against `terminationGracePeriodSeconds`, which must exceed the hook's time
    plus the app's own shutdown.
  - `probes.{startup,readiness,liveness}.{periodSeconds,timeoutSeconds,failureThreshold}`
    (the defaults are the template's: 5s and 60 failures, 10s, 30s; no timeout), and
    `probes.livenessType: tcp` for a liveness probe that is a `tcpSocket` on the http
    port rather than an `httpGet` on `livenessPath`.
  - `database.parameters` (a map merged into the Cluster's `spec.postgresql.parameters`,
    values quoted as strings) and `database.sharedPreloadLibraries`.
  - `extraRoutes[]` (`name`, `host`, optionally `timeout`, by default `routeTimeout`):
    more Routes, `<name>-<entry>`, to the app's Service with the main Route's TLS.
  - `route.enabled` (by default true): false renders neither the main Route nor the app
    NetworkPolicy's ingress rule that admits the OpenShift router
    (`policy-group.network.openshift.io/ingress`), so an app reached only through its
    tunnel is not reachable through the router. `extraRoutes` are unaffected.
  - `egress.internetExcept[]` (by default none): CIDRs under the internet `ipBlock`'s
    `except` in `<name>-egress` and in each job's egress that inherits `internetCIDR`
    (a job with its own `internetCIDR` gets none), for example the private ranges
    `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`. Each must lie within the CIDR.
  - `database.pgHba[]` (by default none): the Cluster's `spec.postgresql.pg_hba`, for
    example `hostnossl all all all reject`.
  - `database.runtimeRole` (`inherit`, by default true; `inRoles`, by default none;
    `connectionLimit`, by default unset): the `<prefix>_runtime` entry of the Cluster's
    `spec.managed.roles`. CNPG revokes the memberships of a managed role that it does not
    list, so an app deployed before the chart, whose runtime role holds others (row-level
    security can depend on them), lists them in `inRoles`.
  - `database.extraRoles[]`: more `spec.managed.roles` as CNPG has them (`name`, `ensure`,
    `login`, `inherit`, `inRoles`, `connectionLimit`, `passwordSecret`, …), after the
    runtime role.
  - `database.postInitApplicationSQL[]`: the Cluster's `bootstrap.initdb.postInitApplicationSQL`,
    statements CNPG runs once when it first creates the database (none by default).
  - `migrate.extraArgs[]`: appended to the `migrate` init container's args
    (`[migrate, …extraArgs]`).
  - `podDisruptionBudget` (`enabled`, by default false; `minAvailable` or
    `maxUnavailable`, a number or a percentage): a PodDisruptionBudget selecting the
    app's pods.
  - Adopting an app whose database and Routes predate the chart (every default renders
    what the chart always has, so an existing values file renders unchanged):
    `database.resources` (the Cluster's `requests` and `limits` as Kubernetes has them,
    by default requests cpu 100m and memory 256Mi, limit memory 512Mi; CNPG refuses
    requests below `shared_buffers`); `database.name`, `database.owner` and
    `database.appSecret` (the Cluster's `bootstrap.initdb` database, owner and
    `secret.name`, and the database every `DATABASE_URL` names, by default the app's
    name, the app's name and CNPG's own Secret); `routeAnnotations` (a map merged into
    the annotations of every Route, the main one and each of `extraRoutes`; it cannot
    change the chart's HSTS header or the timeout, which `routeTimeout` and an entry's
    `timeout` set) and `routeHttpHeaders` (rendered as `spec.httpHeaders` of every
    Route). Both route options apply to every Route; there is no per-route form.

    ```yaml
    database:
      parameters: {shared_buffers: 512MB}
      resources:
        requests: {cpu: 50m, memory: 1Gi}
        limits: {memory: 2Gi}
      name: myapp_db
      owner: myapp_db_user
      appSecret: myapp-db-app
    routeAnnotations:
      haproxy.router.openshift.io/disable_cookies: "true"
      haproxy.router.openshift.io/set-forwarded-headers: replace
    routeHttpHeaders:
      actions:
        request:
          - name: CF-Connecting-IP
            action: {type: Set, set: {value: "%[req.hdr(x-forwarded-for)]"}}
    ```
  - `extraEnvFrom` takes `configMapRef` entries as well as `secretRef`.

Anything else the app deploys (a second Deployment, an EgressFirewall) stays plain manifests in a second source of the Application.

**Secrets from OpenBao.** With `externalSecrets.enabled`, the chart adds a
ServiceAccount `eso-openbao`, a namespaced SecretStore `openbao` (the `vault`
provider, KV v2 at `externalSecrets.store.mount`, Kubernetes auth as `eso-openbao`
with the role `externalSecrets.store.role`, by default the namespace's name, and
OpenBao's certificate trusted through the namespace's `openshift-service-ca.crt`),
and one ExternalSecret per Secret, each read whole from `<path>/<key>`:

| Secret | From (`externalSecrets.path` = `apps/<app>/<env>`) | When |
|---|---|---|
| `<name>-env` | `<path>/env` | `externalSecrets.env` (on) |
| `<name>-<suffix>-runtime` | `<path>/db-runtime`, typed `kubernetes.io/basic-auth`, labelled `cnpg.io/reload: "true"` | `externalSecrets.dbRuntime` (on) |
| `<name>-redis` | `<path>/redis` (`password`, `url`) | `redis.enabled` |
| the tunnel's credentials Secret | `<path>/tunnel` (`credentials.json`) | a tunnel |
| `externalSecrets.extra[].secret` | `<path>/<extra[].key>`, with an optional `type` and `labels` | listed |

`externalSecrets.adopt` (on by default) is for Secrets that already exist: ESO merges
into them (`creationPolicy: Merge`) and leaves them in place if the ExternalSecret
goes (`deletionPolicy: Retain`). Off, ESO owns the Secret it creates
(`creationPolicy: Owner`). CNPG's own Secrets (`<name>-<suffix>-app`,
`<name>-<suffix>-ca`) stay CNPG's.

**Moving an app from apply.sh to the chart:**

1. Translate `params.env` (and each `jobs/<JOB>.env`) into values with the table
   above, `postgresMajor` set to the major the cluster runs (`oc get
   cluster.postgresql.cnpg.io <name>-db -o jsonpath='{.spec.imageName}'`), and
   `image.digest` to the digest the Deployment runs now (`oc get deployment <name>
   -o jsonpath='{.spec.template.spec.containers[0].image}'`), so the first sync rolls
   nothing.
2. Compare the two renders: `oc process --local` of the app's templates against
   `helm template <name> charts/owt-app -f values.yaml`. `just chart` does exactly
   this for owt-stack's fixtures (`charts/owt-app/tests/`); the only differences are
   the three above. Differences in an app's own copy of app.yaml go into the
   `extra*` values or a second source.
3. Put the values and the Application in the deployments repository with manual
   sync first, read Argo's diff (the trigger annotation's removal, the image moving to
   Argo's field manager with the same digest, the new SecretStore and
   ExternalSecrets, nothing on the Cluster's `bootstrap`, `imageName` or `storage`,
   a selector or pod labels), then turn on automated sync with `prune: false`.
4. After it has run on GitOps for a while, delete the ImageStream, turn on
   `settings.configMap`, and replace the app's `deploy/openshift/` with a pointer to
   the deployments repository.

To go back, delete the Application without its finalizer (the objects stay), delete
the ExternalSecrets (adopted Secrets stay), and run `deploy/openshift/apply.sh --apply`
again, which restores the ImageStream and the trigger.

**Rollout: `pin-releases.yml`.** The deployments repository pulls: a scheduled workflow
there calls the reusable one, which finds the releases the apps pushed to ghcr and opens
the pull requests that pin them; Argo CD syncs the merged commit. No app repository holds
a credential for the deployments repository, and no GitHub App is involved: the job runs
with the deployments repository's own `GITHUB_TOKEN`.

```yaml
# .github/workflows/pin-releases.yml in the deployments repository
name: Pin releases
on:
  schedule: [{cron: "*/15 * * * *"}]
  workflow_dispatch:
permissions: {}
jobs:
  pin:
    permissions:
      contents: write
      pull-requests: write
      packages: read
      actions: write
    uses: onewaytek/owt-stack/.github/workflows/pin-releases.yml@<commit>  # vX.Y.Z
    with:
      validate-workflow: validate.yml
```

`org` (default: the deployments repository's owner) names the owner of the images,
`ghcr.io/<org>/<app>`. `validate-workflow` is the deployments repository's own workflow
file that runs the required checks; the pin job dispatches it on each pin branch (below),
so it must accept `workflow_dispatch`.

For every `apps/*/*/target.yaml` it reads `app`, `channel`, `promote`, `variant` (for a
second build of the same app), `repository` (optional, below) and the environment's `image.yaml`, and lists the tags of
`ghcr.io/<org>/<app>` through the registry API. The candidate is the highest semantic
version of the environment's channel: `X.Y.Z` for `stable`, `X.Y.Z-rc.N` for `rc`, and
the same with a `-hsm` suffix for a `variant: hsm` environment. Floating tags (`latest`,
`rc`, `X.Y`, `X`) and test tags never count, and a prerelease never reaches a stable
environment. Only a candidate higher than the `image.version` the environment holds is
pinned, so a pin never goes backwards (`rc.10` outranks `rc.9`, a release outranks its
rcs, and a variant's `-hsm` suffix is ignored); a rollback is a pull request written by
hand. An `image.version` is read with one leading `v` removed; any other value that is
not `N.N.N` with an optional `-suffix` fails the run with an error naming the file and
pins nothing, so a hand edit cannot switch the guard off.

Before it pins, it resolves the candidate's digest from the registry's manifest and
verifies the image: `cosign verify`, keyless, on GitHub's OIDC issuer. `image.yml` is a
reusable workflow, so the certificate's identity is `<org>/owt-stack`'s `image.yml` (at
whatever ref the app calls it at) and `<org>/<app>` is the certificate's GitHub workflow
repository; the check requires both, so only the app's own run of the shared workflow
passes, never another repository's. An image built and signed in a repository of another
name than its package (one its parent repository builds) sets `repository: <name>` in
`target.yaml`: the certificate's workflow repository is then `<org>/<name>`, while the
image is still read from `ghcr.io/<org>/<app>`; the default is `<app>`. An image that does not verify is a warning and
nothing is pinned; the environment keeps what it runs. cosign is a release binary
checked against its SHA-256.

The pull requests are one per app, channel, variant and mode, each rewriting only the
matching environments' `image.yaml` (`repository`, `digest`, `version`): `promote: auto`
turns auto-merge (squash) on, so the pull request merges once the deployments
repository's checks pass (in a repository without auto-merge, a warning names the pull
request and it waits for a merge by hand, as `promote: pr` does; the run goes on to the
next stream); `promote: pr` labels it `production` and waits for the owner,
whose merge is the release (CODEOWNERS). It never pushes to the default branch, and it
closes an older open pin of the same stream as superseded. A rerun is idempotent: the
same digest changes nothing and leaves the open pull request, and any choice made on it,
alone; another digest for the same version adds a commit to the pin branch (never a
force push); a pin the base already holds opens nothing; and a pin whose pull request a
person closed is not opened again. A package it cannot read, or an app no tag of which
matches, is a warning, not a failure.

Every stream gets one `::notice::` line in the run's log, whatever came of it:
`myapp rc: newest verified 1.4.2-rc.1; environments: dev=1.4.1-rc.3 staging=1.4.1-rc.3;
pinned` (on one line; a variant follows the channel as `stable (hsm)`). It names the
newest verified version (`none` when there is none), the version each environment runs,
and the outcome: `pinned`, `up to date`, `no release in the registry`, or `not pinned`
with the reason (a higher open pin, a pin closed by hand). When the app's tag list holds
no tag of the channel at all, the line is preceded by a `::warning::`: the package has no
images of that channel, which a month without new images would otherwise hide. The job
summary carries the same rows as a table.

Pull requests opened with `GITHUB_TOKEN` start no workflows, so after each push it runs
`gh workflow run <validate-workflow> --ref <pin branch>` and the required check reports
on the pull request's head commit. The deployments repository's `validate-workflow` must
therefore list `workflow_dispatch` in its `on:`.

One-time setup: each app's ghcr package grants the deployments repository read access
(the package's settings, "Manage Actions access", role Read). Without it the run warns
for that app and pins nothing. An app is pinned once the deployments repository lists it
(`apps/<app>/<env>/target.yaml`); there is nothing to add to the app's release workflow.
`variant` pins only environments whose target.yaml names the same variant, and the
image's tag must end in `-<variant>`: a second build published as tags of the same
repository (`1.4.2-hsm`) reaches only the environments that run it.

**Base images.** The app pins its runtime base by digest in both places it is named,
the Dockerfile's `FROM` and release.yml's `base-image:` input, with the tag kept for
reading (`registry.access.redhat.com/hi/core-runtime:2@sha256:…`), and the builders
the same way. The self-hosted Renovate keeps them current with
`renovate/base-images.json`, which `renovate/default.json` extends ("Dependency
updates", under "Commands, CI, releases and deployment").

It groups every `registry.access.redhat.com/hi/*` image into one `fix(deps)` pull
request, so builder and runtime glibc move together, on Monday and Thursday mornings
(UTC). The pull request ships on rc through promote-rc like any other. A digest-only
bump (same tag) automerges to `main` on Renovate's next scheduled run once its checks
pass and the digest is 24 hours old. That age counts from the registry's
publication of the digest, not from the pull request: a digest older than a day
can merge on the run that opens its pull request, so time on rc is not guaranteed.
A tag change never automerges.
The preset also reads the `image:` lines of `charts/owt-app/values.yaml` and the `value:`
lines of `templates/openshift/redis.yaml` and `tunnel.yaml` (the Redis and cloudflared
defaults, `name:tag@sha256:…`), so those digests are bumped like the base images and
the chart and the templates move together; it matches those paths in the repository it
runs on. `just ci-config` runs `scripts/renovate-test.sh`, which checks that each
pattern matches its files and that every digest pin in them is read (the pruner image,
which names the cluster's internal registry, is updated by hand). An app that must
not automerge at all (regulated data) turns it off in its `renovate.json`
("Dependency updates").

**Secrets: `scripts/bao-set.sh`.** `env.sh`'s counterpart for OpenBao. It reads the
same `env.env` (literals, `@generate`, `@env`, and `@prompt` for a value typed at a
hidden prompt) and writes `kv/apps/<app>/<env>/env`, or another key with
`KEY=db-runtime|redis|tunnel|…`:

```bash
scripts/bao-set.sh myapp rc deploy/openshift/env.env            # what would change
scripts/bao-set.sh myapp rc deploy/openshift/env.env --apply    # write it
```

Values are never printed, and every value and the OpenBao token reach the OpenBao
pod on stdin (`oc exec -i`). A key OpenBao holds and the file does not list is left
alone. ESO refreshes the Secret within its `refreshInterval`; bump
`podAnnotations.rotation` in the deployments repository to restart the pods on it.

**`templates/openshift` is deprecated.** It stays supported, and `apply.sh` keeps
working, until a later release removes it; new deploys use the chart.

## Decisions

- **No CSRF tokens.** Unsafe requests are refused when the browser's fetch metadata
  (`Sec-Fetch-Site`) or, failing that, `Origin` says they came from another origin:
  Go 1.25's `CrossOriginProtection`. Forms carry no hidden field, and htmx sends no
  header. Session cookies stay `SameSite=Lax` as a second line.
- **Sessions are cookies.** Sealed with AES-GCM; no store. Revoke by epoch (a counter
  in the account, copied into the session at sign-in, bumped at sign-out) checked in
  `Sessions::validate_with`. A session ends after 30 minutes idle and at its absolute
  lifetime (24 hours) however often it is re-sealed, both unless the app sets others, and a response that sets the cookie is never cacheable.
- **Fragments have their own URLs.** Nothing varies by request header, so every
  response stays cacheable behind a CDN that ignores `Vary`.
- **Password policy: NIST SP 800-63B-4, not folklore.** 15 characters at least for a password
  that signs in alone (`Policy::single_factor`), 8 only where a second factor is required
  (`Policy::new`), configurable upward with `Policy::min_len`; 128 at most, never under 64; counted in code points after NFKC. Every
  character is allowed, spaces included. **No composition rules** (a mix of cases,
  digits and symbols yields `Password1!`, and 800-63B-4 §3.1.1.2 says verifiers SHOULD NOT
  impose them) and **no periodic expiry** (SHOULD NOT require arbitrary change: forced
  rotation yields `Summer2026`, then `Autumn2026`; change on evidence of compromise).
  Passwords are refused for being in a breach corpus, or containing the username, the
  email's name part or a context word (of four characters or more, so `ed` does not
  ban a great many good passwords). The breach check is offline, against a file the
  app ships: the Pwned Passwords range API would send a hash prefix of every new
  password to a third party. A `Bloom` filter's errors fail safe (a good password
  refused, never a breached one accepted).
- **Recovery codes are Argon2id hashes**, not a peppered HMAC: 50 bits is too little for
  a fast hash, and a pepper is a secret to keep and rotate; the table alone then
  protects them.
- **A second factor is TOTP and recovery codes, with step-up, enforced at the layer.**
  Pending sign-ins carry no signature, so no extractor can mistake one for a session, and
  `Accounts::load`, on an `Accounts` that `require_mfa`, holds every signature (provider, link, gate, old route) to the
  second factor. A session records when the account last proved who it is, bound to its
  account and epoch, and sensitive actions ask for a recent proof (`Recent`, `RecentMfa`);
  a sign-in that records nothing counts as stale. Factor changes need a `ChangeProof` from
  `Mfa::authorize_change`, move the account's session epoch on and reseal the current
  session. Ten wrong codes lock the authenticator (persisted; `Mfa::lockout` tunes it
  within 3 to 100, never off). The TOTP secret is stored
  with a format and key id by an app-supplied `SecretSealer`. Enrolling from a pending
  sign-in is allowed under `Required` and flagged (`while_pending`) so the owner is told;
  the library does not require an emailed link.
- **The shared throttle fails closed.** If Redis is unreachable, sign-in is refused
  (`Refusal::Unavailable`) rather than allowed unthrottled: the throttle is the only
  bound on online guessing. `FailMode::Local` (count per replica during the outage) and
  `FailMode::Open` are the app's choice to make.
- **Library code holds no `query!` macros**, so it needs no `.sqlx/` metadata and builds
  offline anywhere.
- **Metric names belong to the app.** The library takes them as arguments, so an app's
  dashboards and load-test reports keep their names.
- **Bus channel names** (`<prefix>:<topic>`, `~changed`, `~beat`) are a wire format
  between replicas. Changing one is a rollout hazard: old and new replicas must agree.
- **The job queue polls; it is not notified.** `LISTEN/NOTIFY` would pin a
  connection per listening worker, and `NOTIFY` serialises committing transactions on
  one server-wide lock, a ceiling for enqueue-heavy apps; a transaction-mode pooler
  drops `LISTEN` without a word, so a safety poll is needed anyway. A claim is one
  partial-index query per worker per interval (`Worker::poll`, default 5 s), and a
  queue that needs a quicker start shortens its interval.
- **One audit chain per tenant**, not one global chain. Appends to a chain are
  serialized, so a global chain would make every tenant's writes wait on one lock;
  per tenant, they never wait on each other. A tenant's chain verifies and exports
  on its own, without revealing other tenants' events, and a tenant's log can be
  handed over or retired at the end of its contract without breaking anyone else's.
  What a global chain adds, evidence across tenants, comes from anchoring: each
  manifest holds every chain's head and names the previous manifest.
- **OpenShift Template, not Kustomize**, for the deployment: the app's name must reach
  the image trigger annotation and the CNPG Secret's name, which Kustomize's name
  transformers do not rewrite.
- **One Cloudflare tunnel per app**, with its connectors in the app's namespace. A
  WebSocket or SSE stream is pinned to the connector that accepted it and ends when
  that connector restarts, so connectors shared between apps would let one app's
  rollout, crash or config change cut another's live connections. The tunnel is
  locally managed (credentials in a Secret, ingress rules in git), not configured in
  the Cloudflare dashboard, so a deploy's configuration stays reviewable in one place.

## Security an app wires

The router example under "Wiring an app" composes the layers; beyond it:

- `headers::security` sends HSTS for the app's own host. An app that owns its whole
  domain adds `includeSubDomains` itself.
- Sign-in: `throttle::Throttle::sign_in` *before* `password::verify_or_decoy` (a
  refused sign-in checks no password), keyed on `client_ip::Source::client_ip`
  (configured for the proxies actually in front of the app), and
  `redirect::local_or` on `?next=` before redirecting to it (see "Authentication").
- Passwords and second factors: `password::Policy` on every new password (see
  "Authentication"), and on a system holding health records `totp` or a passkey on top,
  `SharedThrottle` once there is more than one replica, and the TOTP secret sealed at
  rest.
- Anonymous forms: `owt_auth::bots::Guard` (see "Anonymous forms"); a form anyone can
  post, with no budget, is a free write into the database or an inbox.
- OAuth: use `owt_accounts::social` rather than hand-written handlers (see "Sign-in
  with a provider"); it uses `oauth::http_client()`, and `Client::complete` checks the
  state and the provider itself. An app that needs the person's tokens uses
  `Client::complete_with_tokens`, `refresh` and `client_credentials`, never its own
  exchange, which would skip the ID-token checks. Key people by (`Provider::key()`,
  `Identity::uid`), never by `Identity::email`, in the app's own tables too.
- The bus's Redis is inside the trust boundary: a password or ACL user, a network
  only the app reaches, `rediss://` where the path leaves the node.
- `Limits` bounds the time to a response; `serve::serve` bounds the time to a request
  head (30 s), the connections open at once (4096) and a stop (20 s of draining). It
  does not bound a client that uploads slowly or never reads its response: `Limits`
  does, for the app's routes. The metrics listener, which nothing fronts, also caps
  each connection's life at 15 s, gives a request head 3 s, and holds 64 at most;
  a `NetworkPolicy` letting only the scraper reach it keeps others from filling them. A handler that reads `Body` or `Request` itself is
  outside `DefaultBodyLimit`; it bounds what it reads.
- The metrics middleware labels by matched route and by method, an invented method
  counting as `other`, so no client can grow the label set (each new set is a
  histogram kept for the life of the process).
- Start `Csp` in report-only mode and read the violations before enforcing.
  `report_to("/csp-reports")` makes the browsers send them, enforced or report-only:
  the policy gains `report-to csp` (with `Reporting-Endpoints: csp="/csp-reports"`) and
  `report-uri /csp-reports` for browsers without the Reporting API, and
  `csp.reports()` is the route that takes both formats (`application/reports+json`,
  `application/csp-report`). `Stack` mounts it; a hand-built stack merges it outside
  the session and `CrossOrigin`. Each violation is one WARN line, `content security
  policy violation`, with `directive` (the effective one), `blocked` (the origin, a
  scheme such as `data:`, or `inline`/`eval`, never a path or query), `document` (the
  page's path without its query or fragment, every segment with a digit or an opaque
  one masked: `/items/42/edit` is logged as `/items/{masked}/edit`) and `disposition`
  (`enforce` or `report`); samples, referrers and full URLs are never logged, and at
  most ten lines come from one request (the rest counted in `more`). A name typed into
  a URL by hand (`/clients/smith`) is a lower-case word the default cannot tell from a
  route; `mask_with` adds the app's own rule, which masks more and never less, such as
  an allow-list of route words:

  ```rust
  use owt_web::headers::Csp;
  const ROUTE_WORDS: &[&str] = &["clients", "notes", "edit", "new"];
  // `/clients/smith/notes` is logged as `/clients/{masked}/notes`.
  let _csp = Csp::new()
      .report_to("/csp-reports")
      .mask_with(|seg| !ROUTE_WORDS.contains(&seg));
  ```

  The route never reads a report's cookies (a same-origin one can carry them) and
  needs no authentication; it bounds itself: a body over 64 KiB is a 413 (masking
  reads the parsed report, so it cannot push an accepted body over the cap), more than 60
  reports a minute from one client (an IPv6 /64 is one client; every client shares one
  budget without `ConnectInfo`) a 429, any other content type a 415.
  htmx needs `htmx.config.includeIndicatorStyles = false` (or its
  `inlineStyleNonce`) and no `hx-on:*` attributes, which a nonce cannot cover.
  Nor can a nonce cover a `style="…"` attribute, so `Csp::new()` blocks every one,
  even those a page writes on purpose (a progress bar's width, a colour swatch, an
  SVG's presentation styles). Once enforced, those elements render unstyled.
  `allow_style_attributes()` sends `style-src-attr 'unsafe-inline'`: attributes
  only, while `<style>` elements still need the nonce. Injected markup could then
  restyle the element it lands in, a far smaller risk than `'unsafe-inline'` on
  `style-src`, which lets it bring a stylesheet for the whole page.

  ```rust
  use owt_web::headers::Csp;
  // `<div class="bar" style="width: {{ percent }}%">` renders as written.
  let _csp = Csp::new().allow_style_attributes().report_only(true);
  ```
- A CSP is always sent (`Stack` installs one; `report_only(true)` is the escape hatch
  while a page is fixed). Its nonce is not: `Csp::static_policy()` drops every
  `{nonce}` source (the default `'nonce-{nonce}'` in `script-src` and `style-src`),
  mints no `Nonce`, and sends one precomputed header on every response. Use it for an
  app whose templates have no inline `<script>` or `<style>` (scripts and styles come
  from files) and whose pages are cached for everyone, where a per-request nonce would
  be replayed to every viewer anyway. Every other directive stays, and a `directive()`
  naming `{nonce}` after it panics at startup. The default keeps the nonce, and either
  way the header is rendered once when the policy is built, not per request.

  ```rust
  use owt_web::headers::Csp;
  // Pages cached at the edge, scripts and styles from /static only.
  let _csp = Csp::new()
      .directive("img-src", "'self' data: https://cdn.example")
      .static_policy();
  ```

## Upgrading from 0.16

The release brings the time rules ("Time and dates"). Adopting it changes no behaviour
by itself; the app's findings are fixed afterwards, on the ratchet.

- **Re-vendor** `owt.just` and **vendor** `templates/time-lint` as `scripts/time-lint`
  (executable or not: `owt.just` runs it with `bash`). `just check` now runs
  `time-lint`, so run `just time-lint --update` once and commit `.time-lint-baseline`
  (none when it finds nothing).
- **Add `templates/clippy.toml`'s `disallowed-methods`** to the app's `clippy.toml`
  (create it if there is none; keep its own settings). The drift check refuses a
  missing entry. Mark each site clippy then reports with `#[expect(clippy::disallowed_methods,
  reason = "time baseline: <what it does>")]` (`just time-lint --update` again counts
  them), or fix it on the spot: `owt_time::local_date(t, &zone)` for `t.date()`,
  `owt_time::today(&clock, &zone)` with an injected `Arc<dyn owt_time::Clock>` for
  `now_utc().date()`. `now_utc()` itself stays where it stamps an instant.
- **Call `owt_test::time_columns::assert_time_columns(&pool, &[])`** in the migration
  test, naming a deliberate civil date-time column (`timestamp` beside its zone column)
  in the allow-list.
- **Times on pages:** `owt_web::text::minute(t, &zone)` and `date(t, &zone)` show a
  moment in a named zone, labelled; a consumer app that shows the viewer's own zone uses
  `time_tag` and serves `js/owt-time.js` from the npm package ("Text in pages").
- Then fix the findings in the app's own pull requests, lowering the baseline as they
  go, and delete `.time-lint-baseline` in the last one so every finding fails.
- **`owt_runtime::jobs::Every` is `Clone`, not `Copy`**: an `Every::daily_at` schedule
  holds its `Zone`. A schedule used twice (two registrations, or a task that keys on
  `latest_boundary`) is cloned: `jobs.singleton("x", every.clone(), ..)`, and a task
  closure captures its own clone.
- **The jobs read an injectable clock**: `Jobs::with_clock(Arc<dyn owt_time::Clock>)`,
  `SystemClock` by default. Pass the app state's clock, and in a task call
  `latest_boundary(SystemTime::from(clock.now()))` rather than `SystemTime::now()`.
- **Every pooled connection is pinned to `TimeZone=UTC`**, checked at `connect`. A
  query that relied on a non-UTC server or role `timezone` for `current_date` or
  `::date` now gets the UTC date; give it the zone explicitly (`owt_time::sql`).

## Upgrading from 0.16.1

- **Re-vendor** `.githooks/pre-push`, `owt.just` and `.cargo/owt-audit.toml` (the drift
  check compares them with the release). The hook lints only the commits each push
  adds, and runs `pre-push.d/` without git's `GIT_DIR`, `GIT_INDEX_FILE` and the rest.
  `housekeeping.yml`'s `workflow_run` list is an `# owt:app` line: an app adds its own
  workflows there (`Image check`).
- **`owt_test::Client` sends `Content-Length`** with a body of known size (every
  `post_form`), as a browser does, so `owt_web::nul` now answers 400 to a test form
  with a NUL character, where the handler answered before. A test that posts a NUL
  through `post_form` and expects the handler's answer expects the 400 (or drops the
  NUL); one that needs the old framing builds its request with `Transfer-Encoding:
  chunked` and calls `send`.
- **owt-stack's audit ignores apply by crate**: one applies only where its crate
  reaches the lockfile through an owt-stack package. An app whose lockfile has `rsa`,
  `chrono`, `humantime` or another listed crate only through its own dependencies
  keeps (or adds) that advisory in its own `.cargo/audit.toml`, with its reason.

## Upgrading from 0.16.0

- **Re-vendor** `owt.just` and the workflow callers (`release.yml`, `rc-nightly.yml`,
  `requeue-rc.yml`, `housekeeping.yml`): the drift check compares them with the
  release `Cargo.lock` pins.
- **`just dev`'s watcher is `css_watch`**: an app without Tailwind that replaced the
  `dev` recipe sets `css_watch` to its own watcher (or `""`) and drops the recipe.
- **Cron slots**: an app that kept a template's schedule takes a slot of its own
  ("Cron slots").
- **Log filter**: name the shared crates
  (`warn,myapp=info,owt_web=info,owt_runtime=info,owt_accounts=info`) in
  `default_filter` and the deployment's `RUST_LOG`, so `request done` is logged. A
  `RUST_LOG` with an invalid directive keeps its valid ones instead of falling back to
  the default as a whole.

## Upgrading from 0.15

- **Sessions are bounded** (breaking): every session has an idle timeout of at most 7
  days and an absolute lifetime of at most 30 days. `Sessions::without_idle_timeout()`
  is gone and `Sessions::idle()` returns a `Duration`; an app calling it sets
  `idle_timeout(session::MAX_IDLE_TIMEOUT)` (or less) instead. `SESSION_IDLE_TIMEOUT=off`
  or over `7d`, and `SESSION_ABSOLUTE_LIFETIME` over `30d`, fail at startup: fix the
  deployment's `params.env` (or the chart's `sessionIdleTimeout`) before rolling out.
  `idle_timeout`, `absolute_lifetime` and `Sessions::new`'s `max_age` past the bounds
  panic at startup. The first rollout ends every session older than the new idle
  timeout.
- **A NUL character in request text is a 400** (`owt_web::nul`, mounted by `Stack`),
  in the path, the query, and form, JSON and multipart text fields, and Postgres'
  refusal of one (`Error::Db`, SQLSTATE `22021`/`22P05`) maps to the same 400 instead
  of a 500. An app's own NUL-stripping layer for forms is unreachable behind `Stack`
  and can go.
- **`request done` is DEBUG for probes and static files** (`owt_web::trace`); mark
  other routes with `map_response(owt_web::trace::quiet)`.
- **Template drift** reads `*.yaml` workflows, renamed dependencies, refuses group-level
  allows in lint tables and, in a workspace, member crates without `[lints] workspace =
  true`. `just` 1.58 or newer is needed for `owt.just`.
- **Test migrations as the owner:** run the suite once with `OWT_TEST_OWNER=1`
  (`TestSchema::create_owned`) to find migrations that only pass as a superuser
  (row-level security reads); keep it on once they pass. It changes nothing for tests
  on `#[sqlx::test]`.
- **rc-nightly** holds its own concurrency group (`rc-nightly`) and dispatches the rc
  release only for a releasable commit: re-vendor `templates/workflows/rc-nightly.yml`.

- **Vendor the scaffolding** ("Scaffolding" under "Commands, CI, releases and
  deployment"): `owt.just`, `.githooks/pre-push`, `rust-toolchain.toml`,
  `.cargo/owt-audit.toml` and the workflow callers from `templates/`, the lint table
  into `Cargo.toml`, and a `justfile` that imports `owt.just` and keeps only the app's
  recipes. `rust-ci.yml`'s new `template-drift` step is on by default and fails until
  they match; drop from `.cargo/audit.toml` the advisories `.cargo/owt-audit.toml` now
  carries, move an app hook's extra checks into `.githooks/pre-push.d/`, and bring
  shared dependencies to owt-stack's majors. `template-drift: false` defers it.
- **rc builds nightly instead of on every promotion:** add `rc-nightly.yml`, pass
  `dispatch-release: false` to `publish-rc.yml` (`rc.yml`), and drop `push: {branches:
  [rc]}` and `sync-rc` from `release.yml` (the templates do all three).
- **`Stack` catches panics** (a marked 500 instead of a dropped connection): an app on
  `Stack` gets it with the pin; an app that orders the layers by hand moves to `Stack`
  rather than adding `tower_http::catch_panic` itself.
- **CI builds with the checkout's `rust-toolchain.toml` channel** when it has one,
  instead of the latest stable.
- **Copy `templates/justfile`'s `check` and `audit`.** `check` runs `audit` right after
  `fmt`, before anything compiles, so an advisory fails CI in seconds instead of after
  clippy, rustdoc and the sqlx check; `audit` reads every lockfile `git ls-files` finds
  (a `fuzz/` or load generator's workspace too), each with `.cargo/audit.toml`.
  `rust-ci.yml`'s built-in audit step (no `check-command`) does the same.
- **Move the nightly release off `30 4`** to an hour no other app uses (`release.yml`'s
  `schedule`, under "Releasing an app"): GitHub delays scheduled runs and starts them
  together, so apps sharing a minute or staggered by minutes all queue at once.

## Upgrading from 0.14

- **Breaking for every `publish-rc.yml` caller:** the job that calls it grants
  `id-token: write` beside `contents: write` and `actions: write`
  (`permissions: {contents: write, actions: write, id-token: write}`), whether or not
  it passes `gate`; without it GitHub refuses to start the workflow. The token signs
  the record that lets rc's release skip the checks.
- **rc's release honours only a signed record.** A record that an older
  `publish-rc.yml` left (a bare ref) no longer skips anything: the first release after
  the upgrade runs the checks, and promotions from then on write signed records. Pin
  `publish-rc.yml` and `rust-ci.yml` at the same release, or the release never skips.
- An app that wants rc's release always to run the checks passes
  `reuse-rc-checked: false` to the release's `rust-ci.yml` call (through its `ci.yml`
  when it has one), or stops passing `gate` to `publish-rc.yml`.

## Upgrading from 0.13

- **`StepUpGate` checks who for every request.** `.staff()`, `.role(ROLE)` and the
  default signed-in check now cover reads (`GET`, `HEAD`, `OPTIONS`) as well as
  changes; `.reads()` decides only whether reads also need a fresh proof. Under a
  `.staff()` gate an anonymous page load meets the sign-in wall and a signed-in
  non-staff one a 403, where both used to pass through. An app that relied on the gate
  letting reads through to everyone moves those routes out from under it; one that
  kept `Staff` or `Holds` on its handlers for reads may keep them or drop them.
- **`MAIL_URL=smtp://…` is STARTTLS, required.** owt-mail adds `?tls=required` to a
  bare `smtp://` (lettre alone reads it as plaintext), so the relay must offer
  STARTTLS. A local mail catcher without TLS takes `smtp://host:1025?tls=none` (with
  credentials only towards a loopback host); `?tls=opportunistic` and any other `tls`
  value fail start-up ("Outgoing email").

## Upgrading from 0.12

- **The `release` job grants `actions: write`.** `release.yml` dispatches a fresh run
  on `rc` when it finds itself behind the branch, so the calling job's permissions
  become `{contents: write, issues: write, pull-requests: write, actions: write}`.
  Without it the release workflow fails to start once its pin moves. The caller needs
  its `workflow_dispatch` trigger, which `promote-rc.yml`'s dispatch already
  requires. Nothing changes for `sync-rc` beyond the pin: it starts releasing `rc`
  when `rc` holds code no `rc` prerelease has.
- `ServeOptions::default()`'s `header_read_timeout` is 310 s (it was 30 s), above the
  OpenShift router's 300 s keep-alive. An app that set 310 s itself can drop the line;
  one served without such a proxy and wanting the short wait sets it back.
- `PoolConfig::from_env()` reads the pool size from `DB_POOL_MAX`. An app that reads
  another variable switches to it and renames the variable in its deployment.
- An app with job leases or `SharedThrottle` on the Redis template's default
  `allkeys-lru` switches it to `-p MAXMEMORY_POLICY=noeviction` (and its `Expiry::Lru`
  cache entries to `Expiry::For`, or the cache to a Redis of its own): see "Eviction
  defeats leases and the shared throttle".
- An app that registers singletons at run time (one per channel or tenant) and leaks a
  name for each puts each on its own `jobs.child()`, under one static name, and
  cancels the child when its channel ends ("Background jobs").
- Add the dev profile's `debug = "line-tables-only"` and merge `tests/*.rs` into one
  `tests/it` binary, all but a test that needs a process of its own ("Test layout and debug info" under "Commands, CI,
  releases and deployment").

## Upgrading from 0.9

- **The Cloudflare tunnel is a template** (`templates/openshift/tunnel.yaml`, "The
  public address, through a Cloudflare tunnel"). An app that keeps its own copy of
  the `cloudflared` ConfigMap and Deployment (in its `app.yaml`, or a `tunnel.yaml` and
  script of its own) moves over in place, without a second tunnel: the template's
  objects are the copies' names (`cloudflared-config`, `cloudflared`), with the same
  `app: cloudflared` selector, so the apply updates them.

  1. Copy `tunnel.yaml` and `apply.sh` into `deploy/openshift/`, and delete the app's
     own tunnel objects from its templates, and any script of its own that rendered
     them.
  2. In `params.env`: `TUNNEL_HOST` (the host the copy served), `TUNNEL_ID` (from
     `cloudflared tunnel list`, or the `TunnelID` in the credentials Secret:
     `oc get secret myapp-tunnel -o jsonpath='{.data.credentials\.json}' | base64 -d`),
     and `CREDENTIALS_SECRET` when the Secret is not `myapp-tunnel`. The Secret, the
     tunnel and its DNS record stay as they are.
  3. `deploy/openshift/apply.sh`, and read the diff: the ConfigMap's comments, the
     image (now with its digest), resources, probes' port name and the pod template's
     annotations change, so the connectors roll once, one at a time. Then `--apply`.
  4. A policy of the copy's that admitted the connectors to the app under another name
     (`myapp-from-cloudflared`) is now `myapp-from-tunnel`'s job: `oc delete
     networkpolicy myapp-from-cloudflared`. A rule for the connectors written into the
     app's own policy goes when that policy is `app.yaml`'s again.

  The connectors gain an egress policy they did not have: DNS, 7844 and 443 to the
  internet, and the app's HTTP port. A connector that cannot register shows as not
  ready, and the rollout stops with the old one still serving.

## Upgrading from 0.8

- **Breaking:** owt-accounts migrates its own tables, in a ledger of its own
  (`_owt_accounts_migrations`; "Tables" under "Accounts"), and
  `migrations::assert_installed` is gone. An app that copied `ALL` into its
  `migrations/` moves over in one release, without re-running anything:

  1. At start the app awaits `owt_accounts::migrations::start(&pool, || its migrator)`
     in place of its migrator and `complete`: `migrations::run(&pool)`, then the app's
     migrator, then `migrations::complete`. On the first start `run` finds the copies in
     `_sqlx_migrations` by checksum (whatever versions and names the app gave them),
     records them in `_owt_accounts_migrations` as applied without running them, and
     runs any entry the app had not copied yet. Replicas starting together take its
     advisory lock in turn; the second finds nothing to do.
  2. The app deletes its copies from `migrations/`: every file whose text is one of
     `ALL` (`0001_owt_accounts.sql`, `0006_owt_accounts_roles.sql`, and so on), and
     the test that called `assert_installed`.
  3. Its own migrator ignores the versions it no longer has, since their rows stay in
     `_sqlx_migrations`: `let mut migrator = sqlx::migrate!(); migrator.set_ignore_missing(true);`
     (and `sqlx migrate run --ignore-missing` by hand). Nothing deletes those rows,
     so a replica of the previous release, still carrying the copies, keeps starting
     during the rollout, and a rollback works. Once no running binary carries the
     copies, `owt_accounts::migrations::forget_copies(&pool)` may delete them and the
     app may drop `set_ignore_missing`; leaving them is harmless.
  4. An app whose own migrations must partly run before the library's (one that renamed
     an `accounts` of its own out of the way) runs its migrator to that version first
     with `owt_runtime::db::migrate_locked_to`, then `migrations::run`, then
     `migrate_locked`, then `migrations::complete`, in place of `start`. A database
     built from nothing then runs the app's migrations after all of the library's (or
     after the split), not interleaved with them as the copies were: run CI, or `just
     migrate` on an empty database, before deploying, since that order is new for every
     app.
  5. The app's binary takes a `migrate` subcommand that runs the start's sequence and
     exits; the justfile's `migrate_command` and `rust-ci.yml`'s `migrate-command`
     run it (`SQLX_OFFLINE=true cargo run --locked -- migrate`), because a database
     made by `sqlx migrate run` alone no longer has the library's tables.
  6. Its tests stop building databases from `migrations/` alone, which no longer
     makes the library's tables: `#[sqlx::test(migrations = false)]` (in place of
     `#[sqlx::test]` or `#[sqlx::test(migrator = "myapp::MIGRATOR")]`), and the test
     first awaits the app's start-up sequence on the pool it is given (its `migrate`
     function: `migrations::start`), so every test runs the order production runs.
  7. `run` stops the start, naming the row, when a copy differs from its entry
     (`EditedCopy`: the app edited a copy, so its table is not the library's), is
     recorded as failed (`FailedCopy`), or skips an earlier entry (`Gap`). Nothing is
     adopted then; restore the copy's table to the library's, or apply the missing
     copy, and start again. A copy both edited and renamed is recognised by neither
     its text nor its name: `run` then applies that entry anew and fails at the first
     name it already holds, and `migrations::conflicts(&pool)` names them.

- Copy the templates again (`templates/openshift/`, `templates/justfile`,
  `templates/renovate.json`) and keep `params.env`:
  - `justfile`: the `migrate` recipe runs `migrate_command` and refuses a shared
    `postgres` or `template1` database outside CI, and `check` starts with `migrate`;
    without them its `doc` step fails on an unmigrated database.
  - `renovate.json` replaces `.github/dependabot.yml` ("Dependency updates"): delete
    the Dependabot file and copy the new one. The preset moves the stylesheet's
    `@onewaytek/owt-stack` git dependency with the release.
  - `apply.sh` passes the parameters in a `--param-file`, so a comma in a value
    (`RUST_LOG=info,myapp=debug`) is one value. `env.sh` and the `pre-render` hook
    are new and optional ("The app's environment"); `cronjob.yaml` reads an optional
    `myapp-<JOB>-env` Secret after `myapp-env`.
- An app that passed `dispatch-release: false` to the `sync-rc` call of
  `promote-rc.yml` drops it: the sync then releases `rc` only when the merge changed
  `rc`'s tree.
- `owt_test::Client` sends every request from the peer `owt_test::PEER`, so a handler
  taking `ConnectInfo<SocketAddr>` or `ClientIp` answers under it; a test that
  asserted the 500 from a missing peer uses `Client::with_peer(None)`.
- `PoolConfig::connect` waits up to a minute for an unreachable database;
  `connect_within(url, Duration::ZERO)` tries once.
- `app.yaml` sets the Route's `haproxy.router.openshift.io/timeout` from
  `ROUTE_TIMEOUT` (default `30s`). Before the first apply with the new template, copy
  any timeout the live Route carries into `params.env`, or the apply resets it:
  `oc get route myapp -o jsonpath='{.metadata.annotations.haproxy\.router\.openshift\.io/timeout}'`
  prints it (nothing when unset). On a cluster whose IngressController sets
  `tuningOptions.serverTimeout`, pass that value instead of taking the default.

## Upgrading from 0.7

- `release.yml`'s release job, `promote-rc.yml`, `publish-rc.yml`, `requeue-rc.yml`
  and `conventional-commits.yml` run on the `arc-openshift-k8s` scale set unless
  `RUNS_ON` names other runners, as `rust-ci.yml` does; a private app stops paying
  GitHub-hosted minutes for them. Nothing in the call changes, with one exception:
  a `version-command` runs in the ARC runner pod, which has no cargo and no gh (git,
  curl, jq, tar, perl, Node and uv are there); such a command installs what it needs, or
  the app sets `RUNS_ON` to `"ubuntu-latest"`. An app that sets
  `RUNS_ON` keeps those jobs on its runners too, and a public repository keeps
  `RUNS_ON` at `"ubuntu-latest"`.
- **Breaking:** `image.yml` builds daemonlessly on the ARC scale set by default
  (`builder: crane`), from inputs instead of the Dockerfile. A template-shaped app
  adds `bin: <its BIN>` (and `port` when its `PORT` is not 8000) to both calls of
  `image.yml` (`release.yml`'s image job and its own `image.yml`), and passes
  `secrets: {SCCACHE_REDIS_PASSWORD: "${{ secrets.SCCACHE_REDIS_PASSWORD }}"}` there
  for a cached build. An app with its own runtime stage maps it onto the inputs (see
  "Image"), or keeps its Dockerfile with `builder: docker`, on GitHub-hosted minutes.
  The image is one manifest for linux/amd64, with no build attestation, and its
  labels add `org.opencontainers.image.base.name` and `.base.digest`. The
  Dockerfile stays for local builds.
- **Breaking** for an unusual caller only: the jobs whose token can write run only
  for the repository's own events. A release runs for a `push` or a
  `workflow_dispatch`; `promote-rc.yml`, `publish-rc.yml` and `requeue-rc.yml` for a
  `push`, a `workflow_dispatch`, a `schedule` or a `pull_request` from a branch of
  the repository. A call from `pull_request_target`, `workflow_run` or any other
  event is skipped: move it to one of those.

## Upgrading from 0.6

- A password sign-in form calls `session::password_sign_in` instead of charging the
  throttle, calling `store::authenticate` and `session::sign_in` itself, and a
  sign-up form lists `store::problems` (after `Throttle::attempt`). Every way in owt
  signs an account in through (a password, a provider, a local identity, a sign-in
  link) stamps `accounts.last_sign_in`, so an app that wrote it itself drops that
  write; one with a way in of its own calls `store::signed_in`.
- **Breaking:** `owt_accounts::session::Data` has a third field, `flashes:
  Vec<Flash>` (serialized as `f`, absent when empty, so sealed cookies stay
  readable both ways), and implements `HasFlashes`, as `social::Data` does through it.
  It is no longer `Copy`: clone it where a copy was taken. A literal
  `Data { account, epoch }` adds `..Data::default()`. An app whose own session type
  existed only to add flashes to it uses `Data` (or `social::Data`) instead.
- `client_ip::Source::from_env` and the `ClientIp` extractor replace the app's own
  client-address extractor and its `CLIENT_IP`/`TRUSTED_PROXIES` parsing (an app
  that reads a header by default sets `CLIENT_IP=header:NAME`); nothing reads a raw
  `X-Forwarded-For` any more.
- `Sessions::from_env` replaces the app's own `SESSION_SECRET` and purpose code;
  keep the purpose with `SESSION_PURPOSE`, or `SESSION_KEY_PURPOSE` for one of
  another shape (see "Moving onto `from_env`" under "Session key").
- `redis.yaml`'s image and memory-limit parameters are `REDIS_IMAGE` and
  `REDIS_MEMORY_LIMIT` (they were `IMAGE` and `MEMORY_LIMIT`), apart from `app.yaml`'s,
  so one `params.env` serves every template through `deploy/openshift/apply.sh`. An
  apply that passed `-p IMAGE=` or `-p MEMORY_LIMIT=` to `redis.yaml` passes the new
  names; the defaults are unchanged.
- Keep the templates in `deploy/openshift/` with `apply.sh` and `params.env` beside
  them, and drop the app's own process or apply script where the template's does
  the same ("OpenShift" under "Commands, CI, releases and deployment").

- `rust-ci.yml` compiles through sccache over a shared Redis instead of a cargo cache
  volume at `/cache`. To use it, pass the secret by name on the call of `rust-ci.yml`
  (`secrets: {SCCACHE_REDIS_PASSWORD: "${{ secrets.SCCACHE_REDIS_PASSWORD }}"}`, as
  the CI snippet shows; not `secrets: inherit`, which hands the workflow every secret
  the app holds; a workflow of the app's own that calls the one that calls it may
  use `secrets: inherit`, being the app's code), and make a secret
  `SCCACHE_REDIS_PASSWORD` visible to the repository (an
  organization secret, or a repository secret for a private repository on GitHub
  Free). An app on GitHub-hosted runners (`RUNS_ON`) passes `sccache-redis: ""`. The
  job uses no `/cache` volume: remove its mount from the runner pod template. Without
  the secret the checks pass, uncached.
- Pin the reusable workflows by commit, with the tag in a comment, and let Renovate
  (the `github-actions` manager of `renovate/default.json`, in the app's `renovate.json`) move the pin
  ("What a reusable workflow is given is what it can leak", under "Commands, CI,
  releases and deployment").
- **Every public enum that can grow is `#[non_exhaustive]`:** `owt_web::Error`,
  `owt_web::client_ip::Source`, `owt_web::ui::Kind`, `owt_accounts::Refused`,
  `owt_accounts::Error`, `owt_accounts::password::Problem`,
  `owt_accounts::identities::{Arrival, RekeyError}`, `owt_accounts::social::ConfigError`,
  `owt_auth::jwt::Error` and `owt_change::ConfigError` (`oauth::Error` and
  `admin::Level` were already). A `match` on one of them in the app, a template's
  `{% match %}` on `Kind` included, ends with a `_` arm; a variant added later is
  then no breaking change. `owt_web::ui::Item` is `#[non_exhaustive]` too: read its
  fields, never build or destructure it. Nothing else changes: the variants are
  still constructed and matched by name, and `Refused`'s `Display` is still the
  sentence to show for any of them.

## Working on owt-stack

Run `just hooks` once per clone or worktree: git then runs `.githooks/pre-push`, which
refuses a push with unformatted code or a commit message CI's commitlint would refuse
(**Hooks:** above).

`just check` is the gate (fmt, `templates/time-lint` over owt-stack itself against its
`.time-lint-baseline`, `cargo audit` over every tracked lockfile, clippy over every
crate and feature and over `owt-change` and `owt-auth` without their defaults,
`dev-only`, the tests with the README doctests, the template tests (with
`js/owt-time.js` under node when node is there), the commitlint configuration and the
pre-push hook, and `image-check`), and CI runs the same command. `time-lint` and
`audit` come first because they compile nothing: a finding fails the gate in seconds,
not after the build.
`just chart` (needs oc, helm, yq and jq) proves `charts/owt-app` against the templates;
CI's `chart.yml` runs it. The Redis tests run when
`REDIS_URL` is set, the Postgres ones (`owt-runtime`'s singleton jobs) when
`DATABASE_URL` is, and `owt-bus`'s TLS test when `REDIS_TLS_URL` is a `rediss://` URL
whose certificate the system trusts (`SSL_CERT_FILE=ca.crt` for a test CA; the test's
header says how to run such a Redis). Each is skipped otherwise; CI sets the first two.

**Tests come in five kinds**, and a change to anything that reads what a client sent
adds to the first:

- *Properties* (`properties.rs` and `owt-bus`'s `model.rs`, under `crates/*/tests/`): what must
  hold for every input, with proptest looking for the one where it does not. A
  failure writes its seed to a `.proptest-regressions` file beside the test; commit
  it, so the case is retried for ever.
- *The composed app* (`owt-web/tests/it/hardened_app.rs`): the layers in the README's
  order, and the sign-in story end to end (fixation, revocation, an outage, a
  replayed cookie).
- *Unit tests* beside the code, for what needs its private parts.
- *Mutation testing*, on demand: `cargo mutants -p owt-web` (or `-p owt-auth`, which
  takes an hour) lists the changes to the code no test notices. A missed mutant in
  a check that guards something is a missing test.
- *Fuzzing*, on demand (`fuzz/`, not a workspace member): coverage-guided libFuzzer
  targets over what reads client bytes (the origin check, `X-Forwarded-For`, session
  unsealing, `RequestInfo::at`, redirect targets, stored hashes), each asserting an
  invariant, not just the absence of a panic. Needs nightly and a C++ compiler:
  `cd fuzz && cargo +nightly fuzz run csrf_same_origin -- -max_total_time=300`, or
  the same inside `docker.io/rustlang/rust:nightly` with the checkout mounted. A
  finding lands in `fuzz/artifacts/`; turn it into a unit test beside the code.

**Keep this README's instructions current.** A change to a public API, a template, the
workflow's inputs or how an app adopts something updates the matching section here in
the same pull request. The Rust examples are doctests, so a stale example fails
`cargo test`; check the YAML, CSS and shell examples by eye.

**Commits and pull request titles follow [Conventional Commits](https://www.conventionalcommits.org)**
(`feat(web): …`, `fix(auth): …`, `docs: …`), checked on every pull request. A subject
starts lower-case unless its first word is a code identifier (`PUBLIC_URL`,
`ClientIp`, `Sessions::from_env`, or anything in backticks), so
`fix(deploy): PUBLIC_URL comes only from the params file` passes and
`fix(web): Drop the cache` does not. The first line runs to 120 characters at most;
the body and the footers have no line-length limit, so a log, a link or quoted output
goes in as it is. An app without a commitlint configuration of its own is checked by
the same rules (`commitlint.config.mjs`). The title step checks the title's form (a
type, an optional scope, a subject), not its length. Every commit is
linted but a merge of the base whose first line is exactly git's wording (`Merge
branch 'main' of …`, `Merge remote-tracking branch 'origin/main' into …`, `Merge
origin/main`, `Merge main into …`); commitlint's broader defaults (any `Merge … into
…`, `Revert …`, `fixup!`) are off, so a revert is written `revert: …`. Scopes
name the crate or area: `web`, `auth`, `runtime`, `bus`, `test`, `ci`, `templates`,
`accounts`, `audit`, `change`, `crypt`, `storage`, `mail`, `llm`, `time`, `tailwind`, `deps`, `release` (release-please and its configuration).

**Releasing is automatic.** release-please keeps a release pull request open against
`main`, with the next version and the changelog since the last release. Merging it
tags `vX.Y.Z` and publishes the GitHub release; apps move by changing their tag. While
the version is 0.x, the bump follows Cargo's rules for 0.x:

| Commit | Release |
|---|---|
| `fix:`, `perf:`, `revert:`, `feat:`; Dependabot's `fix(deps):` | 0.2.0 → 0.2.1 |
| `feat!:`, or a `BREAKING CHANGE:` footer | 0.2.0 → 0.3.0 |
| `docs:`, `chore:`, `ci:`, `test:`, `refactor:`, `style:`, `build:` | none on its own; listed nowhere |

A breaking change says in its footer what an app must change; that text becomes the
changelog's "Breaking changes", so the upgrade notes write themselves. The release pull
request updates every version: the workspace `Cargo.toml`, `Cargo.lock`,
`package.json`, the fuzz crate's `Cargo.toml` and `Cargo.lock` (not a workspace
member, so it tracks the release on its own) and the tags in this README (between
`x-release-please` markers). A new reference to the version needs a marker too,
outside `.github/workflows/`: GitHub lets no workflow's default token change a
workflow file, so those carry no version.

## Licence

MIT or Apache-2.0, at your option (`LICENSE-MIT`, `LICENSE-APACHE`): the Rust
convention, and compatible with an app under any licence, copyleft included. A
contribution is offered under both. Security reports: `SECURITY.md`.
