# Agent map

Read this before your first change; read `CLAUDE.md` for the working rules (it is not
repeated here). Update this file in the same pull request as any change that makes it
wrong. It stays under 1000 words (`just ci-config` checks).

## Layout

- `crates/`: the Cargo workspace (`members = ["crates/*"]`), one `owt-*` library per
  concern (`owt-web`, `owt-auth`, `owt-accounts`, `owt-runtime`, `owt-bus`, `owt-time`,
  `owt-test`, ...). `crates/readme` ships nothing: it compiles `README.md` as doctests.
- `templates/`: what an app copies (`justfile`, `owt.just`, `CLAUDE.md`, `workflows/`,
  `openshift/`, `time-lint`, `githooks/`, `clippy.toml`, `lints.toml`).
- `charts/owt-app`: the Helm chart that replaces `templates/openshift`.
- `.github/workflows/`: reusable workflows (`rust-ci.yml`, `image.yml`, `release.yml`)
  and this repository's own callers (`ci.yml`, `release-please.yml`).
- `scripts/`: shell tools, each with a `*-test.sh` beside it.
- `docs/`: design notes. `fuzz/` and `tests/image-sample/` are outside the workspace.
- `js/owt-time.js`, `tailwind/owt.css`, `images/rust-builder`, `renovate/`: shipped assets.

## Where to change what

| To change | Where |
|---|---|
| a public API, template or workflow input | the code, plus the matching `README.md` section |
| how an app adopts something | `README.md` ("Adding it to an app", "Upgrading from ...") |
| an app's scaffolding | `templates/`; `.githooks/pre-push`, `rust-toolchain.toml`, `clippy.toml` and `.cargo/audit.toml` have copies there that must stay identical |
| commit rules | `commitlint.config.mjs` and the copy in `.github/workflows/conventional-commits.yml` |
| a dependency major shared with apps | `[workspace.dependencies]` in `Cargo.toml` |

## Migrations

Four crates carry their own: `owt-accounts`, `owt-audit`, `owt-crypt`, `owt-runtime`
(`crates/<crate>/migrations/NNNN_name.sql`). There is no root `migrations/`. Each crate
applies its migrations itself, in its own ledger table, under its own advisory lock.

A shipped migration never changes: sqlx refuses a changed checksum. Append a new file
and a new entry to `ALL` in `crates/owt-accounts/src/migrations.rs`, then add its
SHA-256 to `SHIPPED_SHA256` (test `shipped_migrations_are_frozen`). Each migration must
work beside the previous release (rolling deploys). Take the next free number.

## Tests and goldens

- `just test` runs every crate's tests and the README doctests.
- Integration tests sit in `crates/*/tests/`; some crates have one binary, `tests/it/`.
  Run one area: `cargo test -p owt-accounts --test it mfa::`.
- Properties (`properties.rs`, proptest): a failure writes a `.proptest-regressions`
  file beside the test; commit it.
- `crates/owt-web/tests/it/hardened_app.rs` composes the layers and the sign-in story.
- Redis tests need `REDIS_URL`, Postgres ones `DATABASE_URL`; each is skipped when unset.
- Goldens: `owt-test`'s `Golden` (`crates/owt-test/src/golden.rs`) compares rendered
  HTML with snapshots; `UPDATE_GOLDEN=1` rewrites them, so review the diff.
- Shell tests: `scripts/*-test.sh` and `templates/openshift/*-test.sh`, run by
  `just templates`.
- On demand: `cargo mutants -p owt-web`, and `fuzz/` (nightly, `cargo fuzz`).

## Invariants

- The repository is public: no private app's name, repository or domain anywhere.
- release-please owns every version and tag; never edit them by hand.
- README `rust` blocks compile; never mark one `ignore`.
- `owt-test` is never a normal or build dependency, and `owt-accounts`' `test-util`
  is on only in `[dev-dependencies]` (`just dev-only`).
- `.time-lint-baseline` may only shrink.
- Commit headers run to 120 characters at most and start lower-case after the type.

## CI

`.github/workflows/ci.yml` calls `rust-ci.yml` with `just check`, the same gate you
run: `fmt time-lint audit lint features dev-only test templates toolchain ci-config
image-check`. Run `just hooks` once per clone. `just toolchain` needs the network.
`just chart` (oc, helm, yq, jq) and `just renovate-validate` are not in `check`.
Workflow changes face actionlint and `scripts/timeouts-test.sh` (every job sets
`timeout-minutes`); actions are pinned by digest.

## Traps

- `just check` builds for 15 to 20 minutes cold: run it once per push.
- It needs a fresh Postgres database; a database other repositories migrated fails.
- The workflow YAML copies (`image.yml` and `image-check.yml`) must match; edit both.
- A version mentioned anywhere must sit between `x-release-please` markers, and never
  in `.github/workflows/`.
- A template change needs its twin, the README section, and often `scripts/*-test.sh`.
- `cargo audit` ignores live in `.cargo/audit.toml`, each naming its crate.
