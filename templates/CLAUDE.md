# Working on myapp

<!-- The skeleton every owt-stack app's CLAUDE.md follows (owt-stack's
templates/CLAUDE.md): the same headings, in this order, so an agent finds its way
in any repository the same way. Keep it under about 150 lines, in the present tense,
with no version numbers that go stale (the pins are in Cargo.toml and the workflow
callers). Delete this comment. -->

One paragraph: what the app does, for whom, and its stack beyond owt-stack's
(axum, askama, htmx, sqlx on Postgres; anything else it adds).

## Layout

- `src/main.rs`, `src/lib.rs`: startup and the router (`owt_web::stack::Stack`).
- `src/web/`: handlers, one module per area.
- `templates/`, `assets/`, `static/`: pages, the stylesheet's source, built files.
- `migrations/`: `NNNN_name.sql`; check the highest number on origin/main (and on open
  pull requests) before taking the next.
- `tests/it/`: one integration-test binary.

## Where to change what

| To change | Where |
|---|---|
| a page or a route | `src/web/<area>.rs`, `templates/<area>/` |
| a table | a new migration, then `just prepare` |
| a setting | `src/config.rs` (strict env parsing) and `deploy/` |

## Tests and goldens

- `just check` is the gate (owt.just): migrate, fmt, time-lint, audit, clippy, rustdoc,
  `.sqlx`, tests. CI runs the same command.
- A targeted run: `cargo test --test it <filter>`. `eval "$(just dev-db)"` gives the
  worktree a migrated database of its own.
- Goldens: `UPDATE_GOLDEN=1 cargo test --test it <filter>`, then review the diff.

## Invariants and traps

- Facts a change must not break, each with the file that enforces it.
- Traps an agent fell into before, each with how to avoid it.

## CI, releases and deployment

- Workflow callers are vendored from owt-stack's `templates/workflows/` and checked by
  `rust-ci.yml`'s template drift step: change the `# owt:app` lines only.
- `pr.yml` checks a pull request and promotes it to `rc`; `rc-nightly.yml` releases
  `rc` nightly when it moved (`gh workflow run rc-nightly.yml` cuts one now);
  `release.yml` releases `main` nightly.
- Where the app runs, and how a release reaches it.

## Working rules

- Conventional Commits for every commit and pull request title (the pre-push hook and
  CI lint them; `just hooks` once per clone or worktree).
- Shared recipes, the hook, the toolchain pin and the base audit ignores belong to
  owt-stack: change them there, never in the vendored copy.
- Anything the app's own owners decided (writing register, scope, data rules).
