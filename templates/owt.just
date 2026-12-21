# owt.just: the recipes every owt-stack app answers to, with one meaning in every
# repository. Vendored verbatim from owt-stack's templates/owt.just at the release the
# app pins; rust-ci.yml's template drift check (`just drift` locally) fails when this
# copy differs from that release's. Change it in owt-stack, never here.
#
# The app's justfile starts with `import 'owt.just'` and holds only its own recipes
# and settings. A variable or recipe defined there replaces the one here (`set
# allow-duplicate-variables` and `set allow-duplicate-recipes` in the justfile), so an
# app sets `migrate_command` or `test_threads` without editing this file.
#
# `just check` is the gate: run it before every commit, and CI runs the same command
# (rust-ci.yml's `check-command: just check`), so the list of checks can't drift
# between the two. It migrates DATABASE_URL first, before anything compiles the
# `query!` macros against it: `just db` or `just dev-db` gives it a database of this
# app's own.

set dotenv-load := true
set shell := ["bash", "-euo", "pipefail", "-c"]

# `[default]`: a bare `just` lists the recipes, whichever recipe the importing justfile
# defines first.
#
# List the recipes.
[default]
default:
    @just --list --unsorted

# Install the tools the recipes use, at the versions owt-stack's rust-ci.yml runs.
setup:
    npm_config_allow_git=root npm ci
    cargo install sqlx-cli@0.9.1 --locked --no-default-features --features postgres,rustls
    cargo install cargo-audit@0.23.0 --locked

# Use .githooks/: pre-push runs `cargo fmt --check`, the commit-message lint CI runs,
# then every executable in .githooks/pre-push.d/ (the app's own checks).
#
# Use .githooks/ for this clone.
hooks:
    git config core.hooksPath .githooks

# Start Postgres and Redis (compose.yaml) and apply the migrations.
db: && migrate
    {{ compose }} up -d --wait

# DATABASE_URL must be a database of this app's own (`just db`'s, or a scratch one on
# a shared server): outside CI, the recipe refuses a server's shared `postgres` or
# `template1` database, which every app pointed at the server's default would migrate.
# In CI (`CI` set) the server is the job's own service, whatever its database's name.
# Without DATABASE_URL there is nothing to migrate, and the steps that need a schema
# fail on their own.
#
# Apply the migrations to DATABASE_URL (nothing for an app without migrations/).
migrate:
    #!/usr/bin/env bash
    set -euo pipefail
    [ -d migrations ] || exit 0
    if [ -z "${DATABASE_URL:-}" ]; then
        echo "migrate: DATABASE_URL is not set; nothing migrated (just db sets one up)" >&2
        exit 0
    fi
    # The database: `dbname=` in the query, else the path after the host; none means
    # the user's name, which on a shared server is as shared as `postgres`.
    url=$DATABASE_URL query=
    case $url in *\?*) query=${url#*\?} url=${url%%\?*} ;; esac
    rest=${url#*://}
    name=
    case $rest in */*) name=${rest#*/} ;; esac
    if [[ "&$query" =~ \&dbname=([^\&]*) ]]; then name=${BASH_REMATCH[1]}; fi
    if [ -z "${CI:-}" ]; then
        case "$name" in
            postgres | template1 | "")
                echo "error: DATABASE_URL names the server's shared database ('$name'); give this app a database of its own" >&2
                exit 1 ;;
        esac
    fi
    {{ migrate_command }}

# A database of this worktree's own on a shared Postgres server (DEV_DB_SERVER, by
# default the test server at 127.0.0.1:55432), named after the repository, the
# worktree's directory and a hash of the worktree's path, created if absent and migrated. It prints only the export, so
# `eval "$(just dev-db)"` points this shell at it; the progress goes to stderr.
#
# `migrate_command` runs first as it is (with SQLX_OFFLINE=true for an app that builds
# its binary to migrate). When that fails, which an app on owt-accounts' ledger does as
# soon as the branch adds a query its .sqlx/ does not hold yet, the binary is built
# from the branch's merge base with origin/main instead (a detached worktree at DEV_DB_TARGET/tree with a
# target/ of its own, so the branch's build stays as it is: DEV_DB_TARGET, by default
# target/dev-db-base, which stays warm across runs, tree included, is removed by `cargo clean`, and
# needs the disk of a cold build, several GB), so the libraries' migrations and main's
# run, and then sqlx-cli applies the branch's own migrations, which needs no build.
#
# A migrated database of this worktree's own: `eval "$(just dev-db)"`.
dev-db:
    #!/usr/bin/env bash
    set -euo pipefail
    server=${DEV_DB_SERVER:-postgres://postgres:pw@127.0.0.1:55432}
    server=${server%/}
    top=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
    common=$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || echo "$top/.git")
    repo=$(basename "$(dirname "$common")")
    hash=$(printf %s "$top" | sha1sum | cut -c1-8)
    name=$(printf %s "${repo}_$(basename "$top")" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9\n' '_')
    case $name in [a-z]*) ;; *) name=db_$name ;; esac
    name=${name:0:54}_$hash
    url=$server/$name
    export DATABASE_URL=$url
    sqlx database create >&2
    if [ -d migrations ]; then
        if ! ( {{ migrate_command }} ) >&2; then
            base=$(git merge-base HEAD origin/main)
            echo "dev-db: migrating with the build at the merge base ($base), then sqlx-cli" >&2
            dir=${DEV_DB_TARGET:-$top/target/dev-db-base}
            tree=$dir/tree
            # A fixed path, so cargo's fingerprints of the app's own crates stay valid
            # between runs; --force reuses a registration whose directory `cargo clean`
            # removed.
            if [ -e "$tree/.git" ]; then
                git -C "$tree" checkout -q -f --detach "$base" >&2
            else
                git worktree prune >&2
                mkdir -p "$dir"
                git worktree add -q --force --detach "$tree" "$base" >&2
            fi
            (cd "$tree" && export CARGO_TARGET_DIR=$dir && {{ migrate_command }}) >&2
            sqlx migrate run >&2
        fi
    fi
    echo "export DATABASE_URL=$url"

# Stop them (the data stays in the volume).
db-stop:
    {{ compose }} down

# Build the stylesheet.
css:
    npm run css:build

# Run the app, rebuilding the stylesheet on change (`css_watch`).
dev: css
    #!/usr/bin/env bash
    set -euo pipefail
    watch={{ quote(css_watch) }}
    if [ -n "$watch" ]; then
        bash -c "exec $watch" &
        watcher=$!
        trap 'kill $watcher 2>/dev/null || true' EXIT
    fi
    cargo run

# The migrations come first: `lint`, `doc` and `test` compile the `query!` macros,
# which read DATABASE_URL's schema unless SQLX_OFFLINE is set.
#
# Everything that must pass before a commit.
check: migrate fmt time-lint audit lint doc sqlx-check test

# Formatting, checked rather than applied: the gate must not change files.
fmt:
    cargo fmt --check

# scripts/time-lint (vendored from owt-stack's templates/time-lint): SQL that takes a
# date or a wall time from the session's zone, or a column without a zone, against
# .time-lint-baseline, whose counts may only fall; without the file every finding
# fails. `just time-lint --update` rewrites the baseline after a fix. It compiles
# nothing.
#
# The time rules in SQL, on the ratchet of .time-lint-baseline.
time-lint *args:
    bash scripts/time-lint {{ args }}

# Clippy, warnings fatal.
lint:
    cargo clippy --all-targets --locked -- -D warnings

# Rustdoc, private items included, warnings fatal.
doc:
    RUSTDOCFLAGS="-D warnings -A rustdoc::private_intra_doc_links" cargo doc --no-deps --document-private-items

# The committed .sqlx/ (if the app has one) matches the queries in DATABASE_URL's schema.
sqlx-check: migrate
    if [ -d .sqlx ]; then SQLX_OFFLINE=false cargo sqlx prepare --check -- --all-targets; fi

# No advisories against any tracked lockfile, a second workspace's (fuzz/, a load
# generator) too. The ignored ones are owt-stack's (.cargo/owt-audit.toml, vendored:
# advisories that arrive through the owt-* crates) and the app's own
# (.cargo/audit.toml), each with why. It compiles nothing, so `check` runs it before
# anything that builds.
#
# An owt-stack ignore names its crate (`"RUSTSEC-...", # crate`) and applies to a
# lockfile only when that crate is a dependency, direct or not, of an owt-stack package
# in it (a `source` from the owt-stack repository): its reason is about the path
# through owt-stack, so an app whose lockfile gains the crate some other way, or never
# had it, gets the advisory. An ignore that names no crate applies nowhere. With the
# owt-* crates patched to a local path (no `source`), none apply.
#
# No advisories against any tracked lockfile.
audit:
    #!/usr/bin/env bash
    set -euo pipefail
    # safe.directory: in a CI container the checkout's owner need not be the user.
    # Without a .git (a `git archive` export), every lockfile outside target/.
    if [ -e .git ]; then
        locks=$(git -c safe.directory="$PWD" ls-files '*Cargo.lock')
    else
        locks=$(find . -name Cargo.lock -not -path '*/target/*' -not -path '*/node_modules/*' | sed 's|^\./||' | sort)
    fi
    [ -n "$locks" ] || { echo "no tracked Cargo.lock to audit" >&2; exit 1; }
    # "<id> <crate>" per owt-stack ignore; the crate is empty when the line names none.
    base=
    if [ -f .cargo/owt-audit.toml ]; then
        base=$(sed -n 's/^[[:space:]]*"\(RUSTSEC-[0-9]\{4\}-[0-9]\{4\}\)",[[:space:]]*\(#[[:space:]]*\([A-Za-z0-9_-]*\)\)\{0,1\}.*/\1 \3/p' .cargo/owt-audit.toml)
    fi
    # The packages a lockfile's owt-stack packages depend on, directly or not, one per
    # line (a name stands for all its versions).
    through_owt_stack() {
        awk '
            function flush() {
                if (name == "") return
                deps[name] = deps[name] " " list
                if (src ~ /github\.com\/onewaytek\/owt-stack/) roots[name] = 1
            }
            /^\[\[package\]\]$/ { flush(); name = ""; src = ""; list = ""; inlist = 0; next }
            /^name = "/ { name = $3; gsub(/"/, "", name); next }
            /^source = "/ { src = $0; next }
            /^dependencies = \[/ { inlist = 1; next }
            inlist && /^\]/ { inlist = 0; next }
            inlist { d = $1; gsub(/[",]/, "", d); list = list " " d; next }
            END {
                flush()
                n = 0
                for (r in roots) { queue[++n] = r; seen[r] = 1 }
                for (i = 1; i <= n; i++) {
                    k = split(deps[queue[i]], ds, " ")
                    for (j = 1; j <= k; j++) {
                        if (!(ds[j] in seen)) { seen[ds[j]] = 1; queue[++n] = ds[j] }
                    }
                }
                for (i = 1; i <= n; i++) print queue[i]
            }
        ' "$1"
    }
    status=0
    while IFS= read -r lock; do
        ignores=()
        if [ -n "$base" ]; then
            reached=$(through_owt_stack "$lock")
            while read -r id crate; do
                if [ -n "${crate:-}" ] && printf '%s\n' "$reached" | grep -qxF "$crate"; then
                    ignores+=(--ignore "$id")
                fi
            done <<<"$base"
        fi
        echo "cargo audit --file $lock${ignores[@]+ ${ignores[*]}}"
        cargo audit --deny warnings --file "$lock" ${ignores[@]+"${ignores[@]}"} || status=1
    done <<<"$locks"
    exit "$status"

# The tests; arguments pass through (`just test --test worlds`). An app whose
# package.json defines a `css:build` script has its stylesheet built first (`css`), for
# the tests that read it (owt_test::css); `check` gets this through `test`. Without
# node_modules it stops and says to run `npm ci`. `test_threads` caps the test threads
# (RUST_TEST_THREADS) where a suite's pools time out under more; empty leaves the
# default, one per core.
#
# The tests, the stylesheet built first where the app has one; arguments pass through.
test *args:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -f package.json ] && grep -Eq '"css:build"[[:space:]]*:' package.json; then
        if [ ! -d node_modules ]; then
            echo "just test: node_modules is missing; run npm ci first" >&2
            exit 1
        fi
        {{ just_executable() }} css
    fi
    {{ if test_threads == "" { "" } else { "export RUST_TEST_THREADS=" + test_threads } }}
    cargo test --locked {{ args }}

# Regenerate .sqlx/ after changing a query.
prepare:
    cargo sqlx prepare -- --all-targets

# How `migrate` applies the migrations: sqlx's, or, for an app on owt-accounts' own
# ledger, the app's binary, which runs the library's migrations before its own
# (`SQLX_OFFLINE=true cargo run --locked -- migrate`; the README's "Tables").
migrate_command := "sqlx migrate run"

# RUST_TEST_THREADS for `test`; empty for one per core.
test_threads := ""

# The watcher `just dev` runs beside the app, rebuilding the stylesheet on change: the
# Tailwind CLI by default, invoked directly because npx interposes a chain a single kill
# won't reach. An app without Tailwind sets its own command, or "" for none (`css`
# still builds the stylesheet once).
css_watch := "./node_modules/.bin/tailwindcss -i assets/app.css -o static/css/app.css --watch=always"

# docker compose where Docker is, podman compose otherwise.
compose := `if docker compose version >/dev/null 2>&1; then echo "docker compose"; else echo "podman compose"; fi`

# The vendored scaffolding (this file, .githooks/pre-push, rust-toolchain.toml,
# .cargo/owt-audit.toml, scripts/time-lint, the workflow callers), clippy.toml's
# disallowed methods, the lint table and the majors of
# the dependencies owt-stack shares, against the owt-stack commit Cargo.lock pins
# (scripts/template-drift.sh at that commit). CI runs the same check (rust-ci.yml's
# `template-drift`); it needs git and the network, so `check` leaves it out.
#
# The vendored scaffolding matches the owt-stack release Cargo.lock pins.
drift:
    #!/usr/bin/env bash
    set -euo pipefail
    sha=$(sed -n 's|^source = "git+https://github.com/onewaytek/owt-stack[^#]*#\([0-9a-f]\{40\}\)"$|\1|p' Cargo.lock | sort -u)
    [ "$(printf '%s\n' "$sha" | grep -c .)" = 1 ] || { echo "drift: Cargo.lock pins no single owt-stack commit: '$sha'" >&2; exit 1; }
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    git init -q "$tmp/owt-stack"
    for try in 1 2 3; do
        git -C "$tmp/owt-stack" fetch -q --depth 1 https://github.com/onewaytek/owt-stack "$sha" && break
        [ "$try" -lt 3 ] || { echo "drift: could not fetch owt-stack at $sha" >&2; exit 1; }
        sleep $((try * 5))
    done
    git -C "$tmp/owt-stack" checkout -q FETCH_HEAD
    bash "$tmp/owt-stack/scripts/template-drift.sh" "$tmp/owt-stack" . "$sha"
