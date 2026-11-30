#!/usr/bin/env bash
# scripts/template-drift.sh against an app assembled from templates/ the way the
# README's "Scaffolding" says: it passes, and each kind of drift (a vendored file
# edited or missing, a caller changed outside its `# owt:app` lines, another owt-stack
# pin, a toolchain channel, a lint line, a dependency major) is refused. `just
# templates` runs it; bash 4, git, awk, diff and just. Also: a bare `just` in that app
# lists the recipes.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pin=0123456789abcdef0123456789abcdef01234567
fails=0

fresh() {
    rm -rf "$work/app"
    mkdir -p "$work/app/.githooks" "$work/app/.cargo" "$work/app/.github/workflows"
    cd "$work/app"
    cp "$here/templates/owt.just" owt.just
    cp "$here/templates/githooks/pre-push" .githooks/pre-push
    cp "$here/templates/rust-toolchain.toml" rust-toolchain.toml
    cp "$here/templates/owt-audit.toml" .cargo/owt-audit.toml
    for f in "$here"/templates/workflows/*.yml; do
        # The app's values on its `# owt:app` lines, and the release's commit.
        sed -e "s/@PIN # vX.Y.Z/@$pin # v9.9.9/" -e 's/myapp # owt:app/shop # owt:app/' \
            "$f" >".github/workflows/$(basename "$f")"
    done
    echo '      css-script: css:build # owt:app' >>.github/workflows/ci.yml
    cat >Cargo.toml <<'TOML'
[package]
name = "shop"

[dependencies]
axum = { version = "0.8.4", default-features = false, features = ["macros"] }
anyhow = "1.0.90"
owt-web = { git = "https://github.com/onewaytek/owt-stack", tag = "v9.9.9" }
left-pad = "7"

[dependencies.tokio]
version = "1.40"
features = ["full"]

[lints.rust]
unsafe_code = "forbid"

[lints.clippy]
pedantic = { level = "warn", priority = -1 }
module_name_repetitions = "allow"
missing_errors_doc  =  "allow"   # with why
too_many_lines = "allow"
TOML
    cd - >/dev/null
}

expect() {
    local want=$1 what=$2 got=pass
    bash "$here/scripts/template-drift.sh" "$here" "$work/app" "$pin" >/dev/null 2>"$work/err" || got=refuse
    if [ "$got" = "$want" ]; then
        echo "ok   $what"
    else
        echo "FAIL $what: want $want, got $got"
        sed 's/^/     /' "$work/err"
        fails=$((fails + 1))
    fi
}

fresh
expect pass "an app vendored from templates/"

fresh; echo "# mine" >>"$work/app/owt.just"
expect refuse "an edited owt.just"
fresh; rm "$work/app/.githooks/pre-push"
expect refuse "a missing pre-push hook"
fresh; sed -i 's/^channel = .*/channel = "1.0.0"/' "$work/app/rust-toolchain.toml"
expect refuse "another toolchain channel"
fresh; rm "$work/app/.cargo/owt-audit.toml"
expect refuse "missing base audit ignores"
fresh; sed -i 's/skip-unbuilt: true/skip-unbuilt: false/' "$work/app/.github/workflows/ci.yml"
expect refuse "a caller changed outside its owt:app lines"
fresh; echo '      test-args: --features x' >>"$work/app/.github/workflows/ci.yml"
expect refuse "an unmarked input added to a caller"
fresh; rm "$work/app/.github/workflows/rc-nightly.yml"
expect pass "an optional caller left out"
fresh; rm "$work/app/.github/workflows/ci.yml"
expect refuse "ci.yml left out"
fresh; sed -i "0,/@$pin/s//@fedcba9876543210fedcba9876543210fedcba98/" "$work/app/.github/workflows/pr.yml"
expect refuse "a caller pinned to another owt-stack commit"
fresh; sed -i '/^unsafe_code/d' "$work/app/Cargo.toml"
expect refuse "a lint line missing"
fresh; sed -i 's/^module_name_repetitions = "allow"/module_name_repetitions = "warn"/' "$work/app/Cargo.toml"
expect refuse "a lint line changed"
fresh; sed -i 's/^\[lints\./[workspace.lints./' "$work/app/Cargo.toml"
expect pass "the lint table as [workspace.lints.*]"
fresh; sed -i 's/^axum = { version = "0.8.4"/axum = { version = "0.7"/' "$work/app/Cargo.toml"
expect refuse "an inline-table dependency at another major"
fresh; sed -i 's/^version = "1.40"/version = "2"/' "$work/app/Cargo.toml"
expect refuse "a dotted-table dependency at another major"
fresh; mkdir -p "$work/app/crates/x"; printf '[dependencies]\nanyhow = "2"\n' >"$work/app/crates/x/Cargo.toml"
expect refuse "a member crate's dependency at another major"

# A bare `just` in an app lists the recipes: owt.just's `default`, not the first recipe
# of the importing justfile.
fresh; cp "$here/templates/justfile" "$work/app/justfile"; printf 'deploy:\n    echo deployed\n' >>"$work/app/justfile"
if out=$(just --justfile "$work/app/justfile" --working-directory "$work/app" 2>&1) && grep -q 'Available recipes' <<<"$out" && ! grep -q '^deployed$' <<<"$out"; then
    echo "ok   a bare just lists the recipes"
else
    echo "FAIL a bare just lists the recipes: $out"; fails=$((fails + 1))
fi

[ "$fails" -eq 0 ] || { echo "$fails failure(s)"; exit 1; }
