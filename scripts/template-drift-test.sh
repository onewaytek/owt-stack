#!/usr/bin/env bash
# scripts/template-drift.sh against an app assembled from templates/ the way the
# README's "Scaffolding" says: it passes, and each kind of drift (a vendored file
# edited or missing, a disallowed method missing from clippy.toml, a caller changed outside its `# owt:app` lines, another owt-stack
# pin, a toolchain channel, a lint line, a group-level allow, a member crate outside
# the workspace's lints, a dependency major, a migrations/ directory without a build.rs
# rerun trigger) is refused. `just templates` runs it;
# bash 3.2, git, awk, diff and just, with GNU or BSD (macOS) tools: no `sed -i`. Also:
# a bare `just` in that app lists the recipes.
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
    mkdir -p scripts
    cp "$here/templates/time-lint" scripts/time-lint
    # The app's own settings beside the template's entries.
    { echo 'doc-valid-idents = ["OpenShift", ".."]'; cat "$here/templates/clippy.toml"; } >clippy.toml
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

# edit <file> <sed script>: sed in place, without `sed -i` (whose syntax differs
# between GNU and BSD).
edit() { sed "$2" "$1" >"$1.edit" && mv "$1.edit" "$1"; }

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
fresh; edit "$work/app/rust-toolchain.toml" 's/^channel = .*/channel = "1.0.0"/'
expect refuse "another toolchain channel"
fresh; edit "$work/app/rust-toolchain.toml" 's/^channel = .*/channel = "1.0.0"/'
echo '# hold: 1.0.0 because a lint breaks the build (card 7)' >>"$work/app/rust-toolchain.toml"
expect pass "a held toolchain channel with a reason"
grep -q 'warning.*a lint breaks the build' "$work/err" || { echo "FAIL a held channel: no warning naming the reason"; fails=$((fails + 1)); }
fresh; edit "$work/app/rust-toolchain.toml" 's/^channel = .*/channel = "1.0.0"/'
echo '# hold: 1.0.0' >>"$work/app/rust-toolchain.toml"
expect refuse "a hold without a reason"
fresh; edit "$work/app/rust-toolchain.toml" 's/^channel = .*/channel = "1.0.0"/'
echo '# hold: 1.2.3 because it breaks (card 7)' >>"$work/app/rust-toolchain.toml"
expect refuse "a hold for another channel than the file's"
fresh; edit "$work/app/rust-toolchain.toml" 's/^channel = .*/channel = "1.0.0"/'
printf '# hold: 1.0.0 because it breaks (card 7)\n# mine\n' >>"$work/app/rust-toolchain.toml"
expect refuse "a held toolchain file edited beyond its hold"
fresh; echo '# hold: 1.100.1 because it breaks (card 7)' >>"$work/app/rust-toolchain.toml"
expect refuse "a hold on the channel the template already carries"
fresh; rm "$work/app/rust-toolchain.toml"
expect refuse "a missing rust-toolchain.toml"
grep -q 'problem(s)' "$work/err" || { echo "FAIL a missing rust-toolchain.toml: the check stopped before its summary"; fails=$((fails + 1)); }
fresh; rm "$work/app/.cargo/owt-audit.toml"
expect refuse "missing base audit ignores"
fresh; echo "# mine" >>"$work/app/scripts/time-lint"
expect refuse "an edited scripts/time-lint"
fresh; edit "$work/app/clippy.toml" '/"time::OffsetDateTime::date"/d'
expect refuse "a disallowed method missing from clippy.toml"
fresh; rm "$work/app/clippy.toml"
expect refuse "no clippy.toml"
fresh; mv "$work/app/clippy.toml" "$work/app/.clippy.toml"
expect pass "the disallowed methods in .clippy.toml"
fresh; edit "$work/app/clippy.toml" 's/^disallowed-methods = \[$/disallowed-methods = [ { path = "myapp::now", reason = "mine" },/'
expect pass "an app's own disallowed method beside the template's"
fresh; edit "$work/app/.github/workflows/ci.yml" 's/skip-unbuilt: true/skip-unbuilt: false/'
expect refuse "a caller changed outside its owt:app lines"
fresh; echo '      test-args: --features x' >>"$work/app/.github/workflows/ci.yml"
expect refuse "an unmarked input added to a caller"
fresh; rm "$work/app/.github/workflows/rc-nightly.yml"
expect pass "an optional caller left out"
fresh; edit "$work/app/.github/workflows/release.yml" '/^  schedule: # owt:app$/d; /^    - cron: .* # owt:app$/d'
expect pass "a manual-only release (schedule lines removed)"
fresh; rm "$work/app/.github/workflows/ci.yml"
expect refuse "ci.yml left out"
fresh; awk -v pin="$pin" '!done && sub("@" pin, "@fedcba9876543210fedcba9876543210fedcba98") { done = 1 } 1' \
    "$work/app/.github/workflows/pr.yml" >"$work/pr.yml" && mv "$work/pr.yml" "$work/app/.github/workflows/pr.yml"
expect refuse "a caller pinned to another owt-stack commit"
fresh; edit "$work/app/Cargo.toml" '/^unsafe_code/d'
expect refuse "a lint line missing"
fresh; edit "$work/app/Cargo.toml" 's/^module_name_repetitions = "allow"/module_name_repetitions = "warn"/'
expect refuse "a lint line changed"
fresh; edit "$work/app/Cargo.toml" 's/^\[lints\./[workspace.lints./'; printf '\n[lints]\nworkspace = true\n' >>"$work/app/Cargo.toml"
expect pass "the lint table as [workspace.lints.*]"
fresh; edit "$work/app/Cargo.toml" 's/^\[lints\./[workspace.lints./'
expect refuse "a root package without [lints] workspace = true beside [workspace.lints.*]"
fresh; edit "$work/app/Cargo.toml" 's/^axum = { version = "0.8.4"/axum = { version = "0.7"/'
expect refuse "an inline-table dependency at another major"
fresh; edit "$work/app/Cargo.toml" 's/^version = "1.40"/version = "2"/'
expect refuse "a dotted-table dependency at another major"
fresh; mkdir -p "$work/app/crates/x"; printf '[dependencies]\nanyhow = "2"\n' >"$work/app/crates/x/Cargo.toml"
expect refuse "a member crate's dependency at another major"
fresh; mv "$work/app/.github/workflows/ci.yml" "$work/app/.github/workflows/ci.yaml"
expect pass "a caller as .yaml"
fresh; mv "$work/app/.github/workflows/ci.yml" "$work/app/.github/workflows/ci.yaml"; echo '      test-args: x' >>"$work/app/.github/workflows/ci.yaml"
expect refuse "a changed caller as .yaml"
fresh; edit "$work/app/.github/workflows/pr.yml" "s/@$pin/@fedcba9876543210fedcba9876543210fedcba98/"; mv "$work/app/.github/workflows/pr.yml" "$work/app/.github/workflows/pr.yaml"
expect refuse "a .yaml caller pinned to another owt-stack commit"
fresh; printf 'name: x\njobs:\n  a:\n    uses: onewaytek/owt-stack/.github/workflows/chart.yml@fedcba9876543210fedcba9876543210fedcba98\n' >"$work/app/.github/workflows/own.yaml"
expect refuse "an app's own .yaml workflow at another owt-stack commit"
fresh; edit "$work/app/Cargo.toml" 's/^anyhow = "1.0.90"/web = { package = "axum", version = "0.7" }/'
expect refuse "a renamed inline dependency at another major"
fresh; printf '\n[dependencies.rt]\npackage = "tokio"\nversion = "2"\n' >>"$work/app/Cargo.toml"
expect refuse "a renamed dotted-table dependency at another major"
fresh; printf '\n[dependencies.rt]\npackage = "tokio"\nversion = "1.41"\n' >>"$work/app/Cargo.toml"
expect pass "a renamed dependency at the same major"
fresh; echo 'nursery = { level = "allow", priority = -1 }' >>"$work/app/Cargo.toml"
expect refuse "a group-level allow (inline table)"
fresh; echo 'all = "allow"' >>"$work/app/Cargo.toml"
expect refuse "a group-level allow"
fresh; mkdir -p "$work/app/crates/y"
printf '[package]\nname = "y"\n\n[lints.rust]\nwarnings = "allow"\n' >"$work/app/crates/y/Cargo.toml"
expect refuse "a member crate allowing a whole group"
workspace() {
    edit "$work/app/Cargo.toml" 's/^\[lints\./[workspace.lints./'
    printf '\n[lints]\nworkspace = true\n\n[workspace]\nmembers = ["crates/m"]\n' >>"$work/app/Cargo.toml"
    mkdir -p "$work/app/crates/m"; printf '[package]\nname = "m"\n' >"$work/app/crates/m/Cargo.toml"
}
fresh; workspace
expect refuse "a member crate without [lints] workspace = true"
fresh; workspace; printf '\n[lints]\nworkspace = true\n' >>"$work/app/crates/m/Cargo.toml"
expect pass "a member crate with [lints] workspace = true"
fresh; workspace; printf '\n[lints]\nworkspace = true\n' >>"$work/app/crates/m/Cargo.toml"
mkdir -p "$work/app/fuzz"; printf '[package]\nname = "f"\n\n[workspace]\n' >"$work/app/fuzz/Cargo.toml"
expect pass "a nested workspace of its own (fuzz/) left alone"
fresh; workspace; printf '\n[lints]\nworkspace = true\n' >>"$work/app/crates/m/Cargo.toml"
printf 'exclude = ["fuzz", "tests/sample"]\n' >>"$work/app/Cargo.toml"
mkdir -p "$work/app/fuzz"; printf '[package]\nname = "f"\n' >"$work/app/fuzz/Cargo.toml"
expect pass "a crate the workspace excludes left alone"

# The crypto profile: required for the packages the lockfile has, and only those.
fresh
printf '[[package]]\nname = "argon2"\n\n[[package]]\nname = "sha2"\n' >"$work/app/Cargo.lock"
expect refuse "the crypto profile missing for locked packages"
printf '\n[profile.dev.package.argon2]\nopt-level = 3\n[profile.dev.package.sha2]\nopt-level = 3\n' >>"$work/app/Cargo.toml"
expect pass "the crypto profile for the locked packages (the rest left out)"
edit "$work/app/Cargo.toml" 's/^opt-level = 3/opt-level = 1/'
expect refuse "a crypto profile at another opt-level"
if diff <(sed -n '/^\[profile\.dev\.package\.argon2\]/,$p' "$here/Cargo.toml") \
    <(sed -n '/^\[profile\.dev\.package\.argon2\]/,$p' "$here/templates/crypto-profile.toml") >/dev/null; then
    echo "ok   owt-stack's own crypto profile is the template's"
else
    echo "FAIL owt-stack's own Cargo.toml differs from templates/crypto-profile.toml"
    fails=$((fails + 1))
fi

# A crate with migrations/ has a build script that reruns when they change.
fresh; mkdir -p "$work/app/migrations"
expect refuse "migrations/ without build.rs"
cp "$here/templates/build.rs" "$work/app/build.rs"
expect pass "migrations/ with templates/build.rs"
printf 'fn main() {\n    println!("cargo::rerun-if-changed=assets");\n}\n' >"$work/app/build.rs"
expect refuse "migrations/ with a build.rs that does not watch them"
printf 'fn main() {\n    println!("cargo::rerun-if-changed=migrations");\n    css();\n}\n' >"$work/app/build.rs"
expect pass "migrations/ with a build.rs of the app's own that watches them"
fresh; workspace; printf '\n[lints]\nworkspace = true\n' >>"$work/app/crates/m/Cargo.toml"
mkdir -p "$work/app/crates/m/migrations"
expect refuse "a member crate's migrations/ without build.rs"
cp "$here/templates/build.rs" "$work/app/crates/m/build.rs"
expect pass "a member crate's migrations/ with templates/build.rs"
# Concurrency groups: a duplicate or superseded run cancels itself where cancelling is
# safe (each caller's group, and whether it cancels, is asserted), and the callers that
# release, publish or delete queue instead.
groups() {
    local f=$1 want=$2 got
    got=$(grep -c "concurrency:.*cancel-in-progress: $want" "$here/templates/workflows/$f" || true)
    if [ "$got" -ge 1 ]; then echo "ok   $f has a cancel-in-progress: $want group"
    else echo "FAIL $f: no concurrency group with cancel-in-progress: $want"; fails=$((fails + 1)); fi
}
groups pr.yml true; groups pr.yml false
groups housekeeping.yml true; groups housekeeping.yml false
groups release.yml false; groups rc-nightly.yml false; groups image.yml false
groups requeue-rc.yml false
# The rc promotion and the release never share a cancelling group.
if grep -E 'concurrency:.*(promote-rc|release-).*cancel-in-progress: true' "$here"/templates/workflows/*.yml >/dev/null; then
    echo "FAIL a release or rc group cancels in progress"; fails=$((fails + 1))
else echo "ok   release and rc groups never cancel"; fi
# owt-stack's own ci.yml: its `again` job shares the run's group, so it cannot cancel
# itself, and only pull request runs cancel.
if grep -q '^concurrency:' "$here/.github/workflows/ci.yml" \
    && grep -q "cancel-in-progress: \${{ github.event_name == 'pull_request' }}" "$here/.github/workflows/ci.yml"; then
    echo "ok   ci.yml cancels superseded pull request runs only"
else echo "FAIL ci.yml's concurrency group"; fails=$((fails + 1)); fi

# A bare `just` in an app lists the recipes: owt.just's `default`, not the first recipe
# of the importing justfile.
fresh; cp "$here/templates/justfile" "$work/app/justfile"; printf 'deploy:\n    echo deployed\n' >>"$work/app/justfile"
if out=$(just --justfile "$work/app/justfile" --working-directory "$work/app" 2>&1) && grep -q 'Available recipes' <<<"$out" && ! grep -q '^deployed$' <<<"$out"; then
    echo "ok   a bare just lists the recipes"
else
    echo "FAIL a bare just lists the recipes: $out"; fails=$((fails + 1))
fi

[ "$fails" -eq 0 ] || { echo "$fails failure(s)"; exit 1; }
