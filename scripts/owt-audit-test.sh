#!/usr/bin/env bash
# templates/owt.just's `audit` against a stand-in `cargo` that records its arguments:
# an owt-stack ignore (templates/owt-audit.toml) reaches cargo-audit for a lockfile only
# when its crate is a dependency of an owt-stack package there, and never when the
# crate arrives some other way, is absent, or the ignore names no crate. Bash, git,
# just and awk only.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
mkdir -p "$work/bin" "$work/app/.cargo" "$work/app/load"
cat >"$work/bin/cargo" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$AUDIT_RECORD"
STUB
chmod +x "$work/bin/cargo"
cp "$here/templates/owt.just" "$work/app/owt.just"
echo "import 'owt.just'" >"$work/app/justfile"
{
    cat "$here/templates/owt-audit.toml"
    # An ignore with no crate named, whose crate (crypto-bigint) the lockfile reaches.
    printf '[extra]\nx = [\n    "RUSTSEC-2099-0001",\n]\n'
} >"$work/app/.cargo/owt-audit.toml"
owt='source = "git+https://github.com/onewaytek/owt-stack?tag=v0.16.2#abc"'
reg='source = "registry+https://github.com/rust-lang/crates.io-index"'
# The app: owt-auth -> jsonwebtoken -> crypto-bigint, and the app itself -> chrono, an
# owt-stack-only advisory's crate reached only around owt-stack.
cat >"$work/app/Cargo.lock" <<LOCK
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "chrono",
 "owt-auth",
]

[[package]]
name = "chrono"
version = "0.4.0"
$reg

[[package]]
name = "jsonwebtoken"
version = "10.0.0"
$reg
dependencies = [
 "crypto-bigint",
]

[[package]]
name = "owt-auth"
version = "0.16.2"
$owt
dependencies = [
 "jsonwebtoken",
]

[[package]]
name = "crypto-bigint"
version = "0.5.5"
$reg
LOCK
# A second workspace with no owt-stack package.
cat >"$work/app/load/Cargo.lock" <<LOCK
version = 4

[[package]]
name = "load"
version = "0.1.0"
dependencies = [
 "crypto-bigint",
]

[[package]]
name = "crypto-bigint"
version = "0.5.0"
$reg
LOCK
(cd "$work/app" && git init -q && git add -A)
record="$work/record"
(cd "$work/app" && PATH="$work/bin:$PATH" AUDIT_RECORD="$record" just audit >/dev/null)
want="audit --deny warnings --file Cargo.lock --ignore RUSTSEC-2026-0387
audit --deny warnings --file load/Cargo.lock"
if [ "$(cat "$record")" != "$want" ]; then
    echo "owt-audit-test: expected cargo to get" >&2
    printf '%s\n' "$want" >&2
    echo "but it got" >&2
    cat "$record" >&2
    fail=1
fi
exit "$fail"
