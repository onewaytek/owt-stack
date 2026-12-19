#!/usr/bin/env bash
# templates/owt.just's `test` against stand-in `npm` and `cargo` that record their
# arguments: an app whose package.json defines `css:build` has the stylesheet built
# before the tests; one without it runs only the tests; one with it and no node_modules
# stops before either. Bash, just and grep only.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
mkdir -p "$work/bin"
for tool in npm cargo; do
    cat >"$work/bin/$tool" <<'STUB'
#!/usr/bin/env bash
echo "$(basename "$0") $*" >>"$RECORD"
STUB
    chmod +x "$work/bin/$tool"
done

# app <name> <package.json or ""> <node_modules: yes|no>
app() {
    mkdir -p "$work/$1"
    cp "$here/templates/owt.just" "$work/$1/owt.just"
    echo "import 'owt.just'" >"$work/$1/justfile"
    if [ -n "$2" ]; then printf '%s\n' "$2" >"$work/$1/package.json"; fi
    if [ "$3" = yes ]; then mkdir -p "$work/$1/node_modules"; fi
}

# expect <name> <want status: ok|fail> <want record>
expect() {
    local record="$work/$1.record" status=ok
    : >"$record"
    (cd "$work/$1" && PATH="$work/bin:$PATH" RECORD="$record" just test --test worlds \
        >/dev/null 2>"$work/$1.err") || status=fail
    if [ "$status" != "$2" ] || [ "$(cat "$record")" != "$3" ]; then
        echo "owt-css-test: $1: want $2 with" >&2
        printf '%s\n' "$3" >&2
        echo "got $status with" >&2
        cat "$record" >&2
        cat "$work/$1.err" >&2
        fail=1
    fi
}

app withcss '{"scripts": {"css:build": "tailwindcss -o static/css/app.css"}}' yes
expect withcss ok "npm run css:build
cargo test --locked --test worlds"

app nocss '{"scripts": {"build": "x"}}' yes
expect nocss ok "cargo test --locked --test worlds"

app nonpm "" no
expect nonpm ok "cargo test --locked --test worlds"

app nomodules '{"scripts": {"css:build": "tailwindcss"}}' no
expect nomodules fail ""
if ! grep -q "npm ci" "$work/nomodules.err"; then
    echo "owt-css-test: nomodules: the error does not say to run npm ci" >&2
    fail=1
fi
exit "$fail"
