#!/usr/bin/env bash
# .githooks/pre-push's commit-message lint against messages commitlint passes and
# refuses under commitlint.config.mjs, and its pre-push.d/ extensions: each executable
# runs with the hook's arguments and ref lines, and one that fails refuses the push.
# Bash and git only.
set -euo pipefail
cd "$(dirname "$0")/.."
hook=.githooks/pre-push
fail=0
check() {
    local want=$1 msg=$2 got=pass
    printf '%s' "$msg" | "$hook" --lint >/dev/null || got=refuse
    if [ "$got" != "$want" ]; then
        echo "pre-push-test: expected $want, got $got: ${msg%%$'\n'*}" >&2
        fail=1
    fi
}
long=$(printf 'x%.0s' $(seq 1 200))
check pass "fix(web): drop the stale header"
check pass "feat!: rename the session cookie"
check pass "fix(deploy): PUBLIC_URL comes only from the params file"
check pass "fix(web): \`Sessions::from_env\` reads the key once"
check pass "refactor(accounts): S3 uploads stream"
check pass "fix: a subject"$'\n\n'"$long"
check pass "Merge branch 'main' of github.com:o/r into fix/x"
check pass "Merge origin/main"
check pass "bump things"$'\n\n'"Signed-off-by: dependabot[bot] <support@github.com>"
check pass "fix: $(printf 'y%.0s' $(seq 1 110))"
check refuse "fix: $(printf 'y%.0s' $(seq 1 116))"
check refuse "nav: move the menu"
check refuse "fix(web): Drop the stale header"
check refuse "fix: ALL CAPS HERE"
check refuse "fix: a subject."
check refuse "fix:"
check refuse "fix(Web): drop it"
check refuse "drop the stale header"
check refuse "Merge pull request #1 from o/x"
check refuse "Merge branch 'main' and more"

# pre-push.d/ in a repository of its own (no Cargo.toml, no origin/main).
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git init -q "$work/repo"
mkdir -p "$work/repo/.githooks/pre-push.d"
cp "$hook" "$work/repo/.githooks/pre-push"
cat >"$work/repo/.githooks/pre-push.d/10-record" <<'SH'
#!/usr/bin/env bash
{ echo "args: $*"; cat; } >"$(dirname "$0")/../../record"
SH
chmod +x "$work/repo/.githooks/pre-push.d/10-record"
printf '#!/bin/sh\nexit 1\n' >"$work/repo/.githooks/pre-push.d/20-off"
line="refs/heads/x $(printf '1%.0s' $(seq 40)) refs/heads/x $(printf '0%.0s' $(seq 40))"
run() { (cd "$work/repo" && printf '%s\n' "$line" | .githooks/pre-push origin url >/dev/null 2>&1); }
if ! run; then echo "pre-push-test: refused with a passing extension and a non-executable one" >&2; fail=1; fi
if [ "$(cat "$work/repo/record" 2>/dev/null)" != "args: origin url"$'\n'"$line" ]; then
    echo "pre-push-test: the extension did not get the arguments and the ref lines" >&2
    fail=1
fi
chmod +x "$work/repo/.githooks/pre-push.d/20-off"
if run; then echo "pre-push-test: a failing extension did not refuse the push" >&2; fail=1; fi
exit "$fail"
