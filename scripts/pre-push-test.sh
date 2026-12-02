#!/usr/bin/env bash
# .githooks/pre-push's commit-message lint against messages commitlint passes and
# refuses under commitlint.config.mjs; the commits it lints (only those a push adds to
# each ref, through real pushes to a bare repository); and its pre-push.d/ extensions:
# each executable runs with the hook's arguments and ref lines, one that fails refuses
# the push, and one that builds a throwaway repository leaves the pushing one alone
# however git's variables point. Bash and git only.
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

# Commits and configuration made by hand in tests; the user's own stay out of them.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid
export GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid

# An extension that builds a throwaway repository, with GIT_DIR, GIT_INDEX_FILE and
# GIT_WORK_TREE pointing at the pushing one (as git can export them to a hook).
git init -q "$work/own"
mkdir -p "$work/own/.githooks/pre-push.d"
cp "$hook" "$work/own/.githooks/pre-push"
cat >"$work/own/.githooks/pre-push.d/10-throwaway" <<'SH'
#!/usr/bin/env bash
set -e
t=$(mktemp -d)
cd "$t"
git init -q
git config user.name intruder
git commit -q --allow-empty -m "test: throwaway"
rm -rf "$t"
SH
chmod +x "$work/own/.githooks/pre-push.d/10-throwaway"
git -C "$work/own" commit -q --allow-empty -m "fix: the first"
before=$(git -C "$work/own" rev-parse HEAD)
if ! (cd "$work/own" && GIT_DIR="$work/own/.git" GIT_INDEX_FILE="$work/own/.git/index" \
    GIT_WORK_TREE="$work/own" GIT_OBJECT_DIRECTORY="$work/own/.git/objects" \
    .githooks/pre-push origin url </dev/null >/dev/null 2>&1); then
    echo "pre-push-test: refused with a throwaway-repository extension" >&2
    fail=1
fi
if [ "$(git -C "$work/own" rev-parse HEAD)" != "$before" ] ||
    [ "$(git -C "$work/own" rev-list --all --count)" != 1 ] ||
    git -C "$work/own" config --local user.name >/dev/null; then
    echo "pre-push-test: an extension's throwaway repository wrote into the pushing one" >&2
    fail=1
fi

# Real pushes to a bare repository: only what each push adds is linted.
git init -q --bare "$work/remote.git"
git clone -q "$work/remote.git" "$work/app" 2>/dev/null
mkdir -p "$work/app/.githooks/pre-push.d"
cp "$hook" "$work/app/.githooks/pre-push"
cp "$work/own/.githooks/pre-push.d/10-throwaway" "$work/app/.githooks/pre-push.d/"
git -C "$work/app" config core.hooksPath .githooks
commit() { git -C "$work/app" commit -q --allow-empty -m "$1"; }
push() { git -C "$work/app" push -q "$@" >/dev/null 2>&1; }
expect() {
    local want=$1 what=$2 got=pass
    shift 2
    push "$@" || got=refuse
    if [ "$got" != "$want" ]; then
        echo "pre-push-test: expected $want, got $got: $what" >&2
        fail=1
    fi
}
commit "fix: the first"
push origin HEAD:refs/heads/main
commit "wip: already on rc"
push --no-verify origin HEAD:refs/heads/rc
commit "revert: one"
commit "revert: two"
expect pass "two good commits onto rc, whose history has a wip: commit" origin HEAD:rc
commit "wip: a new one"
expect refuse "a wip: commit onto rc" origin HEAD:rc
git -C "$work/app" reset -q --hard HEAD~1
commit "fix: on a branch"
expect pass "a new branch whose only new commit is good" origin HEAD:refs/heads/fix-a
commit "wip: on a branch"
expect refuse "a new branch with a new wip: commit" origin HEAD:refs/heads/fix-b
if [ "$(git -C "$work/app" rev-list --all --count)" != 6 ] ||
    git -C "$work/app" config --local user.name >/dev/null; then
    echo "pre-push-test: a push's throwaway-repository extension wrote into the clone" >&2
    fail=1
fi
exit "$fail"
