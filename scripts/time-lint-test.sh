#!/usr/bin/env bash
# templates/time-lint against a scratch repository: each rule finds what it should and
# passes what it should not, and the baseline ratchets (more fails, fewer fails until
# lowered, `--update` writes it and removes it when empty, no baseline means zero).
# `just templates` runs it; bash 3.2, git, awk, with GNU or BSD tools.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fails=0
fail() { echo "FAIL: $*" >&2; fails=$((fails + 1)); }

cd "$work"
git init -q .
mkdir -p scripts migrations src target
cp "$here/templates/time-lint" scripts/time-lint

# Each line that must be found ends with the rule's name: `/* rule */` in SQL, a trailing
# `// rule` in Rust. The SQL lines that must pass end in `-- ok`.
cat >migrations/0001_init.sql <<'SQL'
CREATE TABLE a (
    at timestamptz NOT NULL,                       -- ok
    t2 timestamp with time zone,                   -- ok
    t3 timestamp(3) with time zone,                -- ok
    created_timestamp text,                        -- ok
    naive timestamp NOT NULL,                      /* naive-timestamp */
    naive2 timestamp without time zone,            /* naive-timestamp */
    tz timetz                                      /* timetz */
);
SELECT current_date;                               /* session-date */
SELECT localtimestamp;                             /* session-date */
SELECT now()::date;                                /* date-cast */
SELECT (now() AT TIME ZONE 'UTC')::date;           -- ok
SELECT $1::date, '2027-03-14'::date;               -- ok
SELECT date_trunc('day', at) FROM a;               /* date-trunc */
SELECT date_trunc('day', at, 'America/Chicago');   -- ok
SELECT extract(dow FROM at) FROM a;                /* extract */
SELECT extract(epoch FROM at) FROM a;              -- ok
SELECT to_char(at, 'YYYY') FROM a;                 /* extract */
SELECT at + interval '30 days' FROM a;             /* day-interval */
SELECT at + interval '30 minutes' FROM a;          -- ok
SELECT current_date; -- time-lint: allow a fixture
-- SELECT current_date in a comment line
SELECT 1; -- current_date after the comment marker
SQL
cat >src/lib.rs <<'RS'
use owt_time::fmt::date;
fn f(current_date: Date) {}
let current_date = today();
x.current_date();
let s = Show::Date;
let t = jiff::Timestamp::MIN;
let u = convert::timestamp(at);
let v = text::date(t, &zone);
let d = time::macros::date!(2026 - 10 - 14);
let e = macros::date ! (2026 - 10 - 14);
// SELECT current_date in a comment
let q = "SELECT current_date"; // session-date
let r = "SELECT created_at::date FROM a"; // date-cast
let w = "SELECT created_at::timestamp FROM a"; // naive-timestamp
#[expect(clippy::disallowed_methods, reason = "time baseline: adopted with the lint")] // clippy-baseline
#[expect(clippy::disallowed_methods, reason = "bookkeeping instant")]
#[expect( // clippy-baseline
    clippy::disallowed_methods,
    reason = "time baseline: a wrapped attribute over two lines"
)]
#[expect( // clippy-baseline
    clippy::disallowed_methods,
    reason = "time baseline: a wrapped attribute over three lines, and a reason that goes on"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "bookkeeping instant, wrapped and not a baseline"
)]
#[allow(dead_code)]
let z = "SELECT now()::date"; // time-lint: allow a fixture
RS
cp migrations/0001_init.sql target/ignored.sql
# Tracked is staged: the lint reads `git ls-files`, so no commit (and no identity) is needed.
git add -A
cp migrations/0001_init.sql "$work/0001_init.sql.orig"

out=$(bash scripts/time-lint 2>&1) && fail "no baseline: findings should fail"
# Each marked line found once per marker, and nothing else.
want=$( (grep -n '/\* [a-z-]* \*/' migrations/0001_init.sql | sed -E 's#^([0-9]+):.*/\* ([a-z-]*) \*/.*#migrations/0001_init.sql:\1: \2#'
    grep -n '// [a-z-]*$' src/lib.rs | grep -v '^[0-9]*://' | sed -E 's#^([0-9]+):.*// ([a-z-]*)$#src/lib.rs:\1: \2#') | sort)
got=$(printf '%s\n' "$out" | grep -E '^(migrations|src)/' | sed -E 's#^([^:]*:[0-9]+: [a-z-]+):.*#\1#' | sort)
if [ "$want" != "$got" ]; then
    fail "findings differ from the markers:"
    diff -u <(printf '%s\n' "$want") <(printf '%s\n' "$got") >&2 || true
fi
printf '%s\n' "$out" | grep -q '^target/' && fail "target/ was read"

bash scripts/time-lint --update >/dev/null || fail "--update failed"
[ -f .time-lint-baseline ] || fail "--update wrote no baseline"
grep -qx "$(printf '%s\n' "$want" | grep -c '^migrations') migrations/0001_init.sql" .time-lint-baseline ||
    fail "baseline count for the migration: $(cat .time-lint-baseline)"
bash scripts/time-lint >/dev/null 2>&1 || fail "at the baseline: should pass"

# One more finding fails, and names the file.
echo 'SELECT current_date;' >>migrations/0001_init.sql
out=$(bash scripts/time-lint 2>&1) && fail "over the baseline: should fail"
printf '%s\n' "$out" | grep -q 'migrations/0001_init.sql has .* its baseline' || fail "over: no message: $out"
cp "$work/0001_init.sql.orig" migrations/0001_init.sql

# A new file starts at zero.
echo 'SELECT current_date;' >migrations/0002_more.sql
git add migrations/0002_more.sql
bash scripts/time-lint >/dev/null 2>&1 && fail "a new file's finding should fail"
git rm -q -f migrations/0002_more.sql

# One fewer fails until the baseline is lowered.
grep -v 'SELECT localtimestamp' migrations/0001_init.sql >m && mv m migrations/0001_init.sql
out=$(bash scripts/time-lint 2>&1) && fail "under the baseline: should fail until lowered"
printf '%s\n' "$out" | grep -q 'lower it' || fail "under: no message: $out"
bash scripts/time-lint --update >/dev/null
bash scripts/time-lint >/dev/null 2>&1 || fail "after lowering: should pass"

# Nothing left: --update removes the baseline, and the clean tree passes.
printf 'SELECT 1;\n' >migrations/0001_init.sql
printf 'fn main() {}\n' >src/lib.rs
bash scripts/time-lint --update >/dev/null
[ ! -e .time-lint-baseline ] || fail "--update kept an empty baseline"
bash scripts/time-lint >/dev/null 2>&1 || fail "clean tree: should pass"
bash scripts/time-lint --bogus >/dev/null 2>&1 && fail "an unknown flag should fail"

if [ "$fails" -gt 0 ]; then
    echo "time-lint-test: $fails failure(s)" >&2
    exit 1
fi
echo "time-lint-test: ok"
