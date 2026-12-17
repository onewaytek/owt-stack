#!/usr/bin/env bash
# The template drift check: an app's vendored scaffolding against the owt-stack commit
# it pins.
#
#   template-drift.sh <owt-stack checkout> <app checkout> [<pinned commit>]
#
# Refuses, listing every problem:
# - a vendored file that is missing or differs from its template, byte for byte:
#   owt.just, .githooks/pre-push, rust-toolchain.toml (whose channel must be owt-stack's,
#   unless the app holds an older one with a reason: scripts/toolchain.sh),
#   .cargo/owt-audit.toml and scripts/time-lint;
# - a `path = "..."` of templates/clippy.toml's disallowed methods missing from the app's
#   clippy.toml (or .clippy.toml), which may hold more of its own;
# - a workflow caller (.github/workflows/<name>.yml, or <name>.yaml, for each
#   templates/workflows/<name>.yml; ci.yml is required, the others are checked when
#   present) that differs
#   from its template once the lines ending in `# owt:app` are dropped from both and
#   each owt-stack reusable workflow's ref is read as `@PIN`;
# - a reference to an owt-stack reusable workflow, in any workflow file (*.yml and
#   *.yaml), at a commit
#   other than the pinned one (when a pinned commit is given);
# - a line of templates/lints.toml missing from, or changed in, the app's Cargo.toml
#   ([lints.*] or [workspace.lints.*]);
# - a `[profile.dev.package.NAME]` section of templates/crypto-profile.toml, for a NAME
#   in the app's Cargo.lock, missing from the app's Cargo.toml or without the same
#   `opt-level`;
# - a group-level allow (`all`, `pedantic`, `correctness`, `suspicious`, `style`,
#   `complexity`, `perf`, `cargo`, `nursery`, `restriction`; rust's `warnings`) in any
#   lint table of the app: extras allow single lints, each with why;
# - in a workspace whose root declares [workspace.lints.*], a member crate (a manifest
#   with [package]) without `[lints] workspace = true`, which builds with no lints;
# - a dependency the app names directly at another major than owt-stack's
#   [workspace.dependencies] (0.x counts the minor as the major), in any Cargo.toml of
#   the app outside target/; a renamed dependency (`package = "..."`) counts as the
#   package it names;
# - a crate (a manifest with [package]) beside a migrations/ directory whose build.rs
#   is missing or does not print `cargo:rerun-if-changed=migrations`
#   (templates/build.rs).
#
# rust-ci.yml's `template-drift` step and owt.just's `drift` recipe run it from
# owt-stack at the commit the app's Cargo.lock pins. Bash 3.2 (macOS's), git, awk, diff
# and find.
set -euo pipefail

stack=${1:?usage: template-drift.sh <owt-stack> <app> [<commit>]}
app=${2:?usage: template-drift.sh <owt-stack> <app> [<commit>]}
pin=${3:-}
t=$stack/templates
problems=0
problem() { echo "drift: $*" >&2; problems=$((problems + 1)); }

# Vendored verbatim.
while read -r template copy; do
    if [ ! -f "$app/$copy" ]; then
        problem "$copy is missing (copy owt-stack's templates/$template)"
    elif ! diff -q "$t/$template" "$app/$copy" >/dev/null; then
        problem "$copy differs from owt-stack's templates/$template:"
        diff -u "$t/$template" "$app/$copy" | sed -n '3,40p' >&2 || true
    fi
done <<'EOF'
owt.just owt.just
githooks/pre-push .githooks/pre-push
owt-audit.toml .cargo/owt-audit.toml
time-lint scripts/time-lint
EOF

# clippy.toml: every disallowed method of the template, by its path.
clippy=$app/clippy.toml
[ -f "$clippy" ] || [ ! -f "$app/.clippy.toml" ] || clippy=$app/.clippy.toml
if [ -f "$t/clippy.toml" ]; then
    paths() { [ -f "$1" ] || return 0; grep -oE 'path[[:space:]]*=[[:space:]]*"[^"]+"' "$1" | sed -E 's/.*"([^"]+)"/\1/'; }
    have=$(paths "$clippy")
    while IFS= read -r p; do
        [ -n "$p" ] || continue
        grep -qxF -- "$p" <<<"$have" ||
            problem "${clippy#"$app"/} lacks templates/clippy.toml's disallowed method '$p' (copy its entry)"
    done < <(paths "$t/clippy.toml")
fi

# rust-toolchain.toml: verbatim, and its channel owt-stack's, unless the app holds an
# older one with `# hold: <channel> because <reason> (card <id>)` (scripts/toolchain.sh):
# then the file is the template's but for its channel, image and hold lines, and the
# warning names the reason. A hold without a reason, for another channel than the file's,
# or on the channel owt-stack already carries, is refused.
channel() { [ -f "$1" ] || return 0; sed -n 's/^channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$1" | head -1; }
want=$(channel "$stack/rust-toolchain.toml")
got=$(channel "$app/rust-toolchain.toml")
tc=$app/rust-toolchain.toml
if [ ! -f "$tc" ]; then
    problem "rust-toolchain.toml is missing (copy owt-stack's templates/rust-toolchain.toml)"
else
    held=
    if ! held=$(bash "$stack/scripts/toolchain.sh" hold "$tc" 2>&1); then
        problem "${held#toolchain: }"
        held=bad
    fi
    unheld() { grep -vE '^(channel[[:space:]]*=|#[[:space:]]*(image|hold):)' "$1"; }
    if [ -z "$held" ]; then
        if ! diff -q "$t/rust-toolchain.toml" "$tc" >/dev/null; then
            problem "rust-toolchain.toml differs from owt-stack's templates/rust-toolchain.toml:"
            diff -u "$t/rust-toolchain.toml" "$tc" | sed -n '3,40p' >&2 || true
        fi
        if [ -n "$want" ] && [ "$got" != "$want" ]; then
            problem "rust-toolchain.toml's channel is '${got:-none}', owt-stack's is '$want'"
        fi
    elif [ "$held" != bad ]; then
        if ! diff -q <(unheld "$t/rust-toolchain.toml") <(unheld "$tc") >/dev/null; then
            problem "rust-toolchain.toml differs from owt-stack's templates/rust-toolchain.toml beyond its channel, image and hold lines"
        fi
        if [ "$got" != "${held%% *}" ]; then
            problem "rust-toolchain.toml holds ${held%% *} but its channel is '${got:-none}'"
        elif [ "$got" = "$want" ]; then
            problem "rust-toolchain.toml holds channel $got, which is owt-stack's: remove the hold line"
        else
            echo "::warning::drift: rust-toolchain.toml holds channel $got, owt-stack's is '$want': ${held#* }" >&2
        fi
    fi
fi

# Workflow callers.
normalize() {
    grep -v '# owt:app[[:space:]]*$' "$1" |
        sed -E 's#(onewaytek/owt-stack/\.github/workflows/[A-Za-z0-9_.-]+)@[^[:space:]]+.*$#\1@PIN#'
}
for template in "$t"/workflows/*.yml; do
    name=$(basename "$template")
    copy=$app/.github/workflows/$name
    [ -f "$copy" ] || [ ! -f "${copy%.yml}.yaml" ] || { copy=${copy%.yml}.yaml; name=${name%.yml}.yaml; }
    if [ ! -f "$copy" ]; then
        [ "$name" != ci.yml ] || problem ".github/workflows/ci.yml is missing (copy owt-stack's templates/workflows/ci.yml)"
        continue
    fi
    if ! diff -q <(normalize "$template") <(normalize "$copy") >/dev/null; then
        problem ".github/workflows/$name differs from owt-stack's templates/workflows/$(basename "$template") (lines ending in '# owt:app' aside):"
        diff -u <(normalize "$template") <(normalize "$copy") | sed -n '3,40p' >&2 || true
    fi
done
if [ -n "$pin" ] && [ -d "$app/.github/workflows" ]; then
    while IFS= read -r hit; do
        problem "${hit%%:*} calls owt-stack at another commit than Cargo.lock's $pin: ${hit#*:}"
    done < <(grep -HoE 'onewaytek/owt-stack/\.github/workflows/[A-Za-z0-9_.-]+@[^[:space:]]+' \
        "$app"/.github/workflows/*.yml "$app"/.github/workflows/*.yaml 2>/dev/null | grep -v "@$pin\$" | sed "s#^$app/##" || true)
fi

# The lint table: `key = value` lines per section, whitespace collapsed.
lints() {
    awk '
        /^[[:space:]]*\[/ {
            s = $0; gsub(/[[:space:]]/, "", s); sub(/^\[workspace\./, "[", s); sec = s; next
        }
        sec ~ /^\[lints\./ && /^[[:space:]]*[A-Za-z_]/ {
            l = $0; sub(/[[:space:]]*#.*/, "", l); gsub(/[[:space:]]+/, " ", l); sub(/ $/, "", l)
            print sec " " l
        }
    ' "$1"
}
manifests=$(find "$app" -name Cargo.toml -not -path '*/target/*' -not -path '*/node_modules/*' -not -path '*/.git/*' | sort)
if [ -f "$app/Cargo.toml" ]; then
    have=$(lints "$app/Cargo.toml")
    while IFS= read -r line; do
        grep -qxF -- "$line" <<<"$have" || problem "Cargo.toml lacks templates/lints.toml's ${line%% *} line '${line#* }'"
    done < <(lints "$t/lints.toml")
fi

# The crypto profile: `opt-level` per `[profile.dev.package.NAME]`, as "NAME LEVEL" lines.
profiles() {
    awk '
        /^[[:space:]]*\[/ {
            s = $0; gsub(/[[:space:]]/, "", s); name = ""
            if (s ~ /^\[profile\.dev\.package\.[^.\]]+\]$/) { name = s; sub(/^\[profile\.dev\.package\./, "", name); sub(/\]$/, "", name) }
            next
        }
        name != "" && /^[[:space:]]*opt-level[[:space:]]*=/ { v = $0; sub(/[[:space:]]*#.*/, "", v); sub(/^[^=]*=[[:space:]]*/, "", v); print name, v }
    ' "$1"
}
if [ -f "$app/Cargo.toml" ] && [ -f "$app/Cargo.lock" ]; then
    locked=$(sed -n 's/^name = "\(.*\)"$/\1/p' "$app/Cargo.lock")
    have=$(profiles "$app/Cargo.toml")
    while read -r name level; do
        grep -qxF -- "$name" <<<"$locked" || continue
        grep -qxF -- "$name $level" <<<"$have" ||
            problem "Cargo.toml lacks templates/crypto-profile.toml's [profile.dev.package.$name] opt-level = $level"
    done < <(profiles "$t/crypto-profile.toml")
fi

# Group-level allows, in every manifest's lint tables.
groups='all|pedantic|correctness|suspicious|style|complexity|perf|cargo|nursery|restriction|warnings'
while IFS= read -r manifest; do
    while IFS= read -r line; do
        problem "${manifest#"$app"/} allows a whole lint group: ${line#* } (allow single lints, each with why)"
    done < <(lints "$manifest" | grep -E "^\[lints\.[a-z]+\] ($groups) = (\"allow\"|\{.*level = \"allow\")" || true)
done <<<"$manifests"

# Member crates inherit the workspace's lints only with `[lints] workspace = true`.
if [ -f "$app/Cargo.toml" ] && grep -qE '^[[:space:]]*\[[[:space:]]*workspace\.lints\.' "$app/Cargo.toml"; then
    # The root's [workspace] `exclude` entries, one per line.
    excluded=$(awk '
        /^[[:space:]]*\[/ { s = $0; gsub(/[[:space:]]/, "", s); ws = (s == "[workspace]"); next }
        ws && /^[[:space:]]*exclude[[:space:]]*=/ { on = 1 }
        on { l = $0; while (match(l, /"[^"]*"/)) { print substr(l, RSTART + 1, RLENGTH - 2); l = substr(l, RSTART + RLENGTH) } }
        on && /\]/ { on = 0 }
    ' "$app/Cargo.toml")
    while IFS= read -r manifest; do
        # Not a member: a manifest of its own workspace, or under an `exclude` entry.
        if [ "$manifest" != "$app/Cargo.toml" ] && grep -qE '^[[:space:]]*\[[[:space:]]*workspace[[:space:]]*\]' "$manifest"; then
            continue
        fi
        rel=${manifest#"$app"/}
        skip=
        while IFS= read -r dir; do
            [ -n "$dir" ] && case "$rel" in "${dir%/}"/*) skip=1 ;; esac
        done <<<"$excluded"
        [ -z "$skip" ] || continue
        awk '
            /^[[:space:]]*\[/ { s = $0; gsub(/[[:space:]]/, "", s); sec = s; if (s == "[package]") pkg = 1; next }
            sec == "[lints]" && /^[[:space:]]*workspace[[:space:]]*=[[:space:]]*true/ { ok = 1 }
            sec == "" && /^[[:space:]]*lints\.workspace[[:space:]]*=[[:space:]]*true/ { ok = 1 }
            END { exit (pkg && !ok) ? 1 : 0 }
        ' "$manifest" || problem "${manifest#"$app"/} lacks '[lints] workspace = true': the crate builds without the workspace's lints"
    done <<<"$manifests"
fi

# A crate with a migrations/ directory (which `sqlx::migrate!()` embeds when it
# compiles) reruns its build when the directory changes.
while IFS= read -r manifest; do
    [ -n "$manifest" ] || continue
    dir=$(dirname "$manifest")
    [ -d "$dir/migrations" ] && grep -qE '^[[:space:]]*\[[[:space:]]*package[[:space:]]*\]' "$manifest" || continue
    rel=${dir#"$app"}; rel=${rel#/}; rel=${rel:+$rel/}
    if [ ! -f "$dir/build.rs" ]; then
        problem "${rel}build.rs is missing: ${rel}migrations/ needs a rerun trigger (copy owt-stack's templates/build.rs)"
    elif ! grep -qE 'cargo::?rerun-if-changed=migrations"' "$dir/build.rs"; then
        problem "${rel}build.rs does not print 'cargo:rerun-if-changed=migrations' (see owt-stack's templates/build.rs)"
    fi
done <<<"$manifests"

# Dependency majors: package and requirement of each direct dependency with a version
# (a renamed one, `package = "..."`, under the package it names).
deps() {
    awk '
        function major(v,   n) {
            sub(/^[\^=~<>[:space:]]*/, "", v)
            n = split(v, p, ".")
            return (p[1] == "0" && n > 1) ? "0." p[2] : p[1]
        }
        function quoted(s, key) {
            if (!match(s, key "[[:space:]]*=[[:space:]]*\"[^\"]+\"")) return ""
            s = substr(s, RSTART, RLENGTH); sub(/^[^"]*"/, "", s); sub(/"$/, "", s); return s
        }
        function flush() { if (table != "" && tver != "") print (tpkg != "" ? tpkg : table), major(tver); table = ""; tver = ""; tpkg = "" }
        /^[[:space:]]*\[/ {
            flush()
            s = $0; gsub(/[[:space:]]/, "", s)
            on = (s ~ /dependencies\]$/)
            if (s ~ /dependencies\.[A-Za-z0-9_-]+\]$/) { table = s; sub(/.*dependencies\./, "", table); sub(/\]$/, "", table) }
            next
        }
        table != "" && /^[[:space:]]*version[[:space:]]*=/ { tver = quoted($0, "version"); next }
        table != "" && /^[[:space:]]*package[[:space:]]*=/ { tpkg = quoted($0, "package"); next }
        on && /^[[:space:]]*[A-Za-z0-9_-]+[[:space:]]*=/ {
            name = $0; sub(/^[[:space:]]*/, "", name); sub(/[[:space:]]*=.*/, "", name)
            rest = $0; sub(/^[^=]*=[[:space:]]*/, "", rest)
            if (rest ~ /^"/) { v = rest; gsub(/"/, "", v); sub(/[[:space:]].*/, "", v); print name, major(v) }
            else if ((v = quoted(rest, "version")) != "") {
                pkg = quoted(rest, "package"); print (pkg != "" ? pkg : name), major(v)
            }
        }
        END { flush() }
    ' "$1"
}
shared=$(deps "$stack/Cargo.toml")
while IFS= read -r manifest; do
    while read -r name major want; do
        problem "${manifest#"$app"/} names $name at $major, owt-stack's major is $want"
    done < <(deps "$manifest" | awk 'NR == FNR { want[$1] = $2; next } ($1 in want) && $2 != want[$1] { print $1, $2, want[$1] }' \
        <(printf '%s\n' "$shared") -)
done <<<"$manifests"

if [ "$problems" -gt 0 ]; then
    echo "drift: $problems problem(s) against owt-stack${pin:+ at $pin}; vendor the release's templates/ (the README's \"Scaffolding\")" >&2
    exit 1
fi
echo "drift: the scaffolding matches owt-stack${pin:+ at $pin}"
