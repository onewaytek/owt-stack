#!/usr/bin/env bash
# The template drift check: an app's vendored scaffolding against the owt-stack commit
# it pins.
#
#   template-drift.sh <owt-stack checkout> <app checkout> [<pinned commit>]
#
# Refuses, listing every problem:
# - a vendored file that is missing or differs from its template, byte for byte:
#   owt.just, .githooks/pre-push, rust-toolchain.toml (whose channel must be owt-stack's)
#   and .cargo/owt-audit.toml;
# - a workflow caller (.github/workflows/<name>.yml for each templates/workflows/
#   <name>.yml; ci.yml is required, the others are checked when present) that differs
#   from its template once the lines ending in `# owt:app` are dropped from both and
#   each owt-stack reusable workflow's ref is read as `@PIN`;
# - a reference to an owt-stack reusable workflow, in any workflow file, at a commit
#   other than the pinned one (when a pinned commit is given);
# - a line of templates/lints.toml missing from, or changed in, the app's Cargo.toml
#   ([lints.*] or [workspace.lints.*]);
# - a dependency the app names directly at another major than owt-stack's
#   [workspace.dependencies] (0.x counts the minor as the major), in any Cargo.toml of
#   the app outside target/.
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
rust-toolchain.toml rust-toolchain.toml
owt-audit.toml .cargo/owt-audit.toml
EOF

channel() { sed -n 's/^channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$1" 2>/dev/null | head -1; }
want=$(channel "$stack/rust-toolchain.toml")
got=$(channel "$app/rust-toolchain.toml")
if [ -n "$want" ] && [ "$got" != "$want" ]; then
    problem "rust-toolchain.toml's channel is '${got:-none}', owt-stack's is '$want'"
fi

# Workflow callers.
normalize() {
    grep -v '# owt:app[[:space:]]*$' "$1" |
        sed -E 's#(onewaytek/owt-stack/\.github/workflows/[A-Za-z0-9_.-]+)@[^[:space:]]+.*$#\1@PIN#'
}
for template in "$t"/workflows/*.yml; do
    name=$(basename "$template")
    copy=$app/.github/workflows/$name
    if [ ! -f "$copy" ]; then
        [ "$name" != ci.yml ] || problem ".github/workflows/ci.yml is missing (copy owt-stack's templates/workflows/ci.yml)"
        continue
    fi
    if ! diff -q <(normalize "$template") <(normalize "$copy") >/dev/null; then
        problem ".github/workflows/$name differs from owt-stack's templates/workflows/$name (lines ending in '# owt:app' aside):"
        diff -u <(normalize "$template") <(normalize "$copy") | sed -n '3,40p' >&2 || true
    fi
done
if [ -n "$pin" ] && [ -d "$app/.github/workflows" ]; then
    while IFS= read -r hit; do
        problem "${hit%%:*} calls owt-stack at another commit than Cargo.lock's $pin: ${hit#*:}"
    done < <(grep -HoE 'onewaytek/owt-stack/\.github/workflows/[A-Za-z0-9_.-]+@[^[:space:]]+' \
        "$app"/.github/workflows/*.yml 2>/dev/null | grep -v "@$pin\$" | sed "s#^$app/##" || true)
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
if [ -f "$app/Cargo.toml" ]; then
    have=$(lints "$app/Cargo.toml")
    while IFS= read -r line; do
        grep -qxF -- "$line" <<<"$have" || problem "Cargo.toml lacks templates/lints.toml's ${line%% *} line '${line#* }'"
    done < <(lints "$t/lints.toml")
fi

# Dependency majors: name and requirement of each direct dependency with a version.
deps() {
    awk '
        function major(v,   n) {
            sub(/^[\^=~<>[:space:]]*/, "", v)
            n = split(v, p, ".")
            return (p[1] == "0" && n > 1) ? "0." p[2] : p[1]
        }
        /^[[:space:]]*\[/ {
            s = $0; gsub(/[[:space:]]/, "", s)
            on = (s ~ /dependencies\]$/)
            table = ""
            if (s ~ /dependencies\.[A-Za-z0-9_-]+\]$/) { table = s; sub(/.*dependencies\./, "", table); sub(/\]$/, "", table) }
            next
        }
        table != "" && /^[[:space:]]*version[[:space:]]*=/ {
            if (match($0, /"[^"]+"/)) print table, major(substr($0, RSTART + 1, RLENGTH - 2))
            next
        }
        on && /^[[:space:]]*[A-Za-z0-9_-]+[[:space:]]*=/ {
            name = $0; sub(/^[[:space:]]*/, "", name); sub(/[[:space:]]*=.*/, "", name)
            rest = $0; sub(/^[^=]*=[[:space:]]*/, "", rest)
            if (rest ~ /^"/) { v = rest; gsub(/"/, "", v); sub(/[[:space:]].*/, "", v); print name, major(v) }
            else if (match(rest, /version[[:space:]]*=[[:space:]]*"[^"]+"/)) {
                v = substr(rest, RSTART, RLENGTH); sub(/^[^"]*"/, "", v); sub(/"$/, "", v); print name, major(v)
            }
        }
    ' "$1"
}
shared=$(deps "$stack/Cargo.toml")
while IFS= read -r manifest; do
    while read -r name major want; do
        problem "${manifest#"$app"/} names $name at $major, owt-stack's major is $want"
    done < <(deps "$manifest" | awk 'NR == FNR { want[$1] = $2; next } ($1 in want) && $2 != want[$1] { print $1, $2, want[$1] }' \
        <(printf '%s\n' "$shared") -)
done < <(find "$app" -name Cargo.toml -not -path '*/target/*' -not -path '*/node_modules/*' -not -path '*/.git/*' | sort)

if [ "$problems" -gt 0 ]; then
    echo "drift: $problems problem(s) against owt-stack${pin:+ at $pin}; vendor the release's templates/ (the README's \"Scaffolding\")" >&2
    exit 1
fi
echo "drift: the scaffolding matches owt-stack${pin:+ at $pin}"
