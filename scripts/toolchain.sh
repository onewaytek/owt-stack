#!/usr/bin/env bash
# The Rust toolchain standard: the rustc in the newest registry.access.redhat.com/hi/rust:1.
#
# rust-toolchain.toml (and its copy, templates/rust-toolchain.toml) records that image as
# a `# image: name:tag@sha256:...` line, and its `channel` is the image's rustc. The
# rustc is read from the image's config in the registry (its RUST_VERSION), so nothing is
# pulled or run: no container runtime, only curl.
#
#   toolchain.sh image-rustc <name:tag@sha256:digest>
#       print the image's rustc version
#   toolchain.sh sync [<owt-stack>]
#       set `channel` in rust-toolchain.toml and templates/rust-toolchain.toml to the
#       rustc of the recorded image (the Renovate postUpgradeTask: a digest bump moves
#       the channel in the same pull request); a held channel stays
#   toolchain.sh check [<owt-stack>]
#       refuse a channel that differs from the recorded image's rustc, or a templates/
#       copy that differs from the root file; a held channel passes with a warning
#   toolchain.sh dockerfile <rust-toolchain.toml> <Dockerfile>...
#       an app's check: every `FROM registry.access.redhat.com/hi/rust:<tag>@sha256:...`
#       builds with the channel, unless the app holds it
#   toolchain.sh hold <rust-toolchain.toml>
#       print `<channel> <reason>` for a valid hold line, nothing for none; refuse a
#       hold line that has no reason or names no card
#
# A hold is `# hold: <channel> because <reason> (card <id>)` in rust-toolchain.toml: a
# repository whose update to the newest rustc causes trouble keeps an older channel and
# says why. OWT_REGISTRY_URL replaces https://<registry host> (tests read a directory
# through file://). Bash 3.2, sed, grep and curl.
set -euo pipefail

usage() { sed -n '2,/^set -e/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2; exit 2; }
die() { echo "toolchain: $*" >&2; exit 1; }
warn() { echo "::warning::toolchain: $*" >&2; }

channel_of() { sed -n 's/^channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$1" | head -1; }
image_of() { sed -n 's/^#[[:space:]]*image:[[:space:]]*\([^[:space:]]*@sha256:[a-f0-9]\{64\}\).*/\1/p' "$1" | head -1; }

# The rustc of name:tag@sha256:digest, from the registry.
image_rustc() {
    local ref=$1 host rest name digest base tmp amd cfg v
    case $ref in *@sha256:*) ;; *) die "$ref is not name:tag@sha256:digest" ;; esac
    host=${ref%%/*}; rest=${ref#*/}; name=${rest%%@*}; name=${name%:*}; digest=${ref##*@}
    base=${OWT_REGISTRY_URL:-https://$host}/v2/$name
    get() { curl -fsSL --retry 3 --retry-delay 2 -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json' "$1" | tr -d '\n\t' | sed 's/  */ /g'; }
    tmp=$(get "$base/manifests/$digest") || die "no manifest for $ref"
    case $tmp in
    *'"manifests"'*)
        # An index: the linux/amd64 entry's manifest.
        amd=$(printf '%s' "$tmp" | sed 's/},[[:space:]]*{/}\n{/g' | grep '"architecture"[[:space:]]*:[[:space:]]*"amd64"' |
            sed -n 's/.*"digest"[[:space:]]*:[[:space:]]*"\(sha256:[a-f0-9]*\)".*/\1/p' | head -1)
        [ -n "$amd" ] || die "$ref has no linux/amd64 manifest"
        tmp=$(get "$base/manifests/$amd") || die "no manifest $amd for $ref"
        ;;
    esac
    cfg=$(printf '%s' "$tmp" | sed -n 's/.*"config"[[:space:]]*:[[:space:]]*{[^}]*"digest"[[:space:]]*:[[:space:]]*"\(sha256:[a-f0-9]*\)".*/\1/p')
    [ -n "$cfg" ] || die "$ref names no config"
    tmp=$(get "$base/blobs/$cfg") || die "no config $cfg for $ref"
    v=$(printf '%s' "$tmp" | sed -n 's/.*"RUST_VERSION=\([0-9][^"]*\)".*/\1/p')
    [ -n "$v" ] || die "$ref's config has no RUST_VERSION"
    printf '%s\n' "$v"
}

# The hold of a rust-toolchain.toml: `<channel> <reason>`, empty for none; fails for a
# hold line that is not `# hold: <channel> because <reason> (card <id>)`.
hold_of() {
    local f=$1 lines n line
    lines=$(grep -E '^#[[:space:]]*hold:' "$f" || true)
    [ -n "$lines" ] || return 0
    n=$(printf '%s\n' "$lines" | wc -l)
    [ "$n" -eq 1 ] || { echo "toolchain: $f has $n hold lines; keep one" >&2; return 1; }
    line=$lines
    if [[ $line =~ ^#[[:space:]]*hold:[[:space:]]+([^[:space:]]+)[[:space:]]+because[[:space:]]+([^[:space:]].*)[[:space:]]+\(card[[:space:]]+([0-9]+)\)[[:space:]]*$ ]]; then
        printf '%s %s (card %s)\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"
    else
        echo "toolchain: $f's hold line has no reason or card: write '# hold: <channel> because <reason> (card <id>)' (got: $line)" >&2
        return 1
    fi
}

# Sets $channel, $held (the hold's channel or empty) and $reason for a toolchain file.
load() {
    local f=$1 h
    [ -f "$f" ] || die "$f is missing"
    channel=$(channel_of "$f")
    [ -n "$channel" ] || die "$f has no channel"
    h=$(hold_of "$f") || exit 1
    held=${h%% *}; reason=${h#* }
    [ -n "$h" ] || { held=; reason=; }
    if [ -n "$held" ] && [ "$held" != "$channel" ]; then
        die "$f holds $held but its channel is $channel: they must name the same channel"
    fi
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
image-rustc)
    [ $# -eq 1 ] || usage
    image_rustc "$1"
    ;;
hold)
    [ $# -eq 1 ] || usage
    hold_of "$1"
    ;;
sync)
    root=${1:-.}
    f=$root/rust-toolchain.toml
    load "$f"
    image=$(image_of "$f")
    [ -n "$image" ] || die "$f has no '# image: name:tag@sha256:...' line"
    want=$(image_rustc "$image")
    if [ -n "$held" ]; then
        warn "$f holds channel $held ($reason); the image ships $want and the channel stays"
        exit 0
    fi
    for t in "$f" "$root/templates/rust-toolchain.toml"; do
        [ -f "$t" ] || continue
        sed "s/^channel\([[:space:]]*=[[:space:]]*\)\"[^\"]*\"/channel\1\"$want\"/" "$t" >"$t.sync" && cat "$t.sync" >"$t" && rm "$t.sync"
    done
    echo "toolchain: channel is $want ($image)"
    ;;
check)
    root=${1:-.}
    f=$root/rust-toolchain.toml
    load "$f"
    image=$(image_of "$f")
    [ -n "$image" ] || die "$f has no '# image: name:tag@sha256:...' line naming the hi/rust image whose rustc is the channel"
    want=$(image_rustc "$image")
    if [ -f "$root/templates/rust-toolchain.toml" ] && [ "$(cat "$f")" != "$(cat "$root/templates/rust-toolchain.toml")" ]; then
        die "templates/rust-toolchain.toml differs from rust-toolchain.toml: run scripts/toolchain.sh sync and copy the file over the template"
    fi
    if [ -n "$held" ]; then
        warn "$f holds channel $held while the image ships $want: $reason"
    elif [ "$channel" != "$want" ]; then
        die "rust-toolchain.toml's channel is $channel but the recorded image ($image) ships rustc $want: run scripts/toolchain.sh sync (a Renovate pull request does it), or hold the channel with '# hold: $channel because <reason> (card <id>)'"
    fi
    echo "toolchain: channel $channel, image rustc $want"
    ;;
dockerfile)
    [ $# -ge 2 ] || usage
    tc=$1; shift
    load "$tc"
    bad=0
    for d in "$@"; do
        [ -f "$d" ] || die "$d is missing"
        refs=$(sed -n 's/^[Ff][Rr][Oo][Mm][[:space:]]\{1,\}\(--[^[:space:]]*[[:space:]]\{1,\}\)*\(registry\.access\.redhat\.com\/hi\/rust:[^@[:space:]]*@sha256:[a-f0-9]\{64\}\).*/\2/p' "$d")
        for ref in $refs; do
            want=$(image_rustc "$ref")
            if [ "$want" = "$channel" ]; then
                echo "toolchain: $d builds with rustc $want, the channel"
            elif [ -n "$held" ]; then
                warn "$d builds with rustc $want while $tc holds channel $held: $reason"
            else
                echo "::error::toolchain: $d builds FROM $ref, whose rustc is $want, but the channel is $channel: adopt the owt-stack release that carries channel $want (its rust-toolchain.toml and Dockerfile builder move together), or hold the channel with '# hold: $channel because <reason> (card <id>)'" >&2
                bad=1
            fi
        done
    done
    exit "$bad"
    ;;
*) usage ;;
esac
