#!/usr/bin/env bash
# scripts/toolchain.sh against a stand-in registry (a directory read through file://, so
# no network): the rustc of an image digest is read from its config; `sync` writes it
# to both rust-toolchain.toml files (what the Renovate postUpgradeTask runs); `check`
# passes a matching channel, refuses a mismatched one naming both versions and the fix,
# passes a held one with a warning and refuses a hold without a reason; `dockerfile`
# does the same for an app's hi/rust FROM line. `just templates` runs it; bash 3.2, sed,
# grep, diff and curl.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
tool=$here/scripts/toolchain.sh
fx=$here/scripts/fixtures/toolchain
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fails=0
rep() { local s= i; for ((i = 0; i < 64; i++)); do s+=$2; done; printf "%s" "$s"; }
idx=sha256:$(rep x a) amd=sha256:$(rep x b) arm=sha256:$(rep x c) cfg=sha256:$(rep x e)
dig=sha256:$(rep x d)
image=registry.access.redhat.com/hi/rust:1@$dig

# The registry: an index of two platforms, the amd64 manifest, and its config.
reg=$work/registry/v2/hi/rust
mkdir -p "$reg/manifests" "$reg/blobs"
cat >"$reg/manifests/$dig" <<JSON
{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[
 {"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"$arm","size":5557,"platform":{"architecture":"arm64","os":"linux"}},
 {"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"$amd","size":5557,"platform":{"architecture":"amd64","os":"linux"}}]}
JSON
echo "{\"schemaVersion\":2,\"config\":{\"digest\":\"$cfg\",\"size\":9},\"layers\":[]}" >"$reg/manifests/$amd"
echo '{"config":{"Labels":{"version":"1.100.1"},"Env":["PATH=/usr/bin","RUST_VERSION=1.100.1"]}}' >"$reg/blobs/$cfg"
export OWT_REGISTRY_URL=file://$work/registry

# run <name> <want: pass|fail> <stderr must contain...> -- command...
run() {
    local what=$1 want=$2 contains=$3 got=pass
    shift 3
    bash "$@" >"$work/out" 2>"$work/err" || got=fail
    if [ "$got" != "$want" ]; then
        echo "FAIL $what: want $want, got $got"; sed 's/^/     /' "$work/err"; fails=$((fails + 1)); return
    fi
    local s
    for s in $contains; do
        grep -qF -- "${s//_/ }" "$work/err" "$work/out" || { echo "FAIL $what: no '${s//_/ }' in its output"; sed 's/^/     /' "$work/err"; fails=$((fails + 1)); return; }
    done
    echo "ok   $what"
}

# A repository with both toolchain files at a channel, naming the image.
repo() {
    rm -rf "$work/r"; mkdir -p "$work/r/templates"
    { echo "# image: $image"; echo "# the toolchain"; printf '[toolchain]\nchannel = "%s"\ncomponents = ["clippy"]\n' "$1"; } >"$work/r/rust-toolchain.toml"
    cp "$work/r/rust-toolchain.toml" "$work/r/templates/rust-toolchain.toml"
}
hold() { echo "$1" >>"$work/r/rust-toolchain.toml"; echo "$1" >>"$work/r/templates/rust-toolchain.toml"; }

got=$(OWT_REGISTRY_URL=$OWT_REGISTRY_URL bash "$tool" image-rustc "$image" 2>/dev/null || true)
if [ "$got" = 1.100.1 ]; then echo "ok   image-rustc reads RUST_VERSION from the amd64 config"; else echo "FAIL image-rustc: got '$got'"; fails=$((fails + 1)); fi
run "image-rustc refuses a digest the registry lacks" fail "no_manifest" "$tool" image-rustc "registry.access.redhat.com/hi/rust:1@sha256:$(rep x f)"

# Criterion 2: the postUpgradeTask's script writes the image's rustc to both files.
repo 1.100.0
run "sync runs" pass "" "$tool" sync "$work/r"
for f in rust-toolchain.toml templates/rust-toolchain.toml; do
    grep -qx 'channel = "1.100.1"' "$work/r/$f" && echo "ok   sync wrote 1.100.1 to $f" || { echo "FAIL sync left $f at $(grep ^channel "$work/r/$f")"; fails=$((fails + 1)); }
done
cp -r "$work/r" "$work/r2"; bash "$tool" sync "$work/r" 2>/dev/null; same() { [ "$(cat "$1/rust-toolchain.toml" "$1/templates/rust-toolchain.toml")" = "$(cat "$2/rust-toolchain.toml" "$2/templates/rust-toolchain.toml")" ]; }
same "$work/r" "$work/r2" && echo "ok   sync of a current channel changes nothing" || { echo "FAIL sync is not idempotent"; fails=$((fails + 1)); }
repo 1.100.0; hold '# hold: 1.100.0 because a lint breaks the build (card 7)'
run "sync leaves a held channel" pass "holds" "$tool" sync "$work/r"
grep -qx 'channel = "1.100.0"' "$work/r/rust-toolchain.toml" && echo "ok   sync kept the held channel" || { echo "FAIL sync moved a held channel"; fails=$((fails + 1)); }

# Criteria 3 and 4.
repo 1.100.1
run "check passes a matching channel" pass "" "$tool" check "$work/r"
repo 1.100.0
run "check refuses a mismatched channel, naming both versions and the fix" fail "1.100.0 1.100.1 toolchain.sh_sync" "$tool" check "$work/r"
repo 1.100.1; echo '# extra' >>"$work/r/templates/rust-toolchain.toml"
run "check refuses a template that differs" fail "templates/rust-toolchain.toml" "$tool" check "$work/r"
repo 1.100.0; hold '# hold: 1.100.0 because a lint breaks the build (card 7)'
run "check passes a held channel with a warning naming the reason" pass "warning a_lint_breaks_the_build" "$tool" check "$work/r"
repo 1.100.0; hold '# hold: 1.100.0'
run "check refuses a hold without a reason" fail "reason" "$tool" check "$work/r"
repo 1.100.0; hold '# hold: 1.100.0 because  (card 7)'
run "check refuses a hold with an empty reason" fail "reason" "$tool" check "$work/r"
repo 1.100.0; hold '# hold: 1.100.0 because it breaks'
run "check refuses a hold without a card" fail "reason" "$tool" check "$work/r"
repo 1.100.0; hold '# hold: 1.99.0 because it breaks (card 7)'
run "check refuses a hold for another channel than the file's" fail "1.99.0 1.100.0" "$tool" check "$work/r"
repo 1.100.1; sed '/^# image:/d' "$work/r/rust-toolchain.toml" >"$work/r/x" && mv "$work/r/x" "$work/r/rust-toolchain.toml"
run "check refuses a file that names no image" fail "# image:" "$tool" check "$work/r"

# Criterion 5: an app's builder image.
repo 1.100.1
run "dockerfile passes a builder that matches the channel" pass "" "$tool" dockerfile "$work/r/rust-toolchain.toml" "$fx/Dockerfile.match"
repo 1.100.0
run "dockerfile refuses a mismatched builder, naming both and the release" fail "1.100.1 1.100.0 owt-stack_release" "$tool" dockerfile "$work/r/rust-toolchain.toml" "$fx/Dockerfile.mismatch"
run "dockerfile ignores a builder named by tag alone" pass "" "$tool" dockerfile "$work/r/rust-toolchain.toml" "$fx/Dockerfile.unpinned"
hold '# hold: 1.100.0 because a lint breaks the build (card 7)'
run "dockerfile passes a held channel with a warning" pass "warning" "$tool" dockerfile "$work/r/rust-toolchain.toml" "$fx/Dockerfile.mismatch"
repo 1.100.0; hold '# hold: 1.100.0'
run "dockerfile refuses a hold without a reason" fail "reason" "$tool" dockerfile "$work/r/rust-toolchain.toml" "$fx/Dockerfile.mismatch"

# hold, for template-drift.sh.
repo 1.100.0
run "hold: none is silent" pass "" "$tool" hold "$work/r/rust-toolchain.toml"
[ ! -s "$work/out" ] && echo "ok   hold prints nothing without one" || { echo "FAIL hold printed '$(cat "$work/out")'"; fails=$((fails + 1)); }

[ "$fails" -eq 0 ] || { echo "$fails failure(s)"; exit 1; }
