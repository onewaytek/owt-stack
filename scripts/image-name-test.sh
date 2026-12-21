#!/usr/bin/env bash
# Proves image.yml's `image-name` input: the name snippet that the push, docker and attest
# jobs each carry (between the "--- image name ---" markers) is identical in all three, an
# empty input names the repository as before, a set one names a package under the owner,
# a bad one is refused, and no job still builds an image reference from the repository.
# `just templates` runs it.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
wf="$here/../.github/workflows/image.yml"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fails=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: want '$3', got '$2'"; fails=$((fails + 1)); fi; }

# The snippet of each occurrence, dedented, to its own file.
awk -v dir="$work" '
  /^ *# --- image name ---$/ { n++; on = 1 }
  on { sub(/^ +/, ""); print > (dir "/snippet" n ".sh") }
  /^ *# --- end image name ---$/ { on = 0 }
' "$wf"
check "three jobs carry the snippet" "$(ls "$work"/snippet*.sh | wc -l | tr -d ' ')" 3
check "the snippets are identical" "$([ "$(cat "$work/snippet1.sh")" = "$(cat "$work/snippet2.sh")" ] && [ "$(cat "$work/snippet1.sh")" = "$(cat "$work/snippet3.sh")" ] && echo same)" same
for j in push docker attest; do
  body="$(awk -v j="  $j:" '$0 == j {on=1; next} on && /^  [^ ]/ {exit} on' "$wf")"
  check "$j gets the input" "$(grep -cF 'IMAGE_NAME: ${{ inputs.image-name }}' <<<"$body")" 1
  check "$j builds no reference from the repository alone" "$(grep -c 'ghcr.io/\${GITHUB_REPOSITORY' <<<"$body" || true)" 0
done

name() { # owner/repo, image-name
  GITHUB_REPOSITORY=$1 GITHUB_REPOSITORY_OWNER=${1%%/*} IMAGE_NAME=$2 \
    bash -c "set -euo pipefail"$'\n'"$(cat "$work/snippet1.sh")"$'\necho "$NAME"'
}
check "empty: the repository, lower-cased" "$(name MyOrg/MyApp "")" myorg/myapp
check "set: a package under the owner" "$(name MyOrg/MyApp myapp-helper)" myorg/myapp-helper
check "set: a nested path" "$(name myorg/myapp tools/helper.v2)" myorg/tools/helper.v2
for bad in Upper 'a b' '../x' '/x' 'x/' 'a//b' '-x' 'a:b' 'a@sha256'; do
  if name myorg/myapp "$bad" >/dev/null 2>&1; then r=accepted; else r=refused; fi
  check "refused: '$bad'" "$r" refused
done

[ "$fails" = 0 ] || { echo "$fails failed" >&2; exit 1; }
