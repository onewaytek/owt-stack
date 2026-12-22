#!/usr/bin/env bash
# The job container of the build jobs is pinned by digest in image.yml and image-check.yml,
# and a pin that lags the Containerfile is how an app's image build broke: the pinned
# builder carried an older sccache than the one the workflows install-check. So: every
# workflow names one owt-rust-builder digest, both workflows pin one SCCACHE_VERSION, ci.yml's
# `builder` job runs in that pin and asserts the version and tar, and rust-builder.yml
# wakes Renovate after it publishes, so the digest is repinned the same day. (That the
# pinned image really carries SCCACHE_VERSION is the `builder` job's to prove, in CI.)
# `just ci-config` runs it; it needs bash and GNU grep, and no git or network.
set -euo pipefail
cd "$(dirname "$0")/.."
wf=.github/workflows
fails=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }

pins=$(grep -rhoP 'ghcr\.io/onewaytek/owt-rust-builder:[^@\s]+@sha256:[a-f0-9]{64}' "$wf" | sort -u)
check "workflows pin owt-rust-builder by tag and digest" '[ -n "$pins" ]'
check "every workflow names the same owt-rust-builder pin" '[ "$(wc -l <<<"$pins")" = 1 ]'
for f in image image-check; do
  check "$f.yml has a builder pin" "grep -qP 'default: ghcr\.io/onewaytek/owt-rust-builder:1@sha256:[a-f0-9]{64}\$' $wf/$f.yml"
done

versions=$(sed -n 's/^  SCCACHE_VERSION: "\([0-9.]*\)"$/\1/p' "$wf/image.yml" "$wf/image-check.yml" | sort -u)
check "image.yml and image-check.yml pin one SCCACHE_VERSION" '[ "$(wc -l <<<"$versions")" = 1 ] && [ -n "$versions" ]'

check "ci.yml's builder job runs in the pin and asserts sccache and tar" \
  "grep -q 'container: \${{ needs.pin.outputs.image }}' $wf/ci.yml && grep -q 'sccache --version' $wf/ci.yml && grep -q 'command -v tar' $wf/ci.yml"
check "rust-builder.yml wakes Renovate after a publish" \
  "grep -q 'gh workflow run renovate-run.yml' $wf/rust-builder.yml"
check "Renovate repins the builder at any time" \
  "jq -e '.packageRules[] | select(.matchPackageNames == [\"ghcr.io/onewaytek/owt-rust-builder\"]) | .schedule == [\"at any time\"]' renovate/base-images.json >/dev/null"

[ "$fails" = 0 ] || { echo "$fails check(s) failed" >&2; exit 1; }
