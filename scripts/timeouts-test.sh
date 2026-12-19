#!/usr/bin/env bash
# Every job of the reusable workflows sets `timeout-minutes`, and every setup step (a
# toolchain, node, a tool install, a cache restore or save) sets a step-level 10, so a
# hung job cannot hold a runner of the small self-hosted pool for GitHub's 360-minute
# default. A job that only calls another workflow (`uses:`) cannot set one: its callee's
# jobs do. `just ci-config` runs it.
set -euo pipefail

wf="$(cd "$(dirname "$0")" && pwd)/../.github/workflows"
files="rust-ci promote-rc publish-rc image image-check image-selftest release release-please conventional-commits requeue-rc"
fails=0

for f in $files; do
  out=$(awk -v f="$f.yml" '
    function end_job() {
      if (job != "" && !has_timeout && !calls) print f ": job " job " has no timeout-minutes"
    }
    function end_step() {
      if (step_name != "" && setup && !step_timeout) print f ": setup step \"" step_name "\" (line " step_line ") has no timeout-minutes: 10"
      step_name = ""; setup = 0; step_timeout = 0
    }
    /^jobs:/ { in_jobs = 1; next }
    /^[a-z]/ { if (in_jobs) { end_step(); end_job(); job = "" } in_jobs = 0 }
    !in_jobs { next }
    /^  [a-z][a-z0-9_-]*:[ \t]*$/ { end_step(); end_job(); job = $1; sub(/:$/, "", job); has_timeout = 0; calls = 0; next }
    /^    timeout-minutes: / { has_timeout = 1 }
    /^    uses: / { calls = 1 }
    /^      - / { end_step(); step_name = $0; step_line = NR; sub(/^      - /, "", step_name) }
    /^      - name: Install / || /^        name: Install / { setup = 1 }
    /uses: (actions\/(setup-node|cache)|dtolnay\/rust-toolchain|taiki-e\/install-action|astral-sh\/setup-uv|Swatinem\/rust-cache|docker\/setup-|docker\/login-action)/ { setup = 1 }
    /^(      - |        )timeout-minutes: 10$/ { step_timeout = 1 }
    END { end_step(); end_job() }
  ' "$wf/$f.yml")
  if [ -n "$out" ]; then echo "$out"; fails=$((fails + 1)); else echo "ok   $f"; fi
done

# An app may lengthen the compile jobs' limit; the default is the longest build seen, tripled.
for f in rust-ci image image-check; do
  if grep -q '^      timeout-minutes:$' "$wf/$f.yml" && grep -q 'timeout-minutes: ${{ inputs.timeout-minutes }}' "$wf/$f.yml"; then
    echo "ok   $f input"
  else
    echo "FAIL $f: no timeout-minutes input used by a job"; fails=$((fails + 1))
  fi
done

[ "$fails" -eq 0 ]
