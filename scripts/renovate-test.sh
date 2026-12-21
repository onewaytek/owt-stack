#!/usr/bin/env bash
# Proves renovate/base-images.json and renovate/default.json against the files it governs: every custom manager
# matches at least one digest-pinned image in the files its managerFilePatterns select,
# every `name:tag@sha256:` pin in templates/, charts/ and .github/workflows/ is read by
# some manager (the pruner image, which names the cluster's internal registry and which
# Renovate cannot read, is the one listed exception), and no matchStrings pattern is
# anchored with ^ or $, which would match only if Renovate applied the multiline flag.
# The patterns are JavaScript regular expressions in Renovate; here `grep -P` (PCRE)
# runs them line by line, which agrees for these patterns (named groups, \s, classes,
# non-capturing groups). `just ci-config` runs it; it needs bash, jq, find and GNU grep,
# and no git or network.
set -euo pipefail
cd "$(dirname "$0")/.."
preset=renovate/base-images.json
default=renovate/default.json
fails=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }

mapfile -t files < <(find . -type f -not -path './.git/*' -not -path './target/*' | sed 's|^\./||' | LC_ALL=C sort)
# A Renovate file pattern is /regex/; strip the slashes.
unslash() { local p=$1; p=${p#/}; printf '%s' "${p%/}"; }
sample="    base-image: \"registry.access.redhat.com/hi/core-runtime:2@sha256:$(printf 'a%.0s' {1..64})\""
covered=$(mktemp); trap 'rm -f "$covered"' EXIT

n=$(jq '.customManagers | length' "$preset")
for ((m = 0; m < n; m++)); do
  desc=$(jq -r ".customManagers[$m].description" "$preset"); desc=${desc:0:40}
  targets=()
  while IFS= read -r fp; do
    re=$(unslash "$fp")
    selected=$(printf '%s\n' "${files[@]}" | grep -P -e "$re" || true)
    check "$fp selects a file" '[ -n "$selected" ]'
    while IFS= read -r f; do [ -z "$f" ] || targets+=("$f"); done <<<"$selected"
  done < <(jq -r ".customManagers[$m].managerFilePatterns[]" "$preset")
  while IFS= read -r s; do
    stripped=$(printf '%s' "$s" | sed -E 's/\[[^]]*\]//g')
    anchored=0
    [[ $stripped == ^* || $stripped == *\$ || $stripped == *'|^'* || $stripped == *'(^'* ]] && anchored=1
    check "$desc... pattern has no ^ or \$ anchor" '[ "$anchored" = 0 ]'
    total=0
    for t in "${targets[@]}"; do
      hits=$(grep -nP -e "$s" "$t" | cut -d: -f1 || true)
      for h in $hits; do echo "$t:$h" >>"$covered"; total=$((total + 1)); done
    done
    # The release-workflow manager governs an app's workflows; this repository's own
    # carry no pin, so a sample line stands in for them.
    if [ "$total" = 0 ] && [[ $s == *base-image* ]]; then
      total=$(printf '%s\n' "$sample" | grep -cP -e "$s" || true)
    fi
    check "$desc... matches a pin" '[ "$total" -gt 0 ]'
  done < <(jq -r ".customManagers[$m].matchStrings[]" "$preset")
done

for f in "${files[@]}"; do
  [[ $f =~ ^(templates|charts|\.github/workflows)/ && $f =~ \.(ya?ml|json)$ ]] || continue
  while IFS=: read -r line pin; do
    [[ $pin == image-registry.openshift-image-registry.svc:* ]] && continue
    # A workflow's job or service `image:` (or `container:`) is the github-actions
    # manager's, which default.json enables.
    if [[ $f == .github/workflows/* ]] && sed -n "${line}p" "$f" | grep -qP '^\s*(image|container):\s'; then
      check "$f:$line $pin is read by the github-actions manager" 'jq -e ".enabledManagers | index(\"github-actions\")" "$default" >/dev/null'
      continue
    fi
    check "$f:$line $pin is read by a manager" 'grep -qxF "$f:$line" "$covered"'
  done < <(grep -noP '[A-Za-z0-9][^\s"=]*:[^\s@"]+(?=@sha256:[a-f0-9]{64})' "$f" || true)
done

# The toolchain record: the digest bump and the channel move in one pull request, and
# only in owt-stack (an app's copy of the file moves with an owt-stack release).
check "the toolchain manager reads both toolchain files" \
  'jq -e "[.customManagers[] | select(.managerFilePatterns | any(test(\"rust-toolchain\")))] | length == 1" "$preset" >/dev/null'
check "a postUpgradeTask syncs the channel for hi/rust, in owt-stack only" \
  'jq -e "[.packageRules[] | select(.matchPackageNames == [\"registry.access.redhat.com/hi/rust\"] and .matchRepositories == [\"onewaytek/owt-stack\"] and (.postUpgradeTasks.commands | index(\"bash scripts/toolchain.sh sync\")) != null and (.postUpgradeTasks.fileFilters | sort) == [\"rust-toolchain.toml\", \"templates/rust-toolchain.toml\"])] | length == 1" "$preset" >/dev/null'
check "the postUpgradeTask names a script that exists" '[ -f scripts/toolchain.sh ]'
check "an app does not take the toolchain record" \
  'jq -e "[.packageRules[] | select(.enabled == false and .matchRepositories == [\"!onewaytek/owt-stack\"] and (.matchFileNames | index(\"rust-toolchain.toml\")) != null)] | length == 1" "$preset" >/dev/null'
check "the toolchain image line is under the hi/* schedule and automerge rules" \
  'jq -e ".schedule != null and ([.packageRules[] | select(.matchUpdateTypes == [\"digest\"] and .automerge == true)] | length == 1) and ([.packageRules[] | select(.groupSlug == \"rh-hardened-images\" and .matchPackageNames == [\"registry.access.redhat.com/hi/**\"])] | length == 1)" "$preset" >/dev/null'

# default.json, the preset apps extend: the rules the README promises.
d=$default
check "default extends base-images relatively (same tag)" '[ "$(jq -c .extends "$d")" = "[\"./base-images\"]" ]'
check "default enables every manager base-images does" \
  '[ -z "$(jq -r --slurpfile b "$preset" "\$b[0].enabledManagers - .enabledManagers | .[]" "$d")" ]'
check "default enables cargo, npm and github-actions" \
  '[ "$(jq "[.enabledManagers[] | select(. == \"cargo\" or . == \"npm\" or . == \"github-actions\")] | length" "$d")" = 3 ]'
check "default targets main alone" '[ "$(jq -c .baseBranchPatterns "$d")" = "[\"main\"]" ]'
check "the dependency dashboard is off" 'jq -e ".extends | index(\":disableDependencyDashboard\")" "$preset" >/dev/null'
check "updates are fix(deps)" '[ "$(jq -r "[.semanticCommitType, .semanticCommitScope] | join(\" \")" "$preset")" = "fix deps" ]'
check "third-party actions are ci(deps)" \
  '[ "$(jq -r ".packageRules[] | select(.groupSlug == \"actions\") | .semanticCommitType" "$d")" = ci ]'
# Automerge: patch and minor (and digest) updates once checks are green; never a major,
# never an owt-stack release. Renovate applies packageRules in order, the last match wins.
check "crate and npm minor and patch groups automerge by pull request" \
  '[ "$(jq "[.packageRules[] | select((.groupSlug == \"cargo-minor-patch\" or .groupSlug == \"npm-minor-patch\") and .automerge == true and .automergeType == \"pr\" and .platformAutomerge == false)] | length" "$d")" = 2 ]'
check "action minor, patch and digest updates automerge" \
  '[ "$(jq "[.packageRules[] | select(.matchManagers == [\"github-actions\"] and .automerge == true and (.matchUpdateTypes | index(\"minor\")) != null and (.matchUpdateTypes | index(\"major\")) == null)] | length" "$d")" = 1 ]'
check "a major crate, npm or action update never automerges, and an action major has its own group" \
  '[ "$(jq "[.packageRules[] | select(.matchUpdateTypes == [\"major\"] and .automerge == false)] | length" "$d")" = 2 ] && jq -e "[.packageRules[] | select(.matchUpdateTypes == [\"major\"] and .groupSlug == \"actions-major\")] | length == 1" "$d" >/dev/null'
check "an owt-stack release never automerges: its rule is last and sets automerge false" \
  '[ "$(jq -c ".packageRules[-1] | [.matchPackageNames, .groupSlug, .separateMajorMinor, .semanticCommitType, .automerge]" "$d")" = "[[\"onewaytek/owt-stack\"],\"owt-stack\",false,\"fix\",false]" ]'
check "no rule automerges a major update" \
  '[ "$(jq "[.packageRules[] | select(.automerge == true and ((.matchUpdateTypes // []) | index(\"major\")) != null)] | length" "$d")" = 0 ]'
check "base-images automerges digests alone" \
  '[ "$(jq -c "[.packageRules[] | select(.automerge == true) | .matchUpdateTypes]" "$preset")" = "[[\"digest\"]]" ]'
check "the app template extends default at a tag" \
  'jq -e ".extends == [\"github>onewaytek/owt-stack//renovate/default#vX.Y.Z\"]" templates/renovate.json >/dev/null'
# Renovate's log names what it visits, and this repository's run logs are public.
check "this repository's run renovates this repository alone" \
  'grep -qxF "      autodiscover-filter: '"'"'[\"onewaytek/owt-stack\"]'"'"'" .github/workflows/renovate-run.yml && grep -qxF "      repositories: owt-stack" .github/workflows/renovate-run.yml'
check "this repository's run cannot name a repository: no input of its own for them" \
  '! grep -nE "autodiscover-filter:.*(inputs|github\.event|vars|secrets)" .github/workflows/renovate-run.yml'
check "Dependabot's version-update files are gone" '[ ! -e .github/dependabot.yml ] && [ ! -e templates/dependabot.yml ]'
# A lock-file update runs cargo and npm on third-party packages, beside the App's token;
# the one command the host lets a preset run is the toolchain sync (base-images.json).
check "the run keeps package scripts off and the job's environment to itself" \
  'grep -qxF "          RENOVATE_ALLOW_SCRIPTS: \"false\"" .github/workflows/renovate.yml &&
   grep -qxF "          RENOVATE_EXPOSE_ALL_ENV: \"false\"" .github/workflows/renovate.yml'
check "the host allows exactly the toolchain sync command and no other" \
  '[ "$(grep -c "RENOVATE_ALLOWED_" .github/workflows/renovate.yml)" = 1 ] &&
   grep -qF "RENOVATE_ALLOWED_COMMANDS: '"'"'[\"^bash scripts/toolchain\\\\.sh sync\$\"]'"'"'" .github/workflows/renovate.yml'
# The image's user is not root, and the runner's file-command files (GITHUB_OUTPUT) belong
# to the runner's uid: without this the first step's `echo >> $GITHUB_OUTPUT` is refused.
check "the Renovate container runs as root, so it can write the runner's file commands" \
  'awk "/^    container:/{on=1;next} on && /^    [a-z]/{exit} on" .github/workflows/renovate.yml | grep -qxF "      options: --user root"'
for j in renovate/*.json renovate.json templates/renovate.json; do
  check "$j is JSON" 'jq -e . "$j" >/dev/null'
done

[ "$fails" = 0 ] || { echo "$fails check(s) failed"; exit 1; }
echo "renovate: all checks passed"
