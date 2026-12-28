#!/usr/bin/env bash
# Proves the "Pin the releases" step of pin-releases.yml against a local bare repository
# and stand-in `curl` (a registry: token, tags list, manifest digest), `cosign`, `gh` and
# `yq`. The tags of an app are a file; the newest stable release is pinned to a stable
# environment, the newest rc to an rc environment, a `-hsm` build only to the hsm
# variant's; floating and test tags are ignored; a prerelease never reaches a stable
# environment; a candidate that is not higher than the environment's version (a downgrade)
# is refused; an image cosign does not verify is a warning and no pin; and a rerun adds
# nothing. Pull requests: one per app, channel, variant and mode, auto-merge for `auto`,
# `production` label for `pr`, an older pin closed as superseded, a pin closed by hand
# not reopened, the validate workflow dispatched after each push, and one report line and
# summary row per stream (pinned, up to date, no release, a warning when no tag matches the
# channel). `just templates` runs it; it needs bash 4 and git, and no network.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
wf="$here/../.github/workflows/pin-releases.yml"
work=$(mktemp -d)
trap '[ -n "${KEEP:-}" ] || rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/reg"

# The step's script, dedented from the workflow.
awk '
  /^      - name: Pin the releases/ { in_step = 1 }
  in_step && /^        run: \|$/ { in_run = 1; next }
  in_run { sub(/^          /, ""); print }
' "$wf" >"$work/pin.sh"
[ -s "$work/pin.sh" ] || { echo "no pin script found in $wf" >&2; exit 1; }

cat >"$work/bin/yq" <<'YQ'
#!/usr/bin/env bash
# Only the calls the step makes; the YAML here is flat.
if [ "$1" = -n ]; then
  printf 'image:\n  repository: %s\n  digest: %s\n  version: %s\n' "$REPO" "$DIGEST" "$VERSION"
elif [ "$1" = -p=json ]; then
  json=$(cat)
  case $2 in
    .token) printf '%s' "$json" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p' ;;
    *tags*) printf '%s' "$json" | sed -n 's/.*"tags":\[\(.*\)\].*/\1/p' | tr ',' '\n' | tr -d '"' ;;
  esac
elif [[ $1 == .image.version* ]]; then
  sed -n 's/^  version: //p' "$2"
else
  key=${1%% *}; key=${key#.}
  sed -n "s/^$key: //p" "$2"
fi
YQ
cat >"$work/bin/curl" <<'CURL'
#!/usr/bin/env bash
# A registry: $REG/<app>.tags (one tag a line), $REG/<app>/<tag>.digest. Missing: 404.
echo "curl $*" >>"$REG_LOG"
url=${*: -1}; hdr=""; prev=""; head=""
for a in "$@"; do [ "$prev" = -D ] && hdr=$a; [ "$a" = -sSfI ] && head=1; prev=$a; done
[ -z "$hdr" ] || printf 'HTTP/2 200\r\n' >"$hdr"
case $url in
  */token\?*) echo '{"token":"tok"}' ;;
  */tags/list\?*)
    app=${url#*/v2/*/}; app=${app%%/*}
    [ -f "$REG/$app.tags" ] || exit 22
    printf '{"name":"x","tags":[%s]}' "$(sed 's/.*/"&"/' "$REG/$app.tags" | paste -sd, -)" ;;
  */manifests/*)
    tag=${url##*/}; app=${url#*/v2/*/}; app=${app%%/*}
    [ -n "$head" ] && [ -f "$REG/$app/$tag.digest" ] || exit 22
    printf 'HTTP/2 200\r\ndocker-content-digest: %s\r\n\r\n' "$(cat "$REG/$app/$tag.digest")" ;;
  *) echo "fake curl: unexpected: $*" >&2; exit 1 ;;
esac
CURL
cat >"$work/bin/cosign" <<'COSIGN'
#!/usr/bin/env bash
# `verify` models the certificate image.yml's keyless signing makes: the identity is the
# reusable workflow (owt-stack's image.yml), the GitHub workflow repository is the calling
# app. A digest in $UNSIGNED has no signature; one in $FOREIGN was signed by the same
# image.yml for another repository. The identity regexp and the repository flag must both
# be given and both match.
echo "cosign $*" >>"$COSIGN_LOG"
case $1 in
  login) cat >/dev/null ;;
  verify)
    re=""; repo=""; issuer=""; prev=""
    for a in "$@"; do
      case $prev in
        --certificate-identity-regexp) re=$a ;;
        --certificate-github-workflow-repository) repo=$a ;;
        --certificate-oidc-issuer) issuer=$a ;;
      esac
      prev=$a
    done
    digest=${*: -1}; digest=${digest#*@}
    ! grep -qxF "$digest" "$UNSIGNED" || exit 1
    san="https://github.com/myorg/owt-stack/.github/workflows/image.yml@refs/tags/v1.0.0"
    cert_repo=myorg/myapp
    ! grep -qxF "$digest" "$FOREIGN" || cert_repo=myorg/other
    [ "$issuer" = https://token.actions.githubusercontent.com ] || exit 1
    [ -n "$re" ] && [[ $san =~ $re ]] || exit 1
    alt=$(awk -v d="$digest" '$1 == d { print $2 }' "$CERTREPO" 2>/dev/null || true)
    [ -z "$alt" ] || cert_repo=$alt
    [ "$repo" = "$cert_repo" ] ;;
  *) echo "fake cosign: unexpected: $*" >&2; exit 1 ;;
esac
COSIGN
cat >"$work/bin/gh" <<'GH'
#!/usr/bin/env bash
# Pull requests are lines "number|head|state|url" in $PRS; every call is logged.
echo "gh ${*//$'\n'/ }" | tee -a "$GH_LOG.last" >>"$GH_LOG"
head=""; state=""; jq=""; prev=""
for a in "$@"; do
  [ "$prev" = --head ] && head=$a
  [ "$prev" = --state ] && state=$a
  [ "$prev" = --jq ] && jq=$a
  prev=$a
done
case "$1 $2" in
  "pr merge") [ -z "${MERGE_REFUSED:-}" ] || { echo "GraphQL: auto-merge is not allowed" >&2; exit 1; } ;;
  "label create"|"pr edit"|"workflow run") ;;
  "pr list")
    prefix=$(printf '%s' "$jq" | sed -n 's/.*startswith("\([^"]*\)").*/\1/p')
    other=$(printf '%s' "$jq" | sed -n 's/.*!= "\([^"]*\)".*/\1/p')
    if [[ -n $head ]]; then
      awk -F'|' -v h="$head" -v s="$state" '$2 == h && $3 == s { print $4; exit }' "$PRS"
    elif [[ " $* " == *" --json headRefName "* ]]; then
      awk -F'|' -v p="$prefix" '$3 == "open" && index($2, p) == 1 { print $2 }' "$PRS"
    else
      awk -F'|' -v p="$prefix" -v o="$other" '$3 == "open" && index($2, p) == 1 && $2 != o { print $1 }' "$PRS"
    fi ;;
  "pr create")
    n=$(($(wc -l <"$PRS") + 1))
    echo "$n|$head|open|https://example.test/pull/$n" >>"$PRS"
    echo "https://example.test/pull/$n" ;;
  "pr close") sed -i "s/^$3|\([^|]*\)|open|/$3|\1|closed|/" "$PRS" ;;
  *) echo "fake gh: unexpected: $*" >&2; exit 1 ;;
esac
GH
chmod +x "$work/bin/"*

d() { printf "sha256:"; printf "$1%.0s" {1..64}; echo; } # d a: sha256:aaaa...
settag() { # settag APP TAG DIGEST-LETTER: a tag with its manifest digest
  mkdir -p "$work/reg/$1"; echo "$2" >>"$work/reg/$1.tags"; d "$3" >"$work/reg/$1/$2.digest"
}

# The deployments repository: a bare origin, with an rc, a stable and an hsm environment.
git init -q --bare -b main "$work/origin.git"
git clone -q "$work/origin.git" "$work/seed" 2>/dev/null
env_() { # env_ DIR CHANNEL PROMOTE VARIANT VERSION
  mkdir -p "apps/myapp/$1"
  { printf 'app: myapp\nchannel: %s\npromote: %s\n' "$2" "$3"; [ -z "$4" ] || printf 'variant: %s\n' "$4"; } \
    >"apps/myapp/$1/target.yaml"
  printf 'image:\n  repository: r\n  digest: sha256:old\n  version: %s\n' "$5" >"apps/myapp/$1/image.yaml"
}
(
  cd "$work/seed"
  git config user.name seed; git config user.email seed@example.test
  env_ rc rc auto "" 0.0.1-rc.0
  env_ prod stable pr "" 0.9.0
  env_ hsm stable pr hsm 0.9.0-hsm
  git add -A; git commit -q -m seed; git push -q origin main
)

export PATH="$work/bin:$PATH" GH_LOG="$work/gh.log" PRS="$work/prs" REG="$work/reg" \
  REG_LOG="$work/curl.log" COSIGN_LOG="$work/cosign.log" UNSIGNED="$work/unsigned" FOREIGN="$work/foreign" CERTREPO="$work/certrepo"
export GH_TOKEN=t GH_REPO=o/deployments ORG=myorg VALIDATE=validate.yml REGISTRY=ghcr.io
export GITHUB_ACTOR=bot SOURCE=https://example.test/run/1 GITHUB_OUTPUT="$work/out" GITHUB_STEP_SUMMARY="$work/summary"
: >"$PRS"; : >"$GH_LOG"; : >"$REG_LOG"; : >"$COSIGN_LOG"; : >"$UNSIGNED"; : >"$FOREIGN"

fails=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }

run() { # run: a fresh clone each time, as the workflow checks out
  rm -rf "$work/deployments"; git clone -q "$work/origin.git" "$work/deployments" 2>/dev/null
  : >"$GITHUB_OUTPUT"; : >"$GH_LOG.last"; : >"$GITHUB_STEP_SUMMARY"
  RC=0
  (cd "$work/deployments" && bash -c "$(cat "$work/pin.sh")") >"$work/run.log" 2>&1 || RC=$?
  [ -z "${DEBUG:-}" ] || { cat "$work/run.log"; cat "$PRS"; }
  [ "$RC" = 0 ] || { cat "$work/run.log"; echo "(run exited $RC)"; }
}
branch() { echo "refs/heads/deploy-pin/myapp-$1"; }
has() { git -C "$work/origin.git" rev-parse -q --verify "$(branch "$1")" >/dev/null; }
imagev() { git -C "$work/origin.git" show "$(branch "$1"):apps/myapp/$2/image.yaml"; }
commits() { git -C "$work/origin.git" rev-list --count "main..$(branch "$1")"; }
prs() { grep -c "|$1|" "$PRS" || true; }
setbase() { # setbase DIR VERSION: a hand edit of the base
  (cd "$work/seed"; git pull -q origin main
    printf 'image:\n  repository: r\n  digest: sha256:old\n  version: %s\n' "$2" >"apps/myapp/$1/image.yaml"
    git commit -q -am "base $1 $2"; git push -q origin main); }

# The registry: floating and test tags, rcs, releases, hsm builds, a prerelease newer
# than the release.
for t in latest rc 1 1.0 sha-abc123 pr-12; do settag myapp "$t" f; done
settag myapp 1.0.0-rc.1 1
settag myapp 1.0.0-rc.2 2
settag myapp 1.0.0-rc.10 3
settag myapp 1.0.0 4
settag myapp 1.0.1-rc.1 5
settag myapp 1.0.0-hsm 6
settag myapp 1.0.1-rc.1-hsm 7

# Never backwards: every environment runs a version at or above the registry's newest
# (higher for rc and hsm, equal for stable), so nothing is pinned.
setbase rc 2.0.0-rc.1; setbase prod 1.0.0; setbase hsm 2.0.0-hsm
run
check "a candidate lower than or equal to the base's version pins nothing" \
  '[ "$RC" = 0 ] && [ ! -s "$PRS" ] && ! git -C "$work/origin.git" for-each-ref refs/heads | grep -q deploy-pin && ! grep -Eq "^gh (pr (create|edit|merge)|workflow run)" "$GH_LOG.last"'
setbase rc 0.0.1-rc.0; setbase prod 0.9.0; setbase hsm 0.9.0-hsm

run
check "the run succeeds" '[ "$RC" = 0 ]'
check "the rc environment is pinned to the newest rc (rc.10 outranks rc.9, rc.2)" \
  'imagev rc-auto-1.0.1-rc.1 rc | grep -q "version: 1.0.1-rc.1" && imagev rc-auto-1.0.1-rc.1 rc | grep -q "digest: $(d 5)"'
check "the image repository is the registry's, by org and app" \
  'imagev rc-auto-1.0.1-rc.1 rc | grep -q "repository: ghcr.io/myorg/myapp"'
check "the stable environment is pinned to the release, not the newer prerelease" \
  'imagev stable-pr-1.0.0 prod | grep -q "version: 1.0.0$" && ! has stable-pr-1.0.1-rc.1'
check "no prerelease reaches a stable environment" \
  '! git -C "$work/origin.git" for-each-ref refs/heads | grep -q "stable-pr-.*rc"'
check "the hsm environment is pinned to the newest stable -hsm build" \
  'imagev stable-hsm-pr-1.0.0-hsm hsm | grep -q "version: 1.0.0-hsm" && ! has stable-hsm-pr-1.0.0'
check "floating and test tags are never pinned" \
  '! git -C "$work/origin.git" for-each-ref refs/heads | grep -Eq "latest|sha-abc|pr-12|myapp-rc-auto-1$"'
check "three pull requests open, one per stream" '[ "$(prs open)" = 3 ]'
check "each pin changes only image.yaml" \
  '[ "$(git -C "$work/origin.git" diff --name-only main "$(branch rc-auto-1.0.1-rc.1)")" = apps/myapp/rc/image.yaml ]'
check "auto-merge (squash) only for the auto stream" \
  '[ "$(grep -c "^gh pr merge" "$GH_LOG.last")" = 1 ] && grep -q "^gh pr merge .*--auto --squash" "$GH_LOG.last"'
check "the pr streams are labelled production" \
  '[ "$(grep -c "^gh pr create.*--label=production" "$GH_LOG.last")" = 2 ]'
check "cosign verifies keyless: owt-stack's image.yml identity, issuer, the app as workflow repository" \
  'grep -qF -e "--certificate-identity-regexp ^https://github\\.com/myorg/owt-stack/\\.github/workflows/image\\.yml@" "$COSIGN_LOG" && grep -qF -e "--certificate-github-workflow-repository myorg/myapp" "$COSIGN_LOG" && grep -qF -e "--certificate-oidc-issuer https://token.actions.githubusercontent.com" "$COSIGN_LOG" && grep -qF "ghcr.io/myorg/myapp@$(d 5)" "$COSIGN_LOG"'
check "the validate workflow is dispatched on each pin branch" \
  '[ "$(grep -c "^gh workflow run validate.yml --ref deploy-pin/myapp-" "$GH_LOG.last")" = 3 ]'
check "the step never force-pushes or pushes the default branch" \
  '! grep -Eq "push.*(--force|-f |main)" "$work/pin.sh"'
check "the output lists the pull requests" \
  '[ "$(grep "^pull-requests=" "$GITHUB_OUTPUT" | tr " " "\n" | grep -c example.test)" = 3 ]'
check "every stream reports its outcome: a newer release is pinned"   'grep -qxF "::notice::myapp rc: newest verified 1.0.1-rc.1; environments: rc=0.0.1-rc.0; pinned" "$work/run.log" && grep -qxF "::notice::myapp stable (hsm): newest verified 1.0.0-hsm; environments: hsm=0.9.0-hsm; pinned" "$work/run.log" && grep -qxF "::notice::myapp stable: newest verified 1.0.0; environments: prod=0.9.0; pinned" "$work/run.log"'
check "the job summary has a table row for each stream"   '[ "$(grep -c "^| myapp | " "$GITHUB_STEP_SUMMARY")" = 3 ] && grep -qxF "| myapp | rc | 1.0.1-rc.1 | rc=0.0.1-rc.0 | pinned |" "$GITHUB_STEP_SUMMARY" && grep -q "^| App | Channel | Newest verified | Environments | Outcome |" "$GITHUB_STEP_SUMMARY"'

t1=$(git -C "$work/origin.git" rev-parse "$(branch rc-auto-1.0.1-rc.1)")
run
check "a rerun keeps the branch" '[ "$(git -C "$work/origin.git" rev-parse "$(branch rc-auto-1.0.1-rc.1)")" = "$t1" ]'
check "a rerun opens nothing more, edits nothing, merges nothing, dispatches nothing" \
  '[ "$(wc -l <"$PRS")" = 3 ] && ! grep -Eq "^gh (pr (create|edit|merge|close)|workflow run)" "$GH_LOG.last"'

# A downgrade: the environment runs a version higher than the registry's newest.
setbase rc 2.0.0-rc.1
rm -f "$GITHUB_OUTPUT"
run
check "a candidate below the base's version opens nothing" \
  '[ "$(wc -l <"$PRS")" = 3 ] && ! grep -q "^gh pr create" "$GH_LOG.last"'
setbase rc 1.0.1-rc.1
run
check "the same version as the base's is not pinned again" '! grep -q "^gh pr create" "$GH_LOG.last"'
check "an environment at the newest release reports up to date"   'grep -qxF "::notice::myapp rc: newest verified 1.0.1-rc.1; environments: rc=1.0.1-rc.1; up to date" "$work/run.log" && grep -qxF "| myapp | rc | 1.0.1-rc.1 | rc=1.0.1-rc.1 | up to date |" "$GITHUB_STEP_SUMMARY"'

# A newer rc, signed: a pull request, and the older pin is closed as superseded.
setbase rc 0.0.1-rc.0
settag myapp 1.0.1-rc.2 8
run
check "a newer rc opens a pull request and supersedes the older pin" \
  'has rc-auto-1.0.1-rc.2 && grep -q "^[0-9]*|deploy-pin/myapp-rc-auto-1.0.1-rc.1|closed|" "$PRS" && grep -q "^gh pr close.*--delete-branch" "$GH_LOG.last"'
check "the rc pin dispatches validation again" '[ "$(grep -c "^gh workflow run" "$GH_LOG.last")" = 1 ]'

# An unverified image is a warning and no pin: not even the next-highest release.
settag myapp 1.1.0 9
d 9 >"$UNSIGNED"
before=$(wc -l <"$PRS")
run
check "an unverified image opens nothing and warns" \
  '[ "$RC" = 0 ] && [ "$(wc -l <"$PRS")" = "$before" ] && ! has stable-pr-1.1.0 && ! grep -q "^gh pr create" "$GH_LOG.last" && grep -q "^::warning::myapp 1.1.0 .* is not signed" "$work/run.log"'
check "an unverified stable image does not block the other streams" \
  'grep -q "^unchanged https://example.test/pull/" "$work/run.log"'

# A pin closed by hand is not opened again.
sed -i "s/^\([0-9]*|deploy-pin\/myapp-rc-auto-1.0.1-rc.2\)|open|/\1|closed|/" "$PRS"
before=$(wc -l <"$PRS")
run
check "a pin closed by hand is not reopened" \
  '[ "$(wc -l <"$PRS")" = "$before" ] && grep -q "was closed" "$work/run.log" && ! grep -q "^gh pr create.*rc-auto" "$GH_LOG.last"'

: >"$UNSIGNED"; : >"$FOREIGN"
# An image signed by the same image.yml for another repository (workflow repository
# mismatch) is refused like an unsigned one.
d 9 >"$FOREIGN"
before=$(wc -l <"$PRS")
run
check "an image another repository signed with the same image.yml opens nothing and warns" \
  '[ "$RC" = 0 ] && [ "$(wc -l <"$PRS")" = "$before" ] && ! has stable-pr-1.1.0 && ! grep -q "^gh pr create" "$GH_LOG.last" && grep -q "^::warning::myapp 1.1.0 .* is not signed" "$work/run.log"'

: >"$FOREIGN"
run
check "the same image pins once it verifies" 'has stable-pr-1.1.0 && imagev stable-pr-1.1.0 prod | grep -q "digest: $(d 9)"'

# A hand-written base version: one leading v is read as the version; anything else that
# is not a semantic version fails the run with an error and pins nothing.
setbase prod v1.4.0
before=$(wc -l <"$PRS")
run
check "a v-prefixed base version is compared: a lower release pins nothing" \
  '[ "$RC" = 0 ] && [ "$(wc -l <"$PRS")" = "$before" ] && ! grep -q "^gh pr \(create\|edit\)" "$GH_LOG.last"'
settag myapp 1.5.0 a
run
check "a v-prefixed base version is compared: a newer release opens a pull request" \
  '[ "$RC" = 0 ] && [ "$(wc -l <"$PRS")" = "$((before + 1))" ] && has stable-pr-1.5.0'
for bad in latest v1.4 "1.4.0+build"; do
  setbase prod "$bad"
  before=$(wc -l <"$PRS")
  run
  check "an unparseable base version '$bad' fails the run with a message and pins nothing" \
    '[ "$RC" != 0 ] && grep -q "::error::.*is not a semantic version" "$work/run.log" && [ "$(wc -l <"$PRS")" = "$before" ]'
done
setbase prod 0.9.0

# A repository without auto-merge: `gh pr merge --auto` fails. The auto stream (sorted
# first) warns and the stream after it is still pinned; both pull requests open and the
# output lists them.
settag myapp 1.0.1-rc.3 b
settag myapp 1.6.0 c
before=$(wc -l <"$PRS")
MERGE_REFUSED=1 run
check "a refused auto-merge is a warning naming the pull request, and the run succeeds" \
  '[ "$RC" = 0 ] && grep -q "^::warning::https://example.test/pull/$((before + 1)): auto-merge refused; the pin waits for a merge" "$work/run.log"'
check "a refused auto-merge does not stop the streams after it" \
  'has rc-auto-1.0.1-rc.3 && has stable-pr-1.6.0 && [ "$(wc -l <"$PRS")" = "$((before + 2))" ]'
check "the output lists both pull requests after a refused auto-merge" \
  'grep -q "^pull-requests=.*pull/$((before + 1)).*pull/$((before + 2))" "$GITHUB_OUTPUT"'

# A package with no image of a stream's channel (only floating tags): a warning, and a
# row for each stream.
printf '%s
' latest rc 1 >"$work/reg/myapp.tags"
run
check "no tag of the channel is a warning and a row, and the run succeeds"   '[ "$RC" = 0 ] && grep -q "^::warning::myapp rc: no tag of this channel" "$work/run.log" && grep -q "^::warning::myapp stable (hsm): no tag of this channel" "$work/run.log" && grep -qxF "::notice::myapp stable: newest verified none; environments: prod=0.9.0; no release in the registry" "$work/run.log" && grep -qxF "| myapp | stable | none | prod=0.9.0 | no release in the registry |" "$GITHUB_STEP_SUMMARY"'

# A package this repository cannot read: a warning, the other apps carry on, no failure.
rm "$work/reg/myapp.tags"
run
check "an unreadable package is a warning, not a failure" \
  '[ "$RC" = 0 ] && grep -q "^::warning::myapp: cannot list the tags" "$work/run.log"'

# An image whose source repository differs from its name: `repository:` in target.yaml
# names the certificate's workflow repository; without it the image is refused.
(
  cd "$work/seed"; git pull -q origin main
  mkdir -p apps/svc/prod
  printf 'app: svc\nchannel: stable\npromote: pr\n' >apps/svc/prod/target.yaml
  printf 'image:\n  repository: r\n  digest: sha256:old\n  version: 0.1.0\n' >apps/svc/prod/image.yaml
  git add -A; git commit -q -m svc; git push -q origin main
)
settag svc 1.0.0 d
echo "$(d d) myorg/parent" >"$CERTREPO"
before=$(wc -l <"$PRS")
run
check "an image signed by another repository than its name is refused without repository:" \
  '[ "$RC" = 0 ] && [ "$(wc -l <"$PRS")" = "$before" ] && grep -q "^::warning::svc 1.0.0 .* run for myorg/svc" "$work/run.log"'
(cd "$work/seed"; git pull -q origin main; printf 'repository: parent\n' >>apps/svc/prod/target.yaml
  git commit -q -am "svc repository"; git push -q origin main)
run
check "repository: names the certificate's workflow repository, and the image is pinned" \
  '[ "$RC" = 0 ] && [ "$(wc -l <"$PRS")" = "$((before + 1))" ] && git -C "$work/origin.git" show "refs/heads/deploy-pin/svc-stable-pr-1.0.0:apps/svc/prod/image.yaml" | grep -q "repository: ghcr.io/myorg/svc$" && grep -qF -e "--certificate-github-workflow-repository myorg/parent" "$COSIGN_LOG"'
(cd "$work/seed"; git pull -q origin main; printf 'repository: "bad/name"\n' >>apps/svc/prod/target.yaml
  sed -i '/^repository: parent$/d' apps/svc/prod/target.yaml; git commit -q -am "svc bad"; git push -q origin main)
before=$(wc -l <"$PRS")
run
check "a repository that is not a name fails the run and pins nothing" \
  '[ "$RC" != 0 ] && grep -q "::error::.*repository .* is not a repository name" "$work/run.log" && [ "$(wc -l <"$PRS")" = "$before" ]'

[ "$fails" = 0 ] || { echo "$fails check(s) failed"; exit 1; }
echo "pin-releases: all checks passed"
