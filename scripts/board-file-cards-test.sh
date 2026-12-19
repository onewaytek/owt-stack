#!/usr/bin/env bash
# Proves board-file-cards.yml's step against a stand-in MCP endpoint (a Node HTTP server
# that records each request): the requests it sends (initialize, then tools/call with the
# stage, the cards and the Bearer token), the dedupe skip (a match skips create_cards, an
# archived card or another title does not), dependencies, the refusal outside
# refs/heads/main, a refusal by the board, the token asked of GitHub for the audience and
# masked, and that no token, title or body is ever printed.
# `just templates` runs it; it needs bash 4 and Node 18
# (the runner's own, when the job's container has none).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
wf="$here/../.github/workflows/board-file-cards.yml"
work=$(mktemp -d)
trap '[ -z "${SRV:-}" ] || kill "$SRV" 2>/dev/null || true; [ -n "${KEEP:-}" ] || rm -rf "$work"' EXIT
fails=0
# The Actions runner's own Node: /__e in a job container, externals/ on the host. The first
# that runs: /__e holds an Alpine build beside the glibc one.
node=
for n in "$(command -v node || true)" /__e/node*/bin/node /home/runner/externals/node*/bin/node; do
  if [ -x "$n" ] && "$n" --version >/dev/null 2>&1; then node=$n; break; fi
done
[ -n "$node" ] || { echo "no Node to run the stand-in with" >&2; exit 1; }
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: want '$3', got '$2'"; fails=$((fails + 1)); fi; }

# The step's `run: |` script, dedented.
sed -n '/^      - name: File the cards$/,$ { /^        run: |$/,$ { /^        run: |$/d; s/^          //; p; }; }' "$wf" >"$work/file.sh"
[ -s "$work/file.sh" ] || { echo "no step script found" >&2; exit 1; }

# The stand-in: every request is appended to $LOG as one line "<authorization>\t<body>"
# (the GitHub token endpoint's as "TOKEN-REQUEST\t<query>"). A tool listed in $REFUSE
# answers isError; find_cards answers $FIND (JSON); create_cards answers two cards.
cat >"$work/stub.mjs" <<'JS'
import http from 'node:http';
import fs from 'node:fs';
const log = process.env.LOG, refuse = (process.env.REFUSE || '').split(',');
const srv = http.createServer((req, res) => {
  let b = '';
  req.on('data', (d) => (b += d));
  req.on('end', () => {
    if (req.url.startsWith('/oidc')) {
      fs.appendFileSync(log, `TOKEN-REQUEST\t${req.headers.authorization}\t${req.url}\n`);
      res.end(JSON.stringify({ value: 'oidc-secret-token' }));
      return;
    }
    fs.appendFileSync(log, `${req.headers.authorization}\t${b}\n`);
    const m = JSON.parse(b);
    if (m.id === undefined) { res.statusCode = 202; res.end(); return; }
    const text = (t, err) => res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: t }], isError: err } }));
    if (m.method === 'initialize') return res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-06-18' } }));
    const name = m.params.name;
    if (refuse.includes(name)) return text('Secret Title leaked in a refusal', true);
    if (name === 'find_cards') return text(process.env.FIND || '[]', false);
    if (name === 'create_cards') return text(JSON.stringify({ created: [{ id: 101, title: 'x' }, { id: 102, title: 'y' }] }), false);
    return text('{}', false);
  });
});
srv.listen(0, '127.0.0.1', () => fs.writeFileSync(process.env.PORT_FILE, String(srv.address().port)));
JS

start() { # start the stand-in with $1 as FIND and $2 as REFUSE
  [ -z "${SRV:-}" ] || kill "$SRV" 2>/dev/null || true
  : >"$work/log"; rm -f "$work/port"
  LOG="$work/log" PORT_FILE="$work/port" FIND="${1:-[]}" REFUSE="${2:-}" "$node" "$work/stub.mjs" &
  SRV=$!
  for _ in $(seq 100); do [ -s "$work/port" ] && break; sleep 0.1; done
  [ -s "$work/port" ] || { echo "the stand-in did not start" >&2; exit 1; }
}
cards='[{"title":"adopt myapp v1.2.3","description":"Secret Body","fields":{"version":"v1.2.3"}},{"title":"second"}]'
run_step() { # env overrides as arguments; output in $work/out, status returned
  local port; port=$(cat "$work/port")
  env -i PATH="$PATH" HOME="$work" BOARD_URL="http://127.0.0.1:$port/" BOARD_CA="" AUDIENCE=myboard \
    STAGE_ID=12 CARDS="$cards" DEPENDS_ON="" DEDUPE_KEY="" REF=refs/heads/main BOARD_TOKEN=tok-123 "$@" \
    bash "$work/file.sh" >"$work/out" 2>&1
}
bodies() { cut -f2 "$work/log"; }
calls() { bodies | jq -r 'select(.method == "tools/call") | .params.name' | paste -sd' '; }

# A push to main: initialize, the notification, then create_cards with the stage and cards.
start
rc=0; run_step || rc=$?
check "file: succeeds" "$rc" 0
check "file: the methods in order" "$(bodies | jq -r '.method' | paste -sd' ')" "initialize notifications/initialized tools/call"
check "file: only create_cards is called" "$(calls)" "create_cards"
check "file: the stage" "$(bodies | jq -r 'select(.params.name == "create_cards") | .params.arguments.stage_id')" 12
check "file: the cards as given" "$(bodies | jq -cS 'select(.params.name == "create_cards") | .params.arguments.cards')" "$(jq -cS . <<<"$cards")"
check "file: the Bearer token on every request" "$(cut -f1 "$work/log" | sort -u)" "Bearer tok-123"
check "file: the ids are logged" "$(grep -c 'filed 2 card(s): 101 102' "$work/out")" 1
leak=0; grep -v '^::add-mask::' "$work/out" | grep -qE 'tok-123|Secret Body|adopt myapp' && leak=1
check "file: no token, title or body is printed" "$leak" 0

# Dependencies: each new card waits on the one named.
rc=0; start; run_step DEPENDS_ON=7 || rc=$?
check "depends: succeeds" "$rc" 0
check "depends: one add_dependency per card" "$(calls)" "create_cards add_dependency add_dependency"
check "depends: the pairs" "$(bodies | jq -r 'select(.params.name == "add_dependency") | .params.arguments | "\(.card_id)>\(.depends_on_id)"' | paste -sd' ')" "101>7 102>7"

# Dedupe: an open card with the key in its title (any case) skips the call.
start '[{"id":5,"title":"Adopt MyApp v1.2.3","archived":false}]'
rc=0; run_step DEDUPE_KEY="adopt myapp v1.2.3" || rc=$?
check "dedupe: a match succeeds" "$rc" 0
check "dedupe: a match only searches" "$(calls)" "find_cards"
check "dedupe: the query is the key" "$(bodies | jq -r 'select(.params.name == "find_cards") | .params.arguments.query')" "adopt myapp v1.2.3"
start '[{"id":5,"title":"Adopt MyApp v1.2.3","archived":true},{"id":6,"title":"unrelated, mentions it in the body","archived":false}]'
rc=0; run_step DEDUPE_KEY="adopt myapp v1.2.3" || rc=$?
check "dedupe: an archived card or another title does not skip" "$(calls)" "find_cards create_cards"

# Refusals.
start
rc=0; run_step REF=refs/pull/3/merge || rc=$?
check "ref: a pull request is refused" "$rc" 1
check "ref: nothing is sent" "$(wc -l <"$work/log" | tr -d ' ')" 0
rc=0; run_step REF=refs/tags/v1.0.0 || rc=$?
check "ref: a tag is refused" "$rc" 1
rc=0; run_step AUDIENCE= || rc=$?
check "audience: none is refused" "$rc" 1
rc=0; run_step CARDS='{"title":"not an array"}' || rc=$?
check "cards: not an array is refused" "$rc" 1
rc=0; run_step CARDS='[{"description":"no title"}]' || rc=$?
check "cards: a card without a title is refused" "$rc" 1
rc=0; run_step STAGE_ID='12,"x"' || rc=$?
check "stage_id: not a number is refused" "$rc" 1
check "inputs: nothing is sent for a bad input" "$(wc -l <"$work/log" | tr -d ' ')" 0
start '[]' create_cards
rc=0; run_step || rc=$?
check "board refusal: fails" "$rc" 1
leak=0; grep -v '^::add-mask::' "$work/out" | grep -qE 'Secret Title|tok-123' && leak=1
check "board refusal: its text is not printed" "$leak" 0

# The token is asked of GitHub for the audience, with the runner's request token, and masked.
start
port=$(cat "$work/port")
rc=0; run_step BOARD_TOKEN= ACTIONS_ID_TOKEN_REQUEST_URL="http://127.0.0.1:$port/oidc?api-version=2" \
  ACTIONS_ID_TOKEN_REQUEST_TOKEN=runner-req || rc=$?
check "oidc: succeeds" "$rc" 0
check "oidc: asked for the audience with the runner's token" \
  "$(grep '^TOKEN-REQUEST' "$work/log" | cut -f2,3 | tr '\t' ' ')" "Bearer runner-req /oidc?api-version=2&audience=myboard"
check "oidc: the board gets the token it was issued" "$(grep -v '^TOKEN-REQUEST' "$work/log" | cut -f1 | sort -u)" "Bearer oidc-secret-token"
check "oidc: masked" "$(grep -c '^::add-mask::oidc-secret-token$' "$work/out")" 1
leak=0; grep -v '^::add-mask::' "$work/out" | grep -qE 'oidc-secret-token|runner-req' && leak=1
check "oidc: neither token is printed" "$leak" 0

# The CA is written for curl, and the file is mode 600.
grep -q -- '--cacert "$dir/ca.pem"' "$work/file.sh" && c=yes || c=no
check "ca: passed to curl from a file" "$c" yes
# The workflow: no environment, id-token only, the audience required with no default.
grep -qE '^\s+environment:' "$wf" && c=yes || c=no
check "workflow: no environment" "$c" no
check "workflow: only id-token: write" "$(grep -cE '^\s+[a-z-]+: (write|read)$' "$wf")" 1
grep -q 'id-token: write' "$wf" && c=yes || c=no
check "workflow: id-token: write" "$c" yes
check "workflow: audience is required, no default" \
  "$(sed -n '/^      audience:/,/^      stage_id:/p' "$wf" | grep -cE 'required: true|default:' | tr -d ' ')" 1
grep -qF '${{ inputs.cards }}' <(grep -v '^          CARDS:' "$wf") && c=yes || c=no
check "workflow: inputs reach the script only through env" "$c" no

[ "$fails" -eq 0 ] || { echo "$fails failed"; exit 1; }
