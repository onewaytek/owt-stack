#!/usr/bin/env bash
# Proves charts/owt-app renders what templates/openshift renders, fixture by fixture.
#
#   charts/owt-app/tests/render-equivalence.sh            # every fixture
#   charts/owt-app/tests/render-equivalence.sh redis-port # the ones named
#
# Each fixtures/<case>/ holds an app's deploy as apply.sh reads it (params.env, and
# jobs/<JOB>.env), a `templates` file naming the optional templates the app keeps
# beside app.yaml (redis, egress, tunnel, cronjob, monitoring), and values.yaml, the
# same deploy as the chart's values. The old side is apply.sh itself, run with
# --apply against a stand-in `oc` that keeps what it would apply and hands every
# other call (`oc process --local`) to the real oc; the new side is `helm template`.
# Both are normalised the same way (one list, sorted by kind and name, keys sorted
# with `yq -P 'sort_keys(..)'`, comments dropped), and the old side is given the
# differences the chart makes on purpose before the two are compared:
#
# - no ImageStream, and no image.openshift.io/triggers annotation;
# - the image placeholder <NAME>:<CHANNEL> is <repository>@<digest>;
# - argocd.argoproj.io/sync-options: Prune=false,Delete=false on the CNPG Cluster.
#
# Any other difference fails, with the diff. After the fixtures, the chart's own
# features (ExternalSecrets, settings, persistence, pod annotations) render and the
# schema refuses values without a digest or postgresMajor.
#
# Needs bash 4, oc, helm, yq (mikefarah, v4) and jq; no cluster.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
chart=$(cd "$here/.." && pwd)
root=$(cd "$chart/../.." && pwd)
templates=$root/templates/openshift
for tool in oc helm yq jq; do
  command -v "$tool" >/dev/null || { echo "$tool is not on the PATH" >&2; exit 2; }
done
real_oc=$(command -v oc)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# A YAML stream (a file, or - for stdin) as one JSON array of its objects, with
# oc's Lists unwrapped and empty documents dropped.
objects() {
  yq -o=json ea '[.]' "$1" | jq '[.[] | select(. != null) | if .kind == "List" then .items[] else . end]'
}

# A JSON array of objects as the YAML the comparison reads: sorted by kind, then
# namespace and name, keys sorted.
normal() {
  jq -S 'sort_by(.kind, .metadata.namespace, .metadata.name)' | yq -P 'sort_keys(..)' -
}

# The old side with the chart's intended differences applied.
expected() {
  local placeholder=$1 pinned=$2
  jq --arg placeholder "$placeholder" --arg pinned "$pinned" '
    [ .[]
      | select(.kind != "ImageStream")
      | if .metadata.annotations then
          del(.metadata.annotations["image.openshift.io/triggers"])
          | if .metadata.annotations == {} then del(.metadata.annotations) else . end
        else . end
      | walk(if type == "object" and .image == $placeholder then .image = $pinned else . end)
      | if .kind == "Cluster" then
          .metadata.annotations["argocd.argoproj.io/sync-options"] = "Prune=false,Delete=false"
        else . end
    ]'
}

# The value of KEY in a params.env (the last line wins, one pair of quotes off).
param() {
  sed -n "s/^$2=//p" "$1" | tail -n 1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}

failed=0
compare() {
  local case=$1 dir=$here/fixtures/$1 deploy=$work/$1
  mkdir -p "$deploy/bin"
  cp "$templates/app.yaml" "$templates/apply.sh" "$dir/params.env" "$deploy/"
  [ -d "$dir/jobs" ] && cp -r "$dir/jobs" "$deploy/"
  local flags=(--apply) t
  for t in $(cat "$dir/templates" 2>/dev/null); do
    cp "$templates/$t.yaml" "$deploy/"
    [ "$t" = monitoring ] && flags+=(--monitoring)
  done
  # The stand-in: `oc apply -f FILE` keeps FILE; everything else is the real oc.
  cat >"$deploy/bin/oc" <<EOF
#!/usr/bin/env bash
if [ "\$1" = apply ]; then
  for a in "\$@"; do [ "\${prev:-}" = -f ] && { cat "\$a"; echo '---'; } >>"$deploy/old.yaml"; prev=\$a; done
  exit 0
fi
exec "$real_oc" "\$@"
EOF
  chmod +x "$deploy/bin/oc"
  : >"$deploy/old.yaml"
  PATH="$deploy/bin:$PATH" bash "$deploy/apply.sh" "${flags[@]}" >"$deploy/apply.log" 2>&1 ||
    { echo "FAIL $case: apply.sh failed"; cat "$deploy/apply.log"; failed=1; return; }

  local name channel image digest
  name=$(param "$dir/params.env" NAME)
  channel=$(param "$dir/params.env" CHANNEL)
  image=$(yq '.image.repository' "$dir/values.yaml")
  digest=$(yq '.image.digest' "$dir/values.yaml")
  objects "$deploy/old.yaml" | expected "$name:${channel:-rc}" "$image@$digest" | normal >"$deploy/old.norm.yaml"
  helm template "$name" "$chart" -f "$dir/values.yaml" >"$deploy/new.yaml" ||
    { echo "FAIL $case: helm template failed"; failed=1; return; }
  objects "$deploy/new.yaml" | normal >"$deploy/new.norm.yaml"
  if diff -u --label "$case: templates/openshift" --label "$case: charts/owt-app" \
    "$deploy/old.norm.yaml" "$deploy/new.norm.yaml"; then
    echo "ok   $case ($(jq length <(objects "$deploy/new.yaml")) objects)"
  else
    echo "FAIL $case: the renders differ (above)"
    failed=1
  fi
}

# A render of the chart that must fail, and say why.
refuses() {
  local label=$1 want=$2 out
  shift 2
  if out=$(helm template t "$chart" "$@" 2>&1); then
    echo "FAIL $label: rendered"; failed=1
  elif ! grep -q -- "$want" <<<"$out"; then
    echo "FAIL $label: refused without naming $want:"; echo "$out"; failed=1
  else
    echo "ok   $label"
  fi
}

# A render of the chart that must hold every jq condition given.
holds() {
  local label=$1 values=$2 rendered cond
  shift 2
  rendered=$(helm template t "$chart" -f "$values" | objects -) ||
    { echo "FAIL $label: helm template failed"; failed=1; return; }
  for cond in "$@"; do
    jq -e "$cond" <<<"$rendered" >/dev/null ||
      { echo "FAIL $label: $cond"; failed=1; return; }
  done
  echo "ok   $label"
}

cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  for d in "$here"/fixtures/*/; do cases+=("$(basename "$d")"); done
fi
for c in "${cases[@]}"; do compare "$c"; done

base=$here/fixtures/minimal/values.yaml
refuses "no digest" "digest" -f "$base" --set image.digest=
refuses "no postgresMajor" "postgresMajor" -f "$base" --set postgresMajor=
refuses "a tag for a digest" "digest" -f "$base" --set image.digest=latest
refuses "a tunnel host alone" "tunnel" -f "$base" --set tunnel.host=myapp.example.com
refuses "a route timeout without a unit" "routeTimeout" -f "$base" --set routeTimeout=300
refuses "a role prefix with a hyphen" "rolePrefix" -f "$base" --set database.rolePrefix=my-app
refuses "a negative minReadySeconds" "minReadySeconds" -f "$base" --set minReadySeconds=-1
refuses "an unknown liveness type" "livenessType" -f "$base" --set probes.livenessType=exec
refuses "an init container without a name" "name" -f "$base" --set-json extraInitContainers='[{"args":["x"]}]'
refuses "an extra route without a host" "host" -f "$base" --set-json extraRoutes='[{"name":"x"}]'
refuses "an extra route timeout without a unit" "timeout" -f "$base" --set-json extraRoutes='[{"name":"x","host":"h","timeout":"5"}]'
holds "defaults leave the own-template options out" "$base" \
  '.[] | select(.kind == "Deployment") | (.spec | has("minReadySeconds") | not)
     and (.spec.template.spec.initContainers | length == 1)
     and (.spec.template.spec.containers[0] | has("lifecycle") | not)
     and (.spec.template.spec.containers[0].livenessProbe | has("httpGet") and (has("timeoutSeconds") | not))' \
  '[.[] | select(.kind == "Route")] | length == 1' \
  '.[] | select(.kind == "Cluster") | .spec | has("postgresql") | not'
holds "defaults render the adoption options as before" "$base" \
  '.[] | select(.kind == "Cluster") | .spec
     | .resources == {requests: {cpu: "100m", memory: "256Mi"}, limits: {memory: "512Mi"}}
       and .bootstrap.initdb == {database: "myapp", owner: "myapp"}' \
  '[.[] | select(.kind == "Route") | .metadata.annotations | keys]
     == [["haproxy.router.openshift.io/hsts_header", "haproxy.router.openshift.io/timeout"]]' \
  '[.[] | select(.kind == "Route") | .spec | has("httpHeaders")] | any | not' \
  '.[] | select(.kind == "Deployment") | .spec.template.spec.initContainers[0].env[]
     | select(.name == "DATABASE_URL") | .valueFrom.secretKeyRef.name == "myapp-db-app"'
holds "adoption options" "$here/adopt.yaml" \
  '.[] | select(.kind == "Cluster") | .spec
     | .resources == {requests: {cpu: "50m", memory: "1Gi"}, limits: {memory: "2Gi"}}' \
  '.[] | select(.kind == "Cluster") | .spec.bootstrap.initdb
     == {database: "myapp_db", owner: "myapp_db_user", secret: {name: "myapp-owner"}}' \
  '[.[] | select(.kind == "Deployment") | .spec.template.spec.initContainers[0].env[]
     | select(.name == "DATABASE_URL") | .valueFrom.secretKeyRef.name] == ["myapp-owner"]' \
  '[.. | objects | select(.name? == "DATABASE_URL" and has("value")) | .value]
     | length == 2 and all(endswith("/myapp_db"))' \
  '[.[] | select(.kind == "Route")] | length == 2 and all(.[];
     .metadata.annotations["haproxy.router.openshift.io/disable_cookies"] == "true"
     and .metadata.annotations["haproxy.router.openshift.io/set-forwarded-headers"] == "replace"
     and .metadata.annotations["haproxy.router.openshift.io/hsts_header"] == "max-age=31536000"
     and .spec.httpHeaders.actions.request[0].name == "CF-Connecting-IP"
     and .spec.httpHeaders.actions.request[0].action.set.value == "%[req.hdr(x-forwarded-for)]")' \
  '[.[] | select(.kind == "Route") | {(.metadata.name): .metadata.annotations["haproxy.router.openshift.io/timeout"]}]
     | add == {myapp: "30s", "myapp-lan": "1h"}'
refuses "route headers that are not an object" "routeHttpHeaders" -f "$base" --set routeHttpHeaders=x
refuses "a route annotation that is not a string" "routeAnnotations" -f "$base" --set-json routeAnnotations='{"x":true}'
holds "own-template options" "$here/own-template.yaml" \
  '.[] | select(.kind == "Deployment") | .spec.minReadySeconds == 10
     and .spec.template.spec.terminationGracePeriodSeconds == 60' \
  '.[] | select(.kind == "Deployment") | .spec.template.spec as $p
     | ($p.initContainers | map(.name)) == ["migrate", "seed", "warm"]
       and ($p.initContainers[1] | .args == ["seed"] and (has("command") | not)
         and .image == $p.initContainers[0].image and .env == $p.initContainers[0].env
         and .envFrom == $p.initContainers[0].envFrom
         and .volumeMounts == $p.initContainers[0].volumeMounts
         and .resources == $p.initContainers[0].resources
         and .securityContext == $p.initContainers[0].securityContext)
       and ($p.initContainers[2] | .command == ["/bin/warm"] and .args == ["--fast"])' \
  '.[] | select(.kind == "Deployment") | .spec.template.spec.containers[0]
     | .lifecycle.preStop.exec.command == ["/bin/sh", "-c", "myapp drain; sleep 20"]
       and (.envFrom | any(.configMapRef.name == "myapp-extra"))
       and (.envFrom | any(.secretRef.name == "myapp-more"))' \
  '.[] | select(.kind == "Deployment") | .spec.template.spec.containers[0]
     | .startupProbe.periodSeconds == 2 and .startupProbe.failureThreshold == 90
       and (.startupProbe | has("timeoutSeconds") | not)
       and .readinessProbe.periodSeconds == 3 and .readinessProbe.timeoutSeconds == 4
       and .readinessProbe.failureThreshold == 5
       and .readinessProbe.httpGet.path == "/readyz"
       and .livenessProbe.tcpSocket.port == "http" and (.livenessProbe | has("httpGet") | not)
       and .livenessProbe.periodSeconds == 7 and .livenessProbe.timeoutSeconds == 8
       and .livenessProbe.failureThreshold == 9' \
  '.[] | select(.kind == "Cluster") | .spec.postgresql
     | .parameters == {shared_buffers: "256MB", "auto_explain.log_min_duration": "500ms", idle_session_timeout: "0"}
       and .shared_preload_libraries == ["auto_explain"]' \
  '[.[] | select(.kind == "Route")] | length == 3
     and any(.[]; .metadata.name == "myapp-stream" and .spec.host == "stream.myapp.example.com"
       and .metadata.annotations["haproxy.router.openshift.io/timeout"] == "1h"
       and .spec.to.name == "myapp" and .spec.port.targetPort == "http"
       and .spec.tls == {termination: "edge", insecureEdgeTerminationPolicy: "Redirect"})
     and any(.[]; .metadata.name == "myapp-plain"
       and .metadata.annotations["haproxy.router.openshift.io/timeout"] == "30s")'
holds "chart features" "$here/features.yaml" \
  '[.[] | select(.kind == "ExternalSecret")] | length == 4' \
  '.[] | select(.kind == "ExternalSecret" and .metadata.name == "myapp-db-runtime")
     | .spec.target.template.metadata.labels["cnpg.io/reload"] == "true"
       and .spec.target.creationPolicy == "Merge" and .spec.target.deletionPolicy == "Retain"
       and .spec.dataFrom[0].extract.key == "apps/myapp/rc/db-runtime"
       and .metadata.annotations["argocd.argoproj.io/sync-options"] == "Prune=false,Delete=false"' \
  '.[] | select(.kind == "SecretStore") | .spec.provider.vault.auth.kubernetes.role == "myapp"' \
  '.[] | select(.kind == "PersistentVolumeClaim" and .metadata.name == "myapp-exports")
     | .metadata.annotations["argocd.argoproj.io/sync-options"] == "Prune=false,Delete=false"' \
  '.[] | select(.kind == "Deployment" and .metadata.name == "myapp") | .spec.template
     | .metadata.annotations.rotation == "2"
       and (.spec.containers[0].envFrom | last | .configMapRef.name == "myapp-settings")
       and (.spec.initContainers[0].envFrom | last | .configMapRef.name == "myapp-settings")
       and (.spec.containers[0].volumeMounts | any(.mountPath == "/var/lib/myapp/exports"))' \
  '.[] | select(.kind == "ConfigMap" and .metadata.name == "myapp-settings") | .data.PUBLIC_URL == "https://myapp.example.com"'
holds "defaults leave the database and migrate options out" "$base" \
  '.[] | select(.kind == "Cluster") | .spec
     | .managed.roles == [{name: "myapp_runtime", ensure: "present", login: true, inherit: true,
         passwordSecret: {name: "myapp-db-runtime"}}]
       and (.bootstrap.initdb | has("postInitApplicationSQL") | not)' \
  '.[] | select(.kind == "Deployment") | .spec.template.spec.initContainers[0].args == ["migrate"]' \
  '[.[] | select(.kind == "PodDisruptionBudget")] | length == 0'
holds "database, migrate and disruption budget options" "$here/db-options.yaml" \
  '.[] | select(.kind == "Cluster") | .spec
     | .managed.roles == [
         {name: "myapp_runtime", ensure: "present", login: true, inherit: false,
          inRoles: ["myapp_reader"], connectionLimit: 20, passwordSecret: {name: "myapp-db-runtime"}},
         {name: "myapp_reader", ensure: "present", login: false, inherit: true},
         {name: "myapp_batch", login: true, inRoles: ["myapp_reader"], connectionLimit: 5,
          passwordSecret: {name: "myapp-db-batch"}}]
       and .bootstrap.initdb.postInitApplicationSQL
         == ["CREATE EXTENSION IF NOT EXISTS pgcrypto", "GRANT CONNECT ON DATABASE myapp TO myapp_reader"]' \
  '.[] | select(.kind == "Deployment") | .spec.template.spec.initContainers[0].args
     == ["migrate", "--allow-baseline", "--verbose"]' \
  '.[] | select(.kind == "PodDisruptionBudget")
     | .metadata.name == "myapp" and .spec.minAvailable == 1 and (.spec | has("maxUnavailable") | not)
       and .spec.selector.matchLabels == {app: "myapp"}'
holds "a budget with maxUnavailable" "$here/pdb-percent.yaml" \
  '.[] | select(.kind == "PodDisruptionBudget") | .spec.maxUnavailable == "25%" and (.spec | has("minAvailable") | not)'
refuses "a runtime role limit that is not a number" "connectionLimit" -f "$base" --set database.runtimeRole.connectionLimit=many
refuses "an extra role without a name" "name" -f "$base" --set-json database.extraRoles='[{"login":true}]'
refuses "a budget percentage that is not one" "minAvailable" -f "$base" --set podDisruptionBudget.minAvailable=half
holds "defaults leave the route, egress and pg_hba options out" "$base" \
  '[.[] | select(.kind == "Route")] | length == 1' \
  '.[] | select(.kind == "NetworkPolicy" and .metadata.name == "myapp") | .spec.ingress
     | length == 2 and any(.[]; .from[0].namespaceSelector.matchLabels
       == {"policy-group.network.openshift.io/ingress": ""})' \
  '.[] | select(.kind == "Cluster") | .spec | has("postgresql") | not'
holds "hardening options" "$here/hardening.yaml" \
  '[.[] | select(.kind == "Route") | .metadata.name] == ["myapp-lan"]' \
  '.[] | select(.kind == "NetworkPolicy" and .metadata.name == "myapp") | .spec.ingress
     | length == 1 and (tostring | contains("policy-group.network.openshift.io") | not)' \
  '.[] | select(.kind == "NetworkPolicy" and .metadata.name == "myapp-egress")
     | .spec.egress[-1].to[0].ipBlock
     == {cidr: "0.0.0.0/0", except: ["10.0.0.0/8", "192.168.0.0/16"]}' \
  '.[] | select(.kind == "NetworkPolicy" and .metadata.name == "myapp-inherits-egress")
     | .spec.egress[-1].to[0].ipBlock
     == {cidr: "0.0.0.0/0", except: ["10.0.0.0/8", "192.168.0.0/16"]}' \
  '.[] | select(.kind == "NetworkPolicy" and .metadata.name == "myapp-own-egress")
     | .spec.egress[-1].to[0].ipBlock == {cidr: "10.0.0.0/8"}' \
  '.[] | select(.kind == "Cluster") | .spec.postgresql.pg_hba == ["hostnossl all all all reject"]'
refuses "an except that is not a list" "internetExcept" -f "$base" --set egress.internetExcept=10.0.0.0/8
refuses "a pg_hba that is not a list" "pgHba" -f "$base" --set database.pgHba=reject
refuses "route.enabled that is not a boolean" "enabled" -f "$base" --set route.enabled=maybe
exit "$failed"
