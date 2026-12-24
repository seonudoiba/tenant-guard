#!/usr/bin/env bash
# End-to-end test of the Helm chart (deploy/helm/tenant-guard).
#
# Offline, with Helm in Docker: lint, and the renders that must fail or differ.
# Then in a throwaway Kubernetes (k3s in a Docker container), against the test
# database (TG_BACKEND, see backend.sh), reached by its address on Docker's
# bridge network:
#   standalone  two replicas behind a NodePort Service, the secrets in a Secret
#               made by hand: readiness, non-root, logins and tenant isolation
#               through the Service, the audit log, metrics, reload, and
#               helm upgrade with and without a restart;
#   sidecar     the config and a chart-made Secret, and the container from the
#               release notes added to an application pod: the application
#               reaches the proxy on 127.0.0.1 only.
# Uses the image tenant-guard:test (tests/e2e/docker.sh builds it) and, as the
# application in the sidecar test, mariadb:11.4 for its client.
# Test-only credentials; nothing here is used outside this test.
# Usage: [TG_BACKEND=mysql84|mariadb] [TG_IMAGE=tenant-guard:test] tests/e2e/helm.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
. "$HERE/backend.sh"
IMAGE="${TG_IMAGE:-tenant-guard:test}"
K3S_IMAGE=rancher/k3s:v1.34.2-k3s1
HELM_IMAGE=alpine/helm:3.19.0
APP_IMAGE=mariadb:11.4
K3S=tg-test-k3s
NS=tg-test
NODE_PORT=30307
CHART="$ROOT/deploy/helm/tenant-guard"
WORK="$(mktemp -d)"
export MSYS_NO_PATHCONV=1

docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "no image $IMAGE: run tests/e2e/docker.sh first" >&2; exit 2; }
echo "backend: $TG_BACKEND ($DB_CONTAINER); image: $IMAGE; cluster: $K3S_IMAGE"
start_db
db < "$HERE/schema.sql"
if [ "$DB_KIND" = mariadb ]; then db < "$HERE/schema-mariadb.sql"; fi
db < "$HERE/seed.sql"
DB_IP=$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' "$DB_CONTAINER")

cleanup() {
  docker rm -f "$K3S" >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT

pass=0; fail=0
ok() { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/        /'; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected [$2], got [$3]"; fi; }
has() { if printf '%s' "$3" | grep -Eq "$2"; then ok "$1"; else bad "$1" "expected /$2/ in: $3"; fi; }

# Helm sees the chart at /chart and the work folder at /work; in the cluster's
# network namespace, so the API server is on 127.0.0.1.
helm() {
  docker run --rm -i --network "container:$K3S" -v "$(winpath "$CHART"):/chart:ro" -v "$(winpath "$WORK"):/work" \
    -e KUBECONFIG=/work/kubeconfig -w /work "$HELM_IMAGE" "$@"
}
helm_offline() { docker run --rm -v "$(winpath "$CHART"):/chart:ro" -v "$(winpath "$WORK"):/work" -w /work "$HELM_IMAGE" "$@"; }
kc() { docker exec -i "$K3S" kubectl -n "$NS" "$@"; }

# The test config: the e2e template, with the chart's listen addresses, the
# database by its bridge address, and the secrets at their mount path.
mkdir -p "$WORK/secrets"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/token.key"
head -c 48 /dev/urandom | base64 > "$WORK/secrets/platform.key"
printf 'tg-backend-test' > "$WORK/secrets/backend.pass"
"$HERE/certs.sh" "$WORK" >/dev/null 2>&1
HASH=$(php -r 'echo "*".strtoupper(sha1(sha1("legacy-test-pw", true)));')
SHA2=$(echo app-test-pw | docker run --rm -i "$IMAGE" hash-password | sed -n 's/^caching_sha2_hash = "\(.*\)"$/\1/p')
sed -e 's/^addr = "127.0.0.1:33307"/addr = "{{ include "tenant-guard.listenAddr" . }}"/' \
  -e 's/^admin_addr = "127.0.0.1:39307"/admin_addr = "{{ include "tenant-guard.adminAddr" . }}"/' \
  -e "s/127.0.0.1:33306/$DB_IP:3306/" -e 's/^path = "audit.jsonl"/path = "-"/' \
  -e 's|"secrets/|"/etc/tenant-guard/secrets/|' \
  -e "s/@HASH@/$HASH/" -e "s|@SHA2@|$SHA2|" -e "s|@SHA2_RSA@|$SHA2|" \
  "$HERE/tenant-guard.toml.in" > "$WORK/tenant-guard.toml"
# The same with countries denied, for the upgrades.
sed -e 's/^global = \["countries"\]/global = []/' -e 's/^deny = \["platform_users"\]/deny = ["platform_users", "countries"]/' \
  "$WORK/tenant-guard.toml" > "$WORK/deny-countries.toml"
SECRET_FILES="token.key platform.key backend.pass mysql-ca.pem proxy-cert.pem proxy-key.pem"
# Values that put the secrets in a chart-made Secret.
{ echo "secrets:"; echo "  files:"
  for f in $SECRET_FILES; do echo "    $f: |-"; tr -d '\r\0' < "$WORK/secrets/$f" | sed 's/^/      /'; echo; done; } > "$WORK/secret-values.yaml"
cat > "$WORK/common.yaml" <<EOF
image:
  repository: ${IMAGE%:*}
  tag: ${IMAGE##*:}
  pullPolicy: Never
EOF

echo "Chart, offline:"
has "helm lint --strict" '1 chart\(s\) linted, 0 chart\(s\) failed' \
  "$(helm_offline lint /chart --strict -f /chart/ci/test-values.yaml 2>&1)"
has "without secrets the render stops and says what to set" 'set secrets.existingSecret' "$(helm_offline template t /chart 2>&1)"
has "an unknown mode is refused by the values schema" 'mode.*(must be one of|value must be)' \
  "$(helm_offline template t /chart -f /chart/ci/test-values.yaml --set mode=central 2>&1)"
o=$(helm_offline template t /chart -f /chart/ci/test-values.yaml --set mode=sidecar 2>&1)
check "sidecar mode renders only the ConfigMap and the Secret" "ConfigMap Secret" \
  "$(printf '%s\n' "$o" | sed -n 's/^kind: //p' | sort | tr '\n' ' ' | sed 's/ $//')"
has "  ...and its config listens on 127.0.0.1" 'addr = "127.0.0.1:3307"' "$o"
o=$(helm_offline template t /chart -f /chart/ci/test-values.yaml 2>&1)
has "standalone: listens on all addresses, admin on 127.0.0.1" 'addr = "0.0.0.0:3307".*admin_addr = "127.0.0.1:9307"' "$(printf '%s' "$o" | tr '\n' ' ')"
check "  ...and the Service has no metrics port" 0 "$(printf '%s\n' "$o" | grep -c 'name: metrics')"
o=$(helm_offline template t /chart -f /chart/ci/test-values.yaml --set metrics.enabled=true 2>&1)
has "metrics.enabled: admin on all addresses and a metrics port" 'admin_addr = "0.0.0.0:9307".*name: metrics' "$(printf '%s' "$o" | tr '\n' ' ')"
has "metrics.enabled in sidecar mode is refused" 'metrics.enabled is for standalone' \
  "$(helm_offline template t /chart -f /chart/ci/test-values.yaml --set mode=sidecar --set metrics.enabled=true 2>&1)"
a=$(helm_offline template t /chart -f /chart/ci/test-values.yaml | grep checksum/config)
b=$(helm_offline template t /chart -f /chart/ci/test-values.yaml --set-file config=/work/tenant-guard.toml | grep checksum/config)
check "a config change changes the pod checksum" 1 "$([ -n "$a" ] && [ "$a" != "$b" ] && echo 1 || echo 0)"
check "  ...unless rollOnConfigChange is false" 0 \
  "$(helm_offline template t /chart -f /chart/ci/test-values.yaml --set rollOnConfigChange=false | grep -c checksum/)"

echo "Cluster:"
docker rm -f "$K3S" >/dev/null 2>&1
docker run -d --name "$K3S" --privileged -e K3S_KUBECONFIG_MODE=644 "$K3S_IMAGE" \
  server --disable=traefik,servicelb,metrics-server,local-storage >/dev/null
for _ in $(seq 90); do docker exec "$K3S" kubectl get serviceaccount default >/dev/null 2>&1 && break; sleep 2; done
docker exec "$K3S" cat /etc/rancher/k3s/k3s.yaml > "$WORK/kubeconfig"
docker save "$IMAGE" | docker exec -i "$K3S" ctr images import - >/dev/null
docker save "$APP_IMAGE" | docker exec -i "$K3S" ctr images import - >/dev/null
K3S_IP=$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' "$K3S")
docker exec "$K3S" kubectl create namespace "$NS" >/dev/null
check "the k3s node is ready" True \
  "$(docker exec "$K3S" kubectl get nodes -o jsonpath='{.items[0].status.conditions[?(@.type=="Ready")].status}')"

echo "Standalone:"
docker cp "$(winpath "$WORK/secrets")" "$K3S:/work-secrets" >/dev/null
args=""; for f in $SECRET_FILES; do args="$args --from-file=$f=/work-secrets/$f"; done
kc create secret generic tg-secrets $args >/dev/null
o=$(helm install tg /chart -n "$NS" -f common.yaml --set-file config=tenant-guard.toml \
  --set secrets.existingSecret=tg-secrets --set service.type=NodePort --set service.nodePort=$NODE_PORT \
  --set metrics.enabled=true --wait --timeout 180s 2>&1)
has "helm install --wait succeeds" 'STATUS: deployed' "$o"
has "  ...and the notes name the Service address" "tg-tenant-guard\.$NS\.svc:3307" "$o"
check "two pods are ready" "true true" "$(kc get pods -l app.kubernetes.io/instance=tg -o jsonpath='{range .items[*]}{.status.containerStatuses[0].ready}{" "}{end}' | sed 's/ $//')"
check "the proxy processes run as uid 65532" "65532 65532" \
  "$(docker exec "$K3S" ps -o user,args | awk '$2 ~ /tenant-guard$/ && $3 == "run" {print $1}' | sort | tr '\n' ' ' | sed 's/ $//')"
check "a PodDisruptionBudget allows one pod down" 1 "$(kc get pdb tg-tenant-guard -o jsonpath='{.spec.maxUnavailable}')"
check "the service account token is not mounted" false "$(kc get pod -l app.kubernetes.io/instance=tg -o jsonpath='{.items[0].spec.automountServiceAccountToken}')"
POD=$(kc get pods -l app.kubernetes.io/instance=tg -o jsonpath='{.items[0].metadata.name}')
has "check-config in the pod (TENANT_GUARD_CONFIG)" '^configuration OK' "$(kc exec "$POD" -- tenant-guard check-config 2>&1)"

case "$DB_KIND" in
  mysql) TLS="--ssl-mode=REQUIRED" ;;
  mariadb) TLS="--ssl --disable-ssl-verify-server-cert" ;;
esac
# The database container's own client, through the NodePort on the k3s node.
app() { docker exec -i "$DB_CONTAINER" "$DB_CLIENT" -h "$K3S_IP" -P $NODE_PORT -N -uapp -papp-test-pw $TLS app 2>&1 | grep -v 'Using a password'; }
T1=$(kc exec "$POD" -- tenant-guard token sign --tenant 1)
d1=$(db -N -e "SELECT COUNT(*) FROM app.orders WHERE tenant_id=1")
check "TLS login through the Service; tenant 1 counts only its orders" "$d1" "$(echo "SET @__tenant='$T1'; SELECT COUNT(*) FROM orders;" | app)"
check "tenant 1 asking for tenant 2's rows gets none" 0 "$(echo "SET @__tenant='$T1'; SELECT COUNT(*) FROM orders WHERE tenant_id=2;" | app)"
has "a denied table is refused" 'tenant-guard: deny_table' "$(echo "SET @__tenant='$T1'; SELECT * FROM platform_users;" | app)"
check "a global table is readable" 1 "$(echo "SET @__tenant='$T1'; SELECT COUNT(*) > 0 FROM countries;" | app)"
has "the audit log goes to kubectl logs" '"decision":"rewrite"' "$(kc logs -l app.kubernetes.io/instance=tg --tail=-1 2>/dev/null)"
has "metrics through the Service's metrics port" '^tg_connections_total' \
  "$(docker exec "$K3S" kubectl get --raw "/api/v1/namespaces/$NS/services/tg-tenant-guard:metrics/proxy/metrics" 2>&1)"
has "kubectl exec ... tenant-guard reload" '^config reloaded \(generation 2\)' "$(kc exec "$POD" -- tenant-guard reload 2>&1)"

echo "Upgrades:"
before=$(kc get pods -l app.kubernetes.io/instance=tg -o jsonpath='{.items[*].metadata.name}')
o=$(helm upgrade tg /chart -n "$NS" --reuse-values --set-file config=deny-countries.toml --wait --timeout 180s 2>&1)
has "helm upgrade with a changed config" 'STATUS: deployed' "$o"
kc rollout status deploy/tg-tenant-guard --timeout=120s >/dev/null 2>&1
after=$(kc get pods -l app.kubernetes.io/instance=tg --field-selector=status.phase=Running -o jsonpath='{.items[*].metadata.name}')
check "  ...replaced the pods (rollOnConfigChange)" 0 "$(for p in $before; do printf '%s\n' $after | grep -cx "$p"; done | awk '{s += $1} END {print s + 0}')"
has "  ...and the new config is in effect" 'tenant-guard: deny_table' "$(echo "SET @__tenant='$T1'; SELECT * FROM countries;" | app)"

before=$(kc get pods -l app.kubernetes.io/instance=tg --field-selector=status.phase=Running -o jsonpath='{.items[*].metadata.name}')
o=$(helm upgrade tg /chart -n "$NS" --reuse-values --set-file config=tenant-guard.toml --set rollOnConfigChange=false --wait --timeout 180s 2>&1)
has "helm upgrade with rollOnConfigChange=false" 'STATUS: deployed' "$o"
# The checksum annotation goes away once, which restarts the pods this one time.
kc rollout status deploy/tg-tenant-guard --timeout=120s >/dev/null 2>&1
before=$(kc get pods -l app.kubernetes.io/instance=tg --field-selector=status.phase=Running -o jsonpath='{.items[*].metadata.name}')
helm upgrade tg /chart -n "$NS" --reuse-values --set-file config=deny-countries.toml --wait --timeout 180s >/dev/null 2>&1
sleep 5
after=$(kc get pods -l app.kubernetes.io/instance=tg --field-selector=status.phase=Running -o jsonpath='{.items[*].metadata.name}')
check "  ...a later config change keeps the pods" "$before" "$after"
# The kubelet updates the mounted file within about a minute; reload until the
# change shows (every pod).
seen=0
for _ in $(seq 24); do
  for p in $after; do kc exec "$p" -- tenant-guard reload >/dev/null 2>&1; done
  # Several logins, as the Service spreads them over the pods.
  denied=0
  last=""
  for _ in 1 2 3 4 5 6; do
    r=$(echo "SET @__tenant='$T1'; SELECT * FROM countries;" | app)
    if printf '%s' "$r" | grep -q deny_table; then denied=$((denied + 1)); else last="$r"; fi
  done
  if [ $denied = 6 ]; then seen=1; break; fi
  sleep 5
done
check "  ...and a reload in the pods applies it" 1 "$seen"
if [ $seen = 0 ]; then
  echo "last answer that was not a refusal: $last"
  for p in $after; do echo "--- $p:"; kc exec "$p" -- tenant-guard reload 2>&1; kc logs "$p" --tail=5 2>&1 | cut -c1-300; done
  kc get configmap tg-tenant-guard -o jsonpath='{.data.tenant-guard\.toml}' | grep -E '^(deny|global) ='
fi

echo "Sidecar:"
o=$(helm install tgs /chart -n "$NS" -f common.yaml -f secret-values.yaml --set mode=sidecar \
  --set-file config=tenant-guard.toml 2>&1)
has "helm install in sidecar mode" 'STATUS: deployed' "$o"
check "  ...made the ConfigMap and the Secret only" "configmap/tgs-tenant-guard secret/tgs-tenant-guard" \
  "$(kc get deploy,svc,configmap,secret -l app.kubernetes.io/instance=tgs -o name | sort | tr '\n' ' ' | sed 's/ $//')"
snippet=$(printf '%s\n' "$o" | sed -n '/^# --- tenant-guard sidecar/,/^# --- end of the tenant-guard sidecar/p')
{
  cat <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  replicas: 1
  selector:
    matchLabels: {app: app}
  template:
    metadata:
      labels: {app: app}
    spec:
      containers:
        - name: app
          image: $APP_IMAGE
          imagePullPolicy: Never
          command: ["sleep", "infinity"]
EOF
  printf '%s\n' "$snippet" | sed 's/^/      /'
} > "$WORK/app.yaml"
o=$(docker exec -i "$K3S" kubectl -n "$NS" apply -f - < "$WORK/app.yaml" 2>&1)
has "the application Deployment with the snippet from the notes applies" 'deployment.apps/app created' "$o"
kc rollout status deploy/app --timeout=120s >/dev/null 2>&1
APP_POD=$(kc get pods -l app=app -o jsonpath='{.items[0].metadata.name}')
check "the sidecar runs as a native sidecar and is ready" "Always true" \
  "$(kc get pod "$APP_POD" -o jsonpath='{.spec.initContainers[0].restartPolicy} {.status.initContainerStatuses[0].ready}')"
sql() { kc exec -i "$APP_POD" -c app -- mariadb -h "$1" -P 3307 -N -ulegacy -plegacy-test-pw --skip-ssl app 2>&1; }
check "the application logs in on 127.0.0.1; tenant 1 counts only its orders" "$d1" \
  "$(echo "SET @__tenant='$T1'; SELECT COUNT(*) FROM orders;" | sql 127.0.0.1)"
POD_IP=$(kc get pod "$APP_POD" -o jsonpath='{.status.podIP}')
has "  ...and the proxy is not reachable on the pod's address" "Can't connect|refused" "$(echo 'SELECT 1;' | sql "$POD_IP")"
has "reload in the sidecar" '^config reloaded' "$(kc exec "$APP_POD" -c tenant-guard -- tenant-guard reload 2>&1)"

echo "$pass passed, $fail failed"
exit $(( fail > 0 ))
