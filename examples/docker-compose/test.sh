#!/usr/bin/env bash
# Runs the compose quick start and checks the sample app's answers.
# Usage: examples/docker-compose/test.sh   (needs Docker with compose)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
"$HERE/setup.sh"
docker compose up -d --wait mysql
docker compose up -d tenant-guard app
trap 'docker compose logs --tail 30 tenant-guard app; docker compose down -v; rm -rf demo' EXIT
for _ in $(seq 60); do curl -sf 127.0.0.1:8080/admin/stats >/dev/null 2>&1 && break; sleep 1; done

fail=0
expect() { # name, expected substring, curl args...
  local name=$1 want=$2; shift 2
  local got; got=$(curl -s -w ' %{http_code}' "$@" | tr -d '\n' || true)
  if [[ "$got" == *"$want"* ]]; then echo "ok - $name"; else echo "not ok - $name: $got"; fail=1; fi
}
ADA=(-H 'X-User: ada@acme.test')
CY=(-H 'X-User: cy@globex.test')
J=(-H 'content-type: application/json')
expect "Acme sees its projects" '[{"id":1,"name":"Rocket"},{"id":2,"name":"Anvil"}]' "${ADA[@]}" 127.0.0.1:8080/projects
expect "Globex sees its own" '[{"id":3,"name":"Laser"}]' "${CY[@]}" 127.0.0.1:8080/projects
expect "Acme reads its tasks" '"title":"Order fuel"' "${ADA[@]}" 127.0.0.1:8080/projects/1/tasks
expect "Globex can't read Acme's tasks" ' 404' "${CY[@]}" 127.0.0.1:8080/projects/1/tasks
expect "Acme adds a task" '{"id":' "${ADA[@]}" "${J[@]}" -d '{"title":"Launch"}' 127.0.0.1:8080/projects/1/tasks
expect "Globex can't add one to Acme's project" ' 404' "${CY[@]}" "${J[@]}" -d '{"title":"Sabotage"}' 127.0.0.1:8080/projects/2/tasks
expect "Globex creates a project" '{"id":' "${CY[@]}" "${J[@]}" -d '{"name":"Death ray"}' 127.0.0.1:8080/projects
expect "...and only Globex sees it" '"Death ray"' "${CY[@]}" 127.0.0.1:8080/projects
expect "...not Acme" '"Anvil"}] 200' "${ADA[@]}" 127.0.0.1:8080/projects
expect "the platform job counts every tenant" '[{"name":"Acme","projects":2},{"name":"Globex","projects":2}]' 127.0.0.1:8080/admin/stats
expect "an unknown user is turned away" ' 401' -H 'X-User: eve@evil.test' 127.0.0.1:8080/projects
exit $fail
