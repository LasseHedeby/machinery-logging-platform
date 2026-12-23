#!/usr/bin/env bash
# MLP end-to-end smoke test — run ON the platform host after install:
#   cd deploy && ./smoke-test.sh
# Requires: curl, jq, bash (installed by install.sh). Uses only localhost ports
# and the Caddy entry point (https://$CADDY_DOMAIN, self-signed/internal CA).
set -uo pipefail
cd "$(dirname "$0")"

PASS=0; FAIL=0
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }

# Log queries must use query_range (instant /query does not return log streams).
loki_count() { # $1 = additional LogQL filter, e.g. '|= "uuid"'
  curl -sk -G http://127.0.0.1:3100/loki/api/v1/query_range \
    --data-urlencode "query={job=\"mlp/events\"} $1" \
    --data-urlencode "start=$(date -u -d '15 minutes ago' +%s)000000000" \
    --data-urlencode "end=$(date -u +%s)000000000" \
    --data-urlencode "limit=200" 2>/dev/null | jq '[.data.result[].values[]] | length' 2>/dev/null
}

[[ -f .env ]] || { echo "no .env — run install.sh first"; exit 1; }
set -a; . .env; set +a

DOMAIN="${CADDY_DOMAIN:-localhost}"
BASE="https://${DOMAIN}"
CURL=(curl -sk --max-time 20 --resolve "${DOMAIN}:443:127.0.0.1")
COOKIES=$(mktemp); AUD_COOKIES=$(mktemp)
trap 'rm -f "$COOKIES" "$AUD_COOKIES"' EXIT

echo "== 1. containers =="
RUNNING=$(docker compose --env-file .env ps --status running --services 2>/dev/null | wc -l)
if [[ "$RUNNING" -ge 14 ]]; then ok "all 14 services running ($RUNNING)"; else bad "only $RUNNING services running"; docker compose --env-file .env ps; fi

echo "== 2. console login (admin) =="
CODE=$("${CURL[@]}" -o /dev/null -w "%{http_code}" -c "$COOKIES" -X POST "$BASE/login" \
  --data-urlencode "username=admin" --data-urlencode "password=${CONSOLE_ADMIN_PASSWORD}")
[[ "$CODE" == "303" ]] && ok "login redirects (303)" || bad "login returned $CODE"
grep -q mlp_session "$COOKIES" && ok "session cookie set" || bad "no session cookie"

echo "== 3. status page =="
CODE=$("${CURL[@]}" -b "$COOKIES" -o /dev/null -w "%{http_code}" "$BASE/")
[[ "$CODE" == "200" ]] && ok "status page 200" || bad "status page returned $CODE"

echo "== 4. inject safety-class event (MQTT path) =="
RESP=$("${CURL[@]}" -X POST http://127.0.0.1:8090/inject -H 'Content-Type: application/json' \
  -d '{"event_type":"intervention.parameter_change","via":"mqtt","details":{"smoke":true}}')
EVENT_ID=$(echo "$RESP" | jq -r .event_id 2>/dev/null)
if [[ -n "$EVENT_ID" && "$EVENT_ID" != "null" ]]; then ok "injected event $EVENT_ID"; else bad "inject failed: $RESP"; fi
sleep 12

echo "== 5. event visible in Loki =="
N=$(loki_count "|= \"$EVENT_ID\"")
[[ "${N:-0}" -ge 1 ]] && ok "event found in Loki" || bad "event NOT found in Loki"

echo "== 6. event present in audit chain =="
CHAIN=$(curl -sk http://127.0.0.1:8080/verify)
echo "$CHAIN" | jq -e '.valid == true' >/dev/null 2>&1 && ok "chain verifies VALID" || bad "chain INVALID: $(echo "$CHAIN" | jq -c '.errors[:3]')"
echo "$CHAIN" | jq -e '.records >= 1' >/dev/null 2>&1 && ok "chain has records" || bad "chain empty"
N=$(curl -sk "http://127.0.0.1:8080/export/interventions?format=json" | jq --arg id "$EVENT_ID" '[.records[] | select(.event_id == $id)] | length' 2>/dev/null)
[[ "${N:-0}" -ge 1 ]] && ok "injected event found in chain export" || bad "event NOT in chain export"

echo "== 7. syslog path (legacy safety PLC, rule R3) =="
SYS_UUID=$(cat /proc/sys/kernel/random/uuid)
SYS_TS=$(date -u +%Y-%m-%dT%H:%M:%S.000Z)
SYS_EVT="{\"schema_version\":\"1.0\",\"event_id\":\"$SYS_UUID\",\"machine_id\":\"smoke-syslog\",\"timestamp\":\"$SYS_TS\",\"event_type\":\"safety.demand\",\"category\":\"safety\",\"severity\":\"critical\",\"actor\":{\"type\":\"unknown\",\"id\":\"smoke\",\"auth_method\":\"physical\"},\"details\":{\"function\":\"e-stop\",\"smoke\":true}}"
echo "<134>$(date -u '+%b %d %H:%M:%S') smoke-host safetyplc: $SYS_EVT" > /dev/udp/127.0.0.1/514
sleep 12
N=$(curl -sk "http://127.0.0.1:8080/export/interventions?format=json" | jq --arg id "$SYS_UUID" '[.records[] | select(.event_id == $id)] | length' 2>/dev/null)
[[ "${N:-0}" -ge 1 ]] && ok "syslog safety event reached the chain (classified via programname rule)" || bad "syslog event NOT in chain"
N=$(loki_count "|= \"smoke-syslog\"")
[[ "${N:-0}" -ge 1 ]] && ok "syslog event found in Loki" || bad "syslog event NOT in Loki"

echo "== 8. RBAC enforcement =="
CSRF=$("${CURL[@]}" -b "$COOKIES" "$BASE/users" | grep -o 'name="csrf_token" value="[^"]*"' | head -1 | cut -d'"' -f4)
"${CURL[@]}" -b "$COOKIES" -o /dev/null -X POST "$BASE/users/create" \
  --data-urlencode "csrf_token=${CSRF}" \
  --data-urlencode "username=smoke-auditor" --data-urlencode "password=SmokeTest1234!" --data-urlencode "role=auditor"
"${CURL[@]}" -c "$AUD_COOKIES" -o /dev/null -X POST "$BASE/login" \
  --data-urlencode "username=smoke-auditor" --data-urlencode "password=SmokeTest1234!"
CODE=$("${CURL[@]}" -b "$AUD_COOKIES" -o /dev/null -w "%{http_code}" "$BASE/api/audit/verify")
[[ "$CODE" == "200" ]] && ok "auditor can read audit API" || bad "auditor audit API returned $CODE"
CODE=$("${CURL[@]}" -b "$AUD_COOKIES" -o /dev/null -w "%{http_code}" "$BASE/policy")
[[ "$CODE" == "403" ]] && ok "auditor cannot open policy editor (403)" || bad "auditor policy page returned $CODE"
CODE=$(curl -sk --max-time 20 --resolve "${DOMAIN}:9443:127.0.0.1" -b "$AUD_COOKIES" -o /dev/null -w "%{http_code}" "https://${DOMAIN}:9443/")
[[ "$CODE" == "403" ]] && ok "auditor blocked from Portainer :9443 (403)" || bad "auditor Portainer :9443 returned $CODE"
CODE=$("${CURL[@]}" -o /dev/null -w "%{http_code}" "$BASE/")
[[ "$CODE" == "303" ]] && ok "anonymous redirected to login (303)" || bad "anonymous status returned $CODE"
CODE=$("${CURL[@]}" -b "$AUD_COOKIES" -o /dev/null -w "%{http_code}" "$BASE/api/audit/export/interventions?format=csv")
[[ "$CODE" == "200" ]] && ok "auditor can export CSV via console proxy" || bad "CSV export returned $CODE"
# Disable temporary smoke-auditor account so no hardcoded-password user remains active
"${CURL[@]}" -b "$COOKIES" -o /dev/null -X POST "$BASE/users/action" \
  --data-urlencode "csrf_token=${CSRF}" \
  --data-urlencode "target=smoke-auditor" --data-urlencode "action=disable"

echo "== 9. Grafana SSO proxy =="
CODE=$("${CURL[@]}" -b "$COOKIES" -o /dev/null -w "%{http_code}" "$BASE/grafana/api/health")
[[ "$CODE" == "200" ]] && ok "Grafana reachable through SSO proxy" || bad "Grafana proxy returned $CODE"

echo
echo "======================================"
echo "SMOKE TEST RESULT: $PASS passed, $FAIL failed"
echo "======================================"
[[ "$FAIL" -eq 0 ]]
