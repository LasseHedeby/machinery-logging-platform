#!/usr/bin/env bash
# Local end-to-end test of the MLP Python services WITHOUT Docker.
# Runs audit-anchor, event-router and console on localhost with temp dirs and
# exercises: push ingestion, syslog-file ingestion, classification, hash chain,
# console login/RBAC, policy editor + hot-reload, and audit-of-console-actions.
#
# Usage: ./tests/e2e-local.sh        (requires python3, curl, jq)
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
export REPO
T=$(mktemp -d /tmp/mlp-e2e.XXXXXX)
PORT_A=18181   # audit-anchor
PORT_R=18191   # event-router
PORT_C=18180   # console
PASS=0; FAIL=0
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }

cleanup() {
  [[ -f "$T/audit.pid" ]] && kill "$(cat "$T/audit.pid")" 2>/dev/null
  [[ -f "$T/router.pid" ]] && kill "$(cat "$T/router.pid")" 2>/dev/null
  [[ -f "$T/console.pid" ]] && kill "$(cat "$T/console.pid")" 2>/dev/null
  if [[ "${KEEP_TMP:-0}" == "1" ]]; then echo "temp dir kept: $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT

mkdir -p "$T/logs/incoming" "$T/logs/classified" "$T/logs/spool" "$T/audit" "$T/keys"
touch "$T/logs/incoming/syslog.log"
cp "$REPO/config/policy.yaml" "$T/policy.yaml"

# ---------------------------------------------------------------- craft events
python3 - "$T" <<'PY'
import json, os, sys
sys.path.insert(0, os.path.join(os.environ["REPO"], "services"))
from common import event_schema as es
t = sys.argv[1]
json.dump(es.new_event("press-01", "intervention.parameter_change", severity="warning",
    actor={"type": "user", "id": "tech-7", "auth_method": "hmi-pin"},
    software={"component": "safety-plc", "version_from": "1.2.3", "version_to": "1.2.4",
              "hash_sha256": "a" * 64},
    details={"parameter": "max_speed", "smoke": True}, result="success"),
    open(os.path.join(t, "push_event.json"), "w"))
json.dump(es.new_event("press-01", "safety.demand", severity="critical",
    actor={"type": "unknown", "id": "op", "auth_method": "physical"},
    details={"function": "e-stop"}),
    open(os.path.join(t, "syslog_safety.json"), "w"))
json.dump(es.new_event("press-01", "operational.cycle", details={"cycle": 1}),
    open(os.path.join(t, "syslog_op.json"), "w"))
PY

# ---------------------------------------------------------------- start services
PYTHONPATH="$REPO/services" PORT=$PORT_A AUDIT_DATA_DIR="$T/audit" AUDIT_KEYS_DIR="$T/keys" \
  AUDIT_INGEST_TOKEN=testtoken ANCHOR_INTERVAL_SECONDS=3600 VERIFY_INTERVAL_SECONDS=3600 \
  python3 "$REPO/services/audit-anchor/app.py" > "$T/audit.log" 2>&1 &
echo $! > "$T/audit.pid"

PYTHONPATH="$REPO/services" PORT=$PORT_R SYSLOG_FILE="$T/logs/incoming/syslog.log" \
  CLASSIFIED_DIR="$T/logs/classified" SPOOL_DIR="$T/logs/spool" POLICY_FILE="$T/policy.yaml" \
  AUDIT_URL="http://127.0.0.1:$PORT_A" AUDIT_INGEST_TOKEN=testtoken MACHINE_PUSH_TOKEN=pushtoken \
  MQTT_HOST=127.0.0.1 MQTT_PORT=1 \
  python3 "$REPO/services/event-router/app.py" > "$T/router.log" 2>&1 &
echo $! > "$T/router.pid"

PYTHONPATH="$REPO/services" PORT=$PORT_C CONSOLE_DB="$T/console.db" CONSOLE_SECRET_KEY=testsecretkey \
  CONSOLE_ADMIN_PASSWORD=adminpass123 CONSOLE_COOKIE_SECURE=false POLICY_FILE="$T/policy.yaml" \
  AUDIT_URL="http://127.0.0.1:$PORT_A" AUDIT_INGEST_TOKEN=testtoken \
  ROUTER_URL="http://127.0.0.1:$PORT_R" PROMETHEUS_URL="http://127.0.0.1:9" \
  GRAFANA_URL="http://127.0.0.1:9" GRAFANA_ADMIN_PASSWORD=x GITHUB_REPO="" \
  DEPLOY_DIR="$T" COMPOSE_FILE="$T/nope.yml" \
  python3 "$REPO/services/console/app.py" > "$T/console.log" 2>&1 &
echo $! > "$T/console.pid"

wait_health() { # url, name
  for _ in $(seq 1 30); do
    curl -sk --max-time 2 "$1" >/dev/null 2>&1 && return 0
    sleep 0.5
  done
  echo "service $2 did not become healthy; log tail:"; tail -20 "$T/$2.log" 2>/dev/null
  return 1
}
wait_health "http://127.0.0.1:$PORT_A/health" audit || exit 1
wait_health "http://127.0.0.1:$PORT_R/health" router || exit 1
wait_health "http://127.0.0.1:$PORT_C/api/health" console || exit 1
ok "all three services healthy"

A="http://127.0.0.1:$PORT_A"; R="http://127.0.0.1:$PORT_R"; C="http://127.0.0.1:$PORT_C"

# ---------------------------------------------------------------- 1. push path
CODE=$(curl -sk -o /dev/null -w "%{http_code}" -X POST "$R/events" \
  -H "X-Machine-Token: pushtoken" -H "Content-Type: application/json" \
  --data-binary @"$T/push_event.json")
[[ "$CODE" == "202" ]] && ok "push endpoint accepts event (202)" || bad "push returned $CODE"
CODE=$(curl -sk -o /dev/null -w "%{http_code}" -X POST "$R/events" \
  -H "X-Machine-Token: wrong" -H "Content-Type: application/json" --data-binary @"$T/push_event.json")
[[ "$CODE" == "401" ]] && ok "push endpoint rejects bad token (401)" || bad "bad token returned $CODE"

# ---------------------------------------------------------------- 2. syslog file path
# Mix legacy tab-separated lines and new rsyslog JSON-wrapped lines (incl. repeated E-STOP)
printf '%s\t%s\t%s\t%s\t%s\t%s\n' "2026-12-22T21:00:00Z" "press-01" "192.168.10.50" "safetyplc" "2" \
  "$(cat "$T/syslog_safety.json")" >> "$T/logs/incoming/syslog.log"
printf '%s\t%s\t%s\t%s\t%s\t%s\n' "2026-12-22T21:00:01Z" "press-01" "192.168.10.51" "machine-sim" "6" \
  "$(cat "$T/syslog_op.json")" >> "$T/logs/incoming/syslog.log"
printf '%s\t%s\t%s\t%s\t%s\t%s\n' "2026-12-22T21:00:02Z" "press-01" "192.168.10.50" "safetyplc" "2" \
  "E-STOP pressed (legacy text)" >> "$T/logs/incoming/syslog.log"
printf '{"timereported":"2026-12-22T22:00:02Z","hostname":"press-01","source_ip":"192.168.10.50","programname":"safetyplc","syslog_severity":"2","msg":"E-STOP pressed (legacy text)"}\n' \
  >> "$T/logs/incoming/syslog.log"
sleep 4

# ---------------------------------------------------------------- 3. classification output
SAFETY_LINES=$(wc -l < "$T/logs/classified/safety.jsonl")
OP_LINES=$(wc -l < "$T/logs/classified/operational.jsonl")
[[ "$SAFETY_LINES" -eq 4 ]] && ok "safety.jsonl has 4 events (push, syslog safety, 2x repeated legacy)" \
  || bad "safety.jsonl has $SAFETY_LINES lines (expected 4)"
[[ "$OP_LINES" -eq 1 ]] && ok "operational.jsonl has 1 event" || bad "operational.jsonl has $OP_LINES lines"
grep -q '"matched_rule_id":"R1"' "$T/logs/classified/safety.jsonl" && ok "intervention classified via R1" || bad "R1 stamp missing"
grep -q '"matched_rule_id":"R2"' "$T/logs/classified/safety.jsonl" && ok "safety.demand classified via R2" || bad "R2 stamp missing"
grep -q '"matched_rule_id":"R3"' "$T/logs/classified/safety.jsonl" && ok "legacy programname classified via R3" || bad "R3 stamp missing"
grep -q '"_raw":true' "$T/logs/classified/safety.jsonl" && ok "raw legacy message wrapped as raw payload" || bad "raw payload missing"

# verify event-router /metrics sends a single clean HTTP response (no trailing null/HTTP frame)
METRICS_RAW=$(curl -sk -i "$R/metrics")
HTTP_COUNT=$(echo "$METRICS_RAW" | grep -c "^HTTP/")
[[ "$HTTP_COUNT" -eq 1 ]] && ! echo "$METRICS_RAW" | grep -qx "null" \
  && ok "event-router /metrics returns single clean HTTP response" \
  || bad "event-router /metrics corrupted (HTTP_COUNT=$HTTP_COUNT)"

# ---------------------------------------------------------------- 4. chain
sleep 2
REPORT=$(curl -sk "$A/verify")
echo "$REPORT" | jq -e '.valid == true' >/dev/null && ok "chain verifies VALID" || bad "chain invalid: $(echo "$REPORT" | jq -c '.errors[:3]')"
RECS=$(echo "$REPORT" | jq '.records')
[[ "$RECS" -eq 4 ]] && ok "chain has 4 records (repeated legacy safety event NOT dropped)" || bad "chain has $RECS records (expected 4)"
EXPORT=$(curl -sk "$A/export/interventions?format=json")
echo "$EXPORT" | jq -e '.records[] | select(.event._raw == true)' >/dev/null && ok "raw payload present in chain export" || bad "raw payload missing in export"
echo "$EXPORT" | jq -e '.records[] | select(.event.software.component == "safety-plc")' >/dev/null && ok "software identification present in export" || bad "software block missing"
CSV=$(curl -sk "$A/export/interventions?format=csv")
echo "$CSV" | head -1 | grep -q "software_hash_sha256" && ok "CSV export has documented columns" || bad "CSV header wrong"

# ---------------------------------------------------------------- 5. console auth + pages
CODE=$(curl -sk -o /dev/null -w "%{http_code}" -c "$T/cookies.txt" -X POST "$C/login" \
  --data-urlencode "username=admin" --data-urlencode "password=adminpass123")
[[ "$CODE" == "303" ]] && ok "console login redirects (303)" || bad "login returned $CODE"
CODE=$(curl -sk -b "$T/cookies.txt" -o "$T/status.html" -w "%{http_code}" "$C/")
[[ "$CODE" == "200" ]] && grep -q "Platform status" "$T/status.html" && ok "status page renders" || bad "status page failed ($CODE)"
CODE=$(curl -sk -b "$T/cookies.txt" -o "$T/comp.html" -w "%{http_code}" "$C/compliance")
[[ "$CODE" == "200" ]] && grep -q "VALID" "$T/comp.html" && ok "compliance page shows VALID chain" || bad "compliance page failed ($CODE)"
CODE=$(curl -sk -o /dev/null -w "%{http_code}" "$C/")
[[ "$CODE" == "303" ]] && ok "anonymous redirected to login" || bad "anonymous got $CODE"

# ---------------------------------------------------------------- 6. policy editor + CSRF + hot reload
# POST without CSRF token must be rejected (403)
CODE=$(curl -sk -b "$T/cookies.txt" -o /dev/null -w "%{http_code}" -X POST "$C/policy" \
  --data-urlencode "version=1.1" --data-urlencode "default_classification=operational")
[[ "$CODE" == "403" ]] && ok "policy POST without CSRF rejected (403)" || bad "missing CSRF returned $CODE"
# GET /logout must be rejected (405)
CODE=$(curl -sk -b "$T/cookies.txt" -o /dev/null -w "%{http_code}" "$C/logout")
[[ "$CODE" == "405" ]] && ok "GET /logout rejected (405)" || bad "GET /logout returned $CODE"

CSRF=$(curl -sk -b "$T/cookies.txt" "$C/policy" | grep -o 'name="csrf_token" value="[^"]*"' | head -1 | cut -d'"' -f4)
CODE=$(curl -sk -b "$T/cookies.txt" -o /dev/null -w "%{http_code}" -X POST "$C/policy" \
  --data-urlencode "csrf_token=$CSRF" \
  --data-urlencode "version=1.1" \
  --data-urlencode "default_classification=operational" \
  --data-urlencode "rule_id=R1" --data-urlencode "rule_class=safety" \
  --data-urlencode 'rule_match={"field":"category","equals":"intervention"}')
[[ "$CODE" == "303" ]] && ok "policy save redirects (303)" || bad "policy save returned $CODE"
grep -q "version: '1.1'\|version: \"1.1\"\|version: 1.1" "$T/policy.yaml" && ok "policy file updated on disk" || bad "policy file not updated"
# hot reload: send another event, router must pick up new policy (only R1 remains)
curl -sk -X POST "$R/events" -H "X-Machine-Token: pushtoken" -H "Content-Type: application/json" \
  --data-binary @"$T/syslog_op.json" >/dev/null
sleep 3
PV=$(curl -sk "$R/health" | jq -r .policy_version)
[[ "$PV" == "1.1" ]] && ok "router hot-reloaded policy v1.1" || bad "router policy version is $PV"
UNCL=$(wc -l < "$T/logs/classified/unclassified.jsonl")
[[ "$UNCL" -ge 1 ]] && ok "operational event now falls to default -> unclassified.jsonl" || bad "unclassified.jsonl empty"
# invalid policy rejected
CODE=$(curl -sk -b "$T/cookies.txt" -o /dev/null -w "%{http_code}" -X POST "$C/policy" \
  --data-urlencode "csrf_token=$CSRF" \
  --data-urlencode "version=1.2" --data-urlencode "default_classification=operational" \
  --data-urlencode "rule_id=R9" --data-urlencode "rule_class=safety" \
  --data-urlencode 'rule_match={invalid json')
[[ "$CODE" == "400" ]] && ok "invalid policy JSON rejected (400)" || bad "invalid policy returned $CODE"

# ---------------------------------------------------------------- 7. console actions audited
sleep 1
EXPORT=$(curl -sk "$A/export/interventions?format=json")
echo "$EXPORT" | jq -e '.records[] | select(.machine_id == "platform-console" and .event.details.action == "policy_save")' >/dev/null \
  && ok "policy_save audited into chain as platform-console event" || bad "policy_save audit event missing"
echo "$EXPORT" | jq -e '.records[] | select(.machine_id == "platform-console" and .event.event_type == "intervention.access")' >/dev/null \
  && ok "console logins audited into chain" || bad "login audit events missing"

# ---------------------------------------------------------------- 8. RBAC
curl -sk -b "$T/cookies.txt" -o /dev/null -X POST "$C/users/create" \
  --data-urlencode "csrf_token=$CSRF" \
  --data-urlencode "username=auditor1" --data-urlencode "password=AuditorPass123" --data-urlencode "role=auditor"
curl -sk -c "$T/aud.txt" -o /dev/null -X POST "$C/login" \
  --data-urlencode "username=auditor1" --data-urlencode "password=AuditorPass123"
CODE=$(curl -sk -b "$T/aud.txt" -o /dev/null -w "%{http_code}" "$C/policy")
[[ "$CODE" == "403" ]] && ok "auditor blocked from policy editor (403)" || bad "auditor policy returned $CODE"
CODE=$(curl -sk -b "$T/aud.txt" -o /dev/null -w "%{http_code}" "$C/compliance")
[[ "$CODE" == "200" ]] && ok "auditor can open compliance read-out" || bad "auditor compliance returned $CODE"
CODE=$(curl -sk -b "$T/aud.txt" -o /dev/null -w "%{http_code}" -H "X-Original-URL: /api/audit/verify" -H "X-Original-Method: GET" "$C/auth/verify?scope=audit")
[[ "$CODE" == "200" ]] && ok "forward_auth allows auditor on read-only audit API" || bad "forward_auth audit returned $CODE"
CODE=$(curl -sk -b "$T/aud.txt" -o /dev/null -w "%{http_code}" -H "X-Original-URL: /api/audit/ingest" -H "X-Original-Method: POST" "$C/auth/verify?scope=audit")
[[ "$CODE" == "403" ]] && ok "forward_auth blocks write/ingest on audit scope (403)" || bad "forward_auth audit ingest returned $CODE"
# Real Caddy Portainer request sends X-Original-URL: / (path only) + ?scope=portainer
CODE=$(curl -sk -b "$T/aud.txt" -o /dev/null -w "%{http_code}" -H "X-Original-URL: /" "$C/auth/verify?scope=portainer")
[[ "$CODE" == "403" ]] && ok "forward_auth blocks auditor from Portainer (403)" || bad "forward_auth portainer auditor returned $CODE"
CODE=$(curl -sk -b "$T/cookies.txt" -o /dev/null -w "%{http_code}" -H "X-Original-URL: /" "$C/auth/verify?scope=portainer")
[[ "$CODE" == "200" ]] && ok "forward_auth allows admin on Portainer (200)" || bad "forward_auth portainer admin returned $CODE"
# Default-deny unrecognized/unscoped forward_auth requests
CODE=$(curl -sk -b "$T/aud.txt" -o /dev/null -w "%{http_code}" -H "X-Original-URL: /" "$C/auth/verify")
[[ "$CODE" == "403" ]] && ok "forward_auth default-denies unscoped path (403)" || bad "forward_auth unscoped returned $CODE"
CODE=$(curl -sk -o /dev/null -w "%{http_code}" "$C/auth/verify?scope=grafana")
[[ "$CODE" == "401" ]] && ok "forward_auth rejects anonymous (401)" || bad "forward_auth anonymous returned $CODE"
HDRS=$(curl -sk -D - -o /dev/null -b "$T/aud.txt" -H "X-Original-URL: /grafana/" "$C/auth/verify?scope=grafana")
echo "$HDRS" | grep -qi "X-MLP-User: auditor1" && ok "forward_auth injects X-MLP-User header" || bad "X-MLP-User header missing"

# ---------------------------------------------------------------- 9. tamper detection live
echo "== tamper simulation =="
python3 - "$T" <<'PY'
import json, os, sys
t = sys.argv[1]
p = os.path.join(t, "audit", "chain.jsonl")
lines = [json.loads(l) for l in open(p) if l.strip()]
lines[0]["event"]["details"]["parameter"] = "TAMPERED"
with open(p, "w") as f:
    for r in lines:
        f.write(json.dumps(r) + "\n")
PY
REPORT=$(curl -sk "$A/verify")
echo "$REPORT" | jq -e '.valid == false' >/dev/null && ok "live tamper detected by /verify" || bad "tamper NOT detected"

echo
echo "======================================"
echo "LOCAL E2E RESULT: $PASS passed, $FAIL failed"
echo "(logs in $T — set KEEP_TMP=1 to keep)"
echo "======================================"
[[ "$FAIL" -eq 0 ]]
