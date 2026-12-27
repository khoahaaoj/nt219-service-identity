#!/usr/bin/env bash
# TS-04 (Track H, T4): the database file alone reveals no quantity, and edited or swapped records are detected.
#
#   1. The file holds only ciphertext; an authorized read matches one line of Vault's audit log.
#   2. An edited ciphertext, an edited DEK and two swapped records are all detected.
#   3. A compromised Billing with a real SVID and the wrapped DEK cannot unwrap it.
#   4. A sealed Vault means 503, and reads work again after unsealing.
#
# Usage: tests/ts04.sh    (after deploy/up.sh; it restarts Vault and unseals it again)
# Output: evidence/ts04/<run>.txt and <run>-audit.jsonl
cd "$(dirname "$0")/.."
source tests/lib.sh
start_evidence ts04
# kubectl in namespace vault
v() { $KUBECTL -n vault "$@"; }
# tamper <command>: run tests/tamper.py in the Inventory pod
tamper() { k exec -i "$(first_pod inventory)" -c app -- python - "$1" < tests/tamper.py; }
# Put the original database back, even if the script stops halfway
cleanup() { tamper restore || echo "The database was not restored, run tests/ts04.sh again"; k delete deployment billing-vault --ignore-not-found --wait=false; }
order=$(first_pod order)
wait_ready "$order"
start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
tamper backup
trap cleanup EXIT

# read_s01 <case> <HTTP status> <reason in the log>: Order reads S01, then check the reply and Inventory's log.
# Leaves the log line in $last_app.
read_s01() {
  local id="$RUN-$1" result app
  result=$(call "$order" "$INVENTORY/S01" "$id")
  app=$(log_of app "$id")
  echo; echo "-- $1: $result"; echo "app:   $app"
  check "$1, HTTP status" "$2 *" "$result"
  check "$1, reason" "$3" "$(field reason <<<"$app")"
  if [ "$2" != 200 ]; then check "$1, no quantity revealed" 0 "$(grep -c quantity <<<"$result" || true)"; fi
  last_app=$app
}

echo; echo "== 1. The database holds only ciphertext; reading needs OPA and Vault"
tamper show
read_s01 genuine-read 200 None
check "decrypts to 7" '*"quantity":7}' "$(call "$order" "$INVENTORY/S01" "$RUN-again")"
sleep 1
vault_id=$(field vault_request_id <<<"$last_app")
audit=$(v logs vault-0 --since-time="$start" | grep -F "\"id\":\"$vault_id\"" | grep -F '"type":"response"' || true)
check "Vault audit matches the request_id in the app log" "transit/decrypt/inventory-kek inventory" \
  "$(field request.path <<<"$audit") $(field auth.metadata.common_name <<<"$audit")"

echo; echo "== 2. Attacker who can edit the database file but has no key"
# "tamper backup" between two cases also restores the original records first
tamper flip-ciphertext;            read_s01 flipped-ciphertext-bit 500 integrity_failure
tamper backup; tamper flip-dek;    read_s01 altered-wrapped-dek 500 integrity_failure
tamper backup; tamper swap; tamper show
read_s01 swapped-s01-s02 500 integrity_failure
check "control: DEK, nonce and tag of the swapped record are genuine, only the AAD is wrong" 0 "$(tamper read-s01-as-s02)"
tamper backup;                     read_s01 restored 200 None

echo; echo "== 3. Compromised Billing: real SVID, a route to Vault and the wrapped DEK"
# Copy Billing's deployment and add the route to Vault, as an attacker who controls the pod could
k get deployment billing -o json | python3 -c '
import json, sys
d = json.load(sys.stdin)
name = "billing-vault"
spec = d["spec"]["template"]["spec"]
envoy = next(c for c in spec["containers"] if c["name"] == "envoy")
envoy["args"] += ["--config-yaml", "$(VAULT_EGRESS)"]
envoy.setdefault("env", []).append({"name": "VAULT_EGRESS", "valueFrom": {"configMapKeyRef": {"name": "envoy", "key": "vault-egress.yaml"}}})
envoy["volumeMounts"].append({"name": "vault-ca", "mountPath": "/vault-ca", "readOnly": True})
spec["volumes"].append({"name": "vault-ca", "configMap": {"name": "vault-ca"}})
d["spec"]["selector"]["matchLabels"]["app"] = d["spec"]["template"]["metadata"]["labels"]["app"] = name
print(json.dumps({"apiVersion": d["apiVersion"], "kind": d["kind"], "metadata": {"name": name, "namespace": "shop"}, "spec": d["spec"]}))' |
  k apply -f -
k rollout status deployment/billing-vault --timeout=120s
billing=$(first_pod billing-vault)
for _ in $(seq 30); do case $(call "$billing" http://127.0.0.1:9002/v1/sys/health "$RUN-health") in 200*) break;; esac; sleep 1; done
wrapped=$(tamper wrapped-dek)
echo; echo "-- Billing:"
result=$(k exec -i "$billing" -c app -- python - "$wrapped" < tests/vault_try.py); echo "$result"
check "Billing cannot log in, with or without naming the role" 2 "$(grep -c '^login .* 4[0-9][0-9] ' <<<"$result")"
check "Billing cannot unwrap the DEK" "unwrap 403 *" "$(tail -1 <<<"$result")"
echo; echo "-- Control, same command from the Inventory pod:"
result=$(k exec -i "$(first_pod inventory)" -c app -- python - "$wrapped" < tests/vault_try.py); echo "$result"
check "Inventory unwraps the same DEK" "unwrap 200 *" "$(tail -1 <<<"$result")"

echo; echo "== Vault audit for this run (filtered; Vault itself replaces tokens, keys and ciphertext with an HMAC)"
sleep 1
v logs vault-0 --since-time="$start" | python3 -c '
import json, sys
for line in sys.stdin:
    if not line.startswith("{"):
        continue
    row = json.loads(line)
    request, auth = row["request"], row.get("auth", {})
    # Login failures are in response.data (hashed), permission failures are in error
    refused = row.get("error") or row.get("response", {}).get("data", {}).get("error")
    if row["type"] == "response" and request["path"].startswith(("auth/cert/login", "transit/")):
        print(json.dumps({"time": row["time"], "path": request["path"], "from": request.get("remote_address"), "id": request["id"],
                          "common_name": auth.get("metadata", {}).get("common_name"), "policies": auth.get("policies"),
                          "result": "denied" if refused else "allowed"}, ensure_ascii=False))' > "evidence/ts04/$RUN-audit.jsonl"
billing_ip=$(pods billing-vault | cut -d' ' -f2)
echo "Lines from Billing ($billing_ip):"; grep -F "\"$billing_ip\"" "evidence/ts04/$RUN-audit.jsonl" || true
check "audit records all 3 refusals of Billing" 3 "$(grep -F "\"$billing_ip\"" "evidence/ts04/$RUN-audit.jsonl" | grep -c '"result": "denied"' || true)"

echo; echo "== 4. Vault restarts and comes back sealed"
v delete pod vault-0    # the KEK is only decrypted in memory, so a restart seals Vault
for _ in $(seq 60); do
  case $(v exec vault-0 -- vault status -format=json 2>/dev/null | tr -d ' \n' || true) in *'"sealed":true'*) break;; esac; sleep 1
done
read_s01 vault-sealed 503 vault_unavailable
deploy/vault.sh > /dev/null
read_s01 vault-unsealed 200 None
finish
