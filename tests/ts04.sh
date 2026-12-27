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
cleanup() { tamper restore || echo "Chưa khôi phục được kho, chạy lại tests/ts04.sh"; k delete deployment billing-vault --ignore-not-found --wait=false; }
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
  check "$1, mã HTTP" "$2 *" "$result"
  check "$1, lý do" "$3" "$(field reason <<<"$app")"
  if [ "$2" != 200 ]; then check "$1, không lộ số lượng" 0 "$(grep -c quantity <<<"$result" || true)"; fi
  last_app=$app
}

echo; echo "== 1. Kho chỉ có bản mã; đọc được khi có OPA và Vault"
tamper show
read_s01 doc-that 200 None
check "đọc ra đúng 7" '*"quantity":7}' "$(call "$order" "$INVENTORY/S01" "$RUN-lai")"
sleep 1
vault_id=$(field vault_request_id <<<"$last_app")
audit=$(v logs vault-0 --since-time="$start" | grep -F "\"id\":\"$vault_id\"" | grep -F '"type":"response"' || true)
check "audit của Vault khớp request_id trong log app" "transit/decrypt/inventory-kek inventory" \
  "$(field request.path <<<"$audit") $(field auth.metadata.common_name <<<"$audit")"

echo; echo "== 2. Kẻ sửa được tệp kho nhưng không có khóa"
# "tamper backup" between two cases also restores the original records first
tamper flip-ciphertext;            read_s01 sua-1-bit-ban-ma 500 integrity_failure
tamper backup; tamper flip-dek;    read_s01 sua-dek-da-boc 500 integrity_failure
tamper backup; tamper swap; tamper show
read_s01 trao-s01-s02 500 integrity_failure
check "đối chứng: DEK, nonce, tag của dòng tráo đều thật, chỉ sai AAD" 0 "$(tamper read-s01-as-s02)"
tamper backup;                     read_s01 khoi-phuc 200 None

echo; echo "== 3. Billing bị chiếm: có SVID thật, có đường tới Vault, có cả DEK đã bọc"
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
check "Billing không đăng nhập được, dù có ghi role hay không" 2 "$(grep -c '^login .* 4[0-9][0-9] ' <<<"$result")"
check "Billing không mở được DEK" "unwrap 403 *" "$(tail -1 <<<"$result")"
echo; echo "-- Đối chứng, cùng lệnh từ pod Inventory:"
result=$(k exec -i "$(first_pod inventory)" -c app -- python - "$wrapped" < tests/vault_try.py); echo "$result"
check "Inventory mở được cùng DEK đó" "unwrap 200 *" "$(tail -1 <<<"$result")"

echo; echo "== Audit của Vault trong lượt chạy (đã lọc; Vault tự băm HMAC token, khóa và bản mã)"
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
                          "result": "từ chối" if refused else "cho phép"}, ensure_ascii=False))' > "evidence/ts04/$RUN-audit.jsonl"
billing_ip=$(pods billing-vault | cut -d' ' -f2)
echo "Các dòng của Billing ($billing_ip):"; grep -F "\"$billing_ip\"" "evidence/ts04/$RUN-audit.jsonl" || true
check "audit ghi đủ 3 lần Billing bị từ chối" 3 "$(grep -F "\"$billing_ip\"" "evidence/ts04/$RUN-audit.jsonl" | grep -c '"result": "từ chối"' || true)"

echo; echo "== 4. Vault khởi động lại nên bị niêm phong"
v delete pod vault-0    # the KEK is only decrypted in memory, so a restart seals Vault
for _ in $(seq 60); do
  case $(v exec vault-0 -- vault status -format=json 2>/dev/null | tr -d ' \n' || true) in *'"sealed":true'*) break;; esac; sleep 1
done
read_s01 vault-niem-phong 503 vault_unavailable
deploy/vault.sh > /dev/null
read_s01 mo-niem-phong 200 None
finish
