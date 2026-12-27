#!/usr/bin/env bash
# TS-03 (Track E, T3): being authenticated is not the same as being authorized.
#
#   1. Billing passes mTLS, but OPA denies it. Order may read S01 only.
#   2. A compromised Billing forwards a forged XFCC header naming Order and is still seen as Billing.
#   3. When OPA dies, Order is refused too (fail closed), and it works again once OPA is back.
#
# Usage: tests/ts03.sh    (after deploy/up.sh)
# Output: evidence/ts03/<run>.txt and <run>-opa-down.jsonl
cd "$(dirname "$0")/.."
source tests/lib.sh
start_evidence ts03
# Remove the attacker's pod and its Envoy config, even if the script stops halfway
cleanup() { k delete deployment billing-evil --ignore-not-found --wait=false; k delete configmap envoy-evil --ignore-not-found; }
trap cleanup EXIT
# Forged header that claims to be Order
FAKE="X-Forwarded-Client-Cert:Hash=$(printf '0%.0s' {1..64});URI=spiffe://shop.test/order"

order=$(first_pod order); billing=$(first_pod billing); inventory=$(first_pod inventory)
wait_ready "$order"

# show <pod> <case> <status> <sku> <expected ID> [header]: call once, then check that the logs of
# Envoy, the app and OPA agree on the caller. The request ID joins Envoy and app; the decision ID joins app and OPA.
show() {
  local id="$RUN-$2" result envoy app opa
  result=$(call "$1" "$INVENTORY/$4" "$id" "${@:6}")
  sleep 1
  app=$(log_of app "$id")
  echo; echo "-- $2: $result"
  envoy=$(log_of envoy "$id")
  echo "envoy: $envoy"
  echo "app:   $app"
  opa=$(k logs "$inventory" -c opa --since=10m | grep -F "\"decision_id\":\"$(field decision_id <<<"$app")\"" || true)
  echo "opa:   $opa"
  check "$2, HTTP status" "$3 *" "$result"
  check "$2, caller seen by the app" "$5" "$(field caller <<<"$app")"
  check "$2, mTLS with TLS 1.3 seen by Envoy" "TLSv1.3 $5" "$(field tls <<<"$envoy") $(field peer_uri <<<"$envoy")"
  check "$2, OPA decision" "$([ "$3" = 200 ] && echo True || echo False) $5" "$(field result <<<"$opa") $(field input.caller <<<"$opa")"
}
echo; echo "== 1. Permissions per service"
show "$order" order-reads-s01 200 S01 spiffe://shop.test/order
show "$billing" billing-reads-s01 403 S01 spiffe://shop.test/billing
show "$order" order-reads-s02 403 S02 spiffe://shop.test/order

echo; echo "== 2. Compromised Billing: real SVID, its Envoy forwards a forged XFCC header naming Order"
# By default Envoy drops an XFCC header coming from its app; this setting makes Billing's Envoy forward it
sed 's/stat_prefix: outbound/stat_prefix: outbound\n                forward_client_cert_details: ALWAYS_FORWARD_ONLY/' deploy/envoy/outbound.yaml |
  k create configmap envoy-evil --from-file=outbound.yaml=/dev/stdin --dry-run=client -o yaml | k apply -f -
sed -e 's/name: billing$/name: billing-evil/' -e 's/app: billing /app: billing-evil /' \
    -e 's/serviceAccountName: billing-evil/serviceAccountName: billing/' \
    -e 's/configMap: { name: envoy }/configMap: { name: envoy-evil }/' deploy/shop/billing.yaml | k apply -f -
k rollout status deployment/billing-evil --timeout=120s
sleep 5
show "$(first_pod billing-evil)" billing-as-order 403 S01 spiffe://shop.test/billing "$FAKE"

echo; echo "== 3. OPA dies: Order must be refused too"
k exec -i "$order" -c app -- python - "$INVENTORY/S01" "$RUN-poll" 15 < tests/poll.py &
poll=$!    # Order keeps calling in the background while OPA is killed
sleep 3
opa_id=$(k get pod "$inventory" -o jsonpath='{.status.containerStatuses[?(@.name=="opa")].containerID}')
# Kill only the OPA container; the kubelet restarts it a moment later
$CTR -n k8s.io tasks kill -s SIGKILL "${opa_id#containerd://}"
wait "$poll"
sleep 1
k logs "$inventory" -c app --since=2m | grep -F "$RUN-poll-" > "evidence/ts03/$RUN-opa-down.jsonl"
summary=$(python3 - "evidence/ts03/$RUN-opa-down.jsonl" <<'P'
import collections, json, sys
rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
for (status, reason), count in collections.Counter((r["status"], r["reason"]) for r in rows).items():
    print(f"{status} {reason}: {count}")
print("200 without decision_id:", sum(r["status"] == 200 and not r["decision_id"] for r in rows))
P
)
echo "$summary"
check "some calls refused because OPA is down" '403 opa_unavailable: *' "$(grep opa_unavailable <<<"$summary")"
check "no call allowed without a decision" '200 without decision_id: 0' "$(tail -1 <<<"$summary")"
# A dead OPA makes the pod NotReady and the Service drops Inventory, so new connections hang and then get 503. Still a refusal.
echo "Calls that never reached Inventory (error returned by the caller's Envoy):"
k logs "$order" -c envoy --since=2m | grep -F "$RUN-poll-" | grep -E '"status":5' || echo "none"
wait_ready "$order"
echo "OPA is back and Order can read S01."
k get pod "$inventory"
finish
