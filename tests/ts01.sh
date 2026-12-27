#!/usr/bin/env bash
# TS-01 (Track A, T1): identity follows the service, not the pod or its IP address.
#
#   1. Three Order pods with three IPs all have the same SPIFFE ID.
#   2. A replaced Order pod gets a new name and IP but keeps its SPIFFE ID.
#   3. A pod without a SPIRE entry gets no SVID and cannot reach Inventory.
#   4. Billing has a valid SVID but is not Order, so it gets 403.
#
# Usage: tests/ts01.sh    (after deploy/up.sh)
# Output: evidence/ts01/<run>.txt
cd "$(dirname "$0")/.."
source tests/lib.sh
start_evidence ts01
# Remove the stranger pod and return to one Order replica, even if the script stops halfway
cleanup() { k delete deployment stranger --ignore-not-found --wait=false; k scale deployment/order --replicas=1; }
trap cleanup EXIT

# show_calls <label>: every Order pod calls once; print its IP, SPIFFE ID and certificate serial, then check them
show_calls() {
  local name ip id result log
  while read -r name ip; do
    wait_ready "$name" </dev/null    # keep kubectl exec from reading the pod list on stdin
    id="$RUN-$1-$name"
    result=$(call "$name" "$INVENTORY/S01" "$id")
    sleep 1
    log=$(log_of envoy "$id")
    printf '%-26s ip=%-12s %s serial=%s\n' "$name" "$ip" "$(field peer_uri <<<"$log")" "$(field peer_serial <<<"$log")"
    check "$name reads S01" '200 *"quantity":7*' "$result"
    check "$name source IP" "$ip" "$(field peer_ip <<<"$log")"
    check "$name identity" spiffe://shop.test/order "$(field peer_uri <<<"$log")"
    field peer_serial <<<"$log" >> "$serials"
  done < <(pods order)
}

echo; echo "== 1. Three Order replicas, three IPs"
serials=$(mktemp)
k scale deployment/order --replicas=3
k rollout status deployment/order --timeout=120s
show_calls three-pods
echo "Distinct SVID serials across the three Order pods on this node: $(sort -u "$serials" | wc -l) (1 means they share one certificate)"

echo; echo "== 2. Order pod deleted, the new one has a new name and IP"
k scale deployment/order --replicas=1
old=$(pods order)
k delete pod -l app=order
k rollout status deployment/order --timeout=120s
new=$(pods order)
echo "before: $(tr '\n' ' ' <<<"$old")"; echo "after:  $new"
check "Order pod was replaced" different "$([ "$old" = "$new" ] && echo same || echo different)"
show_calls new-pod

echo; echo "== 3. A pod without a SPIRE entry"
# Same pod as Order, but with the default ServiceAccount, which no SPIRE entry matches
sed -e 's/name: order$/name: stranger/' -e 's/app: order /app: stranger /' \
    -e 's/serviceAccountName: order/serviceAccountName: default/' deploy/shop/order.yaml | k apply -f -
k rollout status deployment/stranger --timeout=120s
sleep 5
stranger=$(first_pod stranger)
result=$(call "$stranger" "$INVENTORY/S01" "$RUN-stranger")
check "through its own Envoy, no SVID issued" '@(ERR*|503*)' "$result"
inventory_ip=$(pods inventory | cut -d' ' -f2)
direct=$(k exec -i "$stranger" -c app -- python - "$inventory_ip" < tests/no_svid.py)
echo "$direct"
check "three direct attempts, number blocked" 3 "$(grep -c BLOCKED <<<"$direct")"
sleep 1
echo "Logged by Inventory's Envoy:"
k logs "$(first_pod inventory)" -c envoy --since=30s | grep '"log":"connection"' | grep -v '"tls_error":\(null\|"-"\)' || true

echo; echo "== 4. Billing has a valid SVID but is not Order"
billing=$(first_pod billing)
check "Billing reads S01" '403 *' "$(call "$billing" "$INVENTORY/S01" "$RUN-billing")"
finish
