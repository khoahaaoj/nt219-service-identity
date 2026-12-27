#!/usr/bin/env bash
# TS-01 (Track A, T1): identity does not depend on pod or IP; no SVID or the wrong service is refused.
cd "$(dirname "$0")/.."
source tests/lib.sh
start_evidence ts01
cleanup() { k delete deployment stranger --ignore-not-found --wait=false; k scale deployment/order --replicas=1; }
trap cleanup EXIT

show_calls() { # each Order pod calls once, prints a pod/IP/ID/serial table
  local name ip id result log
  while read -r name ip; do
    wait_ready "$name" </dev/null
    id="$RUN-$1-$name"
    result=$(call "$name" "$INVENTORY/S01" "$id")
    sleep 1
    log=$(log_of envoy "$id")
    printf '%-26s ip=%-12s %s serial=%s\n' "$name" "$ip" "$(field peer_uri <<<"$log")" "$(field peer_serial <<<"$log")"
    check "$name đọc S01" '200 *"quantity":7*' "$result"
    check "$name đúng IP nguồn" "$ip" "$(field peer_ip <<<"$log")"
    check "$name đúng danh tính" spiffe://shop.test/order "$(field peer_uri <<<"$log")"
    field peer_serial <<<"$log" >> "$serials"
  done < <(pods order)
}

echo; echo "== 1. Ba bản Order, ba IP"
serials=$(mktemp)
k scale deployment/order --replicas=3
k rollout status deployment/order --timeout=120s
show_calls ba-ban
echo "Số serial SVID khác nhau của ba bản Order cùng node: $(sort -u "$serials" | wc -l) (1 là dùng chung chứng chỉ)"

echo; echo "== 2. Xóa hết pod Order, pod mới có tên và IP mới"
k scale deployment/order --replicas=1
old=$(pods order)
k delete pod -l app=order
k rollout status deployment/order --timeout=120s
new=$(pods order)
echo "trước: $(tr '\n' ' ' <<<"$old")"; echo "sau:   $new"
check "pod Order đã đổi" khác "$([ "$old" = "$new" ] && echo giống || echo khác)"
show_calls pod-moi

echo; echo "== 3. Pod không có entry trong SPIRE"
sed -e 's/name: order$/name: stranger/' -e 's/app: order /app: stranger /' \
    -e 's/serviceAccountName: order/serviceAccountName: default/' deploy/shop/order.yaml | k apply -f -
k rollout status deployment/stranger --timeout=120s
sleep 5
stranger=$(first_pod stranger)
result=$(call "$stranger" "$INVENTORY/S01" "$RUN-stranger")
check "qua Envoy của mình, không xin được SVID" '@(ERR*|503*)' "$result"
inventory_ip=$(pods inventory | cut -d' ' -f2)
direct=$(k exec -i "$stranger" -c app -- python - "$inventory_ip" < tests/no_svid.py)
echo "$direct"
check "gọi thẳng theo ba đường, số đường bị chặn" 3 "$(grep -c BLOCKED <<<"$direct")"
sleep 1
echo "Envoy của Inventory ghi:"
k logs "$(first_pod inventory)" -c envoy --since=30s | grep '"log":"connection"' | grep -v '"tls_error":\(null\|"-"\)' || true

echo; echo "== 4. Billing có SVID hợp lệ nhưng không phải Order"
billing=$(first_pod billing)
check "Billing đọc S01" '403 *' "$(call "$billing" "$INVENTORY/S01" "$RUN-billing")"
finish
