#!/usr/bin/env bash
# Deploys SPIRE, Vault, Order, Inventory and Billing on k3s. Safe to run again.
# Use another cluster with: KUBECTL="kubectl --kubeconfig x" CTR="..." deploy/up.sh
set -euo pipefail
cd "$(dirname "$0")/.."
KUBECTL=${KUBECTL:-sudo k3s kubectl}
CTR=${CTR:-sudo k3s ctr}
export KUBECTL

echo "== Build và nạp image"
for dir in services/*/; do
  [ -f "$dir/Dockerfile" ] || continue
  image="shop-$(basename "$dir"):dev"
  docker build -q -t "$image" "$dir"
  docker save "$image" | $CTR images import -
done

echo "== SPIRE"
$KUBECTL apply -k deploy/spire
$KUBECTL -n spire rollout status statefulset/spire-server --timeout=180s
$KUBECTL -n spire rollout status daemonset/spire-agent --timeout=180s

spire() { $KUBECTL -n spire exec -i spire-server-0 -c spire-server -- /opt/spire/bin/spire-server "$@"; }
ensure_entry() { # ensure_entry <spiffe id> <parent id> <selector>...
  local args
  args=$(spire entry show -spiffeID "$1" -output json | python3 deploy/entry.py "$@")
  mapfile -t args <<<"$args"
  spire entry "${args[@]}" >/dev/null
  echo "entry ${args[0]}: $1"
}
AGENT=spiffe://shop.test/ns/spire/sa/spire-agent
ensure_entry "$AGENT" spiffe://shop.test/spire/server \
  k8s_psat:cluster:demo-cluster k8s_psat:agent_ns:spire k8s_psat:agent_sa:spire-agent
for service in order inventory billing sts; do
  ensure_entry "spiffe://shop.test/$service" "$AGENT" k8s:ns:shop "k8s:sa:$service"
done

echo "== Vault"
$KUBECTL apply -f deploy/shop/base.yaml
deploy/vault.sh

echo "== Dịch vụ"
configmap() { $KUBECTL -n shop create configmap "$@" --dry-run=client -o yaml | $KUBECTL apply -f -; }
configmap envoy --from-file=deploy/envoy/
configmap policies --from-file=policies/policy.rego
$KUBECTL apply -f deploy/shop/
# Image tags and ConfigMap names stay the same, so pods must restart to pick up changes
$KUBECTL -n shop rollout restart deployment/inventory deployment/order deployment/billing
for service in inventory order billing; do
  $KUBECTL -n shop rollout status "deployment/$service" --timeout=180s
done
source tests/lib.sh    # first_pod skips terminating pods
k exec "$(first_pod inventory)" -c app -- python store.py
$KUBECTL -n shop get pod -l 'app in (order,inventory,billing)' -o wide
