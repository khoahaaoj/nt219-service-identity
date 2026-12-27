#!/usr/bin/env bash
# Deploy the whole system on k3s: SPIRE, Vault, Order, Inventory and Billing. Safe to run again.
#
# The order matters: SPIRE issues the SVIDs that Vault and the services rely on, and Vault holds the
# key that Inventory needs before its stock can be seeded.
#
# Usage: deploy/up.sh
# Another cluster: KUBECTL="kubectl --kubeconfig x" CTR="..." deploy/up.sh
set -euo pipefail
cd "$(dirname "$0")/.."
KUBECTL=${KUBECTL:-sudo k3s kubectl}
CTR=${CTR:-sudo k3s ctr}
export KUBECTL

echo "== Build and import images"
for dir in services/*/; do
  [ -f "$dir/Dockerfile" ] || continue
  image="shop-$(basename "$dir"):dev"
  docker build -q -t "$image" "$dir"
  # k3s uses its own containerd and does not see Docker's images
  docker save "$image" | $CTR images import -
done

echo "== SPIRE"
$KUBECTL apply -k deploy/spire
$KUBECTL -n spire rollout status statefulset/spire-server --timeout=180s
$KUBECTL -n spire rollout status daemonset/spire-agent --timeout=180s

# spire <arguments>: run the spire-server CLI inside its pod
spire() { $KUBECTL -n spire exec -i spire-server-0 -c spire-server -- /opt/spire/bin/spire-server "$@"; }
# ensure_entry <spiffe id> <parent id> <selector>...: create the registration entry, or reset it if it exists
ensure_entry() {
  local args
  args=$(spire entry show -spiffeID "$1" -output json | python3 deploy/entry.py "$@")
  mapfile -t args <<<"$args"
  spire entry "${args[@]}" >/dev/null
  echo "entry ${args[0]}: $1"
}
# Node entry: the agent proves itself with its Kubernetes token (k8s_psat)
AGENT=spiffe://shop.test/ns/spire/sa/spire-agent
ensure_entry "$AGENT" spiffe://shop.test/spire/server \
  k8s_psat:cluster:demo-cluster k8s_psat:agent_ns:spire k8s_psat:agent_sa:spire-agent
# Workload entries: the SPIFFE ID follows the namespace and ServiceAccount, never the IP address
for service in order inventory billing sts; do
  ensure_entry "spiffe://shop.test/$service" "$AGENT" k8s:ns:shop "k8s:sa:$service"
done

echo "== Vault"
$KUBECTL apply -f deploy/shop/base.yaml
deploy/vault.sh

echo "== Services"
# configmap <name> <options>: create a ConfigMap, or replace it if it exists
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
# Encrypt the sample stock; existing records are kept
k exec "$(first_pod inventory)" -c app -- python store.py
$KUBECTL -n shop get pod -l 'app in (order,inventory,billing)' -o wide
