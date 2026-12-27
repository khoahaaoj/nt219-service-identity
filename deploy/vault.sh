#!/usr/bin/env bash
# Deploy, unseal and configure Vault. Safe to run again, and needed in two cases:
#   - after a reboot, because Vault starts sealed;
#   - after the SPIRE CA has rotated, because Vault keeps its own copy of the trust bundle.
#
# Usage: deploy/vault.sh
# The unseal key and root token are in $VAULT_INIT, outside the repo. Losing that file means losing the KEK.
set -euo pipefail
cd "$(dirname "$0")/.."
KUBECTL=${KUBECTL:-sudo k3s kubectl}
VAULT_INIT=${VAULT_INIT:-$HOME/.config/nt219/vault-init.json}
umask 077    # every file created below is readable by this user only
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
# kubectl in namespace vault
v() { $KUBECTL -n vault "$@"; }

$KUBECTL create namespace vault --dry-run=client -o yaml | $KUBECTL apply -f -
if ! v get secret vault-tls >/dev/null 2>&1; then
  # Private CA for Vault's server certificate. The CA key is deleted right after signing.
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 -subj "/CN=vault-ca" \
    -addext "keyUsage=critical,keyCertSign" -keyout "$tmp/ca.key" -out "$tmp/ca.crt" 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=vault" -keyout "$tmp/tls.key" -out "$tmp/tls.csr" 2>/dev/null
  printf 'subjectAltName=DNS:vault.vault.svc.cluster.local,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n' > "$tmp/ext"
  openssl x509 -req -in "$tmp/tls.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -CAcreateserial -days 365 -extfile "$tmp/ext" -out "$tmp/tls.crt" 2>/dev/null
  v create secret generic vault-tls --from-file="$tmp/tls.crt" --from-file="$tmp/tls.key" --from-file="$tmp/ca.crt"
fi
v apply -f deploy/vault/vault.yaml
v rollout status statefulset/vault --timeout=180s

# Vault's status as JSON. "vault status" exits with 2 when sealed, hence "|| true".
status() { v exec vault-0 -- vault status -format=json 2>/dev/null || true; }
# is <field>: succeed if a boolean field of the status JSON on stdin is true
is() { python3 -c 'import json,sys; sys.exit(not json.load(sys.stdin)[sys.argv[1]])' "$1"; }
for _ in $(seq 30); do state=$(status); [ -n "$state" ] && break; sleep 1; done
[ -n "$state" ] || { echo "Vault does not answer"; exit 1; }

if ! is initialized <<<"$state"; then
  # Never overwrite an existing key file: it may be the only copy for another cluster
  [ ! -e "$VAULT_INIT" ] || { echo "Vault is empty but $VAULT_INIT already exists and may belong to another cluster. Move that file away yourself, then run this again."; exit 1; }
  mkdir -p "$(dirname "$VAULT_INIT")"
  # shortcut: one unseal key held by one person. Production needs Shamir shares or a KMS/HSM.
  v exec vault-0 -- vault operator init -key-shares=1 -key-threshold=1 -format=json > "$VAULT_INIT.new"
  # Written to a temporary name first, so a failed init never leaves a broken key file
  mv "$VAULT_INIT.new" "$VAULT_INIT"
  echo "Vault initialized, keys saved in $VAULT_INIT"
fi
[ -r "$VAULT_INIT" ] || { echo "Vault is already initialized but $VAULT_INIT is missing"; exit 1; }
# secret unseal|root: print one secret from the key file. Use it in a pipe only.
secret() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["root_token"] if sys.argv[2]=="root" else d["unseal_keys_b64"][0])' "$VAULT_INIT" "$1"; }

# The key and token go through stdin, never through command arguments on the host
if is sealed <<<"$(status)"; then
  secret unseal | v exec -i vault-0 -- sh -c 'read -r key; vault operator unseal "$key" >/dev/null'
  for _ in $(seq 30); do is sealed <<<"$(status)" || break; sleep 1; done
fi
# as_root <command>: run a command in the Vault pod with the root token; stdin is passed on to the command
as_root() { { secret root; cat; } | v exec -i vault-0 -- sh -c "read -r VAULT_TOKEN; export VAULT_TOKEN; $1"; }
for _ in $(seq 30); do as_root 'vault token lookup' </dev/null >/dev/null 2>&1 && break; sleep 1; done
as_root 'sh -s' < deploy/vault/setup.sh

# Only Inventory's SVID, signed by the SPIRE CA, can log in
$KUBECTL -n spire get configmap spire-bundle -o jsonpath='{.data.bundle\.crt}' > "$tmp/bundle.crt"
grep -q "BEGIN CERTIFICATE" "$tmp/bundle.crt" || { echo "The SPIRE trust bundle is empty"; exit 1; }
as_root 'vault write auth/cert/certs/inventory certificate=- allowed_uri_sans=spiffe://shop.test/inventory \
  token_policies=inventory token_no_default_policy=true token_ttl=15m token_max_ttl=1h' < "$tmp/bundle.crt"
echo "SPIRE CAs trusted by Vault: $(grep -c "BEGIN CERTIFICATE" "$tmp/bundle.crt")"

# Inventory's Envoy needs this CA to verify Vault's server certificate
v get secret vault-tls -o jsonpath='{.data.ca\.crt}' | base64 -d > "$tmp/ca.crt"
$KUBECTL -n shop create configmap vault-ca --from-file="$tmp/ca.crt" --dry-run=client -o yaml | $KUBECTL apply -f -
