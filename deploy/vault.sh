#!/usr/bin/env bash
# Dựng, mở niêm phong và cấu hình Vault. Chạy lại khi máy vừa khởi động (Vault tự niêm phong)
# hoặc khi CA của SPIRE đã xoay (Vault cần trust bundle mới).
# Unseal key và root token nằm ở $VAULT_INIT, ngoài repo. Mất tệp này là mất KEK.
set -euo pipefail
cd "$(dirname "$0")/.."
KUBECTL=${KUBECTL:-sudo k3s kubectl}
VAULT_INIT=${VAULT_INIT:-$HOME/.config/nt219/vault-init.json}
umask 077
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
v() { $KUBECTL -n vault "$@"; }

$KUBECTL create namespace vault --dry-run=client -o yaml | $KUBECTL apply -f -
if ! v get secret vault-tls >/dev/null 2>&1; then
  # CA riêng cho chứng chỉ server của Vault. Khóa CA bị xóa ngay sau khi ký.
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 -subj "/CN=vault-ca" \
    -addext "keyUsage=critical,keyCertSign" -keyout "$tmp/ca.key" -out "$tmp/ca.crt" 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=vault" -keyout "$tmp/tls.key" -out "$tmp/tls.csr" 2>/dev/null
  printf 'subjectAltName=DNS:vault.vault.svc.cluster.local,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n' > "$tmp/ext"
  openssl x509 -req -in "$tmp/tls.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -CAcreateserial -days 365 -extfile "$tmp/ext" -out "$tmp/tls.crt" 2>/dev/null
  v create secret generic vault-tls --from-file="$tmp/tls.crt" --from-file="$tmp/tls.key" --from-file="$tmp/ca.crt"
fi
v apply -f deploy/vault/vault.yaml
v rollout status statefulset/vault --timeout=180s

status() { v exec vault-0 -- vault status -format=json 2>/dev/null || true; }
is() { python3 -c 'import json,sys; sys.exit(not json.load(sys.stdin)[sys.argv[1]])' "$1"; }
for _ in $(seq 30); do state=$(status); [ -n "$state" ] && break; sleep 1; done
[ -n "$state" ] || { echo "Vault không trả lời"; exit 1; }

if ! is initialized <<<"$state"; then
  [ ! -e "$VAULT_INIT" ] || { echo "Vault trống nhưng $VAULT_INIT đã có, có thể thuộc cụm khác. Hãy tự dời tệp đó đi rồi chạy lại."; exit 1; }
  mkdir -p "$(dirname "$VAULT_INIT")"
  # shortcut: một unseal key, một người giữ. Bản thật cần Shamir nhiều phần hoặc KMS/HSM.
  v exec vault-0 -- vault operator init -key-shares=1 -key-threshold=1 -format=json > "$VAULT_INIT.moi"
  mv "$VAULT_INIT.moi" "$VAULT_INIT"
  echo "Đã khởi tạo Vault, khóa lưu ở $VAULT_INIT"
fi
[ -r "$VAULT_INIT" ] || { echo "Vault đã khởi tạo nhưng không thấy $VAULT_INIT"; exit 1; }
secret() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["root_token"] if sys.argv[2]=="root" else d["unseal_keys_b64"][0])' "$VAULT_INIT" "$1"; }

# Khóa và token đi qua stdin, không nằm trong tham số lệnh trên máy
if is sealed <<<"$(status)"; then
  secret unseal | v exec -i vault-0 -- sh -c 'read -r key; vault operator unseal "$key" >/dev/null'
  for _ in $(seq 30); do is sealed <<<"$(status)" || break; sleep 1; done
fi
as_root() { { secret root; cat; } | v exec -i vault-0 -- sh -c "read -r VAULT_TOKEN; export VAULT_TOKEN; $1"; }
for _ in $(seq 30); do as_root 'vault token lookup' </dev/null >/dev/null 2>&1 && break; sleep 1; done
as_root 'sh -s' < deploy/vault/setup.sh

# Chỉ SVID của Inventory, ký bởi CA của SPIRE, mới đăng nhập được
$KUBECTL -n spire get configmap spire-bundle -o jsonpath='{.data.bundle\.crt}' > "$tmp/bundle.crt"
grep -q "BEGIN CERTIFICATE" "$tmp/bundle.crt" || { echo "Trust bundle của SPIRE đang trống"; exit 1; }
as_root 'vault write auth/cert/certs/inventory certificate=- allowed_uri_sans=spiffe://shop.test/inventory \
  token_policies=inventory token_no_default_policy=true token_ttl=15m token_max_ttl=1h' < "$tmp/bundle.crt"
echo "Vault tin $(grep -c "BEGIN CERTIFICATE" "$tmp/bundle.crt") CA của SPIRE"

# Envoy của Inventory cần CA này để kiểm chứng chỉ server của Vault
v get secret vault-tls -o jsonpath='{.data.ca\.crt}' | base64 -d > "$tmp/ca.crt"
$KUBECTL -n shop create configmap vault-ca --from-file="$tmp/ca.crt" --dry-run=client -o yaml | $KUBECTL apply -f -
