# Chạy bên trong pod vault-0 (vault.sh đưa vào qua stdin). Chạy lại được nhiều lần.
set -e
vault audit list -format=json 2>/dev/null | grep -q '"file/"' || vault audit enable file file_path=stdout
vault secrets list -format=json | grep -q '"transit/"' || vault secrets enable transit
vault auth list -format=json | grep -q '"cert/"' || vault auth enable cert
# Mặc định của Transit: không cho xuất khóa, không cho xóa khóa
vault read transit/keys/inventory-kek >/dev/null 2>&1 || vault write -f transit/keys/inventory-kek type=aes256-gcm96
vault policy write inventory - <<'P'
path "transit/datakey/plaintext/inventory-kek" { capabilities = ["update"] }
path "transit/decrypt/inventory-kek"           { capabilities = ["update"] }
P
