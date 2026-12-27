#!/usr/bin/env bash
# Delegation token check at Inventory (gate G4, Inventory's side), over real mTLS connections.
#
#   1. Mode "service": the token is ignored, so Binh reads S01 through Order (control).
#   2. Mode "bearer": the token is checked, but one bound to another certificate still works (control).
#   3. Mode "cnf": every defective token gets 401 before OPA is asked, and OPA decides per user.
#
# The STS does not exist yet, so tests/make_tokens.py signs the tokens with a key made for this run.
# TS-06 and TS-07 repeat this with the real STS.
#
# Usage: tests/token_check.sh    (after deploy/up.sh; it restarts Inventory and restores its mode at the end)
# Output: evidence/token_check/<run>.txt
cd "$(dirname "$0")/.."
source tests/lib.sh
start_evidence token_check
umask 077
tmp=$(mktemp -d)
MANIFEST=deploy/shop/inventory.yaml
# Bring back the real manifest and drop the test key, even if the script stops halfway
cleanup() {
  rm -rf "$tmp"
  k apply -f "$MANIFEST"
  k rollout status deployment/inventory --timeout=120s
  k delete configmap sts-jwks-test --ignore-not-found
}
trap cleanup EXIT

# json <file> <key>...: print one value of a JSON file; an object is printed as JSON
json() { python3 -c 'import functools,json,sys; v=functools.reduce(lambda d,k: d[k], sys.argv[2:], json.load(open(sys.argv[1]))); print(v if isinstance(v, str) else json.dumps(v))' "$@"; }

# use_mode <mode>: restart Inventory in this mode with the test key, then wait until calls reach the new pod
use_mode() {
  sed -e "s/{ name: AUTH_MODE, value: [a-z]* }/{ name: AUTH_MODE, value: $1 }/" \
      -e 's/configMap: { name: sts-jwks, optional: true }/configMap: { name: sts-jwks-test }/' "$MANIFEST" | k apply -f - > /dev/null
  k rollout status deployment/inventory --timeout=120s
  local id
  for n in $(seq 60); do
    id="$RUN-wait-$1-$n"
    call "$order" "$INVENTORY/S01" "$id" > /dev/null
    [ "$(field auth_mode <<<"$(log_of app "$id")")" = "$1" ] && return
    sleep 1
  done
  echo "Inventory did not answer in mode $1"; exit 1
}

# ask <pod> <token case, or "none"> <sku> <expected>: call once, then check the status and what the log says.
# <expected> is "<status> <reason> <token error> user=<subject> opa=<asked|not-asked>".
ask() {
  local id="$RUN-$mode-${1%%-*}-$2-$3" token="" status log opa
  [ "$2" = none ] || token=$(json "$tmp/tokens.json" tokens "$2")
  status=$(call_with_token "$1" "$INVENTORY/$3" "$id" "$token" | cut -d' ' -f1)
  sleep 0.5
  log=$(log_of app "$id")
  opa=$([ "$(field decision_id <<<"$log")" = None ] && echo not-asked || echo asked)
  check "$mode: ${1%%-*} sends \"$2\", reads $3" "$4" \
    "$status $(field reason <<<"$log") $(field token_error <<<"$log") user=$(field subject <<<"$log") opa=$opa"
}

# No part of a token may reach a log. Every JWT starts with "eyJ", the base64url form of '{"'.
check_no_token_in_logs() {
  check "$mode: token fragments in the logs of Inventory" 0 "$(k logs "$(first_pod inventory)" --all-containers | grep -c eyJ || true)"
}

order=$(first_pod order); billing=$(first_pod billing)
wait_ready "$order"
id="$RUN-thumbprint"
call "$order" "$INVENTORY/S01" "$id" > /dev/null
sleep 1
thumbprint=$(field 'x5t#S256' <<<"$(log_of app "$id")")
echo "Order's certificate, x5t#S256: $thumbprint"
docker run --rm -i shop-inventory:dev python - "$thumbprint" < tests/make_tokens.py > "$tmp/tokens.json"
json "$tmp/tokens.json" jwks > "$tmp/jwks.json"
k create configmap sts-jwks-test --from-file="$tmp/jwks.json" --dry-run=client -o yaml | k apply -f -

mode=service
echo; echo "== 1. Mode \"service\" (control): the token is ignored, every user has the rights of Order"
use_mode "$mode"
ask "$order" an S01 "200 None None user=None opa=asked"
ask "$order" binh S01 "200 None None user=None opa=asked"
ask "$order" alg-none S01 "200 None None user=None opa=asked"
check_no_token_in_logs

mode=bearer
echo; echo "== 2. Mode \"bearer\": users are told apart, but the token is not tied to a certificate"
use_mode "$mode"
ask "$order" an S01 "200 None None user=user:an opa=asked"
ask "$order" binh S01 "403 policy_deny None user=user:binh opa=asked"
ask "$billing" an S01 "401 invalid_token ActorMismatch user=None opa=not-asked"
echo "Control for the certificate check: these two pass here and fail in mode \"cnf\""
ask "$order" no-cnf S01 "200 None None user=user:an opa=asked"
ask "$order" other-cnf S01 "200 None None user=user:an opa=asked"
check_no_token_in_logs

mode=cnf
echo; echo "== 3. Mode \"cnf\": the full check"
use_mode "$mode"
echo "-- Valid token: OPA decides per user"
ask "$order" an S01 "200 None None user=user:an opa=asked"
ask "$order" an S02 "403 policy_deny None user=user:an opa=asked"
ask "$order" binh S01 "403 policy_deny None user=user:binh opa=asked"
ask "$order" binh S02 "200 None None user=user:binh opa=asked"
ask "$order" chi S01 "403 policy_deny None user=user:chi opa=asked"
echo "-- Defective token: 401, and OPA is not asked"
ask "$order" none S01 "401 invalid_token MissingToken user=None opa=not-asked"
ask "$order" login-token S01 "401 invalid_token WrongType user=None opa=not-asked"
ask "$order" alg-none S01 "401 invalid_token InvalidAlgorithmError user=None opa=not-asked"
ask "$order" hs256-public-key S01 "401 invalid_token InvalidAlgorithmError user=None opa=not-asked"
ask "$order" other-key S01 "401 invalid_token InvalidSignatureError user=None opa=not-asked"
ask "$order" wrong-issuer S01 "401 invalid_token InvalidIssuerError user=None opa=not-asked"
ask "$order" wrong-audience S01 "401 invalid_token InvalidAudienceError user=None opa=not-asked"
ask "$order" expired S01 "401 invalid_token ExpiredSignatureError user=None opa=not-asked"
ask "$order" missing-scope S01 "401 invalid_token MissingScope user=None opa=not-asked"
ask "$billing" an S01 "401 invalid_token ActorMismatch user=None opa=not-asked"
ask "$order" no-cnf S01 "401 invalid_token CertificateMismatch user=None opa=not-asked"
ask "$order" other-cnf S01 "401 invalid_token CertificateMismatch user=None opa=not-asked"
check_no_token_in_logs
finish
