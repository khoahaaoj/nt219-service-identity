# Shared helpers for the TS-xx scripts: call a service, find its logs, check a result, save evidence.
# Usage: source tests/lib.sh    (from the repo root)
# Set KUBECTL and CTR to run against another cluster.
set -euo pipefail
KUBECTL=${KUBECTL:-sudo k3s kubectl}
CTR=${CTR:-sudo k3s ctr}
# Port 9000 is the calling pod's own Envoy, which opens mTLS to Inventory
INVENTORY=http://127.0.0.1:9000/inventory
# Prefix of every request ID in this run, and the name of the evidence file
RUN=$(date +%m%d-%H%M%S)
failed=0

# kubectl in namespace shop
k() { $KUBECTL -n shop "$@"; }
# pods <app>: running pods of a service (skips failed or terminating ones), one "<name> <IP>" per line
pods() { k get pod -l "app=$1" -o go-template='{{range .items}}{{if and (not .metadata.deletionTimestamp) (eq .status.phase "Running")}}{{.metadata.name}} {{.status.podIP}}{{"\n"}}{{end}}{{end}}'; }
# first_pod <app>: name of the first running pod
first_pod() { pods "$1" | head -1 | cut -d' ' -f1; }
# call <pod> <url> <request id> [header]...: GET from inside the pod, prints "<status> <body>"
call() { local pod=$1; shift; k exec -i "$pod" -c app -- python - "$@" < tests/call.py; }
# call_with_token <pod> <url> <request id> <token>: like call, with a bearer token. The token travels on stdin,
# so it appears in neither the process list nor sudo's log. An empty token sends no header.
call_with_token() {
  { [ -z "$4" ] || echo "import sys; sys.argv.append('Authorization:Bearer $4')"; cat tests/call.py; } |
    k exec -i "$1" -c app -- python - "$2" "$3"
}
# field <name>: read one field from the first JSON line on stdin; "input.caller" is a nested field
field() {
  python3 -c '
import functools, json, sys
line = sys.stdin.readline()
print(functools.reduce(lambda value, key: (value or {}).get(key), sys.argv[1].split("."), json.loads(line)) if line.strip() else "NO LOG")' "$1"
}
# log_of <container> <request id>: Inventory's log line for this exact request, from "app" or "envoy"
log_of() { k logs "$(first_pod inventory)" -c "$1" --since=10m | grep -E "\"request_id\": ?\"$2\"" || true; }
# wait_ready <pod>: call until 200, because Envoy and the SPIRE entry need a few seconds after the pod starts
wait_ready() {
  for _ in $(seq 60); do
    case $(call "$1" "$INVENTORY/S01" "$RUN-wait") in 200*) return;; esac
    sleep 1
  done
  echo "Pod $1 could not reach Inventory after 60 tries"; exit 1
}
# check <description> <expected pattern> <actual value>: print the result and remember a failure
check() {
  # $2 is unquoted on purpose, so it works as a pattern such as '200 *'
  if [[ $3 == $2 ]]; then echo "PASS  $1: $3"; else echo "FAIL  $1: expected [$2], got [$3]"; failed=1; fi
}
# start_evidence <TS id>: copy all output to evidence/<TS id>/<run>.txt, starting with the commit,
# the policy hash and the images, so a log can be traced to the exact version that was tested
start_evidence() {
  mkdir -p "evidence/$1"
  exec > >(tee "evidence/$1/$RUN.txt") 2>&1
  echo "# $1, $(date --iso-8601=seconds)"
  echo "commit $(git rev-parse --short HEAD)$([ -z "$(git status --porcelain -- services policies deploy tests)" ] || echo ' (with uncommitted changes)')"
  echo "policy.rego sha256 $(sha256sum policies/policy.rego | cut -c1-16)"
  k get pod "$(first_pod inventory)" -o jsonpath='{range .spec.containers[*]}{.name}={.image}{"\n"}{end}'
}
# Print the overall result; the exit code is 1 if any check failed
finish() { echo; if [ "$failed" = 0 ]; then echo "RESULT: PASS"; else echo "RESULT: FAIL"; fi; exit "$failed"; }
