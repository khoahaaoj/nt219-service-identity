# Shared helpers for tests/*.sh. Load with: source tests/lib.sh
set -euo pipefail
KUBECTL=${KUBECTL:-sudo k3s kubectl}
CTR=${CTR:-sudo k3s ctr}
INVENTORY=http://127.0.0.1:9000/inventory
RUN=$(date +%m%d-%H%M%S)
failed=0

k() { $KUBECTL -n shop "$@"; }
# Running pods of a service (skips failed or terminating ones), one "<name> <IP>" per line
pods() { k get pod -l "app=$1" -o go-template='{{range .items}}{{if and (not .metadata.deletionTimestamp) (eq .status.phase "Running")}}{{.metadata.name}} {{.status.podIP}}{{"\n"}}{{end}}{{end}}'; }
first_pod() { pods "$1" | head -1 | cut -d' ' -f1; }
call() { local pod=$1; shift; k exec -i "$pod" -c app -- python - "$@" < tests/call.py; }
# Read one field from the first JSON line; "input.caller" is a nested field
field() {
  python3 -c '
import functools, json, sys
line = sys.stdin.readline()
print(functools.reduce(lambda value, key: (value or {}).get(key), sys.argv[1].split("."), json.loads(line)) if line.strip() else "KHÔNG CÓ LOG")' "$1"
}
# Log line with this exact request_id, from Inventory's app or envoy container
log_of() { k logs "$(first_pod inventory)" -c "$1" --since=10m | grep -E "\"request_id\": ?\"$2\"" || true; }
# Call until 200: Envoy and the SPIRE entry need a few seconds after the pod starts
wait_ready() {
  for _ in $(seq 60); do
    case $(call "$1" "$INVENTORY/S01" "$RUN-wait") in 200*) return;; esac
    sleep 1
  done
  echo "Pod $1 không gọi được Inventory sau 60 lần"; exit 1
}
check() { # check <description> <expected pattern> <actual value>
  if [[ $3 == $2 ]]; then echo "ĐẠT   $1: $3"; else echo "HỎNG  $1: cần [$2], nhận [$3]"; failed=1; fi
}
start_evidence() { # start_evidence <TS id>: write all output to evidence/<TS id>/<run>.txt
  mkdir -p "evidence/$1"
  exec > >(tee "evidence/$1/$RUN.txt") 2>&1
  echo "# $1, $(date --iso-8601=seconds)"
  echo "commit $(git rev-parse --short HEAD)$([ -z "$(git status --porcelain -- services policies deploy tests)" ] || echo ' (có sửa đổi chưa commit)')"
  echo "policy.rego sha256 $(sha256sum policies/policy.rego | cut -c1-16)"
  k get pod "$(first_pod inventory)" -o jsonpath='{range .spec.containers[*]}{.name}={.image}{"\n"}{end}'
}
finish() { echo; if [ "$failed" = 0 ]; then echo "KẾT QUẢ: ĐẠT"; else echo "KẾT QUẢ: HỎNG"; fi; exit "$failed"; }
