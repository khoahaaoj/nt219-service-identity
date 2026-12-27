"""Send one GET request from inside a pod, through the pod's own Envoy.

Usage:
    python - URL REQUEST_ID [Header-Name:value ...] < tests/call.py

Prints "<status> <body>", or "ERR <reason>" if no HTTP reply arrived.
"""

import sys
import urllib.error
import urllib.request

url, request_id, *extra = sys.argv[1:]
# Split at the first ":" only, because a header value may contain "spiffe://"
headers = {"X-Request-ID": request_id, **dict(item.split(":", 1) for item in extra)}
try:
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=5) as reply:
        print(reply.status, reply.read().decode())
except urllib.error.HTTPError as error:  # 4xx and 5xx are results to check, not failures
    print(error.code, error.read().decode())
except OSError as error:
    print("ERR", error)
