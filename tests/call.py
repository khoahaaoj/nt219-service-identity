"""Call Inventory from inside a pod. Usage: python - <url> <request_id> [Header-Name:value ...]. Prints "<status> <body>"."""

import sys
import urllib.error
import urllib.request

url, request_id, *extra = sys.argv[1:]
headers = {"X-Request-ID": request_id, **dict(item.split(":", 1) for item in extra)}
try:
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=5) as reply:
        print(reply.status, reply.read().decode())
except urllib.error.HTTPError as error:
    print(error.code, error.read().decode())
except OSError as error:
    print("ERR", error)
