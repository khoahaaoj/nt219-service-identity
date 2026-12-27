"""Call Inventory about ten times per second and print each change of status.

TS-03 runs it while OPA is killed, to see access stop and come back.

Usage:
    python - URL REQUEST_ID_PREFIX SECONDS < tests/poll.py
"""

import sys
import time
import urllib.error
import urllib.request

url, prefix, seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
start, n, last = time.monotonic(), 0, None
while time.monotonic() - start < seconds:
    n += 1
    try:
        request = urllib.request.Request(url, headers={"X-Request-ID": f"{prefix}-{n}"})
        status = urllib.request.urlopen(request, timeout=5).status
    except urllib.error.HTTPError as error:
        status = error.code
    except OSError as error:
        status = repr(error)
    if status != last:  # print changes only, not every call
        print(f"+{time.monotonic() - start:.1f}s call {n}: {status}", flush=True)
        last = status
    time.sleep(0.1)
print(f"{n} calls in total")
