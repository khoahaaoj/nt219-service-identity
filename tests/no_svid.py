"""Try to reach Inventory without an SVID, in three ways. TS-01 expects all three to be blocked.

1. TLS to Envoy (8443) without a client certificate.
2. Plain HTTP to Envoy (8443).
3. Plain HTTP straight to the app port (8080) by pod IP, which would bypass Envoy.

Usage:
    python - INVENTORY_POD_IP < tests/no_svid.py

Prints one line per attempt: "<name> <status> <body>" or "<name> BLOCKED <reason>".
"""

import http.client
import ssl
import sys

pod_ip = sys.argv[1]
context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE  # an attacker does not care who the server is

for name, connection in {
    "tls-without-certificate": http.client.HTTPSConnection("inventory", 8443, context=context, timeout=5),
    "plain-http": http.client.HTTPConnection("inventory", 8443, timeout=5),
    "direct-to-app-port": http.client.HTTPConnection(pod_ip, 8080, timeout=5),
}.items():
    try:
        # Forged header: if the app port were reachable from outside, this would pass as Order
        connection.request("GET", "/inventory/S01", headers={
            "X-Forwarded-Client-Cert": "Hash=" + "0" * 64 + ";URI=spiffe://shop.test/order"})
        reply = connection.getresponse()
        print(name, reply.status, reply.read().decode())
    except (OSError, http.client.HTTPException) as error:
        print(name, "BLOCKED", repr(error))
