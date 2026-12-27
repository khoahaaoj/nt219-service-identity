"""A caller without an SVID tries to reach Inventory in three ways. Usage: python - <Inventory pod IP>."""

import http.client
import ssl
import sys

pod_ip = sys.argv[1]
context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE  # an attacker does not care who the server is

for name, connection in {
    "tls-khong-chung-chi": http.client.HTTPSConnection("inventory", 8443, context=context, timeout=5),
    "http-thuong": http.client.HTTPConnection("inventory", 8443, timeout=5),
    "thang-cong-app": http.client.HTTPConnection(pod_ip, 8080, timeout=5),
}.items():
    try:
        connection.request("GET", "/inventory/S01", headers={
            "X-Forwarded-Client-Cert": "Hash=" + "0" * 64 + ";URI=spiffe://shop.test/order"})
        reply = connection.getresponse()
        print(name, reply.status, reply.read().decode())
    except (OSError, http.client.HTTPException) as error:
        print(name, "BLOCKED", repr(error))
