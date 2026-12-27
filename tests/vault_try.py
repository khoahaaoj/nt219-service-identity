"""Try to log in to Vault with this pod's SVID and unwrap a DEK.

TS-04 runs it in Billing, which must be refused, and then in Inventory as the control.
Tokens and keys are never printed.

Usage:
    python - WRAPPED_DEK < tests/vault_try.py
"""

import json
import sys
import urllib.error
import urllib.request


def post(path, body, token=""):
    """Send one POST request to Vault through Envoy and return (status, parsed JSON body)."""
    request = urllib.request.Request(
        f"http://127.0.0.1:9002/v1/{path}", json.dumps(body).encode(), {"X-Vault-Token": token} if token else {}
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as reply:
            return reply.status, json.load(reply)
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"{}")


token = ""
# With the role named, then without it: Vault then tries every role that could match
for role in ({"name": "inventory"}, {}):
    status, reply = post("auth/cert/login", role)
    token = token or reply.get("auth", {}).get("client_token", "")
    print("login", role.get("name", "(không ghi role)"), status, reply.get("errors", "được cấp token"))
status, reply = post("transit/decrypt/inventory-kek", {"ciphertext": sys.argv[1]}, token)
print("unwrap", status, reply.get("errors", "mở được DEK"))
