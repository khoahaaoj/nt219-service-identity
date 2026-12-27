"""Runs in a pod and goes through Envoy to Vault: try to log in and unwrap a DEK. Usage: python - <wrapped DEK>. Never prints a token or key."""

import json
import sys
import urllib.error
import urllib.request


def post(path, body, token=""):
    request = urllib.request.Request(
        f"http://127.0.0.1:9002/v1/{path}", json.dumps(body).encode(), {"X-Vault-Token": token} if token else {}
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as reply:
            return reply.status, json.load(reply)
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"{}")


token = ""
for role in ({"name": "inventory"}, {}):
    status, reply = post("auth/cert/login", role)
    token = token or reply.get("auth", {}).get("client_token", "")
    print("login", role.get("name", "(không ghi role)"), status, reply.get("errors", "được cấp token"))
status, reply = post("transit/decrypt/inventory-kek", {"ciphertext": sys.argv[1]}, token)
print("unwrap", status, reply.get("errors", "mở được DEK"))
