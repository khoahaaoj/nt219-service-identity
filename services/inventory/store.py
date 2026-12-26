"""Encrypted stock: one DEK per record, AES-256-GCM. Vault Transit holds the KEK and wraps the DEKs.

The app holds no SVID. Envoy in the same pod opens mTLS to Vault with Inventory's SVID, so the app only calls 127.0.0.1.
"""

import base64
import json
import os
import sqlite3
import time
from contextlib import closing

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT_URL = "http://127.0.0.1:9002/v1"
KEK = "inventory-kek"
OWNER = "spiffe://shop.test/inventory"
DB_PATH = os.environ.get("DB_PATH", "/data/inventory.db")
STOCK = {"S01": 7, "S02": 0}  # sample data, used only for the first seed and for the baseline

_token, _token_expires = "", 0.0


class VaultUnavailable(Exception):
    """The key cannot be used: Vault is down, sealed, or refused the login."""


class IntegrityError(Exception):
    """The ciphertext, tag, AAD or wrapped DEK does not match."""


def _post(path: str, body: dict, token: str = "") -> httpx.Response:
    try:
        return httpx.post(f"{VAULT_URL}/{path}", json=body, headers={"X-Vault-Token": token}, timeout=2)
    except httpx.HTTPError as error:
        raise VaultUnavailable(str(error)) from error


def _login() -> str:
    global _token, _token_expires
    reply = _post("auth/cert/login", {"name": "inventory"})
    if reply.status_code != 200:
        raise VaultUnavailable(f"login {reply.status_code}")
    auth = reply.json()["auth"]
    _token, _token_expires = auth["client_token"], time.monotonic() + auth["lease_duration"] / 2
    return _token


def _transit(operation: str, body: dict) -> dict:
    """Call Transit. Return the full reply, because its request_id links to Vault's audit log."""
    token = _token if time.monotonic() < _token_expires else _login()
    reply = _post(f"transit/{operation}/{KEK}", body, token)
    if reply.status_code == 403:  # token revoked early: log in again exactly once
        reply = _post(f"transit/{operation}/{KEK}", body, _login())
    if reply.status_code == 400:
        raise IntegrityError("Vault từ chối DEK đã bọc")
    if reply.status_code != 200:
        raise VaultUnavailable(f"{operation} {reply.status_code}")
    return reply.json()


def _aad(sku: str) -> bytes:
    """Bind the ciphertext to its SKU and owner service, so swapping two records makes decryption fail."""
    return json.dumps({"owner": OWNER, "sku": sku, "v": 1}, sort_keys=True).encode()


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.execute(
        "CREATE TABLE IF NOT EXISTS stock"
        " (sku TEXT PRIMARY KEY, nonce BLOB NOT NULL, ciphertext BLOB NOT NULL, wrapped_dek TEXT NOT NULL)"
    )
    return connection


def write(sku: str, quantity: int) -> None:
    data = _transit("datakey/plaintext", {"bits": 256})["data"]
    nonce = os.urandom(12)  # new DEK for every write, so a nonce never repeats under the same key
    ciphertext = AESGCM(base64.b64decode(data["plaintext"])).encrypt(nonce, str(quantity).encode(), _aad(sku))
    with closing(_connect()) as connection, connection:
        connection.execute("INSERT OR REPLACE INTO stock VALUES (?, ?, ?, ?)", (sku, nonce, ciphertext, data["ciphertext"]))


def read(sku: str) -> tuple[int, dict] | None:
    """Return (quantity, key details for the log), or None if the SKU does not exist."""
    with closing(_connect()) as connection:
        row = connection.execute("SELECT nonce, ciphertext, wrapped_dek FROM stock WHERE sku = ?", (sku,)).fetchone()
    if row is None:
        return None
    nonce, ciphertext, wrapped_dek = row
    reply = _transit("decrypt", {"ciphertext": wrapped_dek})
    try:
        plaintext = AESGCM(base64.b64decode(reply["data"]["plaintext"])).decrypt(nonce, ciphertext, _aad(sku))
    except (InvalidTag, ValueError) as error:
        raise IntegrityError(sku) from error
    # A wrapped DEK looks like "vault:v1:..."; the middle part is the KEK version
    return int(plaintext), {"kek_version": wrapped_dek.split(":")[1], "vault_request_id": reply["request_id"]}


def seed() -> None:
    """Seed sample data for missing SKUs. Running it again overwrites nothing."""
    with closing(_connect()) as connection:
        existing = {sku for (sku,) in connection.execute("SELECT sku FROM stock")}
    for sku in STOCK.keys() - existing:
        write(sku, STOCK[sku])
        print(f"đã mã hóa {sku}")


if __name__ == "__main__":
    seed()
