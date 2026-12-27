"""Encrypted stock records, using envelope encryption.

Each write seals the quantity with AES-256-GCM under a new data encryption key (DEK). Vault
Transit keeps the key encryption key (KEK), which never leaves Vault, and wraps the DEK. The
database holds only the nonce, the ciphertext with its tag, and the wrapped DEK.

The app holds no SVID. Envoy in the same pod opens mTLS to Vault with Inventory's SVID, so the
app only calls 127.0.0.1.

Usage:
    python store.py    # seed the sample data, safe to run again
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

VAULT_URL = "http://127.0.0.1:9002/v1"  # Envoy in this pod, which forwards to Vault over mTLS
KEK = "inventory-kek"  # name of the key in Vault Transit, not the key itself
OWNER = "spiffe://shop.test/inventory"  # part of the AAD
DB_PATH = os.environ.get("DB_PATH", "/data/inventory.db")
STOCK = {"S01": 7, "S02": 0}  # sample data, used only for the first seed and for the baseline

# Vault token and the time.monotonic() value after which a new login is needed. Kept in memory only.
_token, _token_expires = "", 0.0


class VaultUnavailable(Exception):
    """The key cannot be used: Vault is down, sealed, or refused the login."""


class IntegrityError(Exception):
    """The ciphertext, tag, AAD or wrapped DEK does not match."""


def _post(path: str, body: dict, token: str = "") -> httpx.Response:
    """Send one POST request to Vault through Envoy.

    Args:
        path: API path after "/v1/".
        body: JSON body.
        token: Vault token; empty for the login call.

    Returns:
        The reply, whatever its status code.

    Raises:
        VaultUnavailable: No reply arrived, for example on a timeout or refused connection.
    """
    try:
        return httpx.post(f"{VAULT_URL}/{path}", json=body, headers={"X-Vault-Token": token}, timeout=2)
    except httpx.HTTPError as error:
        raise VaultUnavailable(str(error)) from error


def _login() -> str:
    """Log in with Vault Cert Auth and cache the token.

    No password is sent: Vault identifies the service by the SVID that Envoy presents.

    Returns:
        The new Vault token.

    Raises:
        VaultUnavailable: Vault is unreachable or refused the login.
    """
    global _token, _token_expires
    reply = _post("auth/cert/login", {"name": "inventory"})
    if reply.status_code != 200:
        raise VaultUnavailable(f"login {reply.status_code}")
    auth = reply.json()["auth"]
    # Renew at half the lease, well before Vault expires the token
    _token, _token_expires = auth["client_token"], time.monotonic() + auth["lease_duration"] / 2
    return _token


def _transit(operation: str, body: dict) -> dict:
    """Run a Transit operation with the KEK, logging in first if needed.

    Args:
        operation: Transit endpoint, "datakey/plaintext" or "decrypt".
        body: JSON body of the operation.

    Returns:
        The full reply, because its request_id links this call to Vault's audit log.

    Raises:
        IntegrityError: Vault rejected the wrapped DEK.
        VaultUnavailable: Vault is unreachable, sealed, or refused the request.
    """
    token = _token if time.monotonic() < _token_expires else _login()
    reply = _post(f"transit/{operation}/{KEK}", body, token)
    if reply.status_code == 403:  # token revoked early: log in again exactly once
        reply = _post(f"transit/{operation}/{KEK}", body, _login())
    if reply.status_code == 400:  # Transit answers 400 when the wrapped DEK does not verify
        raise IntegrityError("Vault rejected the wrapped DEK")
    if reply.status_code != 200:
        raise VaultUnavailable(f"{operation} {reply.status_code}")
    return reply.json()


def _aad(sku: str) -> bytes:
    """Build the additional authenticated data (AAD) of a record.

    GCM authenticates the AAD without encrypting it. Binding the ciphertext to its SKU and
    owner service makes decryption fail when two records are swapped. It does not detect an
    older record of the same SKU being put back, because the AAD holds no write counter.

    Args:
        sku: Stock code of the record.

    Returns:
        The AAD as JSON bytes.
    """
    # sort_keys keeps the bytes identical between write and read
    return json.dumps({"owner": OWNER, "sku": sku, "v": 1}, sort_keys=True).encode()


def _connect() -> sqlite3.Connection:
    """Open the database, creating the table on first use. The caller closes the connection."""
    connection = sqlite3.connect(DB_PATH)
    connection.execute(
        "CREATE TABLE IF NOT EXISTS stock"
        " (sku TEXT PRIMARY KEY, nonce BLOB NOT NULL, ciphertext BLOB NOT NULL, wrapped_dek TEXT NOT NULL)"
    )
    return connection


def write(sku: str, quantity: int) -> None:
    """Encrypt a quantity under a new DEK and store it, replacing any older record.

    Args:
        sku: Stock code of the record.
        quantity: Number of items in stock.

    Raises:
        VaultUnavailable: Vault could not issue a DEK. Nothing is stored.
    """
    # Vault returns the same DEK twice: "plaintext" to use now, "ciphertext" (wrapped) to store
    data = _transit("datakey/plaintext", {"bits": 256})["data"]
    nonce = os.urandom(12)  # new DEK for every write, so a nonce never repeats under the same key
    ciphertext = AESGCM(base64.b64decode(data["plaintext"])).encrypt(nonce, str(quantity).encode(), _aad(sku))
    # closing() closes the connection; the second "connection" commits, or rolls back on an error
    with closing(_connect()) as connection, connection:
        connection.execute("INSERT OR REPLACE INTO stock VALUES (?, ?, ?, ?)", (sku, nonce, ciphertext, data["ciphertext"]))


def read(sku: str) -> tuple[int, dict] | None:
    """Load and decrypt the quantity of a SKU.

    Args:
        sku: Stock code to read.

    Returns:
        A pair (quantity, key details for the log), or None if the SKU does not exist.

    Raises:
        IntegrityError: The nonce, ciphertext, tag, AAD or wrapped DEK does not match.
        VaultUnavailable: Vault could not unwrap the DEK.
    """
    with closing(_connect()) as connection:
        row = connection.execute("SELECT nonce, ciphertext, wrapped_dek FROM stock WHERE sku = ?", (sku,)).fetchone()
    if row is None:
        return None
    nonce, ciphertext, wrapped_dek = row
    reply = _transit("decrypt", {"ciphertext": wrapped_dek})
    try:
        # GCM verifies the tag before it returns anything, so altered data never reaches the caller
        plaintext = AESGCM(base64.b64decode(reply["data"]["plaintext"])).decrypt(nonce, ciphertext, _aad(sku))
    except (InvalidTag, ValueError) as error:
        raise IntegrityError(sku) from error
    # A wrapped DEK looks like "vault:v1:..."; the middle part is the KEK version
    return int(plaintext), {"kek_version": wrapped_dek.split(":")[1], "vault_request_id": reply["request_id"]}


def seed() -> None:
    """Store the sample data for SKUs that are missing. Existing records are left unchanged."""
    with closing(_connect()) as connection:
        existing = {sku for (sku,) in connection.execute("SELECT sku FROM stock")}
    for sku in STOCK.keys() - existing:
        write(sku, STOCK[sku])
        print(f"encrypted {sku}")


if __name__ == "__main__":
    seed()
