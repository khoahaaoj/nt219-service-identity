"""Kho đã mã hóa: mỗi bản ghi một DEK, AES-256-GCM. Vault Transit giữ KEK và bọc DEK.

App không giữ SVID. Envoy cùng pod mở mTLS tới Vault bằng SVID của Inventory, nên app chỉ gọi 127.0.0.1.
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
STOCK = {"S01": 7, "S02": 0}  # dữ liệu mẫu, chỉ dùng để nạp kho lần đầu và cho bản đối chứng

_token, _token_expires = "", 0.0


class VaultUnavailable(Exception):
    """Không dùng được khóa: Vault tắt, bị niêm phong, hoặc không cho đăng nhập."""


class IntegrityError(Exception):
    """Bản mã, tag, AAD hoặc DEK đã bọc không khớp."""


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
    """Gọi Transit. Trả nguyên phản hồi, vì request_id của nó nối được với audit log của Vault."""
    token = _token if time.monotonic() < _token_expires else _login()
    reply = _post(f"transit/{operation}/{KEK}", body, token)
    if reply.status_code == 403:  # token bị thu hồi trước hạn: đăng nhập lại đúng một lần
        reply = _post(f"transit/{operation}/{KEK}", body, _login())
    if reply.status_code == 400:
        raise IntegrityError("Vault từ chối DEK đã bọc")
    if reply.status_code != 200:
        raise VaultUnavailable(f"{operation} {reply.status_code}")
    return reply.json()


def _aad(sku: str) -> bytes:
    """Gắn bản mã với mã hàng và dịch vụ sở hữu, nên tráo hai bản ghi thì giải mã thất bại."""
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
    nonce = os.urandom(12)  # DEK mới cho mỗi lần ghi, nên nonce không thể lặp với cùng khóa
    ciphertext = AESGCM(base64.b64decode(data["plaintext"])).encrypt(nonce, str(quantity).encode(), _aad(sku))
    with closing(_connect()) as connection, connection:
        connection.execute("INSERT OR REPLACE INTO stock VALUES (?, ?, ?, ?)", (sku, nonce, ciphertext, data["ciphertext"]))


def read(sku: str) -> tuple[int, dict] | None:
    """Trả (số lượng, thông tin khóa để ghi log), hoặc None nếu không có mã hàng."""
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
    # DEK đã bọc có dạng "vault:v1:..."; phần giữa là phiên bản KEK
    return int(plaintext), {"kek_version": wrapped_dek.split(":")[1], "vault_request_id": reply["request_id"]}


def seed() -> None:
    """Nạp dữ liệu mẫu cho mã hàng chưa có. Chạy lại không ghi đè."""
    with closing(_connect()) as connection:
        existing = {sku for (sku,) in connection.execute("SELECT sku FROM stock")}
    for sku in STOCK.keys() - existing:
        write(sku, STOCK[sku])
        print(f"đã mã hóa {sku}")


if __name__ == "__main__":
    seed()
