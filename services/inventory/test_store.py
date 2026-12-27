"""Record encryption tests with a fake Vault that wraps DEKs with an in-memory KEK."""

import base64
import os
import sqlite3

import httpx
import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import store


class FakeVault:
    def __init__(self):
        self.kek, self.up, self.logins, self.valid_token = AESGCM(os.urandom(32)), True, 0, ""

    def post(self, url, json, headers, timeout):
        if not self.up:
            raise httpx.ConnectError("tắt")
        path = url.removeprefix(store.VAULT_URL)
        if path == "/auth/cert/login":
            self.logins += 1
            self.valid_token = f"t{self.logins}"
            return httpx.Response(200, json={"auth": {"client_token": self.valid_token, "lease_duration": 900}})
        if headers["X-Vault-Token"] != self.valid_token:
            return httpx.Response(403)
        if path == "/transit/datakey/plaintext/inventory-kek":
            dek, nonce = os.urandom(json["bits"] // 8), os.urandom(12)
            wrapped = "vault:v1:" + base64.b64encode(nonce + self.kek.encrypt(nonce, dek, None)).decode()
            return httpx.Response(200, json={"data": {"plaintext": base64.b64encode(dek).decode(), "ciphertext": wrapped}})
        assert path == "/transit/decrypt/inventory-kek"
        raw = base64.b64decode(json["ciphertext"].removeprefix("vault:v1:"))
        try:
            dek = self.kek.decrypt(raw[:12], raw[12:], None)
        except InvalidTag:
            return httpx.Response(400)
        return httpx.Response(200, json={"request_id": "r1", "data": {"plaintext": base64.b64encode(dek).decode()}})


@pytest.fixture(autouse=True)
def vault(monkeypatch, tmp_path):
    fake = FakeVault()
    monkeypatch.setattr(store, "DB_PATH", str(tmp_path / "kho.db"))
    monkeypatch.setattr(store, "_token", "")
    monkeypatch.setattr(store, "_token_expires", 0.0)
    monkeypatch.setattr(httpx, "post", fake.post)
    return fake


def sql(statement, *args):
    with sqlite3.connect(store.DB_PATH) as connection:
        return connection.execute(statement, args).fetchall()


def flip(blob, index):
    return blob[:index] + bytes([blob[index] ^ 1]) + blob[index + 1:]


def test_ghi_roi_doc_lai(vault):
    store.seed()
    assert store.read("S01") == (7, {"kek_version": "v1", "vault_request_id": "r1"})
    assert store.read("S02")[0] == 0
    assert store.read("S99") is None
    assert vault.logins == 1  # the token is reused


def test_nap_lai_khong_ghi_de():
    store.seed()
    store.write("S01", 3)
    store.seed()
    assert store.read("S01")[0] == 3


def test_moi_ban_ghi_mot_dek_va_mot_nonce():
    store.write("S01", 7)
    before = sql("SELECT nonce, ciphertext, wrapped_dek FROM stock")[0]
    store.write("S01", 7)
    after = sql("SELECT nonce, ciphertext, wrapped_dek FROM stock")[0]
    assert len(before[0]) == 12
    assert all(old != new for old, new in zip(before, after))


@pytest.mark.parametrize("column, index", [("nonce", 0), ("ciphertext", 0), ("ciphertext", -2)])  # -2 is inside the tag
def test_sua_mot_bit(column, index):
    store.write("S01", 7)
    value = sql(f"SELECT {column} FROM stock")[0][0]
    sql(f"UPDATE stock SET {column} = ?", flip(value, index))
    with pytest.raises(store.IntegrityError):
        store.read("S01")


def test_sua_dek_da_boc():
    store.write("S01", 7)
    wrapped = sql("SELECT wrapped_dek FROM stock")[0][0]
    sql("UPDATE stock SET wrapped_dek = ?", wrapped[:20] + ("A" if wrapped[20] != "A" else "B") + wrapped[21:])
    with pytest.raises(store.IntegrityError):
        store.read("S01")


def test_trao_nguyen_dong_giua_hai_ma_hang():
    store.seed()
    sql("UPDATE stock SET sku = CASE sku WHEN 'S01' THEN 'tam' ELSE sku END")
    sql("UPDATE stock SET sku = 'S01' WHERE sku = 'S02'")
    with pytest.raises(store.IntegrityError):  # the DEK, nonce and tag are genuine, only the AAD is wrong
        store.read("S01")


def test_vault_tat(vault):
    store.seed()
    vault.up = False
    with pytest.raises(store.VaultUnavailable):
        store.read("S01")


def test_token_bi_thu_hoi_thi_dang_nhap_lai_mot_lan(vault):
    store.seed()
    vault.valid_token = "khác"
    assert store.read("S01")[0] == 7
    assert vault.logins == 2


def test_dang_nhap_bi_tu_choi(monkeypatch):
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: httpx.Response(403))
    with pytest.raises(store.VaultUnavailable):
        store.write("S01", 7)
