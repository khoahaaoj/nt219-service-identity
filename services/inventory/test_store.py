"""Tests for the encrypted store.

AES-256-GCM and SQLite are real. Only Vault is replaced, by a fake that wraps DEKs with a KEK in memory.
"""

import base64
import os
import sqlite3

import httpx
import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import store


class FakeVault:
    """The three Vault endpoints that store.py uses, with switches to simulate failures.

    Attributes:
        kek: AES-GCM cipher that plays the role of the KEK.
        up: Set to False to simulate an unreachable Vault.
        logins: Number of logins so far.
        valid_token: The only token accepted now; change it to simulate a revoked token.
    """

    def __init__(self):
        """Start with a random KEK, reachable, and with nobody logged in."""
        self.kek, self.up, self.logins, self.valid_token = AESGCM(os.urandom(32)), True, 0, ""

    def post(self, url, json, headers, timeout):
        """Replace httpx.post and answer like Vault: login, new DEK, or unwrap."""
        if not self.up:
            raise httpx.ConnectError("down")
        path = url.removeprefix(store.VAULT_URL)
        if path == "/auth/cert/login":
            self.logins += 1
            self.valid_token = f"t{self.logins}"
            return httpx.Response(200, json={"auth": {"client_token": self.valid_token, "lease_duration": 900}})
        if headers["X-Vault-Token"] != self.valid_token:
            return httpx.Response(403)
        if path == "/transit/datakey/plaintext/inventory-kek":
            dek, nonce = os.urandom(json["bits"] // 8), os.urandom(12)
            # Same shape as Vault: prefix with the key version, then base64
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
    """Give each test an empty database, no cached token and its own fake Vault."""
    fake = FakeVault()
    monkeypatch.setattr(store, "DB_PATH", str(tmp_path / "inventory.db"))
    monkeypatch.setattr(store, "_token", "")
    monkeypatch.setattr(store, "_token_expires", 0.0)
    monkeypatch.setattr(httpx, "post", fake.post)
    return fake


def sql(statement, *args):
    """Run one statement directly on the database, as someone who can edit the file would."""
    with sqlite3.connect(store.DB_PATH) as connection:
        return connection.execute(statement, args).fetchall()


def flip(blob, index):
    """Return a copy with the lowest bit of one byte flipped."""
    return blob[:index] + bytes([blob[index] ^ 1]) + blob[index + 1:]


def test_write_then_read(vault):
    """Records decrypt to what was written, and a missing SKU gives None."""
    store.seed()
    assert store.read("S01") == (7, {"kek_version": "v1", "vault_request_id": "r1"})
    assert store.read("S02")[0] == 0
    assert store.read("S99") is None
    assert vault.logins == 1  # the token is reused


def test_seeding_again_overwrites_nothing():
    """Seeding again keeps a quantity that changed after the first seed."""
    store.seed()
    store.write("S01", 3)
    store.seed()
    assert store.read("S01")[0] == 3


def test_every_write_uses_new_dek_and_nonce():
    """Writing the same value twice gives a new nonce, ciphertext and wrapped DEK."""
    store.write("S01", 7)
    before = sql("SELECT nonce, ciphertext, wrapped_dek FROM stock")[0]
    store.write("S01", 7)
    after = sql("SELECT nonce, ciphertext, wrapped_dek FROM stock")[0]
    assert len(before[0]) == 12  # 96 bits, the nonce length recommended for GCM
    assert all(old != new for old, new in zip(before, after))


@pytest.mark.parametrize("column, index", [("nonce", 0), ("ciphertext", 0), ("ciphertext", -2)])  # -2 is inside the tag
def test_flipped_bit_is_detected(column, index):
    """One flipped bit in the nonce, ciphertext or tag is detected."""
    store.write("S01", 7)
    value = sql(f"SELECT {column} FROM stock")[0][0]
    sql(f"UPDATE stock SET {column} = ?", flip(value, index))
    with pytest.raises(store.IntegrityError):
        store.read("S01")


def test_altered_wrapped_dek_is_detected():
    """Vault refuses to unwrap a DEK with one changed character."""
    store.write("S01", 7)
    wrapped = sql("SELECT wrapped_dek FROM stock")[0][0]
    sql("UPDATE stock SET wrapped_dek = ?", wrapped[:20] + ("A" if wrapped[20] != "A" else "B") + wrapped[21:])
    with pytest.raises(store.IntegrityError):
        store.read("S01")


def test_swapped_records_are_detected():
    """Moving the whole record of S02 to S01 is detected by the AAD."""
    store.seed()
    sql("UPDATE stock SET sku = CASE sku WHEN 'S01' THEN 'temp' ELSE sku END")
    sql("UPDATE stock SET sku = 'S01' WHERE sku = 'S02'")
    with pytest.raises(store.IntegrityError):  # the DEK, nonce and tag are genuine, only the AAD is wrong
        store.read("S01")


def test_vault_down(vault):
    """Without Vault the DEK cannot be unwrapped, so the record cannot be read."""
    store.seed()
    vault.up = False
    with pytest.raises(store.VaultUnavailable):
        store.read("S01")


def test_revoked_token_triggers_one_new_login(vault):
    """A token revoked before its time leads to one new login, and the read still succeeds."""
    store.seed()
    vault.valid_token = "other"
    assert store.read("S01")[0] == 7
    assert vault.logins == 2


def test_refused_login(monkeypatch):
    """A refused login is reported as VaultUnavailable."""
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: httpx.Response(403))
    with pytest.raises(store.VaultUnavailable):
        store.write("S01", 7)
