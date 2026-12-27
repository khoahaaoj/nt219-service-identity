"""Tests for the HTTP API, without Envoy, OPA or Vault.

The XFCC header is set by hand, and authorize and store.read are replaced with fakes.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import api
import store

client = TestClient(api.app)


def xfcc(name):
    """Return the header Envoy would write for a service of our trust domain."""
    return ("x-forwarded-client-cert", f"Hash={'0' * 64};URI=spiffe://shop.test/{name}")


@pytest.fixture(autouse=True)
def only_order_allowed(monkeypatch):
    """Default for every test: the policy allows only Order, and the store returns the sample data."""
    monkeypatch.setattr(api, "authorize", lambda caller, action, sku: (caller.endswith("/order"), "d1"))
    monkeypatch.setattr(store, "read", lambda sku: (store.STOCK[sku], {"kek_version": "v1"}) if sku in store.STOCK else None)


def last_log(capsys):
    """Return the last JSON log line the service printed."""
    return json.loads(capsys.readouterr().out.splitlines()[-1])


def test_order_can_read(capsys):
    """Order gets the quantity, and the log records who asked and which decision allowed it."""
    reply = client.get("/inventory/S01", headers=[xfcc("order"), ("x-request-id", "r1")])
    assert (reply.status_code, reply.json()) == (200, {"sku": "S01", "quantity": 7})
    log = last_log(capsys)
    assert (log["request_id"], log["caller"], log["status"], log["decision_id"]) == (
        "r1", "spiffe://shop.test/order", 200, "d1")


@pytest.mark.parametrize("sku", ["S01", "S99"])  # an unknown SKU also gets 403, so the stock list does not leak
def test_billing_is_denied(capsys, sku):
    """Billing has a valid identity but no permission: 403 without any quantity."""
    reply = client.get(f"/inventory/{sku}", headers=[xfcc("billing")])
    assert reply.status_code == 403
    assert "quantity" not in reply.text
    log = last_log(capsys)
    assert (log["caller"], log["status"], log["reason"]) == ("spiffe://shop.test/billing", 403, "policy_deny")


def test_order_is_denied_when_opa_fails(monkeypatch, capsys):
    """Without a decision from OPA even Order is refused (fail closed)."""
    monkeypatch.setattr(api, "authorize", lambda *args: (False, None))
    assert client.get("/inventory/S01", headers=[xfcc("order")]).status_code == 403
    assert last_log(capsys)["reason"] == "opa_unavailable"


def test_denied_request_never_decrypts(monkeypatch):
    """A denied request never reaches the store, so no key is used."""
    monkeypatch.setattr(store, "read", lambda sku: pytest.fail("the store must not be reached"))
    assert client.get("/inventory/S01", headers=[xfcc("billing")]).status_code == 403


@pytest.mark.parametrize("error, status, reason", [
    (store.VaultUnavailable, 503, "vault_unavailable"),
    (store.IntegrityError, 500, "integrity_failure"),
])
def test_key_or_integrity_failure_returns_no_quantity(monkeypatch, capsys, error, status, reason):
    """A key or integrity failure gives an error status and a log reason, never a quantity."""

    def fail(sku):
        """Stand in for store.read and raise the error under test."""
        raise error("x")

    monkeypatch.setattr(store, "read", fail)
    reply = client.get("/inventory/S01", headers=[xfcc("order")])
    assert reply.status_code == status
    assert "quantity" not in reply.text
    assert last_log(capsys)["reason"] == reason


def test_unknown_sku_returns_404():
    """An authorized caller that asks for an unknown SKU gets 404."""
    assert client.get("/inventory/S99", headers=[xfcc("order")]).status_code == 404


@pytest.mark.parametrize("headers", [
    [],  # no header
    [xfcc("order"), xfcc("order")],  # header sent twice
    [("x-forwarded-client-cert", xfcc("order")[1] + "," + xfcc("billing")[1])],  # two hops in one header
    [("x-forwarded-client-cert", "URI=spiffe://shop.test/order")],  # no certificate hash
    [("x-forwarded-client-cert", f"Hash={'0' * 64};URI=spiffe://evil.test/order")],  # foreign trust domain
])
def test_unidentified_caller_gets_401(capsys, headers):
    """A header our Envoy would never write is answered with 401."""
    assert client.get("/inventory/S01", headers=headers).status_code == 401
    assert last_log(capsys)["reason"] == "unknown_caller"


def test_baseline_lets_anyone_read(monkeypatch):
    """Baseline mode answers a caller with no identity, which is the weakness we compare against."""
    monkeypatch.setattr(api, "AUTH_MODE", "baseline")
    assert client.get("/inventory/S01").json() == {"sku": "S01", "quantity": 7}


@pytest.mark.parametrize("mode", [None, "", "Baseline", "cnf"])
def test_invalid_auth_mode_stops_startup(mode):
    """The service refuses to start when AUTH_MODE is missing or unknown."""
    # A separate process, because AUTH_MODE is read once, when api is imported
    env = {key: value for key, value in os.environ.items() if key != "AUTH_MODE"}
    if mode is not None:
        env["AUTH_MODE"] = mode
    result = subprocess.run([sys.executable, "-c", "import api"], env=env, cwd=Path(api.__file__).parent, capture_output=True)
    assert result.returncode != 0
