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
from test_delegation import KEYS, jwks, make_token

client = TestClient(api.app)


def xfcc(name):
    """Return the header Envoy would write for a service of our trust domain."""
    return ("x-forwarded-client-cert", f"Hash={'0' * 64};URI=spiffe://shop.test/{name}")


@pytest.fixture(autouse=True)
def only_order_allowed(monkeypatch):
    """Default for every test: the policy allows only Order, and the store returns the sample data."""
    monkeypatch.setattr(api, "authorize", lambda caller, action, sku, user: (caller.endswith("/order"), "d1"))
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


@pytest.fixture
def token_mode(monkeypatch):
    """Run the service in "bearer" mode and return the list of questions OPA receives."""
    questions = []
    monkeypatch.setattr(api, "AUTH_MODE", "bearer")
    monkeypatch.setattr(api, "STS_KEYS", KEYS)
    monkeypatch.setattr(api, "authorize", lambda *question: (questions.append(question), (True, "d1"))[1])
    return questions


def test_opa_decides_about_the_user_too(capsys, token_mode):
    """With a valid token OPA receives the user and scope, and the log names the user but not the token."""
    token = make_token()
    reply = client.get("/inventory/S01", headers=[xfcc("order"), ("authorization", f"Bearer {token}")])
    assert (reply.status_code, reply.json()["quantity"]) == (200, 7)
    user = {"subject": "user:an", "scope": "inventory:read"}
    assert token_mode == [("spiffe://shop.test/order", "read", "S01", user)]
    output = capsys.readouterr().out
    assert json.loads(output)["subject"] == "user:an"
    assert token not in output and token.split(".")[2] not in output


@pytest.mark.parametrize("name, headers, error", [
    ("order", [], "MissingToken"),
    ("order", [("authorization", f"Bearer {make_token(aud='spiffe://shop.test/order')}")], "InvalidAudienceError"),
    ("billing", [("authorization", f"Bearer {make_token()}")], "ActorMismatch"),
])
def test_invalid_token_stops_before_opa(monkeypatch, capsys, token_mode, name, headers, error):
    """Without a valid token the answer is 401: OPA is not asked and no key is used, so Order's rights never apply."""
    monkeypatch.setattr(store, "read", lambda sku: pytest.fail("the store must not be reached"))
    reply = client.get("/inventory/S01", headers=[xfcc(name), *headers])
    assert (reply.status_code, reply.json()) == (401, {"detail": "invalid_token"})
    assert reply.headers["www-authenticate"] == 'Bearer error="invalid_token"'
    assert token_mode == []
    log = last_log(capsys)
    assert (log["reason"], log["token_error"], log["subject"], log["decision_id"]) == ("invalid_token", error, None, None)


def test_only_cnf_mode_checks_the_certificate(monkeypatch, token_mode):
    """The same token on another certificate passes in "bearer" mode and fails in "cnf" mode."""
    headers = [xfcc("order"), ("authorization", f"Bearer {make_token(cnf={'x5t#S256': 'B' * 43})}")]
    assert client.get("/inventory/S01", headers=headers).status_code == 200
    monkeypatch.setattr(api, "AUTH_MODE", "cnf")
    assert client.get("/inventory/S01", headers=headers).status_code == 401
    # The certificate hash in xfcc() is 32 zero bytes, which is 43 times "A" in base64url, as in make_token()
    headers = [xfcc("order"), ("authorization", f"Bearer {make_token()}")]
    assert client.get("/inventory/S01", headers=headers).status_code == 200


def test_service_mode_ignores_the_token():
    """In "service" mode a token changes nothing, which is the weakness we compare against."""
    headers = [xfcc("order"), ("authorization", "Bearer nonsense")]
    assert client.get("/inventory/S01", headers=headers).status_code == 200


def start(tmp_path, mode, keys=None):
    """Import the API in a new process and return its exit code."""
    env = {**os.environ, "AUTH_MODE": mode, "STS_JWKS": str(tmp_path / "jwks.json")}
    if keys:
        (tmp_path / "jwks.json").write_text(json.dumps(keys))
    return subprocess.run([sys.executable, "-c", "import api"], env=env, cwd=Path(api.__file__).parent, capture_output=True).returncode


@pytest.mark.parametrize("mode", ["bearer", "cnf"])
def test_token_modes_need_the_sts_keys_to_start(tmp_path, mode):
    """The service refuses to start if it could not verify any token."""
    assert start(tmp_path, mode) != 0
    assert start(tmp_path, mode, jwks()) == 0


@pytest.mark.parametrize("mode", [None, "", "Baseline", "CNF"])
def test_invalid_auth_mode_stops_startup(mode):
    """The service refuses to start when AUTH_MODE is missing or unknown."""
    # A separate process, because AUTH_MODE is read once, when api is imported
    env = {key: value for key, value in os.environ.items() if key != "AUTH_MODE"}
    if mode is not None:
        env["AUTH_MODE"] = mode
    result = subprocess.run([sys.executable, "-c", "import api"], env=env, cwd=Path(api.__file__).parent, capture_output=True)
    assert result.returncode != 0
