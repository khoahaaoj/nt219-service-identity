"""API tests without Envoy or OPA: set the header by hand and replace authorize with a fake."""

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
    return ("x-forwarded-client-cert", f"Hash={'0' * 64};URI=spiffe://shop.test/{name}")


@pytest.fixture(autouse=True)
def only_order_allowed(monkeypatch):
    monkeypatch.setattr(api, "authorize", lambda caller, action, sku: (caller.endswith("/order"), "d1"))
    monkeypatch.setattr(store, "read", lambda sku: (store.STOCK[sku], {"kek_version": "v1"}) if sku in store.STOCK else None)


def last_log(capsys):
    return json.loads(capsys.readouterr().out.splitlines()[-1])


def test_order_duoc_doc(capsys):
    reply = client.get("/inventory/S01", headers=[xfcc("order"), ("x-request-id", "r1")])
    assert (reply.status_code, reply.json()) == (200, {"sku": "S01", "quantity": 7})
    log = last_log(capsys)
    assert (log["request_id"], log["caller"], log["status"], log["decision_id"]) == (
        "r1", "spiffe://shop.test/order", 200, "d1")


@pytest.mark.parametrize("sku", ["S01", "S99"])  # an unknown SKU also gets 403, so the stock list does not leak
def test_billing_bi_chan(capsys, sku):
    reply = client.get(f"/inventory/{sku}", headers=[xfcc("billing")])
    assert reply.status_code == 403
    assert "quantity" not in reply.text
    log = last_log(capsys)
    assert (log["caller"], log["status"], log["reason"]) == ("spiffe://shop.test/billing", 403, "policy_deny")


def test_opa_loi_thi_order_cung_bi_chan(monkeypatch, capsys):
    monkeypatch.setattr(api, "authorize", lambda *args: (False, None))
    assert client.get("/inventory/S01", headers=[xfcc("order")]).status_code == 403
    assert last_log(capsys)["reason"] == "opa_unavailable"


def test_bi_tu_choi_thi_khong_giai_ma(monkeypatch):
    monkeypatch.setattr(store, "read", lambda sku: pytest.fail("không được đụng tới khóa"))
    assert client.get("/inventory/S01", headers=[xfcc("billing")]).status_code == 403


@pytest.mark.parametrize("error, status, reason", [
    (store.VaultUnavailable, 503, "vault_unavailable"),
    (store.IntegrityError, 500, "integrity_failure"),
])
def test_loi_khoa_hoac_ban_ma_thi_khong_tra_so_luong(monkeypatch, capsys, error, status, reason):
    def fail(sku):
        raise error("x")

    monkeypatch.setattr(store, "read", fail)
    reply = client.get("/inventory/S01", headers=[xfcc("order")])
    assert reply.status_code == status
    assert "quantity" not in reply.text
    assert last_log(capsys)["reason"] == reason


def test_ma_la_la_404():
    assert client.get("/inventory/S99", headers=[xfcc("order")]).status_code == 404


@pytest.mark.parametrize("headers", [
    [],
    [xfcc("order"), xfcc("order")],
    [("x-forwarded-client-cert", xfcc("order")[1] + "," + xfcc("billing")[1])],
    [("x-forwarded-client-cert", "URI=spiffe://shop.test/order")],
    [("x-forwarded-client-cert", f"Hash={'0' * 64};URI=spiffe://evil.test/order")],
])
def test_khong_ro_ai_goi(capsys, headers):
    assert client.get("/inventory/S01", headers=headers).status_code == 401
    assert last_log(capsys)["reason"] == "unknown_caller"


def test_baseline_ai_cung_doc_duoc(monkeypatch):
    monkeypatch.setattr(api, "AUTH_MODE", "baseline")
    assert client.get("/inventory/S01").json() == {"sku": "S01", "quantity": 7}


@pytest.mark.parametrize("mode", [None, "", "Baseline", "cnf"])
def test_auth_mode_sai_thi_khong_khoi_dong(mode):
    env = {key: value for key, value in os.environ.items() if key != "AUTH_MODE"}
    if mode is not None:
        env["AUTH_MODE"] = mode
    result = subprocess.run([sys.executable, "-c", "import api"], env=env, cwd=Path(api.__file__).parent, capture_output=True)
    assert result.returncode != 0
