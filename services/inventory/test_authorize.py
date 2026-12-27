"""Tests for authorize() without a real OPA: httpx.post is replaced with canned replies."""

import httpx
import pytest

from authorize import OPA_URL, authorize

ORDER = "spiffe://shop.test/order"


def reply(status=200, **kwargs):
    return httpx.Response(status, request=httpx.Request("POST", OPA_URL), **kwargs)


@pytest.mark.parametrize(
    "answer, expected",
    [
        (reply(json={"result": True, "decision_id": "d1"}), (True, "d1")),
        (reply(json={"result": False, "decision_id": "d1"}), (False, "d1")),
        (reply(json={"result": "true", "decision_id": "d1"}), (False, "d1")),  # a string, not True
        (reply(json={"decision_id": "d1"}), (False, "d1")),  # the rule does not exist
        (reply(json={"result": True}), (False, None)),  # allowed but not traceable
        (reply(500, json={"result": True, "decision_id": "d1"}), (False, None)),
        (reply(content=b"{oops"), (False, None)),
        (reply(json=[]), (False, None)),
        (reply(json=None), (False, None)),
    ],
)
def test_opa_tra_loi(monkeypatch, answer, expected):
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: answer)
    assert authorize(ORDER, "read", "S01") == expected


@pytest.mark.parametrize("error", [httpx.ConnectError("tắt"), httpx.ReadTimeout("chậm")])
def test_khong_goi_duoc_opa(monkeypatch, error):
    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(httpx, "post", fail)
    assert authorize(ORDER, "read", "S01") == (False, None)


def test_gui_dung_input_va_co_timeout(monkeypatch):
    sent = {}

    def fake_post(url, **kwargs):
        sent.update(kwargs)
        return reply(json={"result": True, "decision_id": "d1"})

    monkeypatch.setattr(httpx, "post", fake_post)
    authorize(ORDER, "read", "S01")
    assert sent["json"] == {"input": {"caller": ORDER, "action": "read", "resource": "S01"}}
    assert sent["timeout"] <= 1
