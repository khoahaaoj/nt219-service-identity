"""Tests for authorize() without a real OPA: httpx.post is replaced with canned replies."""

import httpx
import pytest

from authorize import OPA_URL, authorize

ORDER = "spiffe://shop.test/order"


def reply(status=200, **kwargs):
    """Build a canned OPA reply. raise_for_status() needs the request to be set."""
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
def test_opa_replies(monkeypatch, answer, expected):
    """Only a boolean true with a decision ID grants access; every other reply is a denial."""
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: answer)
    assert authorize(ORDER, "read", "S01") == expected


@pytest.mark.parametrize("error", [httpx.ConnectError("down"), httpx.ReadTimeout("slow")])
def test_unreachable_opa_means_denied(monkeypatch, error):
    """An OPA that is down or too slow means a denial, not an exception."""

    def fail(*args, **kwargs):
        """Stand in for httpx.post and raise the network error under test."""
        raise error

    monkeypatch.setattr(httpx, "post", fail)
    assert authorize(ORDER, "read", "S01") == (False, None)


@pytest.mark.parametrize("user", [None, {"subject": "user:an", "scope": "inventory:read"}])
def test_sends_expected_input_with_timeout(monkeypatch, user):
    """OPA receives exactly the input fields the policy reads, with a short timeout."""
    sent = {}

    def fake_post(url, **kwargs):
        """Record what authorize sends, then allow the request."""
        sent.update(kwargs)
        return reply(json={"result": True, "decision_id": "d1"})

    monkeypatch.setattr(httpx, "post", fake_post)
    authorize(ORDER, "read", "S01", user)
    assert sent["json"] == {"input": {"caller": ORDER, "action": "read", "resource": "S01", **(user or {})}}
    assert sent["timeout"] <= 1
