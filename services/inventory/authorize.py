"""Ask OPA whether the caller may do this. When in doubt, deny."""

import httpx

OPA_URL = "http://127.0.0.1:8181/v1/data/inventory/allow"


def authorize(caller: str, action: str, resource: str) -> tuple[bool, str | None]:
    """Return (allowed, decision_id). A decision_id of None means OPA made no decision."""
    try:
        reply = httpx.post(
            OPA_URL,
            json={"input": {"caller": caller, "action": action, "resource": resource}},
            timeout=0.5,
        )
        reply.raise_for_status()
        body = reply.json()
        decision_id = body["decision_id"]
        return body.get("result") is True, decision_id
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        return False, None
