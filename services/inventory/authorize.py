"""Client for OPA, which decides who may do what.

The check fails closed: a timeout, an HTTP error or a malformed reply counts as a denial.
"""

import httpx

# OPA runs in the same pod. The path is the package and rule of policies/policy.rego.
OPA_URL = "http://127.0.0.1:8181/v1/data/inventory/allow"


def authorize(caller: str, action: str, resource: str, user: dict | None = None) -> tuple[bool, str | None]:
    """Ask OPA whether a caller may perform an action on a resource.

    Args:
        caller: SPIFFE ID of the calling service, taken from its verified certificate.
        action: Requested action, for example "read".
        resource: Requested resource, here a SKU.
        user: "subject" and "scope" from a verified delegation token, or None if the mode uses no token.

    Returns:
        A pair (allowed, decision_id). The decision ID matches one line of OPA's decision
        log; None means OPA gave no valid answer, and access is then always denied.
    """
    try:
        reply = httpx.post(
            OPA_URL,
            json={"input": {"caller": caller, "action": action, "resource": resource, **(user or {})}},
            timeout=0.5,  # a stuck OPA must not hold the request
        )
        reply.raise_for_status()
        body = reply.json()
        decision_id = body["decision_id"]  # missing: KeyError, so an untraceable "allow" is refused
        # "is True" on purpose: a missing result or the string "true" must not grant access
        return body.get("result") is True, decision_id
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        return False, None
