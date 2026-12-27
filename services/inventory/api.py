"""HTTP API of the Inventory service.

In service mode, every read goes through three steps, in this order:

1. Identify the caller from the XFCC header written by Envoy (401 if unknown).
2. Ask OPA whether this caller may read the SKU (403 if not).
3. Decrypt the quantity with a data key that Vault unwraps (503 or 500 on failure).

Each request prints exactly one JSON log line, whether it succeeds or not.

Environment:
    AUTH_MODE: "service" for mTLS identity and OPA, "baseline" for no checks and no encryption.
"""

import json
import os
import uuid
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Request

import store
from authorize import authorize
from xfcc import caller_from_xfcc

# "baseline" trusts the internal network and exists only for comparison.
# An unknown value stops the service at startup, so a typo never runs in an unintended mode.
AUTH_MODE = os.environ["AUTH_MODE"]
if AUTH_MODE not in ("baseline", "service"):
    raise RuntimeError(f"AUTH_MODE không hỗ trợ: {AUTH_MODE!r}")

# The API docs pages are off: they would list the endpoints to callers that were never checked
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def check_access(sku: str, request: Request, log: dict) -> None:
    """Identify the caller and ask OPA whether it may read the SKU.

    Args:
        sku: Stock code from the URL.
        request: Incoming request; only its XFCC header is used.
        log: Log record of this request. The caller, its certificate hash, the
            decision ID and the refusal reason are written into it.

    Raises:
        HTTPException: 401 if the caller is unknown, 403 if OPA denies or gives no valid answer.
    """
    try:
        # getlist, not get: a repeated header must be seen in full so it can be rejected
        log["caller"], log["x5t#S256"] = caller_from_xfcc(request.headers.getlist("x-forwarded-client-cert"))
    except ValueError:
        log["reason"] = "unknown_caller"
        raise HTTPException(status_code=401, detail="Unknown caller")
    allowed, log["decision_id"] = authorize(log["caller"], "read", sku)
    if not allowed:
        # Both cases are refused; the reason only tells a policy denial from a broken OPA in the log
        log["reason"] = "policy_deny" if log["decision_id"] else "opa_unavailable"
        raise HTTPException(status_code=403, detail="Forbidden")


def read_stock(sku: str, log: dict) -> int | None:
    """Return the quantity of a SKU, decrypting it unless the service runs in baseline mode.

    Args:
        sku: Stock code to look up.
        log: Log record of this request. The key version and Vault request ID, or the
            failure reason, are written into it.

    Returns:
        The quantity, or None if the SKU does not exist.

    Raises:
        HTTPException: 503 if Vault cannot be used, 500 if the record fails its integrity check.
    """
    if AUTH_MODE == "baseline":
        return store.STOCK.get(sku)
    try:
        record = store.read(sku)
    except store.VaultUnavailable:
        log["reason"] = "vault_unavailable"
        raise HTTPException(status_code=503, detail="Key service unavailable")
    except store.IntegrityError:
        log["reason"] = "integrity_failure"
        raise HTTPException(status_code=500, detail="Record failed integrity check")
    if record is None:
        return None
    quantity, key_info = record
    log.update(key_info)
    return quantity


@app.get("/inventory/{sku}")
def read_inventory(sku: str, request: Request):
    """Return the stock quantity of one SKU to an authorized caller.

    Args:
        sku: Stock code from the URL.
        request: Incoming request, used for the caller's identity and the request ID.

    Returns:
        A JSON body with "sku" and "quantity".

    Raises:
        HTTPException: 404 if the SKU does not exist, plus every error of check_access and read_stock.
    """
    log = {
        "time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        # Same ID as in the Envoy log, so both lines of one request can be joined
        "request_id": request.headers.get("x-request-id") or str(uuid.uuid4()),
        "service": "inventory",
        "auth_mode": AUTH_MODE,
        "caller": None,
        "subject": None,  # the end user; empty until delegation tokens are checked here
        "sku": sku,
        "status": 500,  # kept only if an unexpected error escapes below
        "decision_id": None,
        "reason": None,
    }
    try:
        # Check access before the lookup: a refused caller cannot learn which SKUs exist
        if AUTH_MODE != "baseline":
            check_access(sku, request, log)
        quantity = read_stock(sku, log)
        if quantity is None:
            log["reason"] = "unknown_sku"
            raise HTTPException(status_code=404, detail="Unknown SKU")
        log["status"] = 200
        return {"sku": sku, "quantity": quantity}
    except HTTPException as error:
        log["status"] = error.status_code
        raise
    finally:
        # Runs on every path, so refused and failed requests are logged too
        print(json.dumps(log, ensure_ascii=False), flush=True)
