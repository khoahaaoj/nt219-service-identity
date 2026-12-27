"""HTTP API of the Inventory service.

Except in baseline mode, every read goes through three steps, in this order:

1. Identify the caller from the XFCC header written by Envoy (401 if unknown).
2. Ask OPA whether this caller may read the SKU (403 if not).
3. Decrypt the quantity with a data key that Vault unwraps (503 or 500 on failure).

The "bearer" and "cnf" modes verify the user's delegation token between steps 1 and 2 (401 if
invalid), and OPA then decides about the user as well.

Each request prints exactly one JSON log line, whether it succeeds or not.

Environment:
    AUTH_MODE: What to check. Each mode adds to the one before it.
        "baseline": nothing, and no encryption.
        "service": mTLS identity and OPA.
        "bearer": also the delegation token.
        "cnf": also that the token belongs to the caller's certificate.
    STS_JWKS: Path to the public keys of the STS, read only in "bearer" and "cnf" mode.
"""

import json
import os
import uuid
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Request

import store
from authorize import authorize
from delegation import InvalidToken, load_keys, verify_delegated_token
from xfcc import caller_from_xfcc

# "baseline" trusts the internal network. It, "service" and "bearer" exist for comparison; "cnf" is the full design.
# An unknown value stops the service at startup, so a typo never runs in an unintended mode.
AUTH_MODE = os.environ["AUTH_MODE"]
if AUTH_MODE not in ("baseline", "service", "bearer", "cnf"):
    raise RuntimeError(f"unsupported AUTH_MODE: {AUTH_MODE!r}")
# Without the keys the service does not start, because it could not verify any token
STS_KEYS = load_keys(os.environ.get("STS_JWKS", "/etc/sts/jwks.json")) if AUTH_MODE in ("bearer", "cnf") else None

# The API docs pages are off: they would list the endpoints to callers that were never checked
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def check_access(sku: str, request: Request, log: dict) -> None:
    """Identify the caller, verify its delegation token if the mode asks for one, then ask OPA.

    Args:
        sku: Stock code from the URL.
        request: Incoming request; its XFCC and Authorization headers are used.
        log: Log record of this request. The caller, its certificate hash, the user, the
            decision ID and the refusal reason are written into it, but never the token.

    Raises:
        HTTPException: 401 if the caller is unknown or the token is invalid, 403 if OPA denies
            or gives no valid answer.
    """
    try:
        # getlist, not get: a repeated header must be seen in full so it can be rejected
        log["caller"], log["x5t#S256"] = caller_from_xfcc(request.headers.getlist("x-forwarded-client-cert"))
    except ValueError:
        log["reason"] = "unknown_caller"
        raise HTTPException(status_code=401, detail="Unknown caller")
    user = None
    if AUTH_MODE in ("bearer", "cnf"):
        try:
            user = verify_delegated_token(
                request.headers.getlist("authorization"),
                log["caller"],
                log["x5t#S256"],
                STS_KEYS,
                bind_certificate=AUTH_MODE == "cnf",
            )
        except InvalidToken as error:
            # Stop here. Asking OPA without the user would fall back to the rights of Order itself.
            log["reason"], log["token_error"] = "invalid_token", str(error)
            raise HTTPException(
                status_code=401, detail="invalid_token", headers={"WWW-Authenticate": 'Bearer error="invalid_token"'}
            )
        log["subject"] = user["subject"]
    allowed, log["decision_id"] = authorize(log["caller"], "read", sku, user)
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
        "subject": None,  # the end user, set only after the token is verified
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
