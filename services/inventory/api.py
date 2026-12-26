"""Inventory: identify the caller (from Envoy), ask OPA, and only then decrypt and return the quantity."""

import json
import os
import uuid
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Request

import store
from authorize import authorize
from xfcc import caller_from_xfcc

# baseline: trusts the internal network, no authentication, no encryption (for comparison). service: mTLS and per-service OPA.
AUTH_MODE = os.environ["AUTH_MODE"]
if AUTH_MODE not in ("baseline", "service"):
    raise RuntimeError(f"AUTH_MODE không hỗ trợ: {AUTH_MODE!r}")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def check_access(sku: str, request: Request, log: dict) -> None:
    try:
        log["caller"], log["x5t#S256"] = caller_from_xfcc(request.headers.getlist("x-forwarded-client-cert"))
    except ValueError:
        log["reason"] = "unknown_caller"
        raise HTTPException(status_code=401, detail="Unknown caller")
    allowed, log["decision_id"] = authorize(log["caller"], "read", sku)
    if not allowed:
        log["reason"] = "policy_deny" if log["decision_id"] else "opa_unavailable"
        raise HTTPException(status_code=403, detail="Forbidden")


def read_stock(sku: str, log: dict) -> int | None:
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
    log = {
        "time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "request_id": request.headers.get("x-request-id") or str(uuid.uuid4()),
        "service": "inventory",
        "auth_mode": AUTH_MODE,
        "caller": None,
        "subject": None,
        "sku": sku,
        "status": 500,
        "decision_id": None,
        "reason": None,
    }
    try:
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
        print(json.dumps(log, ensure_ascii=False), flush=True)
