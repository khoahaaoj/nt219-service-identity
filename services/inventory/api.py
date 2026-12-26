"""Inventory: xác định bên gọi (từ Envoy), hỏi OPA, rồi mới trả số lượng."""

import json
import os
import uuid
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Request

from authorize import authorize
from xfcc import caller_from_xfcc

# baseline: tin mạng nội bộ, không xác thực (bản đối chứng). service: mTLS và OPA theo dịch vụ.
AUTH_MODE = os.environ["AUTH_MODE"]
if AUTH_MODE not in ("baseline", "service"):
    raise RuntimeError(f"AUTH_MODE không hỗ trợ: {AUTH_MODE!r}")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
stock = {"S01": 7, "S02": 0}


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
        if sku not in stock:
            log["reason"] = "unknown_sku"
            raise HTTPException(status_code=404, detail="Unknown SKU")
        log["status"] = 200
        return {"sku": sku, "quantity": stock[sku]}
    except HTTPException as error:
        log["status"] = error.status_code
        raise
    finally:
        print(json.dumps(log, ensure_ascii=False), flush=True)
