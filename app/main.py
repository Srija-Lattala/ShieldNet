from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from slowapi.errors import RateLimitExceeded

import app.config as config
from app.auth import require_admin_access
from app.logger import logger
from app.metrics import get_metrics
from app.policy import (
    add_allowlisted_ip,
    add_blocked_path,
    add_denylisted_ip,
    get_policy_state,
    normalize_ip,
    remove_allowlisted_ip,
    remove_blocked_path,
    remove_denylisted_ip,
)
from app.prometheus_metrics import build_prometheus_payload
from app.rate_limit import limiter, rate_limit_handler
from app.reputation import get_reputation
from app.security import firewall_middleware
from app.threat_intel import get_threat_feed_state, refresh_threat_feeds

BASE_DIR = Path(__file__).resolve().parent
DASHBOARD_TEMPLATE = BASE_DIR / "templates" / "dashboard.html"

app = FastAPI(title="ShieldNet Firewall", version="1.0.0")
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")

# Attach limiter
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, rate_limit_handler)

# Attach middleware
app.middleware("http")(firewall_middleware)


class BlockedPathPayload(BaseModel):
    prefix: str


def _normalize_ip_or_400(ip_value: str):
    normalized = normalize_ip(ip_value)
    if not normalized:
        raise HTTPException(status_code=400, detail="Invalid IP address.")
    return normalized


@app.on_event("startup")
def warmup_threat_intel_feeds():
    loaded = refresh_threat_feeds(force=False)
    logger.info("Threat-intel warmup complete: %s IPs loaded", loaded)


@app.get("/")
@limiter.limit("20/minute")
async def home(request: Request):
    logger.info("Home endpoint accessed")
    return {"message": "ShieldNet Firewall Running"}


@app.get("/inspect")
@limiter.limit("30/minute")
async def inspect(request: Request):
    client = request.client
    client_ip = client.host if client else "unknown"
    return {
        "client_ip": client_ip,
        "reputation": get_reputation(client_ip),
        "headers": dict(request.headers),
    }


@app.get("/metrics")
async def metrics(_auth=Depends(require_admin_access)):
    return get_metrics()


@app.get("/metrics/prometheus", response_class=PlainTextResponse)
async def metrics_prometheus(_auth=Depends(require_admin_access)):
    redis_ok = False
    try:
        redis_ok = bool(config.redis_client.ping())
    except Exception:
        redis_ok = False
    return build_prometheus_payload(redis_ok)


@app.get("/health/live")
async def health_live(_auth=Depends(require_admin_access)):
    return {"status": "alive"}


@app.get("/health/ready")
async def health_ready(_auth=Depends(require_admin_access)):
    redis_ok = False
    try:
        redis_ok = bool(config.redis_client.ping())
    except Exception:
        redis_ok = False

    feed_state = get_threat_feed_state()
    ready = redis_ok
    return {
        "status": "ready" if ready else "degraded",
        "redis": "ok" if redis_ok else "error",
        "threat_feed": feed_state,
    }


@app.get("/dashboard")
async def dashboard(_auth=Depends(require_admin_access)):
    return FileResponse(DASHBOARD_TEMPLATE)


@app.get("/admin/policy")
async def admin_policy_state(_auth=Depends(require_admin_access)):
    return get_policy_state()


@app.post("/admin/policy/allowlist/{ip_value}")
async def admin_add_allowlist_ip(ip_value: str, _auth=Depends(require_admin_access)):
    normalized = _normalize_ip_or_400(ip_value)
    added = add_allowlisted_ip(normalized)
    remove_denylisted_ip(normalized)
    return {"ip": normalized, "allowlisted": True, "added": added}


@app.delete("/admin/policy/allowlist/{ip_value}")
async def admin_remove_allowlist_ip(ip_value: str, _auth=Depends(require_admin_access)):
    normalized = _normalize_ip_or_400(ip_value)
    removed = remove_allowlisted_ip(normalized)
    return {"ip": normalized, "allowlisted": False, "removed": removed}


@app.post("/admin/policy/denylist/{ip_value}")
async def admin_add_denylist_ip(ip_value: str, _auth=Depends(require_admin_access)):
    normalized = _normalize_ip_or_400(ip_value)
    added = add_denylisted_ip(normalized)
    remove_allowlisted_ip(normalized)
    return {"ip": normalized, "denylisted": True, "added": added}


@app.delete("/admin/policy/denylist/{ip_value}")
async def admin_remove_denylist_ip(ip_value: str, _auth=Depends(require_admin_access)):
    normalized = _normalize_ip_or_400(ip_value)
    removed = remove_denylisted_ip(normalized)
    return {"ip": normalized, "denylisted": False, "removed": removed}


@app.post("/admin/policy/blocked-path")
async def admin_add_blocked_path(payload: BlockedPathPayload, _auth=Depends(require_admin_access)):
    added = add_blocked_path(payload.prefix)
    if not added:
        raise HTTPException(status_code=400, detail="Invalid path prefix.")
    return {"prefix": payload.prefix, "blocked": True, "added": added}


@app.delete("/admin/policy/blocked-path")
async def admin_remove_blocked_path(prefix: str, _auth=Depends(require_admin_access)):
    removed = remove_blocked_path(prefix)
    return {"prefix": prefix, "blocked": False, "removed": removed}
