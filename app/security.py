import ipaddress
import json

from fastapi.responses import JSONResponse

from app.config import TRUST_PROXY_HEADERS
from app.logger import logger
from app.metrics import increment_metric, track_unique_ip
from app.policy import is_allowlisted_ip, is_blocked_path, is_denylisted_ip
from app.reputation import (
    block_ip,
    increase_reputation,
    is_blocked,
    should_block,
)
from app.threat_intel import is_known_malicious_ip

PROTECTED_BYPASS_PATHS = {
    "/metrics",
    "/metrics/prometheus",
    "/dashboard",
    "/health/live",
    "/health/ready",
}
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Cache-Control": "no-store",
}


def _decorate_security_headers(response):
    for header, value in SECURITY_HEADERS.items():
        response.headers[header] = value
    return response


def _is_bypass_path(path: str):
    if path in PROTECTED_BYPASS_PATHS:
        return True
    return path.startswith("/admin/policy")


def _audit_decision(request, client_ip: str, decision: str, reason: str, status_code: int):
    event = {
        "decision": decision,
        "reason": reason,
        "status_code": status_code,
        "client_ip": client_ip,
        "path": request.url.path,
        "method": request.method,
        "user_agent": request.headers.get("user-agent", ""),
    }
    logger.info("decision_audit %s", json.dumps(event, sort_keys=True))


def _blocked_response(request, client_ip: str, reason: str, message: str):
    increment_metric("blocked_requests")
    if reason.startswith("POLICY_"):
        increment_metric("policy_blocks")
    _audit_decision(request, client_ip, "blocked", reason, 403)
    return _decorate_security_headers(
        JSONResponse(
            status_code=403,
            content={"error": message, "reason_code": reason},
        )
    )


def is_bot(headers) -> bool:
    user_agent = headers.get("user-agent", "").lower()
    suspicious_agents = ["curl", "python", "bot", "scraper", "wget"]
    return any(agent in user_agent for agent in suspicious_agents)


def get_client_ip(request):
    if TRUST_PROXY_HEADERS:
        forwarded_for = request.headers.get("x-forwarded-for", "")
        if forwarded_for:
            first_ip = forwarded_for.split(",")[0].strip()
            try:
                return str(ipaddress.ip_address(first_ip))
            except ValueError:
                pass
    return request.client.host


async def firewall_middleware(request, call_next):
    client_ip = get_client_ip(request)

    increment_metric("total_requests")
    track_unique_ip(client_ip)

    if _is_bypass_path(request.url.path):
        response = await call_next(request)
        return _decorate_security_headers(response)

    if is_allowlisted_ip(client_ip):
        _audit_decision(request, client_ip, "allowed", "POLICY_ALLOWLIST", 200)
        response = await call_next(request)
        return _decorate_security_headers(response)

    if is_denylisted_ip(client_ip):
        return _blocked_response(request, client_ip, "POLICY_DENYLIST", "Blocked by policy denylist.")

    if is_blocked_path(request.url.path):
        return _blocked_response(request, client_ip, "POLICY_PATH", "Blocked by endpoint policy.")

    if is_known_malicious_ip(client_ip):
        block_ip(client_ip)
        increment_metric("threat_intel_blocks")
        return _blocked_response(
            request,
            client_ip,
            "THREAT_FEED",
            "Blocked by threat-intelligence feed.",
        )

    if is_blocked(client_ip):
        return _blocked_response(request, client_ip, "REPUTATION_BLOCKLIST", "IP blocked.")

    if is_bot(request.headers):
        increase_reputation(client_ip)
        return _blocked_response(request, client_ip, "BOT_UA", "Bot traffic detected. Blocked.")

    if should_block(client_ip):
        block_ip(client_ip)
        return _blocked_response(
            request,
            client_ip,
            "REPUTATION_THRESHOLD",
            "IP reputation too high. Blocked.",
        )

    response = await call_next(request)
    return _decorate_security_headers(response)
