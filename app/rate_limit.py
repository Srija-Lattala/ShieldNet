from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.metrics import increment_metric
from app.reputation import increase_reputation

limiter = Limiter(key_func=get_remote_address)


def rate_limit_handler(request, exc):
    client_ip = get_remote_address(request)
    increase_reputation(client_ip)
    increment_metric("rate_limited")

    return JSONResponse(
        status_code=429,
        content={"error": "Too many requests. Rate limit exceeded."},
    )
