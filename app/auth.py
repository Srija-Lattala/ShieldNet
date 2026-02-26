import hmac

from fastapi import Header, HTTPException, status

import app.config as config


def _is_valid_admin_key(provided_key: str | None) -> bool:
    if not config.ADMIN_API_KEY:
        return True
    if not provided_key:
        return False
    return hmac.compare_digest(provided_key, config.ADMIN_API_KEY)


def require_admin_access(
    x_admin_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
):
    if not config.ADMIN_API_KEY:
        return

    bearer_key = None
    if authorization and authorization.lower().startswith("bearer "):
        bearer_key = authorization.split(" ", 1)[1].strip()

    if _is_valid_admin_key(x_admin_key) or _is_valid_admin_key(bearer_key):
        return

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Unauthorized admin endpoint access.",
    )
