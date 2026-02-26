import ipaddress
from typing import cast

from app.config import redis_client

ALLOWLIST_KEY = "policy:allowlist_ips"
DENYLIST_KEY = "policy:denylist_ips"
BLOCKED_PATHS_KEY = "policy:blocked_paths"


def normalize_ip(ip_value: str):
    try:
        return str(ipaddress.ip_address(ip_value))
    except ValueError:
        return None


def is_allowlisted_ip(ip_value: str):
    return bool(redis_client.sismember(ALLOWLIST_KEY, ip_value))


def is_denylisted_ip(ip_value: str):
    return bool(redis_client.sismember(DENYLIST_KEY, ip_value))


def add_allowlisted_ip(ip_value: str):
    return bool(redis_client.sadd(ALLOWLIST_KEY, ip_value))


def remove_allowlisted_ip(ip_value: str):
    return bool(redis_client.srem(ALLOWLIST_KEY, ip_value))


def add_denylisted_ip(ip_value: str):
    return bool(redis_client.sadd(DENYLIST_KEY, ip_value))


def remove_denylisted_ip(ip_value: str):
    return bool(redis_client.srem(DENYLIST_KEY, ip_value))


def _normalize_prefix(path_prefix: str):
    prefix = path_prefix.strip()
    if not prefix:
        return None
    if not prefix.startswith("/"):
        prefix = "/" + prefix
    return prefix


def add_blocked_path(path_prefix: str):
    prefix = _normalize_prefix(path_prefix)
    if not prefix:
        return False
    return bool(redis_client.sadd(BLOCKED_PATHS_KEY, prefix))


def remove_blocked_path(path_prefix: str):
    prefix = _normalize_prefix(path_prefix)
    if not prefix:
        return False
    return bool(redis_client.srem(BLOCKED_PATHS_KEY, prefix))


def is_blocked_path(path: str):
    prefixes = cast(set[str], redis_client.smembers(BLOCKED_PATHS_KEY))
    for prefix in prefixes:
        if path.startswith(prefix):
            return True
    return False


def get_policy_state():
    return {
        "allowlist_ips": sorted(cast(set[str], redis_client.smembers(ALLOWLIST_KEY))),
        "denylist_ips": sorted(cast(set[str], redis_client.smembers(DENYLIST_KEY))),
        "blocked_paths": sorted(cast(set[str], redis_client.smembers(BLOCKED_PATHS_KEY))),
    }
