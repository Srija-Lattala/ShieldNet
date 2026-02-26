import ipaddress
import json
import re
import threading
import time
from urllib.request import urlopen

from app.config import (
    THREAT_FEED_REFRESH_SECONDS,
    THREAT_FEED_TIMEOUT_SECONDS,
    THREAT_FEED_URLS,
    THREAT_FEEDS_ENABLED,
)

_IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_lock = threading.Lock()
_known_bad_ips: set[str] = set()
_last_refresh = 0.0


def _safe_ip(value: str):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _extract_ips_from_text(payload: str):
    found = set()
    for match in _IPV4_PATTERN.findall(payload):
        normalized = _safe_ip(match)
        if normalized:
            found.add(normalized)
    return found


def _extract_ips_from_json(payload: str):
    found: set[str] = set()
    try:
        data = json.loads(payload)
    except json.JSONDecodeError:
        return found

    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            normalized = _safe_ip(str(item.get("ip_address", "")))
            if normalized:
                found.add(normalized)
    return found


def _fetch_feed_ips(url: str):
    with urlopen(url, timeout=THREAT_FEED_TIMEOUT_SECONDS) as response:
        raw = response.read().decode("utf-8", errors="ignore")

    if url.lower().endswith(".json"):
        return _extract_ips_from_json(raw)
    return _extract_ips_from_text(raw)


def refresh_threat_feeds(force: bool = False):
    global _known_bad_ips, _last_refresh

    if not THREAT_FEEDS_ENABLED:
        return 0

    now = time.monotonic()
    if not force and _last_refresh and (now - _last_refresh) < THREAT_FEED_REFRESH_SECONDS:
        return len(_known_bad_ips)

    with _lock:
        now = time.monotonic()
        if not force and _last_refresh and (now - _last_refresh) < THREAT_FEED_REFRESH_SECONDS:
            return len(_known_bad_ips)

        loaded = set()
        for url in THREAT_FEED_URLS:
            try:
                loaded.update(_fetch_feed_ips(url))
            except Exception:
                continue

        # Keep previous snapshot if all fetches fail.
        if loaded:
            _known_bad_ips = loaded

        _last_refresh = now
        return len(_known_bad_ips)


def is_known_malicious_ip(ip: str):
    if not THREAT_FEEDS_ENABLED:
        return False

    refresh_threat_feeds()
    return ip in _known_bad_ips


def get_threat_feed_state():
    with _lock:
        return {
            "enabled": THREAT_FEEDS_ENABLED,
            "loaded_ips": len(_known_bad_ips),
            "last_refresh_monotonic": _last_refresh,
        }


def _set_test_feed_ips(ip_values):
    """Test helper to inject deterministic feed state."""
    global _known_bad_ips, _last_refresh
    with _lock:
        _known_bad_ips = {str(value) for value in ip_values}
        _last_refresh = time.monotonic()
