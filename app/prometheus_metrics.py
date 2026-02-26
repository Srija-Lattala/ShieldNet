from app.metrics import get_metrics
from app.policy import get_policy_state
from app.threat_intel import get_threat_feed_state


def _line(name: str, value):
    return f"{name} {value}"


def build_prometheus_payload(redis_ok: bool):
    metrics = get_metrics()
    feed_state = get_threat_feed_state()
    policy_state = get_policy_state()

    lines = [
        "# HELP shieldnet_total_requests Total observed requests.",
        "# TYPE shieldnet_total_requests counter",
        _line("shieldnet_total_requests", metrics["total_requests"]),
        "# HELP shieldnet_blocked_requests Total blocked requests.",
        "# TYPE shieldnet_blocked_requests counter",
        _line("shieldnet_blocked_requests", metrics["blocked_requests"]),
        "# HELP shieldnet_rate_limited_requests Total rate-limited requests.",
        "# TYPE shieldnet_rate_limited_requests counter",
        _line("shieldnet_rate_limited_requests", metrics["rate_limited_requests"]),
        "# HELP shieldnet_threat_intel_blocks Total threat-intel blocks.",
        "# TYPE shieldnet_threat_intel_blocks counter",
        _line("shieldnet_threat_intel_blocks", metrics["threat_intel_blocks"]),
        "# HELP shieldnet_unique_ips Unique client IP cardinality.",
        "# TYPE shieldnet_unique_ips gauge",
        _line("shieldnet_unique_ips", metrics["unique_ips"]),
        "# HELP shieldnet_redis_up Redis readiness state (1=up,0=down).",
        "# TYPE shieldnet_redis_up gauge",
        _line("shieldnet_redis_up", 1 if redis_ok else 0),
        "# HELP shieldnet_threat_feed_enabled Threat feed enabled flag (1=true,0=false).",
        "# TYPE shieldnet_threat_feed_enabled gauge",
        _line("shieldnet_threat_feed_enabled", 1 if feed_state["enabled"] else 0),
        "# HELP shieldnet_threat_feed_loaded_ips Current loaded threat-feed IP count.",
        "# TYPE shieldnet_threat_feed_loaded_ips gauge",
        _line("shieldnet_threat_feed_loaded_ips", feed_state["loaded_ips"]),
        "# HELP shieldnet_policy_allowlist_ips Current allowlist size.",
        "# TYPE shieldnet_policy_allowlist_ips gauge",
        _line("shieldnet_policy_allowlist_ips", len(policy_state["allowlist_ips"])),
        "# HELP shieldnet_policy_denylist_ips Current denylist size.",
        "# TYPE shieldnet_policy_denylist_ips gauge",
        _line("shieldnet_policy_denylist_ips", len(policy_state["denylist_ips"])),
        "# HELP shieldnet_policy_blocked_paths Current blocked-path rule count.",
        "# TYPE shieldnet_policy_blocked_paths gauge",
        _line("shieldnet_policy_blocked_paths", len(policy_state["blocked_paths"])),
    ]

    return "\n".join(lines) + "\n"
