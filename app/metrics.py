from app.config import redis_client


def increment_metric(metric_name: str):
    redis_client.incr(f"metrics:{metric_name}")


def track_unique_ip(ip: str):
    redis_client.sadd("metrics:unique_ips", ip)


def get_metrics():
    total = redis_client.get("metrics:total_requests") or 0
    blocked = redis_client.get("metrics:blocked_requests") or 0
    rate_limited = redis_client.get("metrics:rate_limited") or 0
    threat_intel = redis_client.get("metrics:threat_intel_blocks") or 0
    policy_blocks = redis_client.get("metrics:policy_blocks") or 0
    unique_ips = redis_client.scard("metrics:unique_ips")

    return {
        "total_requests": int(str(total)),
        "blocked_requests": int(str(blocked)),
        "rate_limited_requests": int(str(rate_limited)),
        "threat_intel_blocks": int(str(threat_intel)),
        "policy_blocks": int(str(policy_blocks)),
        "unique_ips": unique_ips,
    }
