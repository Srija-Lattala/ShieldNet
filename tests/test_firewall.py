import unittest
from typing import Any, cast

from fastapi.testclient import TestClient

import app.config as config
import app.main as main_module
import app.metrics as metrics
import app.policy as policy
import app.rate_limit as rate_limit
import app.reputation as reputation
import app.security as security
import app.threat_intel as threat_intel


class FakeRedis:
    def __init__(self):
        self.kv = {}
        self.sets = {}

    def incr(self, key):
        value = int(self.kv.get(key, "0")) + 1
        self.kv[key] = str(value)
        return value

    def get(self, key):
        return self.kv.get(key)

    def set(self, key, value):
        self.kv[key] = str(value)
        return True

    def setex(self, key, ttl, value):
        self.kv[key] = str(value)
        return True

    def exists(self, key):
        return 1 if key in self.kv else 0

    def sadd(self, key, value):
        members = self.sets.setdefault(key, set())
        before = len(members)
        members.add(value)
        return 1 if len(members) > before else 0

    def srem(self, key, value):
        members = self.sets.get(key, set())
        if value in members:
            members.remove(value)
            return 1
        return 0

    def smembers(self, key):
        return set(self.sets.get(key, set()))

    def sismember(self, key, value):
        return value in self.sets.get(key, set())

    def scard(self, key):
        return len(self.sets.get(key, set()))

    def flushall(self):
        self.kv.clear()
        self.sets.clear()

    def ping(self):
        return True


class FirewallTests(unittest.TestCase):
    redis: FakeRedis
    client: TestClient

    @classmethod
    def setUpClass(cls):
        cls.redis = FakeRedis()

        config.redis_client = cast(Any, cls.redis)
        metrics.redis_client = cast(Any, cls.redis)
        policy.redis_client = cast(Any, cls.redis)
        reputation.redis_client = cast(Any, cls.redis)
        config.ADMIN_API_KEY = ""
        threat_intel.THREAT_FEEDS_ENABLED = False

        reputation.BLOCK_DURATION = 0
        cls.client = TestClient(main_module.app)

    def setUp(self):
        self.redis.flushall()
        rate_limit.limiter._storage.reset()
        reputation.REPUTATION_THRESHOLD = 5
        config.ADMIN_API_KEY = ""
        security.TRUST_PROXY_HEADERS = False
        threat_intel._set_test_feed_ips([])
        threat_intel.THREAT_FEEDS_ENABLED = False

    def test_home_success(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("message", response.json())

    def test_bot_request_is_blocked(self):
        response = self.client.get("/", headers={"User-Agent": "curl/8.0"})
        self.assertEqual(response.status_code, 403)
        payload = response.json()
        self.assertEqual(payload["error"], "Bot traffic detected. Blocked.")

    def test_reputation_threshold_blocks_ip(self):
        self.redis.set("rep:testclient", "5")

        response = self.client.get("/")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.redis.exists("blocked:testclient"), 1)

    def test_preblocked_ip_returns_403(self):
        self.redis.set("blocked:testclient", "1")

        response = self.client.get("/")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"], "IP blocked.")

    def test_rate_limit_returns_429(self):
        reputation.REPUTATION_THRESHOLD = 999

        statuses = [self.client.get("/").status_code for _ in range(25)]
        self.assertIn(429, statuses)

        current = int(self.redis.get("metrics:rate_limited") or 0)
        self.assertGreaterEqual(current, 1)

    def test_threat_feed_ip_is_blocked(self):
        threat_intel.THREAT_FEEDS_ENABLED = True
        threat_intel._set_test_feed_ips(["testclient"])

        response = self.client.get("/")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"], "Blocked by threat-intelligence feed.")

        threat_blocks = int(self.redis.get("metrics:threat_intel_blocks") or 0)
        self.assertEqual(threat_blocks, 1)

    def test_metrics_accessible_when_ip_blocked(self):
        self.redis.set("blocked:testclient", "1")
        self.redis.set("metrics:total_requests", "9")

        response = self.client.get("/metrics")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["total_requests"], 10)

    def test_dashboard_accessible_when_ip_blocked(self):
        self.redis.set("blocked:testclient", "1")
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 200)

    def test_health_endpoints(self):
        live = self.client.get("/health/live")
        ready = self.client.get("/health/ready")
        self.assertEqual(live.status_code, 200)
        self.assertEqual(ready.status_code, 200)
        self.assertEqual(live.json()["status"], "alive")
        self.assertEqual(ready.json()["status"], "ready")

    def test_security_headers_present(self):
        response = self.client.get("/metrics")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(response.headers.get("x-frame-options"), "DENY")

    def test_admin_route_requires_key_when_configured(self):
        config.ADMIN_API_KEY = "secret-key"
        response = self.client.get("/metrics")
        self.assertEqual(response.status_code, 401)

    def test_admin_route_accepts_x_admin_key(self):
        config.ADMIN_API_KEY = "secret-key"
        response = self.client.get("/metrics", headers={"X-Admin-Key": "secret-key"})
        self.assertEqual(response.status_code, 200)

    def test_prometheus_metrics_endpoint(self):
        response = self.client.get("/metrics/prometheus")
        self.assertEqual(response.status_code, 200)
        self.assertIn("shieldnet_total_requests", response.text)
        self.assertIn("shieldnet_redis_up", response.text)

    def test_policy_denylist_blocks_request(self):
        security.TRUST_PROXY_HEADERS = True
        response = self.client.post("/admin/policy/denylist/10.10.10.10")
        self.assertEqual(response.status_code, 200)

        blocked = self.client.get(
            "/",
            headers={"X-Forwarded-For": "10.10.10.10"},
        )
        self.assertEqual(blocked.status_code, 403)
        self.assertEqual(blocked.json()["reason_code"], "POLICY_DENYLIST")

    def test_policy_allowlist_overrides_denylist(self):
        security.TRUST_PROXY_HEADERS = True
        self.client.post("/admin/policy/denylist/10.20.30.40")
        self.client.post("/admin/policy/allowlist/10.20.30.40")

        response = self.client.get("/", headers={"X-Forwarded-For": "10.20.30.40"})
        self.assertEqual(response.status_code, 200)

    def test_policy_blocked_path(self):
        add_path = self.client.post("/admin/policy/blocked-path", json={"prefix": "/inspect"})
        self.assertEqual(add_path.status_code, 200)

        response = self.client.get("/inspect")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["reason_code"], "POLICY_PATH")

        remove_path = self.client.delete("/admin/policy/blocked-path?prefix=/inspect")
        self.assertEqual(remove_path.status_code, 200)


if __name__ == "__main__":
    unittest.main()
