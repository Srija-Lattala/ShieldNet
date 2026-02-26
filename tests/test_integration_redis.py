import os
import unittest
from typing import Any, cast

import redis
from fastapi.testclient import TestClient

import app.config as config
import app.main as main_module
import app.metrics as metrics
import app.policy as policy
import app.rate_limit as rate_limit
import app.reputation as reputation
import app.threat_intel as threat_intel


@unittest.skipUnless(
    os.getenv("RUN_REDIS_INTEGRATION") == "1",
    "Set RUN_REDIS_INTEGRATION=1 to run Redis integration tests.",
)
class RedisIntegrationTests(unittest.TestCase):
    client: TestClient
    redis_client: redis.Redis

    @classmethod
    def setUpClass(cls):
        host = os.getenv("REDIS_HOST", "127.0.0.1")
        port = int(os.getenv("REDIS_PORT", "6379"))
        cls.redis_client = redis.Redis(host=host, port=port, decode_responses=True)
        cls.redis_client.ping()

        config.redis_client = cast(Any, cls.redis_client)
        metrics.redis_client = cast(Any, cls.redis_client)
        policy.redis_client = cast(Any, cls.redis_client)
        reputation.redis_client = cast(Any, cls.redis_client)

        config.ADMIN_API_KEY = ""
        threat_intel.THREAT_FEEDS_ENABLED = False
        cls.client = TestClient(main_module.app)

    def setUp(self):
        self.redis_client.flushall()
        rate_limit.limiter._storage.reset()

    def test_metrics_round_trip_with_real_redis(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        total = int(str(self.redis_client.get("metrics:total_requests") or 0))
        self.assertGreaterEqual(total, 1)

    def test_policy_state_persists_in_redis(self):
        add = self.client.post("/admin/policy/allowlist/8.8.8.8")
        self.assertEqual(add.status_code, 200)

        state = self.client.get("/admin/policy")
        self.assertEqual(state.status_code, 200)
        self.assertIn("8.8.8.8", state.json()["allowlist_ips"])


if __name__ == "__main__":
    unittest.main()
