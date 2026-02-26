# ShieldNet - Real-Time Web Traffic Firewall

ShieldNet is a lightweight Web Application Firewall (WAF) built with FastAPI and Redis.
It protects small to medium web services from common abusive traffic patterns.

For deep technical details, see [TECHNICAL_README.md](TECHNICAL_README.md).

## Features

- Rate limiting with SlowAPI
- Redis-backed IP reputation scoring and blocking
- Bot user-agent detection
- Open threat-intel feed blocking
- Admin policy controls:
  - IP allowlist
  - IP denylist
  - blocked path prefixes
- Structured decision audit logs (`reason_code` + request context)
- Dashboard (`/dashboard`) with live counters and charts
- JSON metrics (`/metrics`) and Prometheus text metrics (`/metrics/prometheus`)
- Health endpoints (`/health/live`, `/health/ready`)

## Real Data Sources

Default threat feeds:

- https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt
- https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json
- https://www.spamhaus.org/drop/drop.txt

## Decision Order

For normal traffic (non-admin/non-health paths), middleware applies:

1. Allowlist IP (`POLICY_ALLOWLIST`) -> allow
2. Denylist IP (`POLICY_DENYLIST`) -> 403
3. Blocked path rule (`POLICY_PATH`) -> 403
4. Threat feed hit (`THREAT_FEED`) -> 403
5. Already blocked reputation IP (`REPUTATION_BLOCKLIST`) -> 403
6. Bot user-agent (`BOT_UA`) -> 403 and reputation increase
7. Reputation threshold (`REPUTATION_THRESHOLD`) -> 403
8. Otherwise continue, endpoint limiter may still return 429

## Configuration

Environment variables:

- `REDIS_URL` (preferred if available)
- `REDIS_HOST` (default `localhost`)
- `REDIS_PORT` (default `6379`)
- `REPUTATION_THRESHOLD` (default `5`)
- `BLOCK_DURATION` (default `0`, permanent)
- `THREAT_FEEDS_ENABLED` (default `true`)
- `THREAT_FEED_URLS` (comma-separated URLs)
- `THREAT_FEED_REFRESH_SECONDS` (default `3600`)
- `THREAT_FEED_TIMEOUT_SECONDS` (default `3.0`)
- `TRUST_PROXY_HEADERS` (default `false`)
- `ADMIN_API_KEY` (default empty)

## Local Run

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open:

- `http://127.0.0.1:8000`
- `http://127.0.0.1:8000/dashboard`

## Docker Run

`.env` example is provided in [.env.example](.env.example).

```powershell
docker compose up --build -d
docker compose ps
```

Stop:

```powershell
docker compose down
```

## Admin Policy API

All admin endpoints require key only when `ADMIN_API_KEY` is configured.

- `GET /admin/policy`
- `POST /admin/policy/allowlist/{ip}`
- `DELETE /admin/policy/allowlist/{ip}`
- `POST /admin/policy/denylist/{ip}`
- `DELETE /admin/policy/denylist/{ip}`
- `POST /admin/policy/blocked-path` with body `{"prefix":"/target"}`
- `DELETE /admin/policy/blocked-path?prefix=/target`

## Metrics

- JSON: `GET /metrics`
- Prometheus text: `GET /metrics/prometheus`

Current JSON keys:

- `total_requests`
- `blocked_requests`
- `rate_limited_requests`
- `threat_intel_blocks`
- `policy_blocks`
- `unique_ips`

## Testing

Unit/integration-style tests (fake Redis):

```powershell
python -m unittest discover -s tests -v
```

Real Redis integration tests:

```powershell
$env:RUN_REDIS_INTEGRATION='1'
$env:REDIS_HOST='127.0.0.1'
$env:REDIS_PORT='6379'
python -m unittest tests.test_integration_redis -v
```

Quality checks:

```powershell
ruff check .
mypy app benchmarks tests
```

## Benchmark Snapshot (February 26, 2026)

Command:

```powershell
python benchmarks/load_test.py --url http://127.0.0.1:8000/metrics --requests 2000 --concurrency 200
```

Observed locally:

- Requests/sec: `44.53`
- Status counts: `{200: 2000}`
- Avg latency ms: `4197.05`
- p50 ms: `4405.09`
- p95 ms: `4718.55`
- p99 ms: `4896.80`

## Results Summary (Validated)

- Automated tests: `18/18` passed (`unittest discover`, Redis integration enabled)
- Live blocking checks verified:
  - Bot UA -> `403`, `reason_code=BOT_UA`
  - Denylisted IP -> `403`, `reason_code=POLICY_DENYLIST`
  - Blocked path -> `403`, `reason_code=POLICY_PATH`
- Threat-feed blocking path validated in tests (`THREAT_FEED` reason code)
- Health and metrics endpoints remained accessible during validation

## Conclusion

ShieldNet is functionally complete as a layered, explainable API firewall for small-to-medium deployments. The current implementation provides policy control, threat-intelligence enforcement, reputation/rate-limit protection, and operational observability with clear reason-coded decisions.

Performance measurements in the current local environment establish a stable baseline, while indicating optimization scope for higher concurrency workloads.

## Future Work

1. Optimize high-concurrency latency and throughput (profiling, Redis I/O reduction, worker tuning).
2. Improve bot detection beyond basic user-agent signatures.
3. Add richer analytics and long-term event pipeline integration.
4. Expand benchmarking matrix (multiple endpoints, repeated runs, baseline comparisons).
5. Add enterprise-oriented controls (policy granularity, alerting integrations, SLO tracking).

## Is It Ready For A Small Website?

Short answer: yes, with proper configuration.

Recommended before production use:

1. Set `ADMIN_API_KEY`
2. Put behind trusted reverse proxy and set `TRUST_PROXY_HEADERS=true` only there
3. Keep Redis durable and monitored
4. Add alerting/log shipping for `decision_audit` events
5. Tune thresholds using your real traffic baseline
