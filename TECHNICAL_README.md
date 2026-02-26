# ShieldNet Technical README

## 1. Scope

ShieldNet is an API middleware firewall for HTTP services. It targets common abuse classes:

- known-malicious source IPs
- high-frequency flooding
- basic automated bot traffic
- manually configured block policies

It is not a full IDS/IPS replacement and not an L7 exploit signature engine.

## 2. Runtime Architecture

- Framework: FastAPI
- Middleware entrypoint: `app/security.py`
- State backend: Redis
- Threat feed loader: `app/threat_intel.py`
- Policy engine: `app/policy.py`
- Metrics:
  - JSON: `app/metrics.py`
  - Prometheus text export: `app/prometheus_metrics.py`
- UI dashboard: `app/templates/dashboard.html` + `app/static/*`

## 3. Request Processing Details

Security middleware executes for each request.

Bypass paths:

- `/metrics`
- `/metrics/prometheus`
- `/dashboard`
- `/health/live`
- `/health/ready`
- `/admin/policy*`

Decision order:

1. Allowlist IP -> allow
2. Denylist IP -> block
3. Blocked path prefix -> block
4. Threat feed match -> block
5. Existing blocked IP -> block
6. Bot UA match -> block and reputation increase
7. Reputation threshold reached -> block
8. Pass to endpoint handler

All block responses include:

- HTTP 403
- `error`
- `reason_code`

## 4. Redis Data Model

### Metrics keys

- `metrics:total_requests` (counter)
- `metrics:blocked_requests` (counter)
- `metrics:rate_limited` (counter)
- `metrics:threat_intel_blocks` (counter)
- `metrics:policy_blocks` (counter)
- `metrics:unique_ips` (set)

### Policy keys

- `policy:allowlist_ips` (set)
- `policy:denylist_ips` (set)
- `policy:blocked_paths` (set)

### Reputation keys

- `rep:{ip}` (counter-like numeric value)
- `blocked:{ip}` (marker, optional ttl)

## 5. Threat-Intel Pipeline

- Feed URLs configured by `THREAT_FEED_URLS`
- Supports text and JSON parsing of IP values
- Refresh interval: `THREAT_FEED_REFRESH_SECONDS`
- Timeout: `THREAT_FEED_TIMEOUT_SECONDS`
- Startup warmup preloads feed snapshot
- If all refreshes fail, previous snapshot is retained

## 6. Admin/Control Plane

Auth mechanism:

- `X-Admin-Key: <ADMIN_API_KEY>`
- or `Authorization: Bearer <ADMIN_API_KEY>`

Routes:

- `GET /admin/policy`
- `POST /admin/policy/allowlist/{ip}`
- `DELETE /admin/policy/allowlist/{ip}`
- `POST /admin/policy/denylist/{ip}`
- `DELETE /admin/policy/denylist/{ip}`
- `POST /admin/policy/blocked-path`
- `DELETE /admin/policy/blocked-path?prefix=/path`

Validation:

- IPs normalized via `ipaddress`
- path prefixes normalized to leading `/`

## 7. Observability

### Decision audit logs

Format: JSON payload embedded in `decision_audit` log line.

Fields:

- `decision`
- `reason`
- `status_code`
- `client_ip`
- `path`
- `method`
- `user_agent`

### Metrics endpoints

- `/metrics` -> compact JSON for dashboard and API clients
- `/metrics/prometheus` -> Prometheus text format

Prometheus metrics include request counters, threat-feed state, Redis readiness, and policy set sizes.

## 8. Testing Strategy

### Unit and behavior tests

File: `tests/test_firewall.py`

Coverage includes:

- bot blocking
- threat-feed blocking
- reputation blocking
- rate limit behavior
- admin auth checks
- policy route behavior
- Prometheus endpoint shape
- security headers

These tests use a fake in-memory Redis stub for deterministic behavior.

### Integration test with real Redis

File: `tests/test_integration_redis.py`

Enabled when:

- `RUN_REDIS_INTEGRATION=1`

Validates:

- metrics persistence round-trip in real Redis
- policy state persistence in real Redis

CI runs this job with Redis service container.

## 9. Performance Data

Benchmark script: `benchmarks/load_test.py`

Latest local sample (February 25, 2026):

- Requests: 2000
- Concurrency: 200
- Target: `/metrics`
- Throughput: 44.53 req/s
- p50: 4405.09 ms
- p95: 4718.55 ms
- p99: 4896.80 ms

Interpretation:

- Functional baseline is validated.
- Latency profile suggests optimization opportunity before heavier production load.

## 10. Security Posture Notes

Strengths:

- layered controls
- explicit reason codes
- admin endpoint protection capability
- no-store and baseline browser hardening headers

Known gaps for enterprise-grade deployment:

- simplistic bot signature model (UA-based)
- no advanced anomaly detection
- no built-in distributed tracing
- no durable event pipeline by default
- no built-in SIEM integration

## 11. Production Readiness Verdict

### Ready now for:

- small internal or low-risk public websites
- learning/demo deployments
- baseline abuse protection layer

### Not yet fully complete for:

- high-security or high-compliance systems
- very high RPS internet-facing workloads without further tuning

## 12. Recommended Next Engineering Steps

1. Add rate-limit metrics as Prometheus counters with labels by path/status class.
2. Add allowlist exception logging for audit traceability.
3. Add structured JSON logger sink and rotation policy.
4. Add configurable bot signatures and endpoint-specific policies.
5. Add k6/locust benchmark suite and define latency/error SLO targets.
6. Add persistence/backup strategy for Redis policy state.


