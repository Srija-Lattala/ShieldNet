import argparse
import asyncio
import statistics
import time
from collections import Counter

import httpx


def percentile(sorted_values, pct):
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    k = (len(sorted_values) - 1) * pct
    f = int(k)
    c = min(f + 1, len(sorted_values) - 1)
    if f == c:
        return sorted_values[f]
    return sorted_values[f] + (sorted_values[c] - sorted_values[f]) * (k - f)


async def run_load(url: str, total_requests: int, concurrency: int, user_agent: str):
    semaphore = asyncio.Semaphore(concurrency)
    statuses: Counter[int] = Counter()
    latencies_ms: list[float] = []

    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        async def do_request():
            async with semaphore:
                start = time.perf_counter()
                try:
                    response = await client.get(url, headers={"User-Agent": user_agent})
                    status = response.status_code
                except Exception:
                    status = 0
                elapsed_ms = (time.perf_counter() - start) * 1000
                latencies_ms.append(elapsed_ms)
                statuses[status] += 1

        start_all = time.perf_counter()
        await asyncio.gather(*[do_request() for _ in range(total_requests)])
        elapsed_all = time.perf_counter() - start_all

    latencies_sorted = sorted(latencies_ms)
    rps = total_requests / elapsed_all if elapsed_all else 0.0

    print(f"URL: {url}")
    print(f"Requests: {total_requests}")
    print(f"Concurrency: {concurrency}")
    print(f"Elapsed seconds: {elapsed_all:.3f}")
    print(f"Requests/sec: {rps:.2f}")
    print(f"Status counts: {dict(statuses)}")
    print(f"Latency avg ms: {statistics.mean(latencies_ms):.2f}")
    print(f"Latency p50 ms: {percentile(latencies_sorted, 0.50):.2f}")
    print(f"Latency p95 ms: {percentile(latencies_sorted, 0.95):.2f}")
    print(f"Latency p99 ms: {percentile(latencies_sorted, 0.99):.2f}")


def main():
    parser = argparse.ArgumentParser(description="Simple async load test for ShieldNet.")
    parser.add_argument("--url", default="http://127.0.0.1:8000/")
    parser.add_argument("--requests", type=int, default=1000)
    parser.add_argument("--concurrency", type=int, default=100)
    parser.add_argument(
        "--user-agent",
        default=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        ),
    )
    args = parser.parse_args()

    asyncio.run(
        run_load(
            url=args.url,
            total_requests=args.requests,
            concurrency=args.concurrency,
            user_agent=args.user_agent,
        )
    )


if __name__ == "__main__":
    main()
