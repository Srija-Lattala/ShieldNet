import argparse
import ipaddress
import random
import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.request import urlopen

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app import threat_intel  # noqa: E402

IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


BENIGN_REFERENCE_IPS = [
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
]


@dataclass
class EvalResult:
    tp: int
    fp: int
    tn: int
    fn: int

    @property
    def precision(self):
        denom = self.tp + self.fp
        return self.tp / denom if denom else 0.0

    @property
    def recall(self):
        denom = self.tp + self.fn
        return self.tp / denom if denom else 0.0

    @property
    def accuracy(self):
        total = self.tp + self.fp + self.tn + self.fn
        return (self.tp + self.tn) / total if total else 0.0


def _safe_ip(value: str):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _extract_ips_from_feed_text(text: str):
    out = set()
    for candidate in IPV4_PATTERN.findall(text):
        normalized = _safe_ip(candidate)
        if normalized:
            out.add(normalized)
    return out


def fetch_malicious_ips(urls: Iterable[str]):
    all_ips = set()
    for url in urls:
        try:
            with urlopen(url, timeout=6.0) as response:
                payload = response.read().decode("utf-8", errors="ignore")
            all_ips.update(_extract_ips_from_feed_text(payload))
        except Exception as exc:
            print(f"Feed fetch failed: {url} ({type(exc).__name__})")
    return all_ips


def build_benign_set(malicious_ips: set[str], desired_size: int):
    benign = set(BENIGN_REFERENCE_IPS)
    benign = {ip for ip in benign if ip not in malicious_ips}

    while len(benign) < desired_size:
        candidate = str(
            ipaddress.ip_address(random.randint(0, 2**32 - 1))
        )
        if candidate in malicious_ips:
            continue
        private_or_reserved = ipaddress.ip_address(candidate).is_private or ipaddress.ip_address(
            candidate
        ).is_reserved
        if private_or_reserved:
            continue
        benign.add(candidate)
    return benign


def evaluate(malicious_ips: set[str], benign_ips: set[str]):
    tp = fp = tn = fn = 0
    for ip in malicious_ips:
        predicted = threat_intel.is_known_malicious_ip(ip)
        if predicted:
            tp += 1
        else:
            fn += 1
    for ip in benign_ips:
        predicted = threat_intel.is_known_malicious_ip(ip)
        if predicted:
            fp += 1
        else:
            tn += 1
    return EvalResult(tp=tp, fp=fp, tn=tn, fn=fn)


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate ShieldNet threat-feed matching against internet data."
    )
    parser.add_argument("--malicious-sample", type=int, default=500)
    parser.add_argument("--benign-sample", type=int, default=500)
    args = parser.parse_args()

    feed_urls = threat_intel.THREAT_FEED_URLS
    print("Using feeds:")
    for url in feed_urls:
        print(f"  - {url}")

    all_malicious = fetch_malicious_ips(feed_urls)
    if not all_malicious:
        print("No malicious IPs loaded from feeds; aborting.")
        return

    malicious_list = list(all_malicious)
    random.shuffle(malicious_list)
    malicious_eval = set(malicious_list[: min(args.malicious_sample, len(malicious_list))])
    benign_eval = build_benign_set(all_malicious, args.benign_sample)

    threat_intel._set_test_feed_ips(all_malicious)
    result = evaluate(malicious_eval, benign_eval)

    print(f"Malicious total loaded: {len(all_malicious)}")
    print(f"Malicious evaluated: {len(malicious_eval)}")
    print(f"Benign evaluated: {len(benign_eval)}")
    print(f"TP={result.tp} FP={result.fp} TN={result.tn} FN={result.fn}")
    print(f"Precision={result.precision:.4f}")
    print(f"Recall={result.recall:.4f}")
    print(f"Accuracy={result.accuracy:.4f}")
    print("Note: This validates feed-matching quality, not full production threat-detection efficacy.")


if __name__ == "__main__":
    main()

