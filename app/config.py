import os

import redis
from dotenv import load_dotenv

load_dotenv()


# Redis Configuration
REDIS_URL = os.getenv("REDIS_URL", "").strip()
REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
REDIS_PORT = int(os.getenv("REDIS_PORT", 6379))

if REDIS_URL:
    redis_client = redis.Redis.from_url(REDIS_URL, decode_responses=True)
else:
    redis_client = redis.Redis(
        host=REDIS_HOST,
        port=REDIS_PORT,
        decode_responses=True,
    )


# Runtime / network behavior
TRUST_PROXY_HEADERS = os.getenv("TRUST_PROXY_HEADERS", "false").lower() == "true"
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "").strip()


# Security Config
REPUTATION_THRESHOLD = int(os.getenv("REPUTATION_THRESHOLD", 5))
BLOCK_DURATION = int(os.getenv("BLOCK_DURATION", 0))


# Threat Intel (open-access feeds)
THREAT_FEEDS_ENABLED = os.getenv("THREAT_FEEDS_ENABLED", "true").lower() == "true"
THREAT_FEED_URLS = tuple(
    part.strip()
    for part in os.getenv(
        "THREAT_FEED_URLS",
        "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt,"
        "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json,"
        "https://www.spamhaus.org/drop/drop.txt",
    ).split(",")
    if part.strip()
)
THREAT_FEED_REFRESH_SECONDS = int(os.getenv("THREAT_FEED_REFRESH_SECONDS", 3600))
THREAT_FEED_TIMEOUT_SECONDS = float(os.getenv("THREAT_FEED_TIMEOUT_SECONDS", 3.0))
