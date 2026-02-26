import redis

from app.config import BLOCK_DURATION, REDIS_HOST, REDIS_PORT, REPUTATION_THRESHOLD

redis_client = redis.Redis(
    host=REDIS_HOST,
    port=REDIS_PORT,
    decode_responses=True,
)


# Reputation Functions

def increase_reputation(ip: str):
    redis_client.incr(f"rep:{ip}")


def get_reputation(ip: str) -> int:
    score = redis_client.get(f"rep:{ip}")
    return int(str(score)) if score is not None else 0


def block_ip(ip: str):
    if BLOCK_DURATION <= 0:
        redis_client.set(f"blocked:{ip}", "1")
    else:
        redis_client.setex(f"blocked:{ip}", BLOCK_DURATION, "1")


def is_blocked(ip: str) -> bool:
    return redis_client.exists(f"blocked:{ip}") == 1


def should_block(ip: str) -> bool:
    return get_reputation(ip) >= REPUTATION_THRESHOLD
