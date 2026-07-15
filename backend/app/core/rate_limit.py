import time
from collections import defaultdict, deque

from fastapi import Request

from app.api.errors import api_error
from app.core.config import get_settings


class InMemoryRateLimiter:
    def __init__(self, limit: int, window_seconds: int = 60) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str) -> None:
        now = time.monotonic()
        events = self._events[key]
        while events and now - events[0] > self.window_seconds:
            events.popleft()
        if len(events) >= self.limit:
            raise api_error(429, "RATE_LIMITED", "Too many scan uploads. Please wait and try again.")
        events.append(now)


scan_upload_limiter = InMemoryRateLimiter(get_settings().scan_uploads_per_minute)


def enforce_scan_upload_rate_limit(request: Request) -> None:
    client_host = request.client.host if request.client else "unknown"
    scan_upload_limiter.check(f"{client_host}:{request.url.path}")

