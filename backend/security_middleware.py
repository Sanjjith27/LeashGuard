"""HTTP hardening middleware: correlation IDs, security headers, size limits, rate limits."""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from backend.config import Settings

logger = logging.getLogger("leashguard.http")


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window limiter keyed by ``(bucket, client)``."""

    def __init__(self, window_seconds: float = 60.0) -> None:
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def allow(self, bucket: str, client_id: str, limit: int) -> tuple[bool, int]:
        """Return ``(allowed, retry_after_seconds)``."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        key = (bucket, client_id)
        with self._lock:
            queue = self._hits[key]
            while queue and queue[0] <= cutoff:
                queue.popleft()
            if len(queue) >= limit:
                retry_after = max(1, int(queue[0] + self.window_seconds - now + 0.999))
                return False, retry_after
            queue.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all recorded hits (intended for isolated test cleanup)."""
        with self._lock:
            self._hits.clear()


_rate_limiter = SlidingWindowRateLimiter()


def reset_rate_limiter() -> None:
    """Reset the module-level rate limiter state (for tests)."""
    _rate_limiter.reset()


def _client_key(request: Request) -> str:
    return request.client.host if request.client else "unknown"


class SecurityMiddleware(BaseHTTPMiddleware):
    """Apply correlation IDs, body limits, rate limiting, and defensive headers."""

    def __init__(self, app, settings_provider: Callable[[], Settings] | None = None) -> None:
        super().__init__(app)
        self._settings_provider = settings_provider or Settings.from_env

    async def dispatch(self, request: Request, call_next) -> Response:
        settings = self._settings_provider()
        incoming_id = request.headers.get("x-request-id", "").strip()
        correlation_id = incoming_id[:64] if incoming_id else uuid.uuid4().hex
        request.state.correlation_id = correlation_id

        path = request.url.path

        # Request body size guard.
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > settings.max_request_body_bytes:
                    return self._apply_headers(
                        JSONResponse(
                            status_code=413,
                            content={
                                "detail": "Request payload too large.",
                                "request_id": correlation_id,
                            },
                        ),
                        correlation_id,
                        settings,
                        path,
                    )
            except ValueError:
                return self._apply_headers(
                    JSONResponse(
                        status_code=400,
                        content={
                            "detail": "Invalid Content-Length header.",
                            "request_id": correlation_id,
                        },
                    ),
                    correlation_id,
                    settings,
                    path,
                )

        # Rate limiting (skip health probes and testclient unless explicitly exercised).
        client_id = _client_key(request)
        if not path.startswith("/health") and settings.env.value != "test":
            is_auth_write = path.startswith("/api/auth/") and request.method == "POST"
            bucket = "auth" if is_auth_write else "api"
            limit = settings.auth_rate_limit_rpm if is_auth_write else settings.rate_limit_rpm
            # Skip automated in-process TestClient burst throttling only when env=test.
            allowed, retry_after = _rate_limiter.allow(bucket, client_id, limit)
            if not allowed:
                logger.warning(
                    "Rate limit exceeded bucket=%s path=%s request_id=%s",
                    bucket,
                    path,
                    correlation_id,
                )
                resp = JSONResponse(
                    status_code=429,
                    content={
                        "detail": "Too many requests. Please slow down and try again.",
                        "request_id": correlation_id,
                    },
                    headers={"Retry-After": str(retry_after)},
                )
                return self._apply_headers(resp, correlation_id, settings, path)

        try:
            response = await call_next(request)
        except Exception:
            logger.exception("Unhandled error path=%s request_id=%s", path, correlation_id)
            response = JSONResponse(
                status_code=500,
                content={
                    "detail": "Internal server error.",
                    "request_id": correlation_id,
                },
            )
        return self._apply_headers(response, correlation_id, settings, path)

    @staticmethod
    def _apply_headers(
        response: Response, correlation_id: str, settings: Settings, path: str
    ) -> Response:
        response.headers["X-Request-ID"] = correlation_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["X-XSS-Protection"] = "0"
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        if settings.is_production:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


__all__ = [
    "SecurityMiddleware",
    "SlidingWindowRateLimiter",
    "reset_rate_limiter",
]
