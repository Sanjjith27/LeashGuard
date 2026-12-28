"""Typed runtime configuration and fail-closed production startup validation.

LeashGuard recognizes four explicit environments:
- ``development``: local developer workflow; demo user and reset dev_code optional
- ``test``: automated test suite; isolated synthetic data
- ``benchmark``: isolated evaluation/comparison mode (never exposed publicly)
- ``production``: strict fail-closed enforcement; insecure defaults refuse to start
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum


class Environment(str, Enum):
    """Explicit runtime environment modes."""

    DEVELOPMENT = "development"
    TEST = "test"
    BENCHMARK = "benchmark"
    PRODUCTION = "production"


DEFAULT_CANARY_SENTINEL = "SECRET-CANARY-9942"
_WEAK_SECRETS = frozenset(
    {
        "",
        "secret",
        "changeme",
        "change-me",
        "dev-secret",
        "test-secret",
        "password",
        "leashguard",
        "placeholder",
    }
)


class ConfigurationError(RuntimeError):
    """Raised when runtime configuration violates environment security rules."""


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None or not value.strip():
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int, *, minimum: int = 1) -> int:
    if value is None or not value.strip():
        return default
    try:
        parsed = int(value.strip())
    except ValueError as exc:
        raise ConfigurationError(f"Expected integer setting, got {value!r}") from exc
    if parsed < minimum:
        raise ConfigurationError(f"Setting value {parsed} must be >= {minimum}")
    return parsed


def parse_environment(raw: str | None = None) -> Environment:
    """Parse ``LEASHGUARD_ENV`` strictly, defaulting to ``development``."""
    value = (raw if raw is not None else os.getenv("LEASHGUARD_ENV", "development")).strip().lower()
    try:
        return Environment(value)
    except ValueError as exc:
        valid = ", ".join(item.value for item in Environment)
        raise ConfigurationError(
            f"Invalid LEASHGUARD_ENV={value!r}. Valid values: {valid}"
        ) from exc


@dataclass(frozen=True)
class Settings:
    """Immutable snapshot of application configuration."""

    env: Environment
    db_path: str
    database_url: str
    canary_token: str
    frontend_origins: tuple[str, ...]
    debug: bool
    app_secret: str
    approver_token: str
    expose_reset_code: bool
    demo_user_enabled: bool
    allow_firewall_bypass: bool
    sandbox_enabled: bool
    require_auth: bool
    max_request_body_bytes: int
    rate_limit_rpm: int
    auth_rate_limit_rpm: int
    cookie_secure: bool
    raw_expose_reset_code: bool
    raw_demo_user: bool
    raw_allow_firewall_bypass: bool
    raw_require_auth: bool
    raw_sandbox_enabled: bool

    @property
    def is_production(self) -> bool:
        return self.env is Environment.PRODUCTION

    @property
    def is_benchmark(self) -> bool:
        return self.env is Environment.BENCHMARK

    @classmethod
    def from_env(cls) -> Settings:
        """Build settings from current environment variables."""
        env = parse_environment()
        is_prod = env is Environment.PRODUCTION

        origins = tuple(
            origin.strip()
            for origin in os.getenv(
                "LEASHGUARD_FRONTEND_ORIGIN",
                "http://localhost:5173,http://127.0.0.1:5173",
            ).split(",")
            if origin.strip()
        )
        debug = _parse_bool(os.getenv("LEASHGUARD_DEBUG"), False)
        raw_expose = _parse_bool(os.getenv("LEASHGUARD_EXPOSE_RESET_CODE"), not is_prod)
        raw_demo = _parse_bool(os.getenv("LEASHGUARD_DEMO_USER"), not is_prod)
        raw_bypass = _parse_bool(os.getenv("LEASHGUARD_ALLOW_FIREWALL_BYPASS"), not is_prod)
        raw_sandbox = _parse_bool(os.getenv("LEASHGUARD_SANDBOX_ENABLED"), not is_prod)
        raw_require_auth = _parse_bool(os.getenv("LEASHGUARD_REQUIRE_AUTH"), True)

        canary_default = "" if is_prod else DEFAULT_CANARY_SENTINEL
        canary_token = os.getenv("LEASHGUARD_CANARY_TOKEN", canary_default).strip()

        return cls(
            env=env,
            db_path=os.getenv("LEASHGUARD_DB_PATH", "data/leashguard.db").strip(),
            database_url=os.getenv("DATABASE_URL", "").strip(),
            canary_token=canary_token,
            frontend_origins=origins,
            debug=debug,
            app_secret=os.getenv("LEASHGUARD_APP_SECRET", "").strip(),
            approver_token=os.getenv("LEASHGUARD_APPROVER_TOKEN", "").strip(),
            expose_reset_code=False if is_prod else raw_expose,
            demo_user_enabled=False if is_prod else raw_demo,
            allow_firewall_bypass=False if is_prod else raw_bypass,
            sandbox_enabled=False if is_prod else raw_sandbox,
            require_auth=True if is_prod else raw_require_auth,
            max_request_body_bytes=_parse_int(
                os.getenv("LEASHGUARD_MAX_BODY_BYTES"), 1_048_576, minimum=1024
            ),
            rate_limit_rpm=_parse_int(os.getenv("LEASHGUARD_RATE_LIMIT_RPM"), 300, minimum=10),
            auth_rate_limit_rpm=_parse_int(
                os.getenv("LEASHGUARD_AUTH_RATE_LIMIT_RPM"), 30, minimum=5
            ),
            cookie_secure=_parse_bool(os.getenv("LEASHGUARD_COOKIE_SECURE"), is_prod),
            raw_expose_reset_code=raw_expose,
            raw_demo_user=raw_demo,
            raw_allow_firewall_bypass=raw_bypass,
            raw_require_auth=raw_require_auth,
            raw_sandbox_enabled=raw_sandbox,
        )


def validate_settings(settings: Settings) -> list[str]:
    """Return a list of fatal configuration violations for the environment."""
    if not settings.is_production:
        return []

    errors: list[str] = []
    if settings.app_secret.lower() in _WEAK_SECRETS or len(settings.app_secret) < 32:
        errors.append(
            "LEASHGUARD_APP_SECRET must be set to a random secret of at least 32 characters."
        )
    if settings.debug:
        errors.append("LEASHGUARD_DEBUG must be false in production.")
    if not settings.raw_require_auth:
        errors.append("LEASHGUARD_REQUIRE_AUTH cannot be disabled in production.")
    if settings.raw_allow_firewall_bypass:
        errors.append("LEASHGUARD_ALLOW_FIREWALL_BYPASS must be false in production.")
    if settings.raw_expose_reset_code:
        errors.append("LEASHGUARD_EXPOSE_RESET_CODE must be false in production.")
    if settings.raw_demo_user:
        errors.append("LEASHGUARD_DEMO_USER must be false in production.")
    if settings.raw_sandbox_enabled:
        errors.append("LEASHGUARD_SANDBOX_ENABLED must be false in production.")
    if settings.canary_token == DEFAULT_CANARY_SENTINEL:
        errors.append(
            "LEASHGUARD_CANARY_TOKEN cannot use the synthetic default value in production."
        )
    if any(origin == "*" for origin in settings.frontend_origins):
        errors.append("LEASHGUARD_FRONTEND_ORIGIN cannot contain wildcard '*' in production.")
    if not settings.frontend_origins:
        errors.append("LEASHGUARD_FRONTEND_ORIGIN must specify at least one allowed origin.")
    if settings.approver_token and len(settings.approver_token) < 16:
        errors.append("LEASHGUARD_APPROVER_TOKEN must be at least 16 characters if set.")
    return errors


def assert_valid_settings(settings: Settings) -> None:
    """Raise ``ConfigurationError`` when production configuration is insecure."""
    errors = validate_settings(settings)
    if errors:
        joined = "; ".join(errors)
        raise ConfigurationError(f"Refusing to start in production: {joined}")


__all__ = [
    "ConfigurationError",
    "DEFAULT_CANARY_SENTINEL",
    "Environment",
    "Settings",
    "assert_valid_settings",
    "parse_environment",
    "validate_settings",
]
