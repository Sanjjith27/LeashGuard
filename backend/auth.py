"""Operator authentication, RBAC, and tenant provisioning for LeashGuard.

Provides:
* Isolated tenant creation on signup (each account gets its own tenant by default)
* Minimal least-privilege roles: ``admin``, ``operator``, ``approver``, ``auditor``
* Maintained password hashing (Argon2id when ``argon2-cffi`` is installed,
  otherwise ``bcrypt``) with backward-compatible PBKDF2 verification and
  automatic upgrade on login
* Account lockout after repeated failed logins
* Revocable server-side bearer/cookie sessions with session listing and
  revocation controls
* Three-step password reset and DB-backed 6-digit email OTP sign-in
* Structured ``auth_events`` security log (never records secrets or tokens)
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum

import bcrypt

from backend.schemas import new_id, utcnow

try:
    from argon2 import PasswordHasher as _Argon2Hasher
    from argon2.exceptions import VerifyMismatchError as _Argon2Mismatch

    _ARGON2: _Argon2Hasher | None = _Argon2Hasher()
except ImportError:
    _ARGON2 = None
    _Argon2Mismatch = Exception  # type: ignore[assignment,misc]

logger = logging.getLogger("leashguard.auth")

DEFAULT_TENANT_ID = "tenant_default"
SHARED_TENANT_ID = "__shared__"

PBKDF2_ITERATIONS = 210_000
SESSION_TTL_DAYS = 7
SESSION_SHORT_TTL_DAYS = 1
RESET_CODE_TTL_MINUTES = 5
RESET_TOKEN_TTL_MINUTES = 10
RESET_RESEND_COOLDOWN_SECONDS = 60
MAX_RESET_ATTEMPTS = 5
OTP_TTL_MINUTES = 5
OTP_RESEND_COOLDOWN_SECONDS = 60
MAX_OTP_ATTEMPTS = 5
MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")

PASSWORD_RULES: list[tuple[str, str]] = [
    ("len", "At least 8 characters"),
    ("upper", "One uppercase letter"),
    ("lower", "One lowercase letter"),
    ("digit", "One number"),
    ("symbol", "One special character (like @ # $ !)"),
    ("nospace", "No spaces"),
]


class Role(str, Enum):
    """Minimal least-privilege RBAC role model."""

    ADMIN = "admin"
    OPERATOR = "operator"
    APPROVER = "approver"
    AUDITOR = "auditor"


VALID_ROLES: frozenset[str] = frozenset(role.value for role in Role)


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity derived exclusively on the server."""

    user_id: str
    tenant_id: str
    name: str
    email: str
    role: Role
    session_id: str = ""

    def as_public_dict(self) -> dict[str, str]:
        return {
            "user_id": self.user_id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "email": self.email,
            "role": self.role.value,
        }


AUTH_DDL = """
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id   TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id                TEXT PRIMARY KEY,
    tenant_id              TEXT NOT NULL DEFAULT 'tenant_default',
    role                   TEXT NOT NULL DEFAULT 'operator',
    name                   TEXT NOT NULL,
    email                  TEXT UNIQUE NOT NULL,
    password_hash          TEXT NOT NULL,
    password_salt          TEXT NOT NULL,
    failed_login_attempts  INTEGER NOT NULL DEFAULT 0,
    locked_until           TEXT,
    is_active              INTEGER NOT NULL DEFAULT 1,
    created_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash    TEXT PRIMARY KEY,
    session_id    TEXT,
    user_id       TEXT NOT NULL,
    tenant_id     TEXT NOT NULL DEFAULT 'tenant_default',
    user_agent    TEXT,
    created_at    TEXT NOT NULL,
    last_seen_at  TEXT,
    expires_at    TEXT NOT NULL,
    revoked_at    TEXT
);

CREATE TABLE IF NOT EXISTS password_resets (
    reset_id           TEXT PRIMARY KEY,
    user_id            TEXT NOT NULL,
    code_hash          TEXT NOT NULL,
    expires_at         TEXT NOT NULL,
    attempts           INTEGER NOT NULL DEFAULT 0,
    consumed           INTEGER NOT NULL DEFAULT 0,
    reset_token_hash   TEXT,
    token_expires_at   TEXT,
    created_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS email_otps (
    otp_id        TEXT PRIMARY KEY,
    email         TEXT NOT NULL,
    code_hash     TEXT NOT NULL,
    expires_at    TEXT NOT NULL,
    attempts      INTEGER NOT NULL DEFAULT 0,
    consumed      INTEGER NOT NULL DEFAULT 0,
    last_sent_at  TEXT NOT NULL,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_events (
    event_id    TEXT PRIMARY KEY,
    tenant_id   TEXT,
    user_id     TEXT,
    event_type  TEXT NOT NULL,
    outcome     TEXT NOT NULL,
    detail      TEXT,
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_password_resets_user ON password_resets (user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_email_otps_email ON email_otps (email, created_at);
CREATE INDEX IF NOT EXISTS idx_auth_events_tenant ON auth_events (tenant_id, created_at);
"""


class AuthError(Exception):
    """Domain error with an HTTP-friendly status code."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def password_problems(password: str) -> list[str]:
    """Return the password rules that ``password`` does not satisfy."""
    checks = {
        "len": len(password) >= 8,
        "upper": bool(re.search(r"[A-Z]", password)),
        "lower": bool(re.search(r"[a-z]", password)),
        "digit": bool(re.search(r"\d", password)),
        "symbol": bool(re.search(r"[^A-Za-z0-9\s]", password)),
        "nospace": len(password) > 0 and not re.search(r"\s", password),
    }
    return [label for key, label in PASSWORD_RULES if not checks[key]]


def _redact_email(email: str) -> str:
    local, sep, domain = email.partition("@")
    if not sep:
        return "***"
    prefix = local[:1] if local else "*"
    return f"{prefix}***@{domain}"


def _hash_password_legacy_pbkdf2(password: str, salt_hex: str) -> str:
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        PBKDF2_ITERATIONS,
    )
    return digest.hex()


def _hash_password_modern(password: str) -> tuple[str, str]:
    """Hash with Argon2id if available, otherwise bcrypt."""
    if _ARGON2 is not None:
        return _ARGON2.hash(password), "argon2id"
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")
    return hashed, "bcrypt"


def _verify_password(password: str, stored_hash: str, stored_salt: str) -> tuple[bool, bool]:
    """Return ``(matches, needs_rehash)`` for any supported hash format."""
    if stored_hash.startswith("$argon2"):
        if _ARGON2 is None:
            return False, False
        try:
            _ARGON2.verify(stored_hash, password)
            return True, _ARGON2.check_needs_rehash(stored_hash)
        except _Argon2Mismatch:
            return False, False

    if stored_hash.startswith(("$2a$", "$2b$", "$2y$")):
        try:
            ok = bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8"))
        except ValueError:
            return False, False
        return ok, _ARGON2 is not None

    # Legacy PBKDF2-HMAC-SHA256 verification (auto-upgraded on successful login).
    try:
        candidate = _hash_password_legacy_pbkdf2(password, stored_salt)
    except ValueError:
        return False, False
    return hmac.compare_digest(candidate, stored_hash), True


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _code_digest(email: str, code: str) -> str:
    return hashlib.sha256(f"{email.lower()}:{code}".encode("utf-8")).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_dt(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _ensure_auth_columns(connection: sqlite3.Connection) -> None:
    """Upgrade legacy auth tables in place without destroying existing rows."""
    user_cols = {row[1] for row in connection.execute("PRAGMA table_info(users)").fetchall()}
    for column, definition in (
        ("tenant_id", f"TEXT NOT NULL DEFAULT '{DEFAULT_TENANT_ID}'"),
        ("role", "TEXT NOT NULL DEFAULT 'operator'"),
        ("failed_login_attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("locked_until", "TEXT"),
        ("is_active", "INTEGER NOT NULL DEFAULT 1"),
    ):
        if user_cols and column not in user_cols:
            connection.execute(f"ALTER TABLE users ADD COLUMN {column} {definition}")

    sess_cols = {
        row[1] for row in connection.execute("PRAGMA table_info(auth_sessions)").fetchall()
    }
    for column, definition in (
        ("session_id", "TEXT"),
        ("tenant_id", f"TEXT NOT NULL DEFAULT '{DEFAULT_TENANT_ID}'"),
        ("user_agent", "TEXT"),
        ("last_seen_at", "TEXT"),
        ("revoked_at", "TEXT"),
    ):
        if sess_cols and column not in sess_cols:
            connection.execute(f"ALTER TABLE auth_sessions ADD COLUMN {column} {definition}")
    connection.commit()


def _ensure_tenant(connection: sqlite3.Connection, tenant_id: str, name: str) -> None:
    connection.execute(
        "INSERT OR IGNORE INTO tenants (tenant_id, name, created_at) VALUES (?, ?, ?)",
        (tenant_id, name, utcnow()),
    )


class AuthService:
    """SQLite-backed operator account, RBAC, and session store."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        *,
        expose_reset_code: bool = True,
        code_sender: Callable[[str, str], None] | None = None,
    ) -> None:
        self.connection = connection
        self.connection.row_factory = sqlite3.Row
        self.expose_reset_code = expose_reset_code
        self.code_sender = code_sender
        self.connection.executescript(AUTH_DDL)
        _ensure_auth_columns(self.connection)
        _ensure_tenant(self.connection, DEFAULT_TENANT_ID, "Default Workspace")
        self.connection.commit()

    # ------------------------------------------------------------------
    # Event recording
    # ------------------------------------------------------------------

    def _log_event(
        self,
        event_type: str,
        outcome: str,
        *,
        tenant_id: str | None = None,
        user_id: str | None = None,
        detail: str | None = None,
    ) -> None:
        self.connection.execute(
            """INSERT INTO auth_events
               (event_id, tenant_id, user_id, event_type, outcome, detail, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (new_id("aev"), tenant_id, user_id, event_type, outcome, detail, utcnow()),
        )

    # ------------------------------------------------------------------
    # Accounts
    # ------------------------------------------------------------------

    def signup(
        self,
        name: str,
        email: str,
        password: str,
        *,
        tenant_id: str | None = None,
        role: Role = Role.ADMIN,
        user_agent: str | None = None,
    ) -> dict:
        """Create an account in an isolated tenant and return ``{token, user}``."""
        clean_name = " ".join(name.split())
        clean_email = email.strip().lower()
        if len(clean_name) < 2:
            raise AuthError("Enter your full name (at least 2 characters).", 422)
        if not clean_email or not EMAIL_RE.match(clean_email):
            raise AuthError("Enter a valid email address.", 422)
        problems = password_problems(password)
        if problems:
            raise AuthError("Password must meet every rule: " + "; ".join(problems), 422)

        existing = self.connection.execute(
            "SELECT user_id FROM users WHERE email = ?", (clean_email,)
        ).fetchone()
        if existing is not None:
            raise AuthError("An account with this email already exists. Sign in instead.", 409)

        user_id = new_id("usr")
        assigned_tenant = tenant_id or new_id("ten")
        _ensure_tenant(self.connection, assigned_tenant, f"{clean_name}'s Workspace")
        password_hash, salt_tag = _hash_password_modern(password)
        self.connection.execute(
            """INSERT INTO users
               (user_id, tenant_id, role, name, email, password_hash, password_salt,
                failed_login_attempts, locked_until, is_active, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, 1, ?)""",
            (
                user_id,
                assigned_tenant,
                role.value,
                clean_name,
                clean_email,
                password_hash,
                salt_tag,
                utcnow(),
            ),
        )
        self._log_event("auth.signup", "success", tenant_id=assigned_tenant, user_id=user_id)
        self.connection.commit()
        token = self._create_session(user_id, assigned_tenant, user_agent=user_agent)
        return {"token": token, "user": self._public_user(user_id)}

    def login(
        self,
        email: str,
        password: str,
        remember_me: bool = True,
        *,
        user_agent: str | None = None,
    ) -> dict:
        """Verify credentials, enforce lockout, and return ``{token, user}``."""
        clean_email = email.strip().lower()
        row = self.connection.execute(
            "SELECT * FROM users WHERE email = ?", (clean_email,)
        ).fetchone()

        if row is None:
            # Spend comparable CPU time to resist user-enumeration timing probes.
            _hash_password_modern(password)
            self._log_event("auth.login", "failure", detail="unknown_account")
            self.connection.commit()
            raise AuthError("Invalid email or password.", 401)

        if not bool(row["is_active"]):
            self._log_event(
                "auth.login",
                "failure",
                tenant_id=row["tenant_id"],
                user_id=row["user_id"],
                detail="account_disabled",
            )
            self.connection.commit()
            raise AuthError("This account is disabled.", 403)

        now = _now()
        locked_until = row["locked_until"]
        if locked_until and _parse_dt(locked_until) > now:
            self._log_event(
                "auth.login",
                "blocked",
                tenant_id=row["tenant_id"],
                user_id=row["user_id"],
                detail="account_locked",
            )
            self.connection.commit()
            raise AuthError(
                "Account temporarily locked due to repeated failed attempts. Try again later.",
                429,
            )

        ok, needs_rehash = _verify_password(password, row["password_hash"], row["password_salt"])
        if not ok:
            attempts = int(row["failed_login_attempts"] or 0) + 1
            next_lock: str | None = None
            detail = "invalid_password"
            if attempts >= MAX_FAILED_LOGINS:
                next_lock = (now + timedelta(minutes=LOCKOUT_MINUTES)).isoformat(timespec="seconds")
                detail = "account_locked"
            self.connection.execute(
                "UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE user_id = ?",
                (attempts, next_lock, row["user_id"]),
            )
            self._log_event(
                "auth.login",
                "failure",
                tenant_id=row["tenant_id"],
                user_id=row["user_id"],
                detail=detail,
            )
            self.connection.commit()
            if next_lock is not None:
                raise AuthError(
                    "Account temporarily locked due to repeated failed attempts. Try again later.",
                    429,
                )
            raise AuthError("Invalid email or password.", 401)

        if needs_rehash:
            new_hash, new_salt = _hash_password_modern(password)
            self.connection.execute(
                "UPDATE users SET password_hash = ?, password_salt = ? WHERE user_id = ?",
                (new_hash, new_salt, row["user_id"]),
            )

        self.connection.execute(
            "UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE user_id = ?",
            (row["user_id"],),
        )
        self._log_event("auth.login", "success", tenant_id=row["tenant_id"], user_id=row["user_id"])
        self.connection.commit()
        ttl_days = SESSION_TTL_DAYS if remember_me else SESSION_SHORT_TTL_DAYS
        token = self._create_session(
            row["user_id"], row["tenant_id"], ttl_days=ttl_days, user_agent=user_agent
        )
        return {"token": token, "user": self._public_user(row["user_id"])}

    def principal_for_token(self, token: str | None) -> Principal | None:
        """Return the authenticated ``Principal`` for a live session token."""
        if not token:
            return None
        digest = _token_digest(token)
        row = self.connection.execute(
            """SELECT s.session_id, s.user_id, s.tenant_id, s.expires_at, s.revoked_at,
                      u.name, u.email, u.role, u.is_active
               FROM auth_sessions s
               JOIN users u ON u.user_id = s.user_id
               WHERE s.token_hash = ?""",
            (digest,),
        ).fetchone()
        if row is None or row["revoked_at"] is not None or not bool(row["is_active"]):
            return None
        if _parse_dt(row["expires_at"]) <= _now():
            self.connection.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (digest,))
            self.connection.commit()
            return None
        self.connection.execute(
            "UPDATE auth_sessions SET last_seen_at = ? WHERE token_hash = ?",
            (utcnow(), digest),
        )
        self.connection.commit()
        raw_role = row["role"] if row["role"] in VALID_ROLES else Role.OPERATOR.value
        return Principal(
            user_id=row["user_id"],
            tenant_id=row["tenant_id"] or DEFAULT_TENANT_ID,
            name=row["name"],
            email=row["email"],
            role=Role(raw_role),
            session_id=row["session_id"] or "",
        )

    def user_for_token(self, token: str | None) -> dict | None:
        """Return the public user dict for a live bearer token, if any."""
        principal = self.principal_for_token(token)
        if principal is None:
            return None
        return self._public_user(principal.user_id)

    def logout(self, token: str | None) -> bool:
        """Revoke a session token. Returns True when a session was removed."""
        if not token:
            return False
        digest = _token_digest(token)
        row = self.connection.execute(
            "SELECT user_id, tenant_id FROM auth_sessions WHERE token_hash = ?", (digest,)
        ).fetchone()
        cursor = self.connection.execute(
            "DELETE FROM auth_sessions WHERE token_hash = ?", (digest,)
        )
        if row is not None:
            self._log_event(
                "auth.logout",
                "success",
                tenant_id=row["tenant_id"],
                user_id=row["user_id"],
            )
        self.connection.commit()
        return cursor.rowcount > 0

    def list_sessions(self, user_id: str) -> list[dict]:
        """List active (non-expired, non-revoked) sessions for ``user_id``."""
        now_iso = _now().isoformat(timespec="seconds")
        rows = self.connection.execute(
            """SELECT session_id, created_at, last_seen_at, expires_at, user_agent
               FROM auth_sessions
               WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
               ORDER BY created_at DESC""",
            (user_id, now_iso),
        ).fetchall()
        return [
            {
                "session_id": row["session_id"] or "",
                "created_at": row["created_at"],
                "last_seen_at": row["last_seen_at"],
                "expires_at": row["expires_at"],
                "user_agent": (row["user_agent"] or "")[:120],
            }
            for row in rows
        ]

    def revoke_session(self, user_id: str, session_id: str, tenant_id: str) -> bool:
        """Revoke a single session belonging to ``user_id``."""
        cursor = self.connection.execute(
            "DELETE FROM auth_sessions WHERE user_id = ? AND session_id = ?",
            (user_id, session_id),
        )
        if cursor.rowcount > 0:
            self._log_event(
                "auth.session_revoked",
                "success",
                tenant_id=tenant_id,
                user_id=user_id,
                detail=session_id,
            )
        self.connection.commit()
        return cursor.rowcount > 0

    def revoke_all_sessions(self, user_id: str, tenant_id: str) -> int:
        """Revoke every active session for ``user_id``."""
        cursor = self.connection.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
        self._log_event(
            "auth.sessions_revoked_all",
            "success",
            tenant_id=tenant_id,
            user_id=user_id,
            detail=f"count={cursor.rowcount}",
        )
        self.connection.commit()
        return cursor.rowcount

    # ------------------------------------------------------------------
    # Password reset
    # ------------------------------------------------------------------

    def request_password_reset(self, email: str) -> dict:
        """Generate a 6-digit reset code for the account, if it exists."""
        clean_email = email.strip().lower()
        if not clean_email or not EMAIL_RE.match(clean_email):
            raise AuthError("Enter a valid email address.", 422)
        message = (
            "If an account exists for that email, a 6-digit reset code has been issued "
            f"and is valid for {RESET_CODE_TTL_MINUTES} minutes."
        )
        row = self.connection.execute(
            "SELECT user_id, tenant_id FROM users WHERE email = ?", (clean_email,)
        ).fetchone()
        if row is None:
            logger.info(
                "Password reset requested for unregistered account=%s (no email sent)",
                _redact_email(clean_email),
            )
            return {"message": message, "cooldown_seconds": RESET_RESEND_COOLDOWN_SECONDS}

        now = _now()
        latest = self._latest_reset(clean_email)
        if latest is not None and not latest["consumed"]:
            elapsed = (now - _parse_dt(latest["created_at"])).total_seconds()
            if elapsed < RESET_RESEND_COOLDOWN_SECONDS:
                wait_seconds = max(1, int(RESET_RESEND_COOLDOWN_SECONDS - elapsed + 0.999))
                raise AuthError(
                    f"Please wait {wait_seconds} seconds before requesting another reset code.",
                    429,
                )

        code = f"{secrets.randbelow(1_000_000):06d}"
        expires = (now + timedelta(minutes=RESET_CODE_TTL_MINUTES)).isoformat(timespec="seconds")
        reset_id = new_id("rst")
        self.connection.execute(
            "UPDATE password_resets SET consumed = 1 WHERE user_id = ? AND consumed = 0",
            (row["user_id"],),
        )
        self.connection.execute(
            """INSERT INTO password_resets
               (reset_id, user_id, code_hash, expires_at, attempts, consumed, created_at)
               VALUES (?, ?, ?, ?, 0, 0, ?)""",
            (
                reset_id,
                row["user_id"],
                _code_digest(clean_email, code),
                expires,
                now.isoformat(timespec="seconds"),
            ),
        )
        self._log_event(
            "auth.password_reset_requested",
            "success",
            tenant_id=row["tenant_id"],
            user_id=row["user_id"],
        )
        self.connection.commit()

        if self.code_sender is not None:
            try:
                self.code_sender(clean_email, code)
            except Exception:
                self._consume_reset(reset_id)
                raise

        payload: dict = {
            "message": message,
            "cooldown_seconds": RESET_RESEND_COOLDOWN_SECONDS,
        }
        if self.expose_reset_code and self.code_sender is None:
            payload["dev_code"] = code
            payload["expires_in_minutes"] = RESET_CODE_TTL_MINUTES
        return payload

    def verify_reset_code(self, email: str, code: str) -> dict:
        """Exchange a valid reset code for a single-use reset token."""
        clean_email = email.strip().lower()
        clean_code = code.strip()
        row = self._latest_reset(clean_email)
        if row is None or row["consumed"] or row["reset_token_hash"]:
            raise AuthError("Invalid or expired reset code. Request a new one.", 400)
        if _parse_dt(row["expires_at"]) <= _now():
            self._consume_reset(row["reset_id"])
            raise AuthError("This code has expired. Request a new one.", 400)
        if row["attempts"] >= MAX_RESET_ATTEMPTS:
            self._consume_reset(row["reset_id"])
            raise AuthError("Too many incorrect attempts. Request a new code.", 429)

        expected = row["code_hash"]
        if not hmac.compare_digest(expected, _code_digest(clean_email, clean_code)):
            self.connection.execute(
                "UPDATE password_resets SET attempts = attempts + 1 WHERE reset_id = ?",
                (row["reset_id"],),
            )
            self.connection.commit()
            remaining = MAX_RESET_ATTEMPTS - (row["attempts"] + 1)
            raise AuthError(f"Incorrect code. {max(0, remaining)} attempt(s) remaining.", 400)

        reset_token = secrets.token_urlsafe(32)
        token_expires = (_now() + timedelta(minutes=RESET_TOKEN_TTL_MINUTES)).isoformat(
            timespec="seconds"
        )
        self.connection.execute(
            """UPDATE password_resets
               SET reset_token_hash = ?, token_expires_at = ?
               WHERE reset_id = ?""",
            (_token_digest(reset_token), token_expires, row["reset_id"]),
        )
        self.connection.commit()
        return {
            "reset_token": reset_token,
            "expires_in_minutes": RESET_TOKEN_TTL_MINUTES,
        }

    def reset_password(self, email: str, reset_token: str, new_password: str) -> dict:
        """Set a new password using a verified reset token and revoke sessions."""
        clean_email = email.strip().lower()
        problems = password_problems(new_password)
        if problems:
            raise AuthError("Password must meet every rule: " + "; ".join(problems), 422)

        row = self._latest_reset(clean_email)
        if (
            row is None
            or not row["reset_token_hash"]
            or not hmac.compare_digest(row["reset_token_hash"], _token_digest(reset_token))
        ):
            raise AuthError("Invalid or expired reset token. Restart the reset flow.", 400)
        if row["token_expires_at"] and _parse_dt(row["token_expires_at"]) <= _now():
            self._consume_reset(row["reset_id"])
            raise AuthError("Reset token expired. Restart the reset flow.", 400)

        password_hash, salt_tag = _hash_password_modern(new_password)
        self.connection.execute(
            """UPDATE users
               SET password_hash = ?, password_salt = ?,
                   failed_login_attempts = 0, locked_until = NULL
               WHERE user_id = ?""",
            (password_hash, salt_tag, row["user_id"]),
        )
        self._consume_reset(row["reset_id"])
        self.connection.execute("DELETE FROM auth_sessions WHERE user_id = ?", (row["user_id"],))
        self._log_event("auth.password_reset", "success", user_id=row["user_id"])
        self.connection.commit()
        return {"message": "Password updated. Sign in with your new password."}

    # ------------------------------------------------------------------
    # Email OTP verification
    # ------------------------------------------------------------------

    def send_email_otp(self, email: str) -> dict:
        """Generate a 6-digit OTP for a registered user, store its hash, and email it."""
        clean_email = email.strip().lower()
        if not clean_email or not EMAIL_RE.match(clean_email):
            raise AuthError("Enter a valid email address.", 422)

        if self.code_sender is None:
            raise AuthError(
                "Email delivery is not configured. Set SMTP_* or RESEND_API_KEY in .env.",
                503,
            )

        generic_response = {
            "message": (
                f"If an account exists for {clean_email}, "
                "a 6-digit verification code has been sent."
            ),
            "email": clean_email,
            "expires_in_seconds": OTP_TTL_MINUTES * 60,
            "cooldown_seconds": OTP_RESEND_COOLDOWN_SECONDS,
        }

        user_row = self.connection.execute(
            "SELECT user_id, tenant_id FROM users WHERE email = ?", (clean_email,)
        ).fetchone()
        if user_row is None:
            logger.info(
                "Login OTP requested for unregistered account=%s (no email sent)",
                _redact_email(clean_email),
            )
            return generic_response

        now = _now()
        latest = self._latest_email_otp(clean_email)
        if latest is not None:
            elapsed = (now - _parse_dt(latest["last_sent_at"])).total_seconds()
            if elapsed < OTP_RESEND_COOLDOWN_SECONDS:
                wait_seconds = max(1, int(OTP_RESEND_COOLDOWN_SECONDS - elapsed + 0.999))
                raise AuthError(
                    f"Please wait {wait_seconds} seconds before requesting another OTP.",
                    429,
                )

        code = f"{secrets.randbelow(1_000_000):06d}"
        expires = (now + timedelta(minutes=OTP_TTL_MINUTES)).isoformat(timespec="seconds")
        sent_at = now.isoformat(timespec="seconds")
        otp_id = new_id("otp")

        self.connection.execute(
            "UPDATE email_otps SET consumed = 1, code_hash = '' WHERE email = ? AND consumed = 0",
            (clean_email,),
        )
        self.connection.execute(
            """INSERT INTO email_otps
               (otp_id, email, code_hash, expires_at, attempts, consumed, last_sent_at, created_at)
               VALUES (?, ?, ?, ?, 0, 0, ?, ?)""",
            (
                otp_id,
                clean_email,
                _code_digest(clean_email, code),
                expires,
                sent_at,
                sent_at,
            ),
        )
        self._log_event(
            "auth.otp_sent",
            "success",
            tenant_id=user_row["tenant_id"],
            user_id=user_row["user_id"],
        )
        self.connection.commit()

        try:
            self.code_sender(clean_email, code)
        except Exception:
            self._consume_email_otp(otp_id)
            raise

        return generic_response

    def verify_email_otp(
        self,
        email: str,
        code: str,
        *,
        user_agent: str | None = None,
    ) -> dict:
        """Validate a 6-digit email OTP for a registered user and start a session."""
        clean_email = email.strip().lower()
        clean_code = code.strip()
        if not clean_email or not EMAIL_RE.match(clean_email):
            raise AuthError("Enter a valid email address.", 422)
        if not clean_code.isdigit() or len(clean_code) != 6:
            raise AuthError("Enter the 6-digit verification code.", 422)

        user_row = self.connection.execute(
            "SELECT user_id, tenant_id FROM users WHERE email = ?", (clean_email,)
        ).fetchone()
        if user_row is None:
            raise AuthError("Invalid or expired verification code. Request a new one.", 400)

        row = self._latest_email_otp(clean_email)
        if row is None or row["consumed"] or not row["code_hash"]:
            raise AuthError("Invalid or expired verification code. Request a new one.", 400)

        if _parse_dt(row["expires_at"]) <= _now():
            self._consume_email_otp(row["otp_id"])
            raise AuthError("This verification code has expired. Request a new one.", 400)

        if row["attempts"] >= MAX_OTP_ATTEMPTS:
            self._consume_email_otp(row["otp_id"])
            raise AuthError("Too many incorrect attempts. Request a new verification code.", 429)

        if not hmac.compare_digest(row["code_hash"], _code_digest(clean_email, clean_code)):
            next_attempts = int(row["attempts"]) + 1
            self.connection.execute(
                "UPDATE email_otps SET attempts = ? WHERE otp_id = ?",
                (next_attempts, row["otp_id"]),
            )
            if next_attempts >= MAX_OTP_ATTEMPTS:
                self.connection.execute(
                    "UPDATE email_otps SET consumed = 1, code_hash = '' WHERE otp_id = ?",
                    (row["otp_id"],),
                )
                self.connection.commit()
                raise AuthError(
                    "Too many incorrect attempts. Request a new verification code.",
                    429,
                )
            self.connection.commit()
            remaining = MAX_OTP_ATTEMPTS - next_attempts
            raise AuthError(
                f"Incorrect verification code. {remaining} attempt(s) remaining.",
                400,
            )

        self._consume_email_otp(row["otp_id"])
        self._log_event(
            "auth.otp_verified",
            "success",
            tenant_id=user_row["tenant_id"],
            user_id=user_row["user_id"],
        )
        self.connection.commit()

        token = self._create_session(
            user_row["user_id"], user_row["tenant_id"], user_agent=user_agent
        )
        return {
            "message": "Email verified successfully.",
            "token": token,
            "user": self._public_user(user_row["user_id"]),
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _create_session(
        self,
        user_id: str,
        tenant_id: str,
        ttl_days: int = SESSION_TTL_DAYS,
        user_agent: str | None = None,
    ) -> str:
        token = secrets.token_urlsafe(32)
        session_id = new_id("sesa")
        now = utcnow()
        expires = (_now() + timedelta(days=ttl_days)).isoformat(timespec="seconds")
        self.connection.execute(
            """INSERT INTO auth_sessions
               (token_hash, session_id, user_id, tenant_id, user_agent,
                created_at, last_seen_at, expires_at, revoked_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)""",
            (
                _token_digest(token),
                session_id,
                user_id,
                tenant_id,
                (user_agent or "")[:200] or None,
                now,
                now,
                expires,
            ),
        )
        self.connection.commit()
        return token

    def _public_user(self, user_id: str) -> dict:
        row = self.connection.execute(
            "SELECT user_id, tenant_id, role, name, email, created_at FROM users WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        if row is None:
            raise AuthError("Account not found.", 404)
        return {
            "user_id": row["user_id"],
            "tenant_id": row["tenant_id"] or DEFAULT_TENANT_ID,
            "role": row["role"] or Role.OPERATOR.value,
            "name": row["name"],
            "email": row["email"],
            "created_at": row["created_at"],
        }

    def _latest_reset(self, email: str) -> sqlite3.Row | None:
        return self.connection.execute(
            """SELECT r.* FROM password_resets r
               JOIN users u ON u.user_id = r.user_id
               WHERE u.email = ?
               ORDER BY r.created_at DESC, r.rowid DESC
               LIMIT 1""",
            (email,),
        ).fetchone()

    def _consume_reset(self, reset_id: str) -> None:
        self.connection.execute(
            "UPDATE password_resets SET consumed = 1, code_hash = '', reset_token_hash = NULL "
            "WHERE reset_id = ?",
            (reset_id,),
        )
        self.connection.commit()

    def _latest_email_otp(self, email: str) -> sqlite3.Row | None:
        return self.connection.execute(
            """SELECT * FROM email_otps
               WHERE email = ?
               ORDER BY created_at DESC, rowid DESC
               LIMIT 1""",
            (email,),
        ).fetchone()

    def _consume_email_otp(self, otp_id: str) -> None:
        self.connection.execute(
            "UPDATE email_otps SET consumed = 1, code_hash = '' WHERE otp_id = ?",
            (otp_id,),
        )
        self.connection.commit()


def ensure_demo_user(connection: sqlite3.Connection) -> None:
    """Create the local demo operator account when it does not exist yet.

    Disabled automatically when ``LEASHGUARD_ENV=production`` or
    ``LEASHGUARD_DEMO_USER=0``.
    """
    if os.getenv("LEASHGUARD_ENV", "development").lower() == "production":
        return
    if os.getenv("LEASHGUARD_DEMO_USER", "1") == "0":
        return
    service = AuthService(connection, expose_reset_code=False)
    exists = connection.execute("SELECT 1 FROM users WHERE email = ?", (DEMO_EMAIL,)).fetchone()
    if exists is None:
        service.signup(
            DEMO_NAME,
            DEMO_EMAIL,
            DEMO_PASSWORD,
            tenant_id=DEFAULT_TENANT_ID,
            role=Role.ADMIN,
        )


DEMO_NAME = "Demo Operator"
DEMO_EMAIL = "operator@leashguard.dev"
DEMO_PASSWORD = "LeashGuard#2026"

__all__ = [
    "AUTH_DDL",
    "AuthError",
    "AuthService",
    "DEFAULT_TENANT_ID",
    "DEMO_EMAIL",
    "DEMO_NAME",
    "DEMO_PASSWORD",
    "LOCKOUT_MINUTES",
    "MAX_FAILED_LOGINS",
    "MAX_OTP_ATTEMPTS",
    "OTP_RESEND_COOLDOWN_SECONDS",
    "OTP_TTL_MINUTES",
    "PASSWORD_RULES",
    "Principal",
    "Role",
    "SHARED_TENANT_ID",
    "VALID_ROLES",
    "ensure_demo_user",
    "password_problems",
]
