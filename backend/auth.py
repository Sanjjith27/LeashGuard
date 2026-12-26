"""Operator authentication for LeashGuard.

Provides account creation, password sign-in with hashed credentials, revocable
bearer sessions and a three-step password reset flow (request code -> verify
code -> set new password). Everything is stored in the same SQLite database as
the audit trail so the local demo needs no extra services.

Security notes
--------------
* Passwords are hashed with PBKDF2-HMAC-SHA256 (210k iterations, per-user salt)
  and compared in constant time.
* Session tokens and reset tokens are random 256-bit values; only their SHA-256
  digest is stored so a database read cannot replay them.
* Forgot-password responses are identical for known and unknown emails to avoid
  account enumeration. In local development the generated 6-digit code is
  returned as ``dev_code`` only when no transactional email sender is configured.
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
from datetime import datetime, timedelta, timezone

from backend.schemas import new_id, utcnow

logger = logging.getLogger("leashguard.auth")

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

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")

PASSWORD_RULES: list[tuple[str, str]] = [
    ("len", "At least 8 characters"),
    ("upper", "One uppercase letter"),
    ("lower", "One lowercase letter"),
    ("digit", "One number"),
    ("symbol", "One special character (like @ # $ !)"),
    ("nospace", "No spaces"),
]


AUTH_DDL = """
CREATE TABLE IF NOT EXISTS users (
    user_id        TEXT PRIMARY KEY,
    name           TEXT NOT NULL,
    email          TEXT UNIQUE NOT NULL,
    password_hash  TEXT NOT NULL,
    password_salt  TEXT NOT NULL,
    created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash  TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL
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

CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_password_resets_user ON password_resets (user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_email_otps_email ON email_otps (email, created_at);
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


def _hash_password(password: str, salt_hex: str) -> str:
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        PBKDF2_ITERATIONS,
    )
    return digest.hex()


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


class AuthService:
    """SQLite-backed operator account store."""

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
        self.connection.commit()

    # ------------------------------------------------------------------
    # Accounts
    # ------------------------------------------------------------------

    def signup(self, name: str, email: str, password: str) -> dict:
        """Create an account and return ``{token, user}``."""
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
        salt = secrets.token_hex(16)
        password_hash = _hash_password(password, salt)
        self.connection.execute(
            """INSERT INTO users (user_id, name, email, password_hash, password_salt, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (user_id, clean_name, clean_email, password_hash, salt, utcnow()),
        )
        self.connection.commit()
        token = self._create_session(user_id)
        return {"token": token, "user": self._public_user(user_id)}

    def login(self, email: str, password: str, remember_me: bool = True) -> dict:
        """Verify credentials and return ``{token, user}``."""
        clean_email = email.strip().lower()
        row = self.connection.execute(
            "SELECT * FROM users WHERE email = ?", (clean_email,)
        ).fetchone()
        # Always run a hash comparison so unknown emails take similar time.
        if row is None:
            _hash_password(password, "00" * 16)
            raise AuthError("Invalid email or password.", 401)
        candidate = _hash_password(password, row["password_salt"])
        if not hmac.compare_digest(candidate, row["password_hash"]):
            raise AuthError("Invalid email or password.", 401)
        ttl_days = SESSION_TTL_DAYS if remember_me else SESSION_SHORT_TTL_DAYS
        token = self._create_session(row["user_id"], ttl_days=ttl_days)
        return {"token": token, "user": self._public_user(row["user_id"])}

    def user_for_token(self, token: str | None) -> dict | None:
        """Return the public user for a live bearer token, if any."""
        if not token:
            return None
        digest = _token_digest(token)
        row = self.connection.execute(
            "SELECT user_id, expires_at FROM auth_sessions WHERE token_hash = ?", (digest,)
        ).fetchone()
        if row is None:
            return None
        if _parse_dt(row["expires_at"]) <= _now():
            self.connection.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (digest,))
            self.connection.commit()
            return None
        return self._public_user(row["user_id"])

    def logout(self, token: str | None) -> bool:
        """Revoke a session token. Returns True when a session was removed."""
        if not token:
            return False
        cursor = self.connection.execute(
            "DELETE FROM auth_sessions WHERE token_hash = ?", (_token_digest(token),)
        )
        self.connection.commit()
        return cursor.rowcount > 0

    # ------------------------------------------------------------------
    # Password reset
    # ------------------------------------------------------------------

    def request_password_reset(self, email: str) -> dict:
        """Generate a 6-digit reset code for the account, if it exists.

        The response is intentionally generic so an attacker cannot probe which
        emails have accounts. The code is only included as ``dev_code`` when
        ``expose_reset_code`` is enabled for local development.
        """
        clean_email = email.strip().lower()
        if not clean_email or not EMAIL_RE.match(clean_email):
            raise AuthError("Enter a valid email address.", 422)
        message = (
            "If an account exists for that email, a 6-digit reset code has been issued "
            f"and is valid for {RESET_CODE_TTL_MINUTES} minutes."
        )
        row = self.connection.execute(
            "SELECT user_id FROM users WHERE email = ?", (clean_email,)
        ).fetchone()
        if row is None:
            logger.warning(
                "[AUTH] Password-reset OTP requested for unregistered email=%s (no email sent)",
                clean_email,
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
        token_expires = (
            _now() + timedelta(minutes=RESET_TOKEN_TTL_MINUTES)
        ).isoformat(timespec="seconds")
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

        salt = secrets.token_hex(16)
        password_hash = _hash_password(new_password, salt)
        self.connection.execute(
            "UPDATE users SET password_hash = ?, password_salt = ? WHERE user_id = ?",
            (password_hash, salt, row["user_id"]),
        )
        self._consume_reset(row["reset_id"])
        self.connection.execute("DELETE FROM auth_sessions WHERE user_id = ?", (row["user_id"],))
        self.connection.commit()
        return {"message": "Password updated. Sign in with your new password."}

    # ------------------------------------------------------------------
    # Email OTP verification
    # ------------------------------------------------------------------

    def send_email_otp(self, email: str) -> dict:
        """Generate a 6-digit OTP for a registered user, store its hash, and email it.

        Returns a generic response for unregistered emails to prevent account
        enumeration, and never creates a new account.
        """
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
            "SELECT user_id FROM users WHERE email = ?", (clean_email,)
        ).fetchone()
        if user_row is None:
            logger.warning(
                "[AUTH] Login OTP requested for unregistered email=%s (no email sent)",
                clean_email,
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

        # Invalidate any prior unconsumed OTPs for this email so only the newest works.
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
        self.connection.commit()

        try:
            self.code_sender(clean_email, code)
        except Exception:
            self._consume_email_otp(otp_id)
            raise

        return generic_response

    def verify_email_otp(self, email: str, code: str) -> dict:
        """Validate a 6-digit email OTP for a registered user and start a session."""
        clean_email = email.strip().lower()
        clean_code = code.strip()
        if not clean_email or not EMAIL_RE.match(clean_email):
            raise AuthError("Enter a valid email address.", 422)
        if not clean_code.isdigit() or len(clean_code) != 6:
            raise AuthError("Enter the 6-digit verification code.", 422)

        user_row = self.connection.execute(
            "SELECT user_id FROM users WHERE email = ?", (clean_email,)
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

        # Invalidate immediately so the OTP can never be reused.
        self._consume_email_otp(row["otp_id"])

        token = self._create_session(user_row["user_id"])
        return {
            "message": "Email verified successfully.",
            "token": token,
            "user": self._public_user(user_row["user_id"]),
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _create_session(self, user_id: str, ttl_days: int = SESSION_TTL_DAYS) -> str:
        token = secrets.token_urlsafe(32)
        expires = (_now() + timedelta(days=ttl_days)).isoformat(timespec="seconds")
        self.connection.execute(
            """INSERT INTO auth_sessions (token_hash, user_id, created_at, expires_at)
               VALUES (?, ?, ?, ?)""",
            (_token_digest(token), user_id, utcnow(), expires),
        )
        self.connection.commit()
        return token

    def _public_user(self, user_id: str) -> dict:
        row = self.connection.execute(
            "SELECT user_id, name, email, created_at FROM users WHERE user_id = ?", (user_id,)
        ).fetchone()
        if row is None:
            raise AuthError("Account not found.", 404)
        return {
            "user_id": row["user_id"],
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
    exists = connection.execute(
        "SELECT 1 FROM users WHERE email = ?", (DEMO_EMAIL,)
    ).fetchone()
    if exists is None:
        service.signup(DEMO_NAME, DEMO_EMAIL, DEMO_PASSWORD)


DEMO_NAME = "Demo Operator"
DEMO_EMAIL = "operator@leashguard.dev"
DEMO_PASSWORD = "LeashGuard#2026"

__all__ = [
    "AUTH_DDL",
    "AuthError",
    "AuthService",
    "DEMO_EMAIL",
    "DEMO_NAME",
    "DEMO_PASSWORD",
    "MAX_OTP_ATTEMPTS",
    "OTP_RESEND_COOLDOWN_SECONDS",
    "OTP_TTL_MINUTES",
    "PASSWORD_RULES",
    "ensure_demo_user",
    "password_problems",
]
