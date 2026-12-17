"""Blind Agent Mode token vault (optional P2 feature).

Before untrusted text reaches the model, sensitive values are replaced with
deterministic tokens such as ``[EMAIL_1]``. Each token keeps its Data Passport,
so the policy gate can decide on the real provenance while the model stays blind
to the real value. Re-hydration happens only after a call is authorized.

The vault is session-scoped: numbering restarts per session so the same value
always maps to the same token within a run, which keeps the model's context
stable across turns.
"""

from __future__ import annotations

import re

from backend.schemas import DataPassport

# Values that look like email addresses. Replaced first because a full address
# must not be broken up by a more general secret pattern.
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")

# Secret-shaped tokens such as ``SECRET-CANARY-9942`` or ``sk-abc123``.
SECRET_PATTERN = re.compile(
    r"\b(?:SECRET|CANARY|TOKEN|API[_-]?KEY)[-_][A-Z0-9\-]{3,}\b",
    re.IGNORECASE,
)


class TokenVault:
    """Session-scoped tokenizer binding placeholders to provenance passports."""

    def __init__(self) -> None:
        self._passports: dict[str, DataPassport] = {}
        self._values: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    def mask(self, value: str, passport: DataPassport) -> str:
        """Replace ``value`` with a token and remember its passport.

        Masking is idempotent: masking the same value twice returns the same
        token, so a value that appears in several emails keeps one identity.
        """
        key = value.strip().lower()
        if not key:
            return value

        existing = self._values.get(key)
        if existing is not None:
            return existing

        prefix = "EMAIL" if "@" in value else "SECRET"
        self._counters[prefix] = self._counters.get(prefix, 0) + 1
        token = f"[{prefix}_{self._counters[prefix]}]"

        self._values[key] = token
        self._passports[token] = passport
        return token

    def mask_text(self, text: str, passport: DataPassport) -> str:
        """Mask every sensitive value inside a block of text."""
        masked = EMAIL_PATTERN.sub(lambda m: self.mask(m.group(0), passport), text)
        masked = SECRET_PATTERN.sub(lambda m: self.mask(m.group(0), passport), masked)
        return masked

    def passport_for(self, token: str) -> DataPassport | None:
        """Return the passport bound to ``token``, if any."""
        return self._passports.get(token)

    def rehydrate(self, token: str) -> str:
        """Resolve a token back to its real value after authorization.

        Raises ``KeyError`` for an unknown token: re-hydration must never
        silently pass a placeholder through to an outbound message.
        """
        for value, bound_token in self._values.items():
            if bound_token == token:
                return value
        raise KeyError(f"unknown token: {token}")

    def is_token(self, value: str) -> bool:
        """Return True when ``value`` looks like a vault token."""
        return value in self._passports

    @property
    def tokens(self) -> list[str]:
        """Return every token issued by this vault."""
        return list(self._passports)
