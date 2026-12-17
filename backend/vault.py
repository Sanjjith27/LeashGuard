"""Blind Agent Mode token vault (optional P2 feature).

Before untrusted text reaches the model, sensitive values are replaced with
deterministic tokens such as ``[EMAIL_1]``. Each token keeps its Data Passport,
so the policy gate can decide on the real provenance while the model stays blind
to the real value. Re-hydration happens only after a call is authorized.
"""

from __future__ import annotations

from backend.schemas import DataPassport


class TokenVault:
    """Session-scoped tokenizer binding placeholders to provenance passports."""

    def __init__(self) -> None:
        self._passports: dict[str, DataPassport] = {}

    def mask(self, value: str, passport: DataPassport) -> str:
        """Replace ``value`` with a token and remember its passport.

        TODO(Member 1): deterministic per-session numbering, idempotent for
        repeated values, e.g. ``[EMAIL_1]``.
        """
        raise NotImplementedError("token masking is implemented by Member 1")

    def passport_for(self, token: str) -> DataPassport | None:
        """Return the passport bound to ``token``, if any."""
        return self._passports.get(token)

    def rehydrate(self, token: str) -> str:
        """Resolve a token back to its real value after authorization."""
        raise NotImplementedError("re-hydration is implemented by Member 1")
