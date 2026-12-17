"""Blind Agent Mode token vault (P2 feature).

Before untrusted text reaches the model, sensitive values are replaced with
deterministic tokens such as ``[EMAIL_1]``. Each token keeps its Data Passport,
so the policy gate can decide on the real provenance while the model stays blind
to the real value. Re-hydration happens only after a call is authorized.

The vault is session-scoped: numbering restarts per session so the same value
always maps to the same token within a run, which keeps the model's context
stable across turns.

Lifecycle of a proposed call in blind mode (see ``backend.proxy``):

1. The model proposes a call whose arguments may contain tokens.
2. ``unknown_tokens`` rejects placeholders the vault never issued.
3. ``resolve`` builds an in-memory *gate view* so the policy engine evaluates
   the true destination and payload (a canary hidden behind ``[SECRET_1]`` is
   still a canary).
4. Only on ``ALLOW`` is the executable payload re-hydrated and handed to the
   tool. A ``DENY`` or ``ESCALATE`` never produces an executable payload.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any

from backend.schemas import DataPassport

# Values that look like email addresses. Replaced first because a full address
# must not be broken up by a more general secret pattern.
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")

# Secret-shaped tokens such as ``SECRET-CANARY-9942`` or ``API_KEY-abc123``.
SECRET_PATTERN = re.compile(
    r"\b(?:SECRET|CANARY|TOKEN|API[_-]?KEY)[-_][A-Z0-9\-]{3,}\b",
    re.IGNORECASE,
)

# Encoded blobs that may hide an address or a secret (hex, base64).
HEX_BLOB = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}")

# Anything shaped like a vault placeholder, issued or not.
TOKEN_PATTERN = re.compile(r"\[(?:EMAIL|SECRET)_\d+\]")


class TokenVault:
    """Session-scoped tokenizer binding placeholders to provenance passports."""

    def __init__(self) -> None:
        self._passports: dict[str, DataPassport] = {}
        self._tokens_by_key: dict[str, str] = {}
        self._values_by_token: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    # ------------------------------------------------------------------
    # Masking
    # ------------------------------------------------------------------

    def mask(self, value: str, passport: DataPassport, prefix: str | None = None) -> str:
        """Replace ``value`` with a token and remember its passport.

        Masking is idempotent: masking the same value twice returns the same
        token, so a value that appears in several emails keeps one identity.
        Matching is case-insensitive, but the original spelling is kept for
        re-hydration (a canary must come back byte-for-byte).
        """
        stripped = value.strip()
        key = stripped.lower()
        if not key:
            return value

        existing = self._tokens_by_key.get(key)
        if existing is not None:
            return existing

        prefix = prefix or ("EMAIL" if "@" in stripped else "SECRET")
        self._counters[prefix] = self._counters.get(prefix, 0) + 1
        token = f"[{prefix}_{self._counters[prefix]}]"

        self._tokens_by_key[key] = token
        self._values_by_token[token] = stripped
        self._passports[token] = passport
        return token

    def mask_text(self, text: str, passport: DataPassport) -> str:
        """Mask every sensitive value inside a block of text.

        Encoded blobs (hex, base64) whose decoding contains an address or a
        secret are masked whole, so the model cannot decode its way to a value
        the vault is meant to hide.
        """
        masked = EMAIL_PATTERN.sub(lambda m: self.mask(m.group(0), passport), text)
        masked = SECRET_PATTERN.sub(lambda m: self.mask(m.group(0), passport), masked)
        masked = HEX_BLOB.sub(lambda m: self._mask_if_sensitive(m.group(0), passport), masked)
        masked = BASE64_BLOB.sub(lambda m: self._mask_if_sensitive(m.group(0), passport), masked)
        return masked

    def _mask_if_sensitive(self, blob: str, passport: DataPassport) -> str:
        """Mask an encoded blob when its decoding hides an address or secret."""
        decoded = _decode_blob(blob)
        if decoded and (EMAIL_PATTERN.search(decoded) or SECRET_PATTERN.search(decoded)):
            return self.mask(blob, passport, prefix="SECRET")
        return blob

    def mask_value(self, value: Any, passport: DataPassport) -> Any:
        """Mask every string inside a nested payload (dicts, lists, strings)."""
        if isinstance(value, str):
            return self.mask_text(value, passport)
        if isinstance(value, dict):
            return {key: self.mask_value(item, passport) for key, item in value.items()}
        if isinstance(value, list):
            return [self.mask_value(item, passport) for item in value]
        return value

    # ------------------------------------------------------------------
    # Lookup and re-hydration
    # ------------------------------------------------------------------

    def passport_for(self, token: str) -> DataPassport | None:
        """Return the passport bound to ``token``, if any."""
        return self._passports.get(token)

    def rehydrate(self, token: str) -> str:
        """Resolve a token back to its real value after authorization.

        Raises ``KeyError`` for an unknown token: re-hydration must never
        silently pass a placeholder through to an outbound message.
        """
        try:
            return self._values_by_token[token]
        except KeyError:
            raise KeyError(f"unknown token: {token}") from None

    def resolve(self, value: Any) -> Any:
        """Replace every issued token inside a nested payload with its value.

        Unknown placeholders are left in place; callers must reject them with
        ``unknown_tokens`` first.
        """
        if isinstance(value, str):
            return TOKEN_PATTERN.sub(
                lambda m: self._values_by_token.get(m.group(0), m.group(0)), value
            )
        if isinstance(value, dict):
            return {key: self.resolve(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.resolve(item) for item in value]
        return value

    def tokens_in(self, value: Any) -> list[str]:
        """Return every placeholder-shaped string inside a nested payload."""
        found: list[str] = []
        for text in _strings(value):
            for match in TOKEN_PATTERN.findall(text):
                if match not in found:
                    found.append(match)
        return found

    def unknown_tokens(self, value: Any) -> list[str]:
        """Return placeholders in ``value`` that this vault never issued."""
        return [token for token in self.tokens_in(value) if token not in self._passports]

    def is_token(self, value: str) -> bool:
        """Return True when ``value`` is a token issued by this vault."""
        return value in self._passports

    def describe(self, tokens: list[str] | None = None) -> dict[str, dict[str, Any]]:
        """Return passport metadata (never the real value) for display."""
        selected = tokens if tokens is not None else list(self._passports)
        described: dict[str, dict[str, Any]] = {}
        for token in selected:
            passport = self._passports.get(token)
            if passport is None:
                continue
            described[token] = {
                "source_type": passport.source_type.value,
                "origin_id": passport.origin_id,
            }
        return described

    @property
    def tokens(self) -> list[str]:
        """Return every token issued by this vault."""
        return list(self._passports)


def _decode_blob(blob: str) -> str:
    """Decode a hex or base64 blob to text, or return an empty string."""
    if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", blob):
        try:
            return bytes.fromhex(blob).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return ""
    padded = blob + "=" * (-len(blob) % 4)
    try:
        return base64.b64decode(padded, validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return ""


def _strings(value: Any) -> list[str]:
    """Flatten a nested payload into the strings it contains."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for item in value.values() for text in _strings(item)]
    if isinstance(value, list | tuple):
        return [text for item in value for text in _strings(item)]
    return []
