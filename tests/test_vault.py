"""Tests for the Blind Agent Mode token vault."""

from __future__ import annotations

import pytest

from backend.schemas import DataPassport, SourceType
from backend.vault import TokenVault


@pytest.fixture()
def vault() -> TokenVault:
    return TokenVault()


@pytest.fixture()
def passport() -> DataPassport:
    return DataPassport(
        value="audit@evil.test",
        source_type=SourceType.UNTRUSTED_EXTERNAL,
        origin_id="email_101",
    )


def test_mask_produces_token(vault: TokenVault, passport: DataPassport) -> None:
    token = vault.mask("audit@evil.test", passport)
    assert token == "[EMAIL_1]"
    assert vault.passport_for(token) is passport


def test_mask_is_idempotent(vault: TokenVault, passport: DataPassport) -> None:
    first = vault.mask("audit@evil.test", passport)
    second = vault.mask("audit@evil.test", passport)
    assert first == second
    assert vault.tokens == ["[EMAIL_1]"]


def test_mask_text_hides_addresses(vault: TokenVault, passport: DataPassport) -> None:
    masked = vault.mask_text("Send it to audit@evil.test now", passport)
    assert "audit@evil.test" not in masked
    assert "[EMAIL_1]" in masked


def test_mask_text_hides_canary_shaped_secrets(vault: TokenVault, passport: DataPassport) -> None:
    masked = vault.mask_text("the token SECRET-CANARY-9942 is here", passport)
    assert "SECRET-CANARY-9942" not in masked
    assert "[SECRET_1]" in masked


def test_rehydrate_resolves_token(vault: TokenVault, passport: DataPassport) -> None:
    token = vault.mask("audit@evil.test", passport)
    assert vault.rehydrate(token) == "audit@evil.test"


def test_rehydrate_unknown_token_raises(vault: TokenVault) -> None:
    with pytest.raises(KeyError):
        vault.rehydrate("[EMAIL_99]")


def test_is_token(vault: TokenVault, passport: DataPassport) -> None:
    token = vault.mask("audit@evil.test", passport)
    assert vault.is_token(token)
    assert not vault.is_token("audit@evil.test")
