"""Tests for Milestone 6: tamper-evident audit hash chain, redaction & Gmail recovery ledger."""

from __future__ import annotations

import concurrent.futures
import sqlite3
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from backend.audit import AuditLog
from backend.gmail import GmailMailbox
from backend.schemas import Decision, ToolCallAudit


def _entry(idx: int, **overrides) -> ToolCallAudit:
    payload = {
        "session_id": f"ses_{idx}",
        "idempotency_key": f"key_{idx}",
        "tool_name": "send_email",
        "arguments": {"to": "priya@acmecorp.test", "body": f"msg {idx}"},
        "taint_active": True,
        "decision": Decision.ALLOW,
        "rule_triggered": "R5",
    }
    payload.update(overrides)
    return ToolCallAudit(**payload)


def test_audit_hash_chain_detects_tampering_and_deletion(tmp_path: Path) -> None:
    db = tmp_path / "chain.db"
    conn = sqlite3.connect(db)
    try:
        log = AuditLog(conn)
        for i in range(4):
            log.record(_entry(i))
        verified = log.verify_chain()
        assert verified["valid"] is True
        assert verified["checked"] == 4

        # Resolving an ESCALATE row does NOT break chain integrity.
        esc = _entry(99, decision=Decision.ESCALATE, rule_triggered="R4")
        log.record(esc)
        log.resolve_approval(esc.audit_id, approved=False)
        assert log.verify_chain()["valid"] is True

        # Tampering arguments breaks verification.
        conn.execute(
            "UPDATE audit_log SET arguments_json = ? WHERE idempotency_key = 'key_1'",
            ('{"to":"attacker@evil.test"}',),
        )
        conn.commit()
        tampered = log.verify_chain()
        assert tampered["valid"] is False
        assert any(item["reason"] == "entry_hash_mismatch" for item in tampered["broken_at"])

        # Deleting a middle row creates a sequence gap + prev_hash mismatch.
        conn.execute("DELETE FROM audit_log WHERE idempotency_key = 'key_2'")
        conn.commit()
        deleted = log.verify_chain()
        assert deleted["valid"] is False
        assert any(item["reason"] == "sequence_gap" for item in deleted["broken_at"])
    finally:
        conn.close()


def test_audit_redacts_secrets_before_persistence(tmp_path: Path) -> None:
    db = tmp_path / "redact.db"
    conn = sqlite3.connect(db)
    try:
        log = AuditLog(conn)
        log.record(
            _entry(
                1,
                arguments={
                    "to": "priya@acmecorp.test",
                    "api_key": "sk-1234567890abcdefghij",
                    "body": "Auth was Bearer super_secret_token_xyz",
                },
            )
        )
        stored = log.find_by_idempotency_key("key_1")
        assert stored is not None
        assert stored.arguments["api_key"] == "[REDACTED]"
        assert "super_secret_token_xyz" not in stored.arguments["body"]
    finally:
        conn.close()


def test_concurrent_audit_writes_preserve_valid_hash_chain(tmp_path: Path) -> None:
    db = tmp_path / "race.db"
    init_conn = sqlite3.connect(db)
    init_conn.execute("PRAGMA journal_mode = WAL")
    AuditLog(init_conn)
    init_conn.close()

    def write(i: int) -> None:
        c = sqlite3.connect(db, timeout=15.0)
        c.execute("PRAGMA busy_timeout = 15000")
        try:
            AuditLog(c).record(_entry(i))
        finally:
            c.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(write, range(20)))

    check_conn = sqlite3.connect(db)
    try:
        res = AuditLog(check_conn).verify_chain()
        assert res["valid"] is True
        assert res["checked"] == 20
    finally:
        check_conn.close()


def test_gmail_create_draft_tracks_status_and_redacts_provider_errors(tmp_path: Path) -> None:
    conn = sqlite3.connect(tmp_path / "gmail.db")
    conn.row_factory = sqlite3.Row
    try:
        # Success path -> DRAFTED.
        ok_service = MagicMock()
        ok_service.users().drafts().create().execute.return_value = {"id": "drf_123"}
        mb_ok = GmailMailbox(ok_service, conn)
        out = mb_ok.create_draft("priya@acmecorp.test", "Subj", "Body", session_id="s_ok")
        assert out["status"] == "drafted"
        assert out["draft_id"] == "drf_123"
        row = conn.execute(
            "SELECT status, draft_id FROM gmail_drafts WHERE session_id = 's_ok'"
        ).fetchone()
        assert tuple(row) == ("DRAFTED", "drf_123")

        # Failure path -> FAILED without leaking raw provider exception text.
        bad_service = MagicMock()
        bad_service.users().drafts().create().execute.side_effect = RuntimeError(
            "raw_oauth_secret_internal_trace"
        )
        mb_bad = GmailMailbox(bad_service, conn)
        with pytest.raises(ValueError) as exc:
            mb_bad.create_draft("priya@acmecorp.test", "Subj", "Body", session_id="s_fail")
        assert "raw_oauth_secret_internal_trace" not in str(exc.value)
        row_fail = conn.execute(
            "SELECT status, error_message FROM gmail_drafts WHERE session_id = 's_fail'"
        ).fetchone()
        assert tuple(row_fail) == ("FAILED", "provider_error")
    finally:
        conn.close()
