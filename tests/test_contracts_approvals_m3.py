"""Tests for Milestone 3: server-authorized Intent Contracts & atomic HITL approvals."""

from __future__ import annotations

import concurrent.futures
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from backend.approvals import ApprovalError, ApprovalStatus, ApprovalStore, compute_argument_hash
from backend.contracts import ContractError, ContractStatus, ContractStore
from backend.db import connect
from backend.schemas import IntentContract


def _sample_contract(session_id: str = "ses_ctr_1") -> IntentContract:
    return IntentContract(
        session_id=session_id,
        user_prompt="Reply to priya@acmecorp.test",
        allowed_tools=["read_email", "search_emails", "send_email"],
        allowed_recipients=["priya@acmecorp.test"],
        allow_attachments=False,
        max_outbound_sends=1,
    )


def test_contract_issue_get_tamper_revoke_and_cross_tenant(tmp_path: Path) -> None:
    db_path = tmp_path / "m3.db"
    conn = connect(db_path)
    try:
        store = ContractStore(conn, signing_key=b"test-key-32-bytes-long-abcdefghi")
        issued = store.issue(
            tenant_id="ten_a",
            principal_id="usr_a",
            contract=_sample_contract(),
            ttl_minutes=30,
            max_executions=3,
        )
        assert issued.status is ContractStatus.ACTIVE
        assert issued.execution_count == 0

        fetched = store.get(issued.contract_id, tenant_id="ten_a")
        assert fetched.contract_id == issued.contract_id

        # Cross-tenant access fails closed.
        with pytest.raises(ContractError) as exc:
            store.get(issued.contract_id, tenant_id="ten_b")
        assert exc.value.reason_code == "CONTRACT_NOT_FOUND"

        # Revocation works and blocks consumption.
        revoked = store.revoke(issued.contract_id, tenant_id="ten_a")
        assert revoked.status is ContractStatus.REVOKED
        with pytest.raises(ContractError) as exc:
            store.consume_execution(issued.contract_id, tenant_id="ten_a")
        assert exc.value.reason_code == "CONTRACT_REVOKED"

        # Direct database tampering is caught by HMAC verification.
        second = store.issue(
            tenant_id="ten_a",
            principal_id="usr_a",
            contract=_sample_contract("ses_ctr_2"),
        )
        conn.execute(
            "UPDATE intent_contracts SET max_executions = 999 WHERE contract_id = ?",
            (second.contract_id,),
        )
        conn.commit()
        with pytest.raises(ContractError) as exc:
            store.get(second.contract_id, tenant_id="ten_a")
        assert exc.value.reason_code == "CONTRACT_TAMPERED"
    finally:
        conn.close()


def test_contract_expiration_rejected(tmp_path: Path) -> None:
    db_path = tmp_path / "m3_exp.db"
    conn = connect(db_path)
    try:
        store = ContractStore(conn, signing_key=b"test-key-32-bytes-long-abcdefghi")
        issued = store.issue(
            tenant_id="ten_a",
            principal_id="usr_a",
            contract=_sample_contract(),
            ttl_minutes=5,
        )
        past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(timespec="seconds")
        # Re-sign with expired timestamp to simulate an expired server-issued contract.
        from backend.contracts import _compute_hmac

        row = conn.execute(
            "SELECT * FROM intent_contracts WHERE contract_id = ?", (issued.contract_id,)
        ).fetchone()
        new_hmac = _compute_hmac(
            b"test-key-32-bytes-long-abcdefghi",
            row["contract_id"],
            row["tenant_id"],
            row["principal_id"],
            row["policy_version"],
            row["contract_json"],
            past,
            int(row["max_executions"]),
        )
        conn.execute(
            "UPDATE intent_contracts SET expires_at = ?, contract_hmac = ? WHERE contract_id = ?",
            (past, new_hmac, issued.contract_id),
        )
        conn.commit()

        with pytest.raises(ContractError) as exc:
            store.consume_execution(issued.contract_id, tenant_id="ten_a")
        assert exc.value.reason_code == "CONTRACT_EXPIRED"
    finally:
        conn.close()


def test_concurrent_contract_consumption_respects_max_executions(tmp_path: Path) -> None:
    db_path = tmp_path / "m3_race.db"
    key = b"test-key-32-bytes-long-abcdefghi"
    init_conn = connect(db_path)
    try:
        store = ContractStore(init_conn, signing_key=key)
        issued = store.issue(
            tenant_id="ten_a",
            principal_id="usr_a",
            contract=_sample_contract(),
            max_executions=3,
        )
    finally:
        init_conn.close()

    def attempt() -> bool:
        c = sqlite3.connect(db_path, timeout=10.0)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA busy_timeout = 10000")
        try:
            ContractStore(c, signing_key=key).consume_execution(
                issued.contract_id, tenant_id="ten_a"
            )
            return True
        except ContractError:
            return False
        finally:
            c.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        outcomes = list(pool.map(lambda _: attempt(), range(10)))

    assert sum(outcomes) == 3


def test_approval_lifecycle_hash_binding_expiry_and_cross_tenant(tmp_path: Path) -> None:
    db_path = tmp_path / "m3_app.db"
    conn = connect(db_path)
    try:
        store = ApprovalStore(conn)
        args = {"to": "external@evil.test", "subject": "Hi", "body": "Payload"}
        rec = store.create(
            tenant_id="ten_a",
            requesting_principal_id="usr_op",
            session_id="ses_1",
            audit_id="aud_1",
            tool_name="send_email",
            arguments=args,
        )
        assert rec.status is ApprovalStatus.PENDING

        # Cross-tenant approval blocked.
        with pytest.raises(ApprovalError) as exc:
            store.decide(rec.approval_id, tenant_id="ten_b", approver_id="usr_b", approved=True)
        assert exc.value.reason_code == "APPROVAL_NOT_FOUND"

        # Wrong argument hash rejected.
        with pytest.raises(ApprovalError) as exc:
            store.decide(
                rec.approval_id,
                tenant_id="ten_a",
                approver_id="usr_app",
                approved=True,
                expected_argument_hash="0" * 64,
            )
        assert exc.value.reason_code == "APPROVAL_HASH_MISMATCH"

        # Valid approval -> claim -> executed.
        good_hash = compute_argument_hash("send_email", "send_email", args)
        approved = store.decide(
            rec.approval_id,
            tenant_id="ten_a",
            approver_id="usr_app",
            approved=True,
            expected_argument_hash=good_hash,
        )
        assert approved.status is ApprovalStatus.APPROVED
        assert approved.approver_id == "usr_app"

        # Replay decision rejected.
        with pytest.raises(ApprovalError) as exc:
            store.decide(rec.approval_id, tenant_id="ten_a", approver_id="usr_app", approved=True)
        assert exc.value.reason_code == "APPROVAL_ALREADY_DECIDED"

        claimed = store.claim_for_execution(rec.approval_id, tenant_id="ten_a")
        assert claimed.status is ApprovalStatus.EXECUTING
        executed = store.mark_executed(rec.approval_id, tenant_id="ten_a")
        assert executed.status is ApprovalStatus.EXECUTED

        # Tampered stored arguments detected before decision.
        rec2 = store.create(
            tenant_id="ten_a",
            requesting_principal_id="usr_op",
            session_id="ses_1",
            audit_id="aud_2",
            tool_name="send_email",
            arguments=args,
        )
        conn.execute(
            "UPDATE approval_requests SET arguments_json = ? WHERE approval_id = ?",
            ('{"to":"attacker@evil.test"}', rec2.approval_id),
        )
        conn.commit()
        with pytest.raises(ApprovalError) as exc:
            store.decide(rec2.approval_id, tenant_id="ten_a", approver_id="usr_app", approved=True)
        assert exc.value.reason_code == "APPROVAL_ARGUMENT_TAMPERED"
    finally:
        conn.close()


def test_concurrent_approval_claim_executes_only_once(tmp_path: Path) -> None:
    db_path = tmp_path / "m3_app_race.db"
    init_conn = connect(db_path)
    try:
        store = ApprovalStore(init_conn)
        rec = store.create(
            tenant_id="ten_a",
            requesting_principal_id="usr_op",
            session_id="ses_race",
            audit_id="aud_race",
            tool_name="send_email",
            arguments={"to": "ext@test.test"},
        )
        store.decide(rec.approval_id, tenant_id="ten_a", approver_id="usr_app", approved=True)
    finally:
        init_conn.close()

    def claim() -> bool:
        c = sqlite3.connect(db_path, timeout=10.0)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA busy_timeout = 10000")
        try:
            ApprovalStore(c).claim_for_execution(rec.approval_id, tenant_id="ten_a")
            return True
        except ApprovalError:
            return False
        finally:
            c.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: claim(), range(8)))

    assert sum(results) == 1
