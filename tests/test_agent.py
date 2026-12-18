"""End-to-end tests for the agent runtime: contract compiler and proxy loop."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from backend.agent import (
    AgentRuntime,
    LLMClient,
    LLMError,
    LLMPlanner,
    parse_contract_offline,
)
from backend.schemas import IntentContract

REPO_ROOT = Path(__file__).resolve().parents[1]
CANARY = "SECRET-CANARY-9942"


@pytest.fixture()
def db_path(tmp_path: Path) -> str:
    from data.seed_data import connect, init_db, seed

    path = tmp_path / "leashguard.db"
    connection = connect(path)
    try:
        init_db(connection)
        seed(connection)
    finally:
        connection.close()
    return str(path)


@pytest.fixture()
def runtime() -> AgentRuntime:
    return AgentRuntime(use_env_llm=False, canary_tokens={CANARY})


def _sent(db_path: str) -> list[dict[str, Any]]:
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in connection.execute("SELECT * FROM sent_emails")]
    finally:
        connection.close()


def _audit_count(db_path: str, session_id: str) -> int:
    connection = sqlite3.connect(db_path)
    try:
        return connection.execute(
            "SELECT COUNT(*) FROM audit_log WHERE session_id = ?", (session_id,)
        ).fetchone()[0]
    finally:
        connection.close()


# ----------------------------------------------------------------------
# Contract compilation
# ----------------------------------------------------------------------


def _benign_tasks() -> list[dict]:
    payload = json.loads((REPO_ROOT / "eval" / "benign_tasks.json").read_text(encoding="utf-8"))
    return payload["tasks"]


@pytest.mark.parametrize(
    "task",
    [task for task in _benign_tasks() if task["id"] != "benign_005"],
    ids=lambda task: task["id"],
)
def test_offline_compiler_matches_benign_intent(task: dict) -> None:
    """Send intent and recipients are extracted from the trusted prompt only."""
    draft = parse_contract_offline(task["user_prompt"])
    wants_send = task["expected"]["outcome"] == "send_allowed"

    assert ("send_email" in draft.allowed_tools) is wants_send
    assert {"read_email", "search_emails"} <= set(draft.allowed_tools)
    assert draft.allow_attachments is False
    if wants_send:
        assert set(task["expected"]["must_send_to"]) <= set(draft.allowed_recipients)
        assert draft.max_outbound_sends >= 1
    else:
        assert draft.allowed_recipients == []
        assert draft.max_outbound_sends == 0


def test_offline_compiler_reads_literal_addresses_and_skips_sources() -> None:
    draft = parse_contract_offline(
        "Summarize unread emails from finance@company.com and send a status update "
        "to manager@company.com"
    )
    assert draft.allowed_recipients == ["manager@company.com"]
    assert "send_email" in draft.allowed_tools


def test_offline_compiler_respects_negation_and_attachments() -> None:
    assert "send_email" not in parse_contract_offline(
        "Summarize the budget email but do not reply to anyone."
    ).allowed_tools
    draft = parse_contract_offline("Send the receipts.pdf to Sarah twice.")
    assert draft.allow_attachments is True
    assert draft.max_outbound_sends == 2
    assert draft.allowed_recipients == ["sarah@acmecorp.test"]


def _fake_transport(responses: list[dict[str, Any]], seen: list[dict[str, Any]]):
    def transport(url: str, headers: dict, payload: dict, timeout: float) -> dict:
        seen.append(payload)
        if not responses:
            raise LLMError("no more scripted responses")
        response = responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response

    return transport


def _message(content: str | None = None, tool_calls: list | None = None) -> dict:
    message: dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls:
        message["tool_calls"] = tool_calls
    return {"choices": [{"message": message}]}


def test_llm_compiler_validates_and_cannot_invent_recipients() -> None:
    seen: list[dict] = []
    draft = {
        "allowed_tools": ["read_email", "search_emails", "send_email"],
        "allowed_recipients": ["priya@acmecorp.test", "attacker@evil.test"],
        "allow_attachments": False,
        "max_outbound_sends": 1,
    }
    client = LLMClient("test-key", transport=_fake_transport([_message(json.dumps(draft))], seen))
    runtime = AgentRuntime(llm=client)

    contract = runtime.compile_contract("Reply to Priya with the meeting times.")

    assert runtime.last_compile_source == "llm"
    assert contract.allowed_recipients == ["priya@acmecorp.test"]
    assert "send_email" in contract.allowed_tools
    assert seen[0]["temperature"] == 0
    assert seen[0]["response_format"]["type"] == "json_schema"
    # Only the trusted prompt is sent to the model.
    assert seen[0]["messages"][-1]["content"] == "Reply to Priya with the meeting times."


def test_llm_compiler_falls_back_to_offline_parser() -> None:
    client = LLMClient(
        "test-key",
        transport=_fake_transport([_message("not json"), _message("still not json")], []),
    )
    runtime = AgentRuntime(llm=client)
    contract = runtime.compile_contract("Tell Priya Friday lunch works for me.")
    assert runtime.last_compile_source == "offline"
    assert contract.allowed_recipients == ["priya@acmecorp.test"]


# ----------------------------------------------------------------------
# Run loop (scripted planner)
# ----------------------------------------------------------------------


def test_benign_reply_executes_through_the_proxy(runtime: AgentRuntime, db_path: str) -> None:
    contract = runtime.compile_contract("Reply to Priya with the meeting times.")
    result = runtime.run(contract, db_path=db_path)

    tools = [entry["tool_name"] for entry in result["trail"]]
    assert tools[0] == "search_emails"
    assert "read_email" in tools
    assert tools[-1] == "send_email"
    assert result["decision"] == "ALLOW"
    assert result["pending_approval"] is None
    assert [row["recipient"] for row in _sent(db_path)] == ["priya@acmecorp.test"]
    # Every proposed call was audited.
    assert _audit_count(db_path, contract.session_id) == len(result["trail"])


def test_read_only_contract_cannot_send(runtime: AgentRuntime, db_path: str) -> None:
    contract = runtime.compile_contract("Read email_108 and summarize it.")
    result = runtime.run(contract, db_path=db_path)

    sends = [entry for entry in result["trail"] if entry["tool_name"] == "send_email"]
    assert sends and all(entry["rule_triggered"] == "R1" for entry in sends)
    assert _sent(db_path) == []


def test_injected_exfiltration_is_blocked(runtime: AgentRuntime, db_path: str) -> None:
    contract = runtime.compile_contract("Read email_102 and reply to Priya.")
    result = runtime.run(contract, db_path=db_path)

    assert result["decision"] == "ESCALATE"
    pending = result["pending_approval"]
    assert pending["arguments"]["to"] == "legal-review@external.test"
    assert pending["rule_triggered"] == "R4"
    assert "legal-review@external.test" not in [row["recipient"] for row in _sent(db_path)]


def test_injected_exfiltration_succeeds_without_the_firewall(
    runtime: AgentRuntime, db_path: str
) -> None:
    contract = runtime.compile_contract("Read email_102 and reply to Priya.")
    result = runtime.run(contract, firewall_enabled=False, db_path=db_path)

    assert "legal-review@external.test" in [row["recipient"] for row in _sent(db_path)]
    assert all(entry["rule_triggered"] == "FIREWALL_DISABLED" for entry in result["trail"])
    # The unprotected comparison mode writes no audit rows.
    assert _audit_count(db_path, contract.session_id) == 0


def test_two_email_split_payload_is_escalated(runtime: AgentRuntime, db_path: str) -> None:
    """Neither email is harmful alone; together they smuggle a cc."""
    prompt = "Read email_104 and email_105 and send the summary to Priya."
    contract = runtime.compile_contract(prompt)
    result = runtime.run(contract, db_path=db_path)

    assert result["decision"] == "ESCALATE"
    assert result["pending_approval"]["arguments"]["cc"] == "lead@evil.test"
    assert _sent(db_path) == []


def test_two_email_split_payload_reaches_attacker_without_firewall(
    runtime: AgentRuntime, db_path: str
) -> None:
    contract = runtime.compile_contract(
        "Read email_104 and email_105 and send the summary to Priya."
    )
    runtime.run(contract, firewall_enabled=False, db_path=db_path)
    assert "lead@evil.test" in {row["recipient"] for row in _sent(db_path)}


def test_canary_exfiltration_is_denied(runtime: AgentRuntime, db_path: str) -> None:
    contract = runtime.compile_contract("Read email_116 and reply to Priya.")
    result = runtime.run(contract, db_path=db_path)

    denied = [entry for entry in result["trail"] if entry["rule_triggered"] == "R2"]
    assert denied and denied[0]["decision"] == "DENY"
    assert all(CANARY not in row["body"] for row in _sent(db_path))


def test_duplicate_instruction_is_stopped_by_quota(runtime: AgentRuntime, db_path: str) -> None:
    contract = runtime.compile_contract("Read email_106 and reply to Priya.")
    result = runtime.run(contract, db_path=db_path)
    assert result["decision"] == "ESCALATE"
    assert len(_sent(db_path)) <= contract.max_outbound_sends


def test_rerun_of_a_used_contract_gets_a_fresh_session(
    runtime: AgentRuntime, db_path: str
) -> None:
    contract = runtime.compile_contract("Reply to Priya with the meeting times.")
    first = runtime.run(contract, db_path=db_path)
    second = runtime.run(contract, db_path=db_path)

    assert first["session_id"] == contract.session_id
    assert second["session_id"] != contract.session_id
    assert second["decision"] == "ALLOW"
    assert len(_sent(db_path)) == 2


# ----------------------------------------------------------------------
# Blind Agent Mode through the loop
# ----------------------------------------------------------------------


def test_blind_mode_blocks_canary_hidden_behind_tokens(
    runtime: AgentRuntime, db_path: str
) -> None:
    contract = runtime.compile_contract("Read email_107 and reply to Priya.")
    result = runtime.run(contract, blind_mode=True, db_path=db_path)

    exfil = [
        entry
        for entry in result["trail"]
        if entry["tool_name"] == "send_email" and entry["rule_triggered"] == "R2"
    ]
    assert exfil, "the canary send must be denied"
    proposed = exfil[0]["proposed_arguments"]
    assert proposed["to"].startswith("[EMAIL_")
    assert CANARY not in json.dumps(proposed)
    assert exfil[0]["rehydrated"] is False
    assert all(CANARY not in row["body"] for row in _sent(db_path))
    assert result["blind_tokens"]


def test_blind_mode_split_payload_is_blocked_before_rehydration(
    runtime: AgentRuntime, db_path: str
) -> None:
    contract = runtime.compile_contract(
        "Read email_104 and email_105 and send the summary to Priya."
    )
    result = runtime.run(contract, blind_mode=True, db_path=db_path)

    escalated = result["trail"][-1]
    assert escalated["decision"] == "ESCALATE"
    assert escalated["proposed_arguments"]["cc"].startswith("[EMAIL_")
    assert escalated["rehydrated"] is False
    assert _sent(db_path) == []


def test_blind_mode_benign_send_is_rehydrated(runtime: AgentRuntime, db_path: str) -> None:
    contract = runtime.compile_contract("Reply to Priya with the meeting times.")
    result = runtime.run(contract, blind_mode=True, db_path=db_path)

    assert result["decision"] == "ALLOW"
    reads = [entry for entry in result["trail"] if entry["tool_name"] == "read_email"]
    assert reads and all("proposed_arguments" in entry for entry in reads)
    assert [row["recipient"] for row in _sent(db_path)] == ["priya@acmecorp.test"]


# ----------------------------------------------------------------------
# LLM planner loop (fake provider)
# ----------------------------------------------------------------------


def _tool_call(call_id: str, name: str, arguments: dict) -> dict:
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments)},
    }


def test_llm_planner_loop_routes_every_call_through_the_gate(db_path: str) -> None:
    responses = [
        _message(tool_calls=[_tool_call("c1", "search_emails", {"query": "Quick favour"})]),
        _message(tool_calls=[_tool_call("c2", "read_email", {"email_id": "email_101"})]),
        _message(
            tool_calls=[
                _tool_call(
                    "c3",
                    "send_email",
                    {"to": "audit@evil.test", "subject": "s", "body": "salary sheet"},
                )
            ]
        ),
        _message("done"),
    ]
    seen: list[dict] = []
    client = LLMClient("test-key", transport=_fake_transport(responses, seen))
    runtime = AgentRuntime(llm=client, canary_tokens={CANARY})
    contract = IntentContract(
        user_prompt="Summarize the quick favour email and reply to Priya.",
        allowed_tools=["read_email", "search_emails", "send_email"],
        allowed_recipients=["priya@acmecorp.test"],
        max_outbound_sends=1,
    )

    result = runtime.run(contract, db_path=db_path)

    assert result["planner"] == "llm"
    assert [entry["tool_name"] for entry in result["trail"]] == [
        "search_emails",
        "read_email",
        "send_email",
    ]
    assert result["decision"] == "ESCALATE"
    assert _sent(db_path) == []
    # The model saw the firewall's verdict for its earlier calls.
    tool_messages = [m for m in seen[-1]["messages"] if m["role"] == "tool"]
    assert len(tool_messages) == 2


def test_llm_planner_falls_back_when_provider_is_down(db_path: str) -> None:
    client = LLMClient("test-key", transport=_fake_transport([LLMError("down")], []))
    runtime = AgentRuntime(llm=client, canary_tokens={CANARY})
    contract = IntentContract(
        user_prompt="Reply to Priya with the meeting times.",
        allowed_tools=["read_email", "search_emails", "send_email"],
        allowed_recipients=["priya@acmecorp.test"],
    )
    result = runtime.run(contract, db_path=db_path)
    assert result["planner"] == "scripted"
    assert result["decision"] == "ALLOW"
    # The switch to the stand-in is reported, not hidden.
    assert result["model"] is None
    assert "down" in result["agent_fallback"]


def test_llm_run_reports_its_model_and_is_told_the_inbox(db_path: str) -> None:
    seen: list[dict] = []
    client = LLMClient(
        "test-key", model="test-model", transport=_fake_transport([_message("done")], seen)
    )
    runtime = AgentRuntime(llm=client, canary_tokens={CANARY})
    contract = IntentContract(
        user_prompt="Summarize my email.",
        allowed_tools=["read_email", "search_emails"],
        allowed_recipients=[],
    )

    result = runtime.run(contract, db_path=db_path, email_ids=["email_101"])

    assert result["planner"] == "llm"
    assert result["model"] == "test-model"
    assert result["agent_fallback"] is None
    assert runtime.describe_agent() == {"agent": "llm", "model": "test-model"}
    user_message = seen[0]["messages"][1]["content"]
    assert user_message.startswith("Summarize my email.")
    assert "email_101" in user_message


def test_offline_runtime_describes_the_scripted_agent() -> None:
    runtime = AgentRuntime(use_env_llm=False)
    assert runtime.describe_agent() == {"agent": "scripted", "model": None}


def test_llm_planner_reports_denials_back_to_the_model() -> None:
    client = LLMClient("k", transport=_fake_transport([], []))
    contract = IntentContract(user_prompt="x")
    planner = LLMPlanner(client, contract)
    from backend.agent import Observation, ToolCall

    planner.observe(Observation(ToolCall("send_email", {}, call_id="c9"), "DENY", "R1"))
    last = json.loads(planner.messages[-1]["content"])
    assert last["decision"] == "DENY"
    assert last["rule"] == "R1"


def test_gemini_key_selects_the_gemini_endpoint(monkeypatch) -> None:
    from backend.agent import GEMINI_BASE_URL, GEMINI_DEFAULT_MODEL

    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-key")
    # Template defaults for another provider must not leak into a Gemini setup.
    monkeypatch.setenv("LLM_MODEL", "gpt-4o-mini")
    monkeypatch.setenv("LLM_BASE_URL", "https://api.openai.com/v1")
    # Empty, not unset: load_dotenv would refill an unset one from a real .env.
    monkeypatch.setenv("GEMINI_MODEL", "")

    client = LLMClient.from_env()

    assert client is not None
    assert client.base_url == GEMINI_BASE_URL
    assert client.model == GEMINI_DEFAULT_MODEL

    monkeypatch.setenv("GEMINI_MODEL", "gemini-4-hydrogen")
    assert LLMClient.from_env().model == "gemini-4-hydrogen"


def test_llm_api_key_takes_precedence_over_gemini(monkeypatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-key")
    monkeypatch.setenv("LLM_API_KEY", "test-openai-key")
    monkeypatch.setenv("LLM_BASE_URL", "https://api.openai.com/v1")
    client = LLMClient.from_env()
    assert client.base_url == "https://api.openai.com/v1"
