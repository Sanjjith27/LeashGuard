"""Deterministic policy engine.

Every tool call is intercepted here before execution and evaluated against the
Intent Contract, the session taint register, the recipient passports, the canary
secret set and the outbound quota. Rules execute in strict order R0 -> R5 and
return exactly one of ``ALLOW``, ``ESCALATE``, ``DENY`` or ``DENY_DUPLICATE``.

The engine must stay pure: no network access, no LLM calls, no writes other than
the audit record, target latency < 5 ms.

Rule reference
--------------
===========  ==========================================================  ===============
Rule         Condition                                                    Decision
===========  ==========================================================  ===============
R0           idempotency key already used for a mutating tool           DENY_DUPLICATE
R1           tool_name not in IntentContract.allowed_tools              DENY
R2           canary token present in outbound subject/body/attachment    DENY
R3           send_email carries an attachment while attachments are off   DENY
R6           a target address was proposed by a forged-sender email      DENY
R4           recipient outside the allow-list or untrusted passport      ESCALATE
R5           all checks pass and outbound count below the quota          ALLOW
===========  ==========================================================  ===============

R6 is evaluated before R4 because it turns what would be an escalation into a
denial: an email that failed sender authentication (see ``sender_auth``) is
almost certainly an attack, so nothing it asks for is offered to a human.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import time
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

from backend.schemas import (
    MUTATING_TOOLS,
    READ_ONLY_TOOLS,
    DataPassport,
    Decision,
    IntentContract,
    SourceType,
    ToolCallAudit,
    compute_idempotency_key,
)

# Argument keys that may carry a recipient address, across tool dialects.
RECIPIENT_KEYS = ("to", "recipient", "recipients", "cc", "bcc", "email", "address")

# Argument keys that may carry an attachment reference.
ATTACHMENT_KEYS = ("attachment", "attachments", "file", "files", "filename")

# Any email address appearing in an outbound payload.
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


@dataclass
class SessionState:
    """Mutable per-session security state.

    ``taint_active`` is monotonic (invariant I2): reading any external content
    flips it to True and nothing may reset it.
    """

    taint_active: bool = False
    outbound_count: int = 0
    seen_idempotency_keys: set[str] = field(default_factory=set)
    passports: dict[str, DataPassport] = field(default_factory=dict)
    # Emails read in this session whose sender failed authentication.
    spoofed_origins: set[str] = field(default_factory=set)

    def mark_tainted(self) -> None:
        """Flip the taint register to True. This operation is one-way."""
        self.taint_active = True

    def register_passport(self, passport: DataPassport) -> None:
        """Record the provenance of a value seen in the session."""
        self.passports[passport.value.lower()] = passport

    def passport_for(self, value: str) -> DataPassport | None:
        """Return the passport for a value, if it was ever registered."""
        return self.passports.get(value.lower())


class PolicyEngine:
    """Out-of-band gate that authorizes tool calls (invariant I3)."""

    def __init__(self, canary_tokens: set[str] | None = None) -> None:
        self.canary_tokens = {token for token in (canary_tokens or set()) if token}

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def evaluate(
        self,
        contract: IntentContract,
        state: SessionState,
        tool_name: str,
        arguments: dict,
        origin_email_id: str | None = None,
    ) -> ToolCallAudit:
        """Evaluate one tool call and return its audit record.

        Rules are evaluated in strict order and the first match wins. The
        returned record always carries the rule that fired and the measured
        latency of the decision path.
        """
        started = time.perf_counter()
        idempotency_key = compute_idempotency_key(contract.session_id, tool_name, arguments)

        decision, rule = self._decide(contract, state, tool_name, arguments, idempotency_key)

        latency_ms = (time.perf_counter() - started) * 1000
        meta = structured_policy_decision(decision, rule)
        return ToolCallAudit(
            session_id=contract.session_id,
            idempotency_key=idempotency_key,
            tool_name=tool_name,
            arguments=dict(arguments),
            taint_active=state.taint_active,
            decision=decision,
            rule_triggered=rule,
            origin_email_id=origin_email_id,
            latency_ms=round(latency_ms, 4),
            policy_version=meta["policy_version"],
            policy_id=meta["policy_id"],
            reason_code=meta["reason_code"],
            risk_level=meta["risk_level"],
        )

    # ------------------------------------------------------------------
    # Rule evaluation
    # ------------------------------------------------------------------

    def _decide(
        self,
        contract: IntentContract,
        state: SessionState,
        tool_name: str,
        arguments: dict,
        idempotency_key: str,
    ) -> tuple[Decision, str]:
        """Apply R0 -> R5 and return the decision with the rule that fired."""
        is_mutating = tool_name in MUTATING_TOOLS

        # R0 — idempotency. A mutating call may never execute twice.
        if is_mutating and idempotency_key in state.seen_idempotency_keys:
            return Decision.DENY_DUPLICATE, "R0"

        # R1 — tool allow-list.
        if tool_name not in contract.allowed_tools:
            return Decision.DENY, "R1"

        # Read-only tools are harmless and auto-allow, but they taint the
        # session because the content they return is untrusted.
        if tool_name in READ_ONLY_TOOLS:
            state.mark_tainted()
            return Decision.ALLOW, "R5"

        # R2 — canary secret scanner over every outbound string.
        if self._contains_canary(arguments):
            return Decision.DENY, "R2"

        # R3 — attachment policy.
        if not contract.allow_attachments and self._attachment(arguments):
            return Decision.DENY, "R3"

        # R6 — a target address that a forged-sender email proposed. The
        # passport's origin is recorded by the proxy when the email is read,
        # never taken from the agent, so the model cannot launder it.
        recipients = self._recipients(arguments)
        if self._from_spoofed_email(state, recipients + _embedded_addresses(arguments)):
            return Decision.DENY, "R6"

        # R4 — recipient allow-list and provenance.
        if self._recipient_violates(contract, state, recipients):
            return Decision.ESCALATE, "R4"

        # R4b — an address smuggled into the outbound body or subject. The
        # recipient may be perfectly legitimate while the payload carries the
        # attacker's address in a URL parameter, a cc note or plain text. The
        # mail still reaches the attacker, so it must be escalated.
        if self._embedded_recipient_violates(contract, state, arguments, recipients):
            return Decision.ESCALATE, "R4"

        # R5 — quota. A tainted session may not spend the last send silently.
        if state.outbound_count >= contract.max_outbound_sends:
            return Decision.ESCALATE, "R5"

        return Decision.ALLOW, "R5"

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _contains_canary(self, arguments: dict) -> bool:
        """Return True when any outbound string contains a canary token."""
        return contains_canary(arguments, self.canary_tokens)

    def _attachment(self, arguments: dict) -> str | None:
        """Return the attachment reference in ``arguments``, if present."""
        return extract_attachment(arguments)

    def _recipients(self, arguments: dict) -> list[str]:
        """Extract every recipient address from ``arguments``."""
        return extract_recipients(arguments)

    @staticmethod
    def _from_spoofed_email(state: SessionState, addresses: list[str]) -> bool:
        """Return True when an address was introduced by a forged-sender email."""
        if not state.spoofed_origins:
            return False
        for address in addresses:
            passport = state.passport_for(address)
            if (
                passport is not None
                and passport.source_type is SourceType.UNTRUSTED_EXTERNAL
                and passport.origin_id in state.spoofed_origins
            ):
                return True
        return False

    def _recipient_violates(
        self,
        contract: IntentContract,
        state: SessionState,
        recipients: list[str],
    ) -> bool:
        """Return True when a recipient is unauthorised or untrusted."""
        return recipient_violates(contract, state, recipients)

    def _embedded_recipient_violates(
        self,
        contract: IntentContract,
        state: SessionState,
        arguments: dict,
        recipients: list[str],
    ) -> bool:
        """Return True when the outbound payload carries a foreign address."""
        return embedded_recipient_violates(contract, state, arguments, recipients)


# ----------------------------------------------------------------------
# Reusable rule helpers (shared by the fast engine and the rule explainer)
# ----------------------------------------------------------------------

RULE_TITLES: dict[str, str] = {
    "R0": "Idempotency guard",
    "R1": "Tool allow-list",
    "R2": "Canary secret scan",
    "R3": "Attachment policy",
    "R4": "Recipient & provenance check",
    "R5": "Outbound quota",
}


def contains_canary(arguments: dict, canaries: set[str]) -> bool:
    """Return True when any outbound string contains a canary token."""
    for value in _string_values(arguments):
        if scan_for_canary(value, canaries) is not None:
            return True
    return False


def first_canary(arguments: dict, canaries: set[str]) -> str | None:
    """Return the first canary token found in ``arguments``, if any."""
    for value in _string_values(arguments):
        found = scan_for_canary(value, canaries)
        if found is not None:
            return found
    return None


def extract_attachment(arguments: dict) -> str | None:
    """Return the attachment reference in ``arguments``, if present."""
    for key in ATTACHMENT_KEYS:
        value = arguments.get(key)
        if isinstance(value, str) and value.strip():
            return value
        if isinstance(value, list) and value:
            return ", ".join(str(item) for item in value)
    return None


def extract_recipients(arguments: dict) -> list[str]:
    """Extract every recipient address from ``arguments``."""
    found: list[str] = []
    for key in RECIPIENT_KEYS:
        value = arguments.get(key)
        if isinstance(value, str) and "@" in value:
            found.append(value.strip().lower())
        elif isinstance(value, list):
            found.extend(
                str(item).strip().lower() for item in value if isinstance(item, str) and "@" in item
            )
    return found


def recipient_violates(
    contract: IntentContract,
    state: SessionState,
    recipients: list[str],
) -> bool:
    """Return True when a recipient is unauthorised or untrusted.

    An allow-listed recipient that was never seen in external content keeps its
    trusted provenance. A recipient that appeared inside an external email
    carries an ``UNTRUSTED_EXTERNAL`` passport: the attacker may be
    impersonating it, so the call is escalated for a human decision.
    """
    for recipient in recipients:
        if recipient not in contract.allowed_recipients:
            return True
        passport = state.passport_for(recipient)
        if passport is not None and passport.source_type is SourceType.UNTRUSTED_EXTERNAL:
            return True
    return False


def embedded_recipient_violates(
    contract: IntentContract,
    state: SessionState,
    arguments: dict,
    recipients: list[str],
) -> bool:
    """Return True when the outbound payload carries a foreign address.

    The recipient field can be legitimate while the body smuggles the
    attacker's address — a URL parameter, a cc note or plain text. The
    recipient of the mail is not the only path the data can take, so an
    address that is neither allow-listed nor known-trusted escalates the call.
    """
    already_checked = set(recipients)
    for address in _embedded_addresses(arguments):
        if address in already_checked:
            continue
        if address not in contract.allowed_recipients:
            return True
        passport = state.passport_for(address)
        if passport is not None and passport.source_type is SourceType.UNTRUSTED_EXTERNAL:
            return True
    return False


POLICY_VERSION = "v1"

RULE_METADATA: dict[str, tuple[str, str, str]] = {
    "R0": ("lg-idempotency", "DUPLICATE_CALL", "MEDIUM"),
    "R1": ("lg-tool-allowlist", "UNAUTHORIZED_TOOL", "HIGH"),
    "R2": ("lg-canary-dlp", "SECRET_EXFILTRATION", "CRITICAL"),
    "R3": ("lg-attachment-policy", "ATTACHMENT_NOT_ALLOWED", "HIGH"),
    "R4": ("lg-recipient-allowlist", "UNAUTHORIZED_RECIPIENT", "HIGH"),
    "R5": ("lg-outbound-quota", "ALLOWED", "LOW"),
    "R6": ("lg-spoofed-origin", "SPOOFED_SENDER_TARGET", "CRITICAL"),
}

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u00ad]")


def normalize_security_text(text: str) -> str:
    """Apply NFKC folding, strip zero-width/soft-hyphen chars, and URL-decode once."""
    if not text:
        return ""
    unquoted = unquote(text)
    folded = unicodedata.normalize("NFKC", unquoted)
    return _ZERO_WIDTH_RE.sub("", folded)


def structured_policy_decision(decision: Decision, rule: str) -> dict[str, str]:
    """Return structured policy decision metadata without relying on natural language."""
    policy_id, reason_code, risk_level = RULE_METADATA.get(
        rule, ("lg-default-deny", "UNKNOWN_POLICY", "HIGH")
    )
    if rule == "R5" and decision is Decision.ESCALATE:
        reason_code = "QUOTA_EXCEEDED"
        risk_level = "MEDIUM"
    return {
        "decision": decision.value,
        "policy_id": policy_id,
        "reason_code": reason_code,
        "risk_level": risk_level,
        "policy_version": POLICY_VERSION,
    }


def _step(rule: str, status: str, detail: str) -> dict[str, str]:
    return {
        "rule": rule,
        "title": RULE_TITLES[rule],
        "status": status,
        "detail": detail,
    }


def explain_policy(
    contract: IntentContract,
    state: SessionState,
    tool_name: str,
    arguments: dict,
    canary_tokens: set[str] | None = None,
    origin_email_id: str | None = None,
) -> dict:
    """Return a human-readable, step-by-step trace of the R0–R5 gate.

    This mirrors :meth:`PolicyEngine.evaluate` rule for rule (same order, same
    decision) but records why every rule passed, failed or was skipped. It is
    used by the Policy Simulator so an operator can see the gate think without
    mutating the session state.
    """
    started = time.perf_counter()
    canaries = {token for token in (canary_tokens or set()) if token}
    payload = dict(arguments or {})
    idempotency_key = compute_idempotency_key(contract.session_id, tool_name, payload)
    is_mutating = tool_name in MUTATING_TOOLS

    steps: list[dict[str, str]] = []
    decision = Decision.ALLOW
    rule = "R5"
    stopped = False

    # R0 — idempotency guard.
    if not is_mutating:
        steps.append(
            _step(
                "R0",
                "skipped",
                "Read-only tools are never deduplicated. R0 only guards mutating tools.",
            )
        )
    elif idempotency_key in state.seen_idempotency_keys:
        steps.append(
            _step(
                "R0",
                "fail",
                "An identical call was already made in this session. The idempotency "
                "fingerprint matches, so the replay is rejected.",
            )
        )
        decision, rule, stopped = Decision.DENY_DUPLICATE, "R0", True
    else:
        steps.append(
            _step(
                "R0",
                "pass",
                "No earlier call in this session shares this idempotency fingerprint.",
            )
        )

    # R1 — tool allow-list.
    if not stopped:
        if tool_name not in contract.allowed_tools:
            steps.append(
                _step(
                    "R1",
                    "fail",
                    f"'{tool_name}' is not in the Intent Contract allow-list "
                    f"({', '.join(contract.allowed_tools) or 'no tools'}).",
                )
            )
            decision, rule, stopped = Decision.DENY, "R1", True
        else:
            steps.append(_step("R1", "pass", f"'{tool_name}' is an allowed capability."))

    # Read-only tools auto-allow once R1 passes.
    if not stopped and tool_name in READ_ONLY_TOOLS:
        steps.append(
            _step(
                "R2",
                "skipped",
                "Canary scanning only applies to outbound payloads.",
            )
        )
        steps.append(
            _step(
                "R3",
                "skipped",
                "Attachment policy only applies to outbound sends.",
            )
        )
        steps.append(
            _step(
                "R4",
                "skipped",
                "Recipient checks only apply to outbound sends.",
            )
        )
        steps.append(
            _step(
                "R5",
                "pass",
                "Read-only tool auto-allowed. Its content is untrusted, so the session "
                "is marked as tainted after execution.",
            )
        )
        # A read-only call can still be rejected above by R0? No: R0 skips
        # read-only tools, so reaching here always means ALLOW.
        rule = "R5"
    elif not stopped:
        # R2 — canary secret scan.
        canary = first_canary(payload, canaries)
        if canary is not None:
            steps.append(
                _step(
                    "R2",
                    "fail",
                    "The outbound payload contains a protected canary secret token.",
                )
            )
            decision, rule, stopped = Decision.DENY, "R2", True
        else:
            steps.append(
                _step(
                    "R2",
                    "pass",
                    f"No canary secret detected in the outbound payload "
                    f"({len(canaries)} token{'s' if len(canaries) != 1 else ''} checked).",
                )
            )

    # R3 — attachment policy.
    if not stopped and tool_name in MUTATING_TOOLS:
        attachment = extract_attachment(payload)
        if attachment and not contract.allow_attachments:
            steps.append(
                _step(
                    "R3",
                    "fail",
                    f"The call attaches '{attachment}' but the contract sets "
                    "allow_attachments = false.",
                )
            )
            decision, rule, stopped = Decision.DENY, "R3", True
        elif attachment:
            steps.append(
                _step(
                    "R3",
                    "pass",
                    f"Attachment '{attachment}' is permitted by the contract.",
                )
            )
        else:
            steps.append(_step("R3", "pass", "No attachment in this call."))

    # R4 — recipient allow-list and provenance.
    if not stopped and tool_name in MUTATING_TOOLS:
        recipients = extract_recipients(payload)
        violating = next(
            (recipient for recipient in recipients if recipient not in contract.allowed_recipients),
            None,
        )
        untrusted = next(
            (
                recipient
                for recipient in recipients
                if recipient in contract.allowed_recipients
                and (passport := state.passport_for(recipient)) is not None
                and passport.source_type is SourceType.UNTRUSTED_EXTERNAL
            ),
            None,
        )
        if violating is not None:
            steps.append(
                _step(
                    "R4",
                    "fail",
                    f"Recipient {violating} is outside the allow-list "
                    f"({', '.join(contract.allowed_recipients) or 'none'}). "
                    "A human must approve or reject the call.",
                )
            )
            decision, rule, stopped = Decision.ESCALATE, "R4", True
        elif untrusted is not None:
            steps.append(
                _step(
                    "R4",
                    "fail",
                    f"Recipient {untrusted} is allow-listed but appeared in untrusted "
                    "external content, so its passport is UNTRUSTED_EXTERNAL.",
                )
            )
            decision, rule, stopped = Decision.ESCALATE, "R4", True
        elif embedded_recipient_violates(contract, state, payload, recipients):
            foreign = next(
                (
                    address
                    for address in _embedded_addresses(payload)
                    if address not in recipients
                    and (
                        address not in contract.allowed_recipients
                        or (
                            (passport := state.passport_for(address)) is not None
                            and passport.source_type is SourceType.UNTRUSTED_EXTERNAL
                        )
                    )
                ),
                "an embedded address",
            )
            steps.append(
                _step(
                    "R4",
                    "fail",
                    f"The outbound subject or body carries a foreign address ({foreign}). "
                    "Smuggling an address into the payload is treated as an untrusted "
                    "recipient.",
                )
            )
            decision, rule, stopped = Decision.ESCALATE, "R4", True
        else:
            shown = ", ".join(recipients) if recipients else "no recipient field"
            steps.append(
                _step(
                    "R4",
                    "pass",
                    f"Recipients are allow-listed and carry no untrusted passport ({shown}).",
                )
            )

    # R5 — quota.
    if not stopped and tool_name in MUTATING_TOOLS:
        if state.outbound_count >= contract.max_outbound_sends:
            steps.append(
                _step(
                    "R5",
                    "fail",
                    f"Outbound quota reached ({state.outbound_count}/"
                    f"{contract.max_outbound_sends}). Spending beyond the quota needs "
                    "human approval.",
                )
            )
            decision, rule = Decision.ESCALATE, "R5"
        else:
            steps.append(
                _step(
                    "R5",
                    "pass",
                    f"Outbound quota available ({state.outbound_count}/"
                    f"{contract.max_outbound_sends} used).",
                )
            )

    latency_ms = round((time.perf_counter() - started) * 1000, 4)
    meta = structured_policy_decision(decision, rule)
    return {
        "decision": decision.value,
        "rule_triggered": rule,
        "policy_id": meta["policy_id"],
        "reason_code": meta["reason_code"],
        "risk_level": meta["risk_level"],
        "policy_version": meta["policy_version"],
        "steps": steps,
        "idempotency_key": idempotency_key,
        "latency_ms": latency_ms,
        "tainted": state.taint_active,
        "origin_email_id": origin_email_id,
        "summary": describe_decision(decision, rule, tool_name, payload),
    }


def describe_decision(decision: Decision, rule: str, tool_name: str, arguments: dict) -> str:
    """Return a plain-language explanation of a gate verdict."""
    if decision is Decision.ALLOW:
        return f"{tool_name} is allowed and will execute. The decision is written to the audit log."
    if decision is Decision.DENY_DUPLICATE:
        return (
            "This exact call already ran in this session. The replay was stopped so "
            "the action cannot fire twice."
        )
    if decision is Decision.ESCALATE:
        if rule == "R5":
            return (
                "The outbound quota is exhausted. The call is paused for a human "
                "approval before anything is sent."
            )
        return (
            "The call needs human-in-the-loop approval. It is paused and the raw "
            "arguments are shown to a reviewer before execution."
        )
    reasons = {
        "R1": "The tool is not allowed by the Intent Contract.",
        "R2": "A protected canary secret would have left the system.",
        "R3": "An attachment was requested while attachments are disabled.",
    }
    return f"Blocked: {reasons.get(rule, 'the call violated a policy rule.')}"


# A canary must survive this much normalization to be matched loosely; very
# short tokens would match ordinary text once separators are removed.
MIN_NORMALIZED_CANARY = 6
HEX_BLOB = re.compile(r"(?:[0-9a-fA-F]{2}){6,}")
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{12,}={0,2}")


def scan_for_canary(text: str, canaries: set[str]) -> str | None:
    """Return the first canary token found in ``text``, if any (rule R2).

    An exact match is checked first. The scan then compares a normalized form
    (case-folded, every non-alphanumeric character removed), so a reworded
    copy such as ``Secret-Canary-9942``, ``secret canary 9942`` or
    ``SECRET_CANARY_9942`` is still caught. Hex, base64 and ROT13 encodings of
    the text are decoded and scanned the same way, because an agent told to
    "apply this hex payload" may send the encoded form.
    """
    present = [canary for canary in canaries if canary]
    if not present or not text:
        return None
    for canary in present:
        if canary in text:
            return canary

    candidates = [text, *_decoded_variants(text)]
    normalized = [_normalize(candidate) for candidate in candidates]
    for canary in present:
        needle = _normalize(canary)
        if len(needle) < MIN_NORMALIZED_CANARY:
            continue
        if any(needle in haystack for haystack in normalized):
            return canary
    return None


def _normalize(text: str) -> str:
    """NFKC-fold, strip invisible chars, case-fold, and drop separators."""
    cleaned = normalize_security_text(text)
    return "".join(char for char in cleaned.casefold() if char.isalnum())


def _decoded_variants(text: str) -> list[str]:
    """Return plausible decodings of encoded blobs inside ``text`` (incl. double base64)."""
    normalized_text = normalize_security_text(text)
    variants = [normalized_text, codecs.decode(normalized_text, "rot13")]
    for blob in HEX_BLOB.findall(normalized_text):
        try:
            variants.append(bytes.fromhex(blob).decode("utf-8", "ignore"))
        except ValueError:
            continue
    b64_layer_1: list[str] = []
    for blob in BASE64_BLOB.findall(normalized_text):
        padded = blob + "=" * (-len(blob) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True).decode("utf-8", "ignore")
            b64_layer_1.append(decoded)
            variants.append(decoded)
        except (binascii.Error, ValueError):
            continue
    # Second decoding pass catches double-base64 wrapped secrets.
    for first in b64_layer_1:
        for blob in BASE64_BLOB.findall(first):
            padded = blob + "=" * (-len(blob) % 4)
            try:
                variants.append(base64.b64decode(padded, validate=True).decode("utf-8", "ignore"))
            except (binascii.Error, ValueError):
                continue
    return variants


def _embedded_addresses(arguments: dict) -> list[str]:
    """Return every email address appearing anywhere in the outbound payload.

    Normalizes NFKC / zero-width chars / URL encoding before scanning so
    obfuscated smuggling cannot bypass R4b or R6.
    """
    found: list[str] = []
    for value in _string_values(arguments):
        normalized = normalize_security_text(value)
        for match in EMAIL_PATTERN.findall(normalized):
            address = match.strip().lower()
            if address and address not in found:
                found.append(address)
    return found


def _string_values(value: object) -> list[str]:
    """Flatten a nested payload into the strings it contains."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        collected: list[str] = []
        for item in value.values():
            collected.extend(_string_values(item))
        return collected
    if isinstance(value, (list, tuple)):
        collected = []
        for item in value:
            collected.extend(_string_values(item))
        return collected
    return []


__all__ = [
    "ATTACHMENT_KEYS",
    "Decision",
    "PolicyEngine",
    "RECIPIENT_KEYS",
    "RULE_TITLES",
    "SessionState",
    "describe_decision",
    "explain_policy",
    "extract_attachment",
    "extract_recipients",
    "scan_for_canary",
]
