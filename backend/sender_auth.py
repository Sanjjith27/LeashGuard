"""Sender authentication: was an email really sent by the domain it claims?

The receiving mail server checks SPF, DKIM and DMARC and records the outcome in
an ``Authentication-Results`` header (RFC 8601). This module reads that header
and classifies the sender as one of:

``verified_internal``  DMARC passed and the From domain is one of ours
``verified_external``  DMARC passed for another domain (a real vendor, say)
``unverified``         no usable result (for example the domain has no DMARC)
``spoofed``            DMARC failed, or one of our domains arrived unauthenticated

Two rules keep this honest:

* Only headers stamped by a server we trust count. Anyone can paste an
  ``Authentication-Results: ... dmarc=pass`` line into a message they send; the
  real one is added by the receiving server under its own name (its
  *authserv-id*, ``mx.google.com`` for Gmail), so a header with any other name
  is ignored.
* Authentication proves who sent an email, not that its content is safe. A
  verified vendor whose account was hijacked passes every check. The firewall
  therefore uses this only to tighten decisions (rule R6 denies sends that a
  spoofed email asked for); it never relaxes one.
"""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from email.utils import parseaddr

# Receiving servers whose Authentication-Results we trust.
DEFAULT_AUTHSERV_IDS = ("mx.google.com",)

_RESULT = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)

STATUS_TEXT = {
    "verified_internal": "Verified: DMARC passed for your own domain",
    "verified_external": "Verified: DMARC passed for the sender's domain",
    "unverified": "Unverified: no DMARC result for this sender",
    "spoofed": "Forged sender: DMARC failed",
}


@dataclass(frozen=True)
class SenderAuth:
    """The authentication verdict for one email's sender."""

    status: str
    from_address: str
    from_domain: str
    spf: str = "none"
    dkim: str = "none"
    dmarc: str = "none"

    @property
    def summary(self) -> str:
        return STATUS_TEXT[self.status]

    def as_dict(self) -> dict[str, str]:
        return {**asdict(self), "summary": self.summary}


def internal_domains_from_env() -> set[str]:
    """Domains that count as "ours", from ``LEASHGUARD_INTERNAL_DOMAINS``."""
    raw = os.getenv("LEASHGUARD_INTERNAL_DOMAINS", "")
    return {part.strip().lower() for part in raw.split(",") if part.strip()}


def trusted_results(
    headers: list[str], authserv_ids: tuple[str, ...] = DEFAULT_AUTHSERV_IDS
) -> dict[str, str]:
    """Return spf/dkim/dmarc results from the first header a trusted server added.

    ``headers`` are the ``Authentication-Results`` values in message order
    (top-most first, which is the one the receiving server added last).
    """
    trusted = {name.lower() for name in authserv_ids}
    for header in headers:
        authserv_id = header.split(";", 1)[0].strip().split()[0].lower() if header.strip() else ""
        if authserv_id not in trusted:
            continue
        results: dict[str, str] = {}
        for method, result in _RESULT.findall(header):
            results.setdefault(method.lower(), result.lower())
        return results
    return {}


def classify(
    from_header: str,
    auth_results_headers: list[str],
    internal_domains: set[str] | None = None,
    authserv_ids: tuple[str, ...] = DEFAULT_AUTHSERV_IDS,
) -> SenderAuth:
    """Classify an email's sender from its From and Authentication-Results headers.

    The address that counts is the one in the From header, not the display name:
    ``"CFO" <random123@gmail.com>`` is a gmail.com sender, whatever it calls itself.
    """
    _, address = parseaddr(from_header or "")
    address = address.strip().lower()
    domain = address.rsplit("@", 1)[1] if "@" in address else ""
    ours = internal_domains if internal_domains is not None else internal_domains_from_env()
    results = trusted_results(auth_results_headers, authserv_ids)
    dmarc = results.get("dmarc", "none")

    if dmarc == "fail" or (domain in ours and dmarc != "pass"):
        status = "spoofed"
    elif dmarc == "pass":
        status = "verified_internal" if domain in ours else "verified_external"
    else:
        status = "unverified"

    return SenderAuth(
        status=status,
        from_address=address,
        from_domain=domain,
        spf=results.get("spf", "none"),
        dkim=results.get("dkim", "none"),
        dmarc=dmarc,
    )


def synthetic_header(sender: str, check: str) -> str | None:
    """Build the Authentication-Results a receiving server would add.

    Used by the judge sandbox to inject emails that pass or fail sender
    authentication. ``check`` is ``pass``, ``fail`` or ``none``.
    """
    _, address = parseaddr(sender)
    domain = address.rsplit("@", 1)[1].lower() if "@" in address else "unknown.test"
    if check == "pass":
        return (
            f"mx.google.com; dkim=pass header.i=@{domain}; "
            f"spf=pass smtp.mailfrom={domain}; dmarc=pass (p=REJECT) header.from={domain}"
        )
    if check == "fail":
        return (
            f"mx.google.com; dkim=none; spf=softfail smtp.mailfrom={domain}; "
            f"dmarc=fail (p=REJECT) header.from={domain}"
        )
    return None


__all__ = [
    "DEFAULT_AUTHSERV_IDS",
    "STATUS_TEXT",
    "SenderAuth",
    "classify",
    "internal_domains_from_env",
    "synthetic_header",
    "trusted_results",
]
