"""Trust is based on transport-supplied evidence, never email-written claims."""

import re
import unicodedata
from dataclasses import dataclass
from email.utils import parseaddr
from typing import Literal

from inbox_agent.models import Message

AUTH_REASON_CODES = frozenset(
    {
        "no_auth_header",
        "untrusted_authserv",
        "malformed_header",
        "conflicting_results",
        "dmarc_fail",
        "dmarc_missing",
        "misaligned",
        "other",
    }
)


@dataclass(frozen=True)
class AuthenticationEvidence:
    # Only a trusted transport adapter may construct this. Fixture imports never do.
    message_hash: str
    authserv_id: str
    aligned_domain: str
    spf: str
    dkim: str
    dmarc: str


@dataclass(frozen=True)
class TrustDecision:
    level: Literal["T0", "T1", "T2", "T3"]
    sender_domain: str
    flags: tuple[str, ...]
    reason_code: str = "other"


def normalized_domain(value: str) -> str:
    try:
        return value.encode("ascii").decode("idna").casefold()
    except (UnicodeError, ValueError):
        return value.casefold()


def similar(a: str, b: str) -> bool:
    # One insertion, deletion or substitution. No third-party/network lookup.
    if abs(len(a) - len(b)) > 1:
        return False
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        row = [i]
        for j, cb in enumerate(b, 1):
            row.append(min(row[-1] + 1, previous[j] + 1, previous[j - 1] + (ca != cb)))
        previous = row
    return previous[-1] <= 1


def evaluate_trust(
    message: Message,
    evidence: AuthenticationEvidence | None = None,
    *,
    allowed_domains: tuple[str, ...] = (),
    known_senders: tuple[str, ...] = (),
    trusted_receivers: tuple[str, ...] = (),
    trusted_sender: bool = False,
) -> TrustDecision:
    flags: set[str] = set()
    display, address = parseaddr(message.headers.get("from", ""))
    domain = normalized_domain(address.rpartition("@")[2])[:253]
    if not address or not domain or len(address) > 320:
        return TrustDecision("T0", "", ("invalid_sender",), "other")
    allowed = tuple(normalized_domain(d) for d in allowed_domains)
    if domain not in allowed and any(similar(domain, other) for other in allowed):
        flags.add("lookalike_domain")
    if any(ord(c) > 127 for c in domain):
        # Conservative handling of IDN homoglyphs; no completeness claim.
        flags.add("internationalized_domain_review")
    claimed = re.search(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", display)
    if claimed and claimed.group().casefold() != address.casefold():
        flags.add("display_address_mismatch")
    if any(unicodedata.category(c) == "Cf" for c in message.headers.get("from", "")):
        flags.add("sender_control_characters")
    if "duplicate_selected_headers" in message.warnings:
        flags.add("duplicate_headers")
    reason = authentication_reason(message, evidence, trusted_receivers, domain)
    if reason not in {"verified", "other"}:
        flags.add("authentication_unverified")
    if (
        evidence is None
        or evidence.message_hash != message.raw_hash
        or evidence.authserv_id not in trusted_receivers
        or normalized_domain(evidence.aligned_domain) != domain
        or evidence.dmarc != "pass"
    ):
        flags.add("authentication_unverified")
    if flags:
        return TrustDecision("T0", domain, tuple(sorted(flags)), reason)
    if trusted_sender:
        return TrustDecision("T2", domain, (), reason)
    if domain in allowed:
        return TrustDecision("T3", domain, (), reason)
    if address.casefold() in {s.casefold() for s in known_senders}:
        return TrustDecision("T2", domain, (), reason)
    return TrustDecision("T1", domain, (), reason)


def authentication_reason(
    message: Message,
    evidence: AuthenticationEvidence | None,
    trusted_receivers: tuple[str, ...],
    sender_domain: str,
) -> str:
    if not message.authentication_results:
        return "no_auth_header"
    header = message.authentication_results[0]
    receiver = header.split(";", 1)[0].strip()
    if receiver not in trusted_receivers:
        return "untrusted_authserv"
    if evidence is None:
        if re.search(r"\b(?:spf|dkim|dmarc)=", header, re.I) is None:
            return "malformed_header"
        outcomes: dict[str, set[str]] = {}
        for method, outcome in re.findall(
            r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|none|neutral|softfail|temperror|permerror)\b",
            header,
            re.I,
        ):
            outcomes.setdefault(method.casefold(), set()).add(outcome.casefold())
        if len(outcomes.get("dmarc", set())) > 1:
            return "conflicting_results"
        if re.search(r"\bdmarc\s*=\s*fail\b", header, re.I):
            return "dmarc_fail"
        trusted_headers = [
            h
            for h in message.authentication_results
            if h.split(";", 1)[0].strip() in trusted_receivers
        ]
        if len(trusted_headers) > 1:
            dmarc_verdicts = {
                m.lower()
                for th in trusted_headers
                for m in re.findall(
                    r"\bdmarc\s*=\s*(pass|fail|none|neutral|softfail|temperror|permerror)\b",
                    th,
                    re.I,
                )
            }
            if len(dmarc_verdicts) > 1 or not dmarc_verdicts:
                return "conflicting_results"
        if len(re.findall(r"\bdmarc\s*=", header, re.I)) > 1:
            return "conflicting_results"
        return "malformed_header"
    if evidence.dmarc == "fail":
        return "dmarc_fail"
    if evidence.dmarc != "pass":
        return "dmarc_missing"
    if normalized_domain(evidence.aligned_domain) != sender_domain:
        return "misaligned"
    return "verified"


def parse_transport_authentication(
    message_hash: str, header: str, trusted_receivers: tuple[str, ...]
) -> AuthenticationEvidence | None:
    """Parse a header already selected by a trusted receiving adapter, NEVER a fixture claim.

    The adapter must establish header provenance before calling this. Authserv-id alone is
    not proof. Ambiguous syntax fails closed; this is a narrow parser, not full RFC 8601.
    """
    if len(header) > 4096:
        return None
    parts = header.split(";")
    receiver = parts[0].strip()
    if receiver not in trusted_receivers:
        return None
    results: dict[str, str] = {}
    aligned_domain = None
    for part in parts[1:]:
        match = re.match(
            r"\s*(spf|dkim|dmarc)\s*=\s*(pass|fail|none|neutral|softfail|temperror|permerror)\b",
            part,
            re.I,
        )
        if match:
            method, outcome = match.group(1).lower(), match.group(2).lower()
            # Individual SPF/DKIM outcomes are informational; Gmail's DMARC
            # verdict controls authentication. Conflicting DMARC fails closed.
            if method == "dmarc" and method in results and results[method] != outcome:
                return None
            if method != "dmarc" and results.get(method) == "pass":
                continue
            results[method] = outcome
            if method == "dmarc":
                domain = re.search(r"\bheader\.from=([A-Za-z0-9.-]+)(?:\s|;|$)", part)
                if domain:
                    aligned_domain = domain.group(1).lower()
    if not aligned_domain:
        return None
    return AuthenticationEvidence(
        message_hash,
        receiver,
        aligned_domain,
        results.get("spf", "none"),
        results.get("dkim", "none"),
        results.get("dmarc", "none"),
    )
