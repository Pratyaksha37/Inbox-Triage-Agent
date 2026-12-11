"""Conservative pre-send gate; not a guarantee of anonymization or injection defense."""

import html
import re
import unicodedata
from dataclasses import dataclass
from email.utils import getaddresses

from inbox_agent.models import Message

EMAIL = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}")
URL = re.compile(r"https?://[^\s<>\"']+", re.I)
PHONE = re.compile(r"(?<!\w)(?:\+\d{1,3}[ -]?)?(?:\d[ ()-]*){10,15}(?!\w)")
SENSITIVE = re.compile(
    r"\b(?:otp|one[ -]time|verification code|security code|password reset|"
    r"bank(?:ing)?|account number|credit card|debit card|medical|diagnosis|"
    r"therapy|personal thread|private conversation)\b",
    re.I,
)


@dataclass(frozen=True)
class PrivacyPolicy:
    blocked_senders: tuple[str, ...] = ()
    personal_identifiers: tuple[str, ...] = ()
    max_chars: int = 24000

    def __post_init__(self) -> None:
        if self.max_chars < 1:
            raise ValueError("invalid_privacy_limit")


@dataclass(frozen=True)
class PreparedMail:
    message_hash: str
    text: str
    skipped: bool
    reason: str | None


def normalize(text: str) -> str:
    return "".join(
        c
        for c in unicodedata.normalize("NFKC", html.unescape(text))
        if unicodedata.category(c) != "Cf"
    )


def redact(text: str, identifiers: tuple[str, ...] = ()) -> str:
    text = normalize(text)
    for identifier in sorted(identifiers, key=len, reverse=True):
        if identifier.strip():
            text = re.sub(re.escape(normalize(identifier)), "[PERSON]", text, flags=re.I)
    text = EMAIL.sub("[EMAIL]", text)
    text = URL.sub("[URL]", text)  # Includes identifying paths, query strings and fragments.
    return PHONE.sub("[PHONE]", text)


def prepare(message: Message, policy: PrivacyPolicy) -> PreparedMail:
    # Inspect the full input before truncation so a late sensitive marker cannot bypass the gate.
    source = "\n".join(
        [
            *message.headers.values(),
            message.text_body,
            message.html_body,
            *(a.filename or "" for a in message.attachments),
        ]
    )
    source = normalize(source)
    sender = normalize(message.headers.get("from", "")).casefold()
    if any(s.casefold() in sender for s in policy.blocked_senders if s):
        return PreparedMail(message.id, "", True, "sensitive_sender")
    if SENSITIVE.search(source):
        return PreparedMail(message.id, "", True, "sensitive_category")
    names = tuple(
        name
        for key in ("from", "to", "reply-to")
        for name, _ in getaddresses([message.headers[key]] if message.headers.get(key) else [])
        if name
    )
    text = redact(
        "Subject: "
        + message.headers.get("subject", "")
        + "\n"
        + message.text_body
        + "\n"
        + message.html_body,
        policy.personal_identifiers + names,
    )
    return PreparedMail(message.id, text[: policy.max_chars], False, None)
