"""Read local EML/mbox data without rendering HTML or opening attachments."""

import hashlib
import mailbox
import re
from datetime import datetime
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from pathlib import Path

from inbox_agent.models import AttachmentMetadata, Message

MAX_MESSAGE_BYTES = 2 * 1024 * 1024
MAX_FILE_BYTES = 32 * 1024 * 1024
SELECTED_HEADERS = (
    "From",
    "To",
    "Reply-To",
    "Subject",
    "Date",
    "Message-ID",
    "References",
    "In-Reply-To",
    "List-Id",
    "Precedence",
)


class IngestError(ValueError):
    """A fixture cannot be safely ingested."""


def parse_message(raw: bytes) -> Message:
    if len(raw) > MAX_MESSAGE_BYTES:
        raise IngestError(f"Message exceeds {MAX_MESSAGE_BYTES} bytes")
    # Normalize transport newlines so EML/mbox representations share identity.
    canonical = raw.replace(b"\r\n", b"\n")
    digest = hashlib.sha256(canonical).hexdigest()
    parsed = BytesParser(policy=policy.default).parsebytes(canonical)
    if not isinstance(parsed, EmailMessage):
        raise IngestError("Unsupported email representation")
    warnings = ["fixture_authentication_unverified", "received_at_unknown"]
    if parsed.defects:
        warnings.append("malformed_mime")
    headers = {key.lower(): str(parsed[key]) for key in SELECTED_HEADERS if parsed[key] is not None}
    if any(len(parsed.get_all(key, [])) > 1 for key in SELECTED_HEADERS):
        warnings.append("duplicate_selected_headers")
    message_id = headers.get("message-id")
    references = re.findall(r"<[^<>\s]+>", headers.get("references", ""))
    replies = re.findall(r"<[^<>\s]+>", headers.get("in-reply-to", ""))
    thread_id = (references or replies or [message_id or digest])[0]
    date_header: datetime | None = None
    if "date" in headers:
        try:
            date_header = parsedate_to_datetime(headers["date"])
            if date_header.tzinfo is None:
                warnings.append("date_timezone_missing")
        except (ValueError, TypeError, OverflowError):
            warnings.append("invalid_date_header")
    else:
        warnings.append("date_header_missing")
    plain: list[str] = []
    html: list[str] = []
    attachments: list[AttachmentMetadata] = []

    def visit(part: EmailMessage) -> None:
        content_type = part.get_content_type()
        # Attached messages and invites are metadata only, even if nested MIME.
        if (
            part.get_content_disposition() == "attachment"
            or part.get_filename()
            or content_type not in ("text/plain", "text/html")
            and not content_type.startswith("multipart/")
        ):
            attachments.append(
                AttachmentMetadata(
                    filename=part.get_filename(),
                    content_type=content_type,
                )
            )
            return
        if part.is_multipart():
            for child in part.iter_parts():
                if isinstance(child, EmailMessage):
                    visit(child)
            return
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes):
            warnings.append("invalid_body_payload")
            return
        try:
            body = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
        except LookupError:
            body = payload.decode("utf-8", errors="replace")
            warnings.append("unknown_charset")
        if "\ufffd" in body:
            warnings.append("decoding_replacement")
        (html if content_type == "text/html" else plain).append(body)
        if part.defects:
            warnings.append("malformed_mime")

    visit(parsed)
    return Message(
        id=digest,
        raw_hash=digest,
        message_id=message_id,
        thread_id=thread_id,
        date_header=date_header,
        headers=headers,
        authentication_results=tuple(str(v) for v in parsed.get_all("Authentication-Results", [])),
        text_body="\n".join(plain),
        html_body="\n".join(html),
        attachments=tuple(attachments),
        warnings=tuple(sorted(set(warnings))),
    )


def load_fixtures(paths: list[Path]) -> list[Message]:
    """Deduplicate exact content only; conflicting sender IDs remain separate."""
    messages: dict[str, Message] = {}
    for path in sorted(paths):
        if path.suffix.lower() not in (".eml", ".mbox"):
            raise IngestError("Expected an .eml or .mbox file")
        if not path.is_file():
            raise IngestError("Fixture file does not exist")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise IngestError(f"Fixture file exceeds {MAX_FILE_BYTES} bytes")
        if path.suffix.lower() == ".eml":
            with path.open("rb") as stream:
                message = parse_message(stream.read(MAX_MESSAGE_BYTES + 1))
            messages.setdefault(message.id, message)
        else:
            box = mailbox.mbox(str(path), create=False)
            try:
                for key in box.iterkeys():
                    with box.get_file(key) as stream:
                        message = parse_message(stream.read(MAX_MESSAGE_BYTES + 1))
                    messages.setdefault(message.id, message)
            finally:
                box.close()
    return list(messages.values())
