"""Read-only Gmail ingestion into the existing untrusted-message model."""

import base64
import binascii
from dataclasses import dataclass, field
from email.utils import getaddresses

from inbox_agent.ingest import IngestError, parse_message
from inbox_agent.integrations.google import DefinitelyNotAppliedError, GmailReadonlyClient
from inbox_agent.models import Message
from inbox_agent.trust import AuthenticationEvidence, parse_transport_authentication


def oversized_message_id(gmail_id: str) -> str:
    """Skipped-page key for mail never downloaded (its RFC Message-ID is unknown)."""
    return f"gmail-oversized-{gmail_id}"


def oversized_gmail_id(skipped_id: str) -> str | None:
    prefix = "gmail-oversized-"
    return skipped_id[len(prefix) :] if skipped_id.startswith(prefix) else None


@dataclass
class GmailIngestor:
    client: GmailReadonlyClient
    _evidence: dict[str, AuthenticationEvidence] = field(default_factory=dict, init=False)
    _gmail_ids: dict[str, str] = field(default_factory=dict, init=False)
    # Gmail IDs already known to exceed the response cap: never downloaded again.
    skip_gmail_ids: set[str] = field(default_factory=set)
    # Mail over the cap seen during this fetch: {"id", "sender", "subject"} for the Skipped page.
    oversized: list[dict[str, str]] = field(default_factory=list, init=False)

    def gmail_id_for(self, message: Message) -> str:
        return self._gmail_ids.get(message.id, "")

    def fetch_ids(self, gmail_ids: list[str]) -> tuple[list[Message], list[str]]:
        """Re-read specific messages (model-error retries) even if they left the query window.

        Returns (messages, gone) where ``gone`` lists IDs Gmail no longer has (404).
        """
        result: list[Message] = []
        gone: list[str] = []
        for gmail_id in gmail_ids:
            try:
                message = self._read_one(gmail_id)
            except (ValueError, DefinitelyNotAppliedError) as error:
                if "404" not in str(error):
                    raise
                gone.append(gmail_id)
                continue
            if message is not None:
                result.append(message)
        return result, gone

    def _read_one(self, gmail_id: str) -> Message | None:
        try:
            payload = self.client.read_message(gmail_id)
        except ValueError as error:
            if str(error) != "google_response_too_large":
                raise
            # Usually a large attachment. Skip this one message (listed for the owner)
            # instead of aborting the whole sync.
            headers = self.client.read_message_headers(gmail_id)
            self.oversized.append(
                {
                    "id": oversized_message_id(gmail_id),
                    "sender": getaddresses([headers["from"]])[0][1] if headers["from"] else "",
                    "subject": headers["subject"],
                }
            )
            self.skip_gmail_ids.add(gmail_id)
            return None
        raw = payload.get("raw")
        if not isinstance(raw, str):
            raise ValueError("gmail_raw_message_missing")
        try:
            decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
            message = parse_message(decoded)
            if message.authentication_results:
                trusted = ("mx.google.com", "google.com")
                trusted_headers = [
                    h
                    for h in message.authentication_results
                    if h.split(";", 1)[0].strip() in trusted
                ]
                evidences = [
                    parse_transport_authentication(message.raw_hash, h, trusted_receivers=trusted)
                    for h in trusted_headers
                ]
                top = evidences[0] if evidences else None
                conflicting = len(trusted_headers) > 1 and any(
                    ev is None or ev.dmarc != (top.dmarc if top else None) for ev in evidences
                )
                if top is not None and not conflicting:
                    self._evidence[message.id] = top
        except (ValueError, TypeError, binascii.Error, IngestError):
            raise ValueError("gmail_raw_message_invalid") from None
        self._gmail_ids[message.id] = gmail_id
        return message

    def evidence_for(self, message: Message) -> AuthenticationEvidence | None:
        return self._evidence.get(message.id)

    def authentication_summary(self, messages: list[Message]) -> dict[str, int]:
        headers = sum(bool(message.authentication_results) for message in messages)
        verified = sum(message.id in self._evidence for message in messages)
        return {
            "messages": len(messages),
            "auth_headers_seen": headers,
            "evidence_parsed": verified,
            "unverified": len(messages) - verified,
        }

    def fetch(self, *, query: str = "", limit: int = 100) -> list[Message]:
        if limit < 1 or limit > 1000:
            raise ValueError("gmail_fetch_limit_out_of_range")
        messages: list[Message] = []
        page_token: str | None = None
        while len(messages) < limit:
            response = self.client.list_message_ids(query=query, page_token=page_token)
            entries = response.get("messages", [])
            if not isinstance(entries, list):
                raise ValueError("gmail_messages_response_invalid")
            for entry in entries:
                if len(messages) >= limit:
                    break
                if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
                    raise ValueError("gmail_message_reference_invalid")
                if entry["id"] in self.skip_gmail_ids:
                    continue
                message = self._read_one(entry["id"])
                if message is not None:
                    messages.append(message)
            next_page = response.get("nextPageToken")
            if not isinstance(next_page, str) or not next_page:
                break
            if next_page == page_token:
                raise ValueError("gmail_pagination_stalled")
            page_token = next_page
        return messages

    def fetch_sent_context(self, *, limit: int = 100) -> tuple[frozenset[str], frozenset[str]]:
        """Derive active thread IDs and prior two-way recipient addresses from owner sent mail."""
        sent_messages = self.fetch(query="in:sent", limit=limit)
        thread_ids: set[str] = set()
        recipients: set[str] = set()
        for msg in sent_messages:
            if msg.thread_id:
                thread_ids.add(msg.thread_id)
            for field_name in ("to", "cc"):
                raw_hdr = msg.headers.get(field_name, "")
                if raw_hdr:
                    for _, addr in getaddresses([raw_hdr]):
                        if addr and "@" in addr:
                            recipients.add(addr.strip().casefold())
        return frozenset(thread_ids), frozenset(recipients)
