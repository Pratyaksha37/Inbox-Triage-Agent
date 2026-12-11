"""Orchestrate read-only ingestion, hardened extraction, and commitment persistence."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from email.utils import parseaddr

from inbox_agent.integrations.gmail_ingest import GmailIngestor
from inbox_agent.models import Message
from inbox_agent.reader.contracts import Model
from inbox_agent.reader.hardened import HardenedResult, run_hardened
from inbox_agent.store import CommitmentStore
from inbox_agent.trust import AuthenticationEvidence


@dataclass(frozen=True)
class MessageOutcome:
    """Metadata-only record of what happened to one message (never body text)."""

    message_id: str
    sender_address: str
    tier: str
    auth_reason: str
    model_called: bool
    status: str  # completed | quarantined | skipped | manual_review | model_error | deferred
    commitment_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class PipelineReport:
    fetched: int
    processed: int
    skipped_replays: int
    accepted: int
    quarantined: int
    manual_review: int
    model_errors: int
    review_reasons: tuple[str, ...] = ()
    quarantine_reasons: tuple[str, ...] = ()
    outcomes: tuple[MessageOutcome, ...] = ()
    deferred_retries: int = 0


SkipCallback = Callable[[Message, str], None]


@dataclass
class InboxPipeline:
    ingestor: GmailIngestor
    store: CommitmentStore
    model: Model
    timezone: str = "Asia/Kolkata"
    allowed_domains: tuple[str, ...] = ()
    known_senders: tuple[str, ...] = ()
    trusted_receivers: tuple[str, ...] = ()
    owner_sent_thread_ids: frozenset[str] = frozenset()
    authenticated_mailing_lists: frozenset[str] = frozenset()
    trusted_sender_addresses: frozenset[str] = frozenset()
    evidence_for: Callable[[Message], AuthenticationEvidence | None] | None = None
    on_skip: SkipCallback | None = None
    on_retry_cleared: Callable[[str], None] | None = None

    def _messages(self, *, now: datetime, query: str, limit: int) -> list[Message]:
        messages = self.ingestor.fetch(query=query, limit=limit)
        seen = {message.id for message in messages}
        due = [entry for entry in self.store.due_retries(now) if entry["message_id"] not in seen]
        if due:
            retried, gone = self.ingestor.fetch_ids([str(entry["gmail_id"]) for entry in due])
            messages.extend(message for message in retried if message.id not in seen)
            for entry in due:
                if entry["gmail_id"] in gone:
                    # Deleted from Gmail before a retry succeeded: stop retrying, say so.
                    self.store.clear_retry(entry["message_id"])
                    if self.on_retry_cleared is not None:
                        self.on_retry_cleared(entry["message_id"])
        return messages

    def run(
        self, *, now: datetime, query: str = "", limit: int = 100, reprocess: bool = False
    ) -> PipelineReport:
        messages = self._messages(now=now, query=query, limit=limit)
        processed = skipped = accepted = quarantined = manual_review = model_errors = 0
        deferred = 0
        review_reasons: set[str] = set()
        quarantine_reasons: set[str] = set()
        outcomes: list[MessageOutcome] = []
        for message in messages:
            sender = parseaddr(message.headers.get("from", ""))[1]
            if not reprocess and self.store.is_message_processed(message.id):
                skipped += 1
                continue
            retry = self.store.retry_entry(message.id)
            if retry is not None and datetime.fromisoformat(retry["next_attempt_at"]) > now:
                deferred += 1
                outcomes.append(MessageOutcome(message.id, sender, "", "", False, "deferred"))
                continue
            result = run_hardened(
                message,
                self.model,
                now=now,
                timezone=self.timezone,
                evidence=self.evidence_for(message) if self.evidence_for else None,
                allowed_domains=self.allowed_domains,
                known_senders=self.known_senders,
                trusted_receivers=self.trusted_receivers,
                owner_sent_thread_ids=self.owner_sent_thread_ids,
                authenticated_mailing_lists=self.authenticated_mailing_lists,
                trusted_sender=sender.casefold() in self.trusted_sender_addresses,
                allow_unverified_model_calls=False,
            )
            status = result.experiment.status
            if status == "model_error":
                model_errors += 1
                gmail_id = getattr(self.ingestor, "gmail_id_for", lambda _m: "")(message)
                self.store.schedule_retry(
                    message.id,
                    gmail_id=gmail_id or message.id,
                    error=(result.experiment.errors or ["model_error"])[-1],
                    now=now,
                )
                if self.on_skip is not None:
                    self.on_skip(message, "model_error_will_retry")
            if status == "manual_review":
                manual_review += 1
                review_reasons.update(result.flags or ("validation_or_ambiguity",))
                if self.on_skip is not None:
                    self.on_skip(message, "needs_manual_review")
            if result.trust.level == "T0":
                quarantined += max(1, len(result.quarantined))
                quarantine_reasons.add(result.trust.reason_code)
            commitment_ids: list[str] = []
            for commitment in result.accepted:
                record = self.store.upsert(
                    commitment,
                    source_domain=result.trust.sender_domain or "unknown",
                    cause_message_id=message.id,
                )
                self.store.record_source(
                    record.id,
                    sender_address=sender,
                    authentication_status=(
                        "verified" if result.trust.reason_code == "verified" else "unverified"
                    ),
                    authentication_reason=result.trust.reason_code,
                    trust_tier=result.trust.level,
                    importance_reason=",".join(
                        flag
                        for flag in commitment.flags
                        if flag in {"active_thread", "mailing_list"}
                    ),
                    source_message_id=message.id,
                )
                commitment_ids.append(record.id)
                accepted += 1
            if status == "skipped" and self.on_skip is not None:
                self.on_skip(message, "sensitive_not_sent_to_model")
            if status == "completed" and not result.accepted and result.trust.level != "T0":
                if self.on_skip is not None:
                    self.on_skip(message, "no_commitment")
            outcomes.append(
                MessageOutcome(
                    message.id,
                    sender,
                    result.trust.level,
                    result.trust.reason_code,
                    result.experiment.model_calls > 0,
                    status,
                    tuple(commitment_ids),
                )
            )
            if status not in {"model_error", "manual_review"}:
                self.store.mark_message_processed(message.id)
                if retry is not None:
                    self.store.clear_retry(message.id)
                    if self.on_retry_cleared is not None:
                        self.on_retry_cleared(message.id)
                processed += 1
        return PipelineReport(
            len(messages),
            processed,
            skipped,
            accepted,
            quarantined,
            manual_review,
            model_errors,
            tuple(sorted(review_reasons)),
            tuple(sorted(quarantine_reasons)),
            tuple(outcomes),
            deferred,
        )


def summarize_result(result: HardenedResult) -> dict[str, int | str]:
    """Return safe counters for logs; never expose message or model text."""

    return {
        "status": result.experiment.status,
        "accepted": len(result.accepted),
        "quarantined": len(result.quarantined),
        "flags": len(result.flags),
    }
