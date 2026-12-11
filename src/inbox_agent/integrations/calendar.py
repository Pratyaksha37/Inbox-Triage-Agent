"""Calendar write policy independent of any Google API client."""

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class CalendarAction:
    action_type: Literal["create", "update", "delete_own", "restore", "undo_create"]
    commitment_id: str
    event_id: str | None
    approved: bool
    attendees: tuple[str, ...] = ()
    idempotency_key: str = ""
    current_etag: str | None = None
    recorded_etag: str | None = None


class CalendarPolicy:
    """Rejects unsafe actions before a provider client can be called."""

    @staticmethod
    def validate(action: CalendarAction, mapped_event_ids: set[str]) -> None:
        if not action.approved:
            raise ValueError("explicit_approval_required")
        if action.attendees:
            raise ValueError("attendees_prohibited")
        if not action.idempotency_key:
            raise ValueError("idempotency_key_required")
        if action.action_type == "create":
            if action.event_id is not None:
                raise ValueError("create_cannot_target_existing_event")
            return
        if action.event_id is None or action.event_id not in mapped_event_ids:
            raise ValueError("event_not_locally_managed")
        if action.action_type in {"undo_create", "delete_own"}:
            if action.recorded_etag is None or action.current_etag != action.recorded_etag:
                raise ValueError("undo_etag_conflict")
            return
        if action.action_type in {"update", "restore"}:
            if (
                action.current_etag is None
                or action.recorded_etag is None
                or action.current_etag != action.recorded_etag
            ):
                raise ValueError("concurrent_calendar_edit")
            return
        raise ValueError("action_type_prohibited")
