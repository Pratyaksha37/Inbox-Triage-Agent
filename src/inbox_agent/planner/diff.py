from dataclasses import dataclass
from typing import Any, Literal


@dataclass(frozen=True)
class CalendarEvent:
    event_id: str
    commitment_id: str | None
    title: str
    start: str
    end: str
    etag: str
    managed: bool


@dataclass(frozen=True)
class PlannedAction:
    action_type: Literal["create", "update", "delete_own"]
    tier: Literal[1, 2]
    target: str
    diff: dict[str, Any]
    provenance: tuple[str, ...]
    rationale: str
    previous: dict[str, Any] | None = None


def plan(
    desired: list[CalendarEvent],
    actual: list[CalendarEvent],
    *,
    cancelled: frozenset[str] = frozenset(),
) -> list[PlannedAction]:
    """Diff desired blocks against managed events.

    A managed event whose commitment was cancelled is deleted (only agent-created, mapped events
    reach ``actual``). A commitment that merely failed to schedule is left alone.
    """
    existing = {
        event.commitment_id: event for event in actual if event.managed and event.commitment_id
    }
    actions: list[PlannedAction] = []
    for event in desired:
        if not event.commitment_id:
            raise ValueError("desired_event_requires_commitment")
        current = existing.get(event.commitment_id)
        provenance = (event.commitment_id,)
        desired_fields = {"summary": event.title, "start": event.start, "end": event.end}
        if current is None:
            actions.append(
                PlannedAction(
                    "create",
                    1,
                    event.commitment_id,
                    desired_fields,
                    provenance,
                    "Proposed because no managed calendar event exists.",
                )
            )
        elif (current.title, current.start, current.end) != (event.title, event.start, event.end):
            desired_fields["etag"] = current.etag
            actions.append(
                PlannedAction(
                    "update",
                    2,
                    current.event_id,
                    desired_fields,
                    provenance,
                    "Proposed because the scheduled commitment differs from its managed event.",
                    previous={"summary": current.title, "start": current.start, "end": current.end},
                )
            )
    for commitment_id in sorted(cancelled):
        current = existing.get(commitment_id)
        if current is None:
            continue
        actions.append(
            PlannedAction(
                "delete_own",
                2,
                current.event_id,
                {"etag": current.etag, "summary": current.title},
                (commitment_id,),
                "Proposed because the commitment was cancelled by its sender.",
                previous={"summary": current.title, "start": current.start, "end": current.end},
            )
        )
    return actions
