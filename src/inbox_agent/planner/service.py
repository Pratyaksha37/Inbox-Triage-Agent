"""Build deterministic schedules from persisted commitment records."""

from dataclasses import dataclass
from datetime import datetime

from inbox_agent.planner.daily import DailyPlan, build_daily_plan
from inbox_agent.scheduler import FixedBlock, ScheduledBlock, WorkItem, schedule
from inbox_agent.store import CommitmentRecord, CommitmentStore


@dataclass(frozen=True)
class StorePlan:
    items: tuple[WorkItem, ...]
    blocks: tuple[ScheduledBlock, ...]
    daily: DailyPlan


def records_to_work_items(records: list[CommitmentRecord]) -> list[WorkItem]:
    items: list[WorkItem] = []
    for record in records:
        overrides = record.owner_overrides
        if overrides.get("status") in {"cancelled", "canceled"} or record.status == "cancelled":
            continue
        due_value = overrides.get("due", record.due) or overrides.get("start", record.start)
        if not isinstance(due_value, str):
            continue
        try:
            due = datetime.fromisoformat(due_value)
            title = overrides.get("title", record.title)
            effort = overrides.get("duration_estimate", record.duration_estimate)
            priority = overrides.get("priority", record.priority)
            if (
                not isinstance(title, str)
                or not isinstance(effort, int)
                or not isinstance(priority, int)
            ):
                continue
            items.append(WorkItem(record.id, title, due, effort, priority))
        except (TypeError, ValueError):
            continue
    return items


def build_store_plan(
    store: CommitmentStore,
    *,
    now: datetime,
    horizon_days: int = 7,
    fixed: list[FixedBlock] | None = None,
    work_start: int = 9,
    work_end: int = 17,
    buffer_minutes: int = 15,
    keep: dict[str, tuple[datetime, datetime]] | None = None,
) -> StorePlan:
    """Plan around fixed blocks. ``keep`` holds the slots of existing agent events.

    An existing slot is kept while its commitment is unchanged since the event was written and the
    slot is still valid (ends by the deadline, no overlap with the owner's busy time). This stops a
    later sync from moving every event just because "now" moved, which would churn the calendar
    and burn write caps.
    """
    records = store.list()
    items = records_to_work_items(records)
    occupied: list[FixedBlock] = list(fixed or [])
    blocks: list[ScheduledBlock] = []
    kept: set[str] = set()
    # An event with a stated time is written at that time, not as a work block. It may overlap
    # the owner's own appointments; the write policy then sends it to the approval lane.
    for record in records:
        if record.kind != "event" or record.id not in {item.id for item in items}:
            continue
        overrides = record.owner_overrides
        start_raw = overrides.get("start", record.start)
        end_raw = overrides.get("end", record.end)
        try:
            begins = datetime.fromisoformat(str(start_raw))
            ends = datetime.fromisoformat(str(end_raw))
        except ValueError:
            continue
        if begins.tzinfo is None or ends <= begins or ends <= now:
            continue
        title = str(overrides.get("title", record.title))
        blocks.append(ScheduledBlock(record.id, title, begins, ends, "Event time from the email."))
        occupied.append(FixedBlock(begins, ends, title))
        kept.add(record.id)
    for item in items:
        if item.id in kept:
            continue
        slot = (keep or {}).get(item.id)
        if slot is None or store.changed_since_written(item.id):
            continue
        begins, ends = slot
        if ends <= item.due and not any(begins < b.end and ends > b.start for b in occupied):
            blocks.append(
                ScheduledBlock(
                    item.id, item.title, begins, ends, "Kept its existing calendar slot."
                )
            )
            occupied.append(FixedBlock(begins, ends, item.title))
            kept.add(item.id)
    # Try each item in scheduler order; unschedulable items remain visible as at-risk.
    for item in sorted(items, key=lambda value: (value.due, -value.priority, value.id)):
        if item.id in kept:
            continue
        try:
            result = schedule(
                [item],
                occupied,
                start=now,
                horizon_days=max(horizon_days, 1),
                work_start=work_start,
                work_end=work_end,
                buffer_minutes=buffer_minutes,
            )
        except ValueError as error:
            if not str(error).startswith("deadline_unschedulable:"):
                raise
            continue
        block = result[0]
        blocks.append(block)
        occupied.append(FixedBlock(block.start, block.end, block.title))
    daily = build_daily_plan(items, blocks, now=now, horizon_days=horizon_days)
    return StorePlan(tuple(items), tuple(blocks), daily)
