"""Earliest-deadline-first scheduler with hard interval constraints."""

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta


@dataclass(frozen=True)
class WorkItem:
    id: str
    title: str
    due: datetime
    effort_minutes: int
    priority: int

    def __post_init__(self) -> None:
        if self.due.tzinfo is None or self.due.utcoffset() is None:
            raise ValueError("work_due_must_be_timezone_aware")
        if self.effort_minutes < 1 or not 1 <= self.priority <= 4:
            raise ValueError("invalid_work_item")


@dataclass(frozen=True)
class FixedBlock:
    start: datetime
    end: datetime
    label: str

    def __post_init__(self) -> None:
        if (
            self.start.tzinfo is None
            or self.start.utcoffset() is None
            or self.end.tzinfo is None
            or self.end.utcoffset() is None
            or self.end <= self.start
        ):
            raise ValueError("invalid_fixed_block")


@dataclass(frozen=True)
class ScheduledBlock:
    work_id: str
    title: str
    start: datetime
    end: datetime
    rationale: str


def _overlaps(start: datetime, end: datetime, blocks: list[FixedBlock | ScheduledBlock]) -> bool:
    return any(start < block.end and end > block.start for block in blocks)


def _windows(
    start: datetime, horizon_days: int, work_start: int, work_end: int
) -> Iterator[tuple[datetime, datetime]]:
    for day in range(horizon_days + 1):
        date = (start + timedelta(days=day)).date()
        if date.weekday() >= 5:
            continue
        base = start.replace(
            year=date.year,
            month=date.month,
            day=date.day,
            hour=0,
            minute=0,
            second=0,
            microsecond=0,
        )
        yield base.replace(hour=work_start), base.replace(hour=work_end)


def schedule(
    items: list[WorkItem],
    fixed: list[FixedBlock],
    *,
    start: datetime,
    horizon_days: int = 14,
    work_start: int = 9,
    work_end: int = 17,
    buffer_minutes: int = 15,
) -> list[ScheduledBlock]:
    """Place work greedily; raises when a hard deadline cannot be met."""
    if start.tzinfo is None or start.utcoffset() is None:
        raise ValueError("schedule_start_must_be_timezone_aware")
    if not 0 <= work_start < work_end <= 24 or buffer_minutes < 0 or horizon_days < 0:
        raise ValueError("invalid_schedule_constraints")
    if len({item.id for item in items}) != len(items):
        raise ValueError("duplicate_work_id")
    occupied: list[FixedBlock | ScheduledBlock] = list(fixed)
    result: list[ScheduledBlock] = []
    ordered = sorted(items, key=lambda item: (item.due, -item.priority, item.id))
    for item in ordered:
        placed = None
        for window_start, window_end in _windows(start, horizon_days, work_start, work_end):
            cursor = max(window_start, start)
            while cursor < window_end:
                end = cursor + timedelta(minutes=item.effort_minutes)
                if end > window_end:
                    break
                if end > item.due:
                    break
                if not _overlaps(cursor, end, occupied):
                    placed = (cursor, end)
                    break
                conflicts = [
                    block for block in occupied if cursor < block.end and end > block.start
                ]
                cursor = min(block.end for block in conflicts) + timedelta(minutes=buffer_minutes)
            if placed:
                break
        if placed is None:
            raise ValueError(f"deadline_unschedulable:{item.id}")
        block = ScheduledBlock(
            item.id,
            item.title,
            placed[0],
            placed[1],
            f"Placed {item.title} before its deadline using earliest-deadline-first.",
        )
        result.append(block)
        occupied.append(block)
    return result
