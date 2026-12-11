"""Deterministic daily plan and overload calculations."""

from dataclasses import dataclass
from datetime import datetime, timedelta

from inbox_agent.scheduler import ScheduledBlock, WorkItem


@dataclass(frozen=True)
class DailyPlan:
    generated_at: datetime
    blocks: tuple[ScheduledBlock, ...]
    due_soon: tuple[str, ...]
    at_risk: tuple[str, ...]
    effort_minutes: int
    available_minutes: int
    overload: bool
    rationale: tuple[str, ...]


def build_daily_plan(
    items: list[WorkItem],
    blocks: list[ScheduledBlock],
    *,
    now: datetime,
    horizon_days: int = 7,
    work_hours_per_day: int = 8,
) -> DailyPlan:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("plan_time_must_be_timezone_aware")
    if horizon_days not in (7, 14) or work_hours_per_day < 1 or work_hours_per_day > 24:
        raise ValueError("invalid_plan_horizon")
    cutoff = now + timedelta(days=horizon_days)
    due = tuple(item.id for item in items if now <= item.due <= cutoff)
    scheduled_ids = {block.work_id for block in blocks if now <= block.start <= cutoff}
    at_risk = tuple(
        item.id for item in items if now <= item.due <= cutoff and item.id not in scheduled_ids
    )
    effort = sum(item.effort_minutes for item in items if now <= item.due <= cutoff)
    available = sum(
        work_hours_per_day * 60
        for day in range(horizon_days)
        if (now + timedelta(days=day)).weekday() < 5
    )
    rationale = tuple(
        f"{item.title} is due by {item.due.isoformat()}." for item in items if item.id in due
    )
    if at_risk:
        rationale += ("Some commitments are due in the horizon without a scheduled work block.",)
    if effort > available:
        rationale += ("Committed effort exceeds available working time.",)
    return DailyPlan(
        now,
        tuple(blocks),
        due,
        at_risk,
        effort,
        available,
        effort > available or bool(at_risk),
        rationale,
    )
