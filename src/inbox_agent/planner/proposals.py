"""Turn scheduled calendar diffs into explicit approval proposals."""

from inbox_agent.approval import Approval, ApprovalQueue
from inbox_agent.planner.diff import CalendarEvent, plan
from inbox_agent.planner.service import StorePlan
from inbox_agent.store import CommitmentStore


def propose_calendar_actions(
    queue: ApprovalQueue,
    store_plan: StorePlan,
    *,
    actual: list[CalendarEvent] | None = None,
    store: CommitmentStore | None = None,
) -> list[Approval]:
    items = {item.id: item for item in store_plan.items}
    desired = [
        CalendarEvent(
            block.work_id,
            block.work_id,
            items[block.work_id].title,
            block.start.isoformat(),
            block.end.isoformat(),
            "",
            False,
        )
        for block in store_plan.blocks
        if block.work_id in items
    ]
    cancelled = (
        frozenset(record.id for record in store.list() if record.status == "cancelled")
        if store is not None
        else frozenset()
    )
    approvals: list[Approval] = []
    for action in plan(desired, actual or [], cancelled=cancelled):
        if queue.is_suppressed_after_undo(action.action_type, action.target, action.diff):
            continue
        source = store.source_for(action.provenance[0]) if store is not None else None
        record = store.get(action.provenance[0]) if store is not None else None
        approvals.append(
            queue.propose(
                action_type=action.action_type,
                tier=action.tier,
                target=action.target,
                diff=action.diff,
                provenance=action.provenance,
                rationale=action.rationale,
                sender_address=source["sender_address"] if source else "",
                authentication_status=source["authentication_status"] if source else "unknown",
                authentication_reason=source["authentication_reason"] if source else "other",
                trust_tier=source["trust_tier"] if source else "T0",
                importance_reason=source["importance_reason"] if source else "",
                source_message_ids=record.source_message_ids if record else (),
                scheduler_rationale=next(
                    (
                        block.rationale
                        for block in store_plan.blocks
                        if block.work_id == action.provenance[0]
                    ),
                    "",
                ),
                previous_diff=action.previous,
            )
        )
    return approvals
