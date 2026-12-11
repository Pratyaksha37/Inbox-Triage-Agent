import hashlib
import json
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from inbox_agent.storage import private_database


@dataclass(frozen=True)
class Approval:
    id: str
    action_type: str
    tier: int
    target: str
    diff: dict[str, Any]
    provenance: tuple[str, ...]
    rationale: str
    state: Literal[
        "proposed",
        "approved",
        "executing",
        "unknown",
        "rejected",
        "expired",
        "stale",
        "executed",
        "undone",
    ]
    expires_at: datetime
    payload_hash: str
    sender_address: str
    authentication_status: str
    authentication_reason: str
    trust_tier: str
    importance_reason: str
    source_message_ids: tuple[str, ...]
    scheduler_rationale: str
    previous_diff: dict[str, Any] | None = None
    current_event: dict[str, Any] | None = None


@dataclass(frozen=True)
class QuarantineRecord:
    id: str
    sender_address: str
    authentication_status: str
    authentication_reason: str
    authenticated_domain: str
    source_message_id: str
    created_at: datetime


class ApprovalQueue:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db = private_database(path, check_same_thread=False)
        self._lock = threading.RLock()
        self.db.row_factory = sqlite3.Row
        path.touch(mode=0o600, exist_ok=True)
        path.chmod(0o600)
        self.db.execute("""CREATE TABLE IF NOT EXISTS approvals(
            id TEXT PRIMARY KEY, action_type TEXT, tier INTEGER, target TEXT, diff TEXT,
            provenance TEXT, rationale TEXT, state TEXT, expires_at TEXT,
            created_at TEXT NOT NULL, decision_at TEXT, payload_hash TEXT NOT NULL DEFAULT '',
            sender_address TEXT NOT NULL DEFAULT '', authentication_status TEXT NOT NULL DEFAULT '',
            authentication_reason TEXT NOT NULL DEFAULT 'other',
            trust_tier TEXT NOT NULL DEFAULT 'T0',
            importance_reason TEXT NOT NULL DEFAULT '',
            source_message_ids TEXT NOT NULL DEFAULT '[]',
            scheduler_rationale TEXT NOT NULL DEFAULT '')""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS quarantine(
            id TEXT PRIMARY KEY, sender_address TEXT NOT NULL,
            authentication_status TEXT NOT NULL, authentication_reason TEXT NOT NULL,
            authenticated_domain TEXT NOT NULL, source_message_id TEXT NOT NULL,
            created_at TEXT NOT NULL)""")
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(approvals)")}
        if "payload_hash" not in columns:
            self.db.execute(
                "ALTER TABLE approvals ADD COLUMN payload_hash TEXT NOT NULL DEFAULT ''"
            )
        for name, definition in (
            ("sender_address", "TEXT NOT NULL DEFAULT ''"),
            ("authentication_status", "TEXT NOT NULL DEFAULT ''"),
            ("authentication_reason", "TEXT NOT NULL DEFAULT 'other'"),
            ("trust_tier", "TEXT NOT NULL DEFAULT 'T0'"),
            ("importance_reason", "TEXT NOT NULL DEFAULT ''"),
            ("source_message_ids", "TEXT NOT NULL DEFAULT '[]'"),
            ("scheduler_rationale", "TEXT NOT NULL DEFAULT ''"),
            ("previous_diff", "TEXT"),
            ("current_event", "TEXT"),
        ):
            if name not in columns:
                self.db.execute(f"ALTER TABLE approvals ADD COLUMN {name} {definition}")
        self.db.execute("""CREATE TABLE IF NOT EXISTS undo_suppressions(
            fingerprint TEXT PRIMARY KEY,
            target TEXT NOT NULL,
            suppressed_at TEXT NOT NULL
        )""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS activity_feed(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            sender_address TEXT NOT NULL DEFAULT '',
            authenticated_domain TEXT NOT NULL DEFAULT '',
            authentication_status TEXT NOT NULL DEFAULT 'unknown',
            rationale TEXT NOT NULL DEFAULT '',
            confidence REAL NOT NULL DEFAULT 0.0,
            lane TEXT NOT NULL DEFAULT 'approval',
            approval_id TEXT NOT NULL DEFAULT ''
        )""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS skipped_messages(
            id TEXT PRIMARY KEY,
            sender TEXT NOT NULL,
            date TEXT NOT NULL,
            reason TEXT NOT NULL,
            subject TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS ui_labels(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_id TEXT NOT NULL,
            label TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS calendar_write_reservations(
            operation_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            day TEXT NOT NULL
        )""")
        self.db.commit()

    def close(self) -> None:
        self.db.close()

    def propose(
        self,
        *,
        action_type: str,
        tier: int,
        target: str,
        diff: dict[str, Any],
        provenance: tuple[str, ...],
        rationale: str,
        sender_address: str = "",
        authentication_status: str = "unknown",
        authentication_reason: str = "other",
        trust_tier: str = "T0",
        importance_reason: str = "",
        source_message_ids: tuple[str, ...] = (),
        scheduler_rationale: str = "",
        previous_diff: dict[str, Any] | None = None,
        ttl: timedelta = timedelta(days=2),
    ) -> Approval:
        if tier not in (1, 2):
            raise ValueError("only_tier_1_and_2_actions_are_proposable")
        if not target or not provenance or not rationale or ttl <= timedelta(0):
            raise ValueError("invalid_approval_proposal")
        with self._lock:
            fingerprint = self._undo_fingerprint(action_type, target, diff)
            if self.db.execute(
                "SELECT 1 FROM undo_suppressions WHERE fingerprint=?", (fingerprint,)
            ).fetchone():
                raise ValueError("suppressed_after_undo")
            existing_rows = self.db.execute(
                "SELECT * FROM approvals WHERE state='proposed' AND action_type=? AND target=?",
                (action_type, target),
            )
            superseded: list[str] = []
            for row in existing_rows.fetchall():
                if (
                    json.loads(row["diff"]) == diff
                    and tuple(json.loads(row["provenance"])) == provenance
                ):
                    return self._record(row)
                superseded.append(row["id"])
            # A newer plan for the same target replaces an older pending one (no pile-up).
            for old_id in superseded:
                self.db.execute(
                    "UPDATE approvals SET state='expired', decision_at=? WHERE id=? "
                    "AND state='proposed'",
                    (datetime.now().astimezone().isoformat(), old_id),
                )
            now = datetime.now().astimezone()
            expires = now + ttl
            payload_hash = self.payload_hash(
                action_type,
                tier,
                target,
                diff,
                provenance,
                rationale,
                sender_address,
                authentication_status,
                authentication_reason,
                trust_tier,
                importance_reason,
                source_message_ids,
                scheduler_rationale,
            )
            identifier = hashlib.sha256(
                f"{payload_hash}|{expires.isoformat()}".encode()
            ).hexdigest()[:24]
            self.db.execute(
                """INSERT OR IGNORE INTO approvals(
               id,action_type,tier,target,diff,provenance,rationale,state,expires_at,created_at,decision_at,payload_hash,
               sender_address,authentication_status,authentication_reason,trust_tier,importance_reason,source_message_ids,scheduler_rationale,previous_diff
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    identifier,
                    action_type,
                    tier,
                    target,
                    json.dumps(diff, sort_keys=True),
                    json.dumps(provenance),
                    rationale,
                    "proposed",
                    expires.isoformat(),
                    now.isoformat(),
                    None,
                    payload_hash,
                    sender_address,
                    authentication_status,
                    authentication_reason,
                    trust_tier,
                    importance_reason,
                    json.dumps(source_message_ids),
                    scheduler_rationale,
                    json.dumps(previous_diff, sort_keys=True)
                    if previous_diff is not None
                    else None,
                ),
            )
            self.db.commit()
            return self.get(identifier)  # type: ignore[return-value]

    def propose_undo(
        self,
        original_approval_id: str,
        *,
        event_id: str,
        etag: str,
        summary: str = "",
    ) -> Approval:
        original = self.get(original_approval_id)
        if (
            original is None
            or original.state != "executed"
            or original.action_type not in {"create", "update"}
        ):
            raise ValueError("executed_action_required")
        if not event_id or not etag:
            raise ValueError("undo_event_version_required")
        action_type = "undo_delete" if original.action_type == "create" else "restore"
        diff = (
            {"etag": etag, "summary": summary, "original_approval_id": original.id}
            if action_type == "undo_delete"
            else {
                **(original.previous_diff or {}),
                "etag": etag,
                "original_approval_id": original.id,
            }
        )
        if action_type == "restore" and original.previous_diff is None:
            raise ValueError("previous_values_missing")
        return self.propose(
            action_type=action_type,
            tier=2,
            target=event_id,
            diff=diff,
            provenance=original.provenance,
            rationale=f"Undo approved action {original.id} on mapped event {event_id}.",
            sender_address=original.sender_address,
            authentication_status=original.authentication_status,
            authentication_reason=original.authentication_reason,
            trust_tier=original.trust_tier,
            importance_reason=original.importance_reason,
            source_message_ids=original.source_message_ids,
            scheduler_rationale=original.scheduler_rationale,
        )

    def get(self, approval_id: str) -> Approval | None:
        with self._lock:
            row = self.db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if row is None:
                return None
            approval = self._record(row)
            if approval.state == "proposed" and approval.expires_at <= datetime.now().astimezone():
                self.db.execute(
                    "UPDATE approvals SET state='expired', decision_at=? WHERE id=?",
                    (datetime.now().astimezone().isoformat(), approval_id),
                )
                self.db.commit()
                return self.get(approval_id)
            return approval

    def list_pending(self) -> list[Approval]:
        with self._lock:
            rows = self.db.execute(
                "SELECT id FROM approvals WHERE state='proposed' ORDER BY created_at"
            )
            result = []
            for row in rows:
                approval = self.get(row[0])
                if approval is not None:
                    result.append(approval)
            return result

    def decide(self, approval_id: str, decision: Literal["approve", "reject"]) -> Approval:
        approval = self.get(approval_id)
        if approval is None:
            raise ValueError("approval_not_found")
        if approval.state != "proposed":
            raise ValueError("approval_not_pending")
        state = "approved" if decision == "approve" else "rejected"
        self.db.execute(
            "UPDATE approvals SET state=?, decision_at=? WHERE id=?",
            (state, datetime.now().astimezone().isoformat(), approval_id),
        )
        self.db.commit()
        return self.get(approval_id)  # type: ignore[return-value]

    def mark_executed(self, approval_id: str) -> Approval:
        approval = self.get(approval_id)
        if approval is None or approval.state not in {"approved", "executing", "unknown"}:
            raise ValueError("approved_action_required")
        self.db.execute(
            "UPDATE approvals SET state='executed', decision_at=? WHERE id=?",
            (datetime.now().astimezone().isoformat(), approval_id),
        )
        self.db.commit()
        return self.get(approval_id)  # type: ignore[return-value]

    def mark_undone(self, approval_id: str) -> Approval:
        with self._lock:
            approval = self.get(approval_id)
            if approval is None or approval.state != "executed":
                raise ValueError("executed_action_required")
            now = datetime.now().astimezone().isoformat()
            self.db.execute(
                "UPDATE approvals SET state='undone', decision_at=? WHERE id=?",
                (now, approval_id),
            )
            fingerprint = self._undo_fingerprint(
                approval.action_type, approval.target, approval.diff
            )
            self.db.execute(
                "INSERT OR REPLACE INTO undo_suppressions(fingerprint, target, suppressed_at) "
                "VALUES(?,?,?)",
                (fingerprint, approval.target, now),
            )
            self.db.commit()
            return self.get(approval_id)  # type: ignore[return-value]

    def mark_unknown(self, approval_id: str) -> Approval:
        with self._lock:
            cursor = self.db.execute(
                "UPDATE approvals SET state='unknown', decision_at=? "
                "WHERE id=? AND state IN ('approved','executing')",
                (datetime.now().astimezone().isoformat(), approval_id),
            )
            self.db.commit()
            if cursor.rowcount != 1:
                raise ValueError("approval_not_executable")
            return self.get(approval_id)  # type: ignore[return-value]

    def _reserve_write_in_transaction(
        self, operation_id: str, *, run_id: str, per_run_cap: int, per_day_cap: int
    ) -> None:
        day = datetime.now().astimezone().date().isoformat()
        run_count = self.db.execute(
            "SELECT COUNT(*) FROM calendar_write_reservations WHERE run_id=?", (run_id,)
        ).fetchone()[0]
        day_count = self.db.execute(
            "SELECT COUNT(*) FROM calendar_write_reservations WHERE day=?", (day,)
        ).fetchone()[0]
        if run_count >= per_run_cap:
            raise ValueError("per_run_write_cap_exceeded")
        if day_count >= per_day_cap:
            raise ValueError("per_day_write_cap_exceeded")
        self.db.execute(
            "INSERT INTO calendar_write_reservations(operation_id,run_id,day) VALUES(?,?,?)",
            (operation_id, run_id, day),
        )

    def reserve_batch(
        self, operation_id: str, *, run_id: str, per_run_cap: int, per_day_cap: int
    ) -> None:
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self._reserve_write_in_transaction(
                    operation_id,
                    run_id=run_id,
                    per_run_cap=per_run_cap,
                    per_day_cap=per_day_cap,
                )
                self.db.commit()
            except Exception:
                self.db.rollback()
                raise

    def release_batch(self, operation_id: str) -> None:
        with self._lock:
            self.db.execute(
                "DELETE FROM calendar_write_reservations WHERE operation_id=?", (operation_id,)
            )
            self.db.commit()

    def claim_for_execution(
        self,
        approval_id: str,
        *,
        run_id: str | None = None,
        per_run_cap: int = 20,
        per_day_cap: int = 25,
    ) -> Approval:
        with self._lock:
            now = datetime.now().astimezone().isoformat()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                cursor = self.db.execute(
                    "UPDATE approvals SET state='executing', decision_at=? "
                    "WHERE id=? AND state='approved'",
                    (now, approval_id),
                )
                if cursor.rowcount != 1:
                    raise ValueError("approved_action_required")
                if run_id is not None:
                    self._reserve_write_in_transaction(
                        approval_id,
                        run_id=run_id,
                        per_run_cap=per_run_cap,
                        per_day_cap=per_day_cap,
                    )
                self.db.commit()
            except Exception:
                self.db.rollback()
                raise
            return self.get(approval_id)  # type: ignore[return-value]

    def release_execution(self, approval_id: str) -> Approval:
        with self._lock:
            self.db.execute(
                "UPDATE approvals SET state='approved' "
                "WHERE id=? AND state IN ('executing','unknown')",
                (approval_id,),
            )
            self.db.execute(
                "DELETE FROM calendar_write_reservations WHERE operation_id=?", (approval_id,)
            )
            self.db.commit()
            return self.get(approval_id)  # type: ignore[return-value]

    def mark_stale(
        self, approval_id: str, *, current_event: dict[str, Any] | None = None
    ) -> Approval:
        with self._lock:
            cursor = self.db.execute(
                "UPDATE approvals SET state='stale', decision_at=?, current_event=? "
                "WHERE id=? AND state IN ('approved','executing','unknown','executed')",
                (
                    datetime.now().astimezone().isoformat(),
                    json.dumps(current_event, sort_keys=True)
                    if current_event is not None
                    else None,
                    approval_id,
                ),
            )
            self.db.commit()
            if cursor.rowcount != 1:
                raise ValueError("approval_not_executable")
            return self.get(approval_id)  # type: ignore[return-value]

    def is_suppressed_after_undo(self, action_type: str, target: str, diff: dict[str, Any]) -> bool:
        fingerprint = self._undo_fingerprint(action_type, target, diff)
        return bool(
            self.db.execute(
                "SELECT 1 FROM undo_suppressions WHERE fingerprint=?", (fingerprint,)
            ).fetchone()
        )

    @staticmethod
    def _undo_fingerprint(action_type: str, target: str, diff: dict[str, Any]) -> str:
        comparable = {k: v for k, v in diff.items() if k != "etag"}
        raw = json.dumps([action_type, target, comparable], sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode()).hexdigest()

    def list_stale(self) -> list[Approval]:
        with self._lock:
            rows = self.db.execute(
                "SELECT id FROM approvals WHERE state='stale' ORDER BY decision_at"
            )
            return [approval for row in rows if (approval := self.get(row[0])) is not None]

    def record_quarantine(
        self,
        *,
        sender_address: str,
        authentication_status: str,
        authentication_reason: str,
        authenticated_domain: str,
        source_message_id: str,
    ) -> QuarantineRecord:
        if not sender_address or not source_message_id:
            raise ValueError("quarantine_fields_required")
        now = datetime.now().astimezone()
        identifier = hashlib.sha256(
            f"{sender_address.casefold()}|{source_message_id}".encode()
        ).hexdigest()[:24]
        with self._lock:
            self.db.execute(
                "INSERT OR REPLACE INTO quarantine VALUES(?,?,?,?,?,?,?)",
                (
                    identifier,
                    sender_address,
                    authentication_status,
                    authentication_reason,
                    authenticated_domain,
                    source_message_id,
                    now.isoformat(),
                ),
            )
            self.db.commit()
        return self.get_quarantine(identifier)  # type: ignore[return-value]

    def get_quarantine(self, quarantine_id: str) -> QuarantineRecord | None:
        row = self.db.execute("SELECT * FROM quarantine WHERE id=?", (quarantine_id,)).fetchone()
        if row is None:
            return None
        return QuarantineRecord(
            row["id"],
            row["sender_address"],
            row["authentication_status"],
            row["authentication_reason"],
            row["authenticated_domain"],
            row["source_message_id"],
            datetime.fromisoformat(row["created_at"]),
        )

    def list_quarantine(self) -> list[QuarantineRecord]:
        rows = self.db.execute("SELECT id FROM quarantine ORDER BY created_at DESC")
        return [record for row in rows if (record := self.get_quarantine(row[0])) is not None]

    def record_activity(
        self,
        *,
        action: str,
        target: str,
        sender_address: str = "",
        authenticated_domain: str = "",
        authentication_status: str = "unknown",
        rationale: str = "",
        confidence: float = 0.0,
        lane: str = "approval",
        approval_id: str = "",
    ) -> None:
        with self._lock:
            self.db.execute(
                """INSERT INTO activity_feed(
                    created_at, action, target, sender_address, authenticated_domain,
                    authentication_status, rationale, confidence, lane, approval_id
                ) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (
                    datetime.now().astimezone().isoformat(),
                    action,
                    target,
                    sender_address,
                    authenticated_domain,
                    authentication_status,
                    rationale,
                    confidence,
                    lane,
                    approval_id,
                ),
            )
            self.db.commit()

    def list_activity(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.db.execute("SELECT * FROM activity_feed ORDER BY id DESC").fetchall()
            return [dict(row) for row in rows]

    def record_skipped(
        self, *, message_id: str, sender: str, date: str, reason: str, subject: str
    ) -> None:
        truncated_subject = " ".join(subject.split())[:120]
        with self._lock:
            self.db.execute(
                "INSERT OR REPLACE INTO skipped_messages"
                "(id, sender, date, reason, subject, created_at) VALUES(?,?,?,?,?,?)",
                (
                    message_id,
                    sender[:160],
                    date[:64],
                    reason[:64],
                    truncated_subject,
                    datetime.now().astimezone().isoformat(),
                ),
            )
            self.db.commit()

    def clear_skipped(self, message_id: str) -> None:
        with self._lock:
            self.db.execute("DELETE FROM skipped_messages WHERE id=?", (message_id,))
            self.db.commit()

    def has_unresolved_outcomes(self) -> bool:
        """True while any write is in state 'unknown' (ambiguous and not reconciled)."""
        with self._lock:
            row = self.db.execute("SELECT 1 FROM approvals WHERE state='unknown' LIMIT 1")
            return row.fetchone() is not None

    def list_skipped(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM skipped_messages ORDER BY created_at DESC"
            ).fetchall()
            return [dict(row) for row in rows]

    def record_label(self, *, source_id: str, label: str) -> None:
        if label not in {"correct", "wrong_commitment", "wrong_time", "missed_something"}:
            raise ValueError("invalid_feedback_label")
        with self._lock:
            self.db.execute(
                "INSERT INTO ui_labels(source_id, label, created_at) VALUES(?,?,?)",
                (source_id, label, datetime.now().astimezone().isoformat()),
            )
            self.db.commit()

    def list_labels(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.db.execute("SELECT * FROM ui_labels ORDER BY id DESC").fetchall()
            return [dict(row) for row in rows]

    @staticmethod
    def payload_hash(
        action_type: str,
        tier: int,
        target: str,
        diff: dict[str, Any],
        provenance: tuple[str, ...],
        rationale: str,
        sender_address: str = "",
        authentication_status: str = "unknown",
        authentication_reason: str = "other",
        trust_tier: str = "T0",
        importance_reason: str = "",
        source_message_ids: tuple[str, ...] = (),
        scheduler_rationale: str = "",
    ) -> str:
        canonical = json.dumps(
            [
                action_type,
                tier,
                target,
                diff,
                provenance,
                rationale,
                sender_address,
                authentication_status,
                authentication_reason,
                trust_tier,
                importance_reason,
                source_message_ids,
                scheduler_rationale,
            ],
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode()).hexdigest()

    def payload_matches(self, approval: Approval) -> bool:
        return approval.payload_hash == self.payload_hash(
            approval.action_type,
            approval.tier,
            approval.target,
            approval.diff,
            approval.provenance,
            approval.rationale,
            approval.sender_address,
            approval.authentication_status,
            approval.authentication_reason,
            approval.trust_tier,
            approval.importance_reason,
            approval.source_message_ids,
            approval.scheduler_rationale,
        )

    @staticmethod
    def _record(row: sqlite3.Row) -> Approval:
        return Approval(
            row["id"],
            row["action_type"],
            row["tier"],
            row["target"],
            json.loads(row["diff"]),
            tuple(json.loads(row["provenance"])),
            row["rationale"],
            row["state"],
            datetime.fromisoformat(row["expires_at"]),
            # R9: never recompute a missing hash; an empty hash fails payload_matches.
            row["payload_hash"],
            row["sender_address"],
            row["authentication_status"],
            row["authentication_reason"],
            row["trust_tier"],
            row["importance_reason"],
            tuple(json.loads(row["source_message_ids"])),
            row["scheduler_rationale"],
            json.loads(row["previous_diff"]) if row["previous_diff"] else None,
            json.loads(row["current_event"]) if row["current_event"] else None,
        )
