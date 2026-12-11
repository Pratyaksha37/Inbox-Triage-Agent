"""SQLite store for validated commitments; raw email bodies never enter this store."""

import hashlib
import json
import sqlite3
import threading
from builtins import list as PyList
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from inbox_agent.storage import private_database
from inbox_agent.validate import ValidatedCommitment


@dataclass(frozen=True)
class CommitmentRecord:
    id: str
    kind: str
    title: str
    due: str | None
    start: str | None
    end: str | None
    duration_estimate: int
    priority: int
    confidence: float
    assumption: str | None
    relation: str
    status: str
    source_message_ids: tuple[str, ...]
    version: int
    owner_overrides: dict[str, Any]


class CommitmentStore:
    def __init__(self, path: Path) -> None:
        if path.is_dir():
            raise ValueError("store_path_is_directory")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db = private_database(path, check_same_thread=False)
        self._lock = threading.RLock()
        self.db.row_factory = sqlite3.Row
        path.touch(mode=0o600, exist_ok=True)
        path.chmod(0o600)
        self.db.executescript(
            """
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS commitments (
              id TEXT PRIMARY KEY, dedup_key TEXT NOT NULL UNIQUE, base_key TEXT NOT NULL,
              kind TEXT NOT NULL,
              title TEXT NOT NULL, due TEXT, start TEXT, end TEXT,
              duration_estimate INTEGER NOT NULL, priority INTEGER NOT NULL,
              confidence REAL NOT NULL, assumption TEXT, relation TEXT NOT NULL,
              status TEXT NOT NULL, source_message_ids TEXT NOT NULL,
              version INTEGER NOT NULL, owner_overrides TEXT NOT NULL,
              created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS revisions (
              revision_id INTEGER PRIMARY KEY AUTOINCREMENT, commitment_id TEXT NOT NULL,
              version INTEGER NOT NULL, cause_message_id TEXT NOT NULL, snapshot TEXT NOT NULL,
              created_at TEXT NOT NULL, FOREIGN KEY(commitment_id) REFERENCES commitments(id)
            );
            CREATE TABLE IF NOT EXISTS processed_messages (
              message_id TEXT PRIMARY KEY, processed_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS model_retries (
              message_id TEXT PRIMARY KEY, gmail_id TEXT NOT NULL, attempts INTEGER NOT NULL,
              next_attempt_at TEXT NOT NULL, last_error TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS calendar_mappings (
              commitment_id TEXT PRIMARY KEY, event_id TEXT NOT NULL UNIQUE,
              etag TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS commitment_sources (
              commitment_id TEXT PRIMARY KEY,
              sender_address TEXT NOT NULL,
              authentication_status TEXT NOT NULL,
              authentication_reason TEXT NOT NULL,
              trust_tier TEXT NOT NULL,
              importance_reason TEXT NOT NULL,
              source_message_id TEXT NOT NULL,
              origin_sender_address TEXT NOT NULL,
              FOREIGN KEY(commitment_id) REFERENCES commitments(id)
            );
            """
        )
        source_columns = {
            row[1] for row in self.db.execute("PRAGMA table_info(commitment_sources)")
        }
        if "origin_sender_address" not in source_columns:
            self.db.execute(
                "ALTER TABLE commitment_sources "
                "ADD COLUMN origin_sender_address TEXT NOT NULL DEFAULT ''"
            )
        self.db.commit()

    def close(self) -> None:
        self.db.close()

    def record_source(
        self,
        commitment_id: str,
        *,
        sender_address: str,
        authentication_status: str,
        authentication_reason: str,
        trust_tier: str,
        importance_reason: str,
        source_message_id: str,
    ) -> None:
        with self._lock:
            previous = self.source_for(commitment_id)
            origin = (
                previous.get("origin_sender_address")
                or previous.get("sender_address")
                or sender_address
                if previous is not None
                else sender_address
            )
            self.db.execute(
                """INSERT OR REPLACE INTO commitment_sources(
                  commitment_id,sender_address,authentication_status,
                  authentication_reason,trust_tier,importance_reason,source_message_id,
                  origin_sender_address
                ) VALUES(?,?,?,?,?,?,?,?)""",
                (
                    commitment_id,
                    sender_address.casefold(),
                    authentication_status,
                    authentication_reason,
                    trust_tier,
                    importance_reason,
                    source_message_id,
                    origin.casefold(),
                ),
            )
            self.db.commit()

    def source_for(self, commitment_id: str) -> dict[str, str] | None:
        row = self.db.execute(
            "SELECT * FROM commitment_sources WHERE commitment_id=?", (commitment_id,)
        ).fetchone()
        return dict(row) if row is not None else None

    @staticmethod
    def dedup_key(commitment: ValidatedCommitment, source_domain: str) -> str:
        date = commitment.due or commitment.start
        normalized = " ".join(commitment.title.casefold().split())
        return hashlib.sha256(
            f"{normalized}|{date}|{source_domain.casefold()}".encode()
        ).hexdigest()

    @staticmethod
    def base_key(commitment: ValidatedCommitment, source_domain: str) -> str:
        normalized = " ".join(commitment.title.casefold().split())
        return hashlib.sha256(f"{normalized}|{source_domain.casefold()}".encode()).hexdigest()

    @staticmethod
    def _record(row: sqlite3.Row) -> CommitmentRecord:
        return CommitmentRecord(
            id=row["id"],
            kind=row["kind"],
            title=row["title"],
            due=row["due"],
            start=row["start"],
            end=row["end"],
            duration_estimate=row["duration_estimate"],
            priority=row["priority"],
            confidence=row["confidence"],
            assumption=row["assumption"],
            relation=row["relation"],
            status=row["status"],
            source_message_ids=tuple(json.loads(row["source_message_ids"])),
            version=row["version"],
            owner_overrides=json.loads(row["owner_overrides"]),
        )

    def get(self, commitment_id: str) -> CommitmentRecord | None:
        row = self.db.execute("SELECT * FROM commitments WHERE id = ?", (commitment_id,)).fetchone()
        return self._record(row) if row else None

    def list(self, *, status: str | None = None) -> list[CommitmentRecord]:
        if status:
            rows = self.db.execute(
                "SELECT * FROM commitments WHERE status = ? ORDER BY id", (status,)
            )
        else:
            rows = self.db.execute("SELECT * FROM commitments ORDER BY id")
        return [self._record(row) for row in rows]

    def upsert(
        self,
        commitment: ValidatedCommitment,
        *,
        source_domain: str,
        cause_message_id: str,
        status: str = "proposed",
    ) -> CommitmentRecord:
        if not cause_message_id:
            raise ValueError("cause_message_required")
        if commitment.relation == "cancel":
            status = "cancelled"
        now = datetime.now().astimezone().isoformat()
        dedup = self.dedup_key(commitment, source_domain)
        base = self.base_key(commitment, source_domain)
        current = self.db.execute(
            "SELECT * FROM commitments WHERE dedup_key = ?", (dedup,)
        ).fetchone()
        if current is None and commitment.relation in {"reschedule", "cancel"}:
            current = self.db.execute(
                "SELECT * FROM commitments WHERE base_key = ? ORDER BY version DESC LIMIT 1",
                (base,),
            ).fetchone()
        payload = commitment.model_dump(mode="json")
        if current:
            record = self._record(current)
            changed = any(
                getattr(record, field) != payload.get(field)
                for field in (
                    "kind",
                    "title",
                    "due",
                    "start",
                    "end",
                    "duration_estimate",
                    "priority",
                    "confidence",
                    "assumption",
                    "relation",
                )
            )
            if not changed:
                return record
            version = record.version + 1
            merged_sources = tuple(dict.fromkeys((*record.source_message_ids, cause_message_id)))
            self.db.execute(
                """UPDATE commitments SET kind=?, title=?, due=?, start=?, end=?,
                   duration_estimate=?, priority=?, confidence=?, assumption=?, relation=?,
                   status=?, source_message_ids=?, version=?, updated_at=? WHERE id=?""",
                (
                    payload["kind"],
                    payload["title"],
                    payload["due"],
                    payload["start"],
                    payload["end"],
                    payload["duration_estimate"],
                    payload["priority"],
                    payload["confidence"],
                    payload["assumption"],
                    payload["relation"],
                    status,
                    json.dumps(merged_sources),
                    version,
                    now,
                    record.id,
                ),
            )
            identifier = record.id
        else:
            identifier = hashlib.sha256(f"{dedup}|{cause_message_id}".encode()).hexdigest()[:24]
            self.db.execute(
                """INSERT INTO commitments VALUES (
                   ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )""",
                (
                    identifier,
                    dedup,
                    base,
                    payload["kind"],
                    payload["title"],
                    payload["due"],
                    payload["start"],
                    payload["end"],
                    payload["duration_estimate"],
                    payload["priority"],
                    payload["confidence"],
                    payload["assumption"],
                    payload["relation"],
                    status,
                    json.dumps([cause_message_id]),
                    1,
                    json.dumps({}),
                    now,
                    now,
                ),
            )
            version = 1
        snapshot = self.db.execute(
            "SELECT * FROM commitments WHERE id = ?", (identifier,)
        ).fetchone()
        self.db.execute(
            """INSERT INTO revisions(
               commitment_id,version,cause_message_id,snapshot,created_at
            ) VALUES(?,?,?,?,?)""",
            (identifier, version, cause_message_id, json.dumps(dict(snapshot)), now),
        )
        self.db.commit()
        return self._record(snapshot)

    def set_owner_override(self, commitment_id: str, field: str, value: Any) -> CommitmentRecord:
        allowed = {"title", "due", "start", "end", "duration_estimate", "priority", "status"}
        if field not in allowed:
            raise ValueError("owner_override_field_not_allowed")
        record = self.get(commitment_id)
        if record is None:
            raise ValueError("commitment_not_found")
        overrides = {**record.owner_overrides, field: value}
        now = datetime.now().astimezone().isoformat()
        self.db.execute(
            "UPDATE commitments SET owner_overrides=?, version=version+1, updated_at=? WHERE id=?",
            (json.dumps(overrides), now, commitment_id),
        )
        self.db.commit()
        return self.get(commitment_id)  # type: ignore[return-value]

    def mark_message_processed(self, message_id: str) -> bool:
        if not message_id:
            raise ValueError("message_id_required")
        cursor = self.db.execute(
            "INSERT OR IGNORE INTO processed_messages VALUES (?, ?)",
            (message_id, datetime.now().astimezone().isoformat()),
        )
        self.db.commit()
        return cursor.rowcount == 1

    # -- model-error retry queue (survives restarts; never drops a message) -------------------
    RETRY_BASE_SECONDS = 300
    RETRY_MAX_SECONDS = 6 * 3600

    def schedule_retry(
        self, message_id: str, *, gmail_id: str, error: str, now: datetime
    ) -> datetime:
        with self._lock:
            row = self.db.execute(
                "SELECT attempts FROM model_retries WHERE message_id=?", (message_id,)
            ).fetchone()
            attempts = (int(row["attempts"]) if row else 0) + 1
            delay = min(self.RETRY_BASE_SECONDS * 2 ** (attempts - 1), self.RETRY_MAX_SECONDS)
            due = now + timedelta(seconds=delay)
            self.db.execute(
                "INSERT OR REPLACE INTO model_retries VALUES (?,?,?,?,?)",
                (message_id, gmail_id, attempts, due.isoformat(), error[:64]),
            )
            self.db.commit()
            return due

    def retry_entry(self, message_id: str) -> dict[str, Any] | None:
        row = self.db.execute(
            "SELECT * FROM model_retries WHERE message_id=?", (message_id,)
        ).fetchone()
        return dict(row) if row is not None else None

    def due_retries(self, now: datetime) -> PyList[dict[str, Any]]:
        rows = self.db.execute("SELECT * FROM model_retries ORDER BY next_attempt_at").fetchall()
        return [dict(row) for row in rows if datetime.fromisoformat(row["next_attempt_at"]) <= now]

    def clear_retry(self, message_id: str) -> None:
        with self._lock:
            self.db.execute("DELETE FROM model_retries WHERE message_id=?", (message_id,))
            self.db.commit()

    def is_message_processed(self, message_id: str) -> bool:
        if not message_id:
            raise ValueError("message_id_required")
        row = self.db.execute(
            "SELECT 1 FROM processed_messages WHERE message_id = ?", (message_id,)
        ).fetchone()
        return row is not None

    def upsert_calendar_mapping(self, commitment_id: str, event_id: str, etag: str) -> None:
        if not commitment_id or not event_id or not etag:
            raise ValueError("calendar_mapping_fields_required")
        now = datetime.now().astimezone().isoformat()
        self.db.execute(
            """INSERT INTO calendar_mappings(commitment_id,event_id,etag,created_at,updated_at)
               VALUES(?,?,?,?,?) ON CONFLICT(commitment_id) DO UPDATE SET
               event_id=excluded.event_id, etag=excluded.etag, updated_at=excluded.updated_at""",
            (commitment_id, event_id, etag, now, now),
        )
        self.db.commit()

    def changed_since_written(self, commitment_id: str) -> bool:
        """True when the commitment changed after its calendar event was last written."""
        row = self.db.execute(
            """SELECT c.updated_at AS changed, m.updated_at AS written
               FROM commitments c JOIN calendar_mappings m ON m.commitment_id = c.id
               WHERE c.id = ?""",
            (commitment_id,),
        ).fetchone()
        if row is None:
            return True
        return datetime.fromisoformat(row["changed"]) > datetime.fromisoformat(row["written"])

    def calendar_event_ids(self) -> set[str]:
        rows = self.db.execute("SELECT event_id FROM calendar_mappings")
        return {str(row[0]) for row in rows}

    def get_calendar_mapping(self, commitment_id: str) -> tuple[str, str] | None:
        row = self.db.execute(
            "SELECT event_id, etag FROM calendar_mappings WHERE commitment_id = ?",
            (commitment_id,),
        ).fetchone()
        return (str(row[0]), str(row[1])) if row else None

    def commitment_for_calendar_event(self, event_id: str) -> str | None:
        row = self.db.execute(
            "SELECT commitment_id FROM calendar_mappings WHERE event_id = ?", (event_id,)
        ).fetchone()
        return str(row[0]) if row else None

    def remove_calendar_mapping(self, event_id: str) -> None:
        self.db.execute("DELETE FROM calendar_mappings WHERE event_id = ?", (event_id,))
        self.db.commit()

    def list_revisions(self, commitment_id: str) -> PyList[dict[str, Any]]:
        rows = self.db.execute(
            "SELECT revision_id, version, cause_message_id, snapshot, created_at "
            "FROM revisions WHERE commitment_id=? ORDER BY version DESC",
            (commitment_id,),
        ).fetchall()
        return [
            {
                "revision_id": row["revision_id"],
                "version": row["version"],
                "cause_message_id": row["cause_message_id"],
                "snapshot": json.loads(row["snapshot"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def list_calendar_mappings(self) -> PyList[dict[str, Any]]:
        rows = self.db.execute(
            "SELECT commitment_id, event_id, etag, created_at, updated_at "
            "FROM calendar_mappings ORDER BY updated_at DESC"
        ).fetchall()
        return [dict(row) for row in rows]
