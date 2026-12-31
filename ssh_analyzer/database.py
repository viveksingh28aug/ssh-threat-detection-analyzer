"""SQLite persistence for alerts, evidence, MITRE mappings, and investigations (Phase 7).

Uses Python's built-in ``sqlite3`` module (no external database server or Docker).
All queries are parameterized, foreign keys are enforced on every connection,
all writes execute inside atomic transactions with rollback on failure, and all
timestamps are stored consistently as timezone-aware UTC ISO-8601 strings.
"""

from __future__ import annotations

import csv
import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from typing import Iterator, Sequence

from ssh_analyzer.alerts import (
    ALERT_STATUS_FALSE_POSITIVE,
    ALERT_STATUS_RESOLVED,
    Alert,
    sanitize_csv_cell,
    validate_status,
)
from ssh_analyzer.mitre import MitreMapping, map_alert_to_mitre


# SQL schema creating all 6 normalized tables, constraints, and indexes.
SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    source_ip TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('NEW', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE')),
    target_usernames_json TEXT NOT NULL,
    failed_attempts INTEGER NOT NULL CHECK (failed_attempts >= 0),
    successful_username TEXT,
    success_time TEXT,
    first_seen TEXT,
    last_seen TEXT,
    overlapping_with_rule TEXT,
    recommended_actions_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    username TEXT NOT NULL,
    source_file TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    raw_line TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE,
    UNIQUE (alert_id, timestamp, event_type, source_ip, username, source_file, line_number, raw_line)
);

CREATE TABLE IF NOT EXISTS mitre_mappings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    technique_id TEXT NOT NULL CHECK (technique_id IN ('T1110', 'T1110.001', 'T1110.003', 'T1078')),
    technique_name TEXT NOT NULL,
    tactic TEXT NOT NULL,
    description TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rationale TEXT NOT NULL,
    confidence TEXT NOT NULL CHECK (confidence IN ('LOW', 'MEDIUM', 'HIGH')),
    supporting_evidence_json TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE,
    UNIQUE (alert_id, technique_id, rule_id)
);

CREATE TABLE IF NOT EXISTS investigations (
    investigation_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('NEW', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE')),
    assigned_analyst TEXT,
    conclusion TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    closed_at TEXT,
    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS investigation_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    author TEXT NOT NULL,
    note_text TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS investigation_status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    old_status TEXT,
    new_status TEXT NOT NULL CHECK (new_status IN ('NEW', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE')),
    changed_by TEXT NOT NULL,
    reason TEXT,
    changed_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts(source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts(rule_id);
CREATE INDEX IF NOT EXISTS idx_evidence_alert_id ON alert_evidence(alert_id);
CREATE INDEX IF NOT EXISTS idx_mitre_alert_id ON mitre_mappings(alert_id);
CREATE INDEX IF NOT EXISTS idx_notes_investigation_id ON investigation_notes(investigation_id);
CREATE INDEX IF NOT EXISTS idx_history_investigation_id ON investigation_status_history(investigation_id);
"""

INVESTIGATION_CSV_COLUMNS: tuple[str, ...] = (
    "investigation_id",
    "alert_id",
    "status",
    "severity",
    "risk_score",
    "source_ip",
    "rule_id",
    "assigned_analyst",
    "mitre_techniques",
    "conclusion",
    "notes_count",
    "notes_summary",
    "created_at",
    "updated_at",
    "closed_at",
)

CLOSED_STATUSES = frozenset({ALERT_STATUS_RESOLVED, ALERT_STATUS_FALSE_POSITIVE})


@dataclass(frozen=True)
class InvestigationNote:
    """One timestamped analyst note attached to an investigation."""

    id: int
    investigation_id: str
    author: str
    note_text: str
    created_at: str


@dataclass(frozen=True)
class StatusHistoryEntry:
    """One audit record tracking an investigation status change."""

    id: int
    investigation_id: str
    old_status: str | None
    new_status: str
    changed_by: str
    reason: str | None
    changed_at: str


@dataclass(frozen=True)
class InvestigationRecord:
    """Complete view of an incident investigation loaded from SQLite."""

    investigation_id: str
    alert_id: str
    status: str
    assigned_analyst: str | None
    conclusion: str | None
    created_at: str
    updated_at: str
    closed_at: str | None
    alert: dict[str, object]
    evidence: tuple[dict[str, object], ...]
    mitre_mappings: tuple[dict[str, object], ...]
    notes: tuple[InvestigationNote, ...]
    status_history: tuple[StatusHistoryEntry, ...]


def _utc_iso(dt: datetime | None = None) -> str:
    """Normalize a datetime to a timezone-aware UTC ISO-8601 string."""
    value = dt if dt is not None else datetime.now(timezone.utc)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Timestamp must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat()


def _safe_source_label(source_file: str) -> str:
    """Strip directory paths so local file paths are never persisted in SQLite."""
    if not source_file or source_file.startswith("<"):
        return source_file or "<memory>"
    return Path(source_file).name


def _make_investigation_id(alert_id: str) -> str:
    """Generate a deterministic investigation ID linked cleanly to its alert."""
    return f"INV-{alert_id.removeprefix('SSH-')}"


class InvestigationStore:
    """SQLite-backed repository for SSH security alerts and incident investigations."""

    def __init__(self, db_path: str | Path) -> None:
        """Create or open a SQLite investigation database.

        Args:
            db_path: File path for the SQLite database (or ``":memory:"`` for
                ephemeral in-memory tests).
        """
        self._is_memory = str(db_path) == ":memory:"
        self._db_path = ":memory:" if self._is_memory else str(Path(db_path))
        self._memory_conn: sqlite3.Connection | None = None

        if self._is_memory:
            self._memory_conn = sqlite3.connect(":memory:")
            self._memory_conn.row_factory = sqlite3.Row
            self._memory_conn.execute("PRAGMA foreign_keys = ON;")
        else:
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)

        self.initialize_schema()

    def close(self) -> None:
        """Close the persistent connection if operating in ``:memory:`` mode."""
        if self._memory_conn is not None:
            self._memory_conn.close()
            self._memory_conn = None

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a SQLite connection with foreign keys enabled and transaction control."""
        if self._is_memory:
            if self._memory_conn is None:
                raise RuntimeError("In-memory database connection is already closed.")
            conn = self._memory_conn
            try:
                conn.execute("PRAGMA foreign_keys = ON;")
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            return

        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize_schema(self) -> None:
        """Create all tables, constraints, and indexes if they do not yet exist."""
        with self._connection() as conn:
            conn.executescript(SCHEMA_SQL)

    def _insert_mitre_rows(
        self,
        conn: sqlite3.Connection,
        alert_id: str,
        mappings: Sequence[MitreMapping],
    ) -> int:
        """Insert validated MITRE ATT&CK rows safely (skipping duplicates)."""
        inserted = 0
        for mapping in mappings:
            if not isinstance(mapping, MitreMapping):
                raise TypeError(f"Expected MitreMapping, got {type(mapping).__name__}")
            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO mitre_mappings (
                    alert_id, technique_id, technique_name, tactic, description,
                    rule_id, rationale, confidence, supporting_evidence_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    mapping.technique_id,
                    mapping.technique_name,
                    mapping.tactic,
                    mapping.description,
                    mapping.rule_id,
                    mapping.rationale,
                    mapping.confidence,
                    json.dumps(list(mapping.supporting_evidence)),
                ),
            )
            inserted += cursor.rowcount
        return inserted

    def save_alert(
        self,
        alert: Alert,
        mitre_mappings: Sequence[MitreMapping] | None = None,
    ) -> bool:
        """Persist an ``Alert``, its evidence, and its MITRE ATT&CK mappings atomically.

        Duplicate alert IDs are handled safely without overwriting an analyst's
        existing investigation status.

        Returns:
            ``True`` if the alert was newly inserted, ``False`` if it already existed.
        """
        if not isinstance(alert, Alert):
            raise TypeError(f"Expected Alert, got {type(alert).__name__}")

        mappings = (
            list(mitre_mappings)
            if mitre_mappings is not None
            else map_alert_to_mitre(alert)
        )
        created_iso = _utc_iso(alert.created_at)

        with self._connection() as conn:
            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO alerts (
                    alert_id, source_ip, rule_id, risk_score, severity, title,
                    description, status, target_usernames_json, failed_attempts,
                    successful_username, success_time, first_seen, last_seen,
                    overlapping_with_rule, recommended_actions_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.alert_id,
                    alert.source_ip,
                    alert.rule_id,
                    alert.risk_score,
                    alert.severity,
                    alert.title,
                    alert.description,
                    alert.status,
                    json.dumps(list(alert.target_usernames)),
                    alert.failed_attempts,
                    alert.successful_username,
                    _utc_iso(alert.success_time) if alert.success_time else None,
                    _utc_iso(alert.first_seen) if alert.first_seen else None,
                    _utc_iso(alert.last_seen) if alert.last_seen else None,
                    alert.overlapping_with_rule,
                    json.dumps(list(alert.recommended_actions)),
                    created_iso,
                    created_iso,
                ),
            )
            inserted_new = cursor.rowcount == 1

            for ev in alert.evidence:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO alert_evidence (
                        alert_id, timestamp, event_type, source_ip,
                        username, source_file, line_number, raw_line
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert.alert_id,
                        ev.timestamp,
                        ev.event_type,
                        ev.source_ip,
                        ev.username,
                        _safe_source_label(ev.source_file),
                        ev.line_number,
                        ev.raw_line,
                    ),
                )

            self._insert_mitre_rows(conn, alert.alert_id, mappings)

        return inserted_new

    def save_alerts(
        self,
        alerts: Sequence[Alert],
        mitre_by_alert_id: dict[str, Sequence[MitreMapping]] | None = None,
    ) -> tuple[int, int]:
        """Persist multiple alerts and return ``(inserted_count, duplicate_count)``."""
        inserted = 0
        duplicates = 0
        for alert in alerts:
            mappings = (
                mitre_by_alert_id.get(alert.alert_id)
                if mitre_by_alert_id is not None
                else None
            )
            if self.save_alert(alert, mitre_mappings=mappings):
                inserted += 1
            else:
                duplicates += 1
        return inserted, duplicates

    def _row_to_alert_dict(self, row: sqlite3.Row) -> dict[str, object]:
        """Deserialize an ``alerts`` row into a plain dictionary."""
        return {
            "alert_id": row["alert_id"],
            "source_ip": row["source_ip"],
            "rule_id": row["rule_id"],
            "risk_score": row["risk_score"],
            "severity": row["severity"],
            "title": row["title"],
            "description": row["description"],
            "status": row["status"],
            "target_usernames": json.loads(row["target_usernames_json"]),
            "failed_attempts": row["failed_attempts"],
            "successful_username": row["successful_username"],
            "success_time": row["success_time"],
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
            "overlapping_with_rule": row["overlapping_with_rule"],
            "recommended_actions": json.loads(row["recommended_actions_json"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _fetch_evidence(
        self, conn: sqlite3.Connection, alert_id: str
    ) -> tuple[dict[str, object], ...]:
        rows = conn.execute(
            """
            SELECT timestamp, event_type, source_ip, username,
                   source_file, line_number, raw_line
            FROM alert_evidence
            WHERE alert_id = ?
            ORDER BY timestamp ASC, id ASC
            """,
            (alert_id,),
        ).fetchall()
        return tuple(dict(row) for row in rows)

    def _fetch_mitre(
        self, conn: sqlite3.Connection, alert_id: str
    ) -> tuple[dict[str, object], ...]:
        rows = conn.execute(
            """
            SELECT technique_id, technique_name, tactic, description,
                   rule_id, rationale, confidence, supporting_evidence_json
            FROM mitre_mappings
            WHERE alert_id = ?
            ORDER BY technique_id ASC
            """,
            (alert_id,),
        ).fetchall()
        result: list[dict[str, object]] = []
        for row in rows:
            result.append(
                {
                    "technique_id": row["technique_id"],
                    "technique_name": row["technique_name"],
                    "tactic": row["tactic"],
                    "description": row["description"],
                    "rule_id": row["rule_id"],
                    "rationale": row["rationale"],
                    "confidence": row["confidence"],
                    "supporting_evidence": json.loads(row["supporting_evidence_json"]),
                }
            )
        return tuple(result)

    def get_alert(self, alert_id: str) -> dict[str, object] | None:
        """Retrieve a single alert with its evidence and MITRE mappings."""
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            if row is None:
                return None

            data = self._row_to_alert_dict(row)
            data["evidence"] = list(self._fetch_evidence(conn, alert_id))
            data["mitre_mappings"] = list(self._fetch_mitre(conn, alert_id))
            return data

    def list_alerts(
        self,
        *,
        severity: str | None = None,
        rule_id: str | None = None,
        source_ip: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, object]]:
        """Query persisted alerts with optional dashboard filters."""
        clauses: list[str] = []
        params: list[object] = []

        if severity:
            clauses.append("severity = ?")
            params.append(severity.strip().upper())
        if rule_id:
            clauses.append("rule_id = ?")
            params.append(rule_id.strip())
        if source_ip:
            clauses.append("source_ip = ?")
            params.append(source_ip.strip())
        if status:
            clauses.append("status = ?")
            params.append(validate_status(status))

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = (
            f"SELECT * FROM alerts {where_sql} "
            "ORDER BY risk_score DESC, created_at DESC, alert_id ASC"
        )

        with self._connection() as conn:
            rows = conn.execute(query, params).fetchall()
            alerts: list[dict[str, object]] = []
            for row in rows:
                item = self._row_to_alert_dict(row)
                item["evidence_count"] = len(self._fetch_evidence(conn, row["alert_id"]))
                item["mitre_techniques"] = [
                    m["technique_id"] for m in self._fetch_mitre(conn, row["alert_id"])
                ]
                alerts.append(item)
            return alerts

    def link_mitre_mappings(
        self,
        alert_id: str,
        mappings: Sequence[MitreMapping],
    ) -> int:
        """Link additional MITRE ATT&CK mappings to an existing persisted alert."""
        with self._connection() as conn:
            exists = conn.execute(
                "SELECT 1 FROM alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            if exists is None:
                raise ValueError(f"Alert not found: {alert_id}")
            return self._insert_mitre_rows(conn, alert_id, mappings)

    def _build_investigation_record(
        self,
        conn: sqlite3.Connection,
        inv_row: sqlite3.Row,
    ) -> InvestigationRecord:
        alert_row = conn.execute(
            "SELECT * FROM alerts WHERE alert_id = ?",
            (inv_row["alert_id"],),
        ).fetchone()
        note_rows = conn.execute(
            """
            SELECT id, investigation_id, author, note_text, created_at
            FROM investigation_notes
            WHERE investigation_id = ?
            ORDER BY created_at ASC, id ASC
            """,
            (inv_row["investigation_id"],),
        ).fetchall()
        history_rows = conn.execute(
            """
            SELECT id, investigation_id, old_status, new_status,
                   changed_by, reason, changed_at
            FROM investigation_status_history
            WHERE investigation_id = ?
            ORDER BY changed_at ASC, id ASC
            """,
            (inv_row["investigation_id"],),
        ).fetchall()

        return InvestigationRecord(
            investigation_id=inv_row["investigation_id"],
            alert_id=inv_row["alert_id"],
            status=inv_row["status"],
            assigned_analyst=inv_row["assigned_analyst"],
            conclusion=inv_row["conclusion"],
            created_at=inv_row["created_at"],
            updated_at=inv_row["updated_at"],
            closed_at=inv_row["closed_at"],
            alert=self._row_to_alert_dict(alert_row),
            evidence=self._fetch_evidence(conn, inv_row["alert_id"]),
            mitre_mappings=self._fetch_mitre(conn, inv_row["alert_id"]),
            notes=tuple(InvestigationNote(**dict(r)) for r in note_rows),
            status_history=tuple(StatusHistoryEntry(**dict(r)) for r in history_rows),
        )

    def create_investigation(
        self,
        alert_id: str,
        *,
        assigned_analyst: str | None = None,
        created_by: str = "system",
        created_at: datetime | None = None,
    ) -> InvestigationRecord:
        """Create an investigation for a stored alert (idempotent if one already exists)."""
        timestamp = _utc_iso(created_at)
        analyst = assigned_analyst.strip() if assigned_analyst else None

        with self._connection() as conn:
            existing = conn.execute(
                "SELECT * FROM investigations WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            if existing is not None:
                return self._build_investigation_record(conn, existing)

            alert_row = conn.execute(
                "SELECT alert_id, status FROM alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            if alert_row is None:
                raise ValueError(f"Cannot create investigation: alert {alert_id!r} not found.")

            investigation_id = _make_investigation_id(alert_id)
            initial_status = alert_row["status"]

            conn.execute(
                """
                INSERT INTO investigations (
                    investigation_id, alert_id, status, assigned_analyst,
                    conclusion, created_at, updated_at, closed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    investigation_id,
                    alert_id,
                    initial_status,
                    analyst,
                    None,
                    timestamp,
                    timestamp,
                    timestamp if initial_status in CLOSED_STATUSES else None,
                ),
            )
            conn.execute(
                """
                INSERT INTO investigation_status_history (
                    investigation_id, old_status, new_status, changed_by, reason, changed_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    investigation_id,
                    None,
                    initial_status,
                    created_by.strip() or "system",
                    "Investigation opened from alert",
                    timestamp,
                ),
            )

            created_row = conn.execute(
                "SELECT * FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            return self._build_investigation_record(conn, created_row)

    def get_investigation(self, investigation_id: str) -> InvestigationRecord | None:
        """Retrieve complete investigation details by ``investigation_id``."""
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            if row is None:
                return None
            return self._build_investigation_record(conn, row)

    def list_investigations(
        self,
        *,
        status: str | None = None,
    ) -> list[InvestigationRecord]:
        """List stored investigations with optional status filtering."""
        params: list[object] = []
        where_sql = ""
        if status:
            where_sql = "WHERE status = ?"
            params.append(validate_status(status))

        with self._connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM investigations {where_sql} ORDER BY updated_at DESC, investigation_id ASC",
                params,
            ).fetchall()
            return [self._build_investigation_record(conn, row) for row in rows]

    def update_investigation_status(
        self,
        investigation_id: str,
        new_status: str,
        *,
        changed_by: str = "analyst",
        reason: str | None = None,
        changed_at: datetime | None = None,
    ) -> InvestigationRecord:
        """Atomically update investigation & alert status and append audit history."""
        validated = validate_status(new_status)
        timestamp = _utc_iso(changed_at)
        actor = changed_by.strip() or "analyst"

        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            if row is None:
                raise ValueError(f"Investigation not found: {investigation_id}")

            old_status = row["status"]
            closed_at = timestamp if validated in CLOSED_STATUSES else None

            conn.execute(
                """
                UPDATE investigations
                SET status = ?, updated_at = ?, closed_at = ?
                WHERE investigation_id = ?
                """,
                (validated, timestamp, closed_at, investigation_id),
            )
            conn.execute(
                """
                UPDATE alerts
                SET status = ?, updated_at = ?
                WHERE alert_id = ?
                """,
                (validated, timestamp, row["alert_id"]),
            )
            conn.execute(
                """
                INSERT INTO investigation_status_history (
                    investigation_id, old_status, new_status, changed_by, reason, changed_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (investigation_id, old_status, validated, actor, reason, timestamp),
            )

            updated = conn.execute(
                "SELECT * FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            return self._build_investigation_record(conn, updated)

    def assign_analyst(
        self,
        investigation_id: str,
        analyst_name: str,
        *,
        updated_at: datetime | None = None,
    ) -> InvestigationRecord:
        """Assign an analyst to an existing investigation."""
        clean_name = analyst_name.strip()
        if not clean_name:
            raise ValueError("analyst_name must be a non-empty string")
        timestamp = _utc_iso(updated_at)

        with self._connection() as conn:
            cursor = conn.execute(
                """
                UPDATE investigations
                SET assigned_analyst = ?, updated_at = ?
                WHERE investigation_id = ?
                """,
                (clean_name, timestamp, investigation_id),
            )
            if cursor.rowcount == 0:
                raise ValueError(f"Investigation not found: {investigation_id}")

            row = conn.execute(
                "SELECT * FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            return self._build_investigation_record(conn, row)

    def add_note(
        self,
        investigation_id: str,
        note_text: str,
        *,
        author: str = "analyst",
        created_at: datetime | None = None,
    ) -> InvestigationNote:
        """Add a timestamped UTC note to an investigation."""
        clean_note = note_text.strip()
        if not clean_note:
            raise ValueError("note_text must be a non-empty string")
        clean_author = author.strip() or "analyst"
        timestamp = _utc_iso(created_at)

        with self._connection() as conn:
            exists = conn.execute(
                "SELECT 1 FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            if exists is None:
                raise ValueError(f"Investigation not found: {investigation_id}")

            cursor = conn.execute(
                """
                INSERT INTO investigation_notes (
                    investigation_id, author, note_text, created_at
                ) VALUES (?, ?, ?, ?)
                """,
                (investigation_id, clean_author, clean_note, timestamp),
            )
            conn.execute(
                "UPDATE investigations SET updated_at = ? WHERE investigation_id = ?",
                (timestamp, investigation_id),
            )
            return InvestigationNote(
                id=int(cursor.lastrowid),
                investigation_id=investigation_id,
                author=clean_author,
                note_text=clean_note,
                created_at=timestamp,
            )

    def record_conclusion(
        self,
        investigation_id: str,
        conclusion: str,
        *,
        updated_by: str = "analyst",
        mark_status: str | None = None,
        updated_at: datetime | None = None,
    ) -> InvestigationRecord:
        """Save an analyst conclusion and optionally close/update the investigation status."""
        clean_conclusion = conclusion.strip()
        if not clean_conclusion:
            raise ValueError("conclusion must be a non-empty string")
        timestamp = _utc_iso(updated_at)

        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            if row is None:
                raise ValueError(f"Investigation not found: {investigation_id}")

            conn.execute(
                """
                UPDATE investigations
                SET conclusion = ?, updated_at = ?
                WHERE investigation_id = ?
                """,
                (clean_conclusion, timestamp, investigation_id),
            )

        if mark_status is not None:
            return self.update_investigation_status(
                investigation_id,
                mark_status,
                changed_by=updated_by,
                reason="Conclusion recorded",
                changed_at=datetime.fromisoformat(timestamp),
            )

        record = self.get_investigation(investigation_id)
        assert record is not None
        return record

    def get_status_history(self, investigation_id: str) -> list[StatusHistoryEntry]:
        """Return chronological status-change audit history for an investigation."""
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT id, investigation_id, old_status, new_status,
                       changed_by, reason, changed_at
                FROM investigation_status_history
                WHERE investigation_id = ?
                ORDER BY changed_at ASC, id ASC
                """,
                (investigation_id,),
            ).fetchall()
            return [StatusHistoryEntry(**dict(row)) for row in rows]

    def _record_to_export_dict(self, record: InvestigationRecord) -> dict[str, object]:
        """Convert an ``InvestigationRecord`` into a clean export dictionary."""
        return {
            "investigation_id": record.investigation_id,
            "alert_id": record.alert_id,
            "status": record.status,
            "assigned_analyst": record.assigned_analyst,
            "conclusion": record.conclusion,
            "created_at": record.created_at,
            "updated_at": record.updated_at,
            "closed_at": record.closed_at,
            "alert": record.alert,
            "evidence": list(record.evidence),
            "mitre_mappings": list(record.mitre_mappings),
            "notes": [
                {
                    "author": note.author,
                    "note_text": note.note_text,
                    "created_at": note.created_at,
                }
                for note in record.notes
            ],
            "status_history": [
                {
                    "old_status": entry.old_status,
                    "new_status": entry.new_status,
                    "changed_by": entry.changed_by,
                    "reason": entry.reason,
                    "changed_at": entry.changed_at,
                }
                for entry in record.status_history
            ],
        }

    def export_investigation_json(
        self,
        investigation_id: str,
        output_path: str | Path | None = None,
        *,
        indent: int = 2,
    ) -> str:
        """Export one complete investigation report as JSON (never exposes DB path)."""
        record = self.get_investigation(investigation_id)
        if record is None:
            raise ValueError(f"Investigation not found: {investigation_id}")

        payload = {
            "schema_version": "1.0",
            "report_type": "ssh_incident_investigation",
            "investigation": self._record_to_export_dict(record),
        }
        json_text = json.dumps(payload, indent=indent, ensure_ascii=False)

        if output_path is not None:
            target = Path(output_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json_text + "\n", encoding="utf-8")

        return json_text

    def export_investigations_csv(
        self,
        investigation_ids: Sequence[str] | None = None,
        output_path: str | Path | None = None,
    ) -> str:
        """Export one or more investigations to formula-safe RFC-4180 CSV."""
        if investigation_ids is None:
            records = self.list_investigations()
        else:
            records = []
            for inv_id in investigation_ids:
                record = self.get_investigation(inv_id)
                if record is None:
                    raise ValueError(f"Investigation not found: {inv_id}")
                records.append(record)

        buffer = StringIO()
        writer = csv.DictWriter(
            buffer,
            fieldnames=list(INVESTIGATION_CSV_COLUMNS),
            quoting=csv.QUOTE_MINIMAL,
            lineterminator="\n",
        )
        writer.writeheader()

        for record in records:
            techniques = ";".join(
                str(m["technique_id"]) for m in record.mitre_mappings
            )
            notes_summary = "\n".join(
                f"[{n.created_at}] {n.author}: {n.note_text}" for n in record.notes
            )
            writer.writerow(
                {
                    "investigation_id": sanitize_csv_cell(record.investigation_id),
                    "alert_id": sanitize_csv_cell(record.alert_id),
                    "status": sanitize_csv_cell(record.status),
                    "severity": sanitize_csv_cell(record.alert["severity"]),
                    "risk_score": record.alert["risk_score"],
                    "source_ip": sanitize_csv_cell(record.alert["source_ip"]),
                    "rule_id": sanitize_csv_cell(record.alert["rule_id"]),
                    "assigned_analyst": sanitize_csv_cell(record.assigned_analyst or ""),
                    "mitre_techniques": sanitize_csv_cell(techniques),
                    "conclusion": sanitize_csv_cell(record.conclusion or ""),
                    "notes_count": len(record.notes),
                    "notes_summary": sanitize_csv_cell(notes_summary),
                    "created_at": sanitize_csv_cell(record.created_at),
                    "updated_at": sanitize_csv_cell(record.updated_at),
                    "closed_at": sanitize_csv_cell(record.closed_at or ""),
                }
            )

        csv_text = buffer.getvalue()
        if output_path is not None:
            target = Path(output_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(csv_text, encoding="utf-8", newline="")

        return csv_text

    def export_investigation_csv(
        self,
        investigation_id: str,
        output_path: str | Path | None = None,
    ) -> str:
        """Convenience wrapper exporting a single investigation report as CSV."""
        return self.export_investigations_csv(
            investigation_ids=[investigation_id],
            output_path=output_path,
        )
