"""Unit tests for Phase 7: ssh_analyzer.database (SQLite investigation store)."""

import csv
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path

import pytest

from ssh_analyzer import (
    ALERT_STATUS_FALSE_POSITIVE,
    ALERT_STATUS_INVESTIGATING,
    ALERT_STATUS_NEW,
    ALERT_STATUS_RESOLVED,
    CONFIDENCE_HIGH,
    INVESTIGATION_CSV_COLUMNS,
    RULE_SUCCESS_AFTER_FAILURES,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    TECHNIQUE_T1078,
    TECHNIQUE_T1110,
    InvestigationStore,
    MitreMapping,
    build_alerts_from_findings,
    map_alerts_to_mitre,
    parse_log_file,
    run_detections,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
T0 = datetime(2026, 4, 9, 14, 0, 0, tzinfo=timezone.utc)


def build_sample_alerts():
    parsed = parse_log_file(REPO_ROOT / "sample_auth.log", default_year=2026)
    detection = run_detections(parsed.events)
    alerts = build_alerts_from_findings(detection.findings, created_at=T0)
    mitre_map = map_alerts_to_mitre(alerts)
    return alerts, mitre_map


# --- Schema Initialization & Integrity ---


def test_initialize_schema_creates_all_tables_and_indexes(tmp_path: Path) -> None:
    db_path = tmp_path / "soc.db"
    InvestigationStore(db_path)

    with sqlite3.connect(db_path) as conn:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        indexes = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
            ).fetchall()
        }

    assert {
        "alerts",
        "alert_evidence",
        "mitre_mappings",
        "investigations",
        "investigation_notes",
        "investigation_status_history",
    }.issubset(tables)
    assert {
        "idx_alerts_severity",
        "idx_alerts_source_ip",
        "idx_alerts_status",
        "idx_evidence_alert_id",
        "idx_mitre_alert_id",
    }.issubset(indexes)


# --- Alert, Evidence & MITRE Persistence ---


def test_save_and_retrieve_alert_evidence_and_mitre(tmp_path: Path) -> None:
    db_path = tmp_path / "soc.db"
    store = InvestigationStore(db_path)
    alerts, mitre_map = build_sample_alerts()

    inserted, duplicates = store.save_alerts(alerts, mitre_map)
    assert inserted == 3
    assert duplicates == 0

    top = store.get_alert(alerts[0].alert_id)
    assert top is not None
    assert top["severity"] == SEVERITY_CRITICAL
    assert top["risk_score"] == 99
    assert len(top["evidence"]) == 6
    assert top["evidence"][0]["source_file"] == "sample_auth.log"
    assert {m["technique_id"] for m in top["mitre_mappings"]} == {
        TECHNIQUE_T1078,
        TECHNIQUE_T1110,
    }

    # Dashboard filter queries work accurately.
    assert len(store.list_alerts(severity=SEVERITY_CRITICAL)) == 1
    assert len(store.list_alerts(severity=SEVERITY_HIGH)) == 2
    assert len(store.list_alerts(source_ip="192.0.2.44")) == 3
    assert store.list_alerts(source_ip="203.0.113.1") == []
    assert store.list_alerts(rule_id=RULE_SUCCESS_AFTER_FAILURES)[0]["alert_id"] == alerts[0].alert_id


def test_duplicate_alert_preserves_existing_analyst_status(tmp_path: Path) -> None:
    store = InvestigationStore(tmp_path / "soc.db")
    alerts, mitre_map = build_sample_alerts()
    target = alerts[0]

    assert store.save_alert(target, mitre_map[target.alert_id]) is True
    inv = store.create_investigation(target.alert_id, created_at=T0)
    store.update_investigation_status(
        inv.investigation_id,
        ALERT_STATUS_INVESTIGATING,
        changed_by="alice",
        reason="Reviewing SSH logs",
        changed_at=T0 + timedelta(minutes=2),
    )

    # Re-ingesting the same alert (which has status=NEW) MUST NOT overwrite INVESTIGATING.
    assert store.save_alert(target, mitre_map[target.alert_id]) is False
    stored = store.get_alert(target.alert_id)
    assert stored is not None
    assert stored["status"] == ALERT_STATUS_INVESTIGATING
    assert len(stored["evidence"]) == 6  # no duplicate evidence rows
    assert len(stored["mitre_mappings"]) == 2  # no duplicate MITRE rows


# --- Foreign Keys & Transaction Rollback ---


def test_foreign_key_constraints_are_enforced(tmp_path: Path) -> None:
    db_path = tmp_path / "soc.db"
    store = InvestigationStore(db_path)

    with pytest.raises(sqlite3.IntegrityError):
        with store._connection() as conn:
            conn.execute(
                """
                INSERT INTO alert_evidence (
                    alert_id, timestamp, event_type, source_ip,
                    username, source_file, line_number, raw_line
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("SSH-MISSING00001", T0.isoformat(), "failed_password", "192.0.2.9", "root", "a.log", 1, "raw"),
            )


def test_transaction_rollback_leaves_no_partial_alert(tmp_path: Path) -> None:
    store = InvestigationStore(tmp_path / "soc.db")
    alerts, _ = build_sample_alerts()
    target = alerts[0]

    # Pass a bad item in mitre_mappings to force a failure mid-transaction.
    with pytest.raises(TypeError):
        store.save_alert(target, mitre_mappings=["not_a_mitre_mapping"])  # type: ignore[list-item]

    # The alert row inserted earlier in the same transaction MUST have rolled back.
    assert store.get_alert(target.alert_id) is None
    assert store.list_alerts() == []


# --- Full Investigation Workflow & Audit History ---


def test_end_to_end_investigation_workflow_and_history(tmp_path: Path) -> None:
    db_path = tmp_path / "private_dir" / "investigations.db"
    store = InvestigationStore(db_path)
    alerts, mitre_map = build_sample_alerts()
    target = alerts[0]
    store.save_alert(target, mitre_map[target.alert_id])

    inv = store.create_investigation(
        target.alert_id,
        assigned_analyst="soc_analyst_1",
        created_by="triage_bot",
        created_at=T0,
    )
    # Calling create_investigation again is idempotent.
    inv_again = store.create_investigation(target.alert_id, created_at=T0 + timedelta(minutes=1))
    assert inv_again.investigation_id == inv.investigation_id
    assert inv.status == ALERT_STATUS_NEW
    assert inv.assigned_analyst == "soc_analyst_1"

    store.assign_analyst(inv.investigation_id, "senior_analyst", updated_at=T0 + timedelta(minutes=3))
    store.update_investigation_status(
        inv.investigation_id,
        ALERT_STATUS_INVESTIGATING,
        changed_by="senior_analyst",
        reason="Checking source IP reputation",
        changed_at=T0 + timedelta(minutes=5),
    )
    note = store.add_note(
        inv.investigation_id,
        "Confirmed login for ubuntu came from unauthorized external lab IP.",
        author="senior_analyst",
        created_at=T0 + timedelta(minutes=8),
    )
    assert note.id >= 1

    # Link an additional MITRE technique safely (duplicate T1110 ignored).
    extra_map = MitreMapping(
        technique_id=TECHNIQUE_T1110,
        technique_name="Brute Force",
        tactic="Credential Access",
        description="Duplicate check",
        rule_id=target.rule_id,
        rationale="Already mapped",
        confidence=CONFIDENCE_HIGH,
        supporting_evidence=("sample line",),
    )
    assert store.link_mitre_mappings(target.alert_id, [extra_map]) == 0

    closed = store.record_conclusion(
        inv.investigation_id,
        "Account ubuntu rotated password and blocked 192.0.2.44 at host firewall.",
        updated_by="senior_analyst",
        mark_status=ALERT_STATUS_RESOLVED,
        updated_at=T0 + timedelta(minutes=15),
    )

    assert closed.status == ALERT_STATUS_RESOLVED
    assert closed.closed_at is not None
    assert closed.assigned_analyst == "senior_analyst"
    assert len(closed.notes) == 1
    assert len(closed.status_history) == 3
    assert [h.new_status for h in closed.status_history] == [
        ALERT_STATUS_NEW,
        ALERT_STATUS_INVESTIGATING,
        ALERT_STATUS_RESOLVED,
    ]
    assert store.get_alert(target.alert_id)["status"] == ALERT_STATUS_RESOLVED

    # Exports are valid, complete, and do not expose local DB path.
    json_out = tmp_path / "exports" / "inv.json"
    json_text = store.export_investigation_json(inv.investigation_id, output_path=json_out)
    assert json_out.exists()
    assert str(db_path) not in json_text
    assert "private_dir" not in json_text
    parsed_json = json.loads(json_text)
    assert parsed_json["investigation"]["conclusion"].startswith("Account ubuntu rotated")
    assert len(parsed_json["investigation"]["status_history"]) == 3

    csv_out = tmp_path / "exports" / "inv.csv"
    csv_text = store.export_investigation_csv(inv.investigation_id, output_path=csv_out)
    assert csv_out.exists()
    rows = list(csv.DictReader(StringIO(csv_text)))
    assert len(rows) == 1
    assert tuple(rows[0].keys()) == INVESTIGATION_CSV_COLUMNS
    assert rows[0]["status"] == ALERT_STATUS_RESOLVED
    assert "T1078" in rows[0]["mitre_techniques"]


def test_investigation_csv_export_neutralizes_formula_injection(tmp_path: Path) -> None:
    store = InvestigationStore(tmp_path / "soc.db")
    alerts, _ = build_sample_alerts()
    store.save_alert(alerts[0])
    inv = store.create_investigation(alerts[0].alert_id, created_at=T0)
    store.add_note(inv.investigation_id, "=cmd|'/C calc'!A0", author="+attacker", created_at=T0)
    store.record_conclusion(
        inv.investigation_id,
        "@SUM(1+1) malicious conclusion",
        mark_status=ALERT_STATUS_FALSE_POSITIVE,
        updated_at=T0 + timedelta(minutes=1),
    )

    csv_text = store.export_investigation_csv(inv.investigation_id)
    row = next(csv.DictReader(StringIO(csv_text)))
    assert row["conclusion"].startswith("'@SUM(1+1)")
    assert row["status"] == ALERT_STATUS_FALSE_POSITIVE


def test_in_memory_mode_and_error_cases() -> None:
    store = InvestigationStore(":memory:")
    with pytest.raises(ValueError, match="not found"):
        store.create_investigation("SSH-NOPE")
    with pytest.raises(ValueError, match="not found"):
        store.update_investigation_status("INV-NOPE", ALERT_STATUS_RESOLVED)
    with pytest.raises(ValueError, match="not found"):
        store.export_investigation_json("INV-NOPE")
    store.close()
    with pytest.raises(RuntimeError, match="closed"):
        store.list_alerts()
