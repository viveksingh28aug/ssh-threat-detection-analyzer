"""Phase 9 security audit & negative-case regression tests."""

import csv
import re
import sqlite3
from io import BytesIO, StringIO
from pathlib import Path

import pytest

import detect_bruteforce as legacy_detector
from app import _reconstruct_score_breakdown, create_app
from ssh_analyzer import InvestigationStore


def get_csrf_token(client) -> str:
    html = client.get("/").get_data(as_text=True)
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def test_disallowed_http_methods_return_405_not_500(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "soc.db")
    client = app.test_client()

    r1 = client.get("/analyze")
    r2 = client.delete("/alerts/SSH-000000000001")
    r3 = client.put("/investigations/INV-000000000001/status")

    assert r1.status_code == 405
    assert r2.status_code == 405
    assert r3.status_code == 405
    assert b"Traceback" not in r1.data


def test_all_state_changing_post_routes_enforce_csrf(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "soc.db")
    client = app.test_client()
    client.get("/")

    post_routes = [
        "/",
        "/analyze",
        "/alerts/SSH-000000000001/investigate",
        "/investigations/INV-000000000001/assign",
        "/investigations/INV-000000000001/status",
        "/investigations/INV-000000000001/notes",
        "/investigations/INV-000000000001/conclusion",
    ]
    for route in post_routes:
        assert client.post(route, data={"status": "RESOLVED"}).status_code == 403
        assert (
            client.post(route, data={"csrf_token": "tampered-token"}).status_code == 403
        )


def test_oversized_upload_returns_413_safely(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "soc.db")
    client = app.test_client()
    token = get_csrf_token(client)

    resp = client.post(
        "/analyze",
        data={
            "csrf_token": token,
            "log_file": (BytesIO(b"X" * (6 * 1024 * 1024)), "huge.log"),
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 413
    assert b"5 MB" in resp.data
    assert b"Traceback" not in resp.data


def test_sql_injection_payloads_do_not_bypass_filters_or_corrupt_db(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "soc.db")
    client = app.test_client()
    token = get_csrf_token(client)
    client.post("/analyze", data={"csrf_token": token, "use_sample": "1"})

    sqli_resp = client.get(
        "/?source_ip=' OR '1'='1&severity=' UNION SELECT * FROM alerts--&status=NEW; DROP TABLE alerts;--"
    )
    assert sqli_resp.status_code == 200
    assert "Detected Alerts (0)" in sqli_resp.get_data(as_text=True)

    # Underlying alerts table MUST remain completely intact (still 3 sample alerts).
    store = app.extensions["investigation_store"]
    assert len(store.list_alerts()) == 3


def test_xss_in_log_username_is_escaped_in_dashboard_and_detail(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "soc.db")
    client = app.test_client()
    token = get_csrf_token(client)

    payload = "<script>alert(1)</script>"
    log_text = "\n".join(
        f"Apr  9 13:32:0{i} h sshd[10{i}]: Failed password for {payload} from 192.0.2.77 port 4400{i} ssh2"
        for i in range(5)
    )
    resp = client.post("/analyze", data={"csrf_token": token, "log_text": log_text})
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert payload not in body

    store = app.extensions["investigation_store"]
    alert = store.list_alerts()[0]
    detail = client.get(f"/alerts/{alert['alert_id']}").get_data(as_text=True)
    assert payload not in detail
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in detail


def test_legacy_cli_csv_neutralizes_formula_injection() -> None:
    malicious_user = "=cmd|'/C_calc'!A0"
    log_text = "\n".join(
        f"Apr  9 13:32:0{i} h sshd[20{i}]: Failed password for {malicious_user} from 192.0.2.88 port 4500{i} ssh2"
        for i in range(5)
    )
    config = legacy_detector.DetectionConfig(
        ip_failure_threshold=5,
        username_failure_threshold=5,
        username_spray_threshold=3,
        success_after_failures_threshold=5,
        window_seconds=300,
        success_window_seconds=300,
    )
    result = legacy_detector.analyze_log_text(log_text, config, year=2026)
    csv_text = legacy_detector.format_csv_report(result, top_users=5, verbose=False)
    rows = list(csv.DictReader(StringIO(csv_text)))

    detection_rows = [r for r in rows if r["row_type"] == "detection"]
    top_user_rows = [r for r in rows if r["row_type"] == "top_user"]
    assert detection_rows and all(r["usernames_targeted"].startswith("'") for r in detection_rows)
    assert top_user_rows and all(r["usernames_targeted"].startswith("'") for r in top_user_rows)


def test_corrupted_sqlite_file_fails_safely_with_database_error(tmp_path: Path) -> None:
    corrupt_path = tmp_path / "corrupt.db"
    corrupt_path.write_bytes(b"definitely-not-a-sqlite-database")

    with pytest.raises(sqlite3.DatabaseError):
        InvestigationStore(corrupt_path)


def test_invalid_status_rejected_on_investigation_route(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "soc.db")
    client = app.test_client()
    token = get_csrf_token(client)
    client.post("/analyze", data={"csrf_token": token, "use_sample": "1"})

    store = app.extensions["investigation_store"]
    alert_id = str(store.list_alerts()[0]["alert_id"])
    client.post(f"/alerts/{alert_id}/investigate", data={"csrf_token": token})
    inv_id = store.list_investigations()[0].investigation_id

    resp = client.post(
        f"/investigations/{inv_id}/status",
        data={"csrf_token": token, "status": "SUPER_CLOSED"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"Invalid investigation status" in resp.data
    assert store.get_investigation(inv_id).status == "NEW"


def test_reconstructed_score_breakdown_handles_wide_password_spray() -> None:
    alert_data = {
        "rule_id": "password_spraying",
        "source_ip": "192.0.2.55",
        "risk_score": 60,
        "severity": "HIGH",
        "description": "Wide spray across 9 accounts",
        "failed_attempts": 9,
        "target_usernames": [f"u{i}" for i in range(9)],
        "first_seen": "2026-04-09T13:30:00+00:00",
        "last_seen": "2026-04-09T13:32:00+00:00",
        "created_at": "2026-04-09T13:35:00+00:00",
        "evidence": [],
    }
    breakdown = _reconstruct_score_breakdown(alert_data)
    assert breakdown is not None
    sev_factor = next(f for f in breakdown["factors"] if f["name"] == "rule_severity")
    assert sev_factor["points"] == 10  # HIGH (not mis-estimated as MEDIUM=5)
    assert breakdown["raw_score"] == 52  # 22 + 10 + 10 + 10 + 0 + 0
