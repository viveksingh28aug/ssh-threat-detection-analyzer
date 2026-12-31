"""Comprehensive tests for Phase 8: local Flask SOC dashboard."""

import csv
import json
import re
from io import BytesIO, StringIO
from pathlib import Path

from app import create_app


def get_csrf_token(client) -> str:
    html = client.get("/").get_data(as_text=True)
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def load_sample_via_dashboard(client) -> str:
    token = get_csrf_token(client)
    resp = client.post("/analyze", data={"csrf_token": token, "use_sample": "1"})
    assert resp.status_code == 200
    return resp.get_data(as_text=True)


def test_dashboard_loads_with_security_headers_and_zero_external_cdns(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "soc.db")
    client = app.test_client()
    resp = client.get("/")

    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "Total Alerts" in body
    assert "Open Investigations" in body
    assert "https://" not in body
    assert "http://" not in body
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]


def test_csrf_protection_blocks_missing_or_wrong_token(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "soc.db")
    client = app.test_client()
    client.get("/")

    # Missing token -> 403
    assert client.post("/analyze", data={"use_sample": "1"}).status_code == 403
    # Wrong token -> 403
    assert client.post("/analyze", data={"csrf_token": "wrong", "use_sample": "1"}).status_code == 403
    # Missing token on investigation route -> 403
    assert client.post("/alerts/SSH-000000000001/investigate").status_code == 403


def test_sample_analysis_populates_kpis_charts_and_filters(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "soc.db")
    client = app.test_client()
    body = load_sample_via_dashboard(client)

    assert "192.0.2.44" in body
    assert "99/100" in body
    assert "T1078" in body
    assert "T1110" in body
    assert "Alert Severity Distribution" in body
    assert "Incident Timeline (UTC)" in body
    assert "Detection Rule Distribution" in body

    # Filter by CRITICAL -> shows only success_after_failures (1 alert).
    crit = client.get("/?severity=CRITICAL").get_data(as_text=True)
    assert "Detected Alerts (1)" in crit
    assert "success_after_failures" in crit

    # Filter by non-existent IP -> 0 alerts.
    empty = client.get("/?source_ip=203.0.113.250").get_data(as_text=True)
    assert "Detected Alerts (0)" in empty

    # Filter by rule ID.
    spray = client.get("/?rule_id=password_spraying").get_data(as_text=True)
    assert "Detected Alerts (1)" in spray


def test_alert_detail_shows_score_breakdown_mitre_and_evidence(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "soc.db")
    client = app.test_client()
    load_sample_via_dashboard(client)

    store = app.extensions["investigation_store"]
    top_alert = store.list_alerts(severity="CRITICAL")[0]

    resp = client.get(f"/alerts/{top_alert['alert_id']}")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Risk Score Breakdown" in html
    assert "base_score" in html
    assert "MITRE ATT&amp;CK Mappings" in html
    assert "T1078" in html
    assert "not proof of compromise" in html.lower()
    assert "Supporting Log Evidence" in html
    assert "sample_auth.log" in html


def test_full_investigation_lifecycle_persists_across_restart(tmp_path: Path) -> None:
    db_path = tmp_path / "persistent.db"
    app1 = create_app(db_path=db_path)
    client1 = app1.test_client()
    load_sample_via_dashboard(client1)

    store1 = app1.extensions["investigation_store"]
    alert_id = str(store1.list_alerts(severity="CRITICAL")[0]["alert_id"])
    token = get_csrf_token(client1)

    # Open investigation
    resp = client1.post(
        f"/alerts/{alert_id}/investigate",
        data={"csrf_token": token, "assigned_analyst": "soc_alice"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"soc_alice" in resp.data

    inv_id = store1.list_investigations()[0].investigation_id

    # Update status, assign analyst, add note, record conclusion.
    client1.post(
        f"/investigations/{inv_id}/assign",
        data={"csrf_token": token, "assigned_analyst": "soc_bob"},
    )
    client1.post(
        f"/investigations/{inv_id}/status",
        data={
            "csrf_token": token,
            "status": "INVESTIGATING",
            "reason": "Checking firewall logs",
            "changed_by": "soc_bob",
        },
    )
    client1.post(
        f"/investigations/{inv_id}/notes",
        data={
            "csrf_token": token,
            "author": "soc_bob",
            "note_text": "Verified SSH burst from <script>alert(1)</script> test host.",
        },
    )
    client1.post(
        f"/investigations/{inv_id}/conclusion",
        data={
            "csrf_token": token,
            "conclusion": "Blocked lab IP and rotated ubuntu credentials.",
            "mark_status": "RESOLVED",
            "updated_by": "soc_bob",
        },
    )

    # Simulate Flask restart using a brand-new app instance pointed at the same SQLite DB.
    app2 = create_app(db_path=db_path)
    client2 = app2.test_client()

    detail_html = client2.get(f"/alerts/{alert_id}").get_data(as_text=True)
    assert "soc_bob" in detail_html
    assert "RESOLVED" in detail_html
    assert "Blocked lab IP and rotated ubuntu credentials." in detail_html
    # XSS payload MUST be HTML-escaped!
    assert "<script>alert(1)</script>" not in detail_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in detail_html

    # Investigations queue shows resolved case.
    inv_page = client2.get("/investigations?status=RESOLVED").get_data(as_text=True)
    assert inv_id in inv_page

    # Export JSON and CSV endpoints work and do not expose local DB path.
    inv_json_resp = client2.get(f"/investigations/{inv_id}/export/json")
    assert inv_json_resp.status_code == 200
    assert str(db_path) not in inv_json_resp.get_data(as_text=True)
    parsed_inv = json.loads(inv_json_resp.get_data(as_text=True))
    assert parsed_inv["investigation"]["status"] == "RESOLVED"

    inv_csv_resp = client2.get(f"/investigations/{inv_id}/export/csv")
    assert inv_csv_resp.status_code == 200
    rows = list(csv.DictReader(StringIO(inv_csv_resp.get_data(as_text=True))))
    assert len(rows) == 1
    assert rows[0]["status"] == "RESOLVED"

    alerts_json = client2.get("/exports/alerts.json?severity=CRITICAL")
    assert alerts_json.status_code == 200
    assert json.loads(alerts_json.get_data(as_text=True))["alert_count"] == 1

    alerts_csv = client2.get("/exports/alerts.csv")
    assert alerts_csv.status_code == 200
    assert len(list(csv.DictReader(StringIO(alerts_csv.get_data(as_text=True))))) == 3

    all_inv_csv = client2.get("/exports/investigations.csv")
    assert all_inv_csv.status_code == 200
    assert len(list(csv.DictReader(StringIO(all_inv_csv.get_data(as_text=True))))) == 1


def test_invalid_inputs_upload_validation_and_safe_errors(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "soc.db")
    client = app.test_client()
    token = get_csrf_token(client)

    # Disallowed upload extension rejected safely with 400.
    bad_ext = client.post(
        "/analyze",
        data={
            "csrf_token": token,
            "log_file": (BytesIO(b"hello"), "../../evil.py"),
        },
        content_type="multipart/form-data",
    )
    assert bad_ext.status_code == 400
    assert b"Only .log and .txt files" in bad_ext.data

    # Invalid threshold rejected safely with 400.
    bad_thresh = client.post(
        "/analyze",
        data={
            "csrf_token": token,
            "log_text": "Apr  9 13:32:00 h sshd[1]: Failed password for root from 192.0.2.1 port 22 ssh2",
            "window_seconds": "-5",
        },
    )
    assert bad_thresh.status_code == 400
    assert b"Invalid threshold" in bad_thresh.data

    # Invalid alert ID / path traversal attempt returns safe 404 without stack trace.
    bad_id = client.get("/alerts/../../etc/passwd")
    assert bad_id.status_code == 404
    assert b"Traceback" not in bad_id.data

    missing_alert = client.get("/alerts/SSH-000000000000")
    assert missing_alert.status_code == 404
    assert b"Traceback" not in missing_alert.data
