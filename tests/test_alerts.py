"""Unit tests for Phase 5: ssh_analyzer.alerts."""

import csv
import json
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path

import pytest

from ssh_analyzer import (
    ALERT_STATUS_FALSE_POSITIVE,
    ALERT_STATUS_INVESTIGATING,
    ALERT_STATUS_NEW,
    ALERT_STATUS_RESOLVED,
    CSV_COLUMNS,
    EVENT_FAILED_PASSWORD,
    RULE_BRUTE_FORCE,
    RULE_INVALID_USERS,
    RULE_PASSWORD_SPRAY,
    RULE_REPEATED_USERNAME,
    RULE_SUCCESS_AFTER_FAILURES,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    Alert,
    AuthEvent,
    DetectionFinding,
    build_alert,
    build_alerts_from_findings,
    export_alerts_csv,
    export_alerts_json,
    generate_alert_id,
    get_recommendations,
    parse_log_file,
    run_detections,
    sanitize_csv_cell,
    score_finding,
    update_alert_status,
    validate_status,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CREATED_AT = datetime(2026, 4, 9, 14, 0, 0, tzinfo=timezone.utc)
FIRST_SEEN = datetime(2026, 4, 9, 13, 32, 0, tzinfo=timezone.utc)
LAST_SEEN = datetime(2026, 4, 9, 13, 32, 20, tzinfo=timezone.utc)


def make_finding(
    *,
    rule_id: str = RULE_BRUTE_FORCE,
    source_ip: str = "192.0.2.44",
    severity: str = SEVERITY_MEDIUM,
    failed_attempts: int = 5,
    usernames: tuple[str, ...] = ("root",),
    raw_line: str = "Apr  9 13:32:00 host sshd[1]: Failed password for root from 192.0.2.44 port 22 ssh2",
    source_file: str = "/home/private_user/logs/auth.log",
    successful_username: str | None = None,
    success_time: datetime | None = None,
) -> DetectionFinding:
    evidence = tuple(
        AuthEvent(
            timestamp=FIRST_SEEN + timedelta(seconds=i * 2),
            event_type=EVENT_FAILED_PASSWORD,
            source_ip=source_ip,
            username=usernames[i % len(usernames)],
            source_port=40000 + i,
            source_file=source_file,
            line_number=i + 1,
            raw_line=raw_line,
            fingerprint=f"fp{i}",
        )
        for i in range(max(1, failed_attempts))
    )
    return DetectionFinding(
        rule_id=rule_id,
        source_ip=source_ip,
        severity=severity,
        reason="Test detection reason",
        failed_attempts=failed_attempts,
        distinct_usernames=len(usernames),
        first_seen=FIRST_SEEN,
        last_seen=LAST_SEEN,
        usernames=usernames,
        evidence=evidence,
        successful_username=successful_username,
        success_time=success_time,
    )


# --- Alert Creation & Deterministic IDs ---


def test_build_alert_from_risk_score_strips_local_paths() -> None:
    finding = make_finding(source_file="/home/private_user/secret/auth.log")
    scored = score_finding(finding)
    alert = build_alert(scored, created_at=CREATED_AT)

    assert alert.alert_id.startswith("SSH-")
    assert len(alert.alert_id) == 16
    assert alert.source_ip == "192.0.2.44"
    assert alert.rule_id == RULE_BRUTE_FORCE
    assert alert.risk_score == scored.final_score
    assert alert.severity == scored.severity
    assert alert.status == ALERT_STATUS_NEW
    assert alert.created_at == CREATED_AT
    assert len(alert.recommended_actions) >= 3
    # Directory path must be stripped so local home directories are never leaked.
    assert alert.evidence[0].source_file == "auth.log"
    assert "private_user" not in alert.evidence[0].source_file


def test_generate_alert_id_is_deterministic_and_unique() -> None:
    f1 = make_finding(source_ip="192.0.2.44", rule_id=RULE_BRUTE_FORCE)
    f2 = make_finding(source_ip="192.0.2.44", rule_id=RULE_BRUTE_FORCE)
    f3 = make_finding(source_ip="192.0.2.45", rule_id=RULE_BRUTE_FORCE)
    f4 = make_finding(source_ip="192.0.2.44", rule_id=RULE_PASSWORD_SPRAY)

    assert generate_alert_id(f1) == generate_alert_id(f2)
    assert generate_alert_id(f1) != generate_alert_id(f3)
    assert generate_alert_id(f1) != generate_alert_id(f4)


def test_recommendations_exist_for_all_rules_and_escalate_critical() -> None:
    rules = [
        RULE_BRUTE_FORCE,
        RULE_PASSWORD_SPRAY,
        RULE_REPEATED_USERNAME,
        RULE_SUCCESS_AFTER_FAILURES,
        RULE_INVALID_USERS,
    ]
    for rule_id in rules:
        recs = get_recommendations(rule_id, SEVERITY_HIGH)
        assert len(recs) >= 3

    critical_bf = get_recommendations(RULE_BRUTE_FORCE, SEVERITY_CRITICAL)
    assert any("immediate triage" in action.lower() for action in critical_bf)


# --- Status Lifecycle & Validation ---


@pytest.mark.parametrize(
    "status",
    [
        ALERT_STATUS_NEW,
        ALERT_STATUS_INVESTIGATING,
        ALERT_STATUS_RESOLVED,
        ALERT_STATUS_FALSE_POSITIVE,
        "investigating",
        " false_positive ",
    ],
)
def test_status_validation_and_immutable_update(status: str) -> None:
    alert = build_alert(score_finding(make_finding()), created_at=CREATED_AT)
    updated = update_alert_status(alert, status)

    assert updated.status == validate_status(status)
    assert alert.status == ALERT_STATUS_NEW  # original remains unchanged


def test_invalid_status_and_alert_invariants_raise_errors() -> None:
    alert = build_alert(score_finding(make_finding()), created_at=CREATED_AT)

    with pytest.raises(ValueError, match="Invalid alert status"):
        update_alert_status(alert, "CLOSED_UNKNOWN")

    with pytest.raises(TypeError):
        build_alert("not a risk score")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="risk_score"):
        Alert(
            alert_id="SSH-000000000001",
            source_ip="192.0.2.44",
            rule_id=RULE_BRUTE_FORCE,
            risk_score=101,
            severity=SEVERITY_CRITICAL,
            title="Test",
            description="Test",
            evidence=(),
            recommended_actions=(),
            created_at=CREATED_AT,
        )

    with pytest.raises(ValueError, match="risk_score"):
        Alert(
            alert_id="SSH-000000000001",
            source_ip="192.0.2.44",
            rule_id=RULE_BRUTE_FORCE,
            risk_score=True,  # type: ignore[arg-type]
            severity=SEVERITY_HIGH,
            title="Test",
            description="Test",
            evidence=(),
            recommended_actions=(),
            created_at=CREATED_AT,
        )

    with pytest.raises(ValueError, match="timezone-aware"):
        Alert(
            alert_id="SSH-000000000001",
            source_ip="192.0.2.44",
            rule_id=RULE_BRUTE_FORCE,
            risk_score=50,
            severity=SEVERITY_HIGH,
            title="Test",
            description="Test",
            evidence=(),
            recommended_actions=(),
            created_at=datetime(2026, 4, 9, 14, 0, 0),  # naive!
        )


# --- CSV Formula Injection Protection ---


@pytest.mark.parametrize(
    "payload",
    [
        "=CMD|'/C calc'!A0",
        "+1+1",
        "-2+3",
        "@SUM(1+1)",
        "\t=HYPERLINK(\"http://example.com\")",
        "\r=1+1",
        "   =1+1",
    ],
)
def test_sanitize_csv_cell_neutralizes_formula_prefixes(payload: str) -> None:
    sanitized = sanitize_csv_cell(payload)
    assert sanitized.startswith("'")
    assert sanitized == f"'{payload}"


def test_sanitize_csv_cell_preserves_safe_values() -> None:
    assert sanitize_csv_cell("192.0.2.44") == "192.0.2.44"
    assert sanitize_csv_cell("SSH-ABCDEF123456") == "SSH-ABCDEF123456"
    assert sanitize_csv_cell("") == ""
    assert sanitize_csv_cell(None) == ""


# --- JSON & CSV Export Formatting ---


def test_export_alerts_json_roundtrip_and_file_write(tmp_path: Path) -> None:
    finding = make_finding(
        rule_id=RULE_SUCCESS_AFTER_FAILURES,
        severity=SEVERITY_CRITICAL,
        successful_username="ubuntu",
        success_time=LAST_SEEN,
    )
    alerts = build_alerts_from_findings([finding], created_at=CREATED_AT)
    out_file = tmp_path / "exports" / "alerts.json"

    json_text = export_alerts_json(alerts, output_path=out_file)
    assert out_file.exists()

    parsed = json.loads(json_text)
    assert parsed["schema_version"] == "2.0"
    assert parsed["alert_count"] == 1
    item = parsed["alerts"][0]
    assert item["alert_id"] == alerts[0].alert_id
    assert item["status"] == ALERT_STATUS_NEW
    assert item["successful_username"] == "ubuntu"
    assert item["evidence"][0]["source_file"] == "auth.log"


def test_export_alerts_csv_handles_formulas_commas_quotes_and_multiline(
    tmp_path: Path,
) -> None:
    malicious_user = "=cmd|'/C calc'!A0"
    tricky_line = 'Apr  9 13:32:00 host sshd[1]: Failed password for "admin", user=root from 192.0.2.44\nextra line'
    finding = make_finding(
        failed_attempts=2,
        usernames=(malicious_user, 'bob,"jr"'),
        raw_line=tricky_line,
    )
    alerts = build_alerts_from_findings([finding], created_at=CREATED_AT)
    out_file = tmp_path / "exports" / "alerts.csv"

    csv_text = export_alerts_csv(alerts, output_path=out_file)
    assert out_file.exists()

    rows = list(csv.DictReader(StringIO(csv_text)))
    assert len(rows) == 1
    assert tuple(rows[0].keys()) == CSV_COLUMNS

    row = rows[0]
    # Formula payload neutralized.
    assert row["target_usernames"].startswith("'")
    assert "=cmd|" in row["target_usernames"]
    # Commas, quotes, and multiline evidence survived RFC-4180 round-trip intact.
    assert '"admin", user=root' in row["evidence"]
    assert "\n" in row["evidence"]
    assert "extra line" in row["evidence"]


# --- End-to-End Integration with Phases 2, 3, and 4 ---


def test_end_to_end_alerts_from_sample_auth_log() -> None:
    parsed = parse_log_file(REPO_ROOT / "sample_auth.log", default_year=2026)
    detection = run_detections(parsed.events)
    alerts = build_alerts_from_findings(detection.findings, created_at=CREATED_AT)

    assert len(alerts) == 3
    # Sorted highest risk first.
    assert alerts[0].rule_id == RULE_SUCCESS_AFTER_FAILURES
    assert alerts[0].risk_score == 99
    assert alerts[0].severity == SEVERITY_CRITICAL
    assert alerts[1].overlapping_with_rule == RULE_SUCCESS_AFTER_FAILURES
    assert alerts[2].overlapping_with_rule == RULE_SUCCESS_AFTER_FAILURES
    assert "not inflated" in alerts[1].description
