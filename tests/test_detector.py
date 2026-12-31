"""Unit tests for Phase 3: ssh_analyzer.detector."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ssh_analyzer import (
    EVENT_ACCEPTED_LOGIN,
    EVENT_AUTH_FAILURE,
    EVENT_CONNECTION_ATTEMPT,
    EVENT_FAILED_PASSWORD,
    EVENT_INVALID_USER,
    RULE_BRUTE_FORCE,
    RULE_INVALID_USERS,
    RULE_PASSWORD_SPRAY,
    RULE_REPEATED_USERNAME,
    RULE_SUCCESS_AFTER_FAILURES,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    AuthEvent,
    DetectionConfig,
    parse_log_file,
    parse_log_files,
    run_detections,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
BASE_TIME = datetime(2026, 4, 9, 13, 30, 0, tzinfo=timezone.utc)


def make_event(
    *,
    offset_seconds: int = 0,
    event_type: str = EVENT_FAILED_PASSWORD,
    source_ip: str = "192.0.2.44",
    username: str = "root",
    count: int = 1,
    is_invalid_user: bool = False,
    source_port: int | None = 44550,
    pid: int | None = 1000,
    source_file: str = "synthetic.log",
    line_number: int = 0,
    fingerprint: str = "",
    tz: timezone = timezone.utc,
) -> AuthEvent:
    """Helper to build synthetic UTC (or custom-TZ) AuthEvent objects for tests."""
    ts = (BASE_TIME + timedelta(seconds=offset_seconds)).astimezone(tz)
    return AuthEvent(
        timestamp=ts,
        event_type=event_type,
        source_ip=source_ip,
        username=username,
        count=count,
        is_invalid_user=is_invalid_user,
        source_port=source_port,
        pid=pid,
        source_file=source_file,
        line_number=line_number,
        raw_line=f"{ts.isoformat()} host sshd[{pid}]: {event_type} {username} {source_ip}",
        fingerprint=fingerprint,
    )


def findings_by_rule(result, rule_id: str):
    return [f for f in result.findings if f.rule_id == rule_id]


# --- DetectionConfig Validation ---


def test_detection_config_rejects_invalid_thresholds() -> None:
    with pytest.raises(ValueError):
        DetectionConfig(window_seconds=0)

    with pytest.raises(ValueError):
        DetectionConfig(brute_force_medium_threshold=10, brute_force_high_threshold=5)

    with pytest.raises(ValueError):
        DetectionConfig(brute_force_high_threshold=25, brute_force_critical_threshold=20)

    with pytest.raises(ValueError):
        DetectionConfig(password_spray_threshold=True)  # type: ignore[arg-type]


# --- Escalating Brute-Force Thresholds & Boundaries ---


@pytest.mark.parametrize(
    "attempt_count, expected_severity",
    [
        (4, None),
        (5, SEVERITY_MEDIUM),
        (9, SEVERITY_MEDIUM),
        (10, SEVERITY_HIGH),
        (19, SEVERITY_HIGH),
        (20, SEVERITY_CRITICAL),
        (25, SEVERITY_CRITICAL),
    ],
)
def test_brute_force_escalating_severity_and_full_peak_count(
    attempt_count: int,
    expected_severity: str | None,
) -> None:
    events = [
        make_event(offset_seconds=i * 5, source_port=40000 + i)
        for i in range(attempt_count)
    ]
    result = run_detections(events)
    bf_findings = findings_by_rule(result, RULE_BRUTE_FORCE)

    if expected_severity is None:
        assert bf_findings == []
    else:
        assert len(bf_findings) == 1
        assert bf_findings[0].severity == expected_severity
        assert bf_findings[0].failed_attempts == attempt_count
        assert len(bf_findings[0].evidence) == attempt_count


def test_brute_force_window_boundary_300s_vs_301s() -> None:
    # 5 failures spanning exactly 300 seconds -> MUST trigger MEDIUM.
    within = [
        make_event(offset_seconds=offset, source_port=40000 + idx)
        for idx, offset in enumerate([0, 75, 150, 225, 300])
    ]
    assert len(findings_by_rule(run_detections(within), RULE_BRUTE_FORCE)) == 1

    # 5 failures spread so max 4 ever fall inside any 300-second window -> MUST NOT trigger.
    spread = [
        make_event(offset_seconds=offset, source_port=41000 + idx)
        for idx, offset in enumerate([0, 100, 200, 301, 402])
    ]
    assert findings_by_rule(run_detections(spread), RULE_BRUTE_FORCE) == []


def test_custom_configurable_thresholds() -> None:
    config = DetectionConfig(
        window_seconds=60,
        brute_force_medium_threshold=2,
        brute_force_high_threshold=4,
        brute_force_critical_threshold=6,
        password_spray_threshold=2,
        username_failure_threshold=10,
        success_after_failures_threshold=2,
        invalid_user_threshold=2,
    )
    events = [
        make_event(offset_seconds=0, username="alice"),
        make_event(offset_seconds=10, username="bob"),
    ]
    result = run_detections(events, config=config)

    assert len(findings_by_rule(result, RULE_BRUTE_FORCE)) == 1
    assert findings_by_rule(result, RULE_BRUTE_FORCE)[0].severity == SEVERITY_MEDIUM
    assert len(findings_by_rule(result, RULE_PASSWORD_SPRAY)) == 1


# --- Password Spraying ---


def test_password_spraying_captures_all_distinct_usernames_in_peak_window() -> None:
    users = ["admin", "root", "deploy", "backup", "ubuntu"]
    events = [
        make_event(offset_seconds=idx * 10, username=user, source_port=42000 + idx)
        for idx, user in enumerate(users)
    ]
    result = run_detections(events)
    spray = findings_by_rule(result, RULE_PASSWORD_SPRAY)

    assert len(spray) == 1
    assert spray[0].distinct_usernames == 5
    assert spray[0].usernames == tuple(sorted(users))
    assert spray[0].severity == SEVERITY_MEDIUM


def test_password_spraying_ignores_unknown_username_placeholder() -> None:
    events = [
        make_event(offset_seconds=0, username="unknown", event_type=EVENT_AUTH_FAILURE),
        make_event(offset_seconds=1, username="unknown", event_type=EVENT_AUTH_FAILURE),
        make_event(offset_seconds=2, username="alice"),
        make_event(offset_seconds=3, username="bob"),
    ]
    result = run_detections(events)
    # Only 2 known distinct usernames (alice, bob) -> below default threshold of 3.
    assert findings_by_rule(result, RULE_PASSWORD_SPRAY) == []


# --- Repeated Failures for Single Username ---


def test_repeated_failures_for_single_username_rule() -> None:
    events = [
        make_event(offset_seconds=i * 3, username="deploy", source_port=43000 + i)
        for i in range(6)
    ]
    result = run_detections(events)
    user_rule = findings_by_rule(result, RULE_REPEATED_USERNAME)

    assert len(user_rule) == 1
    assert user_rule[0].usernames == ("deploy",)
    assert user_rule[0].failed_attempts == 6


# --- Success After Failures Correlation ---


def test_success_after_failures_detects_compromise_and_ignores_wrong_order() -> None:
    # Normal login BEFORE failures must NOT be flagged.
    normal_first = [
        make_event(offset_seconds=0, event_type=EVENT_ACCEPTED_LOGIN, username="analyst"),
    ] + [
        make_event(offset_seconds=10 + i * 5, username="root", source_port=44000 + i)
        for i in range(5)
    ]
    assert findings_by_rule(run_detections(normal_first), RULE_SUCCESS_AFTER_FAILURES) == []

    # Success OUTSIDE the 300s lookback window must NOT be flagged.
    too_late = [
        make_event(offset_seconds=i * 5, username="root", source_port=45000 + i)
        for i in range(5)
    ] + [
        make_event(offset_seconds=400, event_type=EVENT_ACCEPTED_LOGIN, username="ubuntu"),
    ]
    assert findings_by_rule(run_detections(too_late), RULE_SUCCESS_AFTER_FAILURES) == []

    # Two compromised accounts after 5 failures -> BOTH flagged as CRITICAL.
    compromised = [
        make_event(offset_seconds=i * 5, username=f"user{i}", source_port=46000 + i)
        for i in range(5)
    ] + [
        make_event(offset_seconds=30, event_type=EVENT_ACCEPTED_LOGIN, username="ubuntu"),
        make_event(offset_seconds=40, event_type=EVENT_ACCEPTED_LOGIN, username="deploy"),
    ]
    matches = findings_by_rule(run_detections(compromised), RULE_SUCCESS_AFTER_FAILURES)
    assert len(matches) == 2
    assert {m.successful_username for m in matches} == {"ubuntu", "deploy"}
    assert all(m.severity == SEVERITY_CRITICAL for m in matches)
    assert all(m.failed_attempts == 5 for m in matches)
    assert all(len(m.evidence) == 6 for m in matches)  # 5 failures + 1 success


# --- Invalid Users & Paired Event Collapsing ---


def test_paired_invalid_user_and_failed_password_counted_once() -> None:
    events = [
        make_event(
            offset_seconds=0,
            event_type=EVENT_INVALID_USER,
            source_ip="203.0.113.55",
            username="oracle",
            is_invalid_user=True,
            source_port=49123,
            pid=2002,
        ),
        make_event(
            offset_seconds=1,
            event_type=EVENT_FAILED_PASSWORD,
            source_ip="203.0.113.55",
            username="oracle",
            is_invalid_user=True,
            source_port=49123,
            pid=2002,
        ),
        # Standalone invalid user without matching Failed password still counts!
        make_event(
            offset_seconds=10,
            event_type=EVENT_INVALID_USER,
            source_ip="203.0.113.55",
            username="guest2",
            is_invalid_user=True,
            source_port=49124,
            pid=2003,
        ),
    ]
    result = run_detections(events)

    assert result.paired_invalid_user_events_collapsed == 1
    assert result.total_failed_attempts == 2
    assert findings_by_rule(result, RULE_INVALID_USERS) == []


def test_repeated_invalid_users_rule_triggers() -> None:
    events = [
        make_event(
            offset_seconds=i * 10,
            username=f"fake{i}",
            is_invalid_user=True,
            source_port=47000 + i,
        )
        for i in range(4)
    ]
    result = run_detections(events)
    invalid_rule = findings_by_rule(result, RULE_INVALID_USERS)

    assert len(invalid_rule) == 1
    assert invalid_rule[0].failed_attempts == 4
    assert invalid_rule[0].invalid_usernames == ("fake0", "fake1", "fake2", "fake3")


# --- PAM Summary Counts ---


def test_pam_summary_counts_drive_escalation() -> None:
    events = [
        make_event(
            offset_seconds=0,
            event_type=EVENT_AUTH_FAILURE,
            username="service",
            count=10,
            source_ip="192.0.2.99",
        ),
    ]
    result = run_detections(events)
    bf = findings_by_rule(result, RULE_BRUTE_FORCE)

    assert result.total_failed_attempts == 10
    assert len(bf) == 1
    assert bf[0].severity == SEVERITY_HIGH
    assert bf[0].failed_attempts == 10


# --- Deduplication, Timezones, Chronology & Negative Cases ---


def test_duplicate_exact_records_skipped_but_distinct_lines_preserved() -> None:
    dup = make_event(offset_seconds=0, line_number=5, fingerprint="abc123")
    distinct_same_content = make_event(offset_seconds=0, line_number=6, fingerprint="abc123")
    result = run_detections([dup, dup, distinct_same_content])

    assert result.duplicate_events_skipped == 1
    assert result.total_events_analyzed == 2
    assert result.total_failed_attempts == 2


def test_mixed_timezone_aware_and_unsorted_events_correlate_correctly() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    # Supply events deliberately out of chronological order and with mixed timezones.
    events = [
        make_event(offset_seconds=20, source_port=50003, tz=ist),
        make_event(offset_seconds=0, source_port=50001, tz=timezone.utc),
        make_event(offset_seconds=15, source_port=50002, tz=ist),
        make_event(offset_seconds=25, source_port=50004, tz=timezone.utc),
        make_event(offset_seconds=30, source_port=50005, tz=ist),
    ]
    result = run_detections(events)
    bf = findings_by_rule(result, RULE_BRUTE_FORCE)

    assert len(bf) == 1
    assert bf[0].failed_attempts == 5
    assert bf[0].first_seen.tzinfo == timezone.utc
    assert bf[0].first_seen < bf[0].last_seen


def test_naive_timestamp_raises_value_error() -> None:
    naive_event = AuthEvent(
        timestamp=datetime(2026, 4, 9, 13, 30, 0),  # naive!
        event_type=EVENT_FAILED_PASSWORD,
        source_ip="192.0.2.44",
        username="root",
    )
    with pytest.raises(ValueError, match="timezone-aware"):
        run_detections([naive_event])


# --- False Positive Resistance ---


def test_normal_activity_produces_no_alerts() -> None:
    events = [
        make_event(offset_seconds=0, event_type=EVENT_CONNECTION_ATTEMPT, source_ip="198.51.100.10"),
        make_event(offset_seconds=2, event_type=EVENT_ACCEPTED_LOGIN, source_ip="198.51.100.10", username="analyst"),
        # Occasional typo from a legitimate user.
        make_event(offset_seconds=60, source_ip="198.51.100.11", username="dev"),
        make_event(offset_seconds=65, event_type=EVENT_ACCEPTED_LOGIN, source_ip="198.51.100.11", username="dev"),
        # Failures spread far apart (1 per hour).
        make_event(offset_seconds=3600, source_ip="203.0.113.20", username="deploy"),
        make_event(offset_seconds=7200, source_ip="203.0.113.20", username="deploy"),
        make_event(offset_seconds=10800, source_ip="203.0.113.20", username="deploy"),
        make_event(offset_seconds=14400, source_ip="203.0.113.20", username="deploy"),
        make_event(offset_seconds=18000, source_ip="203.0.113.20", username="deploy"),
    ]
    result = run_detections(events)

    assert result.findings == []
    assert result.total_connection_attempts == 1
    assert result.total_successful_logins == 2


# --- End-to-End Integration with Phase 2 Parser & Sample Logs ---


def test_end_to_end_on_original_sample_auth_log() -> None:
    parsed = parse_log_file(REPO_ROOT / "sample_auth.log", default_year=2026)
    result = run_detections(parsed.events)

    assert result.total_failed_attempts == 9
    assert result.total_successful_logins == 2
    assert result.total_connection_attempts == 1

    rules = {f.rule_id for f in result.findings}
    assert RULE_BRUTE_FORCE in rules
    assert RULE_PASSWORD_SPRAY in rules
    assert RULE_SUCCESS_AFTER_FAILURES in rules
    # 192.0.2.44 targeted only 2 invalid users (admin, test) -> below threshold of 3.
    assert RULE_INVALID_USERS not in rules


def test_end_to_end_on_synthetic_mixed_and_overlap_logs() -> None:
    parsed = parse_log_files(
        [
            REPO_ROOT / "samples" / "mixed_ssh_auth.log",
            REPO_ROOT / "samples" / "overlapping_rotated_auth.log",
        ]
    )
    result = run_detections(parsed.events)

    # 203.0.113.55 had paired Invalid user + Failed password -> collapsed to 1.
    assert result.paired_invalid_user_events_collapsed == 1
    assert result.duplicate_events_skipped == 0  # already deduped by Phase 2 parser
    assert result.total_successful_logins == 2
    assert result.total_failed_attempts == 7
