"""Unit tests for Phase 6: ssh_analyzer.mitre."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ssh_analyzer import (
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    EVENT_ACCEPTED_LOGIN,
    EVENT_FAILED_PASSWORD,
    RULE_BRUTE_FORCE,
    RULE_INVALID_USERS,
    RULE_PASSWORD_SPRAY,
    RULE_REPEATED_USERNAME,
    RULE_SUCCESS_AFTER_FAILURES,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    TECHNIQUE_T1078,
    TECHNIQUE_T1110,
    TECHNIQUE_T1110_001,
    TECHNIQUE_T1110_003,
    Alert,
    AuthEvent,
    DetectionFinding,
    MitreMapping,
    build_alerts_from_findings,
    map_alert_to_mitre,
    map_alerts_to_mitre,
    map_finding_to_mitre,
    mitre_mapping_to_dict,
    parse_log_file,
    run_detections,
)
from ssh_analyzer.mitre import _deduplicate_mappings

REPO_ROOT = Path(__file__).resolve().parent.parent
BASE_TIME = datetime(2026, 4, 9, 13, 30, 0, tzinfo=timezone.utc)


def make_evidence(
    count: int,
    *,
    usernames: tuple[str, ...] = ("root",),
    include_success: bool = False,
    source_ip: str = "192.0.2.44",
) -> tuple[AuthEvent, ...]:
    events = [
        AuthEvent(
            timestamp=BASE_TIME + timedelta(seconds=i * 2),
            event_type=EVENT_FAILED_PASSWORD,
            source_ip=source_ip,
            username=usernames[i % len(usernames)],
            source_port=40000 + i,
            source_file="auth.log",
            line_number=i + 1,
            raw_line=(
                f"Apr  9 13:30:{i * 2:02d} host sshd[{100 + i}]: "
                f"Failed password for {usernames[i % len(usernames)]} from {source_ip}"
            ),
            fingerprint=f"fp{i}",
        )
        for i in range(count)
    ]
    if include_success:
        events.append(
            AuthEvent(
                timestamp=BASE_TIME + timedelta(seconds=count * 2 + 3),
                event_type=EVENT_ACCEPTED_LOGIN,
                source_ip=source_ip,
                username="ubuntu",
                source_port=49000,
                source_file="auth.log",
                line_number=count + 1,
                raw_line=f"Apr  9 13:30:50 host sshd[999]: Accepted password for ubuntu from {source_ip}",
                fingerprint="fp_success",
            )
        )
    return tuple(events)


def make_finding(
    *,
    rule_id: str,
    failed_attempts: int = 5,
    usernames: tuple[str, ...] = ("root",),
    severity: str = SEVERITY_MEDIUM,
    evidence: tuple[AuthEvent, ...] | None = None,
    successful_username: str | None = None,
    success_time: datetime | None = None,
) -> DetectionFinding:
    ev = (
        make_evidence(
            failed_attempts,
            usernames=usernames,
            include_success=bool(successful_username),
        )
        if evidence is None
        else evidence
    )
    return DetectionFinding(
        rule_id=rule_id,
        source_ip="192.0.2.44",
        severity=severity,
        reason="synthetic test finding",
        failed_attempts=failed_attempts,
        distinct_usernames=len({u for u in usernames if u != "unknown"}),
        first_seen=BASE_TIME,
        last_seen=BASE_TIME + timedelta(seconds=30),
        usernames=usernames,
        evidence=ev,
        successful_username=successful_username,
        success_time=success_time,
    )


# --- All Four Supported Techniques ---


def test_brute_force_single_user_maps_to_t1110_and_t1110_001() -> None:
    finding = make_finding(
        rule_id=RULE_BRUTE_FORCE,
        failed_attempts=10,
        usernames=("root",),
        severity=SEVERITY_HIGH,
    )
    mappings = map_finding_to_mitre(finding)
    ids = [m.technique_id for m in mappings]

    assert ids == [TECHNIQUE_T1110, TECHNIQUE_T1110_001]
    assert all(m.confidence == CONFIDENCE_HIGH for m in mappings)
    assert all(m.tactic == "Credential Access" for m in mappings)
    assert all(m.supporting_evidence for m in mappings)


def test_password_spraying_maps_to_t1110_003_and_parent_t1110() -> None:
    users = ("admin", "root", "deploy", "backup", "ubuntu")
    finding = make_finding(
        rule_id=RULE_PASSWORD_SPRAY,
        failed_attempts=5,
        usernames=users,
    )
    mappings = map_finding_to_mitre(finding)
    by_id = {m.technique_id: m for m in mappings}

    assert set(by_id) == {TECHNIQUE_T1110, TECHNIQUE_T1110_003}
    assert by_id[TECHNIQUE_T1110_003].confidence == CONFIDENCE_HIGH
    assert by_id[TECHNIQUE_T1110].confidence == CONFIDENCE_MEDIUM
    assert "5 distinct usernames" in by_id[TECHNIQUE_T1110_003].rationale


def test_repeated_username_guessing_maps_conservatively() -> None:
    small = make_finding(
        rule_id=RULE_REPEATED_USERNAME,
        failed_attempts=3,
        usernames=("deploy",),
    )
    large = make_finding(
        rule_id=RULE_REPEATED_USERNAME,
        failed_attempts=12,
        usernames=("deploy",),
        severity=SEVERITY_HIGH,
    )

    assert [m.technique_id for m in map_finding_to_mitre(small)] == [TECHNIQUE_T1110_001]
    large_maps = {m.technique_id: m for m in map_finding_to_mitre(large)}
    assert set(large_maps) == {TECHNIQUE_T1110, TECHNIQUE_T1110_001}
    assert large_maps[TECHNIQUE_T1110_001].confidence == CONFIDENCE_HIGH


def test_success_after_failures_maps_to_t1078_only_with_sufficient_evidence() -> None:
    valid = make_finding(
        rule_id=RULE_SUCCESS_AFTER_FAILURES,
        failed_attempts=5,
        usernames=("admin", "root", "ubuntu"),
        severity=SEVERITY_CRITICAL,
        successful_username="ubuntu",
        success_time=BASE_TIME + timedelta(seconds=20),
    )
    mappings = {m.technique_id: m for m in map_finding_to_mitre(valid)}

    assert set(mappings) == {TECHNIQUE_T1078, TECHNIQUE_T1110}
    assert mappings[TECHNIQUE_T1078].confidence == CONFIDENCE_HIGH
    assert "not proof of compromise" in mappings[TECHNIQUE_T1078].rationale.lower()

    # Successful login alone (0 failures) or only 1-2 failures MUST NOT map to T1078.
    too_few = make_finding(
        rule_id=RULE_SUCCESS_AFTER_FAILURES,
        failed_attempts=2,
        usernames=("ubuntu",),
        successful_username="ubuntu",
        success_time=BASE_TIME + timedelta(seconds=10),
    )
    assert map_finding_to_mitre(too_few) == []

    # Missing accepted_login event inside evidence MUST NOT map to T1078.
    no_success_ev = make_finding(
        rule_id=RULE_SUCCESS_AFTER_FAILURES,
        failed_attempts=5,
        usernames=("ubuntu",),
        evidence=make_evidence(5, include_success=False),
        successful_username="ubuntu",
        success_time=BASE_TIME + timedelta(seconds=20),
    )
    assert map_finding_to_mitre(no_success_ev) == []


def test_repeated_invalid_users_is_conservative_and_never_t1078_or_spray() -> None:
    finding = make_finding(
        rule_id=RULE_INVALID_USERS,
        failed_attempts=3,
        usernames=("fake1", "fake2", "fake3"),
    )
    mappings = map_finding_to_mitre(finding)

    assert [m.technique_id for m in mappings] == [TECHNIQUE_T1110]
    assert mappings[0].confidence == CONFIDENCE_LOW
    assert TECHNIQUE_T1110_003 not in [m.technique_id for m in mappings]
    assert TECHNIQUE_T1078 not in [m.technique_id for m in mappings]


# --- Missing / Insufficient / Unsupported Evidence ---


def test_missing_evidence_and_unsupported_rules_return_empty_list() -> None:
    no_evidence = make_finding(rule_id=RULE_BRUTE_FORCE, failed_attempts=10, evidence=())
    assert map_finding_to_mitre(no_evidence) == []

    below_threshold = make_finding(rule_id=RULE_BRUTE_FORCE, failed_attempts=4)
    assert map_finding_to_mitre(below_threshold) == []

    unsupported = make_finding(rule_id="unknown_custom_rule", failed_attempts=10)
    assert map_finding_to_mitre(unsupported) == []

    # Empty password spray (only 'unknown' placeholder usernames).
    unknown_spray = make_finding(
        rule_id=RULE_PASSWORD_SPRAY,
        failed_attempts=5,
        usernames=("unknown",),
    )
    assert map_finding_to_mitre(unknown_spray) == []


# --- Duplicate Prevention & Model Validation ---


def test_deduplicate_mappings_keeps_highest_confidence() -> None:
    low = MitreMapping(
        technique_id=TECHNIQUE_T1110,
        technique_name="Brute Force",
        tactic="Credential Access",
        description="desc",
        rule_id=RULE_BRUTE_FORCE,
        rationale="initial low",
        confidence=CONFIDENCE_LOW,
        supporting_evidence=("line 1",),
    )
    high = MitreMapping(
        technique_id=TECHNIQUE_T1110,
        technique_name="Brute Force",
        tactic="Credential Access",
        description="desc",
        rule_id=RULE_BRUTE_FORCE,
        rationale="strong high",
        confidence=CONFIDENCE_HIGH,
        supporting_evidence=("line 1", "line 2"),
    )
    deduped = _deduplicate_mappings([low, high, low])

    assert len(deduped) == 1
    assert deduped[0].confidence == CONFIDENCE_HIGH


def test_mitre_mapping_validation_and_type_checks() -> None:
    with pytest.raises(ValueError, match="Unsupported technique_id"):
        MitreMapping(
            technique_id="T9999",
            technique_name="Fake",
            tactic="None",
            description="desc",
            rule_id=RULE_BRUTE_FORCE,
            rationale="reason",
            confidence=CONFIDENCE_LOW,
            supporting_evidence=("line 1",),
        )

    with pytest.raises(ValueError, match="Invalid confidence"):
        MitreMapping(
            technique_id=TECHNIQUE_T1110,
            technique_name="Brute Force",
            tactic="Credential Access",
            description="desc",
            rule_id=RULE_BRUTE_FORCE,
            rationale="reason",
            confidence="CERTAIN",
            supporting_evidence=("line 1",),
        )

    with pytest.raises(ValueError, match="rationale"):
        MitreMapping(
            technique_id=TECHNIQUE_T1110,
            technique_name="Brute Force",
            tactic="Credential Access",
            description="desc",
            rule_id=RULE_BRUTE_FORCE,
            rationale="   ",
            confidence=CONFIDENCE_MEDIUM,
            supporting_evidence=("line 1",),
        )

    with pytest.raises(ValueError, match="supporting_evidence"):
        MitreMapping(
            technique_id=TECHNIQUE_T1110,
            technique_name="Brute Force",
            tactic="Credential Access",
            description="desc",
            rule_id=RULE_BRUTE_FORCE,
            rationale="valid rationale",
            confidence=CONFIDENCE_MEDIUM,
            supporting_evidence=(),
        )

    with pytest.raises(TypeError):
        map_finding_to_mitre("not a finding")  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        map_alert_to_mitre("not an alert")  # type: ignore[arg-type]


# --- End-to-End Alert Mapping & Serialization ---


def test_end_to_end_mitre_mapping_from_alerts_on_sample_auth_log() -> None:
    parsed = parse_log_file(REPO_ROOT / "sample_auth.log", default_year=2026)
    detection = run_detections(parsed.events)
    alerts = build_alerts_from_findings(detection.findings, created_at=BASE_TIME)

    mapped_by_id = map_alerts_to_mitre(alerts)
    assert set(mapped_by_id) == {a.alert_id for a in alerts}

    for alert in alerts:
        mappings = mapped_by_id[alert.alert_id]
        assert len(mappings) >= 1
        # No duplicate technique IDs inside one alert.
        tech_ids = [m.technique_id for m in mappings]
        assert len(tech_ids) == len(set(tech_ids))

        if alert.rule_id == RULE_SUCCESS_AFTER_FAILURES:
            assert TECHNIQUE_T1078 in tech_ids
            assert TECHNIQUE_T1110 in tech_ids
        elif alert.rule_id == RULE_PASSWORD_SPRAY:
            assert TECHNIQUE_T1110_003 in tech_ids
            assert TECHNIQUE_T1078 not in tech_ids
        elif alert.rule_id == RULE_BRUTE_FORCE:
            assert TECHNIQUE_T1110 in tech_ids
            assert TECHNIQUE_T1110_003 in tech_ids  # 5 distinct usernames in sample_auth.log
            assert TECHNIQUE_T1078 not in tech_ids

        # Dict serialization works cleanly.
        as_dict = mitre_mapping_to_dict(mappings[0])
        assert as_dict["technique_id"] == mappings[0].technique_id
        assert isinstance(as_dict["supporting_evidence"], list)


def test_alert_without_evidence_produces_no_mitre_mapping() -> None:
    empty_alert = Alert(
        alert_id="SSH-EMPTY0000001",
        source_ip="192.0.2.44",
        rule_id=RULE_BRUTE_FORCE,
        risk_score=40,
        severity=SEVERITY_MEDIUM,
        title="No Evidence Alert",
        description="Alert missing evidence",
        evidence=(),
        recommended_actions=("Review",),
        created_at=BASE_TIME,
        failed_attempts=5,
    )
    assert map_alert_to_mitre(empty_alert) == []
