"""Unit tests for Phase 4: ssh_analyzer.scoring."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ssh_analyzer import (
    EVENT_ACCEPTED_LOGIN,
    EVENT_FAILED_PASSWORD,
    RULE_BRUTE_FORCE,
    RULE_INVALID_USERS,
    RULE_PASSWORD_SPRAY,
    RULE_REPEATED_USERNAME,
    RULE_SUCCESS_AFTER_FAILURES,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    AuthEvent,
    DetectionFinding,
    clamp_score,
    parse_log_file,
    run_detections,
    score_finding,
    score_findings,
    score_to_severity,
    summarize_ip_risk,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
BASE_TIME = datetime(2026, 4, 9, 13, 30, 0, tzinfo=timezone.utc)


def make_evidence(
    count: int,
    *,
    source_ip: str = "192.0.2.44",
    raw_line: str = "2026-04-09T13:30:00Z host sshd[1]: Failed password",
    source_file: str = "auth.log",
    start_line: int = 1,
    fingerprint_prefix: str = "fp",
    include_success: bool = False,
) -> tuple[AuthEvent, ...]:
    events = []
    for idx in range(count):
        events.append(
            AuthEvent(
                timestamp=BASE_TIME + timedelta(seconds=idx * 2),
                event_type=EVENT_FAILED_PASSWORD,
                source_ip=source_ip,
                username=f"user{idx}",
                source_port=40000 + idx,
                source_file=source_file,
                line_number=start_line + idx if source_file else 0,
                raw_line=raw_line,
                fingerprint=f"{fingerprint_prefix}{idx}" if fingerprint_prefix else "",
            )
        )
    if include_success:
        events.append(
            AuthEvent(
                timestamp=BASE_TIME + timedelta(seconds=count * 2 + 5),
                event_type=EVENT_ACCEPTED_LOGIN,
                source_ip=source_ip,
                username="ubuntu",
                source_port=49999,
                source_file=source_file,
                line_number=start_line + count if source_file else 0,
                raw_line=raw_line,
                fingerprint=f"{fingerprint_prefix}_ok" if fingerprint_prefix else "",
            )
        )
    return tuple(events)


def make_finding(
    *,
    rule_id: str = RULE_BRUTE_FORCE,
    source_ip: str = "192.0.2.44",
    severity: str = SEVERITY_MEDIUM,
    failed_attempts: int = 5,
    distinct_usernames: int = 1,
    evidence: tuple[AuthEvent, ...] | None = None,
    successful_username: str | None = None,
    success_time: datetime | None = None,
) -> DetectionFinding:
    ev = make_evidence(failed_attempts, source_ip=source_ip) if evidence is None else evidence
    return DetectionFinding(
        rule_id=rule_id,
        source_ip=source_ip,
        severity=severity,
        reason="synthetic test finding",
        failed_attempts=failed_attempts,
        distinct_usernames=distinct_usernames,
        first_seen=BASE_TIME,
        last_seen=BASE_TIME + timedelta(seconds=30),
        usernames=tuple(f"user{i}" for i in range(distinct_usernames)),
        evidence=ev,
        successful_username=successful_username,
        success_time=success_time,
    )


# --- Clamp & Severity Band Boundaries ---


@pytest.mark.parametrize(
    "raw, expected",
    [(-50, 0), (-1, 0), (0, 0), (42, 42), (100, 100), (101, 100), (250, 100)],
)
def test_clamp_score_boundaries(raw: int, expected: int) -> None:
    assert clamp_score(raw) == expected


@pytest.mark.parametrize(
    "score, expected_band",
    [
        (0, SEVERITY_LOW),
        (24, SEVERITY_LOW),
        (25, SEVERITY_MEDIUM),
        (49, SEVERITY_MEDIUM),
        (50, SEVERITY_HIGH),
        (74, SEVERITY_HIGH),
        (75, SEVERITY_CRITICAL),
        (100, SEVERITY_CRITICAL),
    ],
)
def test_severity_band_exact_boundaries(score: int, expected_band: str) -> None:
    assert score_to_severity(score) == expected_band


# --- All Five Detection Rules & Breakdown Integrity ---


def test_all_five_rules_produce_explainable_breakdowns() -> None:
    cases = [
        (
            make_finding(
                rule_id=RULE_INVALID_USERS,
                severity=SEVERITY_LOW,
                failed_attempts=0,
                distinct_usernames=0,
                evidence=(),
            ),
            15,
            SEVERITY_LOW,
        ),
        (
            make_finding(
                rule_id=RULE_INVALID_USERS,
                severity=SEVERITY_MEDIUM,
                failed_attempts=3,
                distinct_usernames=3,
            ),
            39,
            SEVERITY_MEDIUM,
        ),
        (
            make_finding(
                rule_id=RULE_REPEATED_USERNAME,
                severity=SEVERITY_MEDIUM,
                failed_attempts=5,
                distinct_usernames=1,
            ),
            43,
            SEVERITY_MEDIUM,
        ),
        (
            make_finding(
                rule_id=RULE_BRUTE_FORCE,
                severity=SEVERITY_MEDIUM,
                failed_attempts=5,
                distinct_usernames=1,
            ),
            48,
            SEVERITY_MEDIUM,
        ),
        (
            make_finding(
                rule_id=RULE_PASSWORD_SPRAY,
                severity=SEVERITY_MEDIUM,
                failed_attempts=5,
                distinct_usernames=5,
            ),
            55,
            SEVERITY_HIGH,
        ),
        (
            make_finding(
                rule_id=RULE_BRUTE_FORCE,
                severity=SEVERITY_HIGH,
                failed_attempts=10,
                distinct_usernames=1,
            ),
            62,
            SEVERITY_HIGH,
        ),
        (
            make_finding(
                rule_id=RULE_BRUTE_FORCE,
                severity=SEVERITY_CRITICAL,
                failed_attempts=20,
                distinct_usernames=1,
            ),
            75,
            SEVERITY_CRITICAL,
        ),
        (
            make_finding(
                rule_id=RULE_SUCCESS_AFTER_FAILURES,
                severity=SEVERITY_CRITICAL,
                failed_attempts=5,
                distinct_usernames=5,
                evidence=make_evidence(5, include_success=True),
                successful_username="ubuntu",
                success_time=BASE_TIME + timedelta(seconds=20),
            ),
            99,
            SEVERITY_CRITICAL,
        ),
    ]

    for finding, expected_score, expected_severity in cases:
        result = score_finding(finding)
        assert result.final_score == expected_score
        assert result.severity == expected_severity
        assert result.raw_score == result.base_score + sum(f.points for f in result.factors)
        factor_names = {f.name for f in result.factors}
        assert {
            "failed_attempts",
            "rule_severity",
            "username_spread",
            "success_after_failures",
            "evidence_strength",
        }.issubset(factor_names)


def test_raw_score_above_100_is_clamped_to_100() -> None:
    high_volume_compromise = make_finding(
        rule_id=RULE_SUCCESS_AFTER_FAILURES,
        severity=SEVERITY_CRITICAL,
        failed_attempts=25,
        distinct_usernames=10,
        evidence=make_evidence(25, include_success=True),
        successful_username="root",
        success_time=BASE_TIME + timedelta(seconds=60),
    )
    scored = score_finding(high_volume_compromise)

    assert scored.raw_score > 100
    assert scored.final_score == 100
    assert scored.severity == SEVERITY_CRITICAL


# --- Incomplete / Missing Evidence ---


def test_missing_or_incomplete_evidence_reduces_score_cleanly() -> None:
    full_evidence = make_evidence(5)
    no_evidence = ()
    partial_evidence = make_evidence(
        5, raw_line="", source_file="", fingerprint_prefix=""
    )

    score_full = score_finding(make_finding(evidence=full_evidence))
    score_partial = score_finding(make_finding(evidence=partial_evidence))
    score_none = score_finding(make_finding(evidence=no_evidence))

    assert score_none.final_score < score_partial.final_score < score_full.final_score
    ev_none = next(f for f in score_none.factors if f.name == "evidence_strength")
    assert ev_none.points == 0


# --- Anti-Double-Counting for Correlated Findings ---


def test_overlapping_brute_force_and_spray_do_not_inflate_ip_risk() -> None:
    shared_events = make_evidence(5)
    bf = make_finding(
        rule_id=RULE_BRUTE_FORCE,
        failed_attempts=5,
        distinct_usernames=5,
        evidence=shared_events,
    )
    spray = make_finding(
        rule_id=RULE_PASSWORD_SPRAY,
        failed_attempts=5,
        distinct_usernames=5,
        evidence=shared_events,
    )

    scored = score_findings([bf, spray])
    # Highest-scoring finding is ssh_brute_force (58) because base 25 > base 22.
    assert scored[0].finding.rule_id == RULE_BRUTE_FORCE
    assert scored[1].finding.rule_id == RULE_PASSWORD_SPRAY
    assert scored[1].overlapping_evidence_count == 5
    assert scored[1].overlapping_with_rule == RULE_BRUTE_FORCE
    corr_factor = next(f for f in scored[1].factors if f.name == "correlation_check")
    assert corr_factor.points == 0

    summary = summarize_ip_risk(scored)["192.0.2.44"]
    # Must NOT sum 58 + 55 = 113 -> 100! Must stay at peak 58 with 0 bonus.
    assert summary.peak_finding_score == scored[0].final_score
    assert summary.non_overlapping_bonus == 0
    assert summary.final_score == scored[0].final_score
    assert summary.unique_evidence_count == 5


def test_disjoint_findings_from_same_ip_add_capped_new_evidence_bonus() -> None:
    ev_a = make_evidence(5, start_line=1, fingerprint_prefix="a_")
    ev_b = make_evidence(3, start_line=100, fingerprint_prefix="b_")
    bf = make_finding(rule_id=RULE_BRUTE_FORCE, failed_attempts=5, evidence=ev_a)
    inv = make_finding(
        rule_id=RULE_INVALID_USERS,
        failed_attempts=3,
        distinct_usernames=3,
        evidence=ev_b,
    )

    scored = score_findings([bf, inv])
    assert all(s.overlapping_evidence_count == 0 for s in scored)

    summary = summarize_ip_risk(scored)["192.0.2.44"]
    assert summary.unique_evidence_count == 8
    assert summary.non_overlapping_bonus == 6  # 3 new events * 2 points
    assert summary.final_score == summary.peak_finding_score + 6


# --- Determinism ---


def test_scoring_is_strictly_deterministic() -> None:
    finding = make_finding(
        rule_id=RULE_SUCCESS_AFTER_FAILURES,
        severity=SEVERITY_CRITICAL,
        failed_attempts=7,
        distinct_usernames=4,
        evidence=make_evidence(7, include_success=True),
        successful_username="deploy",
        success_time=BASE_TIME + timedelta(seconds=25),
    )
    first = score_finding(finding)
    second = score_finding(finding)
    assert first == second


# --- Invalid Input Handling ---


def test_invalid_inputs_raise_clear_errors() -> None:
    with pytest.raises(TypeError):
        score_finding("not a finding")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="Unknown detection rule_id"):
        score_finding(make_finding(rule_id="made_up_rule"))

    with pytest.raises(ValueError, match="Unknown finding severity"):
        score_finding(make_finding(severity="SEVERE"))

    with pytest.raises(ValueError, match="failed_attempts"):
        score_finding(make_finding(failed_attempts=-1))

    with pytest.raises(ValueError, match="distinct_usernames"):
        score_finding(make_finding(distinct_usernames=-2))

    with pytest.raises(ValueError):
        score_to_severity(-1)

    with pytest.raises(ValueError):
        score_to_severity(101)

    with pytest.raises(ValueError):
        score_to_severity(True)  # type: ignore[arg-type]


# --- End-to-End Integration with Phase 2 + Phase 3 ---


def test_end_to_end_scoring_on_sample_auth_log() -> None:
    parsed = parse_log_file(REPO_ROOT / "sample_auth.log", default_year=2026)
    detection = run_detections(parsed.events)
    scored = score_findings(detection.findings)
    ip_summary = summarize_ip_risk(scored)["192.0.2.44"]

    assert len(scored) == 3
    assert scored[0].finding.rule_id == RULE_SUCCESS_AFTER_FAILURES
    assert scored[0].severity == SEVERITY_CRITICAL
    assert scored[0].final_score == 99

    # Secondary findings overlap with the 5 failed attempts in success_after_failures.
    assert scored[1].overlapping_evidence_count == 5
    assert scored[2].overlapping_evidence_count == 5

    # Aggregate IP score stays 99 (no stacking of 99 + 58 + 55).
    assert ip_summary.final_score == 99
    assert ip_summary.severity == SEVERITY_CRITICAL
    assert ip_summary.unique_evidence_count == 6
