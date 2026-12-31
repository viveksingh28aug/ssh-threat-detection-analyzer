"""Transparent 0-100 risk scoring engine for SSH detections (Phase 4).

Converts Phase 3 ``DetectionFinding`` objects into deterministic, explainable
``RiskScore`` records with a full per-factor breakdown and severity bands:
- LOW:      0-24
- MEDIUM:   25-49
- HIGH:     50-74
- CRITICAL: 75-100

Scoring Formula (clamped to 0-100):
    final_score = clamp(
        base_score
        + failed_attempt_points
        + severity_points
        + username_spread_points
        + compromise_bonus
        + evidence_strength_points,
        0,
        100,
    )

Anti-double-counting rule:
    When scoring multiple findings together (``score_findings``) or computing
    an aggregate source-IP score (``summarize_ip_risk``), correlated findings
    that share the same underlying ``AuthEvent`` evidence never stack or inflate
    each other's points.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Sequence

from ssh_analyzer.models import (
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
)


# Base risk points assigned by inherent threat level of each detection rule.
RULE_BASE_SCORES: dict[str, int] = {
    RULE_SUCCESS_AFTER_FAILURES: 40,
    RULE_BRUTE_FORCE: 25,
    RULE_PASSWORD_SPRAY: 22,
    RULE_REPEATED_USERNAME: 20,
    RULE_INVALID_USERS: 15,
}

# Points added from the Phase 3 rule severity label.
SEVERITY_BONUS_POINTS: dict[str, int] = {
    SEVERITY_LOW: 0,
    SEVERITY_MEDIUM: 5,
    SEVERITY_HIGH: 10,
    SEVERITY_CRITICAL: 15,
}

# Severity score bands (inclusive).
SEVERITY_BANDS: tuple[tuple[int, int, str], ...] = (
    (0, 24, SEVERITY_LOW),
    (25, 49, SEVERITY_MEDIUM),
    (50, 74, SEVERITY_HIGH),
    (75, 100, SEVERITY_CRITICAL),
)

# Max bonus points awarded at IP summary level for genuinely distinct extra evidence.
NON_OVERLAPPING_EVENT_POINTS = 2
MAX_NON_OVERLAPPING_BONUS = 10


@dataclass(frozen=True)
class ScoreFactor:
    """One explainable component contributing to a risk score."""

    name: str
    points: int
    reason: str


@dataclass(frozen=True)
class RiskScore:
    """Deterministic risk score and complete breakdown for one finding.

    Attributes:
        finding: Original ``DetectionFinding`` evaluated.
        base_score: Starting points based on the detection rule type.
        factors: Ordered tuple of every contributing ``ScoreFactor``.
        raw_score: Unclamped sum of ``base_score`` and all factor points.
        final_score: Final clamped risk score (0-100).
        severity: Risk severity band (``LOW``, ``MEDIUM``, ``HIGH``, ``CRITICAL``).
        overlapping_evidence_count: Number of evidence events also present in a
            higher-priority finding for the same source IP (populated by
            ``score_findings``; 0 when scored standalone).
        overlapping_with_rule: Rule ID of the higher-priority finding sharing
            evidence, if any.
    """

    finding: DetectionFinding
    base_score: int
    factors: tuple[ScoreFactor, ...]
    raw_score: int
    final_score: int
    severity: str
    overlapping_evidence_count: int = 0
    overlapping_with_rule: str | None = None


@dataclass(frozen=True)
class IpRiskSummary:
    """De-duplicated aggregate risk assessment for a single source IP.

    Prevents double-counting when multiple rules trigger on the same events by
    starting from the highest individual finding score and adding a small bonus
    only for genuinely non-overlapping evidence events.
    """

    source_ip: str
    finding_count: int
    unique_evidence_count: int
    peak_finding_score: int
    non_overlapping_bonus: int
    final_score: int
    severity: str
    primary_rule_id: str
    rules_triggered: tuple[str, ...]


def clamp_score(score: int) -> int:
    """Clamp an integer score safely to the inclusive range 0-100."""
    return max(0, min(100, score))


def score_to_severity(score: int) -> str:
    """Map a 0-100 numeric score to its documented SOC severity band."""
    if not isinstance(score, int) or isinstance(score, bool):
        raise ValueError(f"Score must be an integer, got {score!r}")
    if score < 0 or score > 100:
        raise ValueError(f"Score must be between 0 and 100, got {score}")

    for low, high, label in SEVERITY_BANDS:
        if low <= score <= high:
            return label

    raise ValueError(f"Score {score} did not match any severity band")


def _validate_finding(finding: DetectionFinding) -> None:
    """Validate required fields on a ``DetectionFinding`` before scoring."""
    if not isinstance(finding, DetectionFinding):
        raise TypeError(f"Expected DetectionFinding, got {type(finding).__name__}")
    if finding.rule_id not in RULE_BASE_SCORES:
        raise ValueError(f"Unknown detection rule_id: {finding.rule_id!r}")
    if finding.severity not in SEVERITY_BONUS_POINTS:
        raise ValueError(f"Unknown finding severity: {finding.severity!r}")
    if not isinstance(finding.failed_attempts, int) or isinstance(
        finding.failed_attempts, bool
    ) or finding.failed_attempts < 0:
        raise ValueError(
            f"failed_attempts must be a non-negative integer, got {finding.failed_attempts!r}"
        )
    if not isinstance(finding.distinct_usernames, int) or isinstance(
        finding.distinct_usernames, bool
    ) or finding.distinct_usernames < 0:
        raise ValueError(
            "distinct_usernames must be a non-negative integer, "
            f"got {finding.distinct_usernames!r}"
        )


def _failed_attempt_factor(failed_attempts: int) -> ScoreFactor:
    """Calculate points from failed authentication attempt volume (0-25)."""
    if failed_attempts == 0:
        return ScoreFactor("failed_attempts", 0, "No failed attempts recorded")
    if failed_attempts < 5:
        return ScoreFactor(
            "failed_attempts",
            5,
            f"{failed_attempts} failed attempts (1-4 range)",
        )
    if failed_attempts < 10:
        return ScoreFactor(
            "failed_attempts",
            10,
            f"{failed_attempts} failed attempts (5-9 range)",
        )
    if failed_attempts < 20:
        return ScoreFactor(
            "failed_attempts",
            18,
            f"{failed_attempts} failed attempts (10-19 range)",
        )
    return ScoreFactor(
        "failed_attempts",
        25,
        f"{failed_attempts} failed attempts (20+ high-volume range)",
    )


def _severity_factor(severity: str) -> ScoreFactor:
    """Calculate points reflecting the detection rule's threshold severity (0-15)."""
    points = SEVERITY_BONUS_POINTS[severity]
    return ScoreFactor(
        "rule_severity",
        points,
        f"Detection rule severity is {severity}",
    )


def _username_spread_factor(distinct_usernames: int) -> ScoreFactor:
    """Calculate points based on how many distinct accounts were targeted (0-10)."""
    if distinct_usernames <= 1:
        return ScoreFactor(
            "username_spread",
            0,
            f"{distinct_usernames} distinct username targeted",
        )
    if distinct_usernames == 2:
        return ScoreFactor(
            "username_spread",
            3,
            "2 distinct usernames targeted",
        )
    if distinct_usernames <= 4:
        return ScoreFactor(
            "username_spread",
            6,
            f"{distinct_usernames} distinct usernames targeted (3-4 range)",
        )
    return ScoreFactor(
        "username_spread",
        10,
        f"{distinct_usernames} distinct usernames targeted (5+ broad spread)",
    )


def _compromise_factor(finding: DetectionFinding) -> ScoreFactor:
    """Add bonus points when a successful login followed repeated failures (0 or 15)."""
    if (
        finding.successful_username
        and finding.success_time is not None
        and finding.failed_attempts >= 1
    ):
        return ScoreFactor(
            "success_after_failures",
            15,
            (
                f"Successful login for '{finding.successful_username}' followed "
                f"{finding.failed_attempts} failed attempt(s)"
            ),
        )
    return ScoreFactor(
        "success_after_failures",
        0,
        "No successful login correlated after failures",
    )


def _evidence_strength_factor(evidence: Sequence[AuthEvent]) -> ScoreFactor:
    """Score the quality and completeness of attached log evidence (0-10).

    Rewards:
    - +2 if raw log text is preserved on at least one event.
    - +2 if every event is traceable to a source file and line number.
    - +2 if every event carries a SHA-256 fingerprint.
    - +1 to +4 based on the number of corroborating log events.
    """
    if not evidence:
        return ScoreFactor(
            "evidence_strength",
            0,
            "No supporting log evidence attached",
        )

    points = 0
    details: list[str] = []

    if any(bool(event.raw_line.strip()) for event in evidence):
        points += 2
        details.append("raw log preserved")

    if all(bool(event.source_file) and event.line_number > 0 for event in evidence):
        points += 2
        details.append("file/line traceable")

    if all(bool(event.fingerprint) for event in evidence):
        points += 2
        details.append("fingerprinted")

    event_count = len(evidence)
    if event_count <= 2:
        points += 1
    elif event_count <= 5:
        points += 2
    elif event_count <= 10:
        points += 3
    else:
        points += 4
    details.append(f"{event_count} event(s)")

    return ScoreFactor(
        "evidence_strength",
        min(10, points),
        "Evidence quality: " + ", ".join(details),
    )


def _event_identity(event: AuthEvent) -> tuple[object, ...]:
    """Return a stable key identifying an underlying evidence event."""
    if event.fingerprint and event.line_number > 0:
        return ("loc", event.source_file, event.line_number, event.fingerprint)
    return (
        "attr",
        event.timestamp.isoformat(),
        event.event_type,
        event.source_ip,
        event.username,
        event.source_port,
        event.raw_line.strip(),
    )


def score_finding(finding: DetectionFinding) -> RiskScore:
    """Calculate a deterministic 0-100 risk score for a single ``DetectionFinding``.

    Raises:
        TypeError: If ``finding`` is not a ``DetectionFinding``.
        ValueError: If rule ID, severity, or numeric counts are invalid.
    """
    _validate_finding(finding)

    base_score = RULE_BASE_SCORES[finding.rule_id]
    factors = (
        _failed_attempt_factor(finding.failed_attempts),
        _severity_factor(finding.severity),
        _username_spread_factor(finding.distinct_usernames),
        _compromise_factor(finding),
        _evidence_strength_factor(finding.evidence),
    )
    raw_score = base_score + sum(factor.points for factor in factors)
    final_score = clamp_score(raw_score)
    severity = score_to_severity(final_score)

    return RiskScore(
        finding=finding,
        base_score=base_score,
        factors=factors,
        raw_score=raw_score,
        final_score=final_score,
        severity=severity,
    )


def score_findings(findings: Sequence[DetectionFinding]) -> list[RiskScore]:
    """Score multiple findings and annotate correlated evidence overlap.

    Findings are grouped by ``source_ip`` and ordered from highest risk score
    to lowest. Secondary findings that share evidence with a higher-priority
    finding are annotated with an explicit 0-point ``correlation_check`` factor
    so overlapping rules never silently inflate risk.
    """
    by_ip: dict[str, list[RiskScore]] = defaultdict(list)
    for finding in findings:
        scored = score_finding(finding)
        by_ip[finding.source_ip].append(scored)

    annotated: list[RiskScore] = []

    for source_ip in sorted(by_ip):
        # Deterministic ordering: highest score first, then rule_id, then first_seen.
        ip_scores = sorted(
            by_ip[source_ip],
            key=lambda s: (-s.final_score, s.finding.rule_id, s.finding.first_seen),
        )
        seen_events: dict[tuple[object, ...], str] = {}

        for scored in ip_scores:
            event_keys = [_event_identity(e) for e in scored.finding.evidence]
            overlapping_keys = [k for k in event_keys if k in seen_events]
            overlap_count = len(overlapping_keys)
            primary_rule = seen_events[overlapping_keys[0]] if overlapping_keys else None

            if overlap_count > 0:
                correlation_factor = ScoreFactor(
                    "correlation_check",
                    0,
                    (
                        f"Shares {overlap_count} evidence event(s) with higher-priority "
                        f"rule '{primary_rule}'; no inflation points added"
                    ),
                )
                scored = RiskScore(
                    finding=scored.finding,
                    base_score=scored.base_score,
                    factors=scored.factors + (correlation_factor,),
                    raw_score=scored.raw_score,
                    final_score=scored.final_score,
                    severity=scored.severity,
                    overlapping_evidence_count=overlap_count,
                    overlapping_with_rule=primary_rule,
                )

            for key in event_keys:
                seen_events.setdefault(key, scored.finding.rule_id)

            annotated.append(scored)

    annotated.sort(
        key=lambda s: (-s.final_score, s.finding.source_ip, s.finding.rule_id)
    )
    return annotated


def summarize_ip_risk(risk_scores: Sequence[RiskScore]) -> dict[str, IpRiskSummary]:
    """Build a non-inflated aggregate risk summary per source IP.

    Starts from the highest individual finding score for each IP and adds a
    small bonus (+2 per genuinely distinct non-overlapping evidence event,
    capped at +10). This ensures brute-force + password-spraying on the *same*
    5 events do NOT double-count to CRITICAL.
    """
    by_ip: dict[str, list[RiskScore]] = defaultdict(list)
    for risk in risk_scores:
        by_ip[risk.finding.source_ip].append(risk)

    summaries: dict[str, IpRiskSummary] = {}
    for source_ip, ip_scores in sorted(by_ip.items()):
        ordered = sorted(
            ip_scores,
            key=lambda s: (-s.final_score, s.finding.rule_id, s.finding.first_seen),
        )
        primary = ordered[0]
        primary_keys = {_event_identity(e) for e in primary.finding.evidence}
        all_keys = set(primary_keys)
        for scored in ordered[1:]:
            all_keys.update(_event_identity(e) for e in scored.finding.evidence)

        extra_unique_events = max(0, len(all_keys) - len(primary_keys))
        bonus = min(
            MAX_NON_OVERLAPPING_BONUS,
            extra_unique_events * NON_OVERLAPPING_EVENT_POINTS,
        )
        final_score = clamp_score(primary.final_score + bonus)
        unique_rules = tuple(sorted({s.finding.rule_id for s in ordered}))

        summaries[source_ip] = IpRiskSummary(
            source_ip=source_ip,
            finding_count=len(ordered),
            unique_evidence_count=len(all_keys),
            peak_finding_score=primary.final_score,
            non_overlapping_bonus=bonus,
            final_score=final_score,
            severity=score_to_severity(final_score),
            primary_rule_id=primary.finding.rule_id,
            rules_triggered=unique_rules,
        )

    return summaries
