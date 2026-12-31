"""Evidence-based MITRE ATT&CK mapping for SSH detections and alerts (Phase 6).

Conservatively maps findings and alerts ONLY to these four enterprise techniques
when supporting log evidence justifies the relationship:
- T1110     — Brute Force (Credential Access)
- T1110.001 — Password Guessing (Credential Access)
- T1110.003 — Password Spraying (Credential Access)
- T1078     — Valid Accounts (Initial Access; also Persistence / Privilege Escalation / Defense Evasion)

Design principle:
    Never assign every technique blindly to every alert, and never treat a
    successful SSH login alone as proof of malicious activity or T1078 abuse.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from ssh_analyzer.alerts import Alert, AlertEvidence
from ssh_analyzer.models import (
    EVENT_ACCEPTED_LOGIN,
    RULE_BRUTE_FORCE,
    RULE_INVALID_USERS,
    RULE_PASSWORD_SPRAY,
    RULE_REPEATED_USERNAME,
    RULE_SUCCESS_AFTER_FAILURES,
    AuthEvent,
    DetectionFinding,
)


# Allowed confidence ratings for each evidence-based mapping.
CONFIDENCE_LOW = "LOW"
CONFIDENCE_MEDIUM = "MEDIUM"
CONFIDENCE_HIGH = "HIGH"
VALID_CONFIDENCES = frozenset({CONFIDENCE_LOW, CONFIDENCE_MEDIUM, CONFIDENCE_HIGH})
_CONFIDENCE_RANK = {CONFIDENCE_LOW: 1, CONFIDENCE_MEDIUM: 2, CONFIDENCE_HIGH: 3}

# Canonical catalog of the four supported MITRE ATT&CK techniques.
TECHNIQUE_T1110 = "T1110"
TECHNIQUE_T1110_001 = "T1110.001"
TECHNIQUE_T1110_003 = "T1110.003"
TECHNIQUE_T1078 = "T1078"

SUPPORTED_TECHNIQUES: dict[str, dict[str, str]] = {
    TECHNIQUE_T1110: {
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": (
            "Adversaries use repeated authentication attempts to gain access to "
            "accounts when passwords are unknown."
        ),
    },
    TECHNIQUE_T1110_001: {
        "name": "Password Guessing",
        "tactic": "Credential Access",
        "description": (
            "Adversaries systematically guess passwords against a single or small "
            "set of specific accounts to obtain valid credentials."
        ),
    },
    TECHNIQUE_T1110_003: {
        "name": "Password Spraying",
        "tactic": "Credential Access",
        "description": (
            "Adversaries attempt authentication across many distinct usernames, "
            "often using common passwords to avoid account lockouts."
        ),
    },
    TECHNIQUE_T1078: {
        "name": "Valid Accounts",
        "tactic": "Initial Access",
        "description": (
            "Adversaries obtain and abuse credentials of existing accounts to "
            "gain initial access (and potentially persistence or privilege escalation)."
        ),
    },
}


@dataclass(frozen=True)
class MitreMapping:
    """Structured MITRE ATT&CK technique assignment backed by concrete evidence."""

    technique_id: str
    technique_name: str
    tactic: str
    description: str
    rule_id: str
    rationale: str
    confidence: str
    supporting_evidence: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.technique_id not in SUPPORTED_TECHNIQUES:
            valid = ", ".join(sorted(SUPPORTED_TECHNIQUES))
            raise ValueError(
                f"Unsupported technique_id {self.technique_id!r}. "
                f"Allowed values: {valid}"
            )
        if self.confidence not in VALID_CONFIDENCES:
            valid = ", ".join(sorted(VALID_CONFIDENCES))
            raise ValueError(
                f"Invalid confidence {self.confidence!r}. Allowed values: {valid}"
            )
        if not self.rule_id or not self.rule_id.strip():
            raise ValueError("rule_id must be a non-empty string")
        if not self.rationale or not self.rationale.strip():
            raise ValueError("rationale must be a non-empty explanation")
        if not self.supporting_evidence:
            raise ValueError(
                f"MITRE mapping {self.technique_id} requires non-empty supporting_evidence"
            )


def _format_evidence_lines(
    evidence: Sequence[AuthEvent | AlertEvidence],
    *,
    event_types: set[str] | None = None,
    limit: int = 10,
) -> tuple[str, ...]:
    """Extract concise, readable log evidence strings for a technique mapping."""
    lines: list[str] = []
    for item in evidence:
        if event_types is not None and item.event_type not in event_types:
            continue
        text = item.raw_line.strip() if item.raw_line else (
            f"{item.event_type} user={item.username} ip={item.source_ip}"
        )
        lines.append(text)
        if len(lines) >= limit:
            break
    return tuple(lines)


def _make_mapping(
    *,
    technique_id: str,
    rule_id: str,
    rationale: str,
    confidence: str,
    supporting_evidence: tuple[str, ...],
) -> MitreMapping:
    """Create a validated ``MitreMapping`` from the canonical technique catalog."""
    meta = SUPPORTED_TECHNIQUES[technique_id]
    return MitreMapping(
        technique_id=technique_id,
        technique_name=meta["name"],
        tactic=meta["tactic"],
        description=meta["description"],
        rule_id=rule_id,
        rationale=rationale,
        confidence=confidence,
        supporting_evidence=supporting_evidence,
    )


def _deduplicate_mappings(mappings: Sequence[MitreMapping]) -> list[MitreMapping]:
    """Prevent duplicate ``(technique_id, rule_id)`` entries, keeping highest confidence."""
    unique: dict[tuple[str, str], MitreMapping] = {}
    for mapping in mappings:
        key = (mapping.technique_id, mapping.rule_id)
        existing = unique.get(key)
        if existing is None or (
            _CONFIDENCE_RANK[mapping.confidence] > _CONFIDENCE_RANK[existing.confidence]
        ):
            unique[key] = mapping

    return sorted(unique.values(), key=lambda m: (m.technique_id, m.rule_id))


def _evaluate_mitre_mappings(
    *,
    rule_id: str,
    source_ip: str,
    failed_attempts: int,
    usernames: tuple[str, ...],
    successful_username: str | None,
    has_success_time: bool,
    evidence: Sequence[AuthEvent | AlertEvidence],
) -> list[MitreMapping]:
    """Apply conservative, evidence-based MITRE ATT&CK rules to normalized inputs."""
    if not evidence or failed_attempts < 1:
        return []

    known_users = tuple(sorted({u for u in usernames if u and u != "unknown"}))
    distinct_user_count = len(known_users)
    all_evidence = _format_evidence_lines(evidence)
    failure_evidence = _format_evidence_lines(
        [e for e in evidence if e.event_type != EVENT_ACCEPTED_LOGIN]
    )
    success_evidence = _format_evidence_lines(
        evidence, event_types={EVENT_ACCEPTED_LOGIN}
    )

    mappings: list[MitreMapping] = []

    if rule_id == RULE_BRUTE_FORCE:
        if failed_attempts >= 5 and failure_evidence:
            conf = CONFIDENCE_HIGH if failed_attempts >= 10 else CONFIDENCE_MEDIUM
            mappings.append(
                _make_mapping(
                    technique_id=TECHNIQUE_T1110,
                    rule_id=rule_id,
                    rationale=(
                        f"{source_ip} generated {failed_attempts} failed SSH attempts "
                        "within the detection window, consistent with brute-force activity."
                    ),
                    confidence=conf,
                    supporting_evidence=failure_evidence,
                )
            )
            if distinct_user_count == 1:
                mappings.append(
                    _make_mapping(
                        technique_id=TECHNIQUE_T1110_001,
                        rule_id=rule_id,
                        rationale=(
                            f"Repeated failures targeted a single account "
                            f"('{known_users[0]}'), consistent with password guessing."
                        ),
                        confidence=conf,
                        supporting_evidence=failure_evidence,
                    )
                )
            elif distinct_user_count >= 3:
                spray_conf = (
                    CONFIDENCE_HIGH if distinct_user_count >= 5 else CONFIDENCE_MEDIUM
                )
                mappings.append(
                    _make_mapping(
                        technique_id=TECHNIQUE_T1110_003,
                        rule_id=rule_id,
                        rationale=(
                            f"Failures spanned {distinct_user_count} distinct usernames "
                            "from one IP, which aligns with password spraying."
                        ),
                        confidence=spray_conf,
                        supporting_evidence=failure_evidence,
                    )
                )

    elif rule_id == RULE_REPEATED_USERNAME:
        if failed_attempts >= 3 and distinct_user_count == 1 and failure_evidence:
            conf = CONFIDENCE_HIGH if failed_attempts >= 10 else CONFIDENCE_MEDIUM
            mappings.append(
                _make_mapping(
                    technique_id=TECHNIQUE_T1110_001,
                    rule_id=rule_id,
                    rationale=(
                        f"{failed_attempts} failed attempts targeted the single account "
                        f"'{known_users[0]}' from {source_ip}, supporting password guessing."
                    ),
                    confidence=conf,
                    supporting_evidence=failure_evidence,
                )
            )
            if failed_attempts >= 5:
                mappings.append(
                    _make_mapping(
                        technique_id=TECHNIQUE_T1110,
                        rule_id=rule_id,
                        rationale=(
                            f"Volume ({failed_attempts} failures) also meets the parent "
                            "Brute Force technique threshold."
                        ),
                        confidence=conf,
                        supporting_evidence=failure_evidence,
                    )
                )

    elif rule_id == RULE_PASSWORD_SPRAY:
        if distinct_user_count >= 3 and failure_evidence:
            spray_conf = CONFIDENCE_HIGH if distinct_user_count >= 5 else CONFIDENCE_MEDIUM
            mappings.append(
                _make_mapping(
                    technique_id=TECHNIQUE_T1110_003,
                    rule_id=rule_id,
                    rationale=(
                        f"{source_ip} attempted {distinct_user_count} distinct usernames "
                        f"({', '.join(known_users[:5])}) within the detection window, "
                        "matching password spraying behavior."
                    ),
                    confidence=spray_conf,
                    supporting_evidence=failure_evidence,
                )
            )
            if failed_attempts >= 5:
                bf_conf = CONFIDENCE_HIGH if failed_attempts >= 10 else CONFIDENCE_MEDIUM
                mappings.append(
                    _make_mapping(
                        technique_id=TECHNIQUE_T1110,
                        rule_id=rule_id,
                        rationale=(
                            f"Total failure volume ({failed_attempts}) supports the parent "
                            "Brute Force technique."
                        ),
                        confidence=bf_conf,
                        supporting_evidence=failure_evidence,
                    )
                )

    elif rule_id == RULE_INVALID_USERS:
        # Conservative: invalid usernames indicate automated guessing/scanning,
        # NOT confirmed spraying against valid accounts or T1078 valid-account use.
        if failed_attempts >= 3 and failure_evidence:
            conf = CONFIDENCE_MEDIUM if failed_attempts >= 5 else CONFIDENCE_LOW
            mappings.append(
                _make_mapping(
                    technique_id=TECHNIQUE_T1110,
                    rule_id=rule_id,
                    rationale=(
                        f"{source_ip} made {failed_attempts} attempts against invalid "
                        "usernames, suggesting automated credential probing/brute force "
                        "rather than confirmed spraying of valid accounts."
                    ),
                    confidence=conf,
                    supporting_evidence=failure_evidence,
                )
            )

    elif rule_id == RULE_SUCCESS_AFTER_FAILURES:
        # Require BOTH preceding failures (>=3) AND a correlated successful login event
        # so a normal login alone is NEVER labeled as T1078.
        if (
            successful_username
            and has_success_time
            and failed_attempts >= 3
            and failure_evidence
            and success_evidence
        ):
            t1078_conf = CONFIDENCE_HIGH if failed_attempts >= 5 else CONFIDENCE_MEDIUM
            mappings.append(
                _make_mapping(
                    technique_id=TECHNIQUE_T1078,
                    rule_id=rule_id,
                    rationale=(
                        f"Successful SSH login for '{successful_username}' followed "
                        f"{failed_attempts} failed attempts from {source_ip}. This indicates "
                        "possible use of compromised valid credentials and requires analyst "
                        "verification (it is not proof of compromise on its own)."
                    ),
                    confidence=t1078_conf,
                    supporting_evidence=all_evidence,
                )
            )
            if failed_attempts >= 5:
                bf_conf = CONFIDENCE_HIGH if failed_attempts >= 10 else CONFIDENCE_MEDIUM
                mappings.append(
                    _make_mapping(
                        technique_id=TECHNIQUE_T1110,
                        rule_id=rule_id,
                        rationale=(
                            f"The {failed_attempts} failures preceding the successful login "
                            "support brute-force activity."
                        ),
                        confidence=bf_conf,
                        supporting_evidence=failure_evidence,
                    )
                )

    return _deduplicate_mappings(mappings)


def map_finding_to_mitre(finding: DetectionFinding) -> list[MitreMapping]:
    """Map a Phase 3 ``DetectionFinding`` to supported MITRE ATT&CK techniques."""
    if not isinstance(finding, DetectionFinding):
        raise TypeError(f"Expected DetectionFinding, got {type(finding).__name__}")

    return _evaluate_mitre_mappings(
        rule_id=finding.rule_id,
        source_ip=finding.source_ip,
        failed_attempts=finding.failed_attempts,
        usernames=finding.usernames,
        successful_username=finding.successful_username,
        has_success_time=finding.success_time is not None,
        evidence=finding.evidence,
    )


def map_alert_to_mitre(alert: Alert) -> list[MitreMapping]:
    """Map a Phase 5 ``Alert`` to supported MITRE ATT&CK techniques."""
    if not isinstance(alert, Alert):
        raise TypeError(f"Expected Alert, got {type(alert).__name__}")

    return _evaluate_mitre_mappings(
        rule_id=alert.rule_id,
        source_ip=alert.source_ip,
        failed_attempts=alert.failed_attempts,
        usernames=alert.target_usernames,
        successful_username=alert.successful_username,
        has_success_time=alert.success_time is not None,
        evidence=alert.evidence,
    )


def map_alerts_to_mitre(alerts: Sequence[Alert]) -> dict[str, list[MitreMapping]]:
    """Map a collection of alerts, returning ``{alert_id: [MitreMapping, ...]}``."""
    return {alert.alert_id: map_alert_to_mitre(alert) for alert in alerts}


def mitre_mapping_to_dict(mapping: MitreMapping) -> dict[str, object]:
    """Convert a ``MitreMapping`` to a JSON-serializable dictionary."""
    return {
        "technique_id": mapping.technique_id,
        "technique_name": mapping.technique_name,
        "tactic": mapping.tactic,
        "description": mapping.description,
        "rule_id": mapping.rule_id,
        "rationale": mapping.rationale,
        "confidence": mapping.confidence,
        "supporting_evidence": list(mapping.supporting_evidence),
    }
