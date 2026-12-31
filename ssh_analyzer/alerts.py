"""Structured alert generation and safe JSON/CSV export (Phase 5).

Converts Phase 3 ``DetectionFinding`` and Phase 4 ``RiskScore`` objects into
immutable, investigation-ready ``Alert`` objects with:
- Deterministic unique alert IDs
- Validated statuses (NEW, INVESTIGATING, RESOLVED, FALSE_POSITIVE)
- Rule-specific SOC L1 analyst recommendations
- Structured supporting evidence (without leaking local directory paths)
- Safe JSON and RFC-4180 CSV export with formula-injection protection (CWE-1236)

MITRE ATT&CK mapping, SQLite persistence, CLI integration, and dashboard
upgrades are intentionally deferred to later phases.
"""

from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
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
from ssh_analyzer.scoring import RiskScore, score_findings


# Valid incident-triage statuses for an alert lifecycle.
ALERT_STATUS_NEW = "NEW"
ALERT_STATUS_INVESTIGATING = "INVESTIGATING"
ALERT_STATUS_RESOLVED = "RESOLVED"
ALERT_STATUS_FALSE_POSITIVE = "FALSE_POSITIVE"

VALID_ALERT_STATUSES = frozenset(
    {
        ALERT_STATUS_NEW,
        ALERT_STATUS_INVESTIGATING,
        ALERT_STATUS_RESOLVED,
        ALERT_STATUS_FALSE_POSITIVE,
    }
)

VALID_SEVERITIES = frozenset(
    {
        SEVERITY_LOW,
        SEVERITY_MEDIUM,
        SEVERITY_HIGH,
        SEVERITY_CRITICAL,
    }
)

# Characters that trigger formula execution when opened in Excel / LibreOffice / Sheets.
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

# Human-readable titles for each detection rule.
RULE_TITLES: dict[str, str] = {
    RULE_BRUTE_FORCE: "SSH Brute-Force Attack Detected",
    RULE_PASSWORD_SPRAY: "SSH Password Spraying Detected",
    RULE_REPEATED_USERNAME: "Repeated SSH Failures Against Single Account",
    RULE_SUCCESS_AFTER_FAILURES: "Successful SSH Login After Repeated Failures",
    RULE_INVALID_USERS: "Repeated SSH Attempts Against Invalid Usernames",
}

# Practical SOC L1 response playbooks mapped by rule ID.
RULE_RECOMMENDATIONS: dict[str, tuple[str, ...]] = {
    RULE_SUCCESS_AFTER_FAILURES: (
        "Immediately verify whether the successful login was authorized with the account owner.",
        "Check active SSH sessions, recent shell history, and new authorized_keys entries on the target host.",
        "Escalate to Incident Response (Tier 2) if the login is unexpected or from an untrusted IP.",
        "Reset credentials / revoke SSH keys and consider temporarily blocking the source IP.",
    ),
    RULE_BRUTE_FORCE: (
        "Verify whether the source IP belongs to a known admin host, VPN, or authorized scanner.",
        "Check if any successful SSH login occurred from this IP before or after the burst.",
        "Consider blocking or rate-limiting the source IP via firewall or fail2ban.",
        "Confirm SSH hardening: disable password auth and root login where possible.",
    ),
    RULE_PASSWORD_SPRAY: (
        "Identify all targeted usernames and check whether any of them are privileged or active accounts.",
        "Confirm whether any targeted account had a successful login from this IP or related subnets.",
        "Review firewall/fail2ban rules to throttle repeated multi-account SSH attempts.",
        "Enforce key-based authentication and MFA/bastion access for SSH services.",
    ),
    RULE_REPEATED_USERNAME: (
        "Confirm whether the targeted account exists and check if the owner forgot their password/key.",
        "Look for concurrent failures against the same username from other source IPs.",
        "If unauthorized, restrict SSH access to the account and block the offending source IP.",
    ),
    RULE_INVALID_USERS: (
        "Check whether the source IP is performing automated internet-wide SSH scanning.",
        "Verify no unexpected usernames or default vendor accounts exist on the target host.",
        "Ensure SSH is not exposed unnecessarily to the public internet; restrict via firewall/VPN.",
    ),
}

# Stable column order for CSV alert exports.
CSV_COLUMNS: tuple[str, ...] = (
    "alert_id",
    "status",
    "severity",
    "risk_score",
    "rule_id",
    "title",
    "source_ip",
    "target_usernames",
    "failed_attempts",
    "successful_username",
    "first_seen",
    "last_seen",
    "created_at",
    "description",
    "recommended_actions",
    "evidence",
)


@dataclass(frozen=True)
class AlertEvidence:
    """Minimal, export-safe snapshot of one supporting authentication log event."""

    timestamp: str
    event_type: str
    source_ip: str
    username: str
    source_file: str
    line_number: int
    raw_line: str


@dataclass(frozen=True)
class Alert:
    """Structured, investigation-ready security alert generated from a scored finding."""

    alert_id: str
    source_ip: str
    rule_id: str
    risk_score: int
    severity: str
    title: str
    description: str
    evidence: tuple[AlertEvidence, ...]
    recommended_actions: tuple[str, ...]
    created_at: datetime
    status: str = ALERT_STATUS_NEW
    target_usernames: tuple[str, ...] = ()
    failed_attempts: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    successful_username: str | None = None
    success_time: datetime | None = None
    overlapping_with_rule: str | None = None

    def __post_init__(self) -> None:
        validate_alert(self)


def validate_status(status: str) -> str:
    """Validate and normalize an alert status string."""
    if not isinstance(status, str):
        raise ValueError(f"Alert status must be a string, got {type(status).__name__}")
    normalized = status.strip().upper()
    if normalized not in VALID_ALERT_STATUSES:
        valid = ", ".join(sorted(VALID_ALERT_STATUSES))
        raise ValueError(f"Invalid alert status {status!r}. Expected one of: {valid}")
    return normalized


def validate_alert(alert: Alert) -> None:
    """Validate core invariants on an ``Alert`` instance."""
    if not alert.alert_id or not isinstance(alert.alert_id, str):
        raise ValueError("alert_id must be a non-empty string")
    if not alert.source_ip or not isinstance(alert.source_ip, str):
        raise ValueError("source_ip must be a non-empty string")
    if not alert.rule_id or not isinstance(alert.rule_id, str):
        raise ValueError("rule_id must be a non-empty string")
    if not alert.title or not isinstance(alert.title, str):
        raise ValueError("title must be a non-empty string")
    if (
        not isinstance(alert.risk_score, int)
        or isinstance(alert.risk_score, bool)
        or not (0 <= alert.risk_score <= 100)
    ):
        raise ValueError(f"risk_score must be an integer 0-100, got {alert.risk_score!r}")
    if alert.severity not in VALID_SEVERITIES:
        raise ValueError(f"Invalid alert severity: {alert.severity!r}")
    if alert.status not in VALID_ALERT_STATUSES:
        raise ValueError(f"Invalid alert status: {alert.status!r}")
    if alert.failed_attempts < 0 or isinstance(alert.failed_attempts, bool):
        raise ValueError(f"failed_attempts must be >= 0, got {alert.failed_attempts!r}")
    if alert.created_at.tzinfo is None or alert.created_at.utcoffset() is None:
        raise ValueError("created_at must be a timezone-aware datetime")


def generate_alert_id(finding: DetectionFinding) -> str:
    """Create a deterministic, collision-resistant alert ID for a finding.

    Using a SHA-256 digest of the finding's core identity means re-analyzing the
    same log file produces the same alert ID instead of duplicate tickets.
    """
    payload = "|".join(
        [
            finding.rule_id,
            finding.source_ip,
            finding.first_seen.astimezone(timezone.utc).isoformat(),
            finding.last_seen.astimezone(timezone.utc).isoformat(),
            ",".join(finding.usernames),
            finding.successful_username or "",
            "" if finding.success_time is None else finding.success_time.astimezone(timezone.utc).isoformat(),
        ]
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12].upper()
    return f"SSH-{digest}"


def _safe_source_label(source_file: str) -> str:
    """Strip directory paths from log filenames to avoid leaking local paths."""
    if not source_file or source_file.startswith("<"):
        return source_file or "<memory>"
    return Path(source_file).name


def _snapshot_evidence(events: Sequence[AuthEvent]) -> tuple[AlertEvidence, ...]:
    """Convert raw ``AuthEvent`` objects into export-safe ``AlertEvidence`` records."""
    snapshots: list[AlertEvidence] = []
    for event in events:
        snapshots.append(
            AlertEvidence(
                timestamp=event.timestamp.astimezone(timezone.utc).isoformat(),
                event_type=event.event_type,
                source_ip=event.source_ip,
                username=event.username,
                source_file=_safe_source_label(event.source_file),
                line_number=event.line_number,
                raw_line=event.raw_line,
            )
        )
    return tuple(snapshots)


def get_recommendations(rule_id: str, severity: str) -> tuple[str, ...]:
    """Return practical SOC L1 analyst actions for a rule and severity."""
    base_actions = RULE_RECOMMENDATIONS.get(
        rule_id,
        (
            "Review the supporting log evidence and verify whether activity is authorized.",
            "Document investigation notes and escalate if compromise is suspected.",
        ),
    )
    if severity == SEVERITY_CRITICAL and rule_id != RULE_SUCCESS_AFTER_FAILURES:
        return base_actions + (
            "Prioritize immediate triage due to CRITICAL risk score.",
        )
    return base_actions


def build_alert(
    risk_score: RiskScore,
    *,
    created_at: datetime | None = None,
    status: str = ALERT_STATUS_NEW,
) -> Alert:
    """Convert one Phase 4 ``RiskScore`` (wrapping a ``DetectionFinding``) into an ``Alert``."""
    if not isinstance(risk_score, RiskScore):
        raise TypeError(f"Expected RiskScore, got {type(risk_score).__name__}")

    finding = risk_score.finding
    normalized_status = validate_status(status)
    timestamp = created_at if created_at is not None else datetime.now(timezone.utc)
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("created_at must be timezone-aware")
    timestamp = timestamp.astimezone(timezone.utc)

    title = RULE_TITLES.get(finding.rule_id, f"SSH Alert: {finding.rule_id}")
    description = finding.reason
    if risk_score.overlapping_with_rule:
        description += (
            f" (Correlated: shares {risk_score.overlapping_evidence_count} event(s) "
            f"with '{risk_score.overlapping_with_rule}'; risk score was not inflated.)"
        )

    return Alert(
        alert_id=generate_alert_id(finding),
        source_ip=finding.source_ip,
        rule_id=finding.rule_id,
        risk_score=risk_score.final_score,
        severity=risk_score.severity,
        title=title,
        description=description,
        evidence=_snapshot_evidence(finding.evidence),
        recommended_actions=get_recommendations(finding.rule_id, risk_score.severity),
        created_at=timestamp,
        status=normalized_status,
        target_usernames=finding.usernames,
        failed_attempts=finding.failed_attempts,
        first_seen=finding.first_seen.astimezone(timezone.utc),
        last_seen=finding.last_seen.astimezone(timezone.utc),
        successful_username=finding.successful_username,
        success_time=(
            finding.success_time.astimezone(timezone.utc)
            if finding.success_time is not None
            else None
        ),
        overlapping_with_rule=risk_score.overlapping_with_rule,
    )


def build_alerts(
    risk_scores: Sequence[RiskScore],
    *,
    created_at: datetime | None = None,
) -> list[Alert]:
    """Convert a sequence of ``RiskScore`` objects into alerts sorted highest risk first."""
    timestamp = created_at if created_at is not None else datetime.now(timezone.utc)
    alerts = [build_alert(scored, created_at=timestamp) for scored in risk_scores]
    alerts.sort(key=lambda a: (-a.risk_score, a.source_ip, a.rule_id, a.alert_id))
    return alerts


def build_alerts_from_findings(
    findings: Sequence[DetectionFinding],
    *,
    created_at: datetime | None = None,
) -> list[Alert]:
    """Score Phase 3 findings via Phase 4 and build structured alerts in one call."""
    scored = score_findings(findings)
    return build_alerts(scored, created_at=created_at)


def update_alert_status(alert: Alert, new_status: str) -> Alert:
    """Return a copy of ``alert`` with a validated updated lifecycle status."""
    if not isinstance(alert, Alert):
        raise TypeError(f"Expected Alert, got {type(alert).__name__}")
    validated = validate_status(new_status)
    return replace(alert, status=validated)


def sanitize_csv_cell(value: object) -> str:
    """Neutralize CSV formula-injection payloads (CWE-1236) before writing a cell.

    Spreadsheet apps (Excel, LibreOffice Calc, Google Sheets) can evaluate cells
    starting with ``=``, ``+``, ``-``, ``@``, tab, or carriage return as formulas.
    Prefixing such values with a single quote forces them to display as plain text.
    """
    text = "" if value is None else str(value)
    if not text:
        return ""

    # Catch both direct prefixes (e.g. "=cmd") and whitespace-padded tricks (e.g. "  =cmd").
    if text.startswith(CSV_FORMULA_PREFIXES) or text.lstrip(" \t\r\n").startswith(
        ("=", "+", "-", "@")
    ):
        return f"'{text}"
    return text


def alert_to_dict(alert: Alert) -> dict[str, object]:
    """Convert an ``Alert`` into a clean, JSON-serializable dictionary."""
    return {
        "alert_id": alert.alert_id,
        "status": alert.status,
        "severity": alert.severity,
        "risk_score": alert.risk_score,
        "rule_id": alert.rule_id,
        "title": alert.title,
        "description": alert.description,
        "source_ip": alert.source_ip,
        "target_usernames": list(alert.target_usernames),
        "failed_attempts": alert.failed_attempts,
        "successful_username": alert.successful_username,
        "success_time": alert.success_time.isoformat() if alert.success_time else None,
        "first_seen": alert.first_seen.isoformat() if alert.first_seen else None,
        "last_seen": alert.last_seen.isoformat() if alert.last_seen else None,
        "created_at": alert.created_at.isoformat(),
        "overlapping_with_rule": alert.overlapping_with_rule,
        "recommended_actions": list(alert.recommended_actions),
        "evidence": [
            {
                "timestamp": ev.timestamp,
                "event_type": ev.event_type,
                "source_ip": ev.source_ip,
                "username": ev.username,
                "source_file": ev.source_file,
                "line_number": ev.line_number,
                "raw_line": ev.raw_line,
            }
            for ev in alert.evidence
        ],
    }


def export_alerts_json(
    alerts: Sequence[Alert],
    output_path: str | Path | None = None,
    *,
    indent: int = 2,
) -> str:
    """Serialize alerts to a structured JSON string and optionally save to disk."""
    payload = {
        "schema_version": "2.0",
        "alert_count": len(alerts),
        "alerts": [alert_to_dict(alert) for alert in alerts],
    }
    json_text = json.dumps(payload, indent=indent, ensure_ascii=False)

    if output_path is not None:
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json_text + "\n", encoding="utf-8")

    return json_text


def export_alerts_csv(
    alerts: Sequence[Alert],
    output_path: str | Path | None = None,
) -> str:
    """Export alerts to RFC-4180 CSV with formula-injection protection.

    Uses ``csv.DictWriter`` so commas, double quotes, and multiline evidence
    entries are properly quoted and round-trip cleanly in spreadsheets or Python.
    """
    buffer = StringIO()
    writer = csv.DictWriter(
        buffer,
        fieldnames=list(CSV_COLUMNS),
        quoting=csv.QUOTE_MINIMAL,
        lineterminator="\n",
    )
    writer.writeheader()

    for alert in alerts:
        evidence_text = "\n".join(
            f"{ev.source_file}:{ev.line_number} | {ev.raw_line}"
            for ev in alert.evidence
        )
        row = {
            "alert_id": sanitize_csv_cell(alert.alert_id),
            "status": sanitize_csv_cell(alert.status),
            "severity": sanitize_csv_cell(alert.severity),
            "risk_score": alert.risk_score,
            "rule_id": sanitize_csv_cell(alert.rule_id),
            "title": sanitize_csv_cell(alert.title),
            "source_ip": sanitize_csv_cell(alert.source_ip),
            "target_usernames": sanitize_csv_cell(";".join(alert.target_usernames)),
            "failed_attempts": alert.failed_attempts,
            "successful_username": sanitize_csv_cell(alert.successful_username or ""),
            "first_seen": sanitize_csv_cell(alert.first_seen.isoformat() if alert.first_seen else ""),
            "last_seen": sanitize_csv_cell(alert.last_seen.isoformat() if alert.last_seen else ""),
            "created_at": sanitize_csv_cell(alert.created_at.isoformat()),
            "description": sanitize_csv_cell(alert.description),
            "recommended_actions": sanitize_csv_cell(" | ".join(alert.recommended_actions)),
            "evidence": sanitize_csv_cell(evidence_text),
        }
        writer.writerow(row)

    csv_text = buffer.getvalue()

    if output_path is not None:
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(csv_text, encoding="utf-8", newline="")

    return csv_text
