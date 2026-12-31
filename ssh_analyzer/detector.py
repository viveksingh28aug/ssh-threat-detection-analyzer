"""Time-windowed SSH threat detection engine (Phase 3).

Analyzes validated, UTC-normalized ``AuthEvent`` objects produced by
``ssh_analyzer.parser`` and identifies:
- Escalating SSH brute-force attempts (MEDIUM / HIGH / CRITICAL)
- Password spraying across multiple usernames from one IP
- Repeated password guessing against a single username
- Successful SSH logins following repeated failures from the same IP
- Repeated attempts against invalid (non-existent) usernames

Risk scoring (0-100), MITRE ATT&CK mapping, alert exports, and SQLite
investigation persistence are intentionally deferred to later phases.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timezone
from typing import Sequence

from ssh_analyzer.models import (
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
    DetectionFinding,
    DetectionResult,
)


def _ensure_utc(events: Sequence[AuthEvent]) -> list[AuthEvent]:
    """Validate timestamps are timezone-aware and sort events chronologically in UTC."""
    normalized: list[AuthEvent] = []
    for event in events:
        if event.timestamp.tzinfo is None or event.timestamp.utcoffset() is None:
            raise ValueError(
                f"AuthEvent timestamp must be timezone-aware UTC, got naive "
                f"datetime {event.timestamp!r} from {event.source_file}:{event.line_number}"
            )
        if event.timestamp.tzinfo != timezone.utc:
            # Create a lightweight copy normalized to UTC without mutating input.
            event = AuthEvent(
                timestamp=event.timestamp.astimezone(timezone.utc),
                event_type=event.event_type,
                source_ip=event.source_ip,
                username=event.username,
                count=event.count,
                is_invalid_user=event.is_invalid_user,
                source_port=event.source_port,
                auth_method=event.auth_method,
                hostname=event.hostname,
                pid=event.pid,
                source_file=event.source_file,
                line_number=event.line_number,
                raw_line=event.raw_line,
                fingerprint=event.fingerprint,
            )
        normalized.append(event)

    normalized.sort(
        key=lambda event: (event.timestamp, event.source_file, event.line_number)
    )
    return normalized


def _deduplicate_exact_records(events: list[AuthEvent]) -> tuple[list[AuthEvent], int]:
    """Skip exact duplicate event records (same file, line number, and fingerprint).

    Separate lines with the same raw text (for example two same-second retries
    on line 5 and line 6) have different line numbers and are always preserved.
    """
    seen_locations: set[tuple[str, int, str]] = set()
    unique_events: list[AuthEvent] = []
    duplicates_skipped = 0

    for event in events:
        if event.line_number > 0 and event.fingerprint:
            location_key = (event.source_file, event.line_number, event.fingerprint)
            if location_key in seen_locations:
                duplicates_skipped += 1
                continue
            seen_locations.add(location_key)
        unique_events.append(event)

    return unique_events, duplicates_skipped


def _weighted_count(events: Sequence[AuthEvent]) -> int:
    """Return total attempts represented by events (respecting PAM summary counts)."""
    return sum(event.count for event in events)


def _known_usernames(events: Sequence[AuthEvent]) -> tuple[str, ...]:
    """Return sorted unique usernames, excluding the ``unknown`` placeholder."""
    return tuple(sorted({e.username for e in events if e.username and e.username != "unknown"}))


def _invalid_usernames(events: Sequence[AuthEvent]) -> tuple[str, ...]:
    """Return sorted unique usernames flagged by OpenSSH as invalid/non-existent."""
    return tuple(
        sorted(
            {
                e.username
                for e in events
                if e.is_invalid_user and e.username and e.username != "unknown"
            }
        )
    )


def _collapse_paired_invalid_user_events(
    events: Sequence[AuthEvent],
    pair_window_seconds: int = 2,
) -> tuple[list[AuthEvent], int]:
    """Avoid double-counting OpenSSH's two-line invalid-user sequence.

    OpenSSH often writes both lines for a single failed login attempt:
      1. ``Invalid user oracle from 203.0.113.55 port 49123``
      2. ``Failed password for invalid user oracle from 203.0.113.55 port 49123 ssh2``

    When a standalone ``invalid_user`` event is followed shortly (<= 2s) by a
    matching ``failed_password`` event from the same IP and username (and matching
    port/PID when present), this helper treats the standalone line as paired so
    one real login attempt is counted once instead of twice.
    """
    failed_passwords_by_key: dict[tuple[str, str], list[AuthEvent]] = defaultdict(list)
    for event in events:
        if event.event_type == EVENT_FAILED_PASSWORD:
            failed_passwords_by_key[(event.source_ip, event.username)].append(event)

    effective_failures: list[AuthEvent] = []
    collapsed_count = 0

    for event in events:
        if not event.is_failure:
            continue

        if event.event_type == EVENT_INVALID_USER:
            candidates = failed_passwords_by_key.get((event.source_ip, event.username), [])
            is_paired = False
            for candidate in candidates:
                delta = (candidate.timestamp - event.timestamp).total_seconds()
                if 0 <= delta <= pair_window_seconds:
                    same_port = (
                        event.source_port is None
                        or candidate.source_port is None
                        or event.source_port == candidate.source_port
                    )
                    same_pid = (
                        event.pid is None
                        or candidate.pid is None
                        or event.pid == candidate.pid
                    )
                    if same_port and same_pid:
                        is_paired = True
                        break
            if is_paired:
                collapsed_count += 1
                continue

        effective_failures.append(event)

    return effective_failures, collapsed_count


def find_peak_failure_window(
    events: Sequence[AuthEvent],
    window_seconds: int,
) -> list[AuthEvent]:
    """Find the sliding time window with the highest weighted failure count.

    Unlike stopping at the first event that hits a threshold (which under-reports
    large bursts), this scans the full timeline to capture the true peak volume.
    Uses a two-pointer sliding window in O(n) time.
    """
    if not events:
        return []

    best_start = 0
    best_end = 0
    best_count = 0

    start = 0
    running_count = 0

    for end, current in enumerate(events):
        running_count += current.count
        while (current.timestamp - events[start].timestamp).total_seconds() > window_seconds:
            running_count -= events[start].count
            start += 1

        if running_count > best_count:
            best_count = running_count
            best_start = start
            best_end = end + 1

    return list(events[best_start:best_end])


def find_peak_username_window(
    events: Sequence[AuthEvent],
    window_seconds: int,
) -> list[AuthEvent]:
    """Find the sliding window targeting the most distinct known usernames."""
    if not events:
        return []

    best_window: list[AuthEvent] = []
    best_user_count = 0

    start = 0
    user_freq: dict[str, int] = defaultdict(int)

    for end, current in enumerate(events):
        if current.username and current.username != "unknown":
            user_freq[current.username] += 1

        while (current.timestamp - events[start].timestamp).total_seconds() > window_seconds:
            dropped = events[start]
            if dropped.username and dropped.username != "unknown":
                user_freq[dropped.username] -= 1
                if user_freq[dropped.username] == 0:
                    del user_freq[dropped.username]
            start += 1

        distinct_count = len(user_freq)
        if distinct_count > best_user_count or (
            distinct_count == best_user_count
            and _weighted_count(events[start : end + 1]) > _weighted_count(best_window)
        ):
            best_user_count = distinct_count
            best_window = list(events[start : end + 1])

    return best_window


def brute_force_severity(failure_count: int, config: DetectionConfig) -> str | None:
    """Map a failure count inside ``window_seconds`` to an escalating severity.

    Returns ``None`` if the count is below the MEDIUM threshold.
    """
    if failure_count >= config.brute_force_critical_threshold:
        return SEVERITY_CRITICAL
    if failure_count >= config.brute_force_high_threshold:
        return SEVERITY_HIGH
    if failure_count >= config.brute_force_medium_threshold:
        return SEVERITY_MEDIUM
    return None


def _make_finding(
    *,
    rule_id: str,
    source_ip: str,
    severity: str,
    reason: str,
    evidence: Sequence[AuthEvent],
    successful_username: str | None = None,
    success_time=None,
) -> DetectionFinding:
    """Construct a standardized ``DetectionFinding`` from supporting evidence."""
    timestamps = [event.timestamp for event in evidence]
    usernames = _known_usernames(evidence)
    return DetectionFinding(
        rule_id=rule_id,
        source_ip=source_ip,
        severity=severity,
        reason=reason,
        failed_attempts=_weighted_count(evidence),
        distinct_usernames=len(usernames),
        first_seen=min(timestamps),
        last_seen=max(timestamps),
        usernames=usernames,
        invalid_usernames=_invalid_usernames(evidence),
        evidence=tuple(evidence),
        successful_username=successful_username,
        success_time=success_time,
    )


def detect_brute_force(
    failures_by_ip: dict[str, list[AuthEvent]],
    config: DetectionConfig,
) -> list[DetectionFinding]:
    """Detect repeated SSH failures from a single IP using escalating thresholds.

    Default thresholds (per 5-minute / 300-second window):
    - >= 5 failures: MEDIUM
    - >= 10 failures: HIGH
    - >= 20 failures: CRITICAL
    """
    findings: list[DetectionFinding] = []

    for source_ip, failures in sorted(failures_by_ip.items()):
        peak_window = find_peak_failure_window(failures, config.window_seconds)
        count = _weighted_count(peak_window)
        severity = brute_force_severity(count, config)
        if severity is None:
            continue

        findings.append(
            _make_finding(
                rule_id=RULE_BRUTE_FORCE,
                source_ip=source_ip,
                severity=severity,
                reason=(
                    f"{count} failed SSH login attempts from {source_ip} within "
                    f"{config.window_seconds} seconds ({severity} threshold)"
                ),
                evidence=peak_window,
            )
        )

    return findings


def detect_password_spraying(
    failures_by_ip: dict[str, list[AuthEvent]],
    config: DetectionConfig,
) -> list[DetectionFinding]:
    """Detect one IP attempting authentication against multiple distinct usernames."""
    findings: list[DetectionFinding] = []

    for source_ip, failures in sorted(failures_by_ip.items()):
        peak_window = find_peak_username_window(failures, config.window_seconds)
        usernames = _known_usernames(peak_window)
        if len(usernames) < config.password_spray_threshold:
            continue

        # Escalate severity when a wide spray hits many accounts.
        if len(usernames) >= config.password_spray_threshold * 3:
            severity = SEVERITY_HIGH
        else:
            severity = SEVERITY_MEDIUM

        findings.append(
            _make_finding(
                rule_id=RULE_PASSWORD_SPRAY,
                source_ip=source_ip,
                severity=severity,
                reason=(
                    f"{source_ip} attempted {len(usernames)} distinct usernames "
                    f"within {config.window_seconds} seconds"
                ),
                evidence=peak_window,
            )
        )

    return findings


def detect_repeated_username_failures(
    failures_by_ip: dict[str, list[AuthEvent]],
    config: DetectionConfig,
) -> list[DetectionFinding]:
    """Detect repeated failed attempts targeting the same username from one IP."""
    findings: list[DetectionFinding] = []

    for source_ip, failures in sorted(failures_by_ip.items()):
        by_user: dict[str, list[AuthEvent]] = defaultdict(list)
        for event in failures:
            if event.username and event.username != "unknown":
                by_user[event.username].append(event)

        for username, user_failures in sorted(by_user.items()):
            peak_window = find_peak_failure_window(user_failures, config.window_seconds)
            count = _weighted_count(peak_window)
            if count < config.username_failure_threshold:
                continue

            severity = brute_force_severity(count, config) or SEVERITY_MEDIUM
            findings.append(
                _make_finding(
                    rule_id=RULE_REPEATED_USERNAME,
                    source_ip=source_ip,
                    severity=severity,
                    reason=(
                        f"{count} failed SSH login attempts targeting username "
                        f"'{username}' from {source_ip} within "
                        f"{config.window_seconds} seconds"
                    ),
                    evidence=peak_window,
                )
            )

    return findings


def detect_success_after_failures(
    failures_by_ip: dict[str, list[AuthEvent]],
    successes_by_ip: dict[str, list[AuthEvent]],
    config: DetectionConfig,
) -> list[DetectionFinding]:
    """Detect successful SSH logins preceded by repeated failures from the same IP.

    Evaluates chronologically so a normal login *before* failures is never flagged.
    Reports at most one finding per ``(source_ip, successful_username)``, keeping
    the occurrence with the highest number of preceding failures.
    """
    best_by_account: dict[tuple[str, str], DetectionFinding] = {}

    for source_ip, successes in sorted(successes_by_ip.items()):
        failures = failures_by_ip.get(source_ip, [])
        if not failures:
            continue

        for success in successes:
            preceding = [
                failure
                for failure in failures
                if 0
                <= (success.timestamp - failure.timestamp).total_seconds()
                <= config.success_window_seconds
            ]
            failure_count = _weighted_count(preceding)
            if failure_count < config.success_after_failures_threshold:
                continue

            key = (source_ip, success.username)
            existing = best_by_account.get(key)
            if existing is not None and existing.failed_attempts >= failure_count:
                continue

            # Preserve the preceding failures as evidence (failed_attempts counts only failures).
            evidence_events = tuple(preceding)
            timestamps = [e.timestamp for e in evidence_events]
            usernames = _known_usernames(evidence_events)
            best_by_account[key] = DetectionFinding(
                rule_id=RULE_SUCCESS_AFTER_FAILURES,
                source_ip=source_ip,
                severity=SEVERITY_CRITICAL,
                reason=(
                    f"Successful SSH login for '{success.username}' from {source_ip} "
                    f"after {failure_count} failed attempts within "
                    f"{config.success_window_seconds} seconds"
                ),
                failed_attempts=failure_count,
                distinct_usernames=len(usernames),
                first_seen=min(timestamps),
                last_seen=max(timestamps),
                usernames=usernames,
                invalid_usernames=_invalid_usernames(evidence_events),
                evidence=evidence_events + (success,),
                successful_username=success.username,
                success_time=success.timestamp,
            )

    return sorted(
        best_by_account.values(),
        key=lambda f: (f.source_ip, f.successful_username or ""),
    )


def detect_repeated_invalid_users(
    failures_by_ip: dict[str, list[AuthEvent]],
    config: DetectionConfig,
) -> list[DetectionFinding]:
    """Detect repeated attempts against non-existent usernames from one source IP."""
    findings: list[DetectionFinding] = []

    for source_ip, failures in sorted(failures_by_ip.items()):
        invalid_events = [event for event in failures if event.is_invalid_user]
        if not invalid_events:
            continue

        peak_window = find_peak_failure_window(invalid_events, config.window_seconds)
        count = _weighted_count(peak_window)
        if count < config.invalid_user_threshold:
            continue

        invalid_names = _invalid_usernames(peak_window)
        severity = SEVERITY_HIGH if count >= config.brute_force_high_threshold else SEVERITY_MEDIUM

        findings.append(
            _make_finding(
                rule_id=RULE_INVALID_USERS,
                source_ip=source_ip,
                severity=severity,
                reason=(
                    f"{count} attempts against invalid usernames from {source_ip} "
                    f"within {config.window_seconds} seconds "
                    f"({len(invalid_names)} distinct invalid accounts)"
                ),
                evidence=peak_window,
            )
        )

    return findings


def run_detections(
    events: Sequence[AuthEvent],
    config: DetectionConfig | None = None,
) -> DetectionResult:
    """Run all Phase 3 SSH threat detection rules on parsed ``AuthEvent`` objects.

    Args:
        events: Sequence of timezone-aware ``AuthEvent`` objects from the parser.
        config: Optional ``DetectionConfig``. Uses default thresholds when omitted.

    Returns:
        A ``DetectionResult`` with aggregated counts and all triggered findings.
    """
    active_config = config if config is not None else DetectionConfig()
    ordered_events = _ensure_utc(events)
    unique_events, duplicate_skipped = _deduplicate_exact_records(ordered_events)
    effective_failures, paired_collapsed = _collapse_paired_invalid_user_events(
        unique_events
    )

    failures_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    successes_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    attempts_by_ip: dict[str, int] = defaultdict(int)
    attempts_by_user: dict[str, int] = defaultdict(int)

    total_failed = 0
    total_successful = 0
    total_connections = 0

    for event in effective_failures:
        total_failed += event.count
        failures_by_ip[event.source_ip].append(event)
        attempts_by_ip[event.source_ip] += event.count
        attempts_by_user[event.username] += event.count

    for event in unique_events:
        if event.is_success:
            total_successful += event.count
            successes_by_ip[event.source_ip].append(event)
        elif event.event_type == EVENT_CONNECTION_ATTEMPT:
            total_connections += event.count

    findings: list[DetectionFinding] = []
    findings.extend(detect_brute_force(failures_by_ip, active_config))
    findings.extend(detect_password_spraying(failures_by_ip, active_config))
    findings.extend(detect_repeated_username_failures(failures_by_ip, active_config))
    findings.extend(
        detect_success_after_failures(failures_by_ip, successes_by_ip, active_config)
    )
    findings.extend(detect_repeated_invalid_users(failures_by_ip, active_config))

    severity_rank = {
        SEVERITY_CRITICAL: 0,
        SEVERITY_HIGH: 1,
        SEVERITY_MEDIUM: 2,
    }
    findings.sort(
        key=lambda f: (severity_rank.get(f.severity, 99), f.source_ip, f.rule_id)
    )

    return DetectionResult(
        config=active_config,
        total_events_analyzed=len(unique_events),
        total_failed_attempts=total_failed,
        total_successful_logins=total_successful,
        total_connection_attempts=total_connections,
        duplicate_events_skipped=duplicate_skipped,
        paired_invalid_user_events_collapsed=paired_collapsed,
        attempts_by_ip=dict(attempts_by_ip),
        attempts_by_user=dict(attempts_by_user),
        findings=findings,
    )
