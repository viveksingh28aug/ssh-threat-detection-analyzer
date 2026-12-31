"""Robust Linux SSH authentication log parser.

Uses only the Python standard library to:
- Support multiple common OpenSSH and PAM log formats.
- Strictly validate timestamps (normalized to timezone-aware UTC) and IPv4 addresses.
- Handle malformed, truncated, or invalid log lines safely without crashing.
- Collect events across multiple log files while preserving raw evidence.
- Deduplicate overlapping/re-ingested log entries without dropping legitimate
  repeated SSH authentication attempts inside the same file.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from ssh_analyzer.models import (
    EVENT_ACCEPTED_LOGIN,
    EVENT_AUTH_FAILURE,
    EVENT_CONNECTION_ATTEMPT,
    EVENT_FAILED_PASSWORD,
    EVENT_INVALID_USER,
    AuthEvent,
    ParseIssue,
    ParseResult,
)


# Fixed English month mapping avoids locale-dependent strptime failures.
MONTHS: dict[str, int] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

# Match either ISO-8601 (e.g. 2026-04-09T13:32:00Z) or classic syslog (Apr  9 13:32:00).
TIMESTAMP_PATTERN = re.compile(
    r"^(?:"
    r"(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)"
    r"|"
    r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
    r")\s+"
)

# Extract optional hostname and sshd PID immediately after the timestamp.
HEADER_PATTERN = re.compile(
    r"^(?P<hostname>\S+)\s+sshd(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

# Capture candidate dotted-quad IPv4 strings; strict range checking is done by validate_ipv4().
IPV4_CAPTURE = r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})"
PORT_CAPTURE = r"(?:\s+port\s+(?P<port>\d+))?"

# 1. Failed authentication lines (password, publickey, keyboard-interactive/pam).
FAILED_AUTH_PATTERN = re.compile(
    rf"Failed\s+(?P<method>password|publickey|keyboard-interactive/pam)\s+for\s+"
    rf"(?:(?P<invalid_user>invalid user)\s+)?(?P<user>\S+)\s+"
    rf"from\s+{IPV4_CAPTURE}{PORT_CAPTURE}"
)

# 2. Successful SSH login lines.
ACCEPTED_LOGIN_PATTERN = re.compile(
    rf"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+"
    rf"from\s+{IPV4_CAPTURE}{PORT_CAPTURE}"
)

# 3. Standalone invalid username line (without 'Failed password').
INVALID_USER_PATTERN = re.compile(
    rf"^Invalid user\s+(?P<user>\S+)\s+from\s+{IPV4_CAPTURE}{PORT_CAPTURE}"
)

# 4. PAM summary line representing multiple repeated authentication failures.
PAM_SUMMARY_PATTERN = re.compile(
    rf"PAM\s+(?P<count>\d+)\s+more\s+authentication\s+failures?.*?"
    rf"rhost={IPV4_CAPTURE}(?:\s+user=(?P<user>\S+))?"
)

# 5. Single PAM authentication failure line (user= may be absent or empty).
PAM_AUTH_FAILURE_PATTERN = re.compile(
    rf"authentication failure;.*?rhost={IPV4_CAPTURE}(?:\s+user=(?P<user>\S+))?"
)

# 6. Pre-authentication disconnects / connection closed or reset by authenticating user.
DISCONNECT_AUTH_PATTERN = re.compile(
    rf"(?:Disconnected from|Connection closed by|Connection reset by)\s+"
    rf"(?:(?P<invalid_user>invalid user)|authenticating user)\s+"
    rf"(?P<user>\S+)\s+{IPV4_CAPTURE}{PORT_CAPTURE}"
)

# 7. Connection attempts and banner/identification drops.
CONNECTION_ATTEMPT_PATTERN = re.compile(
    rf"(?:Connection from|Did not receive identification string from|"
    rf"Connection closed by|Connection reset by)\s+{IPV4_CAPTURE}{PORT_CAPTURE}"
)


def validate_ipv4(raw_ip: str) -> str | None:
    """Validate an IPv4 address strictly using Python's ``ipaddress`` module.

    Args:
        raw_ip: Candidate IPv4 string extracted from a log line.

    Returns:
        Normalized IPv4 string if valid (e.g. ``"192.0.2.44"``), otherwise ``None``.
        Rejects out-of-range octets such as ``999.0.0.1`` and IPv6 strings.
    """
    if not raw_ip or not isinstance(raw_ip, str):
        return None

    candidate = raw_ip.strip()
    try:
        ip_obj = ipaddress.IPv4Address(candidate)
    except ValueError:
        return None

    # Ensure the input matches canonical dotted-quad notation (no extra whitespace).
    normalized = str(ip_obj)
    return normalized if candidate == normalized else None


def validate_port(raw_port: str | None) -> int | None:
    """Validate a TCP port number (1-65535), returning ``None`` if absent/invalid."""
    if not raw_port:
        return None

    try:
        port = int(raw_port)
    except ValueError:
        return None

    return port if 1 <= port <= 65535 else None


def parse_timestamp(
    line: str,
    default_year: int | None = None,
    default_tz: timezone = timezone.utc,
) -> tuple[datetime, str] | None:
    """Parse a leading ISO-8601 or syslog timestamp and normalize it to UTC.

    Args:
        line: Raw log line starting with a timestamp.
        default_year: Year assumed for classic syslog timestamps (which omit the
            year). When ``None``, the current UTC year is resolved at call time.
        default_tz: Timezone assumed when a timestamp lacks an offset. Defaults
            to ``timezone.utc``.

    Returns:
        A ``(utc_datetime, remaining_line)`` tuple when valid, or ``None`` if
        the timestamp is missing or impossible (for example ``Apr 31`` or
        ``25:99:99``).
    """
    if not line:
        return None

    match = TIMESTAMP_PATTERN.match(line)
    if not match:
        return None

    remainder = line[match.end() :]

    iso_value = match.group("iso")
    if iso_value:
        try:
            parsed = datetime.fromisoformat(iso_value.replace("Z", "+00:00"))
        except ValueError:
            return None

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=default_tz)
        return parsed.astimezone(timezone.utc), remainder

    month = MONTHS.get(match.group("month"))
    if month is None:
        return None

    year = default_year if default_year is not None else datetime.now(timezone.utc).year
    day = int(match.group("day"))
    time_value = match.group("time")

    try:
        # strptime strictly validates calendar dates (including leap years) and HH:MM:SS.
        naive_dt = datetime.strptime(
            f"{year:04d}-{month:02d}-{day:02d} {time_value}",
            "%Y-%m-%d %H:%M:%S",
        )
    except ValueError:
        return None

    return naive_dt.replace(tzinfo=default_tz).astimezone(timezone.utc), remainder


def compute_event_fingerprint(
    timestamp: datetime,
    event_type: str,
    source_ip: str,
    username: str,
    source_port: int | None,
    pid: int | None,
    raw_line: str,
) -> str:
    """Create a deterministic SHA-256 fingerprint for an authentication event.

    Including the normalized raw line ensures events with different PIDs, ports,
    or log messages in the same second always receive distinct fingerprints.
    """
    payload = "|".join(
        [
            timestamp.astimezone(timezone.utc).isoformat(),
            event_type,
            source_ip,
            username,
            "" if source_port is None else str(source_port),
            "" if pid is None else str(pid),
            raw_line.strip(),
        ]
    )
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()


def _build_event(
    *,
    timestamp: datetime,
    event_type: str,
    raw_ip: str,
    username: str | None,
    source_file: str,
    line_number: int,
    raw_line: str,
    hostname: str | None,
    pid: int | None,
    count: int = 1,
    is_invalid_user: bool = False,
    raw_port: str | None = None,
    auth_method: str | None = None,
) -> tuple[AuthEvent | None, str | None]:
    """Validate extracted fields and construct an immutable ``AuthEvent``."""
    validated_ip = validate_ipv4(raw_ip)
    if validated_ip is None:
        return None, "invalid_ip_address"

    clean_user = (username or "").strip() or "unknown"
    port = validate_port(raw_port)
    fingerprint = compute_event_fingerprint(
        timestamp=timestamp,
        event_type=event_type,
        source_ip=validated_ip,
        username=clean_user,
        source_port=port,
        pid=pid,
        raw_line=raw_line,
    )

    event = AuthEvent(
        timestamp=timestamp,
        event_type=event_type,
        source_ip=validated_ip,
        username=clean_user,
        count=count,
        is_invalid_user=is_invalid_user,
        source_port=port,
        auth_method=auth_method,
        hostname=hostname,
        pid=pid,
        source_file=source_file,
        line_number=line_number,
        raw_line=raw_line.rstrip("\r\n"),
        fingerprint=fingerprint,
    )
    return event, None


def _match_ssh_message(
    message: str,
    timestamp: datetime,
    hostname: str | None,
    pid: int | None,
    source_file: str,
    line_number: int,
    raw_line: str,
) -> tuple[AuthEvent | None, str | None]:
    """Try each SSH/PAM pattern against the message portion of a log line."""
    # Order matters: more specific patterns run before broader connection patterns.
    match = FAILED_AUTH_PATTERN.search(message)
    if match:
        return _build_event(
            timestamp=timestamp,
            event_type=EVENT_FAILED_PASSWORD,
            raw_ip=match.group("ip"),
            username=match.group("user"),
            source_file=source_file,
            line_number=line_number,
            raw_line=raw_line,
            hostname=hostname,
            pid=pid,
            is_invalid_user=bool(match.group("invalid_user")),
            raw_port=match.group("port"),
            auth_method=match.group("method"),
        )

    match = ACCEPTED_LOGIN_PATTERN.search(message)
    if match:
        return _build_event(
            timestamp=timestamp,
            event_type=EVENT_ACCEPTED_LOGIN,
            raw_ip=match.group("ip"),
            username=match.group("user"),
            source_file=source_file,
            line_number=line_number,
            raw_line=raw_line,
            hostname=hostname,
            pid=pid,
            raw_port=match.group("port"),
            auth_method=match.group("method"),
        )

    match = INVALID_USER_PATTERN.search(message)
    if match:
        return _build_event(
            timestamp=timestamp,
            event_type=EVENT_INVALID_USER,
            raw_ip=match.group("ip"),
            username=match.group("user"),
            source_file=source_file,
            line_number=line_number,
            raw_line=raw_line,
            hostname=hostname,
            pid=pid,
            is_invalid_user=True,
            raw_port=match.group("port"),
        )

    match = PAM_SUMMARY_PATTERN.search(message)
    if match:
        try:
            failure_count = int(match.group("count"))
        except ValueError:
            return None, "invalid_pam_count"
        if failure_count < 1:
            return None, "invalid_pam_count"

        return _build_event(
            timestamp=timestamp,
            event_type=EVENT_AUTH_FAILURE,
            raw_ip=match.group("ip"),
            username=match.group("user"),
            source_file=source_file,
            line_number=line_number,
            raw_line=raw_line,
            hostname=hostname,
            pid=pid,
            count=failure_count,
        )

    match = PAM_AUTH_FAILURE_PATTERN.search(message)
    if match:
        return _build_event(
            timestamp=timestamp,
            event_type=EVENT_AUTH_FAILURE,
            raw_ip=match.group("ip"),
            username=match.group("user"),
            source_file=source_file,
            line_number=line_number,
            raw_line=raw_line,
            hostname=hostname,
            pid=pid,
        )

    match = DISCONNECT_AUTH_PATTERN.search(message)
    if match:
        return _build_event(
            timestamp=timestamp,
            event_type=EVENT_CONNECTION_ATTEMPT,
            raw_ip=match.group("ip"),
            username=match.group("user"),
            source_file=source_file,
            line_number=line_number,
            raw_line=raw_line,
            hostname=hostname,
            pid=pid,
            is_invalid_user=bool(match.group("invalid_user")),
            raw_port=match.group("port"),
        )

    match = CONNECTION_ATTEMPT_PATTERN.search(message)
    if match:
        return _build_event(
            timestamp=timestamp,
            event_type=EVENT_CONNECTION_ATTEMPT,
            raw_ip=match.group("ip"),
            username="unknown",
            source_file=source_file,
            line_number=line_number,
            raw_line=raw_line,
            hostname=hostname,
            pid=pid,
            raw_port=match.group("port"),
        )

    return None, "unrecognized_ssh_event"


def parse_log_line(
    line: str,
    *,
    source_file: str = "<memory>",
    line_number: int = 0,
    default_year: int | None = None,
    default_tz: timezone = timezone.utc,
) -> tuple[AuthEvent | None, ParseIssue | None]:
    """Parse a single raw auth log line safely into an ``AuthEvent`` or ``ParseIssue``.

    Returns:
        ``(event, None)`` when parsed cleanly, ``(None, None)`` for blank lines,
        or ``(None, ParseIssue)`` when a line is malformed or unsupported.
    """
    cleaned = line.rstrip("\r\n")
    if not cleaned.strip():
        return None, None

    ts_result = parse_timestamp(cleaned, default_year=default_year, default_tz=default_tz)
    if ts_result is None:
        return None, ParseIssue(
            source_file=source_file,
            line_number=line_number,
            reason="missing_or_invalid_timestamp",
            raw_line=cleaned,
        )

    timestamp, remainder = ts_result

    header_match = HEADER_PATTERN.match(remainder)
    if header_match:
        hostname = header_match.group("hostname")
        pid_text = header_match.group("pid")
        pid = int(pid_text) if pid_text is not None else None
        message = header_match.group("message")
    else:
        # Lines without an 'sshd[pid]:' prefix are still checked safely.
        hostname = None
        pid = None
        message = remainder

    event, error_reason = _match_ssh_message(
        message=message,
        timestamp=timestamp,
        hostname=hostname,
        pid=pid,
        source_file=source_file,
        line_number=line_number,
        raw_line=cleaned,
    )
    if event is not None:
        return event, None

    return None, ParseIssue(
        source_file=source_file,
        line_number=line_number,
        reason=error_reason or "unrecognized_ssh_event",
        raw_line=cleaned,
    )


def _ingest_source(
    lines: Iterable[str],
    source_file: str,
    result: ParseResult,
    seen_dedup_keys: set[tuple[str, int]],
    *,
    default_year: int | None,
    default_tz: timezone,
    deduplicate: bool,
    deduplicate_within_file: bool,
) -> None:
    """Parse all lines from one log source and merge them into ``result``."""
    result.source_files.append(source_file)
    # Counting occurrences per file preserves legitimate repeated lines in the
    # same SSH session while still removing duplicates from overlapping/re-read files.
    file_occurrences: Counter[str] = Counter()

    for line_number, raw_line in enumerate(lines, start=1):
        result.total_lines += 1
        if not raw_line.strip():
            result.blank_count += 1
            continue

        event, issue = parse_log_line(
            raw_line,
            source_file=source_file,
            line_number=line_number,
            default_year=default_year,
            default_tz=default_tz,
        )
        if issue is not None:
            result.skipped_count += 1
            result.issues.append(issue)
            continue

        if event is None:
            result.blank_count += 1
            continue

        if deduplicate:
            if deduplicate_within_file:
                dedup_key = (event.fingerprint, 1)
            else:
                file_occurrences[event.fingerprint] += 1
                dedup_key = (event.fingerprint, file_occurrences[event.fingerprint])

            if dedup_key in seen_dedup_keys:
                result.duplicate_count += 1
                continue
            seen_dedup_keys.add(dedup_key)

        result.events.append(event)


def _finalize_result(result: ParseResult) -> ParseResult:
    """Sort events chronologically in UTC and update final parsed count."""
    result.events.sort(
        key=lambda event: (event.timestamp, event.source_file, event.line_number)
    )
    result.parsed_count = len(result.events)
    return result


def parse_log_lines(
    lines: Iterable[str],
    *,
    source_file: str = "<memory>",
    default_year: int | None = None,
    default_tz: timezone = timezone.utc,
    deduplicate: bool = True,
    deduplicate_within_file: bool = False,
) -> ParseResult:
    """Parse an iterable of raw log lines into a ``ParseResult``."""
    result = ParseResult()
    seen_keys: set[tuple[str, int]] = set()
    _ingest_source(
        lines,
        source_file,
        result,
        seen_keys,
        default_year=default_year,
        default_tz=default_tz,
        deduplicate=deduplicate,
        deduplicate_within_file=deduplicate_within_file,
    )
    return _finalize_result(result)


def parse_log_text(
    log_text: str,
    *,
    source_file: str = "<memory>",
    default_year: int | None = None,
    default_tz: timezone = timezone.utc,
    deduplicate: bool = True,
    deduplicate_within_file: bool = False,
) -> ParseResult:
    """Parse raw authentication log text from memory."""
    return parse_log_lines(
        log_text.splitlines(),
        source_file=source_file,
        default_year=default_year,
        default_tz=default_tz,
        deduplicate=deduplicate,
        deduplicate_within_file=deduplicate_within_file,
    )


def parse_log_file(
    log_path: str | Path,
    *,
    default_year: int | None = None,
    default_tz: timezone = timezone.utc,
    deduplicate: bool = True,
    deduplicate_within_file: bool = False,
) -> ParseResult:
    """Parse a single Linux auth log file from disk."""
    return parse_log_files(
        [log_path],
        default_year=default_year,
        default_tz=default_tz,
        deduplicate=deduplicate,
        deduplicate_within_file=deduplicate_within_file,
    )


def parse_log_files(
    log_paths: Iterable[str | Path],
    *,
    default_year: int | None = None,
    default_tz: timezone = timezone.utc,
    deduplicate: bool = True,
    deduplicate_within_file: bool = False,
) -> ParseResult:
    """Parse and merge multiple Linux auth log files with deduplication.

    Raises:
        FileNotFoundError: If a specified log file does not exist.
        PermissionError: If a specified log file cannot be read.
        ValueError: If no log paths are provided.
    """
    paths = [Path(path) for path in log_paths]
    if not paths:
        raise ValueError("At least one log file path must be provided.")

    result = ParseResult()
    seen_keys: set[tuple[str, int]] = set()

    for path in paths:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            _ingest_source(
                handle,
                str(path),
                result,
                seen_keys,
                default_year=default_year,
                default_tz=default_tz,
                deduplicate=deduplicate,
                deduplicate_within_file=deduplicate_within_file,
            )

    return _finalize_result(result)
