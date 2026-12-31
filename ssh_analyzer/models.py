"""Data models for structured SSH authentication log events.

Keeping data structures in their own module makes the project easier to read
and reuse across the parser, detection engine, risk scorer, and dashboard.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


# Standardized event type labels produced by the log parser.
EVENT_FAILED_PASSWORD = "failed_password"
EVENT_AUTH_FAILURE = "auth_failure"
EVENT_INVALID_USER = "invalid_user"
EVENT_ACCEPTED_LOGIN = "accepted_login"
EVENT_CONNECTION_ATTEMPT = "connection_attempt"

# Event groups used by downstream detection rules.
FAILURE_EVENT_TYPES = frozenset(
    {
        EVENT_FAILED_PASSWORD,
        EVENT_AUTH_FAILURE,
        EVENT_INVALID_USER,
    }
)
SUCCESS_EVENT_TYPES = frozenset({EVENT_ACCEPTED_LOGIN})


@dataclass(frozen=True)
class AuthEvent:
    """One validated SSH authentication event extracted from a log line.

    Attributes:
        timestamp: Timezone-aware UTC datetime of the event.
        event_type: Normalized event category (for example ``failed_password``).
        source_ip: Strictly validated IPv4 address string.
        username: Account name targeted or authenticated (``unknown`` if absent).
        count: Number of attempts represented by this line (greater than 1 for
            PAM summary lines such as ``PAM 3 more authentication failures``).
        is_invalid_user: True when OpenSSH indicated the username does not exist.
        source_port: Client TCP source port (1-65535), if present in the log.
        auth_method: Authentication method (e.g. ``password``, ``publickey``).
        hostname: Hostname recorded in the syslog/journal header, if present.
        pid: Process ID of the ``sshd`` process, if present.
        source_file: Path or label of the log source where the line originated.
        line_number: 1-based line number inside ``source_file``.
        raw_line: Original unmodified log text preserved as investigation evidence.
        fingerprint: Deterministic SHA-256 hex digest identifying the event content.
    """

    timestamp: datetime
    event_type: str
    source_ip: str
    username: str = "unknown"
    count: int = 1
    is_invalid_user: bool = False
    source_port: int | None = None
    auth_method: str | None = None
    hostname: str | None = None
    pid: int | None = None
    source_file: str = "<memory>"
    line_number: int = 0
    raw_line: str = ""
    fingerprint: str = ""

    @property
    def is_failure(self) -> bool:
        """Return True if this event represents a failed authentication attempt."""
        return self.event_type in FAILURE_EVENT_TYPES

    @property
    def is_success(self) -> bool:
        """Return True if this event represents a successful SSH login."""
        return self.event_type in SUCCESS_EVENT_TYPES


@dataclass(frozen=True)
class ParseIssue:
    """Records a line that could not be parsed into a valid ``AuthEvent``."""

    source_file: str
    line_number: int
    reason: str
    raw_line: str


@dataclass
class ParseResult:
    """Aggregated output from parsing one or more authentication log sources.

    Attributes:
        events: Valid, deduplicated events sorted chronologically (UTC).
        source_files: List of log file paths or labels processed.
        total_lines: Total number of lines read across all inputs.
        parsed_count: Number of valid events kept after deduplication.
        duplicate_count: Number of duplicate events skipped.
        skipped_count: Number of non-blank lines that did not yield a valid event.
        blank_count: Number of empty or whitespace-only lines ignored.
        issues: Detailed list of skipped lines and why each was skipped.
    """

    events: list[AuthEvent] = field(default_factory=list)
    source_files: list[str] = field(default_factory=list)
    total_lines: int = 0
    parsed_count: int = 0
    duplicate_count: int = 0
    skipped_count: int = 0
    blank_count: int = 0
    issues: list[ParseIssue] = field(default_factory=list)
