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


# Standardized severity labels (Phase 3 uses threshold-based levels; Phase 4 adds 0-100 risk scores).
SEVERITY_LOW = "LOW"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_HIGH = "HIGH"
SEVERITY_CRITICAL = "CRITICAL"

# Standardized detection rule identifiers.
RULE_BRUTE_FORCE = "ssh_brute_force"
RULE_PASSWORD_SPRAY = "password_spraying"
RULE_REPEATED_USERNAME = "repeated_failures_for_username"
RULE_SUCCESS_AFTER_FAILURES = "success_after_failures"
RULE_INVALID_USERS = "repeated_invalid_users"


@dataclass(frozen=True)
class DetectionConfig:
    """Configurable thresholds and time windows for SSH threat detection.

    Defaults match a 5-minute (300-second) SOC triage window:
    - Brute-force: 5 failures = MEDIUM, 10 = HIGH, 20 = CRITICAL.
    - Password spraying: 3 distinct usernames from one IP in 5 minutes.
    - Repeated username guessing: 5 failures for one username in 5 minutes.
    - Success after failures: successful login after 5 recent failures.
    - Repeated invalid users: 3 attempts targeting non-existent accounts.
    """

    window_seconds: int = 300
    success_window_seconds: int = 300
    brute_force_medium_threshold: int = 5
    brute_force_high_threshold: int = 10
    brute_force_critical_threshold: int = 20
    password_spray_threshold: int = 3
    username_failure_threshold: int = 5
    success_after_failures_threshold: int = 5
    invalid_user_threshold: int = 3

    def __post_init__(self) -> None:
        positive_fields = {
            "window_seconds": self.window_seconds,
            "success_window_seconds": self.success_window_seconds,
            "brute_force_medium_threshold": self.brute_force_medium_threshold,
            "brute_force_high_threshold": self.brute_force_high_threshold,
            "brute_force_critical_threshold": self.brute_force_critical_threshold,
            "password_spray_threshold": self.password_spray_threshold,
            "username_failure_threshold": self.username_failure_threshold,
            "success_after_failures_threshold": self.success_after_failures_threshold,
            "invalid_user_threshold": self.invalid_user_threshold,
        }
        for name, value in positive_fields.items():
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be an integer >= 1, got {value!r}")

        if not (
            self.brute_force_medium_threshold
            <= self.brute_force_high_threshold
            <= self.brute_force_critical_threshold
        ):
            raise ValueError(
                "Brute-force thresholds must satisfy: "
                "medium <= high <= critical."
            )


@dataclass(frozen=True)
class DetectionFinding:
    """One suspicious SSH activity finding produced by the detection engine.

    Attributes:
        rule_id: Machine-readable rule name (for example ``ssh_brute_force``).
        source_ip: Source IPv4 address involved in the activity.
        severity: Threshold-based level (``LOW``, ``MEDIUM``, ``HIGH``, ``CRITICAL``).
        reason: Plain-English explanation of why the rule fired.
        failed_attempts: Weighted count of failed attempts in the supporting window.
        distinct_usernames: Count of unique non-``unknown`` usernames observed.
        first_seen: Earliest UTC timestamp in the supporting evidence.
        last_seen: Latest UTC timestamp in the supporting evidence.
        usernames: Sorted tuple of targeted usernames observed in evidence.
        invalid_usernames: Sorted tuple of usernames flagged as non-existent.
        evidence: Tuple of original ``AuthEvent`` objects supporting the finding.
        successful_username: Account logged into (only for success-after-failures).
        success_time: UTC timestamp of the successful login, if applicable.
    """

    rule_id: str
    source_ip: str
    severity: str
    reason: str
    failed_attempts: int
    distinct_usernames: int
    first_seen: datetime
    last_seen: datetime
    usernames: tuple[str, ...]
    invalid_usernames: tuple[str, ...] = ()
    evidence: tuple[AuthEvent, ...] = ()
    successful_username: str | None = None
    success_time: datetime | None = None


@dataclass(frozen=True)
class DetectionResult:
    """Aggregated output from running the Phase 3 threat detection engine."""

    config: DetectionConfig
    total_events_analyzed: int
    total_failed_attempts: int
    total_successful_logins: int
    total_connection_attempts: int
    duplicate_events_skipped: int
    paired_invalid_user_events_collapsed: int
    attempts_by_ip: dict[str, int]
    attempts_by_user: dict[str, int]
    findings: list[DetectionFinding]

