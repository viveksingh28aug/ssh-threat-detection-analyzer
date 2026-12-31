"""Python SSH Threat Detection & Log Analyzer package.

Phase 2 provides structured data models and a defensive Linux SSH
authentication log parser with strict validation and evidence preservation.
"""

from ssh_analyzer.models import (
    EVENT_ACCEPTED_LOGIN,
    EVENT_AUTH_FAILURE,
    EVENT_CONNECTION_ATTEMPT,
    EVENT_FAILED_PASSWORD,
    EVENT_INVALID_USER,
    FAILURE_EVENT_TYPES,
    SUCCESS_EVENT_TYPES,
    AuthEvent,
    ParseIssue,
    ParseResult,
)
from ssh_analyzer.parser import (
    compute_event_fingerprint,
    parse_log_file,
    parse_log_files,
    parse_log_line,
    parse_log_lines,
    parse_log_text,
    parse_timestamp,
    validate_ipv4,
)

__all__ = [
    "AuthEvent",
    "EVENT_ACCEPTED_LOGIN",
    "EVENT_AUTH_FAILURE",
    "EVENT_CONNECTION_ATTEMPT",
    "EVENT_FAILED_PASSWORD",
    "EVENT_INVALID_USER",
    "FAILURE_EVENT_TYPES",
    "ParseIssue",
    "ParseResult",
    "SUCCESS_EVENT_TYPES",
    "compute_event_fingerprint",
    "parse_log_file",
    "parse_log_files",
    "parse_log_line",
    "parse_log_lines",
    "parse_log_text",
    "parse_timestamp",
    "validate_ipv4",
]
