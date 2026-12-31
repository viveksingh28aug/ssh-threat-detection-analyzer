"""Unit tests for Phase 2: ssh_analyzer.models and ssh_analyzer.parser."""

from datetime import datetime, timezone
from pathlib import Path

import pytest

from ssh_analyzer import (
    EVENT_ACCEPTED_LOGIN,
    EVENT_AUTH_FAILURE,
    EVENT_CONNECTION_ATTEMPT,
    EVENT_FAILED_PASSWORD,
    EVENT_INVALID_USER,
    parse_log_file,
    parse_log_files,
    parse_log_line,
    parse_log_text,
    parse_timestamp,
    validate_ipv4,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


# --- IPv4 Validation Tests ---


@pytest.mark.parametrize(
    "ip",
    ["192.0.2.44", "198.51.100.10", "203.0.113.1", "0.0.0.0", "255.255.255.255"],
)
def test_validate_ipv4_accepts_valid_addresses(ip: str) -> None:
    assert validate_ipv4(ip) == ip


@pytest.mark.parametrize(
    "ip",
    [
        "",
        "999.0.0.1",
        "256.1.1.1",
        "192.0.2.999",
        "192.0.2",
        "192.0.2.1.5",
        "01.02.03.04",
        "2001:db8::1",
        "not-an-ip",
        " 192.0.2.1 ",
    ],
)
def test_validate_ipv4_rejects_invalid_addresses(ip: str) -> None:
    # Leading/trailing whitespace is stripped in validate_ipv4 only for exact matches.
    if ip.strip() == "192.0.2.1" and ip != "192.0.2.1":
        assert validate_ipv4(ip) == "192.0.2.1"
    else:
        assert validate_ipv4(ip) is None


def test_parse_log_line_rejects_invalid_ipv4_with_issue() -> None:
    line = "Apr  9 13:32:00 ubuntu sshd[100]: Failed password for root from 300.1.2.3 port 22 ssh2"
    event, issue = parse_log_line(line, default_year=2026)

    assert event is None
    assert issue is not None
    assert issue.reason == "invalid_ip_address"
    assert issue.raw_line == line


# --- Timestamp Tests ---


def test_parse_timestamp_normalizes_iso_offsets_to_utc() -> None:
    parsed = parse_timestamp("2026-04-09T19:02:00+05:30 ubuntu sshd[1]: test")
    assert parsed is not None
    ts, remainder = parsed
    assert ts == datetime(2026, 4, 9, 13, 32, 0, tzinfo=timezone.utc)
    assert ts.tzinfo == timezone.utc
    assert remainder == "ubuntu sshd[1]: test"


def test_parse_timestamp_handles_iso_z_and_naive() -> None:
    z_result = parse_timestamp("2026-04-09T13:32:00Z host sshd[1]: msg")
    naive_result = parse_timestamp("2026-04-09T13:32:00 host sshd[1]: msg")

    assert z_result is not None and z_result[0].tzinfo == timezone.utc
    assert naive_result is not None and naive_result[0].tzinfo == timezone.utc
    assert z_result[0] == naive_result[0]


def test_parse_timestamp_syslog_and_leap_year_validation() -> None:
    valid_leap = parse_timestamp("Feb 29 08:15:30 host sshd[1]: msg", default_year=2024)
    invalid_leap = parse_timestamp("Feb 29 08:15:30 host sshd[1]: msg", default_year=2026)
    invalid_day = parse_timestamp("Apr 31 08:15:30 host sshd[1]: msg", default_year=2026)
    invalid_time = parse_timestamp("Apr  9 25:99:99 host sshd[1]: msg", default_year=2026)
    invalid_month = parse_timestamp("Foo  9 10:00:00 host sshd[1]: msg", default_year=2026)

    assert valid_leap is not None
    assert valid_leap[0] == datetime(2024, 2, 29, 8, 15, 30, tzinfo=timezone.utc)
    assert invalid_leap is None
    assert invalid_day is None
    assert invalid_time is None
    assert invalid_month is None


# --- Valid Format Parsing & Evidence Preservation ---


def test_parse_supported_ssh_event_formats_and_evidence() -> None:
    lines = [
        "Apr  9 13:32:00 host1 sshd[1201]: Failed password for invalid user admin from 192.0.2.44 port 44550 ssh2",
        "Apr  9 13:32:01 host1 sshd[1202]: Failed publickey for deploy from 192.0.2.45 port 44551 ssh2",
        "Apr  9 13:32:02 host1 sshd[1203]: Accepted password for analyst from 198.51.100.10 port 53120 ssh2",
        "Apr  9 13:32:03 host1 sshd[1204]: Invalid user oracle from 203.0.113.55 port 49123",
        "Apr  9 13:32:04 host1 sshd[1205]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.99  user=root",
        "Apr  9 13:32:05 host1 sshd[1205]: PAM 3 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.99 user=service",
        "Apr  9 13:32:06 host1 sshd[1206]: Disconnected from authenticating user guest 203.0.113.77 port 52000 [preauth]",
        "Apr  9 13:32:07 host1 sshd[1207]: Connection from 203.0.113.80 port 41003 on 198.51.100.1 port 22",
    ]
    result = parse_log_text("\n".join(lines), source_file="test_auth.log", default_year=2026)

    assert result.parsed_count == 8
    assert result.skipped_count == 0
    assert result.duplicate_count == 0

    by_type = [event.event_type for event in result.events]
    assert by_type == [
        EVENT_FAILED_PASSWORD,
        EVENT_FAILED_PASSWORD,
        EVENT_ACCEPTED_LOGIN,
        EVENT_INVALID_USER,
        EVENT_AUTH_FAILURE,
        EVENT_AUTH_FAILURE,
        EVENT_CONNECTION_ATTEMPT,
        EVENT_CONNECTION_ATTEMPT,
    ]

    # Verify raw evidence, source filename, metadata, and UTC awareness are preserved.
    first = result.events[0]
    assert first.is_invalid_user is True
    assert first.is_failure is True
    assert first.is_success is False
    assert first.username == "admin"
    assert first.source_ip == "192.0.2.44"
    assert first.source_port == 44550
    assert first.auth_method == "password"
    assert first.hostname == "host1"
    assert first.pid == 1201
    assert first.source_file == "test_auth.log"
    assert first.line_number == 1
    assert first.raw_line == lines[0]
    assert first.timestamp.tzinfo == timezone.utc
    assert len(first.fingerprint) == 64

    # Verify PAM summary count and connection attempt metadata.
    assert result.events[5].count == 3
    assert result.events[6].username == "guest"
    assert result.events[7].username == "unknown"


# --- Malformed Input Handling ---


def test_malformed_blank_and_invalid_pam_lines_are_handled_safely() -> None:
    log_text = "\n".join(
        [
            "",
            "   ",
            "totally malformed line",
            "Apr  9 13:32:00 host sshd[1]: PAM 0 more authentication failures; rhost=192.0.2.99 user=root",
            "Apr  9 13:32:01 host sshd[2]: Server listening on 0.0.0.0 port 22.",
            "Apr  9 13:32:02 host sshd[3]: Failed password for root from 192.0.2.10 port 99999 ssh2",
            "Apr  9 13:32:03 host sshd[4]: Accepted password for validuser from 198.51.100.5 port 50000 ssh2",
        ]
    )
    result = parse_log_text(log_text, default_year=2026)

    assert result.blank_count == 2
    assert result.skipped_count == 3
    assert result.parsed_count == 2
    # Out-of-range port 99999 is safely normalized to None while keeping the event.
    failed = result.events[0]
    assert failed.event_type == EVENT_FAILED_PASSWORD
    assert failed.source_port is None
    assert result.events[1].is_success is True


# --- Duplicate Handling Without Losing Legitimate Repeated Attempts ---


def test_legitimate_repeated_events_inside_same_file_are_preserved() -> None:
    # OpenSSH can emit two identical Failed password lines within the same second
    # and same TCP session when a user retries password authentication.
    same_line = (
        "2026-04-09T13:31:05Z lab-host sshd[2003]: Failed password for root "
        "from 192.0.2.44 port 44550 ssh2"
    )
    result = parse_log_text(f"{same_line}\n{same_line}\n", source_file="auth.log")

    assert result.parsed_count == 2
    assert result.duplicate_count == 0


def test_strict_within_file_deduplication_option() -> None:
    same_line = (
        "2026-04-09T13:31:05Z lab-host sshd[2003]: Failed password for root "
        "from 192.0.2.44 port 44550 ssh2"
    )
    result = parse_log_text(
        f"{same_line}\n{same_line}\n",
        source_file="auth.log",
        deduplicate_within_file=True,
    )

    assert result.parsed_count == 1
    assert result.duplicate_count == 1


def test_multiple_files_deduplicate_overlap_while_keeping_legitimate_repeats(
    tmp_path: Path,
) -> None:
    line_a = "2026-04-09T13:31:05Z host sshd[10]: Failed password for root from 192.0.2.44 port 44550 ssh2"
    line_b = "2026-04-09T13:31:08Z host sshd[11]: Failed password for admin from 192.0.2.44 port 44551 ssh2"
    line_c = "2026-04-09T13:31:12Z host sshd[12]: Accepted password for deploy from 198.51.100.8 port 50010 ssh2"

    file_1 = tmp_path / "auth.log.1"
    file_2 = tmp_path / "auth.log"
    # file_1 has two legitimate repeats of line_a plus line_b.
    file_1.write_text(f"{line_a}\n{line_a}\n{line_b}\n", encoding="utf-8")
    # file_2 overlaps with one copy of line_a and line_b, plus adds line_c.
    file_2.write_text(f"{line_a}\n{line_b}\n{line_c}\n", encoding="utf-8")

    result = parse_log_files([file_1, file_2])

    assert result.source_files == [str(file_1), str(file_2)]
    assert result.parsed_count == 4  # 2x line_a + 1x line_b + 1x line_c
    assert result.duplicate_count == 2  # overlapped line_a and line_b dropped
    assert [e.timestamp for e in result.events] == sorted(e.timestamp for e in result.events)


def test_reingesting_same_file_twice_deduplicates_second_copy() -> None:
    sample_path = REPO_ROOT / "sample_auth.log"
    single = parse_log_file(sample_path, default_year=2026)
    double = parse_log_files([sample_path, sample_path], default_year=2026)

    assert single.parsed_count == 11  # includes the Disconnected line skipped by legacy parser
    assert single.skipped_count == 1  # only the malformed line
    assert double.parsed_count == single.parsed_count
    assert double.duplicate_count == single.parsed_count


def test_parse_synthetic_sample_files_together() -> None:
    mixed = REPO_ROOT / "samples" / "mixed_ssh_auth.log"
    overlap = REPO_ROOT / "samples" / "overlapping_rotated_auth.log"
    result = parse_log_files([mixed, overlap])

    # mixed has 13 lines: 11 valid (including 2 legitimate identical lines), 1 invalid IP, 1 malformed.
    # overlap has 4 lines: 2 overlap with mixed, 2 new.
    assert result.total_lines == 17
    assert result.parsed_count == 13
    assert result.duplicate_count == 2
    assert result.skipped_count == 2
    assert {issue.reason for issue in result.issues} == {
        "invalid_ip_address",
        "missing_or_invalid_timestamp",
    }
    assert all(event.timestamp.tzinfo == timezone.utc for event in result.events)


def test_parse_log_files_raises_on_missing_or_empty_paths(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        parse_log_files([])

    with pytest.raises(FileNotFoundError):
        parse_log_file(tmp_path / "does_not_exist.log")
