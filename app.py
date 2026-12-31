#!/usr/bin/env python3
"""Browser-friendly Flask wrapper for the SSH brute-force detector."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from flask import Flask, render_template, request

import detect_bruteforce as detector


BASE_DIR = Path(__file__).resolve().parent
SAMPLE_LOG_PATH = BASE_DIR / "sample_auth.log"

app = Flask(__name__)


def default_form_values() -> dict[str, str]:
    """Return the default threshold values shown in the web form."""
    return {
        "ip_failure_threshold": str(detector.DEFAULT_IP_FAILURE_THRESHOLD),
        "username_failure_threshold": str(detector.DEFAULT_USERNAME_FAILURE_THRESHOLD),
        "username_spray_threshold": str(detector.DEFAULT_USERNAME_SPRAY_THRESHOLD),
        "success_after_failures_threshold": str(
            detector.DEFAULT_SUCCESS_AFTER_FAILURES_THRESHOLD
        ),
        "window_seconds": str(detector.DEFAULT_WINDOW_SECONDS),
        "success_window_seconds": str(detector.DEFAULT_SUCCESS_WINDOW_SECONDS),
        "top_users": str(detector.DEFAULT_TOP_USERS),
    }


def form_int(form_value: str | None, default: int) -> int:
    """Parse a positive integer from a submitted form field."""
    if form_value is None or not form_value.strip():
        return default
    return detector.positive_int(form_value.strip())


def config_from_form(form: dict[str, str]) -> detector.DetectionConfig:
    """Build detection thresholds from submitted form values."""
    return detector.DetectionConfig(
        ip_failure_threshold=form_int(
            form.get("ip_failure_threshold"),
            detector.DEFAULT_IP_FAILURE_THRESHOLD,
        ),
        username_failure_threshold=form_int(
            form.get("username_failure_threshold"),
            detector.DEFAULT_USERNAME_FAILURE_THRESHOLD,
        ),
        username_spray_threshold=form_int(
            form.get("username_spray_threshold"),
            detector.DEFAULT_USERNAME_SPRAY_THRESHOLD,
        ),
        success_after_failures_threshold=form_int(
            form.get("success_after_failures_threshold"),
            detector.DEFAULT_SUCCESS_AFTER_FAILURES_THRESHOLD,
        ),
        window_seconds=form_int(
            form.get("window_seconds"),
            detector.DEFAULT_WINDOW_SECONDS,
        ),
        success_window_seconds=form_int(
            form.get("success_window_seconds"),
            detector.DEFAULT_SUCCESS_WINDOW_SECONDS,
        ),
    )


def chart_rows(items: list[tuple[str, int]]) -> list[dict[str, object]]:
    """Build simple chart rows for the HTML template."""
    if not items:
        return []

    max_count = max(count for _, count in items)
    rows = []
    for label, count in items:
        percent = 0 if max_count == 0 else max(8, int((count / max_count) * 100))
        rows.append({"label": label, "count": count, "percent": percent})
    return rows


def results_context(
    result: detector.DetectionResult,
    top_users_limit: int,
) -> dict[str, object]:
    """Convert a detection result into template-friendly data."""
    finding_cards = []
    for finding in result.findings:
        finding_cards.append(
            {
                "source_ip": finding.source_ip,
                "rule_id": finding.rule_id,
                "severity": detector.alert_severity(finding, result.config),
                "reason": finding.reason,
                "failed_attempts": finding.failed_attempts,
                "first_seen": finding.first_seen,
                "last_seen": finding.last_seen,
                "usernames": detector.format_usernames(finding.usernames),
                "successful_username": finding.successful_username,
                "success_time": finding.success_time,
                "alert_message": detector.alert_message(finding, result.config),
            }
        )

    top_user_rows = detector.get_top_users(result, top_users_limit)
    top_ip_rows = sorted(
        result.attempts_by_ip.items(),
        key=lambda item: item[1],
        reverse=True,
    )[:top_users_limit]

    return {
        "result": result,
        "report_text": detector.format_report(result, top_users_limit, verbose=True),
        "top_users": top_user_rows,
        "top_ips": top_ip_rows,
        "top_user_chart": chart_rows(top_user_rows),
        "top_ip_chart": chart_rows(top_ip_rows),
        "findings": finding_cards,
    }


@app.get("/")
def index():
    """Render the default browser UI."""
    return render_template(
        "index.html",
        form_values=default_form_values(),
        log_text="",
        source_name="sample_auth.log or pasted auth.log",
        error=None,
        results=None,
    )


@app.post("/")
def analyze():
    """Analyze pasted or uploaded SSH auth logs."""
    form_values = default_form_values()
    form_values.update({key: value for key, value in request.form.items() if value})

    log_text = request.form.get("log_text", "")
    source_name = "browser-input.log"

    if request.form.get("use_sample") == "1":
        log_text = SAMPLE_LOG_PATH.read_text()
        source_name = SAMPLE_LOG_PATH.name
    else:
        uploaded_file = request.files.get("log_file")
        if uploaded_file and uploaded_file.filename:
            uploaded_bytes = uploaded_file.read()
            log_text = uploaded_bytes.decode("utf-8", errors="ignore")
            source_name = uploaded_file.filename
        elif not log_text.strip():
            return render_template(
                "index.html",
                form_values=form_values,
                log_text=log_text,
                source_name=source_name,
                error="Paste auth.log content, upload a log file, or load the sample log.",
                results=None,
            )

    try:
        config = config_from_form(request.form)
        top_users_limit = form_int(
            request.form.get("top_users"),
            detector.DEFAULT_TOP_USERS,
        )
    except argparse.ArgumentTypeError as exc:
        return render_template(
            "index.html",
            form_values=form_values,
            log_text=log_text,
            source_name=source_name,
            error=f"Invalid threshold value: {exc}",
            results=None,
        )

    result = detector.analyze_log_text(
        log_text=log_text,
        config=config,
        source_name=source_name,
    )

    return render_template(
        "index.html",
        form_values=form_values,
        log_text=log_text,
        source_name=source_name,
        error=None,
        results=results_context(result, top_users_limit),
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
