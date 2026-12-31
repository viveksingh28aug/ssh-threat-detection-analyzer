#!/usr/bin/env python3
"""Local Security Operations Center (SOC) Flask Dashboard (Phase 8).

Connects Phases 2-7 into a local, offline-friendly web application:
- Log parsing and strict validation (Phase 2: ssh_analyzer.parser)
- Time-windowed threat detection (Phase 3: ssh_analyzer.detector)
- Transparent 0-100 risk scoring (Phase 4: ssh_analyzer.scoring)
- Structured alerts and formula-safe exports (Phase 5: ssh_analyzer.alerts)
- Evidence-based MITRE ATT&CK mapping (Phase 6: ssh_analyzer.mitre)
- SQLite incident investigation persistence (Phase 7: ssh_analyzer.database)

Security defaults:
- Binds to 127.0.0.1 (localhost) by default, never 0.0.0.0.
- Debug mode is disabled.
- Mandatory CSRF token verification on all state-changing POST endpoints.
- Parameterized SQL queries via InvestigationStore.
- Strict upload size limit (5 MB), extension allowlist, and basename sanitization.
- No external CDNs, cloud dependencies, or exposed local filesystem paths.
"""

from __future__ import annotations

import csv
import hmac
import json
import os
import re
import secrets
from collections import Counter, defaultdict
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    Response,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.exceptions import HTTPException

import detect_bruteforce as legacy_detector
from ssh_analyzer import (
    ALERT_STATUS_FALSE_POSITIVE,
    ALERT_STATUS_INVESTIGATING,
    ALERT_STATUS_NEW,
    ALERT_STATUS_RESOLVED,
    CSV_COLUMNS,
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
    DetectionConfig,
    DetectionFinding,
    InvestigationStore,
    build_alerts_from_findings,
    map_alerts_to_mitre,
    parse_log_text,
    run_detections,
    sanitize_csv_cell,
    score_finding,
    validate_status,
)


BASE_DIR = Path(__file__).resolve().parent
SAMPLE_LOG_PATH = BASE_DIR / "sample_auth.log"
DEFAULT_DB_PATH = BASE_DIR / "data" / "soc_investigations.db"

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB upload safety cap
ALLOWED_EXTENSIONS = frozenset({".log", ".txt"})
ALERT_ID_PATTERN = re.compile(r"^SSH-[A-F0-9]{12}$")
INVESTIGATION_ID_PATTERN = re.compile(r"^INV-[A-F0-9]{12}$")

SEVERITY_ORDER = (SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW)
STATUS_ORDER = (
    ALERT_STATUS_NEW,
    ALERT_STATUS_INVESTIGATING,
    ALERT_STATUS_RESOLVED,
    ALERT_STATUS_FALSE_POSITIVE,
)
RULE_LABELS: dict[str, str] = {
    RULE_SUCCESS_AFTER_FAILURES: "Success After Failures",
    RULE_BRUTE_FORCE: "SSH Brute Force",
    RULE_PASSWORD_SPRAY: "Password Spraying",
    RULE_REPEATED_USERNAME: "Repeated Username",
    RULE_INVALID_USERS: "Invalid Users",
}
SEVERITY_COLORS: dict[str, str] = {
    SEVERITY_CRITICAL: "#dc2626",
    SEVERITY_HIGH: "#ea580c",
    SEVERITY_MEDIUM: "#ca8a04",
    SEVERITY_LOW: "#2563eb",
}


def _safe_positive_int(raw: str | None, default: int, *, minimum: int = 1, maximum: int = 86400) -> int:
    """Parse a bounded positive integer from form input."""
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Expected a whole number, got {raw!r}.") from exc
    if value < minimum or value > maximum:
        raise ValueError(f"Value must be between {minimum} and {maximum}.")
    return value


def _default_form_values() -> dict[str, str]:
    """Return default detection threshold form values."""
    cfg = DetectionConfig()
    return {
        "ip_failure_threshold": str(cfg.brute_force_medium_threshold),
        "brute_force_high_threshold": str(cfg.brute_force_high_threshold),
        "brute_force_critical_threshold": str(cfg.brute_force_critical_threshold),
        "username_failure_threshold": str(cfg.username_failure_threshold),
        "username_spray_threshold": str(cfg.password_spray_threshold),
        "success_after_failures_threshold": str(cfg.success_after_failures_threshold),
        "invalid_user_threshold": str(cfg.invalid_user_threshold),
        "window_seconds": str(cfg.window_seconds),
        "success_window_seconds": str(cfg.success_window_seconds),
        "top_users": "10",
    }


def _config_from_form(form: dict[str, str]) -> DetectionConfig:
    """Build a validated ``DetectionConfig`` from submitted form values."""
    med = _safe_positive_int(form.get("ip_failure_threshold"), 5, maximum=1000)
    high = _safe_positive_int(form.get("brute_force_high_threshold"), max(10, med), maximum=2000)
    crit = _safe_positive_int(form.get("brute_force_critical_threshold"), max(20, high), maximum=5000)
    # Keep monotonic ordering if user only lowered/raised the legacy single threshold field.
    if high < med:
        high = med
    if crit < high:
        crit = high

    return DetectionConfig(
        window_seconds=_safe_positive_int(form.get("window_seconds"), 300, maximum=86400),
        success_window_seconds=_safe_positive_int(form.get("success_window_seconds"), 300, maximum=86400),
        brute_force_medium_threshold=med,
        brute_force_high_threshold=high,
        brute_force_critical_threshold=crit,
        password_spray_threshold=_safe_positive_int(form.get("username_spray_threshold"), 3, maximum=500),
        username_failure_threshold=_safe_positive_int(form.get("username_failure_threshold"), 5, maximum=1000),
        success_after_failures_threshold=_safe_positive_int(form.get("success_after_failures_threshold"), 5, maximum=1000),
        invalid_user_threshold=_safe_positive_int(form.get("invalid_user_threshold"), 3, maximum=500),
    )


def _bar_chart_rows(items: list[tuple[str, int]]) -> list[dict[str, object]]:
    """Build normalized percentage bar rows for offline HTML/CSS charts."""
    if not items:
        return []
    max_val = max(count for _, count in items)
    return [
        {
            "label": label,
            "count": count,
            "percent": 0 if max_val == 0 else max(8, int((count / max_val) * 100)),
        }
        for label, count in items
    ]


def _build_donut_segments(counts: dict[str, int]) -> list[dict[str, object]]:
    """Compute inline SVG stroke-dasharray segments for the severity donut chart."""
    total = sum(counts.values())
    circumference = 2 * 3.141592653589793 * 42  # radius = 42
    offset = 0.0
    segments: list[dict[str, object]] = []
    for severity in SEVERITY_ORDER:
        value = counts.get(severity, 0)
        if value == 0 or total == 0:
            continue
        length = (value / total) * circumference
        segments.append(
            {
                "severity": severity,
                "count": value,
                "color": SEVERITY_COLORS[severity],
                "dash": f"{length:.2f} {circumference:.2f}",
                "offset": f"{-offset:.2f}",
            }
        )
        offset += length
    return segments


def _build_timeline_bars(alerts: list[dict[str, Any]]) -> list[dict[str, object]]:
    """Group alert timestamps into UTC time buckets for the inline SVG timeline."""
    buckets: Counter[str] = Counter()
    for alert in alerts:
        raw_ts = alert.get("first_seen") or alert.get("created_at")
        if not raw_ts:
            continue
        try:
            dt = datetime.fromisoformat(str(raw_ts)).astimezone(timezone.utc)
        except ValueError:
            continue
        label = dt.strftime("%Y-%m-%d %H:%M")
        buckets[label] += 1

    if not buckets:
        return []

    ordered = sorted(buckets.items())[-12:]
    max_count = max(count for _, count in ordered)
    chart_height = 110
    bar_width = max(18, min(48, int(420 / max(1, len(ordered)))))
    gap = 10
    bars: list[dict[str, object]] = []
    for idx, (label, count) in enumerate(ordered):
        height = max(10, int((count / max_count) * chart_height))
        bars.append(
            {
                "label": label[-5:],  # HH:MM compact label
                "full_label": f"{label} UTC",
                "count": count,
                "x": idx * (bar_width + gap) + 12,
                "y": chart_height - height + 24,
                "width": bar_width,
                "height": height,
            }
        )
    return bars


def _compute_dashboard_metrics(
    store: InvestigationStore,
    all_alerts: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute KPIs, distributions, timeline, and recent activity from SQLite."""
    severity_counts = {sev: 0 for sev in SEVERITY_ORDER}
    rule_counts: Counter[str] = Counter()
    ip_counts: Counter[str] = Counter()
    user_counts: Counter[str] = Counter()

    ip_max_failures: dict[str, int] = {}
    for alert in all_alerts:
        sev = str(alert["severity"])
        if sev in severity_counts:
            severity_counts[sev] += 1
        rule_counts[str(alert["rule_id"])] += 1
        ip = str(alert["source_ip"])
        fails = max(1, int(alert["failed_attempts"]))
        # Track peak failed attempts per IP to avoid inflating across overlapping rules.
        ip_max_failures[ip] = max(ip_max_failures.get(ip, 0), fails)
        for user in alert.get("target_usernames", []):
            user_counts[str(user)] += 1
    ip_counts = Counter(ip_max_failures)

    investigations = store.list_investigations()
    open_investigations = sum(
        1 for inv in investigations if inv.status in {ALERT_STATUS_NEW, ALERT_STATUS_INVESTIGATING}
    )
    resolved_investigations = sum(
        1 for inv in investigations if inv.status in {ALERT_STATUS_RESOLVED, ALERT_STATUS_FALSE_POSITIVE}
    )

    recent_activity: list[dict[str, str]] = []
    for inv in investigations[:8]:
        if inv.status_history:
            latest = inv.status_history[-1]
            recent_activity.append(
                {
                    "timestamp": latest.changed_at[:19].replace("T", " ") + " UTC",
                    "alert_id": inv.alert_id,
                    "text": (
                        f"{latest.changed_by} set {inv.investigation_id} to "
                        f"{latest.new_status}"
                        + (f" — {latest.reason}" if latest.reason else "")
                    ),
                    "severity": str(inv.alert["severity"]),
                }
            )
    if not recent_activity:
        for alert in all_alerts[:6]:
            recent_activity.append(
                {
                    "timestamp": str(alert["created_at"])[:19].replace("T", " ") + " UTC",
                    "alert_id": str(alert["alert_id"]),
                    "text": f"Alert detected: {alert['title']} ({alert['source_ip']})",
                    "severity": str(alert["severity"]),
                }
            )

    rule_rows = [
        (RULE_LABELS.get(rule_id, rule_id), count)
        for rule_id, count in rule_counts.most_common()
    ]
    timeline_bars = _build_timeline_bars(all_alerts)
    timeline_width = max(260, (timeline_bars[-1]["x"] + timeline_bars[-1]["width"] + 16) if timeline_bars else 260)

    return {
        "total_alerts": len(all_alerts),
        "severity_counts": severity_counts,
        "donut_segments": _build_donut_segments(severity_counts),
        "open_investigations": open_investigations,
        "resolved_investigations": resolved_investigations,
        "total_investigations": len(investigations),
        "top_ips": _bar_chart_rows(ip_counts.most_common(8)),
        "top_users": _bar_chart_rows(user_counts.most_common(8)),
        "rule_chart": _bar_chart_rows(rule_rows),
        "timeline_bars": timeline_bars,
        "timeline_width": timeline_width,
        "recent_activity": recent_activity,
    }


def _reconstruct_score_breakdown(alert_data: dict[str, Any]) -> dict[str, Any] | None:
    """Recompute the Phase 4 transparent risk-score breakdown from stored evidence."""
    try:
        first_seen = datetime.fromisoformat(str(alert_data["first_seen"] or alert_data["created_at"]))
        last_seen = datetime.fromisoformat(str(alert_data["last_seen"] or alert_data["created_at"]))
        success_time = (
            datetime.fromisoformat(str(alert_data["success_time"]))
            if alert_data.get("success_time")
            else None
        )
        evidence_events = tuple(
            AuthEvent(
                timestamp=datetime.fromisoformat(str(ev["timestamp"])),
                event_type=str(ev["event_type"]),
                source_ip=str(ev["source_ip"]),
                username=str(ev["username"]),
                source_file=str(ev["source_file"]),
                line_number=int(ev["line_number"]),
                raw_line=str(ev["raw_line"]),
                fingerprint="stored",
            )
            for ev in alert_data.get("evidence", [])
        )
        # Estimate the original Phase 3 rule severity label for transparent display.
        if alert_data["rule_id"] == RULE_SUCCESS_AFTER_FAILURES:
            rule_sev = SEVERITY_CRITICAL
        elif int(alert_data["failed_attempts"]) >= 20:
            rule_sev = SEVERITY_CRITICAL
        elif int(alert_data["failed_attempts"]) >= 10:
            rule_sev = SEVERITY_HIGH
        elif (
            alert_data["rule_id"] == RULE_PASSWORD_SPRAY
            and len(alert_data.get("target_usernames", [])) >= 9
        ):
            rule_sev = SEVERITY_HIGH
        else:
            rule_sev = SEVERITY_MEDIUM

        finding = DetectionFinding(
            rule_id=str(alert_data["rule_id"]),
            source_ip=str(alert_data["source_ip"]),
            severity=rule_sev,
            reason=str(alert_data["description"]),
            failed_attempts=int(alert_data["failed_attempts"]),
            distinct_usernames=len(alert_data.get("target_usernames", [])),
            first_seen=first_seen,
            last_seen=last_seen,
            usernames=tuple(alert_data.get("target_usernames", [])),
            evidence=evidence_events,
            successful_username=alert_data.get("successful_username"),
            success_time=success_time,
        )
        scored = score_finding(finding)
        return {
            "base_score": scored.base_score,
            "raw_score": scored.raw_score,
            "final_score": alert_data["risk_score"],
            "severity": alert_data["severity"],
            "factors": [
                {"name": f.name, "points": f.points, "reason": f.reason}
                for f in scored.factors
            ],
        }
    except (KeyError, ValueError, TypeError):
        return None


def _export_stored_alerts_csv(alerts: list[dict[str, Any]], store: InvestigationStore) -> str:
    """Export filtered alerts from SQLite to formula-safe RFC-4180 CSV."""
    buffer = StringIO()
    writer = csv.DictWriter(
        buffer,
        fieldnames=list(CSV_COLUMNS),
        quoting=csv.QUOTE_MINIMAL,
        lineterminator="\n",
    )
    writer.writeheader()

    for item in alerts:
        full = store.get_alert(str(item["alert_id"])) or item
        evidence_list = full.get("evidence", [])
        evidence_text = "\n".join(
            f"{ev['source_file']}:{ev['line_number']} | {ev['raw_line']}"
            for ev in evidence_list
        )
        writer.writerow(
            {
                "alert_id": sanitize_csv_cell(full["alert_id"]),
                "status": sanitize_csv_cell(full["status"]),
                "severity": sanitize_csv_cell(full["severity"]),
                "risk_score": full["risk_score"],
                "rule_id": sanitize_csv_cell(full["rule_id"]),
                "title": sanitize_csv_cell(full["title"]),
                "source_ip": sanitize_csv_cell(full["source_ip"]),
                "target_usernames": sanitize_csv_cell(";".join(full.get("target_usernames", []))),
                "failed_attempts": full["failed_attempts"],
                "successful_username": sanitize_csv_cell(full.get("successful_username") or ""),
                "first_seen": sanitize_csv_cell(full.get("first_seen") or ""),
                "last_seen": sanitize_csv_cell(full.get("last_seen") or ""),
                "created_at": sanitize_csv_cell(full.get("created_at") or ""),
                "description": sanitize_csv_cell(full["description"]),
                "recommended_actions": sanitize_csv_cell(" | ".join(full.get("recommended_actions", []))),
                "evidence": sanitize_csv_cell(evidence_text),
            }
        )
    return buffer.getvalue()


def _validate_alert_id(alert_id: str) -> str:
    candidate = alert_id.strip().upper()
    if not ALERT_ID_PATTERN.match(candidate):
        abort(404)
    return candidate


def _validate_investigation_id(inv_id: str) -> str:
    candidate = inv_id.strip().upper()
    if not INVESTIGATION_ID_PATTERN.match(candidate):
        abort(404)
    return candidate


def _extract_filters() -> dict[str, str]:
    """Read and safely sanitize alert filter query parameters."""
    severity = request.args.get("severity", "").strip().upper()
    if severity not in SEVERITY_ORDER:
        severity = ""

    status = request.args.get("status", "").strip().upper()
    if status not in STATUS_ORDER:
        status = ""

    rule_id = request.args.get("rule_id", "").strip()
    if rule_id not in RULE_LABELS:
        rule_id = ""

    source_ip = request.args.get("source_ip", "").strip()[:45]
    return {
        "severity": severity,
        "status": status,
        "rule_id": rule_id,
        "source_ip": source_ip,
    }


def create_app(
    db_path: str | Path | None = None,
    *,
    csrf_enabled: bool = True,
    secret_key: str | None = None,
) -> Flask:
    """Application factory creating a configured local SOC dashboard."""
    flask_app = Flask(__name__)
    flask_app.config["SECRET_KEY"] = (
        secret_key
        or os.environ.get("SSH_ANALYZER_SECRET_KEY")
        or secrets.token_hex(32)
    )
    flask_app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
    flask_app.config["CSRF_ENABLED"] = csrf_enabled
    flask_app.config["SESSION_COOKIE_HTTPONLY"] = True
    flask_app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    resolved_db = db_path if db_path is not None else os.environ.get("SSH_ANALYZER_DB_PATH", DEFAULT_DB_PATH)
    store = InvestigationStore(resolved_db)
    flask_app.extensions["investigation_store"] = store

    def get_csrf_token() -> str:
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return str(token)

    def verify_csrf() -> None:
        if not flask_app.config["CSRF_ENABLED"]:
            return
        expected = session.get("csrf_token")
        provided = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not expected or not provided or not hmac.compare_digest(str(expected), str(provided)):
            abort(403, description="Invalid or missing CSRF token.")

    @flask_app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "csrf_token": get_csrf_token(),
            "severity_order": SEVERITY_ORDER,
            "status_order": STATUS_ORDER,
            "rule_labels": RULE_LABELS,
        }

    @flask_app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "frame-ancestors 'none';"
        )
        return response

    @flask_app.errorhandler(400)
    @flask_app.errorhandler(403)
    @flask_app.errorhandler(404)
    @flask_app.errorhandler(405)
    @flask_app.errorhandler(413)
    def handle_http_error(exc: HTTPException):
        code = exc.code or 400
        messages = {
            400: "The request contained invalid input.",
            403: "Security check failed (invalid or missing CSRF token). Please reload the page and try again.",
            404: "The requested alert or investigation could not be found.",
            405: "That HTTP method is not allowed for this endpoint.",
            413: "Uploaded log file exceeds the 5 MB safety limit.",
        }
        return render_template("error.html", code=code, message=messages.get(code, "Request error.")), code

    @flask_app.errorhandler(Exception)
    def handle_unexpected_error(exc: Exception):
        if isinstance(exc, HTTPException):
            return handle_http_error(exc)
        # Never leak stack traces, SQL details, or local paths to users.
        return (
            render_template(
                "error.html",
                code=500,
                message="An unexpected internal error occurred. Please check local server logs.",
            ),
            500,
        )

    def render_dashboard(
        *,
        form_values: dict[str, str] | None = None,
        log_text: str = "",
        analysis_summary: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> str:
        filters = _extract_filters()
        all_alerts = store.list_alerts()
        filtered_alerts = store.list_alerts(
            severity=filters["severity"] or None,
            rule_id=filters["rule_id"] or None,
            source_ip=filters["source_ip"] or None,
            status=filters["status"] or None,
        )
        metrics = _compute_dashboard_metrics(store, all_alerts)
        return render_template(
            "index.html",
            metrics=metrics,
            alerts=filtered_alerts,
            filters=filters,
            form_values=form_values or _default_form_values(),
            log_text=log_text,
            analysis_summary=analysis_summary,
            error=error,
        )

    @flask_app.get("/")
    def index():
        """Render the SOC overview dashboard with filters and visual analytics."""
        return render_dashboard()

    @flask_app.post("/")
    @flask_app.post("/analyze")
    def analyze():
        """Parse, detect, score, map MITRE, and persist alerts from submitted logs."""
        verify_csrf()
        form_values = _default_form_values()
        form_values.update({k: v for k, v in request.form.items() if k in form_values and v})

        log_text = request.form.get("log_text", "")
        source_label = "pasted-input.log"

        if request.form.get("use_sample") == "1":
            log_text = SAMPLE_LOG_PATH.read_text(encoding="utf-8")
            source_label = SAMPLE_LOG_PATH.name
        else:
            uploaded = request.files.get("log_file")
            if uploaded and uploaded.filename:
                safe_name = Path(uploaded.filename).name
                ext = Path(safe_name).suffix.lower()
                if ext not in ALLOWED_EXTENSIONS:
                    return render_dashboard(
                        form_values=form_values,
                        log_text=log_text,
                        error="Only .log and .txt files are allowed.",
                    ), 400
                log_text = uploaded.read().decode("utf-8", errors="replace")
                source_label = safe_name
            elif not log_text.strip():
                return render_dashboard(
                    form_values=form_values,
                    error="Paste auth.log content, upload a .log/.txt file, or click Load Sample Log.",
                ), 400

        try:
            config = _config_from_form(request.form)
            top_users_limit = _safe_positive_int(request.form.get("top_users"), 10, maximum=50)
        except ValueError as exc:
            return render_dashboard(
                form_values=form_values,
                log_text=log_text,
                error=f"Invalid threshold value: {exc}",
            ), 400

        # Run the full Phases 2 -> 3 -> 4 -> 5 -> 6 -> 7 pipeline.
        parsed = parse_log_text(log_text, source_file=source_label)
        detection = run_detections(parsed.events, config=config)
        alerts = build_alerts_from_findings(detection.findings)
        mitre_by_id = map_alerts_to_mitre(alerts)
        inserted, duplicates = store.save_alerts(alerts, mitre_by_id)

        # Keep legacy text report summary for analyst readability and compatibility.
        legacy_cfg = legacy_detector.DetectionConfig(
            ip_failure_threshold=config.brute_force_medium_threshold,
            username_failure_threshold=config.username_failure_threshold,
            username_spray_threshold=config.password_spray_threshold,
            success_after_failures_threshold=config.success_after_failures_threshold,
            window_seconds=config.window_seconds,
            success_window_seconds=config.success_window_seconds,
        )
        legacy_result = legacy_detector.analyze_log_text(
            log_text=log_text,
            config=legacy_cfg,
            source_name=source_label,
        )

        summary = {
            "source_name": source_label,
            "total_lines": parsed.total_lines,
            "parsed_events": parsed.parsed_count,
            "skipped_lines": parsed.skipped_count,
            "failed_attempts": detection.total_failed_attempts,
            "successful_logins": detection.total_successful_logins,
            "new_alerts": inserted,
            "duplicate_alerts": duplicates,
            "total_run_alerts": len(alerts),
            "report_text": legacy_detector.format_report(
                legacy_result, top_users_limit, verbose=True
            ),
        }

        return render_dashboard(
            form_values=form_values,
            log_text=log_text,
            analysis_summary=summary,
        )

    @flask_app.get("/alerts/<alert_id>")
    def alert_detail(alert_id: str):
        """Show full alert details, score breakdown, MITRE rationale, evidence & investigation."""
        safe_id = _validate_alert_id(alert_id)
        alert_data = store.get_alert(safe_id)
        if alert_data is None:
            abort(404)

        breakdown = _reconstruct_score_breakdown(alert_data)
        investigation = None
        for inv in store.list_investigations():
            if inv.alert_id == safe_id:
                investigation = inv
                break

        return render_template(
            "alert_detail.html",
            alert=alert_data,
            breakdown=breakdown,
            investigation=investigation,
        )

    @flask_app.post("/alerts/<alert_id>/investigate")
    def create_investigation_route(alert_id: str):
        """Open a SQLite investigation record for the given alert."""
        verify_csrf()
        safe_id = _validate_alert_id(alert_id)
        if store.get_alert(safe_id) is None:
            abort(404)

        analyst = request.form.get("assigned_analyst", "").strip()[:80] or None
        store.create_investigation(safe_id, assigned_analyst=analyst, created_by=analyst or "analyst")
        flash("Investigation opened and saved to SQLite.", "success")
        return redirect(url_for("alert_detail", alert_id=safe_id))

    @flask_app.get("/investigations")
    def investigations_list():
        """List all persisted investigations with optional status filtering."""
        raw_status = request.args.get("status", "").strip().upper()
        status_filter = raw_status if raw_status in STATUS_ORDER else ""
        investigations = store.list_investigations(status=status_filter or None)
        return render_template(
            "investigations.html",
            investigations=investigations,
            status_filter=status_filter,
        )

    def _require_investigation(inv_id: str):
        safe_inv_id = _validate_investigation_id(inv_id)
        record = store.get_investigation(safe_inv_id)
        if record is None:
            abort(404)
        return record

    @flask_app.post("/investigations/<inv_id>/assign")
    def assign_analyst_route(inv_id: str):
        verify_csrf()
        record = _require_investigation(inv_id)
        analyst = request.form.get("assigned_analyst", "").strip()[:80]
        if not analyst:
            flash("Analyst name cannot be empty.", "error")
        else:
            store.assign_analyst(record.investigation_id, analyst)
            flash(f"Assigned investigation to {analyst}.", "success")
        return redirect(url_for("alert_detail", alert_id=record.alert_id))

    @flask_app.post("/investigations/<inv_id>/status")
    def update_status_route(inv_id: str):
        verify_csrf()
        record = _require_investigation(inv_id)
        new_status = request.form.get("status", "").strip()
        actor = request.form.get("changed_by", "").strip()[:80] or "analyst"
        reason = request.form.get("reason", "").strip()[:500] or None
        try:
            validated = validate_status(new_status)
        except ValueError:
            flash("Invalid investigation status selected.", "error")
            return redirect(url_for("alert_detail", alert_id=record.alert_id))

        store.update_investigation_status(
            record.investigation_id,
            validated,
            changed_by=actor,
            reason=reason,
        )
        flash(f"Status updated to {validated}.", "success")
        return redirect(url_for("alert_detail", alert_id=record.alert_id))

    @flask_app.post("/investigations/<inv_id>/notes")
    def add_note_route(inv_id: str):
        verify_csrf()
        record = _require_investigation(inv_id)
        author = request.form.get("author", "").strip()[:80] or "analyst"
        note_text = request.form.get("note_text", "").strip()[:2000]
        if not note_text:
            flash("Investigation note cannot be empty.", "error")
        else:
            store.add_note(record.investigation_id, note_text, author=author)
            flash("Investigation note added.", "success")
        return redirect(url_for("alert_detail", alert_id=record.alert_id))

    @flask_app.post("/investigations/<inv_id>/conclusion")
    def record_conclusion_route(inv_id: str):
        verify_csrf()
        record = _require_investigation(inv_id)
        conclusion = request.form.get("conclusion", "").strip()[:2000]
        updated_by = request.form.get("updated_by", "").strip()[:80] or "analyst"
        mark_status = request.form.get("mark_status", "").strip() or None

        if not conclusion:
            flash("Conclusion text cannot be empty.", "error")
            return redirect(url_for("alert_detail", alert_id=record.alert_id))

        if mark_status:
            try:
                mark_status = validate_status(mark_status)
            except ValueError:
                flash("Invalid status chosen for conclusion.", "error")
                return redirect(url_for("alert_detail", alert_id=record.alert_id))

        store.record_conclusion(
            record.investigation_id,
            conclusion,
            updated_by=updated_by,
            mark_status=mark_status,
        )
        flash("Investigation conclusion saved.", "success")
        return redirect(url_for("alert_detail", alert_id=record.alert_id))

    @flask_app.get("/investigations/<inv_id>/export/json")
    def export_investigation_json_route(inv_id: str):
        record = _require_investigation(inv_id)
        json_text = store.export_investigation_json(record.investigation_id)
        return Response(
            json_text,
            mimetype="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="{record.investigation_id}.json"'
            },
        )

    @flask_app.get("/investigations/<inv_id>/export/csv")
    def export_investigation_csv_route(inv_id: str):
        record = _require_investigation(inv_id)
        csv_text = store.export_investigation_csv(record.investigation_id)
        return Response(
            csv_text,
            mimetype="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{record.investigation_id}.csv"'
            },
        )

    @flask_app.get("/exports/alerts.json")
    def export_alerts_json_route():
        filters = _extract_filters()
        alerts = store.list_alerts(
            severity=filters["severity"] or None,
            rule_id=filters["rule_id"] or None,
            source_ip=filters["source_ip"] or None,
            status=filters["status"] or None,
        )
        detailed = [store.get_alert(str(a["alert_id"])) or a for a in alerts]
        payload = {
            "schema_version": "2.0",
            "alert_count": len(detailed),
            "filters": {k: v for k, v in filters.items() if v},
            "alerts": detailed,
        }
        return Response(
            json.dumps(payload, indent=2, ensure_ascii=False),
            mimetype="application/json",
            headers={"Content-Disposition": 'attachment; filename="ssh_alerts.json"'},
        )

    @flask_app.get("/exports/alerts.csv")
    def export_alerts_csv_route():
        filters = _extract_filters()
        alerts = store.list_alerts(
            severity=filters["severity"] or None,
            rule_id=filters["rule_id"] or None,
            source_ip=filters["source_ip"] or None,
            status=filters["status"] or None,
        )
        csv_text = _export_stored_alerts_csv(alerts, store)
        return Response(
            csv_text,
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="ssh_alerts.csv"'},
        )

    @flask_app.get("/exports/investigations.csv")
    def export_all_investigations_csv_route():
        csv_text = store.export_investigations_csv()
        return Response(
            csv_text,
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="ssh_investigations.csv"'},
        )

    return flask_app


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    app.run(host=host, port=port, debug=False)
