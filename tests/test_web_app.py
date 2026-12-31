import re

import detect_bruteforce as detector
from app import create_app


def _csrf_token(client) -> str:
    page = client.get("/").get_data(as_text=True)
    match = re.search(r'name="csrf_token" value="([^"]+)"', page)
    assert match is not None
    return match.group(1)


def test_analyze_log_text_supports_browser_input():
    result = detector.analyze_log_text(
        log_text=(
            "Apr  9 13:32:00 ubuntu sshd[111]: Failed password for root "
            "from 10.0.2.15 port 4455 ssh2\n"
            "Apr  9 13:32:01 ubuntu sshd[112]: Failed password for root "
            "from 10.0.2.15 port 4456 ssh2\n"
            "Apr  9 13:32:02 ubuntu sshd[113]: Failed password for root "
            "from 10.0.2.15 port 4457 ssh2\n"
        ),
        config=detector.DetectionConfig(
            ip_failure_threshold=3,
            username_failure_threshold=3,
            username_spray_threshold=10,
            success_after_failures_threshold=10,
            window_seconds=60,
            success_window_seconds=60,
        ),
        source_name="browser-demo.log",
        year=2026,
    )

    assert str(result.log_path) == "browser-demo.log"
    assert result.total_failed == 3
    assert len(result.findings) == 2


def test_index_page_loads(tmp_path):
    app = create_app(db_path=tmp_path / "test.db")
    client = app.test_client()
    response = client.get("/")

    assert response.status_code == 200
    assert b"SSH Brute-Force Detector" in response.data


def test_posted_log_renders_findings(tmp_path):
    app = create_app(db_path=tmp_path / "test.db")
    client = app.test_client()
    token = _csrf_token(client)
    response = client.post(
        "/",
        data={
            "csrf_token": token,
            "log_text": (
                "Apr  9 13:32:00 ubuntu sshd[111]: Failed password for root "
                "from 10.0.2.15 port 4455 ssh2\n"
                "Apr  9 13:32:01 ubuntu sshd[112]: Failed password for root "
                "from 10.0.2.15 port 4456 ssh2\n"
                "Apr  9 13:32:02 ubuntu sshd[113]: Failed password for root "
                "from 10.0.2.15 port 4457 ssh2\n"
            ),
            "ip_failure_threshold": "3",
            "username_failure_threshold": "3",
            "username_spray_threshold": "10",
            "success_after_failures_threshold": "10",
            "window_seconds": "60",
            "success_window_seconds": "60",
            "top_users": "5",
        },
    )

    assert response.status_code == 200
    assert b"repeated_failures_from_ip" in response.data
    assert b"10.0.2.15" in response.data
    assert b"Top attacker IPs" in response.data
