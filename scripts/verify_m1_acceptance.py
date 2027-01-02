import argparse
import datetime
import http.client
import http.cookies
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
M0_SPEC = importlib.util.spec_from_file_location(
    "verify_m0_acceptance",
    ROOT / "scripts" / "verify_m0_acceptance.py",
)
m0 = importlib.util.module_from_spec(M0_SPEC)
M0_SPEC.loader.exec_module(m0)

AcceptanceError = m0.AcceptanceError
require = m0.require
run_command = m0.run_command
wait_until = m0.wait_until
free_port = m0.free_port
database_rows = m0.database_rows
database_value = m0.database_value
check_count = m0.check_count
incident_count = m0.incident_count
ADMIN_TOKEN = m0.ADMIN_TOKEN
PASSWORD = m0.PASSWORD
USERNAME = m0.USERNAME
TARGET = m0.TARGET

REQUIRED_TESTS = {
    "push_heartbeat": [
        "api::tests::push_monitor_http_lifecycle_protects_tokens",
        "runtime::tests::missed_heartbeat_creates_incident_and_valid_heartbeat_recovers",
    ],
    "dns_records": [
        "dns::tests::resolves_supported_records_and_rejects_failures",
    ],
    "tls_certificates": [
        "tls::tests::valid_and_expiring_certificates_are_distinguished",
        "tls::tests::invalid_certificates_fail_the_check",
    ],
    "detailed_timings": [
        "http::tests::http_timings_are_measured_and_tls_is_null",
        "http::tests::https_timings_include_the_tls_handshake",
        "sqlite::tests::check_timing_details_survive_storage_roundtrip",
    ],
    "latency_percentiles": [
        "model::tests::test_latency_summary_uses_nearest_rank",
        "sqlite::tests::latency_summary_uses_successful_checks_for_every_supported_period",
    ],
    "retention_aggregates": [
        "sqlite::tests::retention_preserves_uptime_and_reports_reduced_latency_coverage",
        "sqlite::status_timeline::tests::applies_hourly_aggregates_to_every_overlapping_bucket",
        "runtime::tests::retention_runs_periodically_and_is_idempotent_across_restarts",
    ],
    "maintenance_dst": [
        "maintenance::tests::daily_window_repeats_at_the_same_local_time",
        "maintenance::tests::daily_window_uses_compatible_disambiguation_in_dst_gap",
        "maintenance::tests::daily_window_uses_first_fold_occurrence_and_local_end",
        "runtime::tests::group_maintenance_survives_restart_and_ends_automatically",
    ],
    "reminders_acknowledgement": [
        "notifications::tests::schedule_survives_restart_acknowledgement_and_recovery",
    ],
    "smtp": [
        "smtp::tests::fixture_receives_incident_reminder_recovery_and_test_messages",
        "notifications::tests::smtp_delivery_uses_persistent_deduplication_across_restarts",
    ],
    "telegram": [
        "telegram::tests::fixture_receives_all_notification_types_and_message_payloads",
        "notifications::tests::telegram_delivery_uses_persistent_deduplication_across_restarts",
    ],
    "notification_test": [
        "api::tests::notification_test_rest_reports_safe_partial_results_without_side_effects",
    ],
    "status_pages": [
        "status_pages::tests::rest_crud_matches_dashboard_and_validates_associations",
        "status_pages::tests::timeline_html_has_90_ordered_buckets_accessible_text_and_consistent_summary",
        "status_pages::tests::all_theme_attributes_are_embedded_and_external_free",
        "status_pages::tests::theme_palettes_meet_text_and_status_contrast_thresholds",
    ],
    "badges_metrics": [
        "public_metrics::tests::every_state_renders_an_accessible_parseable_badge",
        "public_metrics::tests::public_badge_and_metrics_are_cached_and_redacted",
    ],
    "filters_charts": [
        "api::tests::monitor_list_filters_are_composable_and_backward_compatible",
        "latency::tests::chart_and_rest_share_periods_phases_and_accessible_states",
    ],
    "api_tokens": [
        "api_tokens::tests::scopes_management_revocation_and_redaction_are_enforced_centrally",
        "sqlite::api_tokens::tests::revocation_and_metadata_survive_reopen",
    ],
    "roles": [
        "users::tests::role_matrix_blocks_direct_request_forgery_and_escalation",
        "users::tests::scoped_tokens_inherit_viewer_and_admin_permissions",
    ],
    "cli_check": [
        "cli::check::tests::healthy_and_unhealthy_fixtures_map_to_zero_and_one",
        "cli::check::tests::empty_selection_and_invalid_config_are_usage_errors",
    ],
    "doctor": [
        "cli::doctor::tests::healthy_environment_passes_with_structured_results",
        "cli::doctor::tests::occupied_port_and_invalid_config_fail",
        "cli::doctor::tests::doctor_does_not_modify_an_existing_database",
    ],
    "mcp": [
        "mcp::tests::authentication_fails_closed",
        "mcp::tests::initialize_and_list_scoped_tools",
        "mcp::tests::every_read_tool_returns_a_result",
        "mcp::tests::read_token_gets_403_for_every_write_tool",
        "mcp::tests::write_tools_manage_monitor_lifecycle",
        "mcp::tests::mcp_run_check_executes_and_persists",
        "mcp::tests::monitor_credentials_are_redacted",
    ],
    "dashboard_palette": [
        "dashboard::tests::dashboard_palettes_meet_wcag_contrast_in_light_and_dark",
    ],
    "backup_restore": [
        "backup::tests::round_trip_preserves_supported_state_and_excludes_secrets",
    ],
}


def request(cleanup, port, method, path, expected, token=ADMIN_TOKEN, json_body=None, form_body=None, cookie=None, headers=None):
    del cleanup
    request_headers = dict(headers or {})
    if token is not None:
        request_headers["Authorization"] = f"Bearer {token}"
    if cookie is not None:
        request_headers["Cookie"] = cookie
    payload = None
    if json_body is not None:
        payload = json.dumps(json_body)
        request_headers["Content-Type"] = "application/json"
    if form_body is not None:
        payload = form_body
        request_headers["Content-Type"] = "application/x-www-form-urlencoded"
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request(method, path, body=payload, headers=request_headers)
        response = connection.getresponse()
        body = response.read().decode("utf-8", errors="replace")
        response_headers = response.getheaders()
        require(
            response.status == expected,
            f"{method} {path} returned {response.status}, expected {expected}: {body[:1000]}",
        )
        return body, response_headers
    finally:
        connection.close()


def api_json(cleanup, port, method, path, expected=200, body=None, token=ADMIN_TOKEN, cookie=None):
    response, _ = request(
        cleanup,
        port,
        method,
        path,
        expected,
        token=token,
        json_body=body,
        cookie=cookie,
    )
    try:
        return json.loads(response)
    except json.JSONDecodeError as error:
        raise AcceptanceError(f"{method} {path} returned invalid JSON: {response[:1000]}") from error


def start_server(cleanup, binary, label, database, config=None, extra_env=None):
    directory = cleanup.root / label
    directory.mkdir(parents=True, exist_ok=True)
    port = free_port()
    environment = m0.process_env(cleanup.root, port, database)
    environment.update(extra_env or {})
    started = time.perf_counter()
    managed = cleanup.spawn(
        [
            str(binary),
            "serve",
            "--config",
            str(config or directory / "missing.toml"),
            "--database",
            str(database),
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        cwd=directory,
        env=environment,
        label=label,
    )

    def healthy():
        require(managed.poll() is None, f"{label} exited with {managed.poll()}")
        return m0.http_status(port, "/healthz") == 200

    wait_until(healthy, f"{label} /healthz", timeout=2.0, interval=0.01)
    elapsed = time.perf_counter() - started
    require(elapsed < 2.0, f"{label} cold start took {elapsed:.3f}s")
    require(m0.http_status(port, "/readyz") == 200, f"{label} /readyz failed")
    return managed, port, elapsed


def login_as(cleanup, port, username, password):
    form = urllib.parse.urlencode({"username": username, "password": password})
    _, headers = request(cleanup, port, "POST", "/login", 303, token=None, form_body=form)
    for name, value in headers:
        if name.lower() == "set-cookie":
            parsed = http.cookies.SimpleCookie()
            parsed.load(value)
            if "illuin_session" in parsed:
                return f"illuin_session={parsed['illuin_session'].value}"
    raise AcceptanceError(f"Login for {username} did not return an illuin_session cookie")


def create_role_user(binary, directory, database, username, role):
    run_command([
        str(binary),
        "user",
        "add",
        username,
        "--password",
        PASSWORD,
        "--role",
        role,
        "--config",
        str(directory / "missing.toml"),
        "--database",
        str(database),
    ])


def create_http_monitor(cleanup, port, name, url, group=None, enabled=True):
    created = api_json(
        cleanup,
        port,
        "POST",
        "/api/monitors",
        expected=201,
        body={
            "name": name,
            "type": "http",
            "url": url,
            "expected_status": 200,
            "interval_seconds": 3600,
            "timeout_seconds": 5,
            "retries": 1,
        },
    )
    monitor_id = created["id"]
    current = api_json(cleanup, port, "GET", f"/api/monitors/{monitor_id}")
    current["group"] = group
    current["tags"] = ["prod"] if group else []
    current["enabled"] = enabled
    return api_json(cleanup, port, "PUT", f"/api/monitors/{monitor_id}", body=current)


def header_value(headers, name):
    for key, value in headers:
        if key.lower() == name.lower():
            return value
    return None


def response_cookie(headers, name):
    for key, value in headers:
        if key.lower() != "set-cookie":
            continue
        parsed = http.cookies.SimpleCookie()
        parsed.load(value)
        if name in parsed:
            return f"{name}={parsed[name].value}"
    raise AcceptanceError(f"Response did not set the {name} cookie")


def palette(html, dark):
    style = html.split("<style>", 1)[1].split("</style>", 1)[0]
    if dark:
        root = style.split("@media(prefers-color-scheme:dark)", 1)[1].split(":root {", 1)[1]
    else:
        root = style.split(":root {", 1)[1]
    result = {}
    for declaration in root.split("}", 1)[0].split(";"):
        if ":" not in declaration:
            continue
        name, value = declaration.split(":", 1)
        name = name.strip()
        if name.startswith("--"):
            result[name] = value.strip()
    return result


def luminance(hex_color):
    channels = []
    for index in (1, 3, 5):
        value = int(hex_color[index:index + 2], 16) / 255.0
        channels.append(value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def contrast(first, second):
    first_luminance = luminance(first)
    second_luminance = luminance(second)
    lighter = max(first_luminance, second_luminance)
    darker = min(first_luminance, second_luminance)
    return (lighter + 0.05) / (darker + 0.05)


def require_contrast(foreground, background, minimum, label):
    ratio = contrast(foreground, background)
    require(
        ratio >= minimum,
        f"{label} contrast is {ratio:.2f}:1, expected at least {minimum}:1",
    )
    return ratio


def verify_dashboard_palette(html):
    required = {
        "--ink", "--paper", "--panel", "--muted", "--accent", "--on-accent",
        "--focus", "--control-border", "--neutral-ink", "--neutral-bg",
        "--up-ink", "--up-bg", "--down-ink", "--down-bg", "--warning-ink", "--warning-bg",
    }
    pairs = [
        ("--ink", "--paper", 4.5),
        ("--ink", "--panel", 4.5),
        ("--muted", "--paper", 4.5),
        ("--muted", "--panel", 4.5),
        ("--accent", "--paper", 4.5),
        ("--accent", "--panel", 4.5),
        ("--on-accent", "--accent", 4.5),
        ("--focus", "--paper", 3.0),
        ("--control-border", "--paper", 3.0),
        ("--neutral-ink", "--neutral-bg", 4.5),
        ("--up-ink", "--up-bg", 4.5),
        ("--down-ink", "--down-bg", 4.5),
        ("--warning-ink", "--warning-bg", 4.5),
    ]
    report = {}
    for dark in (False, True):
        scheme = "dark" if dark else "light"
        colors = palette(html, dark)
        missing = required - colors.keys()
        require(not missing, f"Dashboard {scheme} palette is missing: {sorted(missing)}")
        ratios = {}
        for foreground, background, minimum in pairs:
            label = f"{scheme} {foreground} on {background}"
            ratios[label] = round(
                require_contrast(colors[foreground], colors[background], minimum, label),
                2,
            )
        report[scheme] = ratios
    return report


def scenario_push_maintenance(cleanup, binary):
    directory = cleanup.root / "push-maintenance"
    directory.mkdir()
    database = directory / "push.db"
    managed, port, _ = start_server(cleanup, binary, "push-maintenance", database)
    created = api_json(
        cleanup,
        port,
        "POST",
        "/api/monitors",
        expected=201,
        body={
            "name": "Nightly job",
            "type": "push",
            "interval_seconds": 1,
            "timeout_seconds": 0,
            "retries": 1,
            "grace_seconds": 1,
            "enabled": True,
        },
    )
    monitor_id = created["id"]
    token = created["push_token"]
    require(len(token) == 64, "Push token is not 64 characters")
    for path in ["/api/monitors", f"/api/monitors/{monitor_id}"]:
        body, _ = request(cleanup, port, "GET", path, 200)
        require(token not in body and "token_hash" not in body, f"Push token leaked at {path}")
    heartbeat = f"/api/push/{monitor_id}"
    request(cleanup, port, "POST", heartbeat, 401, token=None)
    request(cleanup, port, "POST", heartbeat, 401, token="wrong-token")
    request(cleanup, port, "POST", heartbeat, 204, token=token)
    request(cleanup, port, "POST", f"/api/monitors/{monitor_id}/pause", 200)
    request(cleanup, port, "POST", heartbeat, 409, token=token)
    request(cleanup, port, "POST", heartbeat, 401, token="wrong-token")
    request(cleanup, port, "POST", f"/api/monitors/{monitor_id}/resume", 200)
    wait_until(
        lambda: incident_count(database, monitor_id) == 1
        and database_value(database, "SELECT state FROM monitors WHERE id = ?1", (monitor_id,)) == "down",
        "missed heartbeat incident",
        timeout=10,
    )
    request(cleanup, port, "POST", heartbeat, 204, token=token)
    wait_until(
        lambda: database_value(database, "SELECT state FROM monitors WHERE id = ?1", (monitor_id,)) == "up"
        and database_value(database, "SELECT resolved_at FROM incidents WHERE monitor_id = ?1", (monitor_id,)) is not None,
        "heartbeat recovery",
        timeout=10,
    )
    require(incident_count(database, monitor_id) == 1, "Heartbeat created duplicate incidents")
    rotated = api_json(cleanup, port, "POST", f"/api/monitors/{monitor_id}/push-token")
    rotated_token = rotated["push_token"]
    require(rotated_token != token, "Push token was not rotated")
    request(cleanup, port, "POST", heartbeat, 401, token=token)
    request(cleanup, port, "POST", heartbeat, 204, token=rotated_token)

    now = datetime.datetime.now(datetime.UTC)
    window = api_json(
        cleanup,
        port,
        "POST",
        "/api/maintenance",
        expected=201,
        body={
            "name": "Deploy",
            "monitor_id": monitor_id,
            "start": (now - datetime.timedelta(minutes=1)).isoformat(),
            "end": (now + datetime.timedelta(hours=1)).isoformat(),
            "recurrence": "none",
            "timezone": "Europe/Paris",
        },
    )
    require(
        database_value(database, "SELECT state FROM monitors WHERE id = ?1", (monitor_id,)) == "maintenance",
        "Maintenance window did not reconcile monitor state",
    )
    request(cleanup, port, "POST", f"/api/monitors/{monitor_id}/check", 409)
    request(cleanup, port, "DELETE", f"/api/maintenance/{window['id']}", 204)
    require(
        database_value(database, "SELECT state FROM monitors WHERE id = ?1", (monitor_id,)) == "up",
        "Deleting maintenance did not restore the previous state",
    )
    managed.terminate()
    print("PASS push/maintenance: token security, missed heartbeat, recovery, rotation, and maintenance reconciliation")
    return {
        "token_redacted": True,
        "missed_heartbeat_incidents": 1,
        "recovery": True,
        "rotation": True,
        "maintenance_reconciled": True,
    }


def scenario_status_latency_palette(cleanup, binary, fixture):
    directory = cleanup.root / "status-latency-palette"
    directory.mkdir()
    database = directory / "status.db"
    m0.create_user(binary, directory, database)
    managed, port, _ = start_server(cleanup, binary, "status-latency-palette", database)
    cookie = login_as(cleanup, port, USERNAME, PASSWORD)
    created = create_http_monitor(
        cleanup,
        port,
        "API Health",
        f"http://127.0.0.1:{fixture.port}/ok",
        group="Infra",
    )
    monitor_id = created["id"]
    for _ in range(3):
        result = api_json(cleanup, port, "POST", f"/api/monitors/{monitor_id}/check")
        require(result["success"] is True, "HTTP fixture check failed")
    wait_until(lambda: check_count(database, monitor_id) >= 3, "latency samples")
    summary = api_json(cleanup, port, "GET", f"/api/monitors/{monitor_id}/latency?period_hours=24")
    require(summary["sample_count"] >= 3, "Latency summary has too few samples")
    require(summary["p50_ms"] is not None and summary["p95_ms"] is not None, "p50/p95 are missing")
    require(summary["connect"]["sample_count"] >= 3, "Connect timings are missing")
    require(summary["ttfb"]["sample_count"] >= 3, "TTFB timings are missing")
    latency_html, _ = request(
        cleanup,
        port,
        "GET",
        f"/monitors/{monitor_id}/latency?period_hours=24",
        200,
        token=None,
        cookie=cookie,
    )
    require("<svg" in latency_html and "p50 / p95" in latency_html, "Latency chart is missing")
    require("Accessible data table" in latency_html, "Accessible latency table is missing")
    expected_total_row = f'<tr><th scope="row">Total</th><td>{summary["sample_count"]}</td><td>{summary["p50_ms"]}</td><td>{summary["p95_ms"]}</td></tr>'
    require(expected_total_row in latency_html, "Dashboard/REST total percentile row differs")

    other = create_http_monitor(
        cleanup,
        port,
        "Other worker",
        f"http://127.0.0.1:{fixture.port}/ok",
        group="Other",
        enabled=False,
    )
    query = urllib.parse.urlencode({"q": "api", "group": "Infra", "status": "up"})
    filtered = api_json(cleanup, port, "GET", f"/api/monitors?{query}")
    require([item["id"] for item in filtered["monitors"]] == [monitor_id], "REST monitor filters are incorrect")
    dashboard_html, _ = request(cleanup, port, "GET", f"/?{query}", 200, token=None, cookie=cookie)
    require("API Health" in dashboard_html and "Other worker" not in dashboard_html, "Dashboard filters differ from REST")
    palette_report = verify_dashboard_palette(dashboard_html)

    page = api_json(
        cleanup,
        port,
        "POST",
        "/api/status-pages",
        expected=201,
        body={
            "name": "Engineering",
            "slug": "engineering",
            "description": "Public status",
            "public": True,
            "monitor_ids": [monitor_id],
        },
    )
    page_id = page["id"]
    listed = api_json(cleanup, port, "GET", "/api/status-pages")
    require(len(listed["pages"]) == 1, "Status page list is incorrect")
    fetched = api_json(cleanup, port, "GET", f"/api/status-pages/{page_id}")
    require(fetched["monitor_ids"] == [monitor_id], "Status page association is incorrect")
    public_html, _ = request(cleanup, port, "GET", "/status/engineering", 200, token=None)
    require(public_html.count('class="timeline-bucket') == 90, "Public timeline does not have 90 buckets")
    require(public_html.count("<li><time datetime=") == 90, "Timeline text alternative does not have 90 entries")
    require("API Health" in public_html and "Other worker" not in public_html, "Public page monitor curation is incorrect")
    for theme in ("auto", "light", "dark", "oled"):
        _, headers = request(
            cleanup,
            port,
            "POST",
            "/status/engineering/theme",
            303,
            token=None,
            form_body=urllib.parse.urlencode({"theme": theme}),
        )
        theme_cookie = response_cookie(headers, "illuin_status_theme")
        themed_html, _ = request(
            cleanup,
            port,
            "GET",
            "/status/engineering",
            200,
            token=None,
            cookie=theme_cookie,
        )
        require(f'data-theme="{theme}"' in themed_html, f"Status theme {theme} was not applied")

    badge, badge_headers = request(cleanup, port, "GET", f"/badge/{monitor_id}.svg", 200, token=None)
    require("<svg" in badge and "API Health: up" in badge, "Public SVG badge is incorrect")
    require("max-age=30" in (header_value(badge_headers, "Cache-Control") or ""), "Badge caching is incorrect")
    metrics, metrics_headers = request(cleanup, port, "GET", f"/metrics/{monitor_id}.json", 200, token=None)
    reading = json.loads(metrics)
    require(reading["state"] == "up" and reading["id"] == monitor_id, "Public metrics state is incorrect")
    require(set(reading["uptime"]) == {"24h", "7d", "30d", "90d"}, "Public uptime periods are incorrect")
    require("max-age=30" in (header_value(metrics_headers, "Cache-Control") or ""), "Metrics caching is incorrect")
    request(cleanup, port, "GET", f"/badge/{other['id']}.svg", 404, token=None)
    request(cleanup, port, "GET", f"/metrics/{other['id']}.json", 404, token=None)

    updated = dict(page)
    updated["public"] = False
    updated["monitor_ids"] = []
    api_json(cleanup, port, "PUT", f"/api/status-pages/{page_id}", body=updated)
    request(cleanup, port, "GET", "/status/engineering", 404, token=None)
    request(cleanup, port, "GET", f"/badge/{monitor_id}.svg", 404, token=None)
    request(cleanup, port, "DELETE", f"/api/status-pages/{page_id}", 204)
    request(cleanup, port, "GET", f"/api/status-pages/{page_id}", 404)
    managed.terminate()
    print("PASS status/latency/palette: CRUD, 90 buckets, four themes, badges, metrics, filters, charts, and WCAG palettes")
    return {
        "latency_samples": summary["sample_count"],
        "p50_ms": summary["p50_ms"],
        "p95_ms": summary["p95_ms"],
        "timeline_buckets": 90,
        "themes": ["auto", "light", "dark", "oled"],
        "badge_and_metrics": True,
        "filters_and_chart_parity": True,
        "palette": palette_report,
    }


def scenario_tokens_roles(cleanup, binary, fixture):
    directory = cleanup.root / "tokens-roles"
    directory.mkdir()
    database = directory / "tokens.db"
    m0.create_user(binary, directory, database)
    create_role_user(binary, directory, database, "m1-admin", "admin")
    create_role_user(binary, directory, database, "m1-viewer", "viewer")
    managed, port, _ = start_server(cleanup, binary, "tokens-roles", database)
    owner_cookie = login_as(cleanup, port, USERNAME, PASSWORD)
    admin_cookie = login_as(cleanup, port, "m1-admin", PASSWORD)
    viewer_cookie = login_as(cleanup, port, "m1-viewer", PASSWORD)
    monitor_body = {
        "name": "Role created",
        "type": "http",
        "url": f"http://127.0.0.1:{fixture.port}/ok",
        "interval_seconds": 3600,
        "timeout_seconds": 5,
        "retries": 1,
    }
    api_json(cleanup, port, "GET", "/api/monitors", token=None, cookie=viewer_cookie)
    request(cleanup, port, "POST", "/api/monitors", 403, token=None, cookie=viewer_cookie, json_body=monitor_body)
    api_json(cleanup, port, "POST", "/api/monitors", expected=201, body=monitor_body, token=None, cookie=admin_cookie)
    request(cleanup, port, "POST", "/api/users", 403, token=None, cookie=admin_cookie, json_body={})
    request(cleanup, port, "GET", "/api/users", 200, token=None, cookie=owner_cookie)

    read = api_json(cleanup, port, "POST", "/api/tokens", expected=201, body={"name": "read", "scope": "read"})
    write = api_json(cleanup, port, "POST", "/api/tokens", expected=201, body={"name": "write", "scope": "write"})
    read_token = read["token"]
    write_token = write["token"]
    listed, _ = request(cleanup, port, "GET", "/api/tokens", 200)
    require(read_token not in listed and write_token not in listed and "token_hash" not in listed, "API token metadata leaked a credential")
    api_json(cleanup, port, "GET", "/api/monitors", token=read_token)
    request(cleanup, port, "POST", "/api/monitors", 403, token=read_token, json_body=monitor_body)
    api_json(cleanup, port, "GET", "/api/monitors", token=write_token)
    api_json(cleanup, port, "POST", "/api/monitors", expected=201, body=monitor_body, token=write_token)

    managed.terminate()
    managed, port, _ = start_server(cleanup, binary, "tokens-roles-restarted", database)
    api_json(cleanup, port, "GET", "/api/monitors", token=read_token)
    api_json(cleanup, port, "GET", "/api/monitors", token=write_token)
    api_json(cleanup, port, "GET", "/api/monitors", token=None, cookie=viewer_cookie)
    api_json(cleanup, port, "GET", "/api/monitors", token=None, cookie=admin_cookie)
    request(cleanup, port, "DELETE", f"/api/tokens/{write['id']}", 204)
    request(cleanup, port, "GET", "/api/monitors", 401, token=write_token)

    managed.terminate()
    managed, port, _ = start_server(cleanup, binary, "tokens-roles-revoked-restart", database)
    api_json(cleanup, port, "GET", "/api/monitors", token=read_token)
    request(cleanup, port, "GET", "/api/monitors", 401, token=write_token)
    request(cleanup, port, "DELETE", f"/api/tokens/{read['id']}", 204)
    request(cleanup, port, "GET", "/api/monitors", 401, token=read_token)
    managed.terminate()
    print("PASS tokens/roles: owner/admin/viewer matrix and read/write/revocation persistence across two restarts")
    return {
        "role_matrix": True,
        "read_scope": True,
        "write_scope": True,
        "revocation_survived_restart": True,
        "metadata_redacted": True,
    }


def scenario_cli_doctor(cleanup, binary, fixture):
    directory = cleanup.root / "cli-doctor"
    directory.mkdir()
    port = free_port()
    database = directory / "cli.db"
    config = directory / "illuin.toml"
    up_id = m0.configured_uuid(10, 0)
    down_id = m0.configured_uuid(11, 0)
    up = m0.monitor_toml(
        up_id,
        "CLI up",
        f"http://user:secret@127.0.0.1:{fixture.port}/ok",
        3600,
        timeout=1,
        retries=1,
    )
    down = m0.monitor_toml(
        down_id,
        "CLI down",
        f"http://user:secret@127.0.0.1:{fixture.port}/fail",
        3600,
        timeout=1,
        retries=1,
    )

    def assert_no_listener():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(0.2)
            require(client.connect_ex(("127.0.0.1", port)) != 0, "One-shot command opened a server listener")

    config.write_text(m0.base_config(port, database) + "\n" + up, encoding="utf-8")
    healthy = run_command([
        str(binary), "check", "--config", str(config), "--database", str(database), "--json",
    ])
    healthy_report = json.loads(healthy.stdout)
    require(healthy_report["results"][0]["state"] == "up", "Healthy CLI check did not report up")
    assert_no_listener()

    config.write_text(m0.base_config(port, database) + "\n" + up + "\n" + down, encoding="utf-8")
    unhealthy = run_command([
        str(binary), "check", "--config", str(config), "--database", str(database), "--json",
    ], expected=1)
    unhealthy_report = json.loads(unhealthy.stdout)
    require(
        {result["state"] for result in unhealthy_report["results"]} == {"up", "down"},
        "Unhealthy CLI check did not report both states",
    )
    assert_no_listener()
    empty = run_command([
        str(binary), "check", "--config", str(config), "--database", str(database), "--name", "Missing", "--json",
    ], expected=2)
    require("secret" not in healthy.stdout + unhealthy.stdout + empty.stdout + empty.stderr, "CLI output leaked URL credentials")
    assert_no_listener()

    doctor_database = directory / "doctor-missing.db"
    doctor = run_command([
        str(binary), "doctor", "--config", str(config), "--database", str(doctor_database),
        "--host", "127.0.0.1", "--port", str(port), "--json",
    ])
    report = json.loads(doctor.stdout)
    checks = {check["name"]: check["status"] for check in report["checks"]}
    require(set(checks) == {"configuration", "database", "dns", "ipv6", "icmp", "port"}, "Doctor check list is incomplete")
    require(checks["configuration"] == "pass" and checks["dns"] == "pass", "Doctor valid configuration/DNS did not pass")
    require(checks["database"] == "skip" and checks["icmp"] == "skip", "Doctor optional checks were not explicit")
    require(checks["ipv6"] in {"pass", "skip"}, "Doctor IPv6 status is invalid")
    require(checks["port"] == "pass", "Doctor free port did not pass")
    require(not doctor_database.exists(), "Doctor created a missing database")

    occupied = run_command([
        str(binary), "doctor", "--config", str(config), "--database", str(doctor_database),
        "--host", "127.0.0.1", "--port", str(fixture.port), "--json",
    ], expected=1)
    occupied_report = json.loads(occupied.stdout)
    occupied_checks = {check["name"]: check["status"] for check in occupied_report["checks"]}
    require(occupied_checks["port"] == "fail", "Doctor did not detect the occupied port")
    require(not doctor_database.exists(), "Doctor created a database during the failure probe")

    config.write_text("not valid toml", encoding="utf-8")
    invalid = run_command([
        str(binary), "doctor", "--config", str(config), "--database", str(doctor_database),
        "--host", "127.0.0.1", "--port", str(port), "--json",
    ], expected=1)
    invalid_report = json.loads(invalid.stdout)
    invalid_checks = {check["name"]: check["status"] for check in invalid_report["checks"]}
    require(invalid_checks["configuration"] == "fail", "Doctor did not reject invalid TOML")
    require("secret" not in doctor.stdout + occupied.stdout + invalid.stdout, "Doctor output leaked credentials")
    print("PASS cli/doctor: check exit 0/1/2 without listener; doctor pass/fail and read-only database probes")
    return {
        "check_exit_codes": [0, 1, 2],
        "listener_opened": False,
        "doctor_checks": checks,
        "occupied_port_detected": True,
        "invalid_config_detected": True,
        "database_created": False,
    }


def scenario_rust_coverage():
    environment = os.environ.copy()
    certificate_bundle = Path("/tmp/sandbox-proxy/sandbox-proxy-ca-bundle.crt")
    if certificate_bundle.is_file():
        environment["CARGO_HTTP_CAINFO"] = str(certificate_bundle)
    result = run_command(["cargo", "test", "--workspace"], cwd=ROOT, env=environment, timeout=1200)
    matches = re.findall(r"^test (\S+) \.\.\. ok$", result.stdout, re.MULTILINE)
    passed = set(matches)
    missing = {
        category: [test for test in tests if test not in passed]
        for category, tests in REQUIRED_TESTS.items()
        if any(test not in passed for test in tests)
    }
    require(not missing, f"Required M1 tests did not execute successfully: {missing}")
    print(f"PASS Rust coverage: {len(matches)} tests passed; all {len(REQUIRED_TESTS)} M1 evidence categories executed")
    return {
        "tests_passed": len(matches),
        "categories": {category: tests for category, tests in REQUIRED_TESTS.items()},
    }


def scenario_m0_regression(cleanup, binary):
    report_path = cleanup.root / "m0-regression.json"
    run_command([
        sys.executable,
        str(ROOT / "scripts" / "verify_m0_acceptance.py"),
        "--binary",
        str(binary),
        "--report",
        str(report_path),
    ], cwd=ROOT, timeout=1200)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    require(report["cleanup_verified"] is True, "M0 regression did not verify cleanup")
    expected_scenarios = {"api_parity", "backup_restore", "clean_start", "invalid_config", "performance", "retry_restart"}
    require(set(report["scenarios"]) == expected_scenarios, "M0 regression omitted a scenario")
    print("PASS M0 regression: every M0 acceptance scenario and threshold passed")
    return {
        "scenarios": sorted(report["scenarios"]),
        "cleanup_verified": True,
        "binary": report["binary"],
    }


def scenario_installer_docs():
    tests = run_command([
        sys.executable, "-m", "unittest", "discover", "-s", "scripts/tests", "-v",
    ], cwd=ROOT, timeout=300)
    test_match = re.search(r"Ran (\d+) tests?", tests.stderr)
    require(test_match is not None, "Could not determine the Python test count")
    build = run_command([sys.executable, "docs/build.py", "--clean"], cwd=ROOT, timeout=300)
    page_match = re.search(r"Built (\d+) documentation pages", build.stdout)
    require(page_match is not None, "Could not determine the documentation page count")
    run_command([sys.executable, "docs/check_links.py"], cwd=ROOT, timeout=300)
    python_tests = int(test_match.group(1))
    documentation_pages = int(page_match.group(1))
    print(f"PASS installer/docs: {python_tests} Python tests, {documentation_pages} documentation pages, and local links")
    return {
        "python_tests": python_tests,
        "documentation_pages": documentation_pages,
        "local_links": True,
        "installer_mocked": True,
    }


LIMITATIONS = [
    "The default builder and process scenarios require Linux x86_64 and a static x86_64 binary; unsupported platforms fail explicitly.",
    "DNS, TLS, SMTP, Telegram, MCP, DST, retention, and reminder behavior is proven by the required Rust tests and their loopback fixtures; no real third-party provider is contacted.",
    "Telegram's hard-coded hosted endpoint is not called; request construction, payloads, failures, redaction, and restart deduplication are verified with local fixture tests.",
    "The Python harness verifies rendered dashboard palette ratios; Chromium computed-style, keyboard, and reflow evidence is recorded in PR #161, and no screen-reader validation is claimed.",
    "Documentation local links are checked by this command; external URL reachability is run separately with python3 docs/check_links.py --external to preserve the loopback-only acceptance boundary.",
    "OAuth/OIDC and other M2 features are outside M1; Uptime Kuma import is intentionally excluded.",
]


def execute(args):
    require(sys.platform.startswith("linux"), "M1 acceptance verification requires Linux")
    require(os.uname().machine == "x86_64", "M1 acceptance verification requires x86_64")
    binary = Path(args.binary).resolve() if args.binary else m0.build_binary()
    binary_info = m0.verify_binary(binary)
    print(f"PASS binary: {binary_info['bytes']} bytes < {m0.BINARY_SIZE_LIMIT}; {binary_info['description']}")
    cleanup = m0.Cleanup(Path(tempfile.mkdtemp(prefix="illuin-m1-")))
    results = {
        "schema_version": 1,
        "recorded_at": datetime.datetime.now(datetime.UTC).isoformat(),
        "platform": sys.platform,
        "machine": os.uname().machine,
        "binary": binary_info,
        "scenarios": {},
        "limitations": LIMITATIONS,
    }
    try:
        fixture = m0.FixtureServer(cleanup)
        if args.fail_after == "start":
            raise AcceptanceError("Injected failure after start")
        results["scenarios"]["rust_coverage"] = scenario_rust_coverage()
        if args.fail_after == "rust-coverage":
            raise AcceptanceError("Injected failure after rust-coverage")
        results["scenarios"]["push_maintenance"] = scenario_push_maintenance(cleanup, binary)
        if args.fail_after == "push":
            raise AcceptanceError("Injected failure after push")
        results["scenarios"]["status_latency_palette"] = scenario_status_latency_palette(cleanup, binary, fixture)
        if args.fail_after == "status":
            raise AcceptanceError("Injected failure after status")
        results["scenarios"]["tokens_roles"] = scenario_tokens_roles(cleanup, binary, fixture)
        if args.fail_after == "tokens":
            raise AcceptanceError("Injected failure after tokens")
        results["scenarios"]["cli_doctor"] = scenario_cli_doctor(cleanup, binary, fixture)
        if args.fail_after == "cli":
            raise AcceptanceError("Injected failure after cli")
        results["scenarios"]["m0_regression"] = scenario_m0_regression(cleanup, binary)
        if args.fail_after == "m0":
            raise AcceptanceError("Injected failure after m0")
        results["scenarios"]["installer_docs"] = scenario_installer_docs()
        if args.fail_after == "installer-docs":
            raise AcceptanceError("Injected failure after installer-docs")
    except BaseException:
        cleanup.print_logs()
        cleanup.clean()
        cleanup.verify()
        raise
    else:
        cleanup.clean()
        cleanup.verify()
    results["cleanup_verified"] = True
    print("PASS cleanup: no managed processes, fixture threads, or temporary files remain")
    return results


def main():
    parser = argparse.ArgumentParser(description="Verify the complete M1 catalog and M0 regressions against the release binary")
    parser.add_argument("--binary", help="Use an existing static x86_64 Linux binary instead of building musl release")
    parser.add_argument("--report", help="Write the successful JSON results to this path")
    parser.add_argument(
        "--fail-after",
        choices=("start", "rust-coverage", "push", "status", "tokens", "cli", "m0", "installer-docs"),
        help="Inject a failure after the named scenario to verify cleanup (expected non-zero exit)",
    )
    args = parser.parse_args()
    results = execute(args)
    if args.report:
        report = Path(args.report)
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
