import argparse
import datetime
import http.client
import http.cookies
import http.server
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid

ROOT = Path(__file__).resolve().parents[1]
ADMIN_TOKEN = "m0-acceptance-admin-token"
PASSWORD = "m0-acceptance-password"
USERNAME = "m0-acceptance-owner"
TARGET = "x86_64-unknown-linux-musl"
BINARY_SIZE_LIMIT = 25 * 1024 * 1024
COLD_START_LIMIT_SECONDS = 2.0


class AcceptanceError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise AcceptanceError(message)


def run_command(args, expected=0, timeout=120, env=None, cwd=None):
    result = subprocess.run(
        [str(arg) for arg in args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if expected is not None:
        require(
            result.returncode == expected,
            f"Command {args} returned {result.returncode}, expected {expected}\n{result.stdout[-4000:]}\n{result.stderr[-4000:]}",
        )
    return result


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_until(predicate, description, timeout=10.0, interval=0.05):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            if predicate():
                return
        except (OSError, sqlite3.Error) as error:
            last_error = error
        time.sleep(interval)
    suffix = f"; last error: {last_error}" if last_error else ""
    raise AcceptanceError(f"Timed out waiting for {description}{suffix}")


def http_status(port, path):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        response.read()
        return response.status
    finally:
        connection.close()


def database_rows(path, query, parameters=()):
    connection = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=1)
    try:
        return connection.execute(query, parameters).fetchall()
    finally:
        connection.close()


def database_value(path, query, parameters=()):
    rows = database_rows(path, query, parameters)
    return rows[0][0] if rows else None


def check_count(path, monitor_id):
    return database_value(
        path,
        "SELECT COUNT(*) FROM checks WHERE monitor_id = ?1",
        (str(monitor_id),),
    )


def incident_count(path, monitor_id):
    return database_value(
        path,
        "SELECT COUNT(*) FROM incidents WHERE monitor_id = ?1",
        (str(monitor_id),),
    )


def read_rss_kib(pid):
    status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    for line in status.splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    raise AcceptanceError(f"VmRSS is missing for process {pid}")


def configured_uuid(index, stagger):
    return uuid.UUID(int=index * 1000 + stagger)


def monitor_toml(monitor_id, name, url, interval, timeout=5, retries=3):
    return f'''[[monitors]]
id = "{monitor_id}"
name = "{name}"
type = "http"
url = "{url}"
expected_status = 200
interval_seconds = {interval}
timeout_seconds = {timeout}
retries = {retries}
enabled = true
'''


def base_config(port, database, fixture_port=None):
    content = f'''[server]
host = "127.0.0.1"
port = {port}

[database]
path = "{database}"
retention_days = 90

[reminders]
interval_seconds = 3600
'''
    if fixture_port is not None:
        content += f'''
[[notifications]]
type = "webhook"
url = "http://127.0.0.1:{fixture_port}/webhook"
'''
    return content


class FixtureState:
    def __init__(self):
        self.lock = threading.Lock()
        self.failing = False
        self.notifications = []
        self.requests = {}

    def set_failing(self, failing):
        with self.lock:
            self.failing = failing

    def notification_payloads(self):
        with self.lock:
            return [dict(item) for item in self.notifications]

    def request_count(self, path):
        with self.lock:
            return self.requests.get(path, 0)


class FixtureHandler(http.server.BaseHTTPRequestHandler):
    state = None

    def handle_fixture(self):
        path = urllib.parse.urlsplit(self.path).path
        with self.state.lock:
            self.state.requests[path] = self.state.requests.get(path, 0) + 1
        if self.command == "POST" and path == "/webhook":
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length))
            require(isinstance(payload, dict), "Webhook payload must be an object")
            with self.state.lock:
                self.state.notifications.append(payload)
            self.send_response(204)
            self.end_headers()
            return
        if self.command != "GET":
            self.send_response(405)
            self.end_headers()
            return
        if path == "/flaky":
            with self.state.lock:
                failing = self.state.failing
            status = 503 if failing else 200
        elif path == "/fail":
            status = 503
        elif path == "/ok":
            status = 200
        else:
            status = 404
        body = b"ok" if status == 200 else b"failure"
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.handle_fixture()

    def do_POST(self):
        self.handle_fixture()

    def log_message(self, format, *args):
        pass


class FixtureServer:
    def __init__(self, cleanup):
        self.state = FixtureState()
        handler = type("BoundFixtureHandler", (FixtureHandler,), {"state": self.state})
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        self.thread.start()
        self.closed = False
        cleanup.fixtures.append(self)

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        require(not self.thread.is_alive(), "Fixture server thread did not stop")


class ManagedProcess:
    def __init__(self, process, log_path, log_handle, label):
        self.process = process
        self.log_path = log_path
        self.log_handle = log_handle
        self.label = label

    @property
    def pid(self):
        return self.process.pid

    def poll(self):
        return self.process.poll()

    def terminate(self):
        if self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGTERM)
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.kill()

    def kill(self):
        if self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait(timeout=5)


class Cleanup:
    def __init__(self, root):
        self.root = root
        self.processes = []
        self.fixtures = []
        self.counter = 0
        self.cleaned = False

    def spawn(self, args, cwd, env, label):
        self.counter += 1
        log_path = self.root / f"{self.counter:02d}-{label}.log"
        log_handle = log_path.open("w", encoding="utf-8")
        try:
            process = subprocess.Popen(
                [str(arg) for arg in args],
                cwd=cwd,
                env=env,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except BaseException:
            log_handle.close()
            raise
        managed = ManagedProcess(process, log_path, log_handle, label)
        self.processes.append(managed)
        return managed

    def print_logs(self):
        for managed in self.processes:
            managed.log_handle.flush()
            content = managed.log_path.read_text(encoding="utf-8", errors="replace")
            if content:
                print(f"--- {managed.label} log tail ---\n{content[-5000:]}", file=sys.stderr)

    def clean(self):
        if self.cleaned:
            return
        self.cleaned = True
        first_error = None
        for managed in reversed(self.processes):
            try:
                managed.kill()
            except Exception as error:
                if first_error is None:
                    first_error = error
            finally:
                managed.log_handle.close()
        for fixture in reversed(self.fixtures):
            try:
                fixture.close()
            except Exception as error:
                if first_error is None:
                    first_error = error
        shutil.rmtree(self.root, ignore_errors=True)
        if first_error is not None:
            raise first_error

    def verify(self):
        require(
            all(managed.poll() is not None for managed in self.processes),
            "A managed process is still running",
        )
        require(
            all(not fixture.thread.is_alive() for fixture in self.fixtures),
            "A fixture thread is still running",
        )
        require(not self.root.exists(), f"Temporary root still exists: {self.root}")


def process_env(root, port, database):
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(root),
        "ILLUIN_HOST": "127.0.0.1",
        "ILLUIN_PORT": str(port),
        "ILLUIN_DATABASE": str(database),
        "ILLUIN_ADMIN_TOKEN": ADMIN_TOKEN,
    }


def start_server(cleanup, binary, label, database, config=None, simple=False):
    directory = cleanup.root / label
    run_directory = directory / "run" if simple else directory
    data_directory = directory / "data" if simple else directory
    run_directory.mkdir(parents=True, exist_ok=True)
    data_directory.mkdir(parents=True, exist_ok=True)
    port = free_port()
    if simple:
        executable = run_directory / "illuin"
        shutil.copy2(binary, executable)
        args = ["./illuin"]
    else:
        executable = binary
        args = [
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
        ]
    started = time.perf_counter()
    managed = cleanup.spawn(
        args,
        cwd=run_directory,
        env=process_env(cleanup.root, port, database),
        label=label,
    )

    def healthy():
        require(managed.poll() is None, f"{label} exited with {managed.poll()}")
        return http_status(port, "/healthz") == 200

    wait_until(healthy, f"{label} /healthz", timeout=COLD_START_LIMIT_SECONDS, interval=0.01)
    elapsed = time.perf_counter() - started
    require(
        elapsed < COLD_START_LIMIT_SECONDS,
        f"{label} cold start took {elapsed:.3f}s, limit is {COLD_START_LIMIT_SECONDS}s",
    )
    require(http_status(port, "/readyz") == 200, f"{label} /readyz failed")
    return managed, port, elapsed, run_directory


def curl_request(cleanup, port, method, path, expected, token=True, json_body=None, form_body=None, cookie=None):
    cleanup.counter += 1
    body_path = cleanup.root / f"curl-{cleanup.counter}.body"
    headers_path = cleanup.root / f"curl-{cleanup.counter}.headers"
    input_path = None
    command = [
        "curl",
        "--silent",
        "--show-error",
        "--connect-timeout",
        "1",
        "--max-time",
        "15",
        "--request",
        method,
        "--output",
        str(body_path),
        "--dump-header",
        str(headers_path),
        "--write-out",
        "%{http_code}",
    ]
    if token:
        command.extend(["--header", f"Authorization: Bearer {ADMIN_TOKEN}"])
    if cookie:
        command.extend(["--header", f"Cookie: {cookie}"])
    if json_body is not None:
        input_path = cleanup.root / f"curl-{cleanup.counter}.json"
        input_path.write_text(json.dumps(json_body), encoding="utf-8")
        command.extend(["--header", "Content-Type: application/json", "--data-binary", f"@{input_path}"])
    if form_body is not None:
        input_path = cleanup.root / f"curl-{cleanup.counter}.form"
        input_path.write_text(form_body, encoding="utf-8")
        command.extend([
            "--header",
            "Content-Type: application/x-www-form-urlencoded",
            "--data-binary",
            f"@{input_path}",
        ])
    command.append(f"http://127.0.0.1:{port}{path}")
    result = run_command(command, expected=None, timeout=20)
    require(result.returncode == 0, f"curl failed for {method} {path}: {result.stderr}")
    status = int(result.stdout.strip())
    body = body_path.read_text(encoding="utf-8")
    headers = headers_path.read_text(encoding="utf-8")
    require(status == expected, f"{method} {path} returned {status}, expected {expected}: {body[:1000]}")
    return body, headers


def api_json(cleanup, port, method, path, expected=200, body=None):
    response, _ = curl_request(cleanup, port, method, path, expected, json_body=body)
    try:
        return json.loads(response)
    except json.JSONDecodeError as error:
        raise AcceptanceError(f"{method} {path} returned invalid JSON: {response[:1000]}") from error


def dashboard(cleanup, port, cookie):
    body, _ = curl_request(cleanup, port, "GET", "/", 200, token=False, cookie=cookie)
    return body


def login(cleanup, port):
    form = urllib.parse.urlencode({"username": USERNAME, "password": PASSWORD})
    _, headers = curl_request(cleanup, port, "POST", "/login", 303, token=False, form_body=form)
    for line in headers.splitlines():
        if line.lower().startswith("set-cookie:"):
            parsed = http.cookies.SimpleCookie()
            parsed.load(line.split(":", 1)[1].strip())
            if "illuin_session" in parsed:
                return f"illuin_session={parsed['illuin_session'].value}"
    raise AcceptanceError("Login did not return an illuin_session cookie")


def create_user(binary, directory, database):
    run_command([
        str(binary),
        "user",
        "add",
        USERNAME,
        "--password",
        PASSWORD,
        "--role",
        "owner",
        "--config",
        str(directory / "missing.toml"),
        "--database",
        str(database),
    ])


def scenario_invalid_config(cleanup, binary):
    directory = cleanup.root / "invalid-config"
    directory.mkdir()
    lines = [
        "[server]",
        'host = "127.0.0.1"',
        "port = 8080",
        "",
        "[[monitors]]",
        'name = ""',
        'type = "http"',
        'url = "not-a-url"',
        "interval_seconds = 0",
        "timeout_seconds = 0",
        "retries = 0",
        "",
        "[[monitors]]",
        'name = "Second"',
        'type = "tcp"',
        'host = ""',
        "port = 0",
        "interval_seconds = 60",
        "timeout_seconds = 30",
        "retries = 3",
    ]
    config = directory / "invalid.toml"
    config.write_text("\n".join(lines) + "\n", encoding="utf-8")
    database = directory / "invalid.db"
    result = run_command([
        str(binary),
        "serve",
        "--config",
        str(config),
        "--database",
        str(database),
        "--host",
        "127.0.0.1",
        "--port",
        str(free_port()),
    ], expected=None, timeout=15)
    output = result.stdout + result.stderr
    require(result.returncode != 0, "Invalid semantic TOML unexpectedly started")
    require(not database.exists(), "Invalid configuration created a database")
    expected = {
        6: "Monitor '': Monitor name cannot be empty",
        8: "Monitor '': HTTP URL must start with http:// or https://",
        9: "Monitor '': Interval must be at least 1 second",
        10: "Monitor '': Timeout must be at least 1 second",
        11: "Monitor '': Retries must be at least 1",
        16: "Monitor 'Second': TCP host cannot be empty",
        17: "Monitor 'Second': TCP port cannot be 0",
    }
    for line, message in expected.items():
        require(f"Line {line}: {message}" in output, f"Missing line {line} error: {message}\n{output}")
    require(output.count("Line ") == len(expected), f"Unexpected error count:\n{output}")

    syntax = directory / "syntax.toml"
    syntax.write_text('[[monitors]\nname = "broken"\n', encoding="utf-8")
    syntax_result = run_command([
        str(binary),
        "serve",
        "--config",
        str(syntax),
        "--database",
        str(directory / "syntax.db"),
        "--host",
        "127.0.0.1",
        "--port",
        str(free_port()),
    ], expected=None, timeout=15)
    syntax_output = syntax_result.stdout + syntax_result.stderr
    require(syntax_result.returncode != 0, "Invalid TOML syntax unexpectedly started")
    require("Line 1:" in syntax_output, f"Syntax error has no relevant line:\n{syntax_output}")
    print(f"PASS invalid TOML: {len(expected)} semantic errors with exact lines; syntax line 1")
    return {"semantic_errors": len(expected), "syntax_error_line": 1, "startup_refused": True}


def scenario_clean_start(cleanup, binary):
    database = cleanup.root / "clean-start" / "data" / "clean.db"
    managed, port, elapsed, run_directory = start_server(
        cleanup,
        binary,
        "clean-start",
        database,
        simple=True,
    )
    require(http_status(port, "/healthz") == 200, "Clean startup health check failed")
    require(
        sorted(path.name for path in run_directory.iterdir()) == ["illuin"],
        "Clean runtime directory gained an external asset or configuration file",
    )
    managed.terminate()
    print(f"PASS clean start: {elapsed * 1000:.1f} ms, no runtime assets")
    return {"cold_start_ms": round(elapsed * 1000, 3), "runtime_files": ["illuin"], "healthz": 200}


def scenario_performance(cleanup, binary, fixture_port):
    results = []
    for count, rss_limit_mib in ((20, 20), (50, 15)):
        label = f"performance-{count}"
        directory = cleanup.root / label
        directory.mkdir()
        database = directory / "performance.db"
        port = free_port()
        config = directory / "illuin.toml"
        monitors = "".join(
            monitor_toml(
                configured_uuid(index, 0),
                f"Performance {index}",
                f"http://127.0.0.1:{fixture_port}/ok",
                60,
            )
            for index in range(1, count + 1)
        )
        config.write_text(base_config(port, database) + "\n" + monitors, encoding="utf-8")
        managed, _, elapsed, _ = start_server(cleanup, binary, label, database, config)
        wait_until(
            lambda: database_value(database, "SELECT COUNT(*) FROM checks") >= count,
            f"{count} initial performance checks",
            timeout=15,
        )
        rss_kib = read_rss_kib(managed.pid)
        require(
            rss_kib < rss_limit_mib * 1024,
            f"{count} monitors use {rss_kib} KiB RSS, limit is {rss_limit_mib} MiB",
        )
        managed.terminate()
        result = {
            "monitors": count,
            "interval_seconds": 60,
            "cold_start_ms": round(elapsed * 1000, 3),
            "rss_kib": rss_kib,
            "rss_limit_mib": rss_limit_mib,
            "initial_checks": count,
        }
        results.append(result)
        print(
            f"PASS performance {count}: cold {elapsed * 1000:.1f} ms, RSS {rss_kib / 1024:.2f} MiB < {rss_limit_mib} MiB"
        )
    return results


def create_delayed_monitor(cleanup, port, fixture_port):
    for _ in range(100):
        created = api_json(
            cleanup,
            port,
            "POST",
            "/api/monitors",
            expected=201,
            body={
                "name": "API original",
                "type": "http",
                "url": f"http://127.0.0.1:{fixture_port}/ok",
                "expected_status": 200,
                "interval_seconds": 3600,
                "timeout_seconds": 5,
                "retries": 3,
            },
        )
        monitor_id = created["id"]
        stagger = (uuid.UUID(monitor_id).int % 1000) * 3600 / 1000
        if stagger >= 120:
            return created
        curl_request(cleanup, port, "DELETE", f"/api/monitors/{monitor_id}", 204)
    raise AcceptanceError("Could not create a monitor with a deterministic delayed schedule")


def scenario_api_parity(cleanup, binary, fixture_port):
    directory = cleanup.root / "api-parity"
    directory.mkdir()
    database = directory / "api.db"
    create_user(binary, directory, database)
    managed, port, _, _ = start_server(cleanup, binary, "api-parity", database)
    cookie = login(cleanup, port)
    created = create_delayed_monitor(cleanup, port, fixture_port)
    monitor_id = created["id"]
    html = dashboard(cleanup, port, cookie)
    require("API original" in html, "Dashboard did not show API-created monitor")
    require(f'id="edit-{monitor_id}"' in html, "Dashboard edit action is missing")
    require(f'action="/monitors/{monitor_id}/pause"' in html, "Dashboard pause action is missing")
    require(f'action="/monitors/{monitor_id}/check"' in html, "Dashboard run-check action is missing")

    current = api_json(cleanup, port, "GET", f"/api/monitors/{monitor_id}")
    current["name"] = "API edited"
    updated = api_json(cleanup, port, "PUT", f"/api/monitors/{monitor_id}", body=current)
    require(updated["name"] == "API edited", "API edit did not persist")
    html = dashboard(cleanup, port, cookie)
    require("API edited" in html and "API original" not in html, "Dashboard did not reflect API edit")

    curl_request(cleanup, port, "POST", f"/api/monitors/{monitor_id}/pause", 200)
    require(
        database_value(database, "SELECT state FROM monitors WHERE id = ?1", (monitor_id,)) == "maintenance",
        "API pause did not persist maintenance state",
    )
    paused = api_json(cleanup, port, "GET", "/api/monitors?status=maintenance")
    require(monitor_id in {item["id"] for item in paused["monitors"]}, "Paused monitor is missing from API filter")
    html = dashboard(cleanup, port, cookie)
    require('class="monitor-card maintenance"' in html and "API edited" in html, "Dashboard did not reflect API pause")
    curl_request(cleanup, port, "POST", f"/api/monitors/{monitor_id}/check", 409)

    curl_request(cleanup, port, "POST", f"/api/monitors/{monitor_id}/resume", 200)
    before = check_count(database, monitor_id)
    result = api_json(cleanup, port, "POST", f"/api/monitors/{monitor_id}/check")
    require(result["success"] is True and result["monitor_id"] == monitor_id, "API run-check failed")
    wait_until(lambda: check_count(database, monitor_id) == before + 1, "API run-check persistence")
    html = dashboard(cleanup, port, cookie)
    require('class="monitor-card up"' in html and "API edited" in html, "Dashboard did not reflect resumed monitor")
    managed.terminate()
    print("PASS dashboard/API parity: create, edit, pause, resume, and run-check via curl")
    return {
        "actions": ["create", "edit", "pause", "resume", "run-check"],
        "dashboard_reflected_each_action": True,
        "paused_check_status": 409,
        "run_check_success": True,
    }


def notification_statuses(state, monitor_name):
    return [item.get("status") for item in state.notification_payloads() if item.get("monitor_name") == monitor_name]


def scenario_retry_restart(cleanup, binary, fixture):
    directory = cleanup.root / "retry-restart"
    directory.mkdir()
    database = directory / "retry.db"
    create_user(binary, directory, database)
    retry_id = configured_uuid(1, 999)
    schedule_id = configured_uuid(2, 0)
    port = free_port()
    config = directory / "illuin.toml"
    config.write_text(
        base_config(port, database, fixture.port)
        + "\n"
        + monitor_toml(retry_id, "Retry fixture", f"http://127.0.0.1:{fixture.port}/flaky", 3600)
        + "\n"
        + monitor_toml(schedule_id, "Schedule fixture", f"http://127.0.0.1:{fixture.port}/ok", 1, timeout=1),
        encoding="utf-8",
    )
    fixture.state.set_failing(True)
    managed, first_port, _, _ = start_server(cleanup, binary, "retry-before-restart", database, config)
    wait_until(lambda: check_count(database, schedule_id) >= 2, "initial scheduled checks")

    for attempt in (1, 2):
        result = api_json(cleanup, first_port, "POST", f"/api/monitors/{retry_id}/check")
        require(result["success"] is False, f"Failure attempt {attempt} unexpectedly succeeded")
        require(incident_count(database, retry_id) == 0, f"Incident created before third failure: {attempt}")
        require(notification_statuses(fixture.state, "Retry fixture") == [], "Notification sent before third failure")

    third = api_json(cleanup, first_port, "POST", f"/api/monitors/{retry_id}/check")
    require(third["success"] is False, "Third failure unexpectedly succeeded")
    wait_until(lambda: incident_count(database, retry_id) == 1, "third-failure incident")
    wait_until(lambda: notification_statuses(fixture.state, "Retry fixture") == ["down"], "initial notification")
    incident_before = database_rows(
        database,
        "SELECT id, started_at, resolved_at, notifications_sent FROM incidents WHERE monitor_id = ?1",
        (str(retry_id),),
    )
    require(len(incident_before) == 1 and incident_before[0][2] is None, "Third failure did not create one ongoing incident")
    incident_id = incident_before[0][0]
    require(
        database_value(database, "SELECT state FROM monitors WHERE id = ?1", (str(retry_id),)) == "down",
        "Third failure did not persist Down state",
    )
    retry_checks_before = database_rows(
        database,
        "SELECT id, timestamp, success FROM checks WHERE monitor_id = ?1 ORDER BY id",
        (str(retry_id),),
    )
    require(len(retry_checks_before) == 3, "Retry monitor does not have exactly three checks")
    schedule_before = database_rows(
        database,
        "SELECT id, timestamp, success FROM checks WHERE monitor_id = ?1 ORDER BY id",
        (str(schedule_id),),
    )

    managed.kill()
    require(managed.poll() == -signal.SIGKILL, "Brutal restart did not use SIGKILL")
    require(
        database_rows(database, "SELECT id, timestamp, success FROM checks WHERE monitor_id = ?1 ORDER BY id", (str(retry_id),))
        == retry_checks_before,
        "Retry history changed during SIGKILL",
    )

    restarted, second_port, restart_elapsed, _ = start_server(
        cleanup,
        binary,
        "retry-after-restart",
        database,
        config,
    )
    schedule_target = len(schedule_before) + 2
    wait_until(lambda: check_count(database, schedule_id) >= schedule_target, "schedule resumption", timeout=15)
    schedule_after = database_rows(
        database,
        "SELECT id, timestamp, success FROM checks WHERE monitor_id = ?1 ORDER BY id",
        (str(schedule_id),),
    )
    require(
        {row[0] for row in schedule_before}.issubset({row[0] for row in schedule_after}),
        "Scheduled history was lost during restart",
    )
    time.sleep(1.2)
    require(incident_count(database, retry_id) == 1, "Restart duplicated the incident")
    require(
        notification_statuses(fixture.state, "Retry fixture") == ["down"],
        "Restart duplicated the initial notification",
    )
    require(
        database_rows(database, "SELECT id, timestamp, success FROM checks WHERE monitor_id = ?1 ORDER BY id", (str(retry_id),))
        == retry_checks_before,
        "Restart executed or lost delayed retry checks",
    )

    fixture.state.set_failing(False)
    recovered = api_json(cleanup, second_port, "POST", f"/api/monitors/{retry_id}/check")
    require(recovered["success"] is True, "Recovery check failed")
    wait_until(
        lambda: database_value(database, "SELECT resolved_at FROM incidents WHERE id = ?1", (incident_id,)) is not None,
        "incident recovery after restart",
    )
    wait_until(
        lambda: notification_statuses(fixture.state, "Retry fixture") == ["down", "up"],
        "single recovery notification",
    )
    time.sleep(1.2)
    require(
        notification_statuses(fixture.state, "Retry fixture") == ["down", "up"],
        "Duplicate notification after recovery",
    )
    require(incident_count(database, retry_id) == 1, "Recovery created another incident")
    incident_after = database_rows(
        database,
        "SELECT id, started_at, resolved_at, notifications_sent FROM incidents WHERE monitor_id = ?1",
        (str(retry_id),),
    )
    require(incident_after[0][0] == incident_id and incident_after[0][1] == incident_before[0][1], "Incident identity changed")
    require(incident_after[0][3] == 2, f"Expected two successful deliveries, got {incident_after[0][3]}")
    retry_checks_after = database_rows(
        database,
        "SELECT id, timestamp, success FROM checks WHERE monitor_id = ?1 ORDER BY id",
        (str(retry_id),),
    )
    require(len(retry_checks_after) == 4 and retry_checks_after[:3] == retry_checks_before, "Recovery history is inconsistent")
    restarted.terminate()
    print("PASS retries/restart: third failure only, SIGKILL history preserved, schedule resumed, one down/up pair")
    return {
        "failures_before_incident": 2,
        "incident_failure": 3,
        "retry_checks_preserved": len(retry_checks_before),
        "schedule_checks_before": len(schedule_before),
        "schedule_checks_after": len(schedule_after),
        "incident_id_preserved": True,
        "notifications": notification_statuses(fixture.state, "Retry fixture"),
        "restart_cold_start_ms": round(restart_elapsed * 1000, 3),
        "database": str(database),
        "config": str(config),
    }


def export_backup(binary, config, database, output):
    run_command([
        str(binary),
        "backup",
        "export",
        "--config",
        str(config),
        "--database",
        str(database),
        "--output",
        str(output),
    ])
    return json.loads(output.read_text(encoding="utf-8"))


def assert_restored_server(cleanup, binary, label, database, expected_monitor_ids, fixture):
    before_notifications = len(fixture.state.notification_payloads())
    managed, port, _, _ = start_server(cleanup, binary, label, database)
    monitors = api_json(cleanup, port, "GET", "/api/monitors")["monitors"]
    require({item["id"] for item in monitors} == expected_monitor_ids, f"{label} monitor IDs differ")
    managed.terminate()
    require(
        len(fixture.state.notification_payloads()) == before_notifications,
        f"{label} sent an unexpected notification",
    )


def scenario_backup(cleanup, binary, retry_result, fixture):
    directory = cleanup.root / "backup"
    directory.mkdir()
    original_database = Path(retry_result["database"])
    original_config = Path(retry_result["config"])
    original_json = directory / "original.json"
    original = export_backup(binary, original_config, original_database, original_json)
    require(original["format_version"] == 1, "Backup format_version is not 1")
    require(len(original["monitors"]) == 2, "Backup does not contain both monitors")
    require(len(original["incidents"]) == 1, "Backup does not contain the incident")
    require(len(original["checks"]) >= 4, "Backup does not contain check history")
    for excluded in ("users", "sessions", "notifications", "notification_deliveries"):
        require(excluded not in original, f"JSON backup contains excluded field {excluded}")
    expected_monitor_ids = {item["id"] for item in original["monitors"]}

    connection = sqlite3.connect(original_database)
    try:
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
    finally:
        connection.close()
    sqlite_copy = directory / "sqlite-copy.db"
    shutil.copy2(original_database, sqlite_copy)
    require(
        database_value(sqlite_copy, "SELECT COUNT(*) FROM users") == 1,
        "SQLite file copy did not preserve the user",
    )
    require(
        database_value(sqlite_copy, "SELECT COUNT(*) FROM notification_deliveries") == 2,
        "SQLite file copy did not preserve delivery history",
    )
    copy_json = directory / "sqlite-copy.json"
    copied = export_backup(binary, original_config, sqlite_copy, copy_json)
    require(copied == original, "SQLite file-copy export differs from original")
    assert_restored_server(cleanup, binary, "sqlite-copy-start", sqlite_copy, expected_monitor_ids, fixture)

    json_database = directory / "json-restored.db"
    run_command([
        str(binary),
        "backup",
        "restore",
        "--config",
        str(directory / "missing.toml"),
        "--database",
        str(json_database),
        "--input",
        str(original_json),
    ])
    require(database_value(json_database, "SELECT COUNT(*) FROM users") == 0, "JSON restore unexpectedly restored users")
    require(
        database_value(json_database, "SELECT COUNT(*) FROM notification_deliveries") == 0,
        "JSON restore unexpectedly restored delivery history",
    )
    restored_json = directory / "restored.json"
    restored = export_backup(binary, original_config, json_database, restored_json)
    require(restored == original, "Versioned JSON round trip differs from original")
    assert_restored_server(cleanup, binary, "json-restored-start", json_database, expected_monitor_ids, fixture)
    print("PASS backup/restore: SQLite file copy and versioned JSON round trips both start successfully")
    return {
        "format_version": original["format_version"],
        "monitors": len(original["monitors"]),
        "checks": len(original["checks"]),
        "incidents": len(original["incidents"]),
        "sqlite_file_copy_roundtrip": True,
        "sqlite_file_copy_preserved_user_and_deliveries": True,
        "json_roundtrip": True,
        "json_excluded_users_and_deliveries": True,
        "both_restored_databases_started": True,
    }


def build_binary():
    require(sys.platform.startswith("linux"), "M0 acceptance verification requires Linux")
    require(os.uname().machine == "x86_64", "The default musl build requires x86_64 Linux")
    require(shutil.which("musl-gcc") is not None, "musl-gcc is required; install musl-tools")
    require(shutil.which("curl") is not None, "curl is required")
    require(shutil.which("file") is not None, "file is required")
    environment = os.environ.copy()
    environment["CC_x86_64_unknown_linux_musl"] = "musl-gcc"
    environment["CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER"] = "musl-gcc"
    run_command(
        ["cargo", "build", "--release", "--target", TARGET, "-p", "illuin"],
        cwd=ROOT,
        env=environment,
        timeout=1200,
    )
    return ROOT / "target" / TARGET / "release" / "illuin"


def verify_binary(binary):
    require(binary.is_file(), f"Binary does not exist: {binary}")
    size = binary.stat().st_size
    require(size < BINARY_SIZE_LIMIT, f"Binary size {size} exceeds {BINARY_SIZE_LIMIT} bytes")
    description = run_command(["file", "-b", str(binary)]).stdout.strip()
    require(
        "statically linked" in description or "static-pie linked" in description,
        f"Binary is not static: {description}",
    )
    return {"bytes": size, "limit_bytes": BINARY_SIZE_LIMIT, "description": description}


def execute(args):
    require(sys.platform.startswith("linux"), "M0 acceptance verification requires Linux /proc RSS measurements")
    require(shutil.which("curl") is not None, "curl is required")
    require(shutil.which("file") is not None, "file is required")
    binary = Path(args.binary).resolve() if args.binary else build_binary()
    binary_info = verify_binary(binary)
    print(
        f"PASS binary: {binary_info['bytes']} bytes < {BINARY_SIZE_LIMIT}; {binary_info['description']}"
    )
    cleanup = Cleanup(Path(tempfile.mkdtemp(prefix="illuin-m0-")))
    cleanup.root.mkdir(parents=True, exist_ok=True)
    results = {
        "schema_version": 1,
        "recorded_at": datetime.datetime.now(datetime.UTC).isoformat(),
        "platform": sys.platform,
        "machine": os.uname().machine,
        "binary": binary_info,
        "scenarios": {},
    }
    try:
        fixture = FixtureServer(cleanup)
        results["scenarios"]["invalid_config"] = scenario_invalid_config(cleanup, binary)
        results["scenarios"]["clean_start"] = scenario_clean_start(cleanup, binary)
        if args.fail_after == "clean-start":
            raise AcceptanceError("Injected failure after clean-start")
        results["scenarios"]["performance"] = scenario_performance(cleanup, binary, fixture.port)
        if args.fail_after == "performance":
            raise AcceptanceError("Injected failure after performance")
        results["scenarios"]["api_parity"] = scenario_api_parity(cleanup, binary, fixture.port)
        if args.fail_after == "api-parity":
            raise AcceptanceError("Injected failure after api-parity")
        retry_result = scenario_retry_restart(cleanup, binary, fixture)
        results["scenarios"]["retry_restart"] = {
            key: value for key, value in retry_result.items() if key not in {"database", "config"}
        }
        if args.fail_after == "retry-restart":
            raise AcceptanceError("Injected failure after retry-restart")
        results["scenarios"]["backup_restore"] = scenario_backup(cleanup, binary, retry_result, fixture)
        if args.fail_after == "backup":
            raise AcceptanceError("Injected failure after backup")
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
    parser = argparse.ArgumentParser(description="Verify every M0 acceptance criterion against the release binary")
    parser.add_argument("--binary", help="Use an existing static x86_64 Linux binary instead of building musl release")
    parser.add_argument("--report", help="Write the successful JSON results to this path")
    parser.add_argument(
        "--fail-after",
        choices=("clean-start", "performance", "api-parity", "retry-restart", "backup"),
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
