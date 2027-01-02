<p align="center">
  <img src="web/assets/logo-icon.svg" alt="Illuin logo" width="128"/>
</p>

# Illuin

**Illuin knows when your services are ill.**

Self-hosted uptime monitor and status pages in Rust. A single static binary, zero dependencies, no Docker.

[![CI](https://github.com/damienmillet/illuin/actions/workflows/ci.yml/badge.svg)](https://github.com/damienmillet/illuin/actions/workflows/ci.yml)
[![Release](https://github.com/damienmillet/illuin/actions/workflows/release.yml/badge.svg)](https://github.com/damienmillet/illuin/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Version](https://img.shields.io/github/v/release/damienmillet/illuin?label=Version)](https://github.com/damienmillet/illuin/releases/latest)

## Features

- **Single static binary** — no container, no runtime, just copy and execute
- **HTTP/HTTPS monitoring** — status code, keyword detection, JSON path assertions, and optional service-version tracking
- **TCP monitoring** — port checks with banner reading
- **ICMP ping** — multi-packet with loss and optional jitter tolerance
- **Push/heartbeat monitoring** — inbound cron pings with missed-heartbeat incidents
- **DNS monitoring** — A, AAAA, CNAME, and TXT resolution with expected-value assertions
- **TLS certificate monitoring** — chain/hostname validation and configurable expiration alerts
- **STARTTLS monitoring** — SMTP, IMAP, POP3, FTP, PostgreSQL, and LDAP negotiation with certificate validation
- **PostgreSQL/MySQL monitoring** — authenticated `SELECT 1` health queries with optional verified TLS
- **UDP monitoring** — text/hex request payloads with exact response validation or explicit send-only mode
- **gRPC health monitoring** — standard `grpc.health.v1.Health/Check` with named services and optional verified TLS
- **NTP clock-drift monitoring** — read-only RFC 5905 offset measurements with configurable absolute thresholds
- **SQLite embedded** — WAL mode, zero configuration
- **REST API** — everything controllable via API
- **MCP server** — scoped monitoring tools for AI agents over Streamable HTTP
- **Dashboard** — server-rendered UI with HTMX, dark mode, user authentication
- **Public status pages** — curated monitor groups with current states, 24-hour uptime, and 90-bar timelines
- **Notifications** — webhook, Discord, Slack, ntfy, SMTP email, Telegram
- **Anti-false-positives** — retry thresholds, deduplicated alerts
- **Scheduled maintenance** — one-time, daily, and weekly windows with IANA timezones

## User documentation

The versioned English M2 guide has a reproducible static-site build with navigation and link checking. See the [documentation build guide](docs/README.md) or run `python3 docs/build.py --clean && python3 docs/check_links.py` (Python 3.12, standard library only).

- [Overview](docs/site/content/index.html)
- [Installation](docs/site/content/installation.html) · [Configuration](docs/site/content/configuration.html) · [Monitors](docs/site/content/monitors.html)
- [Incidents and retention](docs/site/content/incidents.html) · [Maintenance](docs/site/content/maintenance.html) · [Notifications](docs/site/content/notifications.html)
- [Status pages and latency](docs/site/content/status-pages.html) · [Roles and sessions](docs/site/content/roles.html)
- [REST API and scopes](docs/site/content/api.html) · [MCP](docs/site/content/mcp.html)
- [Backup and restore](docs/site/content/backup-restore.html) · [CLI reference](docs/site/content/cli.html) · [Security](docs/site/content/security.html)

## Roadmap

The public GitHub milestones track the delivery plan:

- [M0 — MVP](https://github.com/damienmillet/illuin/milestone/1): core HTTP/TCP/ICMP monitoring, TOML and dashboard management, incidents, SQLite WAL, REST API, notifications, static binaries, and CI.
- [M1 — Adoptable](https://github.com/damienmillet/illuin/milestone/2): additional monitor types and notification channels, public status pages, maintenance, roles, retention, diagnostics, and MCP tools.
- [M2 — Team](https://github.com/damienmillet/illuin/milestone/3): advanced checks, team authentication, status subscribers, remote agents, and PostgreSQL high availability.

## Screenshots

Captured from the real application on loopback with synthetic monitors and accounts; no credentials, tokens, or production data are shown.

Private dashboard:

![Illuin private dashboard showing synthetic monitor states](docs/images/dashboard.png)

Public status page:

![Illuin public status page showing synthetic uptime and timeline data](docs/images/status-page.png)

See [screenshot provenance](docs/images/README.md) for the capture environment.

## Quick Start

On Linux x86_64, run these exactly three commands from a clean directory:

```bash
curl -L https://github.com/damienmillet/illuin/releases/latest/download/illuin-x86_64-unknown-linux-musl -o illuin
chmod +x illuin
./illuin
```

The server starts on `127.0.0.1:8080` without requiring a configuration file. Open http://localhost:8080 to access the dashboard, then see [Configuration](#configuration) to add your first monitor.

For other platforms, use the same three-step pattern with the corresponding asset and instructions below: [Linux ARM64](#linux-arm64), [macOS Apple Silicon](#macos-apple-silicon), or [Windows x86_64](#windows-x86_64).

### Linux (ARM64)

Download `illuin-aarch64-unknown-linux-musl` from the [latest release](https://github.com/damienmillet/illuin/releases/latest), make it executable, and run it as shown in the primary quick start. Raspberry Pi 5 and other AArch64 systems use this static musl asset.

### macOS (Apple Silicon)

```bash
# Download the binary (dynamically linked, requires macOS 11+)
curl -L https://github.com/damienmillet/illuin/releases/latest/download/illuin-aarch64-apple-darwin -o illuin
chmod +x illuin

# Create a config file (same format as Linux)
cat > illuin.toml << 'EOF'
[server]
port = 8080

[[monitors]]
name = "My Website"
type = "http"
url = "https://example.com"
interval_seconds = 60
EOF

# Run
./illuin
```

### Windows (x86_64)

Create `illuin.toml` with the same format as the Linux example, then download and run the native MSVC binary from PowerShell in that directory:

```powershell
Invoke-WebRequest -Uri https://github.com/damienmillet/illuin/releases/latest/download/illuin-x86_64-pc-windows-msvc.exe -OutFile illuin.exe
.\illuin.exe serve --config .\illuin.toml --database .\illuin.db
```

Windows does not use the Linux systemd installer.

Open http://localhost:8080 to access the dashboard.

> **Note:** The macOS binary is dynamically linked. The Linux binaries are fully static (musl).

## One-shot CI checks

`illuin check` executes selected monitors once through the existing checker, retry, timeout, state-machine, and persistence path without starting the HTTP server or binding a port. It loads and synchronizes `--config` like `illuin serve`, then uses `--database` (or `ILLUIN_DATABASE`/the config database path) for results.

```bash
# All monitors, human output
illuin check --config /etc/illuin/illuin.toml --database /var/lib/illuin/illuin.db

# Exact ID/name selection (repeat flags to select several), JSON output
illuin check --config illuin.toml --database illuin.db \
  --id 7d3f2f52-38f4-4f0f-8f38-3f34f52f38ab \
  --name "API Health" --json
```

With no ID/name flags, all monitors are selected. IDs and exact, case-sensitive names are combined as a union. An empty or unknown selection is an error. Exit codes are explicit: `0` when every selected check is operational, `1` when any check is down or fails, and `2` for usage, configuration, or empty-selection errors. JSON output has a `results` array containing `name`, `state`, `latency_ms`, and a safe categorical `error`; raw checker errors, URLs, credentials, and sensitive headers are deliberately omitted. Results and incidents are persisted consistently with manual checks. Continuous scheduling, remote execution, and notification changes are out of scope.

## Configuration

Configuration is done via TOML file or environment variables.

Illuin reads environment variables from the process environment only: `.env` files are **not** loaded automatically. When running as a systemd service, place them in `/etc/illuin/illuin.env` (loaded by the service via `EnvironmentFile`, see [Installation](#installation)).

At startup, Illuin loads `illuin.toml` (or the file passed with `--config`). Configured monitors are created or updated by explicit `id` when provided, otherwise by name without changing their IDs; monitors created through the API are left untouched. Maintenance windows are declarative: entries are created or updated by `id`, or by unique name when `id` is omitted, and windows absent from the file are deleted, including windows created through the API. A missing config file is allowed and leaves API-created windows untouched, but an invalid one prevents startup. Syntax and semantic validation errors include 1-based source line numbers; duplicate entries point to the later conflicting entry.

When the same setting is defined in several places, precedence is: CLI flag, environment variable, TOML file, then built-in default.

### Example `illuin.toml`

```toml
[server]
host = "127.0.0.1"
port = 8080

[database]
path = "illuin.db"
retention_days = 90

[[monitors]]
id = "7d3f2f52-38f4-4f0f-8f38-3f34f52f38ab"
name = "Website"
type = "http"
url = "https://example.com"
expected_status = 200
interval_seconds = 60
timeout_seconds = 30
retries = 3

[[monitors]]
name = "API Health"
type = "http"
url = "https://api.example.com/health"
json_path = "status"
json_expected = "ok"

[[monitors]]
name = "Database"
type = "tcp"
host = "db.example.com"
port = 5432
group = "infra"

[[monitors]]
name = "Server Ping"
type = "icmp"
host = "192.168.1.1"
packet_count = 3
loss_tolerance_percent = 30
jitter_tolerance_ms = 40

[[monitors]]
name = "Nightly Backup"
type = "push"
interval_seconds = 86400
timeout_seconds = 0
grace_seconds = 3600
retries = 1

[[monitors]]
name = "Service Address"
type = "dns"
host = "example.com"
record_type = "A"
expected_value = "192.0.2.1"
interval_seconds = 30
timeout_seconds = 5

[[monitors]]
name = "Website Certificate"
type = "tls"
host = "example.com"
port = 443
warning_days = 21
interval_seconds = 3600
timeout_seconds = 10

[[maintenance]]
name = "Nightly website deploy"
monitor_id = "7d3f2f52-38f4-4f0f-8f38-3f34f52f38ab"
start = "2026-01-01T01:00:00Z"
end = "2026-01-01T02:00:00Z"
recurrence = "daily"
timezone = "Europe/Paris"

[[maintenance]]
name = "Saturday infrastructure work"
group = "infra"
start = "2026-01-03T23:00:00Z"
end = "2026-01-04T01:00:00Z"
recurrence = "weekly"
timezone = "Europe/Paris"
```

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `ILLUIN_HOST` | Server bind address | `127.0.0.1` |
| `ILLUIN_PORT` | Server port | `8080` |
| `ILLUIN_ADMIN_TOKEN` | Bearer token for API auth | none |
| `ILLUIN_MCP_TOKEN` | Dedicated read-only bearer token for MCP | none (MCP rejects requests) |
| `ILLUIN_MCP_WRITE_TOKEN` | Dedicated read/write bearer token for MCP | none (write tools reject requests) |
| `ILLUIN_MCP_OIDC_ISSUER` | Expected OIDC issuer for OAuth2 access tokens | none |
| `ILLUIN_MCP_OAUTH_AUDIENCE` | Required audience for OAuth2 access tokens | none |
| `ILLUIN_MCP_OIDC_JWKS_URI` | JWKS endpoint used to verify OAuth2 signatures | none |
| `ILLUIN_MCP_OAUTH_RESOURCE_URL` | Public MCP resource URL advertised in OAuth metadata | OAuth audience |
| `ILLUIN_MCP_ALLOWED_HOSTS` | Comma-separated Host values accepted by MCP | `localhost,127.0.0.1,::1` |
| `ILLUIN_MCP_ALLOWED_ORIGINS` | Comma-separated Origin values accepted by MCP | none |
| `ILLUIN_SMTP_USERNAME` | Username for SMTP channels using the default credential environment mapping | unset |
| `ILLUIN_SMTP_PASSWORD` | Password for SMTP channels using the default credential environment mapping | unset |
| `ILLUIN_TELEGRAM_BOT_TOKEN` | Bot token for Telegram channels using the default credential environment mapping | unset |
| `ILLUIN_SESSION_TTL_SECONDS` | Dashboard session duration in seconds | `604800` (7 days) |
| `ILLUIN_SECURE_COOKIES` | Set the `Secure` attribute on the session cookie (`1`/`true`) — enable behind an HTTPS reverse proxy | `false` |
| `RUST_LOG` | Log level | `info` |

## Dashboard monitor management

Owners and admins can create, edit, delete, pause, resume, and run monitors from the server-rendered dashboard; viewers remain read-only. Every action has an equivalent documented REST endpoint under `/api/monitors`. The monitor type is fixed during editing, so create a new monitor to change types.

Credential fields are never populated on edit. Leave them blank to preserve existing values, or use the explicit clear checkboxes to remove basic auth or headers. UDP payloads and expected responses are also blank on edit and preserved when submitted blank. Sensitive URLs are never displayed. Push tokens are shown only once immediately after creation.

## Live dashboard refresh

The private dashboard refreshes only its server-rendered monitor-status fragment every 5 seconds through `GET /monitors/status`; it does not reload the whole page. The fragment request carries the active `q`, `group`, and `status` query parameters, while the filter form remains outside the swapped region, so applied filters and unsubmitted form edits are preserved. Status membership is re-evaluated from SQLite on every refresh.

Automatic updates use `aria-live="off"` to avoid repeated screen-reader announcements. The keyboard-accessible **Refresh statuses** link provides an on-demand update with a polite status announcement, restores focus if a swap replaces the focused monitor action, and falls back to a full filtered-page reload when JavaScript is unavailable.

HTMX 2.0.4 and its Zero-Clause BSD license are embedded in the application binary and served from `/assets/htmx.min.js` and `/assets/htmx.LICENSE.txt`. The dashboard has no CDN or other external runtime-asset dependency, including when the binary is moved to a clean directory. See [third-party runtime asset notices](web/assets/THIRD_PARTY_NOTICES.md) for sources and SHA-256 hashes.

## Embedded English i18n

Primary dashboard and authentication strings come from `web/locales/en.yml` through `rust-i18n`. The YAML catalog is embedded at compile time with English as the default and fallback locale, so the binary renders it after being moved to a clean directory without locale files. Launch is English-only and has no language selector.

Monitor-management forms, user administration, status-page management, latency charts, REST responses, and the documentation site still use hard-coded English; those strings must be migrated before French is added. Contributors can find the catalog workflow in [CONTRIBUTING.md](CONTRIBUTING.md#dashboard-translations).

## Dashboard Authentication

The dashboard uses user accounts with cookie-based sessions. Roles are enforced server-side on both dashboard and REST routes; hiding a button is never the security control.

| Role | Dashboard and operational REST | User/role administration | API token administration |
|------|-------------------------------|--------------------------|--------------------------|
| `owner` | Full read/write management | Allowed | Allowed |
| `admin` | Operational read/write management (monitors, incidents, maintenance, status pages, notifications) | Forbidden (`403`) | Forbidden (`403`) |
| `viewer` | Read-only access | Forbidden (`403`) | Forbidden (`403`) |

The first user is always `owner`, including when an older database is migrated. Later users default to `viewer`; an explicit role can be supplied with `--role owner|admin|viewer`. The last owner cannot be demoted or deleted. Role changes are reloaded from SQLite on every session request, so they take effect without waiting for a new login.

```bash
# Create the first owner (run on the server, against the service database)
sudo illuin user add admin --config /etc/illuin/illuin.toml --database /var/lib/illuin/illuin.db
# The password is read from stdin if --password is omitted (minimum 8 characters)

# Later users default to viewer; choose an explicit role when needed
sudo illuin user add viewer --role viewer
sudo illuin user add operator --role admin
sudo illuin user list
sudo illuin user set-role viewer admin
sudo illuin user remove viewer
```

The local CLI is a trusted server-administrator channel. Owners can also manage users at `/dashboard/users` and through `GET /api/users`, `POST /api/users/{id}/role`, and `DELETE /api/users/{id}`; those routes return `403` for admin and viewer sessions. User responses never contain password hashes.

While **no user account exists**, the dashboard stays reachable in *setup mode* and displays a warning banner. Once a user exists, anonymous dashboard requests redirect safely to `/login`; authenticated but forbidden requests return `403`. REST requests accept the same session cookie or a Bearer credential. The legacy `ILLUIN_ADMIN_TOKEN` is an owner credential. Scoped API tokens retain their narrower contract: `read` maps to viewer read access and `write` maps to admin operational access, but neither scope can manage users, roles, or API tokens. Without an admin token and without users, legacy operational API access remains available while management routes stay forbidden; with users, anonymous API requests receive `401`.

Sessions use an `HttpOnly`, `SameSite=Lax` cookie; only a SHA-256 hash of the session token is stored, and passwords are hashed with argon2id. Set `ILLUIN_SECURE_COOKIES=1` behind HTTPS. `ILLUIN_SESSION_TTL_SECONDS` controls the session lifetime. Public status pages, badges, metrics, health endpoints, and push heartbeats keep their existing anonymous or dedicated-token behavior.

## Public Status Pages

Operators manage pages at `/dashboard/status-pages`. These routes use the same session middleware and setup-mode behavior as the rest of the dashboard: viewers have read-only access, while admin and owner roles can create, edit, and delete pages. REST management uses the same role matrix with a session or Bearer credential.

A published page is anonymously readable at `/status/{slug}` without an admin, MCP, or session token. Slugs are unique and contain 1–64 lowercase letters, digits, or interior hyphens. Draft (unpublished) pages and unknown slugs both return `404`. Publishing, editing, and replacing monitor associations take effect immediately; deleting a page removes its associations without deleting its monitors.

Each page contains an ordered selection of monitors. Monitors from one group can be curated into a page, the same monitors can appear on multiple pages, and a page can combine several groups. Public HTML shows only the page name, slug, optional description, monitor names, current states, uptime percentages, and public timeline boundaries/states over the last 24 hours. Monitor URLs, headers, credentials, tokens, tags, groups, check errors, incident messages, and other configuration are never included, including in CSS or data attributes. All user-controlled HTML is escaped.

Every monitor timeline contains exactly 90 chronological buckets, oldest first. Each bucket covers 16 minutes (960 seconds), using half-open UTC intervals `[start, end)`. The final bucket ends at the page generation instant and the first starts exactly 24 hours earlier. Boundaries use elapsed UTC seconds, so leap days and local DST transitions do not change the bucket count or duration. A deferred text alternative lists every bucket's explicit UTC start, end, and state.

A bucket is `down` when any failed raw check, any overlapping incident, or any overlapping hourly aggregate with failed checks/downtime provides down evidence. It is `up` when surviving checks or aggregates provide up evidence and no down evidence exists. It is `no-data` when no surviving check, aggregate, or incident evidence overlaps it; this is distinct from healthy. Hourly aggregates are applied to every 16-minute bucket they overlap, including buckets straddling two hours, because their finer distribution is not retained. Raw checks purged by retention become `no-data` unless an aggregate or incident still provides evidence.

The public percentage is calculated from the same timeline: `100 × up / (up + down)`, excluding `no-data` and rounding to two decimals. If no bucket is classified, the page displays `No data` instead of a percentage. Consequently, bucket counts and the displayed summary agree by construction; this bucket-weighted public policy can differ from check-weighted uptime summaries elsewhere.

Every public page includes a theme selector with `auto`, `light`, `dark`, and `oled` options. `auto` is the default and follows the operating-system `prefers-color-scheme` light/dark preference. OLED uses true `#000000` page and panel backgrounds. The selector submits anonymously to `POST /status/{slug}/theme`; an explicit choice is stored for one year in the first-party `illuin_status_theme` cookie (`Path=/`, `HttpOnly`, `SameSite=Lax`, and `Secure` when `ILLUIN_SECURE_COOKIES` is enabled). Missing or invalid cookies fall back to `auto`. This non-sensitive preference is shared by public pages in that browser and is separate from accounts and authenticated page settings. Theme CSS is embedded, no JavaScript or external stylesheet is used, and the public CSP allows form submissions only to the same origin. Status text, timeline text alternatives, and visible focus indicators remain available in every theme.

Public monitor badges and metrics are available at `GET /badge/{id}.svg` and `GET /metrics/{id}.json`. A monitor is public only while at least one published status page includes it; unknown monitors, malformed IDs, and monitors associated only with drafts return the same `404`. Successful responses use `Cache-Control: public, max-age=30, stale-while-revalidate=60`; errors use `Cache-Control: no-store`. Unpublishing the last associated page therefore makes both endpoints return `404` immediately after the success cache expires.

The SVG response is `image/svg+xml; charset=utf-8`. It has an accessible title and description, visible state and 24-hour uptime text, and supports `up`, `down`, `degraded`, `maintenance`, `paused`, and `unknown`; paused takes precedence when the monitor is disabled, and `unknown` means that an enabled monitor has no retained check, aggregate, or incident history (or that its state is unavailable). Dynamic names are XML-escaped and shortened to 48 characters only in the visible label. Scripts, external references, credentials, and private configuration are prohibited.

The JSON response contains only `id`, `name`, `state`, and `uptime`. `uptime` has exactly the keys `24h`, `7d`, `30d`, and `90d`, corresponding to 24, 168, 720, and 2160 hours. Each value is the existing storage uptime percentage or `null` when that period has zero checks; no-data is never reported as 100%. Private admin REST and MCP authentication are unchanged.

Page creation and updates replace their details and associations in one SQLite transaction. In the dashboard, association order follows the monitor list; REST clients can provide an explicit order with the `monitor_ids` array. Drag-and-drop ordering, custom badge themes, subscriber APIs, RSS, hourly heatmaps, live timeline updates, custom white-label themes, and per-page ownership are not included in this version.

## Maintenance Windows

Maintenance windows pause checks without deleting check or incident history. Each window has a `name`, exactly one target (`monitor_id` or `group`), RFC 3339 UTC `start` and `end` instants, an IANA `timezone`, and one recurrence value:

- `none` (default): a single window compared directly as UTC instants.
- `daily`: repeats at the same local wall-clock time every day. The initial duration must not exceed 24 hours.
- `weekly`: repeats on the initial local weekday at the same local wall-clock time. The initial duration must not exceed 7 days.

The start boundary is inclusive and the end boundary is exclusive. Recurrences never generate occurrences before the initial window. For recurring windows, Illuin derives local start and end wall-clock values from the initial UTC instants, then resolves those values in the retained IANA timezone for every occurrence. Consequently, the absolute duration can change across a UTC offset transition, and windows spanning local midnight are supported. Timezone data is bundled in the binary; host timezone files are not required.

DST ambiguity follows jiff's deterministic `Compatible` policy: a local time in a spring-forward gap moves forward by the gap (for example, `02:30` becomes `03:30`), and a repeated fall-back time selects its first occurrence. If that resolution makes an occurrence's end earlier than or equal to its start, that occurrence is skipped.

Illuin reconciles windows at startup and every second. Entering maintenance saves the monitor's previous operational state, removes scheduled checks, and discards late or manual results before they can create checks, incidents, or result-driven notifications. Overlapping windows share one saved state; only the end of the last active window restores it. `Up`, `Down`, `Degraded`, and an existing manual `Maintenance` state are restored as saved, and scheduling resumes only when appropriate. Existing incidents remain intact and are not resolved or duplicated by the transition. An active scheduled window takes precedence over a manual resume. Manual REST checks and push heartbeats during maintenance return `409`.

TOML synchronization is declarative and runs before the runtime starts. Removing an entry deletes its window on the next startup. When `id` is omitted, the unique window name preserves its identity across restarts. REST mutations reconcile immediately. Boundary processing has one-second granularity, and multi-instance leader election is not provided.

Create a window through REST (the server generates an omitted `id`):

```bash
curl -X POST http://localhost:8080/api/maintenance \
  -H "Authorization: Bearer <admin-token>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Nightly deploy",
    "monitor_id": "<monitor-id>",
    "start": "2026-01-01T01:00:00Z",
    "end": "2026-01-01T02:00:00Z",
    "recurrence": "daily",
    "timezone": "Europe/Paris"
  }'
```

List windows with `GET /api/maintenance`; the response is `{"windows":[...]}`. Get one with `GET /api/maintenance/{id}`, replace it with a full JSON object using `PUT /api/maintenance/{id}` (the body `id` must match the path), and delete it with `DELETE /api/maintenance/{id}`. Domain validation failures for ranges, targets, references, recurrence durations, or timezones return `400`; malformed JSON, including unknown recurrence values, returns `422`; unknown window IDs return `404`.

## HTTP Service Versions

HTTP monitors can optionally track a service version without creating a separate monitor type. Configure exactly one extractor, `version_header` or `version_json_path`, together with `expected_version`. Supplying both extractors is rejected. Supplying neither disables version tracking, and `expected_version` is forbidden in that case. An extractor without a non-empty expected version is also rejected.

```toml
[[monitors]]
name = "API Version Header"
type = "http"
url = "https://api.example.com/health"
version_header = "X-Service-Version"
expected_version = "1.2.3"
interval_seconds = 60
timeout_seconds = 5

[[monitors]]
name = "API Version JSON"
type = "http"
url = "https://api.example.com/version"
version_json_path = "service.build.version"
expected_version = "1.2.3"
interval_seconds = 60
timeout_seconds = 5
```

Header names must be valid HTTP tokens. JSON paths use non-empty dot-separated object fields, and the selected value must be a string; arrays, numbers, booleans, objects, and null are invalid. Surrounding whitespace is trimmed and comparison is case-sensitive. This version extractor is independent of the existing `json_path`/`json_expected` assertion.

Transport, status, keyword, and existing JSON-assertion failures keep their ordinary precedence and are evaluated first. Only an otherwise successful HTTP exchange is evaluated for version. An exact match is `Up`. A mismatch, missing value, empty value, malformed JSON, or non-string/invalid value produces `success: true` with `details.state = "degraded"` and cause `version_mismatch`: the HTTP transaction succeeded, but the service version is degraded after the configured retries. A later exact match restores `Up` through the existing recovery and notification-deduplication path.

Check details contain `service_version_observed` when available, `service_version_expected`, and `service_version_status` (`match`, `mismatch`, `missing`, `empty`, `malformed`, or `invalid`). Authenticated REST/MCP check responses expose these details, and the dashboard shows the latest observed/expected values and state with HTML escaping. New version errors are categorical and never include the response body or parser contents. Public status pages continue to expose state only. JSON backups preserve the configured extractor and expected version, but observed check-detail extras remain excluded. Tests use ephemeral loopback HTTP fixtures only.

## HTTP Check Timings

HTTP and HTTPS check results include a timing breakdown in `details`, persisted with the check and returned by the existing REST and MCP check responses. All values are non-negative integers in milliseconds:

- `dns_ms`: hostname resolution time. It is `null` when the URL uses an IP address or resolution did not occur.
- `connect_ms`: TCP connection time, measured independently of DNS.
- `tls_ms`: TLS handshake time for HTTPS. It is `null` for plain HTTP or when the handshake did not occur.
- `ttfb_ms`: time from the end of connection establishment (TCP for HTTP, TLS for HTTPS) to the first response byte.

A phase that did not run is `null`, not zero. Fast local phases can legitimately measure `0`. These values come from the actual connection and response and are never derived from `latency_ms`. The existing `latency_ms` remains the total elapsed time until the final response headers. When redirects are followed, the detailed timings describe the final connection and response, while `latency_ms` covers the full redirect chain.

## Latency Percentiles

Latency summaries use successful checks only and preserve `latency_ms` units as milliseconds. For a sorted sample of `N` latencies, Illuin uses the nearest-rank method: the p50 and p95 values are at ranks `ceil(0.50 × N)` and `ceil(0.95 × N)`, respectively, using one-based ranks. Failed checks are excluded from latency samples.

Supported periods are 24 hours (`24`), 7 days (`168`), 30 days (`720`), and 90 days (`2160`). Each period uses an explicit UTC `[start, end)` boundary. If no successful checks exist, `sample_count` is `0` and both percentiles are `null`. Raw samples are used for unaggregated and partial-boundary hours. Once a full hour is aggregated, its arithmetic mean latency (rounded down to a whole millisecond) contributes one sample instead of its original raw samples, so `sample_count` and percentile granularity honestly decrease after aggregation and raw-data purge.

```bash
curl http://localhost:8080/api/monitors/<monitor-id>/latency?period_hours=168 \
  -H "Authorization: Bearer <admin-token>"
```

The period defaults to `24`; unsupported periods return `400`, and an unknown monitor returns `404`. A response identifies the monitor and period:

```json
{
  "monitor_id": "<monitor-id>",
  "period_hours": 168,
  "sample_count": 4,
  "p50_ms": 20,
  "p95_ms": 40
}
```

For the four standard periods, the existing MCP `get_uptime` tool also includes a `latency` object with these fields. Other existing uptime periods keep their previous response shape.

## Retention and Hourly Aggregates

`database.retention_days` defaults to `90` and is validated at startup. Illuin enforces retention immediately at startup and then hourly. Each run aggregates completed UTC hours before deleting raw checks older than the exact retention cutoff; a check exactly at the cutoff is retained. Aggregate writes are idempotent per monitor and hour, including across restarts.

Uptime summaries use hour-aligned UTC windows ending at the next hour boundary. Completed hours use their aggregate when present and raw checks otherwise, while the current partial hour always uses raw checks. This keeps check counts and success ratios consistent before and after raw-data purge. Incident history remains the source of truth for `total_downtime_seconds`, including ongoing incidents.

Hourly rows preserve check counts, successful counts, incident downtime, the original successful-latency sample count, and average latency. Latency percentiles use one average sample per fully aggregated hour, as described above; they do not claim to reconstruct the original raw distribution after purge.

Enforcement scans the retained checks and incidents in one SQLite writer transaction, so retention bounds the scan size but large databases still incur hourly I/O. Completed-hour aggregates are immutable: late-arriving checks for an hour that was already aggregated do not modify that hour's row.

## TLS Certificate Monitors

TLS monitors connect to `host` and `port` without a URL scheme, validate the certificate chain and hostname, and inspect the leaf certificate's expiration date. Chain validation uses the Mozilla roots embedded through `webpki-roots`; custom CA management is not currently exposed.

`warning_days` controls the early-expiration threshold and defaults to `21`. Set it to `0` to disable the early-warning state. A valid certificate outside the threshold is `Up`. A valid certificate inside the threshold is `Degraded` after the configured `retries` threshold and creates a deduplicated incident with the `ssl` cause. Expired certificates, invalid chains, hostname mismatches, and other TLS failures are `Down`; connection or handshake timeouts use the `timeout` cause. A later valid check outside the threshold resolves the incident and restores `Up`.

The check result includes `expiration_seconds` and `warning_days` in its details. The desired `Degraded` state is persisted with the check details, so incident escalation and recovery continue to use the existing runtime and SQLite storage.

## STARTTLS Monitors

STARTTLS monitors negotiate a TLS upgrade before validating the certificate; an open TCP port alone is not healthy. Set `type = "starttls"`, `host`, `port`, and one `protocol`: `smtp`, `imap`, `pop3`, `ftp`, `postgres`, or `ldap`. The checker performs SMTP `EHLO`/`STARTTLS`, IMAP `CAPABILITY`/`STARTTLS`, POP3 `CAPA`/`STLS`, FTP `AUTH TLS`, PostgreSQL `SSLRequest`, or the LDAP StartTLS extended request as appropriate.

```toml
[[monitors]]
name = "Submission Service"
type = "starttls"
host = "mail.example.com"
port = 587
protocol = "smtp"
server_name = "mail.example.com"
interval_seconds = 60
timeout_seconds = 10
```

`server_name` is optional and overrides the name used for SNI and certificate hostname validation while TCP connects to `host`. Certificate chains and hostnames use the Mozilla roots embedded through `webpki-roots`; custom CA management and insecure verification bypasses are not exposed. Typical ports are 587 (SMTP), 143 (IMAP), 110 (POP3), 21 (FTP), 5432 (PostgreSQL), and 389 (LDAP).

These monitors test negotiation only and do not authenticate to the application. Hosts containing URL schemes, whitespace, or userinfo are rejected, and validation errors do not reflect sensitive input. DNS, connection, protocol negotiation, TLS handshake, and timeout failures have distinct safe errors; raw server responses are not returned or logged. Successful check details include `starttls_protocol` and DNS/connect/TLS timings. The existing retry, incident, notification, REST, MCP, dashboard, SQLite, and JSON backup behavior applies unchanged.

## PostgreSQL and MySQL Monitors

PostgreSQL and MySQL monitors authenticate to the configured database and execute only the fixed read-only health query `SELECT 1`. Custom SQL is intentionally unsupported: a `query` field is rejected in TOML and JSON configuration and is not exposed by the dashboard, so these monitors cannot be configured to mutate data.

```toml
[[monitors]]
name = "PostgreSQL Health"
type = "postgres"
host = "postgres.example.com"
port = 5432
database = "app"
username = "illuin_monitor"
password_env = "ILLUIN_POSTGRES_PASSWORD"
tls = true
interval_seconds = 60
timeout_seconds = 10

[[monitors]]
name = "MySQL Health"
type = "mysql"
host = "mysql.example.com"
port = 3306
database = "app"
username = "illuin_monitor"
password_env = "ILLUIN_MYSQL_PASSWORD"
tls = true
interval_seconds = 60
timeout_seconds = 10
```

Set each referenced environment variable in the service environment through a secret manager. Illuin reads the password when running the check; configuration stores only the `password_env` variable name, never the password value, and no raw `password` field is accepted. `host`, `port`, `database`, `username`, and `password_env` are required. The dashboard pre-fills the typical ports `5432` and `3306`; TOML configuration remains explicit.

`tls` defaults to `false`. When enabled, TLS is required and certificate chains and hostnames are verified using embedded Mozilla roots; Illuin never falls back to plaintext and exposes no insecure-verification bypass or custom-CA setting. DNS, connection, authentication, TLS, query, and timeout failures have distinct safe messages and existing incident causes without raw driver responses, credentials, or connection strings. Successful details include `sql_dialect` and `tls_required`.

Both types integrate with checker dispatch, retries, incidents, notifications, REST, MCP, dashboard forms, SQLite, and JSON backup. Backup preserves the SQL configuration, including `username` and the `password_env` name, but never a password value; restore the referenced environment variables after recovery. MCP redacts SQL usernames, environment-variable names, and matching values. Dashboard edit forms leave both credential fields blank, and blank submissions preserve the stored values.

## UDP Monitors

UDP monitors send one non-empty text or hexadecimal payload and either require an exact response datagram or use an explicitly configured send-only mode. `payload_encoding` and `response_encoding` accept `text` (the default) or `hex`. Hex values must contain a contiguous even number of hexadecimal digits, without `0x`, spaces, or other separators; uppercase and lowercase digits are accepted.

```toml
[[monitors]]
name = "UDP Request Response"
type = "udp"
host = "udp.example.com"
port = 9000
payload = "ping"
payload_encoding = "text"
expected_response = "pong"
response_encoding = "text"
max_response_bytes = 1024
send_only = false
interval_seconds = 60
timeout_seconds = 2

[[monitors]]
name = "UDP Binary Send Only"
type = "udp"
host = "udp.example.com"
port = 9001
payload = "00ff10"
payload_encoding = "hex"
send_only = true
interval_seconds = 60
timeout_seconds = 2
```

With `send_only = false`, `expected_response` is required and must be non-empty. The first response datagram from the connected target must match the expected bytes exactly; a missing response times out, while different or oversized responses fail with `response_mismatch`. `max_response_bytes` defaults to `1024` and accepts values from 1 through 65,507. With `send_only = true`, `expected_response` must be omitted and Illuin succeeds after the local datagram send without waiting for a reply. This proves only that the operating system accepted the send, not that a remote application received or processed the datagram; send-only can succeed even when no listener exists and must not be used as proof of port availability.

The existing `timeout_seconds` bounds DNS resolution, socket setup, send, and response waiting. DNS, send, receive, timeout, unreachable-port, malformed-configuration, and response-mismatch failures are distinguished without returning payload or response contents. Invalid hex and ambiguous mode combinations are rejected during configuration validation with line-aware TOML errors.

UDP integrates with checker dispatch, retries, incidents, notifications, SQLite, REST, MCP, dashboard forms, and doctor DNS diagnostics. MCP redacts payloads and expected responses. Dashboard edit forms never populate them, and blank fields preserve their stored values. Because payloads can themselves be credentials, JSON backup export is refused while any UDP monitor exists and JSON restore rejects `payload`/`expected_response` fields; use a protected stopped-service SQLite file copy for disaster recovery. Automated checks use ephemeral loopback UDP fixtures only.

## gRPC Health Monitors

gRPC monitors call the standard `grpc.health.v1.Health/Check` RPC. Set `host` and `port`, plus an optional `service` name. An empty or omitted `service` checks overall server health; a named service checks that specific service. The dashboard pre-fills the conventional port `50051`.

```toml
[[monitors]]
name = "gRPC Health"
type = "grpc"
host = "grpc.example.com"
port = 50051
service = "example.health"
tls = true
interval_seconds = 60
timeout_seconds = 2
```

Only `SERVING` is healthy. `NOT_SERVING`, `UNKNOWN`, `SERVICE_UNKNOWN`, unrecognized response statuses, unknown services, RPC errors, unavailable servers, and deadline expiry are explicit non-healthy outcomes. The existing `timeout_seconds` bounds DNS resolution, connection, TLS negotiation, and the RPC.

`tls` defaults to `false`. When enabled, TLS is required and certificate chains and hostnames are verified using embedded Mozilla roots. Illuin connects to the resolved address while retaining the configured host for SNI and certificate verification; it exposes no insecure-verification bypass or custom-CA setting. Errors are actionable without returning service names, credentials, sensitive metadata, or raw Tonic/transport messages. Successful details contain `grpc_status`, `service_name_configured`, and `tls_required`, not the service name itself.

gRPC integrates with checker dispatch, retries, incidents, notifications, SQLite, JSON backup, REST, MCP, dashboard forms, and doctor DNS diagnostics. Backup preserves the host, port, optional service name, and TLS flag as operational topology, so backup files still require protection. Automated tests use the real Tonic client and generated health service against ephemeral loopback fixtures only.

## NTP Clock-Drift Monitors

NTP monitors perform one read-only RFC 5905 client exchange over UDP and never set or discipline the system clock. Set `host` and optionally `port` (default `123`) and `max_offset_ms` (default `100`). The threshold is a finite, non-negative number of milliseconds and accepts fractional values. The existing `timeout_seconds` bounds DNS resolution, socket setup, send, and response waiting.

```toml
[[monitors]]
name = "NTP Clock Drift"
type = "ntp"
host = "ntp.example.com"
port = 123
max_offset_ms = 100.0
interval_seconds = 60
timeout_seconds = 2
```

The client sends a 48-byte version-4, mode-3 request with a transmit timestamp. A healthy response must come from the configured socket address, contain exactly 48 bytes, use version 4 and server mode 4, repeat the request's originate timestamp, have a leap indicator other than `3`, use stratum `1` through `15`, and contain nonzero, chronological receive/transmit timestamps. These checks reject malformed, unsynchronized, replayed, and spoofed-origin responses; they are not cryptographic NTS authentication.

Illuin calculates offset as `((t2 - t1) + (t3 - t4)) / 2` and round trip as `(t4 - t1) - (t3 - t2)`. Details report `ntp_offset_ms`, `ntp_round_trip_ms`, `ntp_stratum`, and `ntp_max_abs_offset_ms`. An absolute offset equal to the threshold passes; a larger offset fails with the distinct `clock_drift` cause. Timeout, DNS/network, and malformed-response failures remain separate. This is a single-sample measurement, not a disciplined clock: network asymmetry and local clock adjustments affect accuracy.

NTP integrates with checker dispatch, retries, incidents, notifications, SQLite, JSON backup, REST, MCP, dashboard forms, and doctor DNS diagnostics. Backup preserves host, port, and threshold as operational topology. Automated tests use deterministic read-only clock samples and ephemeral loopback UDP fixtures only; no public NTP pool is contacted.

## DNS Monitors

DNS monitors resolve `A`, `AAAA`, `CNAME`, and `TXT` records through the system resolver or an optional custom resolver. Set `record_type` to one of those four values and `host` to the name to query. `timeout_seconds` and `retries` use the same check and incident lifecycle as the other active monitor types.

`expected_value` is optional. When omitted, any answer of the requested type succeeds. When set, its meaning depends on the record type:

- `A`: exact IPv4 address, for example `192.0.2.1`.
- `AAAA`: exact IPv6 address, for example `2001:db8::1`.
- `CNAME`: target hostname, compared case-insensitively and ignoring a trailing dot.
- `TXT`: exact text formed by concatenating the TXT character strings in order, without DNS presentation quotes.

Set `resolver` to a custom DNS server as an `IP:port` socket address, such as `127.0.0.1:5353` or `[::1]:53`. IPv6 addresses must use brackets when a port is present. If `resolver` is omitted, Illuin uses the operating system resolver configuration. Resolution errors, timeouts, empty answers, and values that do not match produce a failed check with the `dns` incident cause.

## Push / Heartbeat Monitors

Push monitors represent cron jobs and external workers that report in after each successful run. Set `interval_seconds` to the expected period and `grace_seconds` to the additional time allowed before a missing heartbeat becomes a failed check. The existing `retries` threshold applies before an incident is created. `timeout_seconds` is not used by push checks and may be `0`.

Create a push monitor through the REST API to receive its raw `push_token` once:

```bash
curl -X POST http://localhost:8080/api/monitors \
  -H "Authorization: Bearer <admin-token>" \
  -H "Content-Type: application/json" \
  -d '{"name":"Nightly Backup","type":"push","interval_seconds":86400,"timeout_seconds":0,"grace_seconds":3600,"retries":1}'
```

The raw token is returned only by monitor creation and rotation. Illuin stores only its SHA-256 hash; monitor list/get responses contain neither the raw token nor the hash. For a push monitor declared in TOML, call the rotation endpoint once to obtain a usable token:

```bash
curl -X POST http://localhost:8080/api/monitors/<monitor-id>/push-token \
  -H "Authorization: Bearer <admin-token>"
```

Rotation immediately invalidates the previous token without resetting the monitor's heartbeat schedule. Report each successful run with the dedicated push token, not the admin or MCP tokens:

```bash
curl -X POST http://localhost:8080/api/push/<monitor-id> \
  -H "Authorization: Bearer <push-token>"
```

A valid heartbeat returns `204 No Content` and records a successful check. Missing, invalid, or unknown credentials return `401`; heartbeats for disabled or paused monitors return `409`. Once the interval plus grace period elapses without a valid heartbeat, the normal retry and incident lifecycle applies. A later valid heartbeat resolves the incident.

## Incident Acknowledgement

An authenticated operator can acknowledge an ongoing incident with `POST /api/incidents/{id}/acknowledge`. The `200` response is the updated incident with `acknowledged: true`. Repeating the request is idempotent and does not create another state change or notification. Unknown incident IDs return `404`, resolved incidents return `409`, and missing or invalid admin credentials return `401`.

`GET /api/incidents/{id}` returns the incident detail, including `acknowledged` and `resolved_at`. The existing `GET /api/incidents` list remains limited to ongoing incidents and also includes `acknowledged`. Acknowledgement is persisted in SQLite and never resolves an incident; resolution remains driven by a successful check.

Prolonged-down reminders skip acknowledged incidents. Acknowledgement does not resolve the incident and does not suppress the recovery notification sent after a successful check.

## Notification Delivery and Reminders

Notification channels are configured with `[[notifications]]`, and the global reminder interval uses `[reminders]`. The interval defaults to `300` seconds and must be at least `1`:

```toml
[reminders]
interval_seconds = 300

[[notifications]]
type = "webhook"
url = "https://hooks.example.com/illuin"

[[notifications]]
type = "discord"
webhook_url = "https://discord.example.com/api/webhooks/..."
```

Slack uses `type = "slack"` with `webhook_url`, and ntfy uses `type = "ntfy"` with `topic_url`. Channel identity is derived from the channel type and a SHA-256 hash of its target, with a suffix for identical duplicate entries. Raw webhook and topic URLs are not written to the notification-delivery tables.

### SMTP email

SMTP uses lettre with rustls and the `ring` provider. Configure the channel and read credentials from environment variables rather than placing them in TOML:

```toml
[[notifications]]
type = "smtp"
host = "smtp.example.com"
port = 587
sender = "illuin@example.com"
recipients = ["ops@example.com", "backup@example.com"]
tls = "starttls"
username_env = "ILLUIN_SMTP_USERNAME"
password_env = "ILLUIN_SMTP_PASSWORD"
```

```bash
export ILLUIN_SMTP_USERNAME="smtp-user"
export ILLUIN_SMTP_PASSWORD="smtp-password"
```

Both credential variables must be present with valid Unicode values when either is set. Their names default to `ILLUIN_SMTP_USERNAME` and `ILLUIN_SMTP_PASSWORD` and can be changed per channel. Credential rotation does not change the channel's deduplication identity. Usernames, passwords, and tokens are not exposed in API responses or error messages, and lettre's optional command-logging feature is not enabled.

- `starttls` (default) connects on the configured port, normally `587`, and requires a successful STARTTLS upgrade before authentication or message data.
- `tls` wraps the connection in implicit TLS from the start, normally on port `465`.
- `none` uses plaintext and is intended only for trusted local relays. Credentials with `none` are accepted only for loopback hosts; remote plaintext authentication is rejected.

TLS certificate and hostname verification use the embedded Mozilla roots. Custom CA certificates are not currently exposed, so a self-signed or privately signed relay certificate fails validation. Initial, reminder, recovery, and test emails have distinct subjects and plain-text bodies. Delivery timeouts are 10 seconds.

For troubleshooting, errors report only a safe category such as authentication failure, TLS negotiation failure, connection timeout, or an SMTP response code, together with the validated host and TLS mode. Check that both credential variables are set, the port matches the TLS mode, the provider allows PLAIN or LOGIN authentication, and its certificate chains to a public Mozilla root. Transport errors are isolated from monitoring and retried using the persistent schedule described below.

### Telegram

Create a bot with Telegram's `@BotFather`, then set its token in the environment rather than in TOML. Add the bot to the destination group or channel and ensure it can post messages. Numeric user, group, and channel IDs are accepted, including negative group/channel IDs; public channels can instead use their `@channel_username`.

```toml
[[notifications]]
type = "telegram"
chat_id = "-1001234567890"
token_env = "ILLUIN_TELEGRAM_BOT_TOKEN"
```

```bash
export ILLUIN_TELEGRAM_BOT_TOKEN="123456:replace-with-the-botfather-token"
```

`token_env` defaults to `ILLUIN_TELEGRAM_BOT_TOKEN` and can be changed per channel. To find a numeric chat ID, send a message to the bot or add it to the group, then inspect the chat identifier returned by Telegram's `getUpdates` method using a secrets-safe HTTPS client. Do not paste the token into TOML, shell history, logs, or API requests to Illuin. Missing or empty tokens and invalid chat IDs prevent startup with an error naming the configuration field or environment variable.

Illuin sends plain-text `sendMessage` requests for initial incidents, reminders, recoveries, and test notifications. Telegram requires the bot token in its HTTPS API path; Illuin never logs request URLs, raw transport errors, or raw Telegram responses. Errors and logs contain only sanitized categories, and token rotation does not change the channel's deduplication identity. Requests time out after 10 seconds.

For troubleshooting, HTTP 401 indicates an invalid token, HTTP 403 usually means the bot is blocked or cannot post to the chat, and HTTP 429 indicates a rate limit. Rate-limit logs include Telegram's `retry_after` value when provided. Failures are isolated from monitoring and other channels and retried using the persistent schedule below; Illuin does not currently create a separate per-chat timer for `retry_after`. Only Telegram's hosted `api.telegram.org` endpoint is supported, not custom Bot API servers. Command bots, two-way acknowledgement, subscribers, and digests are not included.

Each successful initial incident delivery is persisted per incident and channel. While the incident remains unresolved and unacknowledged, reminders are attempted at the configured interval, measured from the previous attempt. Acknowledgement stops subsequent initial deliveries and reminders without resolving the incident. Resolution sends one successful recovery delivery per channel and no further reminders, including when the incident was acknowledged.

A failed channel does not block other channels, check persistence, or incident transitions. Its initial, reminder, or recovery attempt is retried after the same interval; a channel cannot send reminders until its initial delivery has succeeded. Attempt timestamps and successful delivery counts are stored in SQLite, so restarts do not resend successful initial deliveries, reset reminder schedules, or duplicate successful recoveries. Pending initial and recovery deliveries are reconciled at startup and once per second thereafter. `notifications_sent` counts successful deliveries across all channels and notification types, not failed attempts. Maintenance suppresses notification reconciliation until the monitor leaves maintenance.

External HTTP delivery and SQLite cannot be committed atomically. If the process crashes after a provider accepts a request but before the attempt is committed, that provider can be retried; persistent deduplication is therefore not a distributed exactly-once guarantee across arbitrary crash points.

## API

API endpoints accept a dashboard session cookie or `Authorization: Bearer <token>` when credentials are required, except the dedicated push heartbeat endpoint, which requires its own push token. The permission matrix in [Dashboard Authentication](#dashboard-authentication) applies centrally.

Unknown routes return `404 Not Found`: a JSON body `{"error": "not found", "path": "..."}` for `/api/*` paths, an HTML page for all other paths.

### Scoped API tokens

Revocable API tokens complement the owner break-glass token. `POST /api/tokens` with `{"name":"CI","scope":"read"}` or `{"scope":"write"}` creates a token; `GET /api/tokens` lists metadata; and `DELETE /api/tokens/{id}` revokes it. These management routes require an owner credential and return `403` for admin/viewer sessions and every scoped token, including write tokens. When no admin token is configured and no users exist, the existing open API behavior is preserved for normal routes, but token management remains forbidden.

Read tokens allow `GET`, `HEAD`, and `OPTIONS`; mutations return `403`. Write tokens allow operational reads and mutations but cannot manage tokens or users. The owner credential retains full access. Unknown and revoked tokens receive `401`, and revocation persists in SQLite across restarts. To rotate a token, create its replacement and then revoke the old ID.

Raw tokens are generated with high-entropy randomness and returned only in the creation response. Only their SHA-256 hashes are stored (migration 7); authentication compares hashes in constant time. List responses and logs contain neither raw tokens nor hashes. Authorization is applied centrally to the API router so new routes inherit scope checks. Dedicated push heartbeat tokens and MCP read/write authentication remain independent and unchanged.

### Monitors

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/monitors` | List all monitors |
| `POST` | `/api/monitors` | Create a monitor |
| `GET` | `/api/monitors/{id}` | Get a monitor |
| `PUT` | `/api/monitors/{id}` | Update a monitor |
| `DELETE` | `/api/monitors/{id}` | Delete a monitor |
| `POST` | `/api/monitors/{id}/pause` | Pause a monitor |
| `POST` | `/api/monitors/{id}/resume` | Resume a monitor |
| `POST` | `/api/monitors/{id}/check` | Run a manual check and return its result |
| `GET` | `/api/monitors/{id}/latency?period_hours=24` | Get p50/p95 latency for 24, 168, 720, or 2160 hours |
| `POST` | `/api/monitors/{id}/push-token` | Rotate a push monitor token and return the new raw token once |
| `POST` | `/api/push/{id}` | Record a heartbeat using the dedicated push bearer token |

`GET /api/monitors` accepts optional `q`, `group`, and `status` query parameters, combined with AND:

- `q` is a trimmed, Unicode-lowercase, literal substring matched against monitor name, group, and every tag. `%` and `_` have no wildcard meaning.
- `group` is an exact, case-sensitive group match. Omit it for all groups; use `group=` to select monitors without a group.
- `status` accepts `up`, `down`, `degraded`, `maintenance`, or `paused`. It uses the persisted monitor state, with `paused` taking precedence when the monitor is disabled. Other values return `400`.

For example, `GET /api/monitors?q=PROD&group=Infra&status=down` returns only matching monitors in the existing response shape. No match returns `200` with `{"monitors":[]}`; omitting all parameters preserves the unfiltered list. The dashboard uses the same semantics at `/?q=...&group=...&status=...`, groups cards by monitor group, and provides an accessible empty-result message. Its group selector uses `__ungrouped__` as a UI alias for the REST `group=` behavior. Query values and monitor metadata are HTML-escaped. Saved filters, custom dashboards, and drag-and-drop reordering remain out of scope.

### Latency charts

The private, session-protected dashboard route `/monitors/{id}/latency?period_hours=24` renders an embedded SVG p50/p95 bar chart and an accessible data table for 24, 168, 720, or 2160 hours (24 hours, 7 days, 30 days, or 90 days). It calls the same Storage summary as `GET /api/monitors/{id}/latency?period_hours=...`; no percentile is recalculated in JavaScript. Empty periods and single-sample/insufficient-data periods have explicit text states. A noscript message explains that no loading script is required because data is embedded in the server response.

Latency REST responses additively include `dns`, `connect`, `tls`, and `ttfb` objects when measured. Each contains `sample_count`, `p50_ms`, and `p95_ms`; missing phases are omitted rather than reported as zero. Detailed phases use raw successful checks only. Hourly aggregates contribute to total latency but do not retain phase timings. The chart omits missing phases and provides the same values in its keyboard-readable table.

The chart uses original server-generated SVG and embedded CSS, with no JavaScript, CDN, external stylesheet, Node build, or third-party plotting asset. Consequently, no additional bundled asset license is required; the original chart code is covered by the repository's [LICENSE](LICENSE).

### Notification chain tests

`POST /api/notifications/test` sends a real test message through every configured notification channel. To test one channel independently, add its name as a query parameter, for example `POST /api/notifications/test?channel=smtp`. Channel names are their configuration type (`webhook`, `discord`, `slack`, `ntfy`, `smtp`, or `telegram`); identical types are disambiguated in configuration order as `smtp:2`, `smtp:3`, and so on. The endpoint uses the same admin bearer authentication as the other API routes.

```bash
curl -X POST -H "Authorization: Bearer $ILLUIN_ADMIN_TOKEN" \
  http://127.0.0.1:8080/api/notifications/test

curl -X POST -H "Authorization: Bearer $ILLUIN_ADMIN_TOKEN" \
  'http://127.0.0.1:8080/api/notifications/test?channel=telegram'
```

The response contains one result per attempted channel, in configuration order:

```json
{
  "results": [
    { "channel": "smtp", "success": true },
    {
      "channel": "telegram",
      "success": false,
      "error": "Notification delivery failed"
    }
  ]
}
```

Partial failure still returns `200 OK` and does not prevent results from other channels. Error details are deliberately generic so webhook URLs, bot tokens, SMTP credentials, and raw provider responses cannot leak into API responses. Missing or invalid admin credentials return `401 Unauthorized` when admin authentication is configured. An unknown channel name returns `404 Not Found` before any message is sent.

Test alerts call only the notifiers: they do not create checks or incidents, change monitor state, increment notification counters, or create reminder schedules, and they do not alter real-incident deduplication. For troubleshooting, use the channel name and `success` field to identify the failing configuration, then check its provider credentials, destination, network connectivity, and the sanitized Illuin logs. These requests send actual test messages to the configured destinations; they do not simulate a down incident.

### Maintenance

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/maintenance` | List maintenance windows |
| `POST` | `/api/maintenance` | Create a maintenance window |
| `GET` | `/api/maintenance/{id}` | Get a maintenance window |
| `PUT` | `/api/maintenance/{id}` | Replace a maintenance window |
| `DELETE` | `/api/maintenance/{id}` | Delete a maintenance window and restore affected monitors if needed |

### Status pages

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/status-pages` | List pages and their ordered `monitor_ids` |
| `POST` | `/api/status-pages` | Create a page and its associations atomically |
| `GET` | `/api/status-pages/{id}` | Get a page and its ordered `monitor_ids` |
| `PUT` | `/api/status-pages/{id}` | Replace page details, publication state, and associations atomically |
| `DELETE` | `/api/status-pages/{id}` | Delete a page and cascade to its associations |

Create and update bodies have the same shape:

```json
{
  "name": "Production",
  "slug": "production",
  "description": "Current state of production services",
  "public": true,
  "monitor_ids": ["<first-monitor-id>", "<second-monitor-id>"]
}
```

`public` and `monitor_ids` default to `false` and `[]` when omitted. Unknown monitor IDs and duplicate associations return `400`, invalid fields return `400`, duplicate slugs return `409`, and unknown page IDs return `404`. These management endpoints require the admin Bearer token when configured; the anonymous HTML endpoint is `GET /status/{slug}`.

### Status

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/status` | Global status summary |
| `GET` | `/api/incidents` | List ongoing incidents |
| `GET` | `/api/incidents/{id}` | Get an incident, including acknowledgement and resolution fields |
| `POST` | `/api/incidents/{id}/acknowledge` | Acknowledge an ongoing incident idempotently |
| `GET` | `/healthz` | Liveness probe |
| `GET` | `/readyz` | Readiness probe |

## MCP

Illuin exposes a stateless Model Context Protocol server over Streamable HTTP at `POST /mcp`. Every request, including `initialize` and `tools/list`, requires a dedicated token:

```text
Authorization: Bearer <ILLUIN_MCP_TOKEN or ILLUIN_MCP_WRITE_TOKEN>
```

The admin API token is not accepted. If neither MCP token matches, MCP returns `401 Unauthorized`. `ILLUIN_MCP_TOKEN` is read-only; write tools require `ILLUIN_MCP_WRITE_TOKEN` and return `403 Forbidden` with the read-only token. Use long random tokens, keep them out of URLs and logs, and serve MCP over HTTPS.

Available read-only tools:

- `list_monitors`
- `get_monitor`
- `global_status`
- `list_incidents`
- `get_checks`
- `get_uptime`

Write tools available with `ILLUIN_MCP_WRITE_TOKEN`:

- `create_monitor`
- `update_monitor`
- `delete_monitor`
- `pause_monitor`
- `resume_monitor`
- `run_check`

MCP responses redact basic-auth credentials, custom headers, URL credentials, SQL usernames and `password_env` names, UDP payloads and expected responses, and matching secret values. Manual checks executed through MCP or REST outside maintenance use the same runtime and persist their results before responding. During maintenance, REST returns `409` and MCP returns a tool error without executing or persisting a check.

### OAuth2/OIDC

OAuth2 is enabled when `ILLUIN_MCP_OIDC_ISSUER`, `ILLUIN_MCP_OAUTH_AUDIENCE`, and `ILLUIN_MCP_OIDC_JWKS_URI` are all set. Illuin acts as an OAuth2 resource server: the external identity provider handles client registration, authorization, PKCE, consent, and token issuance.

```bash
export ILLUIN_MCP_OIDC_ISSUER="https://id.example.com"
export ILLUIN_MCP_OAUTH_AUDIENCE="https://illuin.example.com/mcp"
export ILLUIN_MCP_OIDC_JWKS_URI="https://id.example.com/jwks"
# Optional when the resource URL differs from the audience:
export ILLUIN_MCP_OAUTH_RESOURCE_URL="https://illuin.example.com/mcp"
```

Illuin accepts RS256 access tokens only and validates their signature, issuer, audience, expiration, and not-before claims. JWKS responses are cached for five minutes. ID tokens and tokens without an MCP scope are rejected.

- `mcp:read` allows read tools.
- `mcp:write` allows read and write tools.

Static MCP tokens can remain configured alongside OAuth2. Protected Resource Metadata is available at `GET /.well-known/oauth-protected-resource/mcp`, and 401/403 responses include the metadata URL and required scope. HTTPS is required except for loopback development URLs.

For a remote agent, set `ILLUIN_MCP_ALLOWED_HOSTS` to the comma-separated public Host values used to reach Illuin. The SDK rejects other Host values to prevent DNS-rebinding attacks. If the client sends an `Origin` header, set `ILLUIN_MCP_ALLOWED_ORIGINS` to the comma-separated allowed origins.

```bash
export ILLUIN_MCP_TOKEN="replace-with-a-long-random-read-token"
export ILLUIN_MCP_WRITE_TOKEN="replace-with-a-different-long-random-write-token"
export ILLUIN_MCP_ALLOWED_HOSTS="illuin.example.com"
export ILLUIN_MCP_ALLOWED_ORIGINS="https://agent.example.com"
```

The MCP endpoint uses the same server and port as the REST API and dashboard; no additional process or port is required.

## JSON backup and restore

`illuin backup export` writes a versioned, secret-free JSON snapshot of the supported SQLite state. `illuin backup restore` validates the complete file and restores it into an empty database in one SQLite transaction. The target is never overwritten: any application row in the target causes the restore to fail before insertion. Malformed JSON, unknown fields, invalid records or references, and unsupported `format_version` values are rejected; the CLI parses and validates the input before creating or migrating the target.

```bash
# Export an existing database (the export command does not create a missing DB)
illuin backup export --config /etc/illuin/illuin.toml \
  --database /var/lib/illuin/illuin.db --output /safe/illuin-backup.json

# Restore into a new, empty database path
illuin backup restore --config /etc/illuin/illuin.toml \
  --database /var/lib/illuin/restored.db --input /safe/illuin-backup.json
```

Format version `1` contains `settings`, `monitors`, `maintenance_windows`, `maintenance_states`, `status_pages`, `incidents`, `checks`, and `aggregates`. Monitor IDs, check IDs, incident/page/window IDs, timestamps, states, groups, tags, page associations and display order, maintenance settings, check timings, and hourly aggregates are preserved. Monitor intervals, timeouts, retries, enabled state, and other non-secret monitor settings are included. The `settings` object carries non-secret runtime values for retention days, reminder interval, server host, and server port; restored values are stored in `app_settings` and applied at startup, while explicit CLI flags and environment variables retain priority. Groups are represented by the existing monitor/maintenance group fields; there is no separate group table.

The format deliberately excludes users, sessions, password hashes, API tokens, push tokens, notification credentials, and notification-delivery history. Raw check errors, `CheckDetails.extra`, and incident messages are also omitted because they can contain URLs or credentials. HTTP basic-auth fields and all headers are omitted. HTTP URLs are exported without userinfo, query strings, or fragments; restore rejects credential-bearing URLs rather than silently accepting them. HTTP version extractors and expected versions are preserved, while observed version check-detail extras remain excluded. PostgreSQL/MySQL configuration retains the host, database, username, TLS flag, and `password_env` variable name, but never a password value. gRPC configuration retains the host, port, optional service name, and TLS flag as operational topology. NTP configuration retains the host, port, and maximum absolute offset threshold. JSON export is refused while any UDP monitor exists because its payload and expected response can contain credentials; JSON restore also rejects those fields. Use a protected stopped-service SQLite file copy for UDP disaster recovery. Consequently, this is a portable non-secret backup, not a byte-for-byte SQLite copy or a secret/session portability mechanism.

The TOML file is not rewritten. Database paths, admin tokens, and notification-channel definitions are not portable; notification channels and their credentials must be copied or reconfigured separately. Non-secret runtime settings present in the TOML are included in `settings` when they are not already stored in `app_settings`. After restoring, reconfigure required HTTP credentials/headers and notification secrets, restore the environment variables referenced by SQL `password_env` names, create the first owner with `illuin user add`, rotate push tokens and create new scoped API tokens as needed, then restart and run `illuin doctor` and `illuin check`. A restored database has no users and therefore starts in setup mode until an owner is created; do not expose it publicly before completing this step.

For operational disaster recovery, also keep a stopped-service SQLite file copy. For a portable verification round trip, export the restored database again and compare the two JSON documents; supported IDs, timestamps, associations, checks, and aggregates should match. Automatic cloud uploads, scheduled backups, non-empty-target overwrites, and Uptime Kuma import are out of scope.

## Environment diagnostics

`illuin doctor` runs read-only probes for common environment and deployment failures. It never runs migrations, never creates or rewrites the database, never sends notifications, and never rewrites the configuration. Each diagnostic reports `pass`, `fail`, or `skip` with an actionable message; the exit code is `0` when no required check fails, `1` when any check fails, and `2` for invalid invocation. `--json` emits a `checks` array with `name`, `status`, and `message`. Sensitive environment values, configuration secrets, and URL credentials are redacted from all output.

```bash
illuin doctor --config /etc/illuin/illuin.toml --database /var/lib/illuin/illuin.db
illuin doctor --json
```

| Diagnostic | Pass | Fail / Skip and remediation |
|------------|------|------------------------------|
| `configuration` | The config file exists and parses | `fail`: fix the reported TOML/validation errors and rerun. `skip`: no config file; built-in defaults will be used |
| `database` | The SQLite file opens read-only, passes `quick_check`, and has the schema | `fail`: invalid file (fix `database.path` or restore a backup), missing schema (start `illuin serve` once to migrate), corruption (restore a backup), or unreadable (check permissions). `skip`: the file does not exist yet; it is created on first start |
| `dns` | Every configured monitor hostname resolves (5s timeout each) | `fail`: check `/etc/resolv.conf`, the resolver, and the monitor hosts. `skip`: no hostnames configured |
| `ipv6` | Binding the IPv6 loopback succeeds | `fail`: check the host network configuration. `skip`: IPv6 is unavailable; IPv6 monitors and IPv6 binding will fail |
| `icmp` | `ping 127.0.0.1` succeeds (only required when ICMP monitors exist) | `fail`: install `iputils-ping`/`iputils` if `ping` is missing, or grant `sudo setcap cap_net_raw+ep <illuin-binary>`. `skip`: no ICMP monitors configured |
| `port` | The configured server `host`/`port` (flags, `ILLUIN_HOST`/`ILLUIN_PORT`, or config) can be bound | `fail`: stop the conflicting process or change `server.port`; for other bind errors check `server.host` and firewall rules |

Automatic repair, package installation, privilege escalation, and remote diagnostics are out of scope.

## CLI

Illuin ships as a single binary with built-in subcommands:

```bash
illuin              # Start the server (default)
illuin serve        # Start the server (explicit)
illuin backup export  # Export non-secret state to versioned JSON
illuin backup restore # Restore JSON into an empty database
illuin check        # Run selected monitors once (CI-friendly exit codes)
illuin doctor       # Diagnose environment and deployment issues
illuin install      # Install as a systemd service (Linux, requires root)
illuin upgrade      # Upgrade to the latest release (Linux, requires root)
illuin uninstall    # Remove the systemd service (Linux, requires root)
illuin --version    # Show version
illuin --help       # Show help
```

### `illuin serve`

Start the monitoring server. Options can be set via flags or environment variables:

```bash
illuin serve --host 0.0.0.0 --port 8080 --database /var/lib/illuin/illuin.db
```

| Flag | Environment Variable | Default |
|------|---------------------|---------|
| `--host` | `ILLUIN_HOST` | `127.0.0.1` |
| `--port` | `ILLUIN_PORT` | `8080` |
| `--database` | `ILLUIN_DATABASE` | `illuin.db` |
| `--config` | — | `illuin.toml` |

### `illuin install` (Linux)

Install Illuin as a systemd service. Must be run as root:

```bash
sudo illuin install
```

This command:
- Copies the binary to `/usr/local/bin/illuin`
- Creates a system user `illuin`
- Creates config directory `/etc/illuin/` with a default `illuin.toml`
- Creates data directory `/var/lib/illuin/`
- Grants `CAP_NET_RAW` capability for ICMP ping
- Installs a hardened systemd service at `/etc/systemd/system/illuin.service`

Options:

```bash
sudo illuin install --install-dir /usr/local/bin \
                    --config-dir /etc/illuin \
                    --state-dir /var/lib/illuin \
                    --no-service \
                    --no-user \
                    --no-capabilities
```

After installation:

```bash
sudo systemctl enable --now illuin
```

### `illuin upgrade` (Linux)

Upgrade to the latest GitHub release for your architecture. Must be run as root:

```bash
sudo illuin upgrade
```

This command:
- Detects your architecture (x86_64 or aarch64)
- Fetches the latest release from GitHub
- Downloads the correct binary
- Stops the service, backs up the old binary, installs the new one
- Re-applies capabilities and restarts the service

Options:

```bash
sudo illuin upgrade --version v0.2.0   # Upgrade to a specific version
sudo illuin upgrade --no-restart        # Don't restart the service
```

### `illuin uninstall` (Linux)

Remove the Illuin service and binary. Must be run as root:

```bash
sudo illuin uninstall          # Keep config and data
sudo illuin uninstall --purge  # Also remove config, data, and user
sudo illuin uninstall --yes    # Skip confirmation prompt
```

## Installation

### Linux

#### Using the CLI (recommended)

```bash
# Download the binary first
curl -L https://github.com/damienmillet/illuin/releases/latest/download/illuin-x86_64-unknown-linux-musl -o illuin
chmod +x illuin

# Install as a service
sudo ./illuin install
sudo systemctl enable --now illuin
```

#### Automated install script

```bash
curl -fsSL https://raw.githubusercontent.com/damienmillet/illuin/main/deploy/install.sh | sh
```

This script:
- Downloads the correct binary for your architecture (x86_64 or aarch64)
- Installs to `/usr/local/bin/illuin`
- Creates config at `/etc/illuin/illuin.toml`
- Generates `/etc/illuin/illuin.env` with random admin and MCP tokens
- Creates data directory at `/var/lib/illuin/`
- Creates a system user `illuin`
- Downloads the systemd unit from the same selected release and reloads systemd when `/etc/systemd/system` exists
- Grants `CAP_NET_RAW` for ICMP ping

Set `ILLUIN_VERSION` in the `sh` environment to pin both downloads to one release. The script prints the `systemctl enable --now illuin` command but does not enable or start the service itself.

#### Manual install (systemd)

```bash
sudo cp illuin /usr/local/bin/
sudo cp deploy/illuin.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now illuin
```

**File paths (Linux):**

| Purpose | Path |
|---------|------|
| Binary | `/usr/local/bin/illuin` |
| Config | `/etc/illuin/illuin.toml` |
| Environment file (optional) | `/etc/illuin/illuin.env` |
| Data (SQLite) | `/var/lib/illuin/illuin.db` |
| Service | `/etc/systemd/system/illuin.service` |

`illuin install` and `deploy/install.sh` generate `/etc/illuin/illuin.env` with random `ILLUIN_ADMIN_TOKEN`, `ILLUIN_MCP_TOKEN` and `ILLUIN_MCP_WRITE_TOKEN` values (permissions `0600`, existing file never overwritten). The systemd service loads this file if present (the `-` prefix makes it optional). After editing it manually, reload and restart:

```bash
sudo systemctl daemon-reload
sudo systemctl restart illuin
```

#### ICMP ping privileges (Linux)

For ICMP monitoring, grant raw socket capabilities:

```bash
sudo setcap cap_net_raw+ep /usr/local/bin/illuin
```

### macOS

macOS does not use systemd. Run Illuin manually or create a `launchd` service.

**File paths (macOS):**

| Purpose | Path |
|---------|------|
| Binary | `/usr/local/bin/illuin` (or `~/bin/illuin`) |
| Config | `./illuin.toml` (or `~/.illuin/illuin.toml`) |
| Data (SQLite) | `./illuin.db` (or `~/.illuin/illuin.db`) |

#### ICMP ping privileges (macOS)

On macOS, ICMP raw sockets require running as root:

```bash
sudo ./illuin
```

Or grant permission via a launchd service running as root. The `setcap` command is Linux-only and does not exist on macOS.

## Building from Source

```bash
git clone https://github.com/damienmillet/illuin
cd illuin
cargo build --release
```

The binary will be at `target/release/illuin`.

### Static musl build (Linux only)

For a fully static binary on Linux:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

> **Note:** Static musl builds are only available for Linux. macOS binaries are dynamically linked against the system libraries.

## CI

The CI pipeline runs on every pull request to `main` and includes:

| Job | Description |
|-----|-------------|
| **Check** | `cargo fmt --check`, `cargo clippy` (with `-D warnings`), `cargo build --all-targets`, `cargo test --workspace` |
| **M0 Acceptance** | Builds the static release binary and verifies every M0 behavior and performance threshold on loopback |
| **M1 Acceptance** | Verifies the complete M1 catalog, critical process scenarios, and all M0 regressions on loopback |
| **Security Audit** | `cargo audit` for known vulnerabilities |
| **musl Check** | Verifies the project compiles for `x86_64-unknown-linux-musl` target |

Run the complete M0 verification locally on Linux x86_64 with the [acceptance guide](docs/m0-acceptance.md):

```bash
python3 scripts/verify_m0_acceptance.py
```

Run the complete M1 catalog and M0 regression verification with the [M1 acceptance guide](docs/m1-acceptance.md):

```bash
python3 scripts/verify_m1_acceptance.py
```

## Releases

Releases are automated via [release-please](https://github.com/googleapis/release-please). Merging conventional commits (`feat:`, `fix:`, etc.) into `main` triggers a release PR. When merged, the release workflow builds binaries for:

| Platform | Target | Asset Name | Linking |
|----------|--------|------------|---------|
| Linux x86_64 | `x86_64-unknown-linux-musl` | `illuin-x86_64-unknown-linux-musl` | Static (musl) |
| Linux ARM64 (RPi 5) | `aarch64-unknown-linux-musl` | `illuin-aarch64-unknown-linux-musl` | Static (musl) |
| macOS Apple Silicon | `aarch64-apple-darwin` | `illuin-aarch64-apple-darwin` | Dynamic |
| Windows x86_64 | `x86_64-pc-windows-msvc` | `illuin-x86_64-pc-windows-msvc.exe` | Native (MSVC) |

## Architecture

```
┌─────────────┐     ┌──────────────┐     ┌─────────────┐
│   Scheduler  │────▶│   Checkers   │────▶│ State Machine│
└─────────────┘     └──────────────┘     └──────┬──────┘
                                                │
                    ┌──────────────┐            │
                    │ Notifications │◀───────────┤
                    └──────────────┘            │
                                                ▼
                    ┌──────────────┐     ┌─────────────┐
                    │  REST API    │────▶│   Storage    │
                    │  Dashboard   │     │  (SQLite)    │
                    └──────────────┘     └─────────────┘
```

## License

MIT — see [LICENSE](LICENSE). Third-party runtime assets and their licenses are listed in [THIRD_PARTY_NOTICES.md](web/assets/THIRD_PARTY_NOTICES.md).

## Name Origin

**Affiliation notice:** Illuin is an independent uptime-monitoring project and is **not affiliated with ILLUIN Technology**, the French document-AI company, or its ColPali/ColQwen projects.

Illuin is the Lamp of the North of the Valar (The Silmarillion). With Ormal, the Lamp of the South, it lit the world in the Spring of Arda before the Trees.

The pun: "ill" in English means "sick" — Illuin knows when your services are ill.
