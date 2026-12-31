# Product Requirements Document — Self-hosted Uptime Monitor in Rust

**Code name:** Illuin · **Status:** v1.0 (finalized) · **Date:** December 30, 2026

---

## 1. Context and Objectives

Build a self-hosted uptime monitor and status pages in Rust, as an alternative to Uptime Kuma, building on the analysis of existing Rust competitors (Uptimepage, uptimefish, hora, UptimePulse, uptimer, Keepup, Pingwarden, kuma-rs, Vigil) and references (Uptime Kuma, Gatus).

**Key objectives:**

- **A single static binary, no container** (locked decision: no Docker): musl target on Linux, deployment = copy the binary and run it. Target RAM footprint < 15 MB under nominal load (references: UptimePulse ~11 MB, Pingwarden ~5 MiB, kuma-rs < 5 MB claimed).
- **Zero required external dependency** at startup: embedded database, assets compiled into the binary (rust-embed or include).
- **Reliability before features**: anti-false-positives, deduplicated alerts, no crash on invalid config.
- **Everything controllable via API**: every dashboard action must have its documented REST endpoint.
- **Optional config as code**: monitor definitions in TOML/YAML versionable in Git, as a complement (not a replacement) to the dashboard.

## 2. Scope

**Included:** active monitoring (outbound probes), passive monitoring (push/heartbeat), incidents, notifications, public status page, REST API, multi-account authentication.

**Excluded (v1):** on-call with complex escalations, server metric monitoring (CPU/RAM, Checkmk/Zabbix style), third-party status aggregation (StatusGator style), full browser monitoring (Playwright).

## 3. Feature Catalog (union of competitors)

Each feature is traced back to its competing origin and prioritized by milestone (M0 = MVP ~2 weeks, M1 = ~2 months, M2 = later).

### 3.1 Monitor Types

| Feature | Existing in | Milestone |
|---|---|---|
| HTTP/HTTPS: status code, keyword, inversion, redirects, Basic auth | Kuma, all | M0 |
| HTTP with JSON assertion (`json_path` + comparison operators) | UptimePulse, Pingwarden, uptimefish | M0 |
| TCP: open port, banner reading | Kuma, uptimer, kuma-rs | M0 |
| ICMP ping (multi-packet, jitter tolerance) | UptimePulse, uptimer, Pingwarden | M0 |
| Push / heartbeat (inbound ping from a cron) | Kuma, hora, Pingwarden, Uptimepage | M1 |
| DNS: resolution, expected record | Pingwarden, uptimefish | M1 |
| TLS certificates: expiration (configurable alert, e.g. 21 days) | hora, Pingwarden, Kuma | M1 |
| STARTTLS: SMTP, IMAP, POP, FTP, PostgreSQL, LDAP | Pingwarden (unique) | M2 |
| PostgreSQL / MySQL-MariaDB: connection + simple query | Pingwarden | M2 |
| UDP with explicit semantics | Pingwarden | M2 |
| gRPC (health check) | uptimer | M2 |
| NTP (clock drift) | Pingwarden | M2 |
| Service version tracking (returned vs known version) | uptimer (unique) | M2 |
| Browser login flow (supervised login flow) | Uptimepage (unique) | out of scope |
| Docker container health | Checkmate (Go/TS ref.) | out of scope |
| Multi-region probes (remote agents) | Uptimepage, uptimefish (preview) | M2 |

### 3.2 Check Scheduling and Reliability

| Feature | Existing in | Milestone |
|---|---|---|
| Interval per monitor (1 s to 24 h, default 60 s) | all | M0 |
| Retries with failure threshold before incident (e.g. 3 failures) | UptimePulse, Kuma | M0 |
| Check staggering (anti "thundering herd") | UptimePulse | M0 |
| Timeout per monitor | all | M0 |
| Detailed latency: DNS / connect / TLS / TTFB separated | Uptimepage (unique) | M1 |
| p50/p95 percentiles per monitor | kuma-rs, Uptimepage | M1 |
| Timezones per monitor and per schedule (clock jumps handled) | hora | M1 |
| Manual "run now" checks via API | Pingwarden, uptimefish | M0 |

### 3.3 States, Incidents and History

| Feature | Existing in | Milestone |
|---|---|---|
| State machine Up / Down (+ Degraded, Maintenance) | Kuma, Keepup, Pingwarden | M0 |
| Incident log with root cause (timeout, DNS, refusal, SSL, HTTP code) | hypeup (unique), all | M0 |
| Uptime 24 h / 7 d / 30 d / 90 d calculated on incidents (exact after purge) | hypeup, uptimer | M0 |
| Incident acknowledgement (stops reminders) | Pingwarden | M1 |
| Silence / pause a monitor without touching config | Pingwarden, uptimefish | M1 |
| Scheduled maintenance windows (start/end, recurrence, timezone) | Keepup, uptimefish, Kuma | M1 |
| History retained with aggregates + configurable retention | hora, Uptimepage | M0 |
| Reminders during prolonged down + recovery notification | Kuma, Pingwarden | M1 |

### 3.4 Notifications

| Feature | Existing in | Milestone |
|---|---|---|
| Generic webhook (JSON) | all | M0 |
| Discord, Slack | uptimer, kuma-rs, all | M0 |
| ntfy | Pingwarden, uptimefish | M0 |
| Email (SMTP) | uptimer, uptimefish | M1 |
| Telegram | hora, UptimePulse, uptimefish | M1 |
| Microsoft Teams, Pushover | uptimefish | M2 |
| Deduplication: no re-notification while down, single recovery notification | hypeup, all | M0 |
| Notification chain test before the first incident ("test-alert") | hora (unique) | M1 |
| Daily / weekly digest | hora | M2 |
| On-call with escalations and substitutes | Uptimepage (unique) | out of scope v1 |

### 3.5 Public Status Pages

| Feature | Existing in | Milestone |
|---|---|---|
| Public page per monitor group, up/down display, uptime % | Kuma, Keepup, hora | M1 |
| Fine timeline (90 bars/24 h) | UptimePulse, kuma-rs | M1 |
| Light/dark themes (+ OLED, auto per OS) | Keepup (4 themes) | M1 |
| Embeddable SVG badges (`/badge/{id}.svg`) | Keepup, kuma-rs, hora | M1 |
| Email subscribers to the page (confirmed opt-in) | Uptimepage, uptimefish | M2 |
| RSS feed | Kuma | M2 |
| Maintenance badges and distinct degraded statuses | Keepup | M2 |

**Decision (Dec 30, 2026):** the data schema supports **multiple pages per group from M0** (`status_pages` table + monitors/pages association), the page editing UI arrives in M1; in M0 a single public page is exposed.

### 3.6 Dashboard (private interface)

| Feature | Existing in | Milestone |
|---|---|---|
| Monitor list with real-time status, refresh < 10 s | all | M0 |
| Full CRUD via UI: create, edit, pause, delete (locked decision: clickable dashboard from M0) | Kuma, uptimefish | M0 |
| Monitor groups, search, filter by status | Keepup, hypeup | M1 |
| Drag & drop reordering | UptimePulse | M2 |
| Latency charts (uPlot or equivalent, no SPA) | uptimefish, Uptimepage | M1 |
| Heatmap by hour | hora | M2 |
| Automatic dark mode | uptimer, Keepup | M1 |

**Principle: server-rendered UI (Askama or Maud + HTMX), no SPA framework**, assets embedded in the binary (uptimefish/hora model).

### 3.7 Configuration and API

| Feature | Existing in | Milestone |
|---|---|---|
| Full TOML/YAML config (monitors, groups, notifications) | Pingwarden, hora, uptimer | M0 |
| Startup validation: refuse to start on invalid config with error list | uptimer (unique) | M0 |
| Import from an Uptime Kuma backup | hora (unique) | M1 |
| Full REST API: everything the dashboard does (monitor CRUD, pauses, manual checks) | uptimefish, Uptimepage | M0 |
| API tokens with scopes (read-only possible) | uptimefish | M1 |
| Admin Bearer token auth | Pingwarden | M0 |
| OpenID Connect / OAuth2 | Pingwarden (in progress), Uptimepage (MCP) | M2 |
| Badges + metrics exposed in JSON | hora | M1 |
| One-shot CI: `check` command-line, non-zero exit code if down | kuma-rs (unique) | M1 |
| Doctor: environment diagnostic (IPv6, ICMP socket, DNS, port, database) | hora (unique) | M1 |
| Terraform provider | Uptimepage (unique) | out of scope v1 |
| MCP server: read-only tools with dedicated bearer token | Uptimepage (unique) | M1 |
| MCP server: scoped write tools and manual checks | Uptimepage (unique) | M1 |
| MCP server: OAuth2/OIDC resource-server support | Uptimepage (unique) | M2 |

### 3.8 Accounts and Roles

| Feature | Existing in | Milestone |
|---|---|---|
| owner / admin / viewer roles | uptimefish | M1 |
| Browser sessions + MFA | Kuma, uptimefish | M2 |
| Multi-account (each account sees its monitors) | hypeup (unique) | M2 |

### 3.9 Architecture, Deployment and Ops

| Feature | Existing in | Milestone |
|---|---|---|
| Single static binary (musl), embedded migrations | all | M0 |
| Direct execution, **no container image** (locked decision: no Docker) | — | M0 |
| Hardened systemd unit, primary deployment mode | uptimefish | M0 |
| `/healthz` and `/readyz`, structured text or JSON logs | uptimefish | M0 |
| Installation script (`curl … | sh`) | hora, uptimer | M1 |
| "Push" agent to probe a private network without exposing it | uptimefish (preview), Uptimepage | M2 |
| High availability: instances sharing the database, leader election where only the leader runs checks | Pingwarden (unique) | M2 |
| Backup/export JSON, restore | Kuma, Uptimepage | M1 |
| Multi-platform binaries: Linux amd64/arm64 (musl), macOS aarch64, Windows | UptimePulse, uptimer | M0 |

### 3.10 Performance Targets (competitor references)

| Metric | Target | Competitor Reference |
|---|---|---|
| RAM in production (50 monitors/60 s) | < 15 MB | UptimePulse ~11 MB, Pingwarden ~5 MiB |
| Binary size | < 25 MB | Uptimepage 23 MB (with everything), uptimer 3 MB |
| Cold start | < 2 s | — |
| DB writes | SQLite WAL, batches, hourly aggregates | hora, UptimePulse |
| Continuous bench (beyond 10k monitors) | not required v1 | Uptimepage 130k checks/s |

## 4. Decision to Make: SQLite or PostgreSQL?

### 4.1 Comparison

| Criterion | SQLite (WAL) | PostgreSQL |
|---|---|---|
| Deployment | No dependency, one file to back up | One more service to operate, patch, monitor |
| Fit for write load | More than sufficient: 50 monitors × 1 check/60 s = ~72k rows/day, trivial in WAL | Overkill for a single instance |
| Concurrency | Single writer (sufficient: single process) | Multi-writer, useful if multiple instances |
| High availability (leader election, shared database) | Not cleanly possible | Required (Pingwarden's choice) |
| Heavy time-series type (millions of points, real-time dashboards) | Good up to a few million rows with aggregates | Better, but ClickHouse would be the real choice (Uptimepage) |
| Advanced queries, search | Limited (no rich full-text, partial JSON) | Complete |
| Backup | file copy + JSON export | pg_dump, heavier |
| Competitor sentiment | Kuma, hora, uptimer, Keepup, UptimePulse | Pingwarden (for HA), uptimefish and Uptimepage (both) |

### 4.2 Analysis

1. **The decisive factor is not load, it's deployment architecture.** A single monitoring instance writes very little: SQLite in WAL mode absorbs the target usage without effort. Postgres only justifies itself if you want high availability (multiple instances, leader election, like Pingwarden) or highly concurrent dashboards.
2. **The product promise "one binary, zero dependency" mandates SQLite by default.** This is also what Uptime Kuma itself uses: the Kuma experience doesn't prove Postgres is needed, it proves SQLite is sufficient for this product.
3. **The risk to avoid: locking yourself in.** Writing SQL directly against rusqlite everywhere makes Postgres migration painful (types, upserts, JSON).

### 4.3 Locked Decision (Dec 30, 2026)

**Decision: SQLite**, confirmed by the deployment target (single VPS, no multi-instance at start).

- **M0/M1: SQLite (rusqlite, WAL mode), embedded**, a single file, migrations run at startup.
- **Access layer via a `Storage` trait** (uptimefish model: "trait + sqlite and postgres backends"), queries written in a portable dialect, migrations kept compatible from the start. This is not an option: it's the condition for the M2 Postgres promise to remain achievable without rewriting.
- **M2: optional PostgreSQL backend**, activated by configuration, required only for HA mode (leader election on `lease` table). Since the product is public, this option has real value for adopters deploying in clusters, even if our own deployment remains a single VPS.
- **Position on ClickHouse: out of scope.** Uptimepage uses it for its volumes; our target doesn't need it.

**Documented switchover criterion (for public docs):** we migrate to Postgres the day we want either multiple active instances, or > 500 monitors with > 1 year retention, or high-traffic status pages reading directly from the database.

## 5. Technical Stack

| Component | Choice | Alternative |
|---|---|---|
| Async runtime | tokio | — |
| HTTP client | reqwest + rustls | hyper direct (separate DNS/connect/TLS/TTFB measurement) |
| DNS | hickory-dns | trust-dns |
| Web server / API | axum | actix-web |
| Templates | Askama (compile-time) | Maud |
| UI interactivity | HTMX + uPlot embedded (vendoring, uptimefish model) | — |
| SQLite | rusqlite + WAL | sqlx (see decision 4.3) |
| Email | lettre | — |
| Dates/timezones | jiff | chrono-tz |
| UI i18n | rust-i18n (embedded YAML translations) — decision: infra wired from M0, English at launch | fluent-rs |
| Config | serde + TOML, structured validation | — |
| Internal observability | tracing + tracing-subscriber (JSON) | — |
| Embedded TLS | rustls + **ring** (simple static cross-compilation, no CMake required) | aws-lc-rs (harder, but requires a C toolchain) |

**Proposed cargo workspace (uptimefish/hora model):** `core` (model, scheduler, state machine), `checker` (probes), `notify` (channels), `storage` (trait + backends), `web` (API + dashboard + status page), `server` (binary).

### 5.1 Open Source Distribution (locked decision: public product, MIT license)

- **GitHub Actions CI from M0:** build, tests, clippy, `cargo-audit` on every PR (uptimefish model).
- **Public releases:** static binaries Linux amd64/arm64 (musl), macOS aarch64, Windows. **No container image** (locked decision); if the community publishes one, it will remain unofficial.
- **README with badges** (CI, license, version), screenshots, quick start in 3 commands.
- **CHANGELOG, CONTRIBUTING, public roadmap (GitHub milestones)** from the first release.
- **User documentation**: static site (hora/docs model, Starlight or equivalent) targeted M1, README alone sufficient in M0.

## 6. Milestones

| Milestone | Content | Estimated Duration |
|---|---|---|
| **M0 — MVP** | HTTP/TCP/ICMP, TOML + UI, states + incidents, SQLite WAL, full REST API, **full clickable dashboard (CRUD)**, webhook Discord/Slack/ntfy alerts, anti-false-positives, static binary + systemd unit, CI + first public release | 3 to 4 weeks |
| **M1 — Adoptable** | Push/heartbeat, DNS, TLS expiration, email/Telegram, public status page + SVG badges, maintenance, roles, Kuma import, aggregates + retention, `/healthz`, doctor, CLI `check`, read-only MCP + scoped MCP writes | 2 months |
| **M2 — Team** | Pingwarden-style advanced checks (STARTTLS, DB, UDP, gRPC, NTP), OIDC + MCP OAuth2/OIDC resource-server support, status subscribers, remote agents, Postgres backend + HA | 3 months and beyond |

## 7. Acceptance Criteria (M0)

1. The static binary starts by simple execution (`./illuin`) on a clean system, with no system dependency or container; `/healthz` responds; resident RAM < 20 MB with 20 monitors at 60 s.
2. A simulated down with `retries = 3` only creates an incident on the 3rd failure, sends exactly one notification, and a recovery notification on return.
3. An invalid TOML config refuses startup and lists each error with the relevant line.
4. Every dashboard action (create, edit, pause, run a check) is replayable via `curl` on the documented API.
5. Brutal process restart: zero history loss, schedule resumption without double-notification.
6. Backup/restore by SQLite file copy + JSON export verified.

## 8. Identified Risks

| Risk | Impact | Mitigation |
|---|---|---|
| SQLite→Postgres port postponed then blocking | M2 HA impossible | `Storage` trait + portable dialect from M0, parity test |
| False positives on unstable network | Loss of trust, ignored alerts | Retries per monitor, thresholds, daily digest |
| ICMP without privileges | Ping checks impossible as normal user | `setcap cap_net_raw+ep ./illuin` documented (simpler outside container) + TCP fallback |
| Notification channel proliferation | Maintenance burden | Simple plugin (HTTP webhook payload), native channels limited to 5 |
| Loss of motivation after M0 (classic) | Project abandoned like most | M0 targeted small and usable in prod from the first week |
| Concurrency bugs (checks/DB writes) | Corruption, phantom incidents | Single writer (mpsc channel to the storage writer), parser fuzzing (hora model) |
| Community load from publication (issues, PRs, questions) | Dev time drift | Docs + CONTRIBUTING from M0, public roadmap, deliberately small M0 scope |

## 9. Locked Decisions and Remaining Questions

**Locked on December 30, 2026:**

| Topic | Decision |
|---|---|
| Usage | Public open source product (not a simple internal tool) |
| Deployment | Single VPS → **SQLite** (section 4.3); Postgres/HA as M2 option for cluster adopters |
| Interface | **Full clickable dashboard from M0** (CRUD via UI), in addition to TOML and API |
| License | **MIT** |
| Status pages | Multi-page per group schema from M0, editing UI in M1 |
| i18n | Infra wired from M0 (rust-i18n), English at launch, French later |
| Hosted offering | Out of v1, door left open: all state in database, no filesystem dependency outside DB |
| Product name | **Illuin** (section 10) |
| Containers | **No Docker**: static binary executed directly, systemd as primary deployment |

**Still to decide:**

1. Languages embedded at launch: English only, or English + French from the start.
2. Final review of M0 scope before starting development.

## 10. Product Name: Illuin (locked decision)

**Decision: Illuin**, the Lamp of the North of the Valar (The Silmarillion). With Ormal, the Lamp of the South, it lit the world in the Spring of Arda before the Trees: a beacon watching over the world, from its fall was born the sea of Helcar.

**Why this name:**

- **The pun is the real argument**: "ill" in English means "sick", and Illuin warns precisely when your services become ill. Natural tagline: *« Illuin knows when your services are ill. »*
- Short (6 letters), pronounceable in French and English ("il-lu-in"), binary `illuin`, crate `illuin`, repo `illuin`.
- Assumed Tolkien territory, consistent with self-hosted culture.

**Known and accepted collision (decision of Dec 30, 2026):** ILLUIN Technology, French AI company (ColPali/ColQwen models, GitHub org `illuin-tech`). Different field of activity (monitoring vs document AI), confusion risk deemed acceptable. To be documented in the README ("not affiliated with ILLUIN Technology" notice).

**Checks to perform at creation (not verifiable from the current environment):**

1. Availability of the `illuin` crate on crates.io (otherwise `illuin-monitor`).
2. Availability of the `illuin` GitHub repository (the `illuin-tech` org is taken; the name alone probably available).
3. Domains: `illuin.dev`, `illuin.io`, `illuin.sh`.
