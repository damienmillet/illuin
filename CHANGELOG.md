# Changelog

All notable changes to Illuin will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — Unreleased

### Added
- Initial project scaffolding with Cargo workspace (6 crates)
- CI pipeline: fmt, clippy, build, test, cargo-audit, musl static build
- Core domain model: Monitor, CheckResult, Incident, State machine
- Storage layer: Storage trait + SQLite backend (WAL mode)
- TOML configuration with validation
- HTTP/HTTPS checker: status code, keyword, JSON path assertions
- TCP checker: port check with banner reading
- ICMP checker: multi-packet ping with loss tolerance
- Scheduler: periodic execution with staggering and graceful shutdown
- State machine: Up/Down transitions with retry thresholds
- Notification system: webhook, Discord, Slack, ntfy with deduplication
- REST API: monitor CRUD, pause/resume, manual checks, status
- Health endpoints: /healthz, /readyz
- Server-rendered dashboard with HTMX and dark mode
- systemd service unit with hardening
- Installation script
- README, CONTRIBUTING, CHANGELOG

[0.1.0]: https://github.com/damienmillet/illuin/releases/tag/v0.1.0
