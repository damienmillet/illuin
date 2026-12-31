# Changelog

All notable changes to Illuin will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.8](https://github.com/damienmillet/illuin/compare/v0.1.7...v0.1.8) (2026-12-31)


### Features

* generate environment file with random tokens on install ([#81](https://github.com/damienmillet/illuin/issues/81)) ([8ba4ea6](https://github.com/damienmillet/illuin/commit/8ba4ea649dbff3f761d68ebbeef8b19d66990c70))

## [0.1.7](https://github.com/damienmillet/illuin/compare/v0.1.6...v0.1.7) (2026-12-31)


### Features

* add OAuth2 OIDC support for MCP ([#78](https://github.com/damienmillet/illuin/issues/78)) ([93e1fec](https://github.com/damienmillet/illuin/commit/93e1fec2a151cbef53d68cbb4fd4bdc3afb9e6fa)), refs [#72](https://github.com/damienmillet/illuin/issues/72)
* add read-only MCP server ([#73](https://github.com/damienmillet/illuin/issues/73)) ([5682b1b](https://github.com/damienmillet/illuin/commit/5682b1b1541ab482c48ddfcfc2f8545851dc264e)), refs [#70](https://github.com/damienmillet/illuin/issues/70)
* add scoped MCP write tools ([#77](https://github.com/damienmillet/illuin/issues/77)) ([6ac76ac](https://github.com/damienmillet/illuin/commit/6ac76ac445c9b899e413235a04f430dca60e3ae3)), refs [#71](https://github.com/damienmillet/illuin/issues/71)


### Bug Fixes

* make downloaded upgrade binary executable ([#76](https://github.com/damienmillet/illuin/issues/76)) ([12d1473](https://github.com/damienmillet/illuin/commit/12d1473197cac41be371b75e49fdac0712e88437))

## [0.1.6](https://github.com/damienmillet/illuin/compare/v0.1.5...v0.1.6) (2026-12-31)


### Bug Fixes

* handle 404 for unknown routes with JSON/HTML fallback ([#68](https://github.com/damienmillet/illuin/issues/68)) ([a6150e5](https://github.com/damienmillet/illuin/commit/a6150e5927253b6c0b4b285b2550abd9311a16b3))
* load TOML configuration at startup ([#69](https://github.com/damienmillet/illuin/issues/69)) ([982d4d8](https://github.com/damienmillet/illuin/commit/982d4d8f955e3d97afcf9f5be72a6fadd5dad1b9))


### Documentation

* add logo icon to README ([#64](https://github.com/damienmillet/illuin/issues/64)) ([26185c1](https://github.com/damienmillet/illuin/commit/26185c1353f2e59597f6572049610dfa9ff913e4))

## [0.1.5](https://github.com/damienmillet/illuin/compare/v0.1.4...v0.1.5) (2026-12-31)


### Bug Fixes

* **ci:** replace musl.cc download with cross for musl release builds ([#62](https://github.com/damienmillet/illuin/issues/62)) ([5a4f380](https://github.com/damienmillet/illuin/commit/5a4f3806a39052c061b13a7cfb40ffa441e5e313)), refs [#61](https://github.com/damienmillet/illuin/issues/61)

## [0.1.4](https://github.com/damienmillet/illuin/compare/v0.1.3...v0.1.4) (2026-12-31)


### Bug Fixes

* rename release binaries before upload ([#60](https://github.com/damienmillet/illuin/issues/60)) ([cd949ff](https://github.com/damienmillet/illuin/commit/cd949ffbe42c5edef714d2a3368f148fafdcc170)), refs [#58](https://github.com/damienmillet/illuin/issues/58)


### Documentation

* remove ILLUIN Technology disclaimer from README ([#59](https://github.com/damienmillet/illuin/issues/59)) ([fd33caf](https://github.com/damienmillet/illuin/commit/fd33caf9ef0b3aacb6e0fc10f3163a1025c36f59))
* translate changelog entries into English ([#56](https://github.com/damienmillet/illuin/issues/56)) ([2e8a112](https://github.com/damienmillet/illuin/commit/2e8a1127e91124ab2782475d8a0ee1fb0cecab7b))

## [0.1.3](https://github.com/damienmillet/illuin/compare/v0.1.2...v0.1.3) (2026-12-31)


### Features

* ajouter la variante icône du logo Illuin ([#51](https://github.com/damienmillet/illuin/issues/51)) ([f4a4fc1](https://github.com/damienmillet/illuin/commit/f4a4fc12d246e353b57569e0ba36c343bbce640b))


### Bug Fixes

* automatiser la CI des PR Release Please ([#54](https://github.com/damienmillet/illuin/issues/54)) ([f6e4ba9](https://github.com/damienmillet/illuin/commit/f6e4ba93b5f5deb81c655159196bb09539d415c2))

## [0.1.2](https://github.com/damienmillet/illuin/compare/v0.1.1...v0.1.2) (2026-12-31)


### Features

* add the Illuin SVG logo ([#48](https://github.com/damienmillet/illuin/issues/48)) ([ff1a477](https://github.com/damienmillet/illuin/commit/ff1a477dd3d8ad11373ccdab1076da59342b0c21))

## [0.1.1](https://github.com/damienmillet/illuin/compare/v0.1.0...v0.1.1) (2026-12-31)


### Features

* add CLI subcommands for install, upgrade, uninstall, and serve ([#40](https://github.com/damienmillet/illuin/issues/40)) ([6dd7b41](https://github.com/damienmillet/illuin/commit/6dd7b413ab7b9763382ce2fae1854b09eae949d7))


### Bug Fixes

* use jsonpath instead of field for TOML extra-file ([#43](https://github.com/damienmillet/illuin/issues/43)) ([017947a](https://github.com/damienmillet/illuin/commit/017947a8d0436af0cb5f9bec13341ba43599344b)), refs [#41](https://github.com/damienmillet/illuin/issues/41)
* use simple strategy for release-please with Cargo workspace ([#42](https://github.com/damienmillet/illuin/issues/42)) ([ba35918](https://github.com/damienmillet/illuin/commit/ba35918365162da72eeb9ca26220822977db6db2)), refs [#41](https://github.com/damienmillet/illuin/issues/41)


### Documentation

* clarify deployment paths and platform support (Linux vs macOS) ([#39](https://github.com/damienmillet/illuin/issues/39)) ([df4b5cb](https://github.com/damienmillet/illuin/commit/df4b5cb38bbd92f99f3bdaf998512d027e301c5f)), refs [#38](https://github.com/damienmillet/illuin/issues/38)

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
