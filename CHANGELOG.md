# Changelog

All notable changes to Illuin will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.11](https://github.com/damienmillet/illuin/compare/v0.1.10...v0.1.11) (2027-01-02)


### Features

* add HTTP service version tracking ([#168](https://github.com/damienmillet/illuin/issues/168)) ([#188](https://github.com/damienmillet/illuin/issues/188)) ([609217b](https://github.com/damienmillet/illuin/commit/609217b99902af692ed235fd22b06fa2bd0d8ef7))
* add NTP clock-drift monitors ([#167](https://github.com/damienmillet/illuin/issues/167)) ([#186](https://github.com/damienmillet/illuin/issues/186)) ([7dcd5be](https://github.com/damienmillet/illuin/commit/7dcd5be105107593b3cc9107757238b5f77368a9))

## [0.1.10](https://github.com/damienmillet/illuin/compare/v0.1.9...v0.1.10) (2027-01-02)


### Features

* add gRPC health monitors ([#166](https://github.com/damienmillet/illuin/issues/166)) ([#185](https://github.com/damienmillet/illuin/issues/185)) ([ee11b7f](https://github.com/damienmillet/illuin/commit/ee11b7fa38f059de5d42f607571fedca44038778))
* add PostgreSQL and MySQL query monitors ([#164](https://github.com/damienmillet/illuin/issues/164)) ([#183](https://github.com/damienmillet/illuin/issues/183)) ([1e33651](https://github.com/damienmillet/illuin/commit/1e336512afd7270eb0536a5767c89694b2a7a5ae))
* add STARTTLS protocol monitors ([#163](https://github.com/damienmillet/illuin/issues/163)) ([#182](https://github.com/damienmillet/illuin/issues/182)) ([cb93fe8](https://github.com/damienmillet/illuin/commit/cb93fe86efc7eba3cb6646abb59d4b57da707e93))
* add UDP request response monitors ([#165](https://github.com/damienmillet/illuin/issues/165)) ([#184](https://github.com/damienmillet/illuin/issues/184)) ([c33fd59](https://github.com/damienmillet/illuin/commit/c33fd59e357d0a2b066959de8d3a3d4fc35c20d1))


### Bug Fixes

* complete accessible dashboard dark mode ([#157](https://github.com/damienmillet/illuin/issues/157)) ([#161](https://github.com/damienmillet/illuin/issues/161)) ([e20d357](https://github.com/damienmillet/illuin/commit/e20d3579e9b2bb1092efece5256e52d9938cb8eb))
* repair curl installer systemd setup ([#156](https://github.com/damienmillet/illuin/issues/156)) ([#159](https://github.com/damienmillet/illuin/issues/159)) ([b7bc34d](https://github.com/damienmillet/illuin/commit/b7bc34d802bd3509156e4974e241f214c7ebf530))

## [0.1.9](https://github.com/damienmillet/illuin/compare/v0.1.8...v0.1.9) (2027-01-01)


### Features

* add 90-bar status page timeline ([#102](https://github.com/damienmillet/illuin/issues/102)) ([#128](https://github.com/damienmillet/illuin/issues/128)) ([0fd4434](https://github.com/damienmillet/illuin/commit/0fd44348e77a8dc0c883adef18a923645fb36310))
* add dashboard latency charts ([#106](https://github.com/damienmillet/illuin/issues/106)) ([#132](https://github.com/damienmillet/illuin/issues/132)) ([b4453d2](https://github.com/damienmillet/illuin/commit/b4453d2f5cbf8dfd57bf0296d50830637c2a2456))
* add dashboard monitor filters ([#105](https://github.com/damienmillet/illuin/issues/105)) ([#131](https://github.com/damienmillet/illuin/issues/131)) ([2ba7457](https://github.com/damienmillet/illuin/commit/2ba74571db11f10b153cce5d4bcbd965cb5116e2))
* add dashboard user accounts with login page and sessions ([#88](https://github.com/damienmillet/illuin/issues/88)) ([0f564a6](https://github.com/damienmillet/illuin/commit/0f564a6c4c9215dd37b3450812299b5f640f7d02))
* add DNS record monitors ([#90](https://github.com/damienmillet/illuin/issues/90)) ([#116](https://github.com/damienmillet/illuin/issues/116)) ([adab3fd](https://github.com/damienmillet/illuin/commit/adab3fd2154a5a5c81f8415d95017b474613b8cf))
* add doctor command ([#110](https://github.com/damienmillet/illuin/issues/110)) ([#135](https://github.com/damienmillet/illuin/issues/135)) ([e771084](https://github.com/damienmillet/illuin/commit/e77108446f5def9fbf2b45909b87cf20235e5b38))
* add ICMP jitter tolerance ([#139](https://github.com/damienmillet/illuin/issues/139)) ([#147](https://github.com/damienmillet/illuin/issues/147)) ([dba99e0](https://github.com/damienmillet/illuin/commit/dba99e03cd3d3b3dcd09075e91c5d2d0f92564fe))
* add JSON backup and restore ([#112](https://github.com/damienmillet/illuin/issues/112)) ([#137](https://github.com/damienmillet/illuin/issues/137)) ([7111801](https://github.com/damienmillet/illuin/commit/7111801aac79bd80521071b1bc2848b410f2da0a))
* add one-shot CLI check ([#109](https://github.com/damienmillet/illuin/issues/109)) ([#134](https://github.com/damienmillet/illuin/issues/134)) ([ce0f4ec](https://github.com/damienmillet/illuin/commit/ce0f4ec00b35ee436ac8d42086aeee70d50ca3a9))
* add owner admin and viewer roles ([#111](https://github.com/damienmillet/illuin/issues/111)) ([#136](https://github.com/damienmillet/illuin/issues/136)) ([dea7b0f](https://github.com/damienmillet/illuin/commit/dea7b0f0ba0ba294d9d536c8ea6dea63d7a2af5e))
* add p50/p95 latency summaries ([#93](https://github.com/damienmillet/illuin/issues/93)) ([#119](https://github.com/damienmillet/illuin/issues/119)) ([3bc2eef](https://github.com/damienmillet/illuin/commit/3bc2eef9cac77b7877985777c87dfc2ce1fd0707))
* add prolonged-down reminders ([#97](https://github.com/damienmillet/illuin/issues/97)) ([#123](https://github.com/damienmillet/illuin/issues/123)) ([521c1fc](https://github.com/damienmillet/illuin/commit/521c1fc16a115baf7d37249d724be8eba17453df))
* add public status page themes ([#103](https://github.com/damienmillet/illuin/issues/103)) ([#129](https://github.com/damienmillet/illuin/issues/129)) ([b144a4f](https://github.com/damienmillet/illuin/commit/b144a4f927eb78502963ae60283e0ad37d8d0cc5))
* add public status pages and editing UI ([#101](https://github.com/damienmillet/illuin/issues/101)) ([#127](https://github.com/damienmillet/illuin/issues/127)) ([1e31b24](https://github.com/damienmillet/illuin/commit/1e31b24a4d43cefadb76c1de9c6fbcc07e2dd78e))
* add public SVG badges and JSON metrics ([#104](https://github.com/damienmillet/illuin/issues/104)) ([#130](https://github.com/damienmillet/illuin/issues/130)) ([c810e66](https://github.com/damienmillet/illuin/commit/c810e66378db49b9a48b3d94c2193da4a04b6caf))
* add push heartbeat monitors ([#114](https://github.com/damienmillet/illuin/issues/114)) ([aa8b9f5](https://github.com/damienmillet/illuin/commit/aa8b9f53094333426846cc30c3c1b6ec950678b9))
* add scoped API tokens ([#108](https://github.com/damienmillet/illuin/issues/108)) ([#133](https://github.com/damienmillet/illuin/issues/133)) ([2fa72c9](https://github.com/damienmillet/illuin/commit/2fa72c95655a0b3e1ec07096817ee1451f978057))
* add SMTP email notifications ([#98](https://github.com/damienmillet/illuin/issues/98)) ([#124](https://github.com/damienmillet/illuin/issues/124)) ([78c7aa3](https://github.com/damienmillet/illuin/commit/78c7aa370d09ff708a61db714031936d53b8a6c0))
* add Telegram notifications ([#99](https://github.com/damienmillet/illuin/issues/99)) ([#125](https://github.com/damienmillet/illuin/issues/125)) ([65eca59](https://github.com/damienmillet/illuin/commit/65eca592123e9eff5703cf9741c9c12683e936b8))
* add timezone-aware maintenance windows ([#95](https://github.com/damienmillet/illuin/issues/95)) ([#121](https://github.com/damienmillet/illuin/issues/121)) ([150d009](https://github.com/damienmillet/illuin/commit/150d0098c879724ec6be017d4a8c77661428a8c4))
* add TLS certificate expiration monitors ([#91](https://github.com/damienmillet/illuin/issues/91)) ([#117](https://github.com/damienmillet/illuin/issues/117)) ([8a9cabe](https://github.com/damienmillet/illuin/commit/8a9cabe47e239956899a9e0dab13f7e3afd40b7a))
* complete monitor dashboard actions ([#141](https://github.com/damienmillet/illuin/issues/141)) ([#149](https://github.com/damienmillet/illuin/issues/149)) ([a26aef6](https://github.com/damienmillet/illuin/commit/a26aef6130dea608007f11428d215f0b22c1006d))
* embed English dashboard translations ([#143](https://github.com/damienmillet/illuin/issues/143)) ([#151](https://github.com/damienmillet/illuin/issues/151)) ([d84851b](https://github.com/damienmillet/illuin/commit/d84851b7a2960ffc12aefad255ea4558323cf88b))
* embed live dashboard refresh ([#142](https://github.com/damienmillet/illuin/issues/142)) ([#150](https://github.com/damienmillet/illuin/issues/150)) ([54ac8f5](https://github.com/damienmillet/illuin/commit/54ac8f5536f1e2dd2013645078088b17a573cf49))
* enforce retention with hourly aggregates ([#94](https://github.com/damienmillet/illuin/issues/94)) ([#120](https://github.com/damienmillet/illuin/issues/120)) ([5b410b1](https://github.com/damienmillet/illuin/commit/5b410b138efcda9745a0ff25398c182742622954))
* expose incident acknowledgement ([#96](https://github.com/damienmillet/illuin/issues/96)) ([#122](https://github.com/damienmillet/illuin/issues/122)) ([07480b6](https://github.com/damienmillet/illuin/commit/07480b6d16b10b5b7530f29a7ad6034f3588adca))
* expose notification chain tests ([#100](https://github.com/damienmillet/illuin/issues/100)) ([#126](https://github.com/damienmillet/illuin/issues/126)) ([d82a43e](https://github.com/damienmillet/illuin/commit/d82a43ee9e1b7d967e89526a650d093442feb27c))
* populate detailed HTTP check timings ([#92](https://github.com/damienmillet/illuin/issues/92)) ([#118](https://github.com/damienmillet/illuin/issues/118)) ([d15b9fe](https://github.com/damienmillet/illuin/commit/d15b9fe4d1a3270d59f768e76768635317d7e1d6))


### Bug Fixes

* report line numbers for TOML validation errors ([#140](https://github.com/damienmillet/illuin/issues/140)) ([#148](https://github.com/damienmillet/illuin/issues/148)) ([c78ed2c](https://github.com/damienmillet/illuin/commit/c78ed2cc08bde79d5ae2a5898f765e9e5d39df66))


### Documentation

* add README badges and screenshots ([#145](https://github.com/damienmillet/illuin/issues/145)) ([#153](https://github.com/damienmillet/illuin/issues/153)) ([29e5516](https://github.com/damienmillet/illuin/commit/29e5516112a987987ed0c24419cf069d4fa7b1ed))
* link public milestones in roadmap ([#145](https://github.com/damienmillet/illuin/issues/145)) ([#154](https://github.com/damienmillet/illuin/issues/154)) ([f3f587b](https://github.com/damienmillet/illuin/commit/f3f587b32e253acc6e4993a3b14e3e6d6dfb71a4))
* publish M1 user documentation site ([#113](https://github.com/damienmillet/illuin/issues/113)) ([#138](https://github.com/damienmillet/illuin/issues/138)) ([4c29b25](https://github.com/damienmillet/illuin/commit/4c29b25430cea9e84cecb85c05b1c46bf3bbe5a2))


### CI/CD

* add Windows x86_64 release binary ([#144](https://github.com/damienmillet/illuin/issues/144)) ([#152](https://github.com/damienmillet/illuin/issues/152)) ([f018fca](https://github.com/damienmillet/illuin/commit/f018fca333896cad4b40e3880dc10dc9ede835df))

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
