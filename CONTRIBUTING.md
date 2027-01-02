# Contributing to Illuin

Thank you for your interest in contributing to Illuin!

## Development Setup

1. Install Rust: https://rustup.rs/
2. Clone the repository
3. Run `cargo build` to verify setup

## Project Structure

```
core/      — Domain model, scheduler, state machine
checker/   — HTTP, TCP, ICMP, DNS, TLS, STARTTLS check implementations
notify/    — Notification channels (webhook, Discord, Slack, ntfy)
storage/   — Storage trait + SQLite backend
web/       — REST API, dashboard, health endpoints
server/    — Binary entrypoint
```

## Making Changes

1. Create a branch from `main`
2. Make your changes
3. Run `cargo fmt --all`
4. Run `cargo clippy --workspace --all-targets -- -D warnings -A unused_crate_dependencies`
5. Run `cargo test --workspace`
6. Submit a PR

## Code Style

- Follow standard Rust conventions
- Use `cargo fmt` for formatting
- Address all `clippy` warnings
- Write tests for new functionality

## Dashboard Translations

The primary dashboard and authentication UI use `rust-i18n` with the English catalog in `web/locales/en.yml`. The catalog is embedded at compile time; the application never reads locale files at runtime. English is the default and fallback locale, and there is no language selector.

To add or update a translation:

1. Add or edit a flat, dotted key and its English value in `web/locales/en.yml`.
2. Replace the corresponding UI literal with `crate::i18n::text("your.key")`. Use the local `tr_html` helper when inserting the value into HTML so it remains escaped; keep HTML markup in the Rust template rather than in YAML.
3. Run `cargo test -p illuin-web i18n::tests` and the full workspace validation commands above. The tests cover catalog loading, English rendering, non-empty entries, and fallback to English for a missing locale translation.

Monitor-management forms, user administration, status-page management, latency charts, REST responses, and the documentation site still contain hard-coded English. Migrate those strings before adding French or exposing a language selector.

## Pull Request Process

1. Fill in the PR template
2. Link the related issue with `Closes #N`
3. Ensure CI passes
4. Wait for review

## Reporting Issues

Use GitHub Issues for bug reports and feature requests.
