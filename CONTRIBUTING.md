# Contributing to Illuin

Thank you for your interest in contributing to Illuin!

## Development Setup

1. Install Rust: https://rustup.rs/
2. Clone the repository
3. Run `cargo build` to verify setup

## Project Structure

```
core/      — Domain model, scheduler, state machine
checker/   — HTTP, TCP, ICMP, DNS, TLS check implementations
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

## Pull Request Process

1. Fill in the PR template
2. Link the related issue with `Closes #N`
3. Ensure CI passes
4. Wait for review

## Reporting Issues

Use GitHub Issues for bug reports and feature requests.
