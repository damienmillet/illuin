# Illuin

**Illuin knows when your services are ill.**

Self-hosted uptime monitor and status pages in Rust. A single static binary, zero dependencies, no Docker.

> **Note:** Illuin is not affiliated with ILLUIN Technology.

[![CI](https://github.com/damienmillet/illuin/actions/workflows/ci.yml/badge.svg)](https://github.com/damienmillet/illuin/actions/workflows/ci.yml)
[![Release](https://github.com/damienmillet/illuin/actions/workflows/release.yml/badge.svg)](https://github.com/damienmillet/illuin/actions/workflows/release.yml)

## Features

- **Single static binary** — no container, no runtime, just copy and execute
- **HTTP/HTTPS monitoring** — status code, keyword detection, JSON path assertions
- **TCP monitoring** — port checks with banner reading
- **ICMP ping** — multi-packet with loss tolerance
- **SQLite embedded** — WAL mode, zero configuration
- **REST API** — everything controllable via API
- **Dashboard** — server-rendered UI with HTMX, dark mode
- **Notifications** — webhook, Discord, Slack, ntfy
- **Anti-false-positives** — retry thresholds, deduplicated alerts

## Quick Start

### Linux (x86_64 / ARM64)

```bash
# Download the static binary for your platform
# Linux x86_64:
curl -L https://github.com/damienmillet/illuin/releases/latest/download/illuin-x86_64-unknown-linux-musl -o illuin
# Linux ARM64 (Raspberry Pi 5, etc.):
# curl -L https://github.com/damienmillet/illuin/releases/latest/download/illuin-aarch64-unknown-linux-musl -o illuin

chmod +x illuin

# Create a config file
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

Open http://localhost:8080 to access the dashboard.

> **Note:** The macOS binary is dynamically linked. The Linux binaries are fully static (musl).

## Configuration

Configuration is done via TOML file or environment variables.

### Example `illuin.toml`

```toml
[server]
host = "127.0.0.1"
port = 8080

[database]
path = "illuin.db"
retention_days = 90

[[monitors]]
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

[[monitors]]
name = "Server Ping"
type = "icmp"
host = "192.168.1.1"
packet_count = 3
loss_tolerance_percent = 30
```

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `ILLUIN_HOST` | Server bind address | `127.0.0.1` |
| `ILLUIN_PORT` | Server port | `8080` |
| `ILLUIN_ADMIN_TOKEN` | Bearer token for API auth | none |
| `RUST_LOG` | Log level | `info` |

## API

All API endpoints require `Authorization: Bearer <token>` header when `ILLUIN_ADMIN_TOKEN` is set.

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
| `POST` | `/api/monitors/{id}/check` | Trigger a manual check |

### Status

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/status` | Global status summary |
| `GET` | `/api/incidents` | List ongoing incidents |
| `GET` | `/healthz` | Liveness probe |
| `GET` | `/readyz` | Readiness probe |

## Installation

### Linux

#### Automated install (recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/damienmillet/illuin/main/deploy/install.sh | sh
```

This script:
- Downloads the correct binary for your architecture (x86_64 or aarch64)
- Installs to `/usr/local/bin/illuin`
- Creates config at `/etc/illuin/illuin.toml`
- Creates data directory at `/var/lib/illuin/`
- Creates a system user `illuin`
- Installs and enables a systemd service
- Grants `CAP_NET_RAW` for ICMP ping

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
| Data (SQLite) | `/var/lib/illuin/illuin.db` |
| Service | `/etc/systemd/system/illuin.service` |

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
| **Security Audit** | `cargo audit` for known vulnerabilities |
| **musl Check** | Verifies the project compiles for `x86_64-unknown-linux-musl` target |

## Releases

Releases are automated via [release-please](https://github.com/googleapis/release-please). Merging conventional commits (`feat:`, `fix:`, etc.) into `main` triggers a release PR. When merged, the release workflow builds binaries for:

| Platform | Target | Asset Name | Linking |
|----------|--------|------------|---------|
| Linux x86_64 | `x86_64-unknown-linux-musl` | `illuin-x86_64-unknown-linux-musl` | Static (musl) |
| Linux ARM64 (RPi 5) | `aarch64-unknown-linux-musl` | `illuin-aarch64-unknown-linux-musl` | Static (musl) |
| macOS Apple Silicon | `aarch64-apple-darwin` | `illuin-aarch64-apple-darwin` | Dynamic |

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

MIT — see [LICENSE](LICENSE).

## Name Origin

Illuin is the Lamp of the North of the Valar (The Silmarillion). With Ormal, the Lamp of the South, it lit the world in the Spring of Arda before the Trees.

The pun: "ill" in English means "sick" — Illuin knows when your services are ill.
