#!/bin/sh
set -e

ILLUIN_VERSION="${ILLUIN_VERSION:-latest}"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
CONFIG_DIR="${CONFIG_DIR:-/etc/illuin}"
STATE_DIR="${STATE_DIR:-/var/lib/illuin}"
SERVICE_DIR="${SERVICE_DIR:-/etc/systemd/system}"
DESTDIR="${DESTDIR:-}"

run_privileged() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    else
        sudo "$@"
    fi
}

detect_arch() {
    case "$(uname -m)" in
        x86_64) echo "x86_64" ;;
        aarch64|arm64) echo "aarch64" ;;
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
    esac
}

if [ "${ILLUIN_VERSION}" = latest ]; then
    RELEASE_URL=$(curl -fsSL -o /dev/null -w '%{url_effective}' https://github.com/damienmillet/illuin/releases/latest)
    ILLUIN_VERSION=${RELEASE_URL##*/}
fi
case "${ILLUIN_VERSION}" in
    ''|*[!0-9A-Za-z._-]*)
        echo "Invalid Illuin version: ${ILLUIN_VERSION}" >&2
        exit 1
        ;;
esac

ARCH=$(detect_arch)
BINARY_URL="https://github.com/damienmillet/illuin/releases/${ILLUIN_VERSION}/download/illuin-${ARCH}-unknown-linux-musl"
SERVICE_URL="https://raw.githubusercontent.com/damienmillet/illuin/refs/tags/${ILLUIN_VERSION}/deploy/illuin.service"
TMP_BINARY=$(mktemp "${TMPDIR:-/tmp}/illuin.XXXXXX")
trap 'rm -f "$TMP_BINARY"' EXIT
trap 'exit 1' HUP INT TERM

echo "Installing Illuin ${ILLUIN_VERSION} for ${ARCH}..."
echo "Downloading from ${BINARY_URL}..."
curl -fsSL "${BINARY_URL}" -o "${TMP_BINARY}"
chmod +x "${TMP_BINARY}"

echo "Creating directories..."
run_privileged mkdir -p "${DESTDIR}${INSTALL_DIR}" "${DESTDIR}${CONFIG_DIR}" "${DESTDIR}${STATE_DIR}"

echo "Installing to ${INSTALL_DIR}/illuin..."
run_privileged cp "${TMP_BINARY}" "${DESTDIR}${INSTALL_DIR}/illuin"

if ! id illuin >/dev/null 2>&1; then
    echo "Creating illuin user..."
    run_privileged useradd --system --home-dir "${STATE_DIR}" --shell /usr/sbin/nologin illuin
fi

run_privileged chown -R illuin:illuin "${DESTDIR}${STATE_DIR}"

echo "Granting CAP_NET_RAW for ICMP ping..."
run_privileged setcap cap_net_raw+ep "${DESTDIR}${INSTALL_DIR}/illuin"

SERVICE_INSTALLED=false
if [ -d "${DESTDIR}${SERVICE_DIR}" ]; then
    echo "Installing systemd service from ${SERVICE_URL}..."
    run_privileged curl -fsSL "${SERVICE_URL}" -o "${DESTDIR}${SERVICE_DIR}/illuin.service"
    run_privileged systemctl daemon-reload
    SERVICE_INSTALLED=true
fi

if [ ! -f "${DESTDIR}${CONFIG_DIR}/illuin.toml" ]; then
    echo "Creating default config at ${CONFIG_DIR}/illuin.toml..."
    run_privileged tee "${DESTDIR}${CONFIG_DIR}/illuin.toml" > /dev/null << EOF
[server]
host = "127.0.0.1"
port = 8080

[database]
path = "${STATE_DIR}/illuin.db"

[[monitors]]
name = "Example"
type = "http"
url = "https://example.com"
interval_seconds = 60
EOF
fi

ENV_FILE="${CONFIG_DIR}/illuin.env"
if [ ! -f "${DESTDIR}${ENV_FILE}" ]; then
    echo "Creating environment file at ${ENV_FILE}..."
    generate_token() {
        if command -v openssl >/dev/null 2>&1; then
            openssl rand -hex 32
        else
            head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
        fi
    }
    run_privileged tee "${DESTDIR}${ENV_FILE}" > /dev/null << EOF
ILLUIN_ADMIN_TOKEN=$(generate_token)
ILLUIN_MCP_TOKEN=$(generate_token)
ILLUIN_MCP_WRITE_TOKEN=$(generate_token)
EOF
    run_privileged chmod 600 "${DESTDIR}${ENV_FILE}"
    run_privileged chown illuin:illuin "${DESTDIR}${ENV_FILE}"
fi

echo ""
echo "Illuin installed successfully!"
echo "Config: ${CONFIG_DIR}/illuin.toml"
echo "Env:    ${ENV_FILE}"
echo "Data:   ${STATE_DIR}/"
echo ""
echo "Next steps:"
echo "  1. Edit ${CONFIG_DIR}/illuin.toml"
if [ "${SERVICE_INSTALLED}" = true ]; then
    echo "  2. sudo systemctl enable --now illuin"
else
    echo "  2. Start illuin with your service manager; no systemd directory was found"
fi
echo "  3. Open http://127.0.0.1:8080"
