#!/bin/sh
set -e

ILLUIN_VERSION="${ILLUIN_VERSION:-latest}"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
CONFIG_DIR="${CONFIG_DIR:-/etc/illuin}"
STATE_DIR="${STATE_DIR:-/var/lib/illuin}"

detect_arch() {
    case "$(uname -m)" in
        x86_64) echo "x86_64" ;;
        aarch64|arm64) echo "aarch64" ;;
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
    esac
}

ARCH=$(detect_arch)
BINARY_URL="https://github.com/damienmillet/illuin/releases/${ILLUIN_VERSION}/download/illuin-${ARCH}-unknown-linux-musl"

echo "Installing Illuin ${ILLUIN_VERSION} for ${ARCH}..."

# Download binary
echo "Downloading from ${BINARY_URL}..."
curl -fsSL "${BINARY_URL}" -o /tmp/illuin
chmod +x /tmp/illuin

# Install binary
echo "Installing to ${INSTALL_DIR}/illuin..."
sudo cp /tmp/illuin "${INSTALL_DIR}/illuin"
rm /tmp/illuin

# Create directories
echo "Creating directories..."
sudo mkdir -p "${CONFIG_DIR}" "${STATE_DIR}"

# Create user if needed
if ! id illuin &>/dev/null; then
    echo "Creating illuin user..."
    sudo useradd --system --home-dir "${STATE_DIR}" --shell /usr/sbin/nologin illuin
fi

# Set permissions
sudo chown -R illuin:illuin "${STATE_DIR}"

# Grant ICMP capabilities
echo "Granting CAP_NET_RAW for ICMP ping..."
sudo setcap cap_net_raw+ep "${INSTALL_DIR}/illuin"

# Install systemd service
if [ -f /etc/systemd/system ]; then
    echo "Installing systemd service..."
    sudo curl -fsSL "https://raw.githubusercontent.com/damienmillet/illuin/main/deploy/illuin.service" -o /etc/systemd/system/illuin.service
    sudo systemctl daemon-reload
    echo ""
    echo "To start Illuin:"
    echo "  sudo systemctl enable --now illuin"
fi

# Create default config if missing
if [ ! -f "${CONFIG_DIR}/illuin.toml" ]; then
    echo "Creating default config at ${CONFIG_DIR}/illuin.toml..."
    sudo tee "${CONFIG_DIR}/illuin.toml" > /dev/null << 'EOF'
[server]
host = "127.0.0.1"
port = 8080

[database]
path = "/var/lib/illuin/illuin.db"

[[monitors]]
name = "Example"
type = "http"
url = "https://example.com"
interval_seconds = 60
EOF
fi

# Create environment file with generated tokens if missing
ENV_FILE="${CONFIG_DIR}/illuin.env"
if [ ! -f "${ENV_FILE}" ]; then
    echo "Creating environment file at ${ENV_FILE}..."
    generate_token() {
        if command -v openssl >/dev/null 2>&1; then
            openssl rand -hex 32
        else
            head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
        fi
    }
    sudo tee "${ENV_FILE}" > /dev/null << EOF
ILLUIN_ADMIN_TOKEN=$(generate_token)
ILLUIN_MCP_TOKEN=$(generate_token)
ILLUIN_MCP_WRITE_TOKEN=$(generate_token)
EOF
    sudo chmod 600 "${ENV_FILE}"
    sudo chown illuin:illuin "${ENV_FILE}"
fi

echo ""
echo "Illuin installed successfully!"
echo "Config: ${CONFIG_DIR}/illuin.toml"
echo "Env:    ${ENV_FILE}"
echo "Data:   ${STATE_DIR}/"
echo ""
echo "Next steps:"
echo "  1. Edit ${CONFIG_DIR}/illuin.toml"
echo "  2. sudo systemctl enable --now illuin"
echo "  3. Open http://127.0.0.1:8080"
