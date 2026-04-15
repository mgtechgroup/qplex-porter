#!/usr/bin/env bash
# install.sh — Bootstrap qplex-porter on a fresh Linux/macOS system.
# Run as root or with sudo.

set -euo pipefail

GO_VERSION="1.22.4"
INSTALL_DIR="/usr/local"
BIN_DIR="/usr/local/bin"
CONFIG_DIR="/etc/qplex-porter"
LOG_DIR="/var/log/qplex-porter"
DATA_DIR="/var/lib/qplex-porter"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64)  ARCH="amd64" ;;
  aarch64) ARCH="arm64" ;;
  *)       echo "Unsupported arch: $ARCH"; exit 1 ;;
esac

echo "=== qplex-porter installer ==="
echo "OS: $OS  ARCH: $ARCH"

# --- Install Go -----------------------------------------------------------
if ! command -v go &>/dev/null; then
  echo "Installing Go ${GO_VERSION}..."
  GO_TAR="go${GO_VERSION}.${OS}-${ARCH}.tar.gz"
  curl -fsSL "https://go.dev/dl/${GO_TAR}" -o "/tmp/${GO_TAR}"
  rm -rf "${INSTALL_DIR}/go"
  tar -C "$INSTALL_DIR" -xzf "/tmp/${GO_TAR}"
  ln -sf "${INSTALL_DIR}/go/bin/go" "${BIN_DIR}/go"
  ln -sf "${INSTALL_DIR}/go/bin/gofmt" "${BIN_DIR}/gofmt"
  echo "Go installed: $(go version)"
else
  echo "Go already installed: $(go version)"
fi

export PATH="${INSTALL_DIR}/go/bin:${PATH}"

# --- Install Docker (Linux only) ------------------------------------------
if [[ "$OS" == "linux" ]] && ! command -v docker &>/dev/null; then
  echo "Installing Docker..."
  curl -fsSL https://get.docker.com | sh
  systemctl enable --now docker
fi

# --- Create directories ---------------------------------------------------
mkdir -p "$CONFIG_DIR/tls" "$CONFIG_DIR/seccomp" "$LOG_DIR" "$DATA_DIR"
chmod 700 "$CONFIG_DIR" "$DATA_DIR"
chmod 750 "$LOG_DIR"

# --- Build qplex-porter ---------------------------------------------------
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "Building from: $REPO_DIR"
cd "$REPO_DIR"

go mod download
go mod verify
echo "Dependencies verified."

make build
echo "Binaries built."

# --- Install binaries -----------------------------------------------------
install -m 755 bin/hub  "${BIN_DIR}/qplex-hub"
install -m 755 bin/agent "${BIN_DIR}/qplex-agent"
echo "Binaries installed to $BIN_DIR"

# --- Install default configs (do not overwrite existing) -----------------
if [[ ! -f "$CONFIG_DIR/hub.yaml" ]]; then
  install -m 640 configs/hub.yaml "$CONFIG_DIR/hub.yaml"
  echo "Hub config installed: $CONFIG_DIR/hub.yaml"
fi
if [[ ! -f "$CONFIG_DIR/agent.yaml" ]]; then
  install -m 640 configs/agent.yaml "$CONFIG_DIR/agent.yaml"
  echo "Agent config installed: $CONFIG_DIR/agent.yaml"
fi

# --- systemd units (Linux only) ------------------------------------------
if [[ "$OS" == "linux" ]] && command -v systemctl &>/dev/null; then
  cat > /etc/systemd/system/qplex-hub.service <<'EOF'
[Unit]
Description=qplex-porter Hub
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/qplex-hub --config /etc/qplex-porter/hub.yaml
Restart=on-failure
RestartSec=5
User=nobody
Group=nogroup
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/log/qplex-porter /var/lib/qplex-porter

[Install]
WantedBy=multi-user.target
EOF

  cat > /etc/systemd/system/qplex-agent.service <<'EOF'
[Unit]
Description=qplex-porter Agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/qplex-agent --config /etc/qplex-porter/agent.yaml
Restart=on-failure
RestartSec=5
User=nobody
Group=nogroup
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  echo "systemd units installed. Enable with:"
  echo "  systemctl enable --now qplex-hub"
  echo "  systemctl enable --now qplex-agent"
fi

echo ""
echo "=== Installation complete ==="
echo "Next steps:"
echo "  1. Edit $CONFIG_DIR/hub.yaml"
echo "  2. Generate TLS certificates: $CONFIG_DIR/tls/"
echo "  3. Start the hub: qplex-hub --config $CONFIG_DIR/hub.yaml"
