#!/bin/bash
# vaultSync server install script
# Run as root: sudo ./install.sh

set -e

BINARY="./vaultsyncd"
INSTALL_BIN="/usr/local/bin/vaultsyncd"
DATA_DIR="/var/lib/vaultSync"
CONF_DIR="/etc/vaultSync"
KEYS_FILE="$CONF_DIR/authorized_keys.conf"

# ── Sanity checks ─────────────────────────────────────────────────────────────
if [ "$(id -u)" -ne 0 ]; then
    echo "error: must be run as root" >&2
    exit 1
fi

if [ ! -f "$BINARY" ]; then
    echo "error: binary '$BINARY' not found — run 'go build -o vaultsyncd ./cmd/server' first" >&2
    exit 1
fi

# ── Detect init system ────────────────────────────────────────────────────────
if [ -d /run/systemd/system ]; then
    INIT="systemd"
elif command -v rc-service >/dev/null 2>&1; then
    INIT="openrc"
else
    INIT="unknown"
fi
echo "detected init system: $INIT"

# ── Create system user ────────────────────────────────────────────────────────
if ! id -u vaultsync >/dev/null 2>&1; then
    echo "creating vaultsync user…"
    useradd --system --no-create-home --shell /usr/sbin/nologin vaultsync
fi

# ── Create directories ────────────────────────────────────────────────────────
echo "creating directories…"
mkdir -p "$DATA_DIR" "$CONF_DIR"
chown vaultsync:vaultsync "$DATA_DIR"
chmod 750 "$DATA_DIR"
chown root:root "$CONF_DIR"
chmod 755 "$CONF_DIR"

# ── Create server config file if it doesn't exist ────────────────────────────
CONF_FILE="$CONF_DIR/vaultsyncd.conf"
if [ ! -f "$CONF_FILE" ]; then
    echo "creating default server config…"
    cat > "$CONF_FILE" <<'EOF'
# vaultSync server configuration
# Changes take effect on restart: systemctl restart vaultsyncd

# Address and port to listen on (localhost only by default)
listen_addr = "127.0.0.1:8080"

# Path to the synced file on the server
vault_path = "/var/lib/vaultSync/passwords.kdbx"

# Authorized keys file (edit as root, reload with: systemctl reload vaultsyncd)
keys_path = "/etc/vaultSync/authorized_keys.conf"

# Manifest file (tracks hash + timestamp)
manifest_path = "/var/lib/vaultSync/manifest.json"
EOF
    chown root:vaultsync "$CONF_FILE"
    chmod 640 "$CONF_FILE"
fi
if [ ! -f "$KEYS_FILE" ]; then
    echo "creating empty keys file…"
    cat > "$KEYS_FILE" <<'EOF'
# vaultSync authorized keys
# One ed25519 public key per line (base64 raw encoded), optional label after a space
# Example:
#   abc123...  gaming-pc
#   def456...  thinkpad-w540
#
# This file must be edited as root.
# Send SIGHUP to vaultsyncd to reload without restarting:
#   systemctl reload vaultsyncd   (systemd)
#   rc-service vaultsyncd reload  (OpenRC)
EOF
    chown root:root "$KEYS_FILE"
    chmod 600 "$KEYS_FILE"
fi

# ── Install binary ────────────────────────────────────────────────────────────
echo "installing binary to $INSTALL_BIN…"
install -o root -g root -m 755 "$BINARY" "$INSTALL_BIN"

# ── Install service file ──────────────────────────────────────────────────────
case "$INIT" in
systemd)
    echo "installing systemd unit…"
    install -o root -g root -m 644 init/vaultsyncd.service /etc/systemd/system/vaultsyncd.service
    systemctl daemon-reload
    systemctl enable vaultsyncd
    systemctl start vaultsyncd
    echo ""
    echo "service status:"
    systemctl status vaultsyncd --no-pager
    ;;
openrc)
    echo "installing OpenRC service…"
    install -o root -g root -m 755 init/vaultsyncd.openrc /etc/init.d/vaultsyncd
    rc-update add vaultsyncd default
    rc-service vaultsyncd start
    echo ""
    echo "service status:"
    rc-service vaultsyncd status
    ;;
*)
    echo "warning: unknown init system — binary installed but no service registered"
    echo "run manually: $INSTALL_BIN"
    ;;
esac

echo ""
echo "install complete."
echo ""
echo "next steps:"
echo "  1. add authorized keys to $KEYS_FILE (root only)"
echo "  2. reload keys after editing: systemctl reload vaultsyncd"
echo "  3. check logs: journalctl -u vaultsyncd -f"
