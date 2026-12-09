#!/usr/bin/env bash
set -euo pipefail

AGENT=${1:?usage: maintenance-e2e.sh AGENT_BINARY}
OS=$(uname -s)
TMP=$(mktemp -d)
CFG="$TMP/pm-support.conf"
STATE_DIR="$TMP/state"
trap 'sudo "$AGENT" maintenance stop --config "$CFG" --state-dir "$STATE_DIR" --force >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT

# Generate valid independent keys using wg or python fallback.
if command -v wg >/dev/null 2>&1; then
  PRIV=$(wg genkey)
  PUB=$(wg genkey | wg pubkey)
else
  PRIV=$(python3 -c 'import os,base64; print(base64.b64encode(os.urandom(32)).decode())')
  PUB=$(python3 -c 'import os,base64; print(base64.b64encode(os.urandom(32)).decode())')
fi

cat > "$CFG" <<EOF
[Interface]
PrivateKey = $PRIV
Address = 10.251.0.2/24
ListenPort = 51839

[Peer]
PublicKey = $PUB
AllowedIPs = 10.251.0.1/32
Endpoint = 127.0.0.1:51839
PersistentKeepalive = 25
EOF
chmod 0600 "$CFG"

BAD_CFG="$TMP/wg-bad.conf"
sed 's|10.251.0.1/32|0.0.0.0/0|' "$CFG" > "$BAD_CFG"
chmod 0600 "$BAD_CFG"

echo "Checking maintenance preflight rejection on broad route..."
if "$AGENT" maintenance preflight --config "$BAD_CFG" --state-dir "$STATE_DIR" >/dev/null 2>&1; then
  echo "expected broad-route preflight to fail" >&2
  exit 1
fi

echo "Checking maintenance preflight pass..."
"$AGENT" maintenance preflight --config "$CFG" --state-dir "$STATE_DIR" --json

if [ "$OS" = "Linux" ]; then
  if ! command -v wg-quick >/dev/null 2>&1 || ! command -v wg >/dev/null 2>&1; then
    sudo apt-get update -qq
    sudo apt-get install -y -qq wireguard-tools
  fi

  echo "Testing real Linux kernel maintenance WireGuard tunnel lifecycle..."
  sudo "$AGENT" maintenance start --config "$CFG" --state-dir "$STATE_DIR" --json
  sudo wg show pm-support >/dev/null
  STATUS_JSON=$(sudo "$AGENT" maintenance status --config "$CFG" --state-dir "$STATE_DIR" --json)
  python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["tunnel"]["active"] is True' "$STATUS_JSON"

  # Seed a retained rollback state, simulate reboot (wg-quick down), and verify recover restores pm-support.
  mkdir -p "$STATE_DIR"
  chmod 0700 "$STATE_DIR"
  cat > "$STATE_DIR/pending-update.json" <<EOF
{
  "version": 1,
  "id": "cie2e001",
  "phase": "rollback_retained",
  "maintenance_config_path": "$CFG",
  "interface_name": "pm-support",
  "maintenance_ip": "10.251.0.2",
  "main_mesh_ip": "10.100.0.5"
}
EOF
  chmod 0600 "$STATE_DIR/pending-update.json"
  sudo wg-quick down "$CFG" >/dev/null
  sudo "$AGENT" maintenance recover --state-dir "$STATE_DIR" --json
  sudo wg show pm-support >/dev/null

  sudo "$AGENT" maintenance stop --config "$CFG" --state-dir "$STATE_DIR" --force --json
  if sudo wg show pm-support >/dev/null 2>&1; then
    echo "expected pm-support to be stopped" >&2
    exit 1
  fi
fi

echo "Maintenance native CI check passed on $OS."
