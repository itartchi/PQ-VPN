#!/bin/bash
# demo/add_peer.sh
set -e

if [ "$#" -ne 3 ]; then
    echo "Usage: $0 <KYBER_PUB> <DILITHIUM_PUB> <ALLOWED_IP>"
    echo "Example: $0 <key1> <key2> 10.100.0.3/32"
    exit 1
fi

KYBER_PUB=$1
DIL_PUB=$2
ALLOWED_IP=$3
INTERFACE="tun-pqc"
SOCKET="/var/run/wireguard/$INTERFACE.sock"
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)

if [ ! -S "$SOCKET" ]; then
    echo "Error: Server is not running (socket $SOCKET not found)."
    exit 1
fi

# Prepare UAPI configuration for adding a peer
# We do NOT use 'set=1' here because that replaces the whole config.
# Omitting 'set=1' performs an incremental update.
UAPI_CONF="public_key=$KYBER_PUB
dilithium_public_key=$DIL_PUB
allowed_ip=$ALLOWED_IP
"

echo "[*] Adding peer $ALLOWED_IP to $INTERFACE..."
# Use the same uapi tool to send the config
sudo go run "$REPO_ROOT/demo/tools/uapi/main.go" "$SOCKET" "$UAPI_CONF
"

echo "[+] Peer added successfully."
echo "[PQC] Added peer $ALLOWED_IP with Kyber Pub: ${KYBER_PUB:0:16}..." >> "$REPO_ROOT/demo/wireguard-go.log"
