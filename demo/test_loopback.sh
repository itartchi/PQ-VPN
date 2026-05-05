#!/bin/bash
# test_loopback.sh
# Tests the full PQC WireGuard handshake between two local processes on loopback.
# No routing, no NAT, no WSL2 — pure crypto handshake verification.
# Run this on your Arch machine.

set -e

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO_ROOT"

BINARY="$(pwd)/pqc-vpn"
UAPI="demo/tools/uapi/main.go"
KEYS="demo/keys/loopback"
LOG_SERVER="demo/loopback-server.log"
LOG_CLIENT="demo/loopback-client.log"

SERVER_IF="tun-pqc-srv"
CLIENT_IF="tun-pqc-cli"
SERVER_TUN_IP="10.200.0.1/24"
CLIENT_TUN_IP="10.200.0.2/24"
SERVER_PORT=51830
CLIENT_PORT=51831

# ---- cleanup ----
cleanup() {
    echo ""
    echo "[*] Cleaning up..."
    sudo ip link delete "$SERVER_IF" 2>/dev/null || true
    sudo ip link delete "$CLIENT_IF" 2>/dev/null || true
    [ -n "$SERVER_PID" ] && sudo kill "$SERVER_PID" 2>/dev/null || true
    [ -n "$CLIENT_PID" ] && sudo kill "$CLIENT_PID" 2>/dev/null || true
    sudo rm -f "/var/run/wireguard/$SERVER_IF.sock"
    sudo rm -f "/var/run/wireguard/$CLIENT_IF.sock"
    echo "[*] Done."
}
trap cleanup EXIT

# ---- build ----
echo "[*] Building pqc-vpn..."
go build -o pqc-vpn pqvpn/wireguard-go

# ---- generate keys ----
mkdir -p "$KEYS"

if [ ! -f "$KEYS/server_kyber.pub" ]; then
    echo "[*] Generating server keys..."
    go run demo/tools/keygen/main.go > "$KEYS/server_keys.env"
    grep KYBER_PRIVATE   "$KEYS/server_keys.env" | cut -d= -f2 > "$KEYS/server_kyber.priv"
    grep KYBER_PUBLIC    "$KEYS/server_keys.env" | cut -d= -f2 > "$KEYS/server_kyber.pub"
    grep DILITHIUM_PRIVATE "$KEYS/server_keys.env" | cut -d= -f2 > "$KEYS/server_dilithium.priv"
    grep DILITHIUM_PUBLIC  "$KEYS/server_keys.env" | cut -d= -f2 > "$KEYS/server_dilithium.pub"
fi

if [ ! -f "$KEYS/client_kyber.pub" ]; then
    echo "[*] Generating client keys..."
    go run demo/tools/keygen/main.go > "$KEYS/client_keys.env"
    grep KYBER_PRIVATE   "$KEYS/client_keys.env" | cut -d= -f2 > "$KEYS/client_kyber.priv"
    grep KYBER_PUBLIC    "$KEYS/client_keys.env" | cut -d= -f2 > "$KEYS/client_kyber.pub"
    grep DILITHIUM_PRIVATE "$KEYS/client_keys.env" | cut -d= -f2 > "$KEYS/client_dilithium.priv"
    grep DILITHIUM_PUBLIC  "$KEYS/client_keys.env" | cut -d= -f2 > "$KEYS/client_dilithium.pub"
fi

clean_hex() {
    local val=$(echo "$1" | tr -d '\r\n[:space:]' | tr -cd '[:xdigit:]')
    local len=$2
    printf "%-${len}.${len}s" "$val" | tr ' ' '0'
}

S_KYBER_PRIV=$(clean_hex "$(cat $KEYS/server_kyber.priv)" 4800)
S_DIL_PRIV=$(clean_hex   "$(cat $KEYS/server_dilithium.priv)" 5056)
S_KYBER_PUB=$(clean_hex  "$(cat $KEYS/server_kyber.pub)" 2368)
S_DIL_PUB=$(clean_hex    "$(cat $KEYS/server_dilithium.pub)" 2624)

C_KYBER_PRIV=$(clean_hex "$(cat $KEYS/client_kyber.priv)" 4800)
C_DIL_PRIV=$(clean_hex   "$(cat $KEYS/client_dilithium.priv)" 5056)
C_KYBER_PUB=$(clean_hex  "$(cat $KEYS/client_kyber.pub)" 2368)
C_DIL_PUB=$(clean_hex    "$(cat $KEYS/client_dilithium.pub)" 2624)

# ---- teardown old interfaces ----
sudo ip link delete "$SERVER_IF" 2>/dev/null || true
sudo ip link delete "$CLIENT_IF" 2>/dev/null || true
sudo rm -f "/var/run/wireguard/$SERVER_IF.sock"
sudo rm -f "/var/run/wireguard/$CLIENT_IF.sock"
sudo mkdir -p /var/run/wireguard

# ---- start server process ----
echo "[*] Starting server process (interface: $SERVER_IF, port: $SERVER_PORT)..."
export LOG_LEVEL=verbose
sudo -E "$BINARY" -f "$SERVER_IF" > "$LOG_SERVER" 2>&1 &
SERVER_PID=$!

# wait for socket
for i in {1..10}; do
    [ -S "/var/run/wireguard/$SERVER_IF.sock" ] && break
    sleep 0.5
done
[ -S "/var/run/wireguard/$SERVER_IF.sock" ] || { echo "[!] Server socket not created"; exit 1; }

# ---- configure server via UAPI ----
echo "[*] Configuring server..."
SERVER_UAPI="set=1
private_key=$S_KYBER_PRIV
dilithium_private_key=$S_DIL_PRIV
listen_port=$SERVER_PORT
public_key=$C_KYBER_PUB
dilithium_public_key=$C_DIL_PUB
endpoint=127.0.0.1:$CLIENT_PORT
allowed_ip=10.200.0.2/32
"
printf "%s\n\n" "$SERVER_UAPI" | sudo go run "$UAPI" "/var/run/wireguard/$SERVER_IF.sock"

sudo ip address add "$SERVER_TUN_IP" dev "$SERVER_IF"
sudo ip link set mtu 1420 up dev "$SERVER_IF"
echo "[*] Server up — tunnel IP: $SERVER_TUN_IP"

# ---- start client process ----
echo "[*] Starting client process (interface: $CLIENT_IF, port: $CLIENT_PORT)..."
sudo -E "$BINARY" -f "$CLIENT_IF" > "$LOG_CLIENT" 2>&1 &
CLIENT_PID=$!

# wait for socket
for i in {1..10}; do
    [ -S "/var/run/wireguard/$CLIENT_IF.sock" ] && break
    sleep 0.5
done
[ -S "/var/run/wireguard/$CLIENT_IF.sock" ] || { echo "[!] Client socket not created"; exit 1; }

# ---- configure client via UAPI ----
echo "[*] Configuring client..."
CLIENT_UAPI="set=1
private_key=$C_KYBER_PRIV
dilithium_private_key=$C_DIL_PRIV
listen_port=$CLIENT_PORT
public_key=$S_KYBER_PUB
dilithium_public_key=$S_DIL_PUB
endpoint=127.0.0.1:$SERVER_PORT
allowed_ip=10.200.0.1/32
persistent_keepalive_interval=5
"
printf "%s\n\n" "$CLIENT_UAPI" | sudo go run "$UAPI" "/var/run/wireguard/$CLIENT_IF.sock"

sudo ip address add "$CLIENT_TUN_IP" dev "$CLIENT_IF"
sudo ip link set mtu 1420 up dev "$CLIENT_IF"
echo "[*] Client up — tunnel IP: $CLIENT_TUN_IP"

# ---- trigger handshake ----
echo ""
echo "[*] Triggering handshake via ping (client → server)..."
echo "[*] Watching for [PQC] Handshake complete in logs..."
echo ""

# ping in background, watch logs for handshake completion
ping -c 5 -W 2 10.200.0.1 > /dev/null 2>&1 &
PING_PID=$!

# poll logs for up to 15 seconds
TIMEOUT=60
ELAPSED=0
SUCCESS=0
while [ $ELAPSED -lt $TIMEOUT ]; do
    if grep -q "Handshake complete" "$LOG_SERVER" 2>/dev/null && \
       grep -q "Handshake complete" "$LOG_CLIENT" 2>/dev/null; then
        SUCCESS=1
        break
    fi
    sleep 1
    ELAPSED=$((ELAPSED + 1))
done

wait $PING_PID 2>/dev/null || true

echo "================================================"
if [ $SUCCESS -eq 1 ]; then
    echo "  PQC HANDSHAKE: SUCCESS"
    echo "  Both sides completed the ML-KEM-768 + Dilithium Mode2 handshake."
else
    echo "  PQC HANDSHAKE: FAILED (no completion log within ${TIMEOUT}s)"
fi
echo "================================================"
echo ""
echo "--- Server log ---"
cat "$LOG_SERVER"
echo ""
echo "--- Client log ---"
cat "$LOG_CLIENT"