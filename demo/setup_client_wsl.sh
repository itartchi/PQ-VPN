#!/bin/bash
set -e

# Configuration
INTERFACE="tun-pqc"
IP="10.100.0.2/24"
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO_ROOT"

echo "[*] Building wireguard-go..."
go build -o pqc-vpn pqvpn/wireguard-go
BINARY="$(pwd)/pqc-vpn"

# Ensure demo directory exists for keys
mkdir -p demo/keys

# Generate client keys if they don't exist
if [ ! -f demo/keys/client_kyber.priv ]; then
    echo "[*] Generating client PQC keys..."
    go run demo/tools/keygen/main.go > demo/keys/client_keys.env
    grep KYBER_PRIVATE demo/keys/client_keys.env | cut -d= -f2 > demo/keys/client_kyber.priv
    grep KYBER_PUBLIC demo/keys/client_keys.env | cut -d= -f2 > demo/keys/client_kyber.pub
    grep DILITHIUM_PRIVATE demo/keys/client_keys.env | cut -d= -f2 > demo/keys/client_dilithium.priv
    grep DILITHIUM_PUBLIC demo/keys/client_keys.env | cut -d= -f2 > demo/keys/client_dilithium.pub
fi

# Function to clean and pad/truncate hex strings to exact length
clean_hex() {
    local val=$(echo "$1" | tr -d '\r\n[:space:]' | tr -cd '[:xdigit:]')
    local len=$2
    # Ensure it's exactly the right length by padding with zeros if too short
    # or truncating if too long (though it shouldn't be)
    printf "%-${len}.${len}s" "$val" | tr ' ' '0'
}

C_KYBER_PRIV=$(clean_hex "$(cat demo/keys/client_kyber.priv)" 4800)
C_DIL_PRIV=$(clean_hex "$(cat demo/keys/client_dilithium.priv)" 5056)

# Idempotency: teardown existing interface
if ip link show "$INTERFACE" >/dev/null 2>&1; then
    echo "[*] Tearing down existing interface $INTERFACE..."
    sudo ip link delete "$INTERFACE"
fi

echo "[*] Ensuring /var/run/wireguard exists..."
sudo mkdir -p /var/run/wireguard

echo "[*] Creating interface $INTERFACE..."
export LOG_LEVEL=verbose
# Run in foreground and background it so we can capture logs
sudo -E "$BINARY" -f "$INTERFACE" > demo/wireguard-go-client.log 2>&1 &
WG_PID=$!

# Wait for the socket to be created (up to 5 seconds)
echo "[*] Waiting for socket..."
for i in {1..10}; do
    if [ -S "/var/run/wireguard/$INTERFACE.sock" ]; then
        break
    fi
    # Check if process is still running
    if ! kill -0 $WG_PID 2>/dev/null; then
        echo "[!] Error: wireguard-go exited prematurely."
        cat demo/wireguard-go-client.log
        exit 1
    fi
    sleep 0.5
done

if [ ! -S "/var/run/wireguard/$INTERFACE.sock" ]; then
    echo "[!] Error: Socket /var/run/wireguard/$INTERFACE.sock was not created."
    echo "[!] Check if wireguard-go is running: ps aux | grep wireguard-go"
    exit 1
fi

echo "[*] Configuring interface $INTERFACE..."

S_IP=${SERVER_IP:-"192.168.0.102"} # Placeholder for Arch machine IP

# Auto-discover server keys if they exist in the shared folder
if [ -z "$SERVER_KYBER_PUB" ] && [ -f demo/keys/server_kyber.pub ]; then
    echo "[*] Auto-discovered server Kyber key..."
    SERVER_KYBER_PUB=$(cat demo/keys/server_kyber.pub)
fi
if [ -z "$SERVER_DILITHIUM_PUB" ] && [ -f demo/keys/server_dilithium.pub ]; then
    echo "[*] Auto-discovered server Dilithium key..."
    SERVER_DILITHIUM_PUB=$(cat demo/keys/server_dilithium.pub)
fi

# Correct-length placeholders (Kyber=2368 hex, Dilithium=2624 hex)
ZERO_KYBER=$(printf '0%.0s' {1..2368})
ZERO_DIL=$(printf '0%.0s' {1..2624})

S_KYBER_PUB=${SERVER_KYBER_PUB:-$ZERO_KYBER}
S_DIL_PUB=${SERVER_DILITHIUM_PUB:-$ZERO_DIL}

# Clean the keys
S_KYBER_PUB=$(echo "$S_KYBER_PUB" | tr -d '\r\n ')
S_DIL_PUB=$(echo "$S_DIL_PUB" | tr -d '\r\n ')

S_KYBER_PUB=$(clean_hex "$S_KYBER_PUB" 2368)
S_DIL_PUB=$(clean_hex "$S_DIL_PUB" 2624)

UAPI_CONF="set=1
private_key=$C_KYBER_PRIV
dilithium_private_key=$C_DIL_PRIV
public_key=$S_KYBER_PUB
dilithium_public_key=$S_DIL_PUB
endpoint=$S_IP:51820
allowed_ip=10.100.0.1/32

"

# Send config — pipe via stdin so the exact byte stream (incl. blank-line
# terminator) reaches the UAPI socket without shell argument quoting issues.
printf '%s' "$UAPI_CONF" | sudo go run demo/tools/uapi/main.go "/var/run/wireguard/$INTERFACE.sock"

echo "[*] Bringing interface $INTERFACE up..."
sudo ip address add "$IP" dev "$INTERFACE"
sudo ip link set mtu 1420 up dev "$INTERFACE"

echo "------------------------------------------------"
echo "PQC VPN Client Started"
echo "Interface:  $INTERFACE"
echo "Tunnel IP:  $IP"
echo "Client Kyber Pub: $(cat demo/keys/client_kyber.pub)"
echo "Client Dilithium Pub: $(cat demo/keys/client_dilithium.pub)"
echo "WSL2 eth0 IP: $(ip addr show eth0 | grep 'inet ' | awk '{print $2}' | cut -d/ -f1)"
echo "------------------------------------------------"
echo "To connect to server with actual keys, run:"
echo "SERVER_IP=<ip> SERVER_KYBER_PUB=<key> SERVER_DILITHIUM_PUB=<key> ./demo/setup_client_wsl.sh"
echo ""
echo "[*] Tailing logs (Press Ctrl+C to stop script, daemon will remain running)..."
tail -f demo/wireguard-go-client.log
