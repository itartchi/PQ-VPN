#!/bin/bash
# demo/exchange_keys.sh
set -e

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO_ROOT"

# Ensure keys directory exists
mkdir -p demo/keys

case "$1" in
    "--serve")
        echo "[*] Starting temporary key server on port 8000..."
        echo "[!] Make sure your firewall allows incoming traffic on port 8000."
        echo "[*] Serving keys from $(pwd)/demo/keys"
        # Start a simple python server in the keys directory
        (cd demo/keys && python3 -m http.server 8000)
        ;;
    "--fetch")
        SERVER_IP=$2
        if [ -z "$SERVER_IP" ]; then
            echo "Usage: $0 --fetch <SERVER_IP>"
            exit 1
        fi
        echo "[*] Fetching keys from $SERVER_IP..."
        
        # Download server keys
        curl -sSf "http://$SERVER_IP:8000/server_kyber.pub" -o demo/keys/server_kyber.pub || { echo "Failed to fetch Kyber key"; exit 1; }
        curl -sSf "http://$SERVER_IP:8000/server_dilithium.pub" -o demo/keys/server_dilithium.pub || { echo "Failed to fetch Dilithium key"; exit 1; }
        
        echo "[+] Successfully fetched server keys."
        echo "[*] You can now run: ./demo/setup_client_wsl.sh"
        ;;
    "--push-client")
        # Optional: Client serves its keys so the server can fetch them
        echo "[*] Starting temporary key server for client on port 8000..."
        (cd demo/keys && python3 -m http.server 8000)
        ;;
    "--fetch-client")
        CLIENT_IP=$2
        if [ -z "$CLIENT_IP" ]; then
            echo "Usage: $0 --fetch-client <CLIENT_IP>"
            exit 1
        fi
        curl -sSf "http://$CLIENT_IP:8000/client_kyber.pub" -o demo/keys/client_kyber.pub
        curl -sSf "http://$CLIENT_IP:8000/client_dilithium.pub" -o demo/keys/client_dilithium.pub
        echo "[+] Successfully fetched client keys."
        ;;
    *)
        echo "Usage:"
        echo "  $0 --serve                (Run on the machine sharing keys)"
        echo "  $0 --fetch <IP>           (Run on the machine receiving keys)"
        exit 1
        ;;
esac
