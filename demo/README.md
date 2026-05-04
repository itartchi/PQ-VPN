# PQC WireGuard-Go Demo Walkthrough

This demo establishes a post-quantum secure tunnel between an Arch Linux server and a WSL2 client using ML-KEM-768 (Kyber) and Dilithium Mode2.

## Prerequisites

- Go installed on both machines
- Root access (sudo) for TUN interface creation
- `iproute2` installed

## Step 1: Start the Server (Arch Linux)

On the server machine, run the setup script:

```bash
cd PQ-VPN
./demo/setup_server.sh
```

Note the output values for **Server Kyber Pub** and **Server Dilithium Pub**. You will need these for the client.

## Step 2: Start the Client (WSL2)

On the WSL2 machine, run the setup script using the server's IP and public keys:

```bash
cd PQ-VPN
SERVER_IP=<ARCH_MACHINE_IP> \
SERVER_KYBER_PUB=<SERVER_KYBER_PUB_HEX> \
SERVER_DILITHIUM_PUB=<SERVER_DILITHIUM_PUB_HEX> \
./demo/setup_client_wsl.sh
```

Note the output values for **Client Kyber Pub** and **Client Dilithium Pub**.

## Step 3: Add Client to Server

Back on the Arch Server, update the peer configuration with the client's actual keys:

```bash
CLIENT_KYBER_PUB=<CLIENT_KYBER_PUB_HEX> \
CLIENT_DILITHIUM_PUB=<CLIENT_DILITHIUM_PUB_HEX> \
./demo/setup_server.sh
```

## Step 4: Verification

### 1. Connectivity Test
From the WSL2 client:
```bash
ping 10.100.0.1
```
From the Arch server:
```bash
ping 10.100.0.2
```

### 2. Handshake Verification
Check the stdout/logs of `wireguard-go`. You should see logs like:
```
[PQC] Handshake initiated — peer: <id>
[PQC] ML-KEM-768 encapsulation complete — ciphertext size: 1088 bytes
[PQC] Dilithium Mode2 signature generated — sig size: 2420 bytes
[PQC] Handshake message 1 sent — total size: 5944 bytes
[PQC] Handshake complete — tunnel established
```

### 3. Wire Format Validation
Confirm that the message sizes in the logs match the documentation in `docs/pqc_wire_format.md`:
- Initiation: 5944 bytes
- Response: 1148 bytes

## Troubleshooting

- **TUN Error:** If you get "Operation not permitted" on WSL2, ensure your `.wslconfig` includes `kernelCommandLine = net.ifnames=0`.
- **Connectivity:** Ensure port 51820 (UDP) is open on the server's firewall.
- **Keys:** Ensure you copy the entire hex string for keys (no spaces or newlines).
