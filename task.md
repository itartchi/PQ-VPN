# Task: PQC WireGuard-Go Demonstration Setup

## Context

This is a working implementation of WireGuard-Go with the standard Noise_IKpsk2 handshake replaced by a post-quantum hybrid scheme using **ML-KEM-768 (Kyber) + Dilithium Mode2** from Cloudflare's CIRCL library. The integration is complete and all tests pass.

Your job is to set up a two-machine demonstration of this implementation and add visibility tooling. You are **not** here to redesign, refactor, or make architectural decisions. Read the codebase first, understand what exists, then act only within the scope defined below.

---

## Pre-Task: Codebase Analysis (Do This First)

Before writing a single line of code or running any command:

1. Read the entire handshake implementation — identify where ML-KEM encapsulation/decapsulation happens and where Dilithium sign/verify is called.
2. Identify the TUN interface setup and how peers are configured.
3. Identify the existing test files and what they cover.
4. Map the packet flow: initiator → responder, key agreement, session key derivation (HKDF).
5. Note all struct definitions that replaced the original Noise structs.

**Do not proceed to any implementation step until you have completed this analysis and can answer:**
- Where exactly in the code does the PQC handshake begin and end?
- What is the wire format of the handshake messages (sizes, field order)?
- How is the session key derived and where is it handed off to the data path?

If anything is ambiguous, **stop and ask** rather than assuming.

---

## Scope of Work

### 1. Stdout Handshake Logs

Add structured log output at the following events. Use a consistent prefix `[PQC]` so logs are easy to grep.

**Initiator side:**
```
[PQC] Handshake initiated — peer: <peer_public_key_hex_prefix_8chars>
[PQC] ML-KEM-768 encapsulation complete — ciphertext size: <N> bytes
[PQC] Dilithium Mode2 signature generated — sig size: <N> bytes
[PQC] Handshake message 1 sent — total size: <N> bytes
[PQC] ML-KEM-768 decapsulation complete (response received)
[PQC] Session key derived via HKDF
[PQC] Handshake complete — tunnel established
```

**Responder side:**
```
[PQC] Handshake received from peer: <peer_public_key_hex_prefix_8chars>
[PQC] Dilithium Mode2 signature verified
[PQC] ML-KEM-768 decapsulation complete — shared secret derived
[PQC] ML-KEM-768 encapsulation complete (response) — ciphertext size: <N> bytes
[PQC] Session key derived via HKDF
[PQC] Handshake complete — tunnel established
```

**Rules:**
- Log byte sizes of actual structs/buffers, not hardcoded constants.
- Use the existing logger in the codebase if one exists. Do not introduce a new logging dependency.
- Do not log raw key material or shared secret bytes under any circumstances.

---

### 2. Wireshark-Friendly Packet Structure Notes

Add a file `docs/pqc_wire_format.md` documenting the handshake packet layout exactly as it appears on the wire. Include:

- Message 1 (Initiator → Responder): field name, offset, size in bytes
- Message 2 (Responder → Initiator): field name, offset, size in bytes
- Total sizes of each message
- A note comparing field sizes to standard WireGuard (X25519 ephemeral = 32 bytes vs ML-KEM-768 ciphertext = 1088 bytes, public key = 1184 bytes)
- UDP port used and how to filter in Wireshark: `udp.port == <port> && udp.length > <threshold>`

Derive all offsets and sizes from the actual code, not from memory or assumptions.

---

### 3. Benchmark Timing Output

Add a standalone benchmark script or Go test (`bench_handshake_test.go` or similar) that:

- Runs the full PQC handshake N times (default N=100) in loopback mode
- Reports: min, max, mean, p95 latency per handshake in milliseconds
- Reports: total ML-KEM encapsulation time, total Dilithium sign time (isolated if possible)
- Prints a comparison note with typical X25519 ECDH time (~0.1ms) so the overhead is contextualized

Output format (stdout, plain text):
```
PQC Handshake Benchmark (N=100)
--------------------------------
Min:    X.XX ms
Max:    X.XX ms
Mean:   X.XX ms
P95:    X.XX ms

ML-KEM-768 encapsulation (isolated): X.XX ms avg
Dilithium Mode2 sign (isolated):     X.XX ms avg

Reference: X25519 ECDH ~0.10 ms
PQC overhead vs classical: ~Xx
```

---

### 4. Two-Machine Demo Setup

#### Machine A — Arch Linux (Server / Responder)

Produce a script `demo/setup_server.sh` that:

1. Builds `wireguard-go` from the repo root
2. Creates a TUN interface (`tun-pqc`) with:
   - Server tunnel IP: `10.100.0.1/24`
   - Listen port: `51820`
3. Adds the client peer (placeholder for client's PQC public key)
4. Brings the interface up
5. Prints confirmation: interface name, tunnel IP, listen port

The script must be idempotent — if the interface already exists, tear it down and recreate it.

#### Machine B — Windows (Client / Initiator) via WSL2 Arch Linux

##### Getting Started on WSL2 with Arch Linux

Arch Linux is not in the Microsoft Store — it is installed via the **ArchWSL** launcher. Run the following in PowerShell as Administrator:

```powershell
# Step 1: Enable WSL2 if not already done
wsl --install --no-distribution
# Restart when prompted, then continue below

# Step 2: Download ArchWSL from GitHub releases
# https://github.com/yuk7/ArchWSL/releases
# Download Arch.zip, extract it, run Arch.exe once to initialise
```

After first launch, set up a user inside the Arch WSL2 shell:
```bash
# Set root password
passwd

# Create a normal user and add to wheel
useradd -m -G wheel -s /bin/bash <username>
passwd <username>

# Allow wheel group to use sudo
EDITOR=nano visudo
# Uncomment: %wheel ALL=(ALL) ALL

# Set as default user (run this in PowerShell)
# Arch.exe config --default-user <username>
```

Set WSL2 as the version:
```powershell
wsl --set-version Arch 2
wsl --set-default Arch
```

**Inside WSL2 Arch**, install Go and build dependencies:
```bash
sudo pacman -Syu --noconfirm
sudo pacman -S --noconfirm go git iproute2 wireguard-tools
```

**Verify TUN capability** — this must work before proceeding:
```bash
sudo ip tuntap add dev tun-test mode tun && echo "TUN OK" && sudo ip tuntap del dev tun-test mode tun
```

If this fails with "Operation not permitted", add the following to `%USERPROFILE%\.wslconfig` on Windows and restart WSL (`wsl --shutdown`):
```ini
[wsl2]
kernelCommandLine = net.ifnames=0
```

> **Note:** WSL2 shares the Windows host network via NAT. The Arch machine cannot reach the WSL2 instance using `localhost` — use the WSL2 eth0 IP instead. Run `ip addr show eth0` inside WSL2 to find it. You will need to give this IP to the server when configuring the peer endpoint on the Arch side.

Produce a script `demo/setup_client_wsl.sh` that:

1. Builds `wireguard-go` from the repo root
2. Creates a TUN interface (`tun-pqc`) with:
   - Client tunnel IP: `10.100.0.2/24`
3. Configures the server peer:
   - Server endpoint: `<ARCH_MACHINE_IP>:51820` (placeholder)
   - Allowed IPs: `10.100.0.1/32`
   - Placeholder for server's PQC public key
4. Brings the interface up
5. Prints the WSL2 eth0 IP so the user knows what to give the server

---

### 5. Demo Verification Steps

After both scripts run successfully, the agent must verify and document:

1. `ping 10.100.0.1` from WSL2 client — expect response
2. `ping 10.100.0.2` from Arch server — expect response
3. Confirm `[PQC] Handshake complete` appears in stdout on both sides
4. Confirm handshake message sizes in logs match the wire format doc

Document these steps in `demo/README.md` with exact commands and expected output.

---

## Constraints

- **Do not refactor any existing code** outside of adding the log statements specified above.
- **Do not change the handshake logic, key derivation, or packet format.**
- **Do not introduce new dependencies** beyond what is already in `go.mod`.
- If the benchmark requires mocking the network, use the existing test infrastructure patterns already in the codebase.
- All scripts must be POSIX shell compatible (no bash-isms beyond `#!/bin/bash`).
- If any step requires a decision not covered here, **stop and ask** before proceeding.

---

## Deliverables Checklist

- [x] `[PQC]` log statements added at all specified handshake events
- [x] `docs/pqc_wire_format.md` with accurate offsets derived from code
- [x] `demo/setup_client_wsl.sh` for WSL2 Ubuntu (and setup_server.sh)
- [x] `demo/README.md` with verification steps and expected output