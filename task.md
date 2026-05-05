# Task: Tauri GUI Dashboard for PQC WireGuard-Go Demo

## Context

This task builds a desktop GUI dashboard using **Tauri v2** that wraps the PQC WireGuard-Go demo. The Go binary (`wireguard-go`) is already built and working. The `[PQC]` log statements, benchmark binary, and setup scripts are already in place from `Task.md`.

This GUI runs on the **WSL2 Arch Linux** instance on the Windows 11 laptop (client side). WSLg handles rendering — no display server setup needed.

You are building a frontend-heavy app. The Rust backend is minimal — it only spawns processes and pipes stdout. Do not over-engineer the Rust side.

---

## Pre-Task: Read Before You Build

1. Read `demo/setup_client_wsl.sh` to understand how the tunnel is started and torn down.
2. Read the `[PQC]` log format from the Go source — you will parse these lines in the frontend.
3. Read `bench_handshake_test.go` to understand how to invoke the benchmark and what its stdout looks like.
4. Read `docs/pqc_wire_format.md` for the wire format reference panel content.

**Do not start writing code until you have read all four.**

---

## Stack

- **Tauri v2** (latest stable)
- **Frontend:** React + Vite (TypeScript)
- **Styling:** Tailwind CSS
- **Rust backend:** Tauri v2 commands + `tauri-plugin-shell` for process spawning

---

## Environment Setup (WSL2 Arch Linux)

The agent must produce a script `demo/setup_tauri_env.sh` that installs all prerequisites. The script must be idempotent.

```bash
#!/bin/bash
set -e

# Rust
if ! command -v rustc &>/dev/null; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  source "$HOME/.cargo/env"
fi

# Tauri system dependencies (Arch)
sudo pacman -S --noconfirm --needed \
  webkit2gtk-4.1 \
  base-devel \
  curl \
  wget \
  openssl \
  appmenu-gtk-module \
  gtk3 \
  libappindicator-gtk3 \
  librsvg \
  libvips

# Node.js (via fnm for version management)
if ! command -v fnm &>/dev/null; then
  curl -fsSL https://fnm.vercel.app/install | bash
  source "$HOME/.bashrc"
fi
fnm use --install-if-missing 20

# Tauri CLI
cargo install tauri-cli --version "^2.0" --locked

echo "Tauri environment ready."
```

---

## Project Structure

Scaffold a new Tauri project at `demo/pqc-dashboard/`:

```
demo/pqc-dashboard/
├── src-tauri/
│   ├── src/
│   │   └── main.rs        # Tauri commands
│   ├── Cargo.toml
│   └── tauri.conf.json
├── src/
│   ├── App.tsx
│   ├── main.tsx
│   ├── components/
│   │   ├── LogStream.tsx
│   │   ├── TunnelStatus.tsx
│   │   ├── BenchmarkPanel.tsx
│   │   ├── WireFormatPanel.tsx
│   │   └── TunnelControls.tsx
│   └── index.css
├── index.html
├── vite.config.ts
├── tailwind.config.js
└── package.json
```

---

## Rust Backend (`src-tauri/src/main.rs`)

Keep this minimal. Implement the following Tauri commands:

### Commands

#### `start_tunnel(role: String) -> Result<(), String>`
- `role` is either `"server"` or `"client"`
- Spawns the appropriate setup script (`setup_server.sh` or `setup_client_wsl.sh`) as a child process
- Streams stdout line-by-line to the frontend via Tauri event: `pqc://log`
- Stores the child process handle in a `Mutex<Option<Child>>` managed state

#### `stop_tunnel() -> Result<(), String>`
- Kills the child process if running
- Runs `sudo ip link delete tun-pqc` to tear down the interface
- Emits event `pqc://status` with payload `"disconnected"`

#### `run_benchmark() -> Result<String, String>`
- Runs the benchmark binary/test with `go test -run=^$ -bench=BenchmarkHandshake -benchtime=100x`
- Captures full stdout
- Returns it as a String to the frontend (not streamed, just returned)

#### `get_tunnel_status() -> String`
- Checks if `tun-pqc` interface exists via `ip link show tun-pqc`
- Returns `"connected"` or `"disconnected"`

### Events emitted from Rust to frontend

| Event | Payload | When |
|---|---|---|
| `pqc://log` | `{ line: String, timestamp: String }` | Every stdout line from the tunnel process |
| `pqc://status` | `"connected" \| "disconnected"` | On tunnel start/stop |

### Cargo.toml dependencies
```toml
[dependencies]
tauri = { version = "2", features = ["macos-private-api"] }
tauri-plugin-shell = "2"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tokio = { version = "1", features = ["full"] }
```

---

## Frontend Components

### Layout

Single-page layout. No routing needed. Use a dark theme — this is a terminal-adjacent tool.

```
┌─────────────────────────────────────────────────┐
│  PQC WireGuard Dashboard              [status]  │
├──────────────┬──────────────────────────────────┤
│              │                                  │
│   Controls   │         Live Log Stream          │
│   (left)     │         (right, scrollable)      │
│              │                                  │
├──────────────┴──────────────────────────────────┤
│         Benchmark Panel                         │
├─────────────────────────────────────────────────┤
│         Wire Format Reference                   │
└─────────────────────────────────────────────────┘
```

---

### `TunnelControls.tsx`

Buttons and role selector.

**UI elements:**
- Radio/toggle: `Server` | `Client` — selects the role before starting
- `Start Tunnel` button — calls `start_tunnel(role)`, disabled if tunnel is already up
- `Stop Tunnel` button — calls `stop_tunnel()`, disabled if tunnel is not running
- Displays the WSL2 eth0 IP below the buttons (fetch once on mount via a Tauri command that runs `ip addr show eth0 | grep inet`)

**Behaviour:**
- On `Start Tunnel` click, immediately set a local `starting` state and disable the button until `pqc://status` fires with `"connected"` or the first `[PQC] Handshake complete` log line is received
- On `Stop Tunnel` click, call `stop_tunnel()` and reset status

---

### `TunnelStatus.tsx`

A status indicator shown in the top-right header.

- Green pulsing dot + "Connected" when tunnel is up
- Grey dot + "Disconnected" when down
- Yellow dot + "Starting..." during the in-between state
- Listens to `pqc://status` event via `listen()` from `@tauri-apps/api/event`

---

### `LogStream.tsx`

Live scrolling log panel.

**Behaviour:**
- Listens to `pqc://log` events
- Appends each line to a list (cap at last 500 lines to avoid memory growth)
- Auto-scrolls to bottom on new lines unless the user has manually scrolled up
- Colour-codes lines:
  - Lines containing `[PQC]` → cyan
  - Lines containing `error` or `Error` → red
  - Lines containing `Handshake complete` → green bold
  - All other lines → default text colour
- `Clear` button to wipe the log
- `Copy` button to copy all visible logs to clipboard

---

### `BenchmarkPanel.tsx`

Trigger and display benchmark results.

**UI elements:**
- `Run Benchmark` button — calls `run_benchmark()`, shows a spinner while running
- Results display area — parses and shows the benchmark stdout in a structured way:

```
┌─ Handshake Benchmark (N=100) ────────────────┐
│  Min     X.XX ms                             │
│  Max     X.XX ms                             │
│  Mean    X.XX ms                             │
│  P95     X.XX ms                             │
│                                              │
│  ML-KEM-768 encapsulation   X.XX ms avg      │
│  Dilithium Mode2 sign       X.XX ms avg      │
│                                              │
│  vs X25519 ECDH (~0.10 ms): ~Xx overhead     │
└──────────────────────────────────────────────┘
```

- Parse the benchmark stdout string in the frontend using simple line splitting — do not use regex if avoidable
- If the benchmark hasn't been run yet, show: "No results yet. Click Run Benchmark."
- Disable the button while a benchmark is in progress

---

### `WireFormatPanel.tsx`

Static reference panel. Content is derived from `docs/pqc_wire_format.md`.

**UI elements:**
- Two collapsible sections: "Message 1 (Initiator → Responder)" and "Message 2 (Responder → Initiator)"
- Each section shows a table: Field | Offset | Size (bytes)
- A highlighted callout box:
  > Standard WireGuard ephemeral key: **32 bytes** (X25519)
  > ML-KEM-768 public key: **1184 bytes** | ciphertext: **1088 bytes**
- Wireshark filter string in a copyable code block:
  ```
  udp.port == 51820 && udp.length > 1100
  ```
- A `Copy Filter` button next to the filter string

**Note to agent:** Hardcode the wire format table values derived from `docs/pqc_wire_format.md`. Do not attempt to read the file at runtime.

---

## tauri.conf.json Requirements

```json
{
  "productName": "PQC WireGuard Dashboard",
  "version": "0.1.0",
  "bundle": {
    "active": false
  },
  "app": {
    "windows": [
      {
        "title": "PQC WireGuard Dashboard",
        "width": 1100,
        "height": 750,
        "resizable": true,
        "fullscreen": false
      }
    ],
    "security": {
      "csp": null
    }
  }
}
```

Set `bundle.active` to false — no need to package an installer for a demo.

---

## Running the App

The agent must produce a script `demo/run_dashboard.sh`:

```bash
#!/bin/bash
set -e
source "$HOME/.cargo/env"
source "$HOME/.bashrc"
cd "$(dirname "$0")/pqc-dashboard"
cargo tauri dev
```

Running this script is all the user needs to do to launch the dashboard.

---

## Constraints

- Do not add any backend logic beyond the four commands specified. The Rust side is a thin shell.
- Do not use any charting libraries — the benchmark output is text, display it as text.
- Do not use any CSS frameworks other than Tailwind.
- Do not use React Router or any state management library (Zustand, Redux, etc.) — `useState` and `useEffect` are sufficient.
- The app must work entirely offline — no CDN imports in the final build.
- If the tunnel process exits unexpectedly, emit `pqc://status` with `"disconnected"` and log a red error line: `[Dashboard] Tunnel process exited unexpectedly`.
- If any step requires a decision not covered here, stop and ask.

---

## Deliverables Checklist

- [x] `demo/setup_tauri_env.sh` — installs Rust, Tauri deps, Node via fnm
- [x] `demo/pqc-dashboard/` — full scaffolded Tauri + React project
- [x] `src-tauri/src/main.rs` — four commands + two events implemented
- [x] `src/components/TunnelControls.tsx` — role selector, start/stop buttons, eth0 IP display
- [x] `src/components/TunnelStatus.tsx` — live status indicator
- [x] `src/components/LogStream.tsx` — colour-coded live log with clear/copy
- [x] `src/components/BenchmarkPanel.tsx` — trigger + structured results display
- [x] `src/components/WireFormatPanel.tsx` — collapsible tables + Wireshark filter
- [x] `demo/run_dashboard.sh` — single command to launch the app