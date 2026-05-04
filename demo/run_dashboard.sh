#!/bin/bash
set -e
source "$HOME/.cargo/env" || true
source "$HOME/.bashrc" || true
export GDK_BACKEND=x11
export WEBKIT_DISABLE_COMPOSITING_MODE=1
cd "$(dirname "$0")/pqc-dashboard"
cargo tauri dev
