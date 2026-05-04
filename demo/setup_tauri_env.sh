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
