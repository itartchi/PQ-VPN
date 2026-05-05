#!/bin/bash
cd "$(dirname "$0")/.."
go run demo/tools/apply-config/main.go --config pqc-vpn.toml "$@"
