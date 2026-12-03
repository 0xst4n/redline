#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [[ "${1:-}" == "--debug" ]]; then
    cargo build
    cp -f "target/debug/redline" "redline"
else
    cargo build --release
    cp -f "target/release/redline" "redline"
fi

echo "Built: $SCRIPT_DIR/redline"
