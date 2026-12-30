#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/engine"
mkdir -p bin
GO_BIN="${GO_BIN:-$(command -v go || true)}"
if [ -z "$GO_BIN" ] && [ -x "$HOME/.local/bin/go" ]; then GO_BIN="$HOME/.local/bin/go"; fi
if [ -z "$GO_BIN" ]; then echo "go toolchain not found (install Go 1.24+ or set GO_BIN)" >&2; exit 1; fi
"$GO_BIN" build -o bin/audit-engine ./cmd/audit-engine
echo "built $ROOT/engine/bin/audit-engine"
