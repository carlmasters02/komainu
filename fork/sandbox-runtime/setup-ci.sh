#!/usr/bin/env bash
# CI only: installs the sandbox runtime exactly as fork/sandbox-runtime/bun.lock pins it, and writes `srt` wrappers.
#   fork/sandbox-runtime/setup-ci.sh <dir>
# Writes <dir>/node/srt (runs srt on Node.js, when Node is installed) and <dir>/bun/srt (runs it on Bun, the way
# fork/install.sh sets it up for users without Node). Put the one you want first on PATH.
set -euo pipefail

OUT="${1:?usage: setup-ci.sh <dir>}"
HERE="$(cd "$(dirname "$0")" && pwd)"
(cd "$HERE" && bun install --frozen-lockfile --ignore-scripts >/dev/null)
CLI="$HERE/node_modules/@anthropic-ai/sandbox-runtime/dist/cli.js"
[ -f "$CLI" ] || { echo "✗ the pinned sandbox runtime did not install ($CLI is missing)" >&2; exit 1; }

mkdir -p "$OUT/bun"
printf '#!/bin/sh\nexec "%s" --bun "%s" "$@"\n' "$(command -v bun)" "$CLI" > "$OUT/bun/srt"
chmod 755 "$OUT/bun/srt"
if command -v node >/dev/null; then
  mkdir -p "$OUT/node"
  printf '#!/bin/sh\nexec "%s" "%s" "$@"\n' "$(command -v node)" "$CLI" > "$OUT/node/srt"
  chmod 755 "$OUT/node/srt"
fi
echo "✓ sandbox runtime $("$OUT/bun/srt" --version) from fork/sandbox-runtime/bun.lock"
