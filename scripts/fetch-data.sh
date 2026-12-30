#!/usr/bin/env bash
# Refresh the local pattern-bank data under ./data (gitignored).
#
# Bank data is not bundled with this repository. Point the script at a local
# copy or at git URLs you control:
#
#   AUDIT_BANK_SOURCE_DIR=/path/to/banks npm run fetch-data
#     Copies bug-bank/, sec-bank/ and bug-bank-entry.schema.json from that
#     directory into ./data when present.
#
#   AUDIT_BUG_BANK_URL=<git-url> AUDIT_SECURITY_BANK_URL=<git-url> npm run fetch-data
#     Clones or fast-forward pulls each bank repository into ./data.
#     Use your own git credentials; no token is embedded in a URL here.
#
# With neither set, the script explains the options and exits non-zero.
# The bundled packs/ still work without bank data.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA="$ROOT/data"
mkdir -p "$DATA"

fetch_git() {
  local url="$1" dest="$2" label="$3"
  if [ -d "$dest/.git" ]; then
    echo "==> $label (pull)"
    if git -C "$dest" remote get-url origin >/dev/null 2>&1; then
      git -C "$dest" remote set-url origin "$url"
    else
      git -C "$dest" remote add origin "$url"
    fi
    git -C "$dest" pull --ff-only --depth 1 >/dev/null 2>&1 \
      || echo "    (skipped pull; local copy kept)"
  else
    echo "==> $label (clone)"
    GIT_TERMINAL_PROMPT=0 git clone --depth 1 "$url" "$dest" >/dev/null
  fi
}

did_work=0

if [ -n "${AUDIT_BANK_SOURCE_DIR:-}" ]; then
  SRC="$AUDIT_BANK_SOURCE_DIR"
  if [ ! -d "$SRC" ]; then
    echo "AUDIT_BANK_SOURCE_DIR is not a directory: $SRC" >&2
    exit 1
  fi
  SRC_REAL="$(cd "$SRC" && pwd -P)"
  DATA_REAL="$(cd "$DATA" && pwd -P)"
  case "$SRC_REAL" in
    "$DATA_REAL"|"$DATA_REAL"/*)
      echo "AUDIT_BANK_SOURCE_DIR must not be inside ./data: $SRC" >&2
      exit 1
      ;;
  esac
  case "$DATA_REAL" in
    "$SRC_REAL"/*)
      echo "AUDIT_BANK_SOURCE_DIR must not contain ./data: $SRC" >&2
      exit 1
      ;;
  esac
  for part in bug-bank sec-bank; do
    if [ -d "$SRC/$part" ]; then
      echo "==> $part (copy from AUDIT_BANK_SOURCE_DIR)"
      rm -rf "$DATA/$part"
      cp -R "$SRC/$part" "$DATA/$part"
      did_work=1
    fi
  done
  if [ -f "$SRC/bug-bank-entry.schema.json" ]; then
    cp "$SRC/bug-bank-entry.schema.json" "$DATA/"
    did_work=1
  fi
fi

if [ -n "${AUDIT_BUG_BANK_URL:-}" ]; then
  fetch_git "$AUDIT_BUG_BANK_URL" "$DATA/bug-bank-repo" "bug bank"
  if [ -d "$DATA/bug-bank-repo/bug-bank" ]; then
    rm -rf "$DATA/bug-bank"
    cp -R "$DATA/bug-bank-repo/bug-bank" "$DATA/bug-bank"
  fi
  did_work=1
fi

if [ -n "${AUDIT_SECURITY_BANK_URL:-}" ]; then
  fetch_git "$AUDIT_SECURITY_BANK_URL" "$DATA/sec-bank" "security bank"
  did_work=1
fi

if [ "$did_work" -eq 0 ]; then
  cat >&2 <<'EOF'
No bank data source configured.

Set one of:
  AUDIT_BANK_SOURCE_DIR=/path/to/banks
  AUDIT_BUG_BANK_URL=<git-url> and/or AUDIT_SECURITY_BANK_URL=<git-url>

Bank data lives in ./data (gitignored) and is not bundled with this
repository. The bundled packs/ work without it.
EOF
  exit 1
fi

BUG_COUNT=0
SEC_COUNT=0
if [ -d "$DATA/bug-bank" ]; then
  BUG_COUNT="$(find "$DATA/bug-bank" -name '*.json' | wc -l | tr -d ' ')"
fi
if [ -f "$DATA/sec-bank/data/patterns.jsonl" ]; then
  SEC_COUNT="$(wc -l < "$DATA/sec-bank/data/patterns.jsonl" | tr -d ' ')"
fi
echo "done: bug-bank=$BUG_COUNT files, sec-bank=$SEC_COUNT patterns"
rm -f "$DATA/.cache/bug-bank-vectors.json"
