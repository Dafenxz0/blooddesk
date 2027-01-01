#!/usr/bin/env bash
# Builds the ultra-lightweight standalone BloodDesk CLI edition on Linux (no X11 GUI or viewer).
set -euo pipefail

OUT="${1:-blooddesk-cli-linux-$(uname -m)}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
case "$OUT" in
  /*) OUT_ABS="$OUT" ;;
  *)  OUT_ABS="$REPO/$OUT" ;;
esac

STAGE="$(mktemp -d)"
cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT

cp -R "$REPO/src" "$STAGE/src"
cp -R "$REPO/native" "$STAGE/native"
[ -f "$REPO/package.lock" ] && cp "$REPO/package.lock" "$STAGE/package.lock"

sed -E \
  -e 's|"native/gui_linux\.c",[[:space:]]*"native/viewer_linux\.c"|"native/cli_stubs.c"|g' \
  -e 's|"native/gui_macos\.c",[[:space:]]*"native/viewer_macos\.c"|"native/cli_stubs.c"|g' \
  "$REPO/package.blood" > "$STAGE/package.blood"

(cd "$STAGE" && blood build --release --opt z --lto full -o "$OUT_ABS")
chmod +x "$OUT_ABS"
ls -lh "$OUT_ABS"
