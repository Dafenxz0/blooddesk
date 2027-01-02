#!/usr/bin/env sh
# One-line installer for BloodDesk CLI (ultra-light ~1.15 MiB Linux binary).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/Dafenxz0/blooddesk/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/Dafenxz0/blooddesk/main/install.sh | sh -s -- --full
set -eu

VERSION="${BLOODDESK_VERSION:-}"
CHANNEL="${BLOODDESK_CHANNEL:-stable}"
INSTALL_DIR="${BLOODDESK_DIR:-$HOME/.local/bin}"
EDITION="${BLOODDESK_EDITION:-cli}"
UNINSTALL=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --full) EDITION="full" ;;
    --cli) EDITION="cli" ;;
    --version) [ "$#" -ge 2 ] || { echo "[blooddesk] --version requires a value." >&2; exit 2; }; shift; VERSION="$1" ;;
    --channel) [ "$#" -ge 2 ] || { echo "[blooddesk] --channel requires a value." >&2; exit 2; }; shift; CHANNEL="$1" ;;
    --dir) [ "$#" -ge 2 ] || { echo "[blooddesk] --dir requires a value." >&2; exit 2; }; shift; INSTALL_DIR="$1" ;;
    --uninstall) UNINSTALL=1 ;;
    -h|--help)
      echo "BloodDesk installer: curl -fsSL https://raw.githubusercontent.com/Dafenxz0/blooddesk/main/install.sh | sh"
      echo "Flags: --cli (default, 1.15 MiB) | --full (GUI + viewer) | --channel stable|nightly | --version vX.Y.Z | --dir PATH | --uninstall"
      exit 0
      ;;
    *)
      echo "[blooddesk] unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

if [ "$UNINSTALL" -eq 1 ]; then
  rm -f "$INSTALL_DIR/blooddesk" "$INSTALL_DIR/blooddesk-cli"
  echo "[blooddesk] Uninstalled from $INSTALL_DIR"
  exit 0
fi

OS="$(uname -s)"
ARCH="$(uname -m)"
if [ "$OS" = "Darwin" ]; then
  echo "[blooddesk] Download BloodDesk-macos-universal.dmg (Experimental, arm64 + x86_64) from https://github.com/Dafenxz0/blooddesk/releases/latest" >&2
  echo "[blooddesk] After dragging to /Applications, run: xattr -dr com.apple.quarantine /Applications/BloodDesk.app" >&2
  exit 1
fi
if [ "$OS" != "Linux" ]; then
  echo "[blooddesk] Unsupported OS '$OS'. On Windows use: irm https://raw.githubusercontent.com/Dafenxz0/blooddesk/main/install.ps1 | iex" >&2
  exit 1
fi
case "$ARCH" in
  x86_64|amd64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="aarch64" ;;
  *)
    echo "[blooddesk] Prebuilt Linux binaries currently target x86_64 and aarch64 (detected: $ARCH)." >&2
    exit 1
    ;;
esac
# A 32-bit userland on a 64-bit kernel (Raspberry Pi OS 32-bit) cannot run the aarch64 binary.
if [ "$ARCH" = "aarch64" ] && [ "$(getconf LONG_BIT 2>/dev/null || echo 64)" = "32" ]; then
  echo "[blooddesk] This system is 32-bit; the aarch64 binary needs a 64-bit one." >&2
  exit 1
fi

if [ "$EDITION" = "full" ]; then
  ASSET="blooddesk-linux-$ARCH"
  PRIMARY="blooddesk"
  ALIAS="blooddesk-cli"
else
  ASSET="blooddesk-cli-linux-$ARCH"
  PRIMARY="blooddesk-cli"
  ALIAS="blooddesk"
fi

case "$CHANNEL" in
  stable|nightly) ;;
  *)
    echo "[blooddesk] Invalid channel '$CHANNEL' (expected 'stable' or 'nightly')." >&2
    exit 2
    ;;
esac

REPO="https://github.com/Dafenxz0/blooddesk"
API_REPO="https://api.github.com/repos/Dafenxz0/blooddesk"

fetch_https() {
  _src="$1"
  _dst="$2"
  if command -v curl >/dev/null 2>&1; then
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --retry-delay 2 "$_src" -o "$_dst"
  elif command -v wget >/dev/null 2>&1; then
    wget --https-only -qO "$_dst" "$_src"
  else
    echo "[blooddesk] curl or wget is required." >&2
    exit 1
  fi
}

if [ -n "$VERSION" ]; then
  if ! printf '%s\n' "$VERSION" | grep -Eq '^v?[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$'; then
    echo "[blooddesk] Invalid version '$VERSION' (expected semver like v1.2.3)." >&2
    exit 2
  fi
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *)  TAG="v$VERSION" ;;
  esac
  URL="$REPO/releases/download/$TAG/$ASSET"
  SUMS_URL="$REPO/releases/download/$TAG/SHA256SUMS"
elif [ "$CHANNEL" = "nightly" ]; then
  JSON_TMP="$(mktemp "${TMPDIR:-/tmp}/blooddesk-rel.XXXXXX")"
  fetch_https "$API_REPO/releases?per_page=1" "$JSON_TMP"
  if command -v python3 >/dev/null 2>&1; then
    TAG="$(python3 -c 'import json,sys; d=json.load(sys.stdin); print((d[0] if isinstance(d,list) and d else d).get("tag_name",""))' < "$JSON_TMP" 2>/dev/null || true)"
  else
    TAG="$(tr -d '\r\n' < "$JSON_TMP" | grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' | head -n 1 | sed 's/.*"\([^"]*\)"$/\1/')"
  fi
  rm -f "$JSON_TMP"
  if ! printf '%s\n' "$TAG" | grep -Eq '^v?[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$'; then
    echo "[blooddesk] Failed to resolve newest nightly release tag." >&2
    exit 1
  fi
  URL="$REPO/releases/download/$TAG/$ASSET"
  SUMS_URL="$REPO/releases/download/$TAG/SHA256SUMS"
else
  URL="$REPO/releases/latest/download/$ASSET"
  SUMS_URL="$REPO/releases/latest/download/SHA256SUMS"
fi

# The suggested PATH must still work after changing directory.
case "$INSTALL_DIR" in
  /*) ;;
  *) INSTALL_DIR="$PWD/$INSTALL_DIR" ;;
esac
mkdir -p "$INSTALL_DIR"
TMP="$(mktemp "$INSTALL_DIR/.$ASSET.tmp.XXXXXX")"
SUMS_TMP="$(mktemp "$INSTALL_DIR/.SHA256SUMS.tmp.XXXXXX")"
trap 'rm -f "$TMP" "$SUMS_TMP"' EXIT

echo "  Downloading BloodDesk ($ASSET, channel=$CHANNEL)..."
fetch_https "$URL" "$TMP"

echo "  Verifying SHA256SUMS..."
if ! fetch_https "$SUMS_URL" "$SUMS_TMP"; then
  echo "[blooddesk] ERROR: failed to download SHA256SUMS — aborting install." >&2
  exit 1
fi
EXPECTED="$(awk -v target="$ASSET" '{ sub(/\r$/, ""); if ($2 == target || $2 == ("*" target)) { print tolower($1); exit } }' "$SUMS_TMP")"
if ! printf '%s\n' "$EXPECTED" | grep -Eq '^[0-9a-f]{64}$'; then
  echo "[blooddesk] ERROR: no valid SHA-256 entry for '$ASSET' in SHA256SUMS — aborting install." >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "$TMP" | awk '{ print tolower($1) }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "$TMP" | awk '{ print tolower($1) }')"
else
  echo "[blooddesk] ERROR: sha256sum or shasum is required to verify SHA256SUMS." >&2
  exit 1
fi
if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "[blooddesk] ERROR: SHA-256 mismatch for $ASSET (expected $EXPECTED, got $ACTUAL) — aborting install." >&2
  exit 1
fi
rm -f "$SUMS_TMP"

BYTES="$(wc -c < "$TMP" | tr -d ' ')"
if [ "$BYTES" -lt 102400 ]; then
  echo "[blooddesk] Downloaded file is unexpectedly small ($BYTES bytes) — aborting." >&2
  exit 1
fi
MAGIC="$(od -An -tx1 -N4 "$TMP" | tr -d ' \n')"
if [ "$MAGIC" != "7f454c46" ]; then
  echo "[blooddesk] Downloaded file is not a valid ELF binary." >&2
  exit 1
fi

chmod 755 "$TMP"
mv -f "$TMP" "$INSTALL_DIR/$PRIMARY"
ln -sf "$PRIMARY" "$INSTALL_DIR/$ALIAS"
trap - EXIT

echo "  Installed -> $INSTALL_DIR/$PRIMARY ($BYTES bytes) + alias $ALIAS"
case ":${PATH:-}:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    echo ""
    echo "  Add to PATH to run 'blooddesk' anywhere:"
    echo "    export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac

if [ "$EDITION" = "full" ]; then
  "$INSTALL_DIR/$PRIMARY" info
else
  "$INSTALL_DIR/$PRIMARY"
fi
