#!/usr/bin/env sh
# One-line installer for BloodDesk CLI (ultra-light ~1.15 MiB Linux binary).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/Dafenxz0/blooddesk/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/Dafenxz0/blooddesk/main/install.sh | sh -s -- --full
set -eu

VERSION="${BLOODDESK_VERSION:-}"
INSTALL_DIR="${BLOODDESK_DIR:-$HOME/.local/bin}"
EDITION="${BLOODDESK_EDITION:-cli}"
UNINSTALL=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --full) EDITION="full" ;;
    --cli) EDITION="cli" ;;
    --version) shift; VERSION="${1:-}" ;;
    --dir) shift; INSTALL_DIR="${1:-$INSTALL_DIR}" ;;
    --uninstall) UNINSTALL=1 ;;
    -h|--help)
      echo "BloodDesk installer: curl -fsSL https://raw.githubusercontent.com/Dafenxz0/blooddesk/main/install.sh | sh"
      echo "Flags: --cli (default, 1.15 MiB) | --full (GUI + viewer) | --version vX.Y.Z | --dir PATH | --uninstall"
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
  echo "[blooddesk] macOS prebuilt binaries are Coming Soon (experimental source: native/platform_macos.c)." >&2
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

REPO="https://github.com/Dafenxz0/blooddesk"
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
else
  URL="$REPO/releases/latest/download/$ASSET"
fi

# The suggested PATH must still work after changing directory.
case "$INSTALL_DIR" in
  /*) ;;
  *) INSTALL_DIR="$PWD/$INSTALL_DIR" ;;
esac
mkdir -p "$INSTALL_DIR"
TMP="$(mktemp "$INSTALL_DIR/.$ASSET.tmp.XXXXXX")"
trap 'rm -f "$TMP"' EXIT

echo "  Downloading BloodDesk ($ASSET)..."
if command -v curl >/dev/null 2>&1; then
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --retry-delay 2 "$URL" -o "$TMP"
elif command -v wget >/dev/null 2>&1; then
  wget --https-only -qO "$TMP" "$URL"
else
  echo "[blooddesk] curl or wget is required." >&2
  exit 1
fi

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
