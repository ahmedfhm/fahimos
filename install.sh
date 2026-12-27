#!/bin/sh
# FAHIMOS OS installer.
# Downloads the single-file binary from the GitHub release, verifies its SHA-256
# checksum and installs it as "fahimos". Nothing else on the system is changed.
#
#   curl -fsSL https://github.com/ahmedfhm/fahimos/releases/latest/download/install.sh | sh
#
# Options (environment): FAHIMOS_VERSION=v0.2.0  FAHIMOS_DIR=/usr/local/bin
set -eu

REPO="${FAHIMOS_REPO:-ahmedfhm/fahimos}"
VERSION="${FAHIMOS_VERSION:-latest}"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64 | Linux-amd64) ASSET=fahimos-linux-x86_64 ;;
  Linux-aarch64 | Linux-arm64) ASSET=fahimos-linux-arm64 ;;
  *)
    echo "No prebuilt binary for $(uname -s) $(uname -m)." >&2
    echo "Install from source instead: pipx install git+https://github.com/$REPO" >&2
    exit 1 ;;
esac

if [ -n "${FAHIMOS_BASE_URL:-}" ]; then
  BASE="$FAHIMOS_BASE_URL"
elif [ "$VERSION" = latest ]; then
  BASE="https://github.com/$REPO/releases/latest/download"
else
  BASE="https://github.com/$REPO/releases/download/$VERSION"
fi

if [ "$(id -u)" = 0 ]; then DEST="${FAHIMOS_DIR:-/usr/local/bin}"; else DEST="${FAHIMOS_DIR:-$HOME/.local/bin}"; fi

fetch() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then wget -qO "$2" "$1"
  else echo "Need curl or wget." >&2; exit 1; fi
}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

echo "FAHIMOS OS · downloading $ASSET ($VERSION)"
fetch "$BASE/$ASSET" "$TMP/$ASSET"
fetch "$BASE/SHA256SUMS" "$TMP/SHA256SUMS"

EXPECTED=$(awk -v f="$ASSET" '$2 == f || $2 == "*" f {print $1}' "$TMP/SHA256SUMS")
ACTUAL=$(sha256sum "$TMP/$ASSET" | awk '{print $1}')
if [ -z "$EXPECTED" ] || [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "Checksum mismatch for $ASSET, nothing installed." >&2
  exit 1
fi
echo "Checksum OK"

mkdir -p "$DEST"
install -m 755 "$TMP/$ASSET" "$DEST/fahimos"

if ! "$DEST/fahimos" --version >/dev/null 2>&1; then
  echo "Installed to $DEST/fahimos but it does not start on this system." >&2
  echo "Install from source instead: pipx install git+https://github.com/$REPO" >&2
  exit 1
fi

echo "Installed $("$DEST/fahimos" --version) to $DEST/fahimos"

# Make the "fahimos" command available in the shell.
case ":$PATH:" in
  *":$DEST:"*) ON_PATH=1 ;;
  *) ON_PATH=0 ;;
esac
if [ "$ON_PATH" = 0 ] && [ "${FAHIMOS_NO_PATH:-}" != 1 ]; then
  MARK="# Added by the FAHIMOS OS installer"
  LINE="export PATH=\"$DEST:\$PATH\""
  for rc in "$HOME/.profile" "$HOME/.bashrc" "$HOME/.zshrc"; do
    case "$rc" in
      */.profile) ;;                                  # always ensure ~/.profile (login shells)
      *) [ -f "$rc" ] || continue ;;                  # other shells only if they are in use
    esac
    if ! grep -qs "$MARK" "$rc"; then
      printf '\n%s\n%s\n' "$MARK" "$LINE" >> "$rc"
      echo "Added $DEST to PATH in $rc"
    fi
  done
  if [ -d "$HOME/.config/fish" ] && command -v fish >/dev/null 2>&1; then
    fish -c "fish_add_path -U '$DEST'" >/dev/null 2>&1 && echo "Added $DEST to PATH for fish"
  fi
  # Usable at once for every user when /usr/local/bin is writable
  if [ "$DEST" != /usr/local/bin ] && [ -w /usr/local/bin ] && [ ! -e /usr/local/bin/fahimos ]; then
    ln -s "$DEST/fahimos" /usr/local/bin/fahimos && ON_PATH=1 && echo "Linked /usr/local/bin/fahimos"
  fi
fi

if [ "$ON_PATH" = 1 ]; then
  echo "Ready. Start it with: fahimos"
elif [ -t 1 ] && [ -r /dev/tty ] && [ "${FAHIMOS_NO_SHELL:-}" != 1 ] && [ -n "${SHELL:-}" ]; then
  echo "Ready. Opening a new shell where the command works (type exit to return)."
  echo "Start it with: fahimos"
  PATH="$DEST:$PATH" exec "$SHELL" -l </dev/tty
else
  echo "Ready. Open a new terminal (or run: export PATH=\"$DEST:\$PATH\") and start it with: fahimos"
fi
