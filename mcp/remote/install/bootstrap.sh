#!/usr/bin/env bash
# One-command install from GitHub (macOS, Linux): downloads the public Sentinel-One/ai-siem
# repository, or updates the copy it downloaded before, then runs mcp/remote/install/install.sh
# from it with the same options.
#
#   bash <(curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/remote/install/bootstrap.sh)
#   ... --reports            add the report libraries
#   ... --enable-write       later, the optional second step
#
# Needs Docker, and git or curl with unzip (with git the copy is a shallow clone that
# install.sh --upgrade can update; without it the repository zip is downloaded).
# S1_AI_SIEM_DIR changes where the copy goes (default ~/.local/share/sentinelone-ai-siem).
set -euo pipefail

REPO_URL="https://github.com/Sentinel-One/ai-siem"
ZIP_URL="https://codeload.github.com/Sentinel-One/ai-siem/zip/refs/heads/main"
DIR="${S1_AI_SIEM_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/sentinelone-ai-siem}"
INSTALLER="mcp/remote/install/install.sh"

say() { echo "[s1-secops] $*"; }

# A folder is replaced only when it is empty or holds a copy of this repository.
replaceable() { [ ! -e "$1" ] || [ -f "$1/$INSTALLER" ] || [ -z "$(ls -A "$1" 2>/dev/null)" ]; }

if command -v git >/dev/null; then
  if [ -d "$DIR/.git" ]; then
    say "Updating $DIR"
    git -C "$DIR" pull --ff-only --quiet
  else
    replaceable "$DIR" || { echo "$DIR exists and is not a copy of the repository. Set S1_AI_SIEM_DIR to another folder." >&2; exit 1; }
    say "Cloning $REPO_URL into $DIR"
    mkdir -p "$(dirname "$DIR")"
    tmp="$(mktemp -d "$(dirname "$DIR")/.ai-siem.XXXXXX")"
    git clone --depth 1 --quiet "$REPO_URL.git" "$tmp/ai-siem"
    if [ -e "$DIR" ]; then find "$DIR" -depth -delete; fi
    mv "$tmp/ai-siem" "$DIR"
    rmdir "$tmp"
  fi
else
  if ! command -v curl >/dev/null || ! command -v unzip >/dev/null; then echo "Install git (or curl and unzip) and run this again." >&2; exit 1; fi
  replaceable "$DIR" || { echo "$DIR exists and is not a copy of the repository. Set S1_AI_SIEM_DIR to another folder." >&2; exit 1; }
  say "Downloading the repository into $DIR"
  mkdir -p "$(dirname "$DIR")"
  tmp="$(mktemp -d "$(dirname "$DIR")/.ai-siem.XXXXXX")"
  curl -fsSL "$ZIP_URL" -o "$tmp/ai-siem.zip"
  unzip -q "$tmp/ai-siem.zip" -d "$tmp"
  [ -f "$tmp/ai-siem-main/$INSTALLER" ] || { echo "The download does not contain $INSTALLER." >&2; exit 1; }
  if [ -e "$DIR" ]; then find "$DIR" -depth -delete; fi
  mv "$tmp/ai-siem-main" "$DIR"
  find "$tmp" -depth -delete
fi

# Prompts (console URL, token) read from the terminal even when this script came through a pipe.
# Without a terminal (CI, automation), /dev/tty cannot be opened, so the installer keeps stdin.
if [ -t 0 ] || ! (: </dev/tty) 2>/dev/null; then exec "$DIR/$INSTALLER" "$@"; fi
exec "$DIR/$INSTALLER" "$@" </dev/tty
