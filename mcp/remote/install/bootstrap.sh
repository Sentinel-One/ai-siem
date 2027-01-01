#!/usr/bin/env bash
# One-command install from GitHub (macOS, Linux): downloads the public Sentinel-One/ai-siem
# repository, or updates the copy it downloaded before, then runs mcp/remote/install/install.sh
# from it with the same options.
#
#   bash <(curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/remote/install/bootstrap.sh)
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
# An http(s) remote URL without any user or token part, for comparing and printing.
no_creds() { printf '%s' "$1" | sed -E 's#^(https?://)[^/@]*@#\1#'; }
# The same URL in one form: no credentials, lower case, no trailing slash or .git, ssh:// as git@.
url_key() {
  local u; u="$(no_creds "$1" | tr '[:upper:]' '[:lower:]')"; u="${u%/}"; u="${u%.git}"
  printf '%s' "${u/#ssh:\/\/git@github.com\//git@github.com:}"
}

# A folder is replaced only when it is empty or holds a copy of this repository.
replaceable() { [ ! -e "$1" ] || [ -f "$1/$INSTALLER" ] || [ -z "$(ls -A "$1" 2>/dev/null)" ]; }
# A failed clone or download removes its temporary folder instead of leaving it beside the copy.
tmp=""
trap '[ -n "$tmp" ] && [ -d "$tmp" ] && find "$tmp" -depth -delete' EXIT

if command -v git >/dev/null; then
  if [ -d "$DIR/.git" ]; then
    # Update and run only a copy of this repository, never another working copy in that folder.
    # The configured URL, not the one after insteadOf rewrites, which a git setup may add.
    origin="$(git -C "$DIR" config --get remote.origin.url 2>/dev/null || true)"
    case "$(url_key "$origin")" in
      "$(url_key "$REPO_URL")"|"$(url_key "${REPO_URL/https:\/\/github.com\//git@github.com:}")") ;;
      *) echo "$DIR is a git copy of $(if [ -n "$origin" ]; then no_creds "$origin"; else echo 'an unknown repository'; fi), not $REPO_URL. Set S1_AI_SIEM_DIR to another folder." >&2; exit 1 ;;
    esac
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
