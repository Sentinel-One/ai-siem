#!/usr/bin/env bash
# Offline tests for bootstrap.sh and bootstrap.ps1: the folder safety checks, install and update
# from a local stand-in for the repository, and that a failed clone or download removes its
# temporary folder. Network access is cut with an unreachable proxy, so nothing is fetched from the
# internet. The PowerShell cases run when pwsh is installed and are skipped otherwise; with
# REQUIRE_PWSH=1, as in CI, a skipped PowerShell case fails the run.
#
#   bash remote/install/test-bootstrap.sh
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
PASS=0
FAIL=0
SRV=""
cleanup() { [ -n "$SRV" ] && { kill "$SRV"; wait "$SRV"; } 2>/dev/null; find "$WORK" -depth -delete 2>/dev/null || true; }
trap cleanup EXIT

ok() { PASS=$((PASS + 1)); echo "PASS  $1"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL  $1"; }
# Temporary download folders the bootstraps create beside the destination.
leftovers() { find "$1" -maxdepth 1 -name '.ai-siem*' | wc -l | tr -d ' '; }

# A PATH with the tools bootstrap.sh needs but no git, so it takes the download path.
NOGIT="$WORK/nogit-bin"
mkdir -p "$NOGIT"
for t in bash env mktemp dirname ls find mkdir mv rmdir sed tr cat curl unzip; do
  p="$(command -v "$t" 2>/dev/null)" && ln -s "$p" "$NOGIT/$t"
done
DEAD_PROXY="http://127.0.0.1:9"
# The download path needs curl and unzip; without them its cases are skipped.
HAS_DL=true; { command -v curl >/dev/null && command -v unzip >/dev/null; } || HAS_DL=false
skip_mode() {
  [ "$1" = git ] && ! command -v git >/dev/null && { echo "SKIP  sh (git): git is not installed"; return 0; }
  [ "$1" = nogit ] && ! $HAS_DL && { echo "SKIP  sh (nogit): curl or unzip is not installed"; return 0; }
  return 1
}

# run_sh NAME DIR [nogit]: runs bootstrap.sh against DIR with the network cut.
run_sh() {
  local path="$PATH"; [ "${3:-}" = nogit ] && path="$NOGIT"
  env -i HOME="$WORK/home" PATH="$path" S1_AI_SIEM_DIR="$2" \
    https_proxy="$DEAD_PROXY" HTTPS_PROXY="$DEAD_PROXY" GIT_TERMINAL_PROMPT=0 \
    bash "$HERE/bootstrap.sh" >"$WORK/out" 2>&1
}

mkdir -p "$WORK/home"

# 1. A folder holding other files is refused and left as it was.
for mode in git nogit; do
  skip_mode "$mode" && continue
  d="$WORK/sh-$mode-other/copy"; mkdir -p "$d"; echo keep >"$d/keep.txt"
  if ! run_sh x "$d" "$mode" && grep -q 'not a copy of the repository' "$WORK/out" && [ -f "$d/keep.txt" ]; then
    ok "sh ($mode): a folder with other files is refused and kept"
  else bad "sh ($mode): a folder with other files is refused and kept"; fi
done

# 2. A git copy of another repository is refused and left as it was.
if command -v git >/dev/null; then
  d="$WORK/sh-foreign-git/copy"; mkdir -p "$d"; echo keep >"$d/keep.txt"
  git -C "$d" init -q && git -C "$d" remote add origin https://github.com/example/other.git
  if ! run_sh x "$d" && grep -q 'is a git copy of https://github.com/example/other.git' "$WORK/out" && [ -f "$d/keep.txt" ]; then
    ok "sh (git): a git copy of another repository is refused and kept"
  else bad "sh (git): a git copy of another repository is refused and kept"; fi
fi

# 3. A failed clone or download leaves no temporary folder behind.
for mode in git nogit; do
  skip_mode "$mode" && continue
  parent="$WORK/sh-$mode-fail"; mkdir -p "$parent"
  if ! run_sh x "$parent/copy" "$mode" && [ "$(leftovers "$parent")" = 0 ] && [ ! -e "$parent/copy" ]; then
    ok "sh ($mode): a failed $( [ "$mode" = git ] && echo clone || echo download) leaves nothing behind"
  else bad "sh ($mode): a failed $( [ "$mode" = git ] && echo clone || echo download) leaves nothing behind ($(leftovers "$parent") temporary folders)"; fi
done

# 4. A successful clone or download installs, a second run updates the same copy, and neither
#    leaves anything behind. A local repository and zip stand in for GitHub.
SRC="$WORK/src/ai-siem-main"
mkdir -p "$SRC/mcp/remote/install"
printf '#!/bin/sh\necho "installer ran $*"\n' >"$SRC/mcp/remote/install/install.sh"
chmod 755 "$SRC/mcp/remote/install/install.sh"
# shellcheck disable=SC2016 # $args is PowerShell, written literally.
printf 'Write-Output "installer ran $args"\n' >"$SRC/mcp/remote/install/install.ps1"
LOCAL="$WORK/bootstrap-local.sh"
if command -v git >/dev/null; then
  git -C "$SRC" init -q && git -C "$SRC" add -A &&
    git -C "$SRC" -c user.name=t -c user.email=t@example.com commit -q -m init &&
    git clone -q --bare "$SRC" "$WORK/src/ai-siem.git"
fi
(cd "$WORK/src" && zip -qr "$WORK/src.zip" ai-siem-main) 2>/dev/null
sed -e "s#^REPO_URL=.*#REPO_URL=\"file://$WORK/src/ai-siem\"#" -e "s#^ZIP_URL=.*#ZIP_URL=\"file://$WORK/src.zip\"#" \
  "$HERE/bootstrap.sh" >"$LOCAL"
run_local() {
  local path="$PATH"; [ "$2" = nogit ] && path="$NOGIT"
  env -i HOME="$WORK/home" PATH="$path" S1_AI_SIEM_DIR="$1" bash "$LOCAL" --yes >"$WORK/out" 2>&1 </dev/null
}
for mode in git nogit; do
  skip_mode "$mode" && continue
  [ "$mode" = nogit ] && [ ! -f "$WORK/src.zip" ] && { echo "SKIP  sh (nogit): zip is not installed"; continue; }
  parent="$WORK/sh-$mode-ok"; mkdir -p "$parent"
  if run_local "$parent/copy" "$mode" && grep -q 'installer ran --yes' "$WORK/out" &&
    run_local "$parent/copy" "$mode" && grep -q 'installer ran --yes' "$WORK/out" &&
    [ -f "$parent/copy/mcp/remote/install/install.sh" ] && [ "$(leftovers "$parent")" = 0 ]; then
    ok "sh ($mode): install, then update the same copy, with nothing left behind"
  else bad "sh ($mode): install, then update the same copy, with nothing left behind"; sed 's/^/      /' "$WORK/out"; fi
done

# skip_ps REASON: a skipped PowerShell case fails instead when REQUIRE_PWSH=1 (set in CI).
skip_ps() {
  if [ "${REQUIRE_PWSH:-}" = 1 ]; then bad "ps: $1 (REQUIRE_PWSH=1)"; else echo "SKIP  ps: $1"; fi
}

# PowerShell: the same cases for bootstrap.ps1, without git (an empty PATH hides it).
if command -v pwsh >/dev/null; then
  PS_BIN="$(command -v pwsh)"
  # Kept through env -i: PowerShell needs it on a machine without ICU libraries (see ci.yml).
  PS_ICU="DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=${DOTNET_SYSTEM_GLOBALIZATION_INVARIANT:-0}"
  run_ps() {
    env -i HOME="$WORK/home" PATH="$WORK/empty-bin" S1_AI_SIEM_DIR="$1" "$PS_ICU" \
      https_proxy="$DEAD_PROXY" HTTPS_PROXY="$DEAD_PROXY" \
      "$PS_BIN" -NoProfile -NonInteractive -File "$HERE/bootstrap.ps1" >"$WORK/out" 2>&1
  }
  mkdir -p "$WORK/empty-bin"
  d="$WORK/ps-other/copy"; mkdir -p "$d"; echo keep >"$d/keep.txt"
  if ! run_ps "$d" && grep -q 'not a copy of the repository' "$WORK/out" && [ -f "$d/keep.txt" ]; then
    ok "ps: a folder with other files is refused and kept"
  else bad "ps: a folder with other files is refused and kept"; fi
  parent="$WORK/ps-fail"; mkdir -p "$parent"
  if ! run_ps "$parent/copy" && [ "$(leftovers "$parent")" = 0 ] && [ ! -e "$parent/copy" ]; then
    ok "ps: a failed download leaves nothing behind"
  else bad "ps: a failed download leaves nothing behind ($(leftovers "$parent") temporary folders)"; fi
  # Install, then update the same copy, from the stand-in zip on a local web server
  # (Invoke-WebRequest has no file:// support).
  if command -v python3 >/dev/null && [ -f "$WORK/src.zip" ]; then
    python3 -c 'import http.server, os, sys
os.chdir(sys.argv[1])
s = http.server.HTTPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
open(sys.argv[2], "w").write(str(s.server_address[1]))
s.serve_forever()' "$WORK" "$WORK/port" >/dev/null 2>&1 &
    SRV=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$WORK/port" ] && break; sleep 0.5; done
    sed -e "s#^\$ZipUrl = .*#\$ZipUrl = 'http://127.0.0.1:$(cat "$WORK/port")/src.zip'#" "$HERE/bootstrap.ps1" >"$WORK/bootstrap-local.ps1"
    run_ps_local() {
      env -i HOME="$WORK/home" PATH="$WORK/empty-bin" S1_AI_SIEM_DIR="$1" "$PS_ICU" \
        "$PS_BIN" -NoProfile -NonInteractive -File "$WORK/bootstrap-local.ps1" -Yes >"$WORK/out" 2>&1
    }
    parent="$WORK/ps-ok"; mkdir -p "$parent"
    if run_ps_local "$parent/copy" && grep -q 'installer ran -Yes' "$WORK/out" &&
      run_ps_local "$parent/copy" && grep -q 'installer ran -Yes' "$WORK/out" &&
      [ -f "$parent/copy/mcp/remote/install/install.ps1" ] && [ "$(leftovers "$parent")" = 0 ]; then
      ok "ps: install, then update the same copy, with nothing left behind"
    else bad "ps: install, then update the same copy, with nothing left behind"; sed 's/^/      /' "$WORK/out"; fi
  else
    skip_ps "install and update need python3 and zip"
  fi
else
  skip_ps "pwsh is not installed"
fi

echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
