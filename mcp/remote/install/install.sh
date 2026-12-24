#!/usr/bin/env bash
# One-step install of the SentinelOne SecOps MCP server (remote edition, over HTTP) and the
# skills for GitHub Copilot (macOS, Linux).
#
#   install/install.sh                 build, configure, run, register, install skills
#   install/install.sh --upgrade       update the copy (git pull), rebuild and restart, refresh the
#                                      skills and agent; keeps credentials, port, mode and public URL
#   install/install.sh --reconfigure   ask for the console URL and token again
#   install/install.sh --uninstall     remove everything this script installed
#   install/install.sh --enable-write  second step, optional: restart the server with write access
#   install/install.sh --disable-write back to read-only (the default)
#
# Options: --port N (default 8080), --skip-build, --yes,
#          --image NAME (run this image; a name with a registry path, such as the published
#            sentinelone/secops-mcps:<version>-http or :<version>-http-reports, is used as it
#            is and not built here),
#          --read-write (install with write access in one step),
#          --public-url URL (serve behind a tunnel or proxy at this https URL, for Copilot Studio),
#          --reports (the larger image with the document libraries, for the report scripts).
# A re-run keeps the port, image, read or write mode and public URL chosen before.
# Non-interactive: set S1_CONSOLE_URL and S1_CONSOLE_API_TOKEN in the environment.
# Needs Docker and python3 (used only to edit the Copilot JSON config).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT=""; IMAGE=""; REPORTS=0; BUILD=1; RECONF=0; RW=""; UNINSTALL=0; MODE_ONLY=""; YES=0
UPGRADE=0; PULL=1; PUBLIC_URL=""; PUBLIC_SET=0
ARGS=("$@")
need_value() { [ -n "${2:-}" ] && [ "${2#--}" = "$2" ] || { echo "$1 needs a value" >&2; exit 2; }; }
while [ $# -gt 0 ]; do
  case "$1" in
    --port|--image|--public-url) need_value "$1" "${2:-}" ;;
  esac
  case "$1" in
    --port) PORT="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    --skip-build) BUILD=0; shift ;;
    --reports) REPORTS=1; shift ;;
    --reconfigure) RECONF=1; shift ;;
    --read-write) RW=1; shift ;;
    --upgrade) UPGRADE=1; shift ;;
    --no-pull) PULL=0; shift ;;
    --public-url) PUBLIC_URL="${2%/}"; PUBLIC_SET=1; shift 2 ;;
    --no-public-url) PUBLIC_URL=""; PUBLIC_SET=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --enable-write) MODE_ONLY="write"; shift ;;
    --disable-write) MODE_ONLY="read"; shift ;;
    --yes) YES=1; shift ;;
    -h|--help) awk 'NR == 1 { next } /^set -euo/ { exit } { print }' "$0"; exit 0 ;;
    *) echo "Unknown option $1" >&2; exit 2 ;;
  esac
done

say() { echo "[s1-secops] $*"; }

# The repository root and its layout, found by walking up from this script: this repository
# (docker/, s1-secops-mcp/, the skill folders at the top) or a Sentinel-One/ai-siem checkout
# (mcp/docker/, mcp/s1-secops-mcp/, plugins/s1-secops-skills/).
ROOT=""; LAYOUT=""
d="$SCRIPT_DIR"
while [ "$d" != / ] && [ -n "$d" ]; do
  if [ -f "$d/docker/Dockerfile.http" ] && [ -d "$d/s1-secops-skills-plugin" ]; then ROOT="$d"; LAYOUT=source; break; fi
  if [ -f "$d/mcp/docker/Dockerfile.http" ] && [ -d "$d/plugins/s1-secops-skills" ]; then ROOT="$d"; LAYOUT=ai-siem; break; fi
  d="$(dirname "$d")"
done
[ -n "$ROOT" ] || { echo "Could not find docker/Dockerfile.http or mcp/docker/Dockerfile.http above $SCRIPT_DIR. Run this script from a full copy of the repository." >&2; exit 1; }
if [ "$LAYOUT" = source ]; then
  DOCKER_DIR=docker; MCP_DIR=s1-secops-mcp; SKILLS_DIR=.; PLUGIN_DIR=.
  DIST_REL=s1-secops-skills-plugin/dist/copilot; GUIDE_REL=docs/remote-server.md
else
  DOCKER_DIR=mcp/docker; MCP_DIR=mcp/s1-secops-mcp; SKILLS_DIR=plugins/s1-secops-skills/skills; PLUGIN_DIR=plugins/s1-secops-skills
  DIST_REL=plugins/s1-secops-skills/dist/copilot; GUIDE_REL=plugins/s1-secops-skills/docs/remote-server.md
fi
COPILOT_DIST="$ROOT/$DIST_REL"

NAME=s1-secops-mcp
SERVER_KEY=s1-secops
CONFIG_BASE="${XDG_CONFIG_HOME:-$HOME/.config}"
CONFIG_DIR="$CONFIG_BASE/s1-secops-mcp-http"
OLD_CONFIG_DIR="$CONFIG_BASE/s1-secops-mcp-copilot"
SECRETS="$CONFIG_DIR/secrets.env"
COPILOT_HOME="${COPILOT_HOME:-$HOME/.copilot}"
MCP_CONFIG="$COPILOT_HOME/mcp-config.json"
SKILLS=(soc-investigator threat-hunter powerquery detection-lab mgmt-console-api sdl-api sdl-dashboard sdl-log-parser sdl-solutions hyperautomation)
KEY_FILE="$CONFIG_DIR/mcp-key.env"
STATE="$CONFIG_DIR/install.conf"
STUDIO_SUMS="$CONFIG_DIR/studio-files.sum"
VERSION="$(sed -n 's/^  "version": "\(.*\)",$/\1/p' "$ROOT/$MCP_DIR/package.json")"
VCS_REF="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"

# A bash login shell (macOS) reads only the first of these files that exists, so the line goes there.
profile_file() {
  local f
  case "${SHELL##*/}" in
    zsh) echo "${ZDOTDIR:-$HOME}/.zshrc" ;;
    bash)
      if [ "$(uname -s)" = Darwin ]; then
        for f in .bash_profile .bash_login .profile; do [ -f "$HOME/$f" ] && { echo "$HOME/$f"; return 0; }; done
        echo "$HOME/.bash_profile"
      else echo "$HOME/.bashrc"; fi ;;
    *) return 1 ;;
  esac
}
# The shell profile files that may hold the line that loads the access key.
profile_candidates() {
  printf '%s\n' "$(profile_file 2>/dev/null || true)" "${ZDOTDIR:-$HOME}/.zshrc" "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile" "$HOME/.bashrc"
}

# Settings kept in the s1-secops-mcp-copilot folder move to s1-secops-mcp-http once, and the line
# that loads the access key in a shell profile follows them.
if [ -d "$OLD_CONFIG_DIR" ] && [ ! -e "$CONFIG_DIR" ]; then
  mv "$OLD_CONFIG_DIR" "$CONFIG_DIR"
  for f in "$CONFIG_DIR/secrets.env" "$CONFIG_DIR/mcp-key.env"; do [ -f "$f" ] && chmod 600 "$f"; done
  old_line="source \"$OLD_CONFIG_DIR/mcp-key.env\""; new_line="source \"$CONFIG_DIR/mcp-key.env\""
  while IFS= read -r prof; do
    if [ -z "$prof" ] || [ ! -f "$prof" ] || ! grep -qxF "$old_line" "$prof" 2>/dev/null; then continue; fi
    tmp="$(mktemp)"
    awk -v o="$old_line" -v n="$new_line" '$0 == o { print n; next } { print }' "$prof" > "$tmp"
    cat "$tmp" > "$prof" || say "Could not update $prof: change $old_line to $new_line in it yourself."
    rm -f "$tmp"
  done < <(profile_candidates | awk 'NF && !seen[$0]++')
  say "Moved the settings from $OLD_CONFIG_DIR to $CONFIG_DIR."
fi

# What was chosen at install time is kept, so a re-run, --upgrade and --enable-write /
# --disable-write reuse it: port, image, read or write mode and public URL.
saved() { [ -f "$STATE" ] || return 0; sed -n "s/^$1=//p" "$STATE" | head -1; }
# Write access was confirmed before when the saved mode says so, or, for an install that saved no
# mode, when the running server has write enabled.
WAS_WRITE=0
if [ -f "$STATE" ]; then
  if [ "$(saved mode)" = write ]; then WAS_WRITE=1
  elif [ -z "$(saved mode)" ] && docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$NAME" 2>/dev/null | grep -qx 'S1_READ_ONLY=false'; then WAS_WRITE=1
  fi
  PORT="${PORT:-$(saved port)}"
  [ "$REPORTS" = 1 ] || IMAGE="${IMAGE:-$(saved image)}"
  [ -n "$RW" ] || { [ "$WAS_WRITE" = 1 ] && RW=1; }
  [ "$PUBLIC_SET" = 1 ] || PUBLIC_URL="$(saved public_url)"
fi
RW="${RW:-0}"
if [ -n "$PUBLIC_URL" ] && ! [[ "$PUBLIC_URL" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]]; then
  echo "--public-url must be an https origin such as https://mcp.example.com" >&2; exit 2
fi
PORT="${PORT:-8080}"
if [ "$REPORTS" = 1 ]; then IMAGE="${IMAGE:-s1-secops-mcp-http:local-reports}"; else IMAGE="${IMAGE:-s1-secops-mcp-http:local}"; fi
case "$IMAGE" in *-reports) TARGET=reports ;; *) TARGET=default ;; esac
# An image name with a registry path (a slash) is a published image: docker run pulls it, and it
# is never built or tagged here.
case "$IMAGE" in */*) BUILD=0 ;; esac
[[ "$PORT" =~ ^[0-9]+$ ]] || { echo "--port must be a number" >&2; exit 2; }

# The shell profile that loads the access key for VS Code (zsh, or bash).
PROFILE_LINE="source \"$KEY_FILE\""
PROFILE_MARK="# SentinelOne SecOps MCP access key for GitHub Copilot"
PROFILE_CREATED="$CONFIG_DIR/profile-created"   # names a profile file the install created
# Asks before it adds the line, and only in an interactive terminal. Returns 0 when the line is there.
add_profile_line() {
  local prof a new=0
  prof="$(profile_file)" || return 1
  [ -f "$prof" ] && grep -qxF "$PROFILE_LINE" "$prof" && return 0
  [ -t 0 ] || return 1
  read -r -p "Add the line that loads the access key to $prof now? [Y/n] " a || a=n
  case "$a" in n*|N*) return 1 ;; esac
  [ -e "$prof" ] || [ -L "$prof" ] || new=1
  if ! printf '\n%s\n%s\n' "$PROFILE_MARK" "$PROFILE_LINE" 2>/dev/null >> "$prof"; then
    say "Could not write to $prof."; return 1
  fi
  [ "$new" = 0 ] || printf '%s\n' "$prof" > "$PROFILE_CREATED"
  say "Added it to $prof."
}
# Removes the line from every profile file that has it, wherever it was put.
remove_profile_line() {
  local prof tmp found=0
  for prof in "$(profile_file 2>/dev/null || true)" "${ZDOTDIR:-$HOME}/.zshrc" "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile" "$HOME/.bashrc"; do
    if [ -z "$prof" ] || [ ! -f "$prof" ] || ! grep -qxF "$PROFILE_LINE" "$prof" 2>/dev/null; then continue; fi
    found=1
    tmp="$(mktemp)"
    grep -vxF -e "$PROFILE_LINE" -e "$PROFILE_MARK" "$prof" > "$tmp" || true
    if cat "$tmp" 2>/dev/null > "$prof"; then
      # A file the install created and that now holds only blank lines goes too.
      if [ -f "$PROFILE_CREATED" ] && grep -qxF "$prof" "$PROFILE_CREATED" && [ ! -L "$prof" ] && ! grep -q '[^[:space:]]' "$prof"; then rm -f "$prof"; fi
      say "Removed the access key line from $prof."
    else
      say "Could not update $prof: remove the line $PROFILE_LINE from it yourself."
    fi
    rm -f "$tmp"
  done
  [ "$found" = 1 ] || say "If you added $PROFILE_LINE to a shell profile, remove that line."
  rm -f "$PROFILE_CREATED"
}

edit_config() {   # $1 = add|remove
  python3 - "$MCP_CONFIG" "$SERVER_KEY" "$1" "$PORT" <<'PY'
import json, os, sys
path, key, action, port = sys.argv[1:5]
cfg = {}
if os.path.exists(path) and open(path).read().strip():
    cfg = json.load(open(path))
servers = cfg.setdefault("mcpServers", {})
servers.pop(key, None)
if action == "add":
    servers[key] = {"type": "http", "url": f"http://127.0.0.1:{port}/mcp",
                    "headers": {"Authorization": "Bearer ${S1_SECOPS_MCP_KEY}"}, "tools": ["*"]}
os.makedirs(os.path.dirname(path), exist_ok=True)
with open(path, "w") as f:
    json.dump(cfg, f, indent=2); f.write("\n")
PY
}

if [ "$UPGRADE" = 1 ]; then
  [ -f "$SECRETS" ] || { echo "Nothing to upgrade: install first (run without --upgrade)." >&2; exit 1; }
  # Only a clone is pulled: a package unzipped inside some other repository is not.
  if [ "$PULL" = 1 ] && [ -e "$ROOT/.git" ]; then
    say "Updating $ROOT..."
    git -C "$ROOT" pull --ff-only --quiet || { echo "git pull failed: no access to the repository, or local changes in the copy. Fix that and run again, or add --no-pull to upgrade from this copy as it is." >&2; exit 1; }
    exec "$SCRIPT_DIR/install.sh" --no-pull ${ARGS[@]+"${ARGS[@]}"}
  fi
fi

# Stops serving a Copilot Studio dev tunnel (install/studio-tunnel.sh) and deletes it.
remove_tunnel() {
  local pid id=""
  if [ -f "$CONFIG_DIR/tunnel.pid" ]; then
    pid="$(cat "$CONFIG_DIR/tunnel.pid" 2>/dev/null || true)"
    if [[ "$pid" =~ ^[0-9]+$ ]] && ps -p "$pid" -o comm= 2>/dev/null | grep -q devtunnel; then kill "$pid" 2>/dev/null || true; fi
  fi
  if [ -f "$CONFIG_DIR/tunnel.conf" ]; then id="$(sed -n 's/^id=//p' "$CONFIG_DIR/tunnel.conf" 2>/dev/null | head -1 || true)"; fi
  if [ -n "$id" ]; then
    if command -v devtunnel >/dev/null && devtunnel delete "$id" -f >/dev/null 2>&1; then say "Deleted the dev tunnel."
    else say "Stopped the dev tunnel. To delete it as well, run: devtunnel delete $id"; fi
  fi
  rm -f "$CONFIG_DIR/tunnel.pid" "$CONFIG_DIR/tunnel.conf" "$CONFIG_DIR/tunnel.log"
}

if [ "$UNINSTALL" = 1 ]; then
  remove_tunnel
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  [ -f "$MCP_CONFIG" ] && edit_config remove
  for s in "${SKILLS[@]}"; do [ -d "$COPILOT_HOME/skills/$s" ] && find "$COPILOT_HOME/skills/$s" -depth -delete; done
  rm -f "$COPILOT_HOME/agents/sentinelone-soc.agent.md" "$SECRETS" "$KEY_FILE" "$STATE" "$STUDIO_SUMS"
  say "Removed the container, the Copilot registration, the skills, the agent and the stored credentials."
  remove_profile_line
  exit 0
fi

start_server() {   # $1 = true (read-only) | false
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  local hosts=127.0.0.1,localhost public_args=()
  if [ -n "$PUBLIC_URL" ]; then
    local h="${PUBLIC_URL#https://}"; h="${h%%:*}"
    hosts="$h,$hosts"
    public_args=(-e "MCP_PUBLIC_URL=$PUBLIC_URL" -e MCP_TRUST_PROXY=true)
  fi
  # On Linux the container runs as your own user, so it can read the mode-600 secrets file.
  # Docker Desktop (macOS) maps file access through the VM, so the image's own user works there.
  local user_args=()
  [ "$(uname -s)" = Linux ] && user_args=(--user "$(id -u):$(id -g)")
  # The secrets file is mounted read-only, so the values never appear in `docker inspect`.
  docker run -d --name "$NAME" --restart unless-stopped ${user_args[@]+"${user_args[@]}"} \
    -p "127.0.0.1:$PORT:8080" \
    -v "$SECRETS:/run/secrets/s1.env:ro" \
    -e S1_SECRETS_FILE=/run/secrets/s1.env -e MCP_AUTH=bearer -e "S1_READ_ONLY=$1" \
    -e "MCP_ALLOWED_HOSTS=$hosts" ${public_args[@]+"${public_args[@]}"} \
    --read-only --tmpfs /tmp:rw,size=256m,mode=1777 \
    --cap-drop ALL --security-opt no-new-privileges --pids-limit 512 \
    "$IMAGE" >/dev/null
  local ok=0
  for _ in $(seq 1 30); do
    if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/readyz")" = 200 ]; then ok=1; break; fi
    sleep 1
  done
  [ "$ok" = 1 ] || { docker logs --tail 20 "$NAME"; echo "The server did not become ready. The log is above." >&2; exit 1; }
  if [ "$1" = true ]; then say "Server running at http://127.0.0.1:$PORT/mcp (READ-ONLY)."; else say "Server running at http://127.0.0.1:$PORT/mcp (WRITE ENABLED)."; fi
  [ -z "$PUBLIC_URL" ] || say "Public URL: $PUBLIC_URL/mcp"
  local mode="read"; [ "$1" = false ] && mode="write"
  printf 'port=%s\nimage=%s\nmode=%s\npublic_url=%s\n' "$PORT" "$IMAGE" "$mode" "$PUBLIC_URL" > "$STATE"
}

confirm_write() {
  echo
  echo "Write access lets Copilot change your SentinelOne tenant (alerts, cases, rules, files, dashboards),"
  echo "as the service user that owns the console token. Use a token whose role allows only the writes you intend."
  [ "$YES" = 1 ] && return 0
  local a=""; read -r -p "Type WRITE to enable write access: " a || true
  [ "$a" = WRITE ] || { echo "Not confirmed. The server was left as it was." >&2; exit 1; }
}

# --public-url / --no-public-url on an existing install only restarts the server.
if [ -z "$MODE_ONLY" ] && [ "$PUBLIC_SET" = 1 ] && [ "$UPGRADE" = 0 ] && [ "$RECONF" = 0 ] && [ -f "$SECRETS" ] && [ -f "$STATE" ]; then MODE_ONLY=keep; fi
if [ -n "$MODE_ONLY" ]; then
  [ -f "$SECRETS" ] || { echo "Install first (run without --enable-write / --disable-write)." >&2; exit 1; }
  if [ "$MODE_ONLY" = write ]; then confirm_write; start_server false
  elif [ "$MODE_ONLY" = read ]; then start_server true
  elif [ "$RW" = 1 ]; then { [ "$WAS_WRITE" = 1 ] || confirm_write; }; start_server false
  else start_server true; fi
  say "Copilot keeps its registration. Restart VS Code to refresh the tool list."
  exit 0
fi

command -v docker >/dev/null || { echo "Docker is not installed." >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker is not running. Start it and run this again." >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is needed to edit the Copilot config." >&2; exit 1; }

# The skills and the agent come from the Copilot build of the skills (dist/copilot).
if [ ! -d "$COPILOT_DIST/skills" ] || [ ! -f "$COPILOT_DIST/agents-remote/sentinelone-soc.agent.md" ]; then
  if [ "$LAYOUT" = source ]; then
    echo "$DIST_REL is missing or incomplete. Build it first with: s1-secops-skills-plugin/scripts/build.sh" >&2
  else
    echo "$DIST_REL is missing or incomplete in $ROOT. Download the repository again." >&2
  fi
  exit 1
fi

if [ "$BUILD" = 1 ]; then
  say "Building $IMAGE (first build takes a minute)..."
  docker build -q -f "$ROOT/$DOCKER_DIR/Dockerfile.http" --target "$TARGET" \
    --build-arg "DOCKER_DIR=$DOCKER_DIR" --build-arg "MCP_DIR=$MCP_DIR" \
    --build-arg "SKILLS_DIR=$SKILLS_DIR" --build-arg "PLUGIN_DIR=$PLUGIN_DIR" \
    --build-arg "IMAGE_VERSION=$VERSION" --build-arg "VCS_REF=$VCS_REF" \
    -t "$IMAGE" "$ROOT" >/dev/null
fi

umask 077
mkdir -p "$CONFIG_DIR"
FIRST_INSTALL=0; [ -f "$SECRETS" ] || FIRST_INSTALL=1
if [ "$RECONF" = 1 ] || [ ! -f "$SECRETS" ]; then
  url="${S1_CONSOLE_URL:-}"
  [ -n "$url" ] || read -r -p "SentinelOne console URL (https://<name>.sentinelone.net): " url
  url="${url%/}"
  [[ "$url" =~ ^https://[A-Za-z0-9.-]+$ ]] || { echo "The console URL must look like https://<name>.sentinelone.net" >&2; exit 1; }
  token="${S1_CONSOLE_API_TOKEN:-}"
  if [ -z "$token" ]; then read -r -s -p "Console API token (input hidden): " token; echo; fi
  [ -n "$token" ] || { echo "No token entered." >&2; exit 1; }
  key="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
  {
    echo "S1_CONSOLE_URL=$url"
    echo "S1_CONSOLE_API_TOKEN=$token"
    echo "MCP_BEARER_TOKENS=$key"
    for n in VIRUSTOTAL_API_KEY SHODAN_API_KEY S1_SCOPE MCP_AUDIT_HEC_URL MCP_AUDIT_HEC_TOKEN MCP_AUDIT_SIEM; do [ -n "${!n:-}" ] && echo "$n=${!n}"; done
  } > "$SECRETS"
  chmod 600 "$SECRETS"
  unset token
  say "Stored the credentials in $SECRETS (mode 600)."
fi
key="$(sed -n 's/^MCP_BEARER_TOKENS=//p' "$SECRETS" | head -1)"
[ -n "$key" ] || { echo "No access key in $SECRETS. Run again with --reconfigure." >&2; exit 1; }

if [ "$RW" = 1 ]; then
  # Confirmed when write was first enabled; asked again when new credentials replace the token.
  { [ "$WAS_WRITE" = 1 ] && [ "$RECONF" = 0 ]; } || confirm_write
  start_server false
else start_server true; fi

printf 'export S1_SECOPS_MCP_KEY=%s\n' "$key" > "$KEY_FILE"; chmod 600 "$KEY_FILE"
edit_config add
say "Registered '$SERVER_KEY' in $MCP_CONFIG."

mkdir -p "$COPILOT_HOME/skills" "$COPILOT_HOME/agents"
for s in "${SKILLS[@]}"; do
  dst="$COPILOT_HOME/skills/$s"
  [ -d "$dst" ] && find "$dst" -depth -delete
  mkdir -p "$dst"
  # The file list comes from find, because bsdtar and GNU tar read --exclude patterns differently.
  (cd "$COPILOT_DIST/skills/$s" && find . -mindepth 1 \( -name '.*' -o -name __pycache__ -o -path ./tests -o -path ./evals \) -prune -o -type f -print | tar -cf - -T -) | (cd "$dst" && tar -xf -)
  [ -f "$dst/SKILL.md" ] || { echo "Copying the $s skill failed: $dst/SKILL.md is missing." >&2; exit 1; }
done
cp "$COPILOT_DIST/agents-remote/sentinelone-soc.agent.md" "$COPILOT_HOME/agents/"
say "Installed ${#SKILLS[@]} skills in $COPILOT_HOME/skills and the sentinelone-soc agent."

# Copilot Studio keeps its own copies of the instructions, skills and knowledge file. The installer
# records a checksum of each, so an upgrade can name the ones to update in the agent.
# Every run that installs files reports the changes, so a plain re-run that updates does not hide them.
# Paths are relative to dist/copilot; a record that names them under copilot/ is read the same way.
new_sums="$(cd "$COPILOT_DIST" && cksum studio/agent-instructions.md studio/knowledge/*.md studio/skills/*.zip)"
old_sums=""; [ -f "$STUDIO_SUMS" ] && old_sums="$(sed 's# copilot/studio/# studio/#' "$STUDIO_SUMS")"
printf '%s\n' "$new_sums" > "$STUDIO_SUMS"
studio_report() {
  local changed removed
  if [ -z "$old_sums" ]; then
    # Nothing recorded yet: quiet on a first install, otherwise the whole agent needs the update.
    if [ "$FIRST_INSTALL" = 0 ]; then say "If you use Copilot Studio, update the agent from $DIST_REL/studio: replace each skill, paste the instructions, and keep only the knowledge files that its knowledge folder holds."; fi
    return 0
  fi
  changed="$(printf '%s\n' "$new_sums" | grep -vxF -e "$old_sums" | awk '{print $3}' || true)"
  removed="$(printf '%s\n' "$old_sums" | awk '{print $3}' | grep -vxF -e "$(printf '%s\n' "$new_sums" | awk '{print $3}')" || true)"
  if [ -n "$changed" ]; then
    say "If you use Copilot Studio, update these files from $DIST_REL in the agent ($GUIDE_REL shows how):"
    printf '%s\n' "$changed" | sed 's/^/      /'
  fi
  if [ -n "$removed" ]; then
    say "If you use Copilot Studio, remove these from the agent (no longer part of this version):"
    printf '%s\n' "$removed" | sed 's/^/      /'
  fi
  if [ -z "$changed$removed" ] && [ "$UPGRADE" = 1 ]; then
    say "Copilot Studio: the instructions, skills and knowledge file are unchanged, so the agent needs no update."
  fi
}

if [ "$UPGRADE" = 1 ]; then
  say "Upgrade to version $VERSION done. Restart VS Code to load the new skills and tools."
  studio_report
  exit 0
fi

if add_profile_line; then
  step1="  1. Quit VS Code completely (Cmd+Q on macOS) and open it again, so it loads the access key."
else
  prof="$(profile_file)" || prof="your shell profile"
  step1="  1. Make the access key visible to VS Code: add this line to $prof
       $PROFILE_LINE
     then quit VS Code completely and start it from a new terminal with: code"
fi
cat <<EOF

Done (version $VERSION). Next:
$step1
  2. Open Copilot Chat, pick the agent "sentinelone-soc", and ask: "List the data sources in my tenant."
  3. The first time, allow the s1-secops tools when Copilot asks.
EOF
studio_report
