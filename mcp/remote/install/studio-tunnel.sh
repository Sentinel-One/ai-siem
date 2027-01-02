#!/usr/bin/env bash
# Publish the local SentinelOne SecOps MCP server to Copilot Studio through a Microsoft dev tunnel
# (macOS, Linux). For trials and testing: for production, host the server in your cloud with one
# of the deployment kits (Azure, AWS, Google Cloud).
#
#   install/studio-tunnel.sh up       create or reuse the tunnel, serve the server on it, print
#                                     the URL for Copilot Studio and copy the access key
#   install/studio-tunnel.sh down     stop serving; the server goes back to local only
#   install/studio-tunnel.sh status   show the URL and whether the tunnel is being served
#   install/studio-tunnel.sh delete   stop serving and delete the tunnel (the next "up" gets a new URL)
#
# Options: --expiration 7d (tunnel lifetime: hours "h" or days "d", up to 30d).
# Needs: install/install.sh run first, the devtunnel CLI signed in (devtunnel user login), curl.
# The tunnel allows anonymous connections, so the server's access key is the only gate: keep it
# secret, and stop the tunnel when you are done.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Messages name this script and install.sh the way they were run, so they are right from any folder.
SELF="$0"
INSTALL="$(dirname "$0")/install.sh"
usage() {
  awk -v self="$SELF" -v inst="$INSTALL" 'NR == 1 { next } /^set -euo/ { exit } {
    sub(/^# ?/, ""); gsub(/install\/studio-tunnel\.sh/, self); gsub(/install\/install\.sh/, inst); print }' "$0"
}
CMD="${1:-status}"; [ $# -gt 0 ] && shift
case "$CMD" in -h|--help) usage; exit 0 ;; esac
EXPIRATION=7d
while [ $# -gt 0 ]; do
  case "$1" in
    --expiration) EXPIRATION="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option $1" >&2; exit 2 ;;
  esac
done

CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/s1-secops-mcp-http"
STATE="$CONFIG_DIR/install.conf"
SECRETS="$CONFIG_DIR/secrets.env"
TUNNEL_STATE="$CONFIG_DIR/tunnel.conf"
PID_FILE="$CONFIG_DIR/tunnel.pid"
LOG_FILE="$CONFIG_DIR/tunnel.log"

say() { echo "[s1-secops] $*"; }
saved() { [ -f "$1" ] || return 0; sed -n "s/^$2=//p" "$1" | head -1; }
# The pid file is trusted only while that pid is still a devtunnel process.
running() {
  local pid; [ -f "$PID_FILE" ] || return 1; pid="$(cat "$PID_FILE")"
  [[ "$pid" =~ ^[0-9]+$ ]] && ps -p "$pid" -o comm= 2>/dev/null | grep -q devtunnel
}

need_install() {
  [ -f "$SECRETS" ] && [ -f "$STATE" ] || { echo "Install the server first: $INSTALL" >&2; exit 1; }
}

need_devtunnel() {
  command -v devtunnel >/dev/null || {
    echo "The devtunnel CLI is not installed. macOS: brew install --cask devtunnel" >&2
    echo "Linux: curl -sL https://aka.ms/DevTunnelCliInstall | bash" >&2
    exit 1
  }
  if ! devtunnel user show 2>&1 | grep -q 'Logged in as'; then
    echo "Sign in to dev tunnels first: devtunnel user login (Microsoft or GitHub account)." >&2; exit 1
  fi
}

# Prints the https URL of the tunnel's port, or nothing.
port_url() {
  devtunnel show "$1" --json 2>/dev/null | python3 -c '
import json, sys
try:
    t = json.load(sys.stdin)["tunnel"]
except Exception:
    sys.exit(0)
for p in t.get("ports", []):
    if str(p.get("portNumber")) == sys.argv[1] and p.get("portUri"):
        print(p["portUri"].rstrip("/")); break
' "$2"
}

# Succeeds when the tunnel already has the port (it may not have a URL yet).
has_port() {
  devtunnel show "$1" --json 2>/dev/null | python3 -c '
import json, sys
try:
    ports = json.load(sys.stdin)["tunnel"].get("ports", [])
except Exception:
    sys.exit(1)
sys.exit(0 if any(str(p.get("portNumber")) == sys.argv[1] for p in ports) else 1)
' "$2"
}

stop_host() {
  if running; then kill "$(cat "$PID_FILE")" 2>/dev/null || true; sleep 1; fi
  rm -f "$PID_FILE"
}

# Says what failed, and what to do when the tunnel belongs to another account.
account_hint() {
  echo "$1 If you signed in to dev tunnels with a different account," >&2
  echo "this tunnel belongs to the old one: sign in with that account again, or run $SELF delete" >&2
  echo "and then $SELF up for a new tunnel (the server URL changes)." >&2
  exit 1
}

# devtunnel host ended on its own, for example because the tunnel belongs to another account.
host_stopped() {
  tail -20 "$LOG_FILE" >&2; rm -f "$PID_FILE"
  account_hint "devtunnel host stopped; its log is above."
}

case "$CMD" in
  up)
    need_install; need_devtunnel
    port="$(saved "$STATE" port)"; port="${port:-8080}"
    id="$(saved "$TUNNEL_STATE" id)"
    if [ -z "$id" ] || ! devtunnel show "$id" >/dev/null 2>&1; then
      say "Creating a dev tunnel (anonymous access, expires in $EXPIRATION)..."
      id="$(devtunnel create -a -e "$EXPIRATION" -d "SentinelOne SecOps MCP" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["tunnel"]["tunnelId"])')"
      umask 077; mkdir -p "$CONFIG_DIR"; printf 'id=%s\n' "$id" > "$TUNNEL_STATE"
    fi
    # Without these two options the tunnel sends localhost as the Host and Origin, and the server
    # answers 403 or sends sign-in to localhost. A port made by an earlier version is updated. This
    # also stops here, before the server changes, when the tunnel belongs to another account.
    if has_port "$id" "$port"; then
      devtunnel port update "$id" -p "$port" --host-header unchanged --origin-header unchanged >/dev/null \
        || account_hint "Could not update port $port on tunnel $id."
    else
      devtunnel port create "$id" -p "$port" --protocol http --host-header unchanged --origin-header unchanged >/dev/null \
        || account_hint "Could not add port $port to tunnel $id."
    fi

    # A new tunnel reports its port URL only once a host is connected, so start hosting first.
    stop_host
    umask 077
    nohup devtunnel host "$id" > "$LOG_FILE" 2>&1 &
    host_pid=$!
    echo "$host_pid" > "$PID_FILE"
    url=""
    for _ in $(seq 1 30); do
      url="$(port_url "$id" "$port")"; [ -n "$url" ] && break
      kill -0 "$host_pid" 2>/dev/null || break
      sleep 2
    done
    kill -0 "$host_pid" 2>/dev/null || host_stopped
    [ -n "$url" ] || { tail -20 "$LOG_FILE" >&2; echo "Could not read the tunnel URL (devtunnel show $id)." >&2; exit 1; }

    # Restart the server so it accepts requests addressed to the tunnel host.
    if [ "$(saved "$STATE" public_url)" != "$url" ]; then
      "$SCRIPT_DIR/install.sh" --public-url "$url"
    fi
    ok=0
    for _ in $(seq 1 30); do
      kill -0 "$host_pid" 2>/dev/null || host_stopped
      if [ "$(curl -s -o /dev/null -w '%{http_code}' "$url/healthz")" = 200 ]; then ok=1; break; fi
      sleep 2
    done
    [ "$ok" = 1 ] || { tail -20 "$LOG_FILE" >&2; echo "The tunnel did not come up. The log is above." >&2; exit 1; }

    key="$(sed -n 's/^MCP_BEARER_TOKENS=//p' "$SECRETS" | head -1)"
    copied=""
    # The key leaves the clipboard after one paste (wl-copy, xclip) or after 5 minutes (macOS,
    # and only if the clipboard still holds it).
    for c in pbcopy "wl-copy --paste-once" "xclip -selection clipboard -loops 1"; do
      if command -v "${c%% *}" >/dev/null 2>&1; then printf '%s' "$key" | $c && copied=1 && break; fi
    done
    if [ "$copied" = 1 ] && [ "$c" = pbcopy ]; then
      ( k="$key"; sleep 300; [ "$(pbpaste 2>/dev/null)" = "$k" ] && printf '' | pbcopy ) >/dev/null 2>&1 &
      disown 2>/dev/null || true
    fi
    unset key
    mode="$(saved "$STATE" mode)"
    cat <<EOF

Serving the MCP server ($([ "$mode" = write ] && echo WRITE ENABLED || echo read-only)) at:

  Server URL   $url/mcp

In Copilot Studio, add a tool > Model Context Protocol, with:
  Authentication  API key
  Parameter type  Header
  Header name     x-api-key
  Key value       $([ -n "$copied" ] && echo "the access key, now on your clipboard" || echo "the value of MCP_BEARER_TOKENS in $SECRETS")
$([ "$mode" = write ] || printf '\n%s\n%s\n%s\n' "Read-only: the tools that change the tenant are not listed. Copilot Studio keeps the tool list" "it sees first for up to 24 hours, so to let the agent create content, run $INSTALL" "--enable-write before you add the server in Copilot Studio.")

The tunnel runs in the background until you run: $SELF down
EOF
    ;;
  down)
    stop_host
    if [ -n "$(saved "$STATE" public_url)" ]; then "$SCRIPT_DIR/install.sh" --no-public-url; fi
    say "Stopped serving the tunnel. The server is local only again."
    ;;
  delete)
    stop_host
    id="$(saved "$TUNNEL_STATE" id)"
    done_msg="Deleted the tunnel."
    if [ -n "$id" ]; then
      devtunnel delete "$id" -f >/dev/null 2>&1 \
        || done_msg="devtunnel could not delete tunnel $id, so it stays until it expires. This computer no longer uses it."
      rm -f "$TUNNEL_STATE"
    fi
    if [ -n "$(saved "$STATE" public_url)" ]; then "$SCRIPT_DIR/install.sh" --no-public-url; fi
    say "$done_msg The server is local only again."
    ;;
  status)
    id="$(saved "$TUNNEL_STATE" id)"
    url="$(saved "$STATE" public_url)"
    if [ -z "$id" ]; then say "No tunnel. Start one with: $SELF up"; exit 0; fi
    if running; then say "Serving $url/mcp (tunnel $id)."; else say "Tunnel $id exists but is not being served. Run: $SELF up"; fi
    ;;
  *) echo "Usage: $SELF up|down|status|delete [--expiration 7d]" >&2; exit 2 ;;
esac
