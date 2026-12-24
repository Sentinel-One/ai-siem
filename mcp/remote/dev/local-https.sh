#!/usr/bin/env bash
# Run the remote edition of the server over HTTPS on this machine for development, with a
# self-signed certificate for localhost (created once in dev/certs/ beside this script, which git
# ignores).
#
#   dev/local-https.sh                 https://localhost:8443/mcp, MCP_AUTH=none (loopback only)
#   PORT=9443 dev/local-https.sh
#
# Credentials come from the environment (S1_CONSOLE_URL, S1_CONSOLE_API_TOKEN) or, on a machine
# where s1-secops-mcp is set up, from the OS keychain (paths from the folder that holds remote/):
#   node s1-secops-mcp/index.js exec -- remote/dev/local-https.sh
#
# Clients must trust dev/certs/localhost.crt. Node-based clients (MCP Inspector):
#   NODE_EXTRA_CA_CERTS=remote/dev/certs/localhost.crt npx @modelcontextprotocol/inspector
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The repository root and its layout: this repository (s1-secops-mcp/ at the top) or a
# Sentinel-One/ai-siem checkout (mcp/s1-secops-mcp/, plugins/s1-secops-skills/).
ROOT=""; MCP_DIR=""; PLUGIN_DIR=""
d="$HERE"
while [ "$d" != / ] && [ -n "$d" ]; do
  if [ -f "$d/docker/Dockerfile.http" ] && [ -d "$d/s1-secops-skills-plugin" ]; then ROOT="$d"; MCP_DIR=s1-secops-mcp; PLUGIN_DIR=.; break; fi
  if [ -f "$d/mcp/docker/Dockerfile.http" ] && [ -d "$d/plugins/s1-secops-skills" ]; then ROOT="$d"; MCP_DIR=mcp/s1-secops-mcp; PLUGIN_DIR=plugins/s1-secops-skills; break; fi
  d="$(dirname "$d")"
done
[ -n "$ROOT" ] || { echo "Could not find the repository root above $HERE." >&2; exit 1; }

CERTS="$HERE/certs"
mkdir -p "$CERTS"
if [ ! -f "$CERTS/localhost.crt" ]; then
  openssl req -x509 -newkey rsa:2048 -sha256 -days 30 -nodes \
    -keyout "$CERTS/localhost.key" -out "$CERTS/localhost.crt" \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
  chmod 600 "$CERTS/localhost.key"
  echo "Created $CERTS/localhost.crt (valid 30 days)."
fi
export MCP_TLS_CERT="$CERTS/localhost.crt" MCP_TLS_KEY="$CERTS/localhost.key"
export MCP_HOST=127.0.0.1 MCP_PORT="${PORT:-8443}" MCP_AUTH="${MCP_AUTH:-none}"
export MCP_ALLOWED_ORIGINS="${MCP_ALLOWED_ORIGINS:-http://localhost:6274}"
export S1_CLAUDE_MD_PATH="${S1_CLAUDE_MD_PATH:-$ROOT/$PLUGIN_DIR/CLAUDE.md}"
exec node "$ROOT/$MCP_DIR/http/index.js"
