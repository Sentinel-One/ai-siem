#!/usr/bin/env bash
#
# smoke-test-http.sh -- validate a remote-edition image (<version>-http or <version>-http-reports).
#
# Usage:
#   docker/smoke-test-http.sh <image-ref> [--expect-version X.Y.Z] [--platform P] [--reports]
#
# Examples:
#   docker/smoke-test-http.sh sentinelone/secops-mcps:1.7.5-http --expect-version 1.7.5
#   docker/smoke-test-http.sh sentinelone/secops-mcps:1.7.5-http-reports --expect-version 1.7.5 --reports
#
# Exit code is the number of failed tests, so `if docker/smoke-test-http.sh IMG` works as a gate.
# Needs docker, curl and python3 on the host. No SentinelOne tenant is contacted: the console URL
# is a placeholder, and every check uses the server itself or its offline script sandbox.
#
# ── What these tests assert ──────────────────────────────────────────────────
#
#   H01      The image runs as the unprivileged user 65532 and labels the expected version.
#   H02      /healthz answers 200 {"status":"ok"} without a key.
#   H03-H04  /mcp refuses a request with no key and with a wrong key (401).
#   H05      initialize reports the expected server version.
#   H06      Read-only by default: a key lists the read tools only.
#   H07-H08  With write on, a read key still lists the read tools and a write key lists
#            every tool, including the write tools.
#   H09      A write tool called with the read key is refused.
#   H10      skill_script_run lists all 50 allowlisted offline scripts.
#   H11      A skill script runs in the sandbox (--help exits 0).
#   H12      s1_api_search_endpoints answers from the bundled API reference (script tool).
#   H13      A body over 1 MiB is refused with 413.
#   H14      The server detects the document libraries in -http-reports (--reports), and
#            on -http lists the four document scripts as unavailable.
#   H15      SIGTERM stops the container within 10 s.
#
# Counts come from the tool tiers in s1-secops-mcp: update EXPECT_* when a tool is added.
set -u

IMAGE="${1:-}"
shift || true
EXPECT_VERSION=""
PLATFORM=""
REPORTS=0
while [ $# -gt 0 ]; do
  case "$1" in
    --expect-version) EXPECT_VERSION="${2:-}"; shift 2 ;;
    --platform)       PLATFORM="${2:-}"; shift 2 ;;
    --reports)        REPORTS=1; shift ;;
    *) echo "unknown option: $1" >&2; exit 64 ;;
  esac
done

if [ -z "$IMAGE" ]; then
  sed -n '3,13p' "$0" | sed 's/^# \{0,1\}//'
  exit 64
fi
for bin in docker curl python3 openssl; do
  command -v "$bin" >/dev/null 2>&1 || { echo "smoke-test-http: $bin is required" >&2; exit 64; }
done

# No VirusTotal or Shodan key is set here, so the four ti_* tools are not listed.
EXPECT_TOOLS_READ=43
EXPECT_TOOLS_ALL=77
EXPECT_SCRIPTS=50
EXPECT_REPORT_SCRIPTS=4

PLAT_ARGS=()
[ -n "$PLATFORM" ] && PLAT_ARGS=(--platform "$PLATFORM")

PASS=0; FAIL=0
if [ -t 1 ]; then G=$'\033[32m'; R=$'\033[31m'; Z=$'\033[0m'; else G=""; R=""; Z=""; fi
ok()  { PASS=$((PASS+1)); printf "  ${G}PASS${Z} %-52s %s\n" "$1" "${2:-}"; }
bad() { FAIL=$((FAIL+1)); printf "  ${R}FAIL${Z} %-52s %s\n" "$1" "${2:-}"; }
check() { if [ "$2" = "$3" ]; then ok "$1" "$2"; else bad "$1" "got '$2', expected '$3'"; fi; }

READ_KEY=$(openssl rand -hex 24)
WRITE_KEY=$(openssl rand -hex 24)
CONTAINERS=()
# shellcheck disable=SC2329  # invoked by the EXIT trap
cleanup() { for c in ${CONTAINERS[@]+"${CONTAINERS[@]}"}; do docker rm -f "$c" >/dev/null 2>&1; done; }
trap cleanup EXIT

# start <name> [env...]: run the server on a random loopback port; prints the port.
# It runs in a command substitution, so callers add <name> to CONTAINERS first.
start() {
  local name=$1; shift
  local envs=()
  for e in "$@"; do envs+=(-e "$e"); done
  docker run -d --name "$name" ${PLAT_ARGS[@]+"${PLAT_ARGS[@]}"} -p 127.0.0.1::8080 \
    -e MCP_AUTH=bearer -e MCP_HOST=0.0.0.0 \
    -e S1_CONSOLE_URL=https://example.invalid -e S1_CONSOLE_API_TOKEN=placeholder-not-a-token \
    "${envs[@]}" "$IMAGE" >/dev/null || return 1
  local port
  port=$(docker port "$name" 8080 | head -1 | sed 's/.*://')
  for _ in $(seq 1 60); do
    curl -sf "http://127.0.0.1:$port/healthz" >/dev/null 2>&1 && { echo "$port"; return 0; }
    sleep 1
  done
  return 1
}

# rpc <port> <key> <json-rpc body>: POST to /mcp, print the JSON result (SSE or JSON response).
# The server is stateless (no session id), so initialize is not required before each call.
rpc() {
  curl -s "http://127.0.0.1:$1/mcp" -H "authorization: Bearer $2" -H 'content-type: application/json' \
    -H 'accept: application/json, text/event-stream' -d "$3" \
  | python3 -c 'import sys,json
lines=[l[6:] if l.startswith("data: ") else l for l in sys.stdin.read().splitlines()]
docs=[json.loads(l) for l in lines if l.strip().startswith("{")]
print(json.dumps(docs[-1]) if docs else "{}")'
}
jq_py() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)" 2>/dev/null; }
call() { printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"%s","arguments":%s}}' "$1" "$2"; }
LIST='{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}'

echo "smoke-test-http: $IMAGE${PLATFORM:+ ($PLATFORM)}"
docker pull ${PLAT_ARGS[@]+"${PLAT_ARGS[@]}"} -q "$IMAGE" >/dev/null 2>&1 || true

# H01
USER_ID=$(docker image inspect -f '{{.Config.User}}' "$IMAGE" 2>/dev/null)
LABEL=$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' "$IMAGE" 2>/dev/null)
if [ "$USER_ID" = "65532:65532" ] || [ "$USER_ID" = "65532" ]; then ok "H01 unprivileged user" "$USER_ID"; else bad "H01 unprivileged user" "got '$USER_ID'"; fi
[ -n "$EXPECT_VERSION" ] && check "H01 image version label" "$LABEL" "$EXPECT_VERSION"

# Read-only server, one key.
RO=s1mcp-smoke-ro-$$
CONTAINERS+=("$RO")
if ! PORT=$(start "$RO" "MCP_BEARER_TOKENS=$READ_KEY"); then
  bad "H02 server starts" "$(docker logs "$RO" 2>&1 | tail -3)"; exit "$FAIL"
fi
check "H02 /healthz without a key" "$(curl -s "http://127.0.0.1:$PORT/healthz")" '{"status":"ok"}'
check "H03 /mcp with no key" "$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$PORT/mcp" -H 'content-type: application/json' -d "$LIST")" 401
check "H04 /mcp with a wrong key" "$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$PORT/mcp" -H "authorization: Bearer $WRITE_KEY" -H 'content-type: application/json' -d "$LIST")" 401
VER=$(rpc "$PORT" "$READ_KEY" "$INIT" | jq_py 'd["result"]["serverInfo"]["version"]')
if [ -n "$EXPECT_VERSION" ]; then check "H05 initialize version" "$VER" "$EXPECT_VERSION"; elif [ -n "$VER" ]; then ok "H05 initialize version" "$VER"; else bad "H05 initialize version" "no version"; fi
check "H06 read-only by default: tool count" "$(rpc "$PORT" "$READ_KEY" "$LIST" | jq_py 'len(d["result"]["tools"])')" "$EXPECT_TOOLS_READ"
LISTING=$(rpc "$PORT" "$READ_KEY" "$(call skill_script_run '{"script":"list"}')" | jq_py 'd["result"]["content"][0]["text"]')
SCRIPT_RE='^(\[unavailable here\] )?[a-z-]+/([a-z0-9_-]+/)*[a-z0-9_]+\.py( \[reports\])?: '
check "H10 skill_script_run lists scripts" "$(printf '%s\n' "$LISTING" | grep -cE "$SCRIPT_RE")" "$EXPECT_SCRIPTS"
REPORTS_ON=$(printf '%s\n' "$LISTING" | head -1 | grep -c 'document libraries present')
UNAVAILABLE=$(printf '%s\n' "$LISTING" | grep -c '^\[unavailable here\] ')
H11=$(rpc "$PORT" "$READ_KEY" "$(call skill_script_run '{"script":"detection-lab/dl_classify.py","args":["--help"]}')" | jq_py 'd["result"].get("isError", False) is False and ": exit code 0," in d["result"]["content"][0]["text"].splitlines()[0]')
check "H11 sandboxed script runs (exit code 0)" "$H11" "True"
H12=$(rpc "$PORT" "$READ_KEY" "$(call s1_api_search_endpoints '{"query":"isolate agent"}')" | jq_py 'd["result"].get("isError", False) is False and "/agents/actions/disconnect" in d["result"]["content"][0]["text"]')
check "H12 API reference search (script tool)" "$H12" "True"
BIG=$(python3 -c 'import json; print(json.dumps({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"pad":"x"*(1024*1024+16)}}))')
check "H13 body over 1 MiB" "$(printf '%s' "$BIG" | curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$PORT/mcp" -H "authorization: Bearer $READ_KEY" -H 'content-type: application/json' --data-binary @-)" 413
T0=$(date +%s); docker stop -t 10 "$RO" >/dev/null 2>&1; T1=$(date +%s)
if [ $((T1 - T0)) -lt 10 ]; then ok "H15 SIGTERM stops promptly" "$((T1 - T0)) s"; else bad "H15 SIGTERM stops promptly" "$((T1 - T0)) s"; fi

# Write-enabled server: a read key and a write key.
RW=s1mcp-smoke-rw-$$
CONTAINERS+=("$RW")
if PORT=$(start "$RW" "MCP_BEARER_TOKENS=$READ_KEY,$WRITE_KEY" "MCP_WRITE_BEARER_TOKENS=$WRITE_KEY" "S1_READ_ONLY=false"); then
  check "H07 write on, read key: tool count" "$(rpc "$PORT" "$READ_KEY" "$LIST" | jq_py 'len(d["result"]["tools"])')" "$EXPECT_TOOLS_READ"
  check "H08 write on, write key: tool count" "$(rpc "$PORT" "$WRITE_KEY" "$LIST" | jq_py 'len(d["result"]["tools"])')" "$EXPECT_TOOLS_ALL"
  H09=$(rpc "$PORT" "$READ_KEY" "$(call sdl_delete_file '{"path":"/logParsers/smoke-test-never-exists"}')" | jq_py 'bool(d.get("error")) or d["result"].get("isError", False)')
  check "H09 write tool refused for the read key" "$H09" "True"
else
  bad "H07 write-enabled server starts" "$(docker logs "$RW" 2>&1 | tail -3)"
fi

# H14: document libraries only in the reports image, as the server itself detects them
# (they live in /app/pydeps, passed to scripts as PYTHONPATH).
if [ "$REPORTS" = 1 ]; then
  check "H14 server reports document libraries" "$REPORTS_ON" 1
  check "H14 document scripts unavailable" "$UNAVAILABLE" 0
else
  check "H14 server reports no document libraries" "$REPORTS_ON" 0
  check "H14 document scripts unavailable" "$UNAVAILABLE" "$EXPECT_REPORT_SCRIPTS"
fi

echo
echo "  passed: $PASS  failed: $FAIL"
exit "$FAIL"
