#!/bin/sh
# launcher-test.sh: hermetic tests for `s1-secops-mcp-launch.sh install` and
# `config`. No network, no Docker, no keychain writes: HOME points at a temp
# directory and a fake `docker` that reports "not running" is first on PATH.
#
# Usage: docker/launcher-test.sh            (from the repo root, macOS or Linux)
# Runs every case under each POSIX shell found (sh, dash, bash).
set -u

HERE=$(cd "$(dirname "$0")" && pwd -P)
LAUNCHER="$HERE/s1-secops-mcp-launch.sh"
[ -f "$LAUNCHER" ] || { echo "launcher not found: $LAUNCHER" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is needed to check the JSON" >&2; exit 2; }
# Run from inside Claude Code, CLAUDECODE would switch every install to the
# Claude Code target. The case that tests that switch sets it explicitly.
unset CLAUDECODE COPILOT_HOME CODEX_HOME GROK_HOME

PASS=0; FAIL=0
ok()  { PASS=$((PASS + 1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL $1"; [ -z "${2:-}" ] || sed 's/^/       /' "$2"; }
# py <json-file> <python expression over j>: exit 0 when the expression is true.
py() { python3 -I -c 'import json,sys; j=json.load(open(sys.argv[1])); sys.exit(0 if eval(sys.argv[2]) else 1)' "$1" "$2" 2>/dev/null; }

# Physical path: macOS /tmp and $TMPDIR are symlinks, and the launcher resolves them.
ROOT=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/s1launch.XXXXXX")" && pwd -P)
trap 'rm -rf "$ROOT"' EXIT
mkdir -p "$ROOT/fakebin"
printf '#!/bin/sh\nexit 1\n' > "$ROOT/fakebin/docker"; chmod 755 "$ROOT/fakebin/docker"

if [ "$(uname -s)" = Darwin ]; then CFG_REL="Library/Application Support/Claude/claude_desktop_config.json"
else CFG_REL=".config/Claude/claude_desktop_config.json"; fi

for SHELL_BIN in /bin/sh /usr/bin/dash /bin/dash /bin/bash; do
  [ -x "$SHELL_BIN" ] || continue
  echo "== $SHELL_BIN"
  T="$ROOT/run-$(basename "$SHELL_BIN")"
  H="$T/home with space"; mkdir -p "$H" "$T/clone"
  cp "$LAUNCHER" "$T/clone/s1-secops-mcp-launch.sh"
  SRC="$T/clone/s1-secops-mcp-launch.sh"
  CFG="$H/$CFG_REL"
  DEST="$H/.local/bin/s1-secops-mcp-launch.sh"
  # S1_PROFILE is a profile nobody has, so a real SHODAN_API_KEY in the
  # developer's keychain cannot change which entries are written.
  run() { (cd "$T" && HOME="$H" XDG_CONFIG_HOME= S1_PROFILE=s1lt-nokey PATH="$ROOT/fakebin:$PATH" "$SHELL_BIN" "$@" </dev/null); }

  # config prints valid JSON with one entry (1.6.0) whose command is the launcher's absolute path.
  run "$SRC" config > "$T/c.json" 2> "$T/c.err"
  if py "$T/c.json" "sorted(j['mcpServers'])==['s1-secops-mcp'] and j['mcpServers']['s1-secops-mcp']['command']=='$SRC' and j['mcpServers']['s1-secops-mcp']['args'][-1]=='s1-secops-mcp'"; then
    ok "config: one s1-secops-mcp entry, absolute path"; else bad "config" "$T/c.err"; fi

  # --with-shodan is accepted for old scripts but has no effect (Shodan is built in).
  run "$SRC" config --with-shodan > "$T/c4.json" 2> "$T/c4.err"
  if py "$T/c4.json" "sorted(j['mcpServers'])==['s1-secops-mcp']" && grep -q "no longer needed" "$T/c4.err"; then
    ok "config: --with-shodan accepted, no extra entry, says why"; else bad "config --with-shodan" "$T/c4.err"; fi

  # Read-only is the default (no S1_READ_ONLY written); --read-write writes the opt-out.
  run "$SRC" config --read-write > "$T/rw.json" 2> "$T/rw.err"
  if py "$T/c.json" "'env' not in j['mcpServers']['s1-secops-mcp']" && py "$T/rw.json" "j['mcpServers']['s1-secops-mcp']['env']=={'S1_READ_ONLY':'false'}"; then
    ok "config: read-only by default, --read-write sets S1_READ_ONLY=false"; else bad "config --read-write" "$T/rw.err"; fi

  # Runtime: S1_READ_ONLY from the client env is forwarded to docker run; unset
  # forwards nothing (the container default, read-only, applies).
  mkdir -p "$T/recbin"
  printf '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s/argv"\ncat >/dev/null\nexit 0\n' "$T" > "$T/recbin/docker"; chmod 755 "$T/recbin/docker"
  (cd "$T" && HOME="$H" S1_PROFILE=s1lt-nokey S1_KEYCHAIN_TIMEOUT=3 S1_READ_ONLY=false PATH="$T/recbin:$PATH" "$SHELL_BIN" "$SRC" s1-secops-mcp </dev/null) >/dev/null 2>&1
  fwd_rw=$(grep -c '^S1_READ_ONLY=false$' "$T/argv" 2>/dev/null)
  (cd "$T" && env -u S1_READ_ONLY HOME="$H" S1_PROFILE=s1lt-nokey S1_KEYCHAIN_TIMEOUT=3 PATH="$T/recbin:$PATH" "$SHELL_BIN" "$SRC" s1-secops-mcp </dev/null) >/dev/null 2>&1
  fwd_def=$(grep -c '^S1_READ_ONLY' "$T/argv" 2>/dev/null)
  if [ "$fwd_rw" = 1 ] && [ "$fwd_def" = 0 ]; then
    ok "runtime: S1_READ_ONLY forwarded only when the client sets it"; else bad "runtime S1_READ_ONLY forwarding (set=$fwd_rw unset=$fwd_def)"; fi
  # Scope guard settings: forwarded only when the client sets them.
  (cd "$T" && HOME="$H" S1_PROFILE=s1lt-nokey S1_KEYCHAIN_TIMEOUT=3 S1_MAX_TENANT_ACCOUNTS=7 S1_ALLOW_TENANT_WIDE=true PATH="$T/recbin:$PATH" "$SHELL_BIN" "$SRC" s1-secops-mcp </dev/null) >/dev/null 2>&1
  fwd_sg=$(grep -c -E '^(S1_MAX_TENANT_ACCOUNTS=7|S1_ALLOW_TENANT_WIDE=true)$' "$T/argv" 2>/dev/null)
  (cd "$T" && env -u S1_MAX_TENANT_ACCOUNTS -u S1_ALLOW_TENANT_WIDE HOME="$H" S1_PROFILE=s1lt-nokey S1_KEYCHAIN_TIMEOUT=3 PATH="$T/recbin:$PATH" "$SHELL_BIN" "$SRC" s1-secops-mcp </dev/null) >/dev/null 2>&1
  fwd_sg_def=$(grep -c -E '^(S1_MAX_TENANT_ACCOUNTS|S1_ALLOW_TENANT_WIDE)' "$T/argv" 2>/dev/null)
  if [ "${fwd_sg:-0}" = 2 ] && [ "${fwd_sg_def:-1}" = 0 ]; then
    ok "runtime: scope guard settings forwarded only when the client sets them"; else bad "runtime scope guard forwarding (set=$fwd_sg unset=$fwd_sg_def)"; fi

  # Removed servers (1.6.0): a client still configured for one gets exit 78 and one clear line,
  # and docker is never started.
  rm -f "$T/argv"
  (cd "$T" && HOME="$H" S1_PROFILE=s1lt-nokey S1_KEYCHAIN_TIMEOUT=3 PATH="$T/recbin:$PATH" "$SHELL_BIN" "$SRC" virustotal-mcp </dev/null) > /dev/null 2> "$T/leg.err"; rc=$?
  if [ "$rc" = 78 ] && grep -q "removed in 1.6.0" "$T/leg.err" && [ ! -e "$T/argv" ]; then
    ok "runtime: a removed server name exits 78 with the update instruction"; else bad "runtime removed server (rc=$rc)" "$T/leg.err"; fi

  # a relative invocation still resolves to an absolute path
  (cd "$T/clone" && HOME="$H" "$SHELL_BIN" ./s1-secops-mcp-launch.sh config </dev/null) > "$T/c0.json" 2>/dev/null
  if py "$T/c0.json" "j['mcpServers']['s1-secops-mcp']['command']=='$SRC'"; then ok "config: relative call gives absolute path"; else bad "config relative"; fi

  # config options: profile, output dir (created, absolute), CLAUDE.md, image
  mkdir -p "$T/md dir"; echo "# x" > "$T/md dir/CLAUDE.md"
  run "$SRC" config --profile prod --output-dir "out dir" --claude-md "md dir/CLAUDE.md" --image sentinelone/secops-mcps:9.9.9 > "$T/o.json" 2> "$T/o.err"
  if py "$T/o.json" "j['mcpServers']['s1-secops-mcp']['env']=={'S1_OUTPUT_DIR':'$T/out dir','S1_CLAUDE_MD_PATH':'$T/md dir/CLAUDE.md'} and j['mcpServers']['s1-secops-mcp']['args']==['--image','sentinelone/secops-mcps:9.9.9','--profile','prod','s1-secops-mcp']" && [ -d "$T/out dir" ]; then
    ok "config: --profile --output-dir --claude-md --image"; else bad "config options" "$T/o.err"; fi

  # option errors
  if ! run "$SRC" config --bogus x >/dev/null 2>&1 && ! run "$SRC" config --config-path x >/dev/null 2>&1 && ! run "$SRC" config --claude-md /nonexistent >/dev/null 2>&1; then
    ok "config: rejects unknown option, --config-path, missing CLAUDE.md"; else bad "config option errors"; fi

  # install, no existing config: copies itself, writes config, no backup
  run "$SRC" install > "$T/i1.out" 2> "$T/i1.err"; rc=$?
  if [ "$rc" = 0 ] && [ -x "$DEST" ] && cmp -s "$SRC" "$DEST" && py "$CFG" "{v['command'] for v in j['mcpServers'].values()}=={'$DEST'}" && ! ls "$CFG".bak-* >/dev/null 2>&1; then
    ok "install: fresh config"; else bad "install fresh (rc=$rc)" "$T/i1.err"; fi
  if grep -q "Docker is not running" "$T/i1.err" && grep -q "Quit Claude Desktop completely" "$T/i1.err" && grep -q "configured read-only (the default)" "$T/i1.err" && grep -q "Built-in tools: Purple AI on, VirusTotal off" "$T/i1.err"; then
    ok "install: Docker warning, read-only notice, built-in tools line, restart instruction"; else bad "install messages" "$T/i1.err"; fi

  # install merges: keeps other servers and settings, replaces ours, drops the
  # pre-1.6.0 purple-mcp/virustotal/shodan entries and an older-named entry that ran
  # this launcher, keeps a user's own purple-mcp-like server that does not, keeps a backup.
  # The fixture below is a DELIBERATE pre-1.6.0 config, not what 1.6.0 writes: the test
  # asserts install removes the old entries that ran this launcher (virustotal-mcp,
  # purple-mcp, virustotal, shodan) and keeps the user's own servers (my-purple, other).
  cat > "$CFG" <<'J'
{"globalShortcut": "Alt+Space",
 "mcpServers": {
   "other": {"command": "node", "args": ["x.js"]},
   "my-purple": {"command": "uvx", "args": ["--from", "git+https://github.com/Sentinel-One/purple-mcp.git", "purple-mcp"]},
   "virustotal-mcp": {"command": "/Users/old/Documents/s1-secops-skills/docker/s1-secops-mcp-launch.sh", "args": ["virustotal-mcp"]},
   "purple-mcp": {"command": "/Users/x/.local/bin/s1-secops-mcp-launch.sh", "args": ["--image", "sentinelone/secops-mcps:1.5.7", "purple-mcp"]},
   "virustotal": {"command": "/Users/x/.local/bin/s1-secops-mcp-launch.sh", "args": ["--image", "sentinelone/secops-mcps:1.5.7", "virustotal-mcp"]},
   "shodan": {"command": "/Users/x/.local/bin/s1-secops-mcp-launch.sh", "args": ["--image", "sentinelone/secops-mcps:1.5.7", "shodan-mcp"]},
   "s1-secops-mcp": {"command": "docker", "args": ["run", "-i", "--rm", "sentinelone/secops-mcps:1.4.0"]}},
 "preferences": {"a": 1}}
J
  cp "$CFG" "$T/orig.json"
  run "$SRC" install > /dev/null 2> "$T/i2.err"
  if py "$CFG" "j['globalShortcut']=='Alt+Space' and j['preferences']=={'a':1} and j['mcpServers']['other']=={'command':'node','args':['x.js']} and sorted(j['mcpServers'])==['my-purple','other','s1-secops-mcp'] and j['mcpServers']['s1-secops-mcp']['command']=='$DEST'"; then
    ok "install: merge keeps others, replaces ours, drops pre-1.6.0 entries"; else bad "install merge" "$T/i2.err"; fi
  BAK=$(ls "$CFG".bak-* 2>/dev/null | head -n 1)
  if [ -n "$BAK" ] && cmp -s "$BAK" "$T/orig.json" && grep -q "removed old entry virustotal-mcp" "$T/i2.err" && grep -q "removed old entry purple-mcp" "$T/i2.err" && grep -q "removed old entry shodan" "$T/i2.err"; then
    ok "install: backup identical to previous config, removals reported"; else bad "install backup" "$T/i2.err"; fi
  rm -f "$CFG".bak-*

  # re-running from the installed copy changes nothing
  cp "$CFG" "$T/before.json"
  run "$DEST" install > /dev/null 2>&1
  if cmp -s "$T/before.json" "$CFG" && cmp -s "$SRC" "$DEST"; then ok "install: idempotent from the installed copy"; else bad "install idempotent"; fi
  rm -f "$CFG".bak-*

  # invalid JSON: refuse, leave the file alone
  echo '{ "mcpServers": ' > "$CFG"; cp "$CFG" "$T/broken.json"
  run "$SRC" install > /dev/null 2> "$T/i3.err"; rc=$?
  if [ "$rc" != 0 ] && cmp -s "$T/broken.json" "$CFG" && grep -q "config not changed" "$T/i3.err" && ! ls "$CFG".bak-* >/dev/null 2>&1; then
    ok "install: invalid JSON left untouched (rc=$rc)"; else bad "install invalid JSON" "$T/i3.err"; fi

  # --config-path writes elsewhere
  run "$SRC" install --config-path "$T/alt/c.json" > /dev/null 2>&1
  if py "$T/alt/c.json" "sorted(j['mcpServers'])==['s1-secops-mcp']"; then ok "install: --config-path"; else bad "install --config-path"; fi

  # --read-write: writes the opt-out and prints the write NOTICE
  run "$SRC" install --read-write --config-path "$T/rwi/c.json" > /dev/null 2> "$T/i6.err"
  if py "$T/rwi/c.json" "j['mcpServers']['s1-secops-mcp']['env']=={'S1_READ_ONLY':'false'}" && grep -q "NOTICE: s1-secops-mcp is configured with write enabled" "$T/i6.err"; then
    ok "install: --read-write writes S1_READ_ONLY=false and the NOTICE"; else bad "install --read-write" "$T/i6.err"; fi

  # piped into the shell ($0 is the shell): refuse, never copy the shell binary
  rm -f "$DEST"
  (cd "$T" && HOME="$H" PATH="$ROOT/fakebin:$PATH" "$SHELL_BIN" -s install < "$SRC") > /dev/null 2> "$T/i4.err"; rc=$?
  if [ "$rc" = 2 ] && [ ! -e "$DEST" ] && grep -q "Download it to a file first" "$T/i4.err"; then
    ok "install: piped script refused, nothing copied"; else bad "install piped (rc=$rc)" "$T/i4.err"; fi

  # --claude-code: a stub `claude` records every call; `claude mcp get NAME`
  # reports this launcher only for names listed in STUB_OURS.
  CCB="$T/ccbin"; mkdir -p "$CCB"
  cat > "$CCB/claude" <<'STUB'
#!/bin/sh
echo "$*" >> "$STUB_LOG"
if [ "$1 $2" = "mcp get" ]; then
  case " ${STUB_OURS:-} " in *" $3 "*) echo "  Command: /x/.local/bin/s1-secops-mcp-launch.sh" ;; *) echo "  Command: /usr/bin/other-server" ;; esac
fi
exit 0
STUB
  chmod 755 "$CCB/claude"
  STUB_OURS=""
  run_cc() { (cd "$T" && HOME="$H" XDG_CONFIG_HOME= S1_PROFILE=s1lt-nokey STUB_LOG="$T/cc.log" STUB_OURS="$STUB_OURS" PATH="$CCB:$ROOT/fakebin:$PATH" "$SHELL_BIN" "$@" </dev/null); }
  rm -f "$CFG" "$T/cc.log"; rm -rf "$H/.claude"; mkdir -p "$H/.claude"
  printf '{"model":"opus","env":{"FOO":"1"}}\n' > "$H/.claude/settings.json"
  # The pre-1.6.0 entries run this launcher; "shodan" is the user's own server here.
  # DELIBERATE pre-1.6.0 state: the test asserts --claude-code removes the old entries
  # that ran this launcher and leaves the user's own servers alone.
  STUB_OURS="purple-mcp virustotal virustotal-mcp"
  run_cc "$SRC" install --claude-code --read-write > /dev/null 2> "$T/cc1.err"
  STUB_OURS=""
  grep '^mcp add-json --scope user ' "$T/cc.log" | sed 's/^mcp add-json --scope user //' > "$T/cc.adds"
  if [ "$(wc -l < "$T/cc.adds" | tr -d ' ')" = 1 ] && python3 -I -c 'import json,sys
d={}
for l in open(sys.argv[1]):
    n,j=l.rstrip("\n").split(" ",1); d[n]=json.loads(j)
assert sorted(d)==["s1-secops-mcp"]
v=d["s1-secops-mcp"]
assert v["type"]=="stdio" and v["command"].endswith("/.local/bin/s1-secops-mcp-launch.sh")
assert v["env"]=={"S1_READ_ONLY":"false"}' "$T/cc.adds" 2>/dev/null; then
    ok "install --claude-code: one user-scope entry with the write opt-out"; else bad "install --claude-code entries" "$T/cc1.err"; fi
  if grep -qx 'mcp remove --scope user purple-mcp' "$T/cc.log" && grep -qx 'mcp remove --scope user virustotal' "$T/cc.log" && grep -qx 'mcp remove --scope user virustotal-mcp' "$T/cc.log" \
     && ! grep -qx 'mcp remove --scope user shodan' "$T/cc.log" && ! grep -qx 'mcp remove --scope user sentinelone-mcp' "$T/cc.log"; then
    ok "install --claude-code: removes old entries only when they run this launcher"; else bad "install --claude-code old-entry removal" "$T/cc.log"; fi
  if [ ! -e "$CFG" ] && py "$H/.claude/settings.json" "j['env']=={'FOO':'1','MCP_TIMEOUT':'120000'} and j['model']=='opus'"; then
    ok "install --claude-code: Claude Desktop config untouched, MCP_TIMEOUT 120 s merged into settings"; else bad "install --claude-code settings" "$T/cc1.err"; fi
  # A larger timeout is kept, and a symlinked settings file stays a symlink.
  printf '{"env":{"MCP_TIMEOUT":"300000"}}\n' > "$T/real-settings.json"
  rm -f "$H/.claude/settings.json"; ln -s "$T/real-settings.json" "$H/.claude/settings.json"
  run_cc "$SRC" install --claude-code > /dev/null 2>&1
  if [ -L "$H/.claude/settings.json" ] && py "$T/real-settings.json" "j['env']['MCP_TIMEOUT']=='300000'"; then
    ok "install --claude-code: larger MCP_TIMEOUT kept, symlinked settings preserved"; else bad "install --claude-code symlink/timeout"; fi
  # Inside Claude Code (CLAUDECODE set) the mode is chosen automatically and says so.
  rm -f "$T/cc.log"
  (cd "$T" && HOME="$H" XDG_CONFIG_HOME= S1_PROFILE=s1lt-nokey STUB_LOG="$T/cc.log" CLAUDECODE=1 PATH="$CCB:$ROOT/fakebin:$PATH" "$SHELL_BIN" "$SRC" install </dev/null) > /dev/null 2> "$T/cc2.err"
  if [ "$(grep -c '^mcp add-json' "$T/cc.log")" = 1 ] && grep -q "The Claude Desktop config is not changed" "$T/cc2.err" && [ ! -e "$CFG" ]; then
    ok "install inside Claude Code: registers with Claude Code and reports the Desktop config was skipped"; else bad "install inside Claude Code" "$T/cc2.err"; fi

  # File-based targets: GitHub Copilot CLI, VS Code and AWS Quick. Each writes the
  # same launcher entry in its client's shape, keeps everything else in the file,
  # and never replaces an s1-secops-mcp entry that does not run this launcher.
  if [ "$(uname -s)" = Darwin ]; then VSC="$H/Library/Application Support/Code/User/mcp.json"
  else VSC="$H/.config/Code/User/mcp.json"; fi
  COP="$H/.copilot/mcp-config.json"
  QCK="$H/s1-secops-mcp/aws-quick/mcp.json"
  rm -f "$CFG"; rm -rf "$H/.copilot" "$H/s1-secops-mcp" "$(dirname "$VSC")"
  E="j['mcpServers']['s1-secops-mcp']"
  run "$SRC" install --copilot > /dev/null 2> "$T/t1.err"; rc=$?
  if [ "$rc" = 0 ] && py "$COP" "sorted(j)==['mcpServers'] and ${E}['type']=='local' and ${E}['tools']==['*'] and ${E}['timeout']==330000 and ${E}['command']=='$DEST' and ${E}['args'][-1]=='s1-secops-mcp' and 'env' not in $E" \
     && [ ! -e "$CFG" ] && grep -q "GitHub Copilot CLI config updated: $COP" "$T/t1.err" && grep -q "Start a new GitHub Copilot CLI session" "$T/t1.err"; then
    ok "install --copilot: ~/.copilot/mcp-config.json, type local, tools *, Claude Desktop untouched"; else bad "install --copilot (rc=$rc)" "$T/t1.err"; fi
  run "$SRC" install --vscode --read-write > /dev/null 2> "$T/t2.err"; rc=$?
  if [ "$rc" = 0 ] && py "$VSC" "sorted(j)==['servers'] and j['servers']['s1-secops-mcp']['type']=='stdio' and j['servers']['s1-secops-mcp']['command']=='$DEST' and j['servers']['s1-secops-mcp']['env']=={'S1_READ_ONLY':'false'} and 'tools' not in j['servers']['s1-secops-mcp']" \
     && grep -q "NOTICE: s1-secops-mcp is configured with write enabled" "$T/t2.err" && grep -q "MCP: List Servers" "$T/t2.err"; then
    ok "install --vscode --read-write: user mcp.json, servers key, type stdio, write opt-out"; else bad "install --vscode (rc=$rc)" "$T/t2.err"; fi
  run "$SRC" install --quick > /dev/null 2> "$T/t3.err"; rc=$?
  if [ "$rc" = 0 ] && py "$QCK" "sorted(j)==['mcpServers'] and sorted($E)==['args','command'] and ${E}['command']=='$DEST'" \
     && grep -q "Local connector > Import" "$T/t3.err" && grep -qF "  $QCK" "$T/t3.err"; then
    ok "install --quick: writes an importable mcpServers file and prints its path"; else bad "install --quick (rc=$rc)" "$T/t3.err"; fi

  # Merge into existing files: other servers and top-level keys stay, a backup is
  # kept, our own entry is replaced in place, and re-running changes nothing.
  printf '{"inputs":[{"id":"k","type":"promptString"}],"servers":{"other":{"type":"stdio","command":"node"},"s1-secops-mcp":{"type":"stdio","command":"/old/.local/bin/s1-secops-mcp-launch.sh","args":["s1-secops-mcp"]}}}\n' > "$VSC"
  cp "$VSC" "$T/vsc.orig"
  run "$SRC" install --vscode > /dev/null 2> "$T/t4.err"
  B=$(find "$(dirname "$VSC")" -name 'mcp.json.bak-*' | head -n 1)
  if py "$VSC" "j['inputs'][0]['id']=='k' and sorted(j['servers'])==['other','s1-secops-mcp'] and j['servers']['other']['command']=='node' and j['servers']['s1-secops-mcp']['command']=='$DEST' and 'env' not in j['servers']['s1-secops-mcp']" \
     && [ -n "$B" ] && cmp -s "$B" "$T/vsc.orig"; then
    ok "install --vscode: merge keeps inputs and other servers, replaces its own entry, keeps a backup"; else bad "install --vscode merge" "$T/t4.err"; fi
  rm -f "$VSC".bak-*; cp "$COP" "$T/cop.before"
  run "$DEST" install --copilot > /dev/null 2>&1
  if cmp -s "$T/cop.before" "$COP"; then ok "install --copilot: idempotent from the installed copy"; else bad "install --copilot idempotent"; fi
  rm -f "$COP".bak-*

  # An s1-secops-mcp entry the launcher did not write: refused, file untouched, no backup.
  for tgt in copilot vscode quick; do
    case $tgt in copilot) f=$COP; k=mcpServers ;; vscode) f=$VSC; k=servers ;; quick) f=$QCK; k=mcpServers ;; esac
    printf '{"%s":{"s1-secops-mcp":{"command":"docker","args":["run","-i","--rm","my/own-image"]}}}\n' "$k" > "$f"
    cp "$f" "$T/foreign.orig"
    run "$SRC" install --$tgt > /dev/null 2> "$T/t5.err"; rc=$?
    if [ "$rc" != 0 ] && cmp -s "$f" "$T/foreign.orig" && ! ls "$f".bak-* >/dev/null 2>&1 \
       && grep -q "config not changed" "$T/t5.err" && grep -q "did not write" "$T/t5.err"; then
      ok "install --$tgt: an s1-secops-mcp entry it did not write is left alone (rc=$rc)"; else bad "install --$tgt foreign entry (rc=$rc)" "$T/t5.err"; fi
  done
  # Invalid JSON (VS Code files often carry comments): refused, file untouched.
  printf '{\n  // my servers\n  "servers": {}\n}\n' > "$VSC"; cp "$VSC" "$T/jsonc.orig"
  run "$SRC" install --vscode > /dev/null 2> "$T/t6.err"; rc=$?
  if [ "$rc" != 0 ] && cmp -s "$VSC" "$T/jsonc.orig" && grep -q "config not changed" "$T/t6.err"; then
    ok "install --vscode: a file it cannot parse is left untouched (rc=$rc)"; else bad "install --vscode invalid JSON (rc=$rc)" "$T/t6.err"; fi

  # COPILOT_HOME moves the Copilot config; --config-path overrides any target's file.
  rm -f "$COP"
  (cd "$T" && HOME="$H" XDG_CONFIG_HOME='' COPILOT_HOME="$T/cophome" S1_PROFILE=s1lt-nokey PATH="$ROOT/fakebin:$PATH" "$SHELL_BIN" "$SRC" install --copilot </dev/null) > /dev/null 2>&1
  run "$SRC" install --quick --config-path "$T/q alt/mcp.json" > /dev/null 2>&1
  if py "$T/cophome/mcp-config.json" "j['mcpServers']['s1-secops-mcp']['type']=='local'" && [ ! -e "$COP" ] && py "$T/q alt/mcp.json" "'s1-secops-mcp' in j['mcpServers']"; then
    ok "install --copilot honours COPILOT_HOME; --config-path works with --quick"; else bad "install COPILOT_HOME / --config-path"; fi

  # Codex and Grok Build keep their settings in TOML. The entry is merged as text:
  # comments, other tables and remembered approvals stay, and a table header
  # inside a multi-line string is not taken for a table.
  CDX="$H/.codex/config.toml"; GRK="$H/.grok/config.toml"; rm -rf "$H/.codex" "$H/.grok"
  run "$SRC" install --codex > /dev/null 2> "$T/x1.err"; rc=$?
  if [ "$rc" = 0 ] && [ "$(head -n 1 "$CDX")" = '[mcp_servers.s1-secops-mcp]' ] && grep -qxF "command = \"$DEST\"" "$CDX" && grep -qx 'args = \[.*, "s1-secops-mcp"\]' "$CDX" \
     && grep -qx 'startup_timeout_sec = 60' "$CDX" && grep -qx 'tool_timeout_sec = 300' "$CDX" && grep -qx 'default_tools_approval_mode = "writes"' "$CDX" \
     && grep -q '^env_vars = \["DOCKER_HOST"' "$CDX" && ! grep -q 'mcp.env\]' "$CDX" && [ ! -e "$CFG" ] && grep -q "Codex config updated: $CDX" "$T/x1.err"; then
    ok "install --codex: new config.toml, read-only, limits and approvals set, Claude Desktop untouched"; else bad "install --codex (rc=$rc)" "$T/x1.err"; fi
  if [ "$(uname -s)" = Linux ]; then
    if grep -q '^env_vars = .*"DBUS_SESSION_BUS_ADDRESS"' "$CDX"; then ok "install --codex: Linux keyring variables reach the launcher"; else bad "install --codex keyring variables"; fi
  fi
  run "$SRC" install --grok --read-write > /dev/null 2> "$T/x2.err"; rc=$?
  if [ "$rc" = 0 ] && grep -A1 -xF '[mcp_servers.s1-secops-mcp.env]' "$GRK" | grep -qxF 'S1_READ_ONLY = "false"' && grep -qx 'startup_timeout_sec = 60' "$GRK" && ! grep -q 'default_tools_approval_mode' "$GRK" \
     && [ "$(tail -n 2 "$GRK" | tr '\n' '|')" = '[mcp]|max_output_bytes = 100000|' ] && grep -q "NOTICE: s1-secops-mcp is configured with write enabled" "$T/x2.err"; then
    ok "install --grok --read-write: write opt-out and a larger result limit"; else bad "install --grok (rc=$rc)" "$T/x2.err"; fi
  run "$SRC" install --grok > /dev/null 2> "$T/x2r.err"; run "$SRC" install --grok --read-write > /dev/null 2>&1
  if grep -q 'permission_mode = "ask" under \[ui\] in .*/.grok/config.toml' "$T/x2.err" && ! grep -q permission_mode "$T/x2r.err" "$T/x1.err"; then
    ok "install --grok --read-write: says how to be asked before a change"; else bad "install --grok approval notice" "$T/x2.err"; fi

  cat > "$CDX" <<'TOML'
# mine
notes = """
[mcp_servers.s1-secops-mcp]
not a table
"""

[mcp_servers.other]
command = "node" # keep
args = [
  "a",
]

# ours
[mcp_servers."s1-secops-mcp"]
command = "/old/s1-secops-mcp-launch.sh"
args = ["s1-secops-mcp"]

[mcp_servers.s1-secops-mcp.env]
S1_READ_ONLY = "false"

[mcp_servers.s1-secops-mcp.tools.powerquery_run]
approval_mode = "approve"

# next
[features]
a = true
TOML
  chmod 600 "$CDX"; cp "$CDX" "$T/cdx.orig"; mv "$CDX" "$T/real.toml"; ln -s "$T/real.toml" "$CDX"
  run "$SRC" install --codex > /dev/null 2> "$T/x3.err"; rc=$?
  B=$(find "$H/.codex" -name 'config.toml.bak-*' | head -n 1)
  # Everything outside our entry, in order, blank lines aside.
  grep -v -e '^$' -e '^command = .*s1-secops-mcp-launch' -e '^args = \[.*s1-secops-mcp"\]' -e '^startup_timeout_sec' -e '^tool_timeout_sec' -e '^default_tools' -e '^env_vars' "$CDX" > "$T/rest"
  grep -v -e '^$' -e '^command = .*s1-secops-mcp-launch' -e '^args = \[.*s1-secops-mcp"\]' -e '^\[mcp_servers.s1-secops-mcp.env\]' -e '^S1_READ_ONLY' "$T/cdx.orig" | sed 's/^\[mcp_servers."s1-secops-mcp"\]/[mcp_servers.s1-secops-mcp]/' > "$T/rest.want"
  # shellcheck disable=SC2012
  if [ "$rc" = 0 ] && cmp -s "$T/rest" "$T/rest.want" && [ "$(grep -c 's1-secops-mcp-launch' "$CDX")" = 1 ] && ! grep -q S1_READ_ONLY "$CDX" && [ -n "$B" ] && cmp -s "$B" "$T/cdx.orig" \
     && [ -L "$CDX" ] && [ "$(ls -lL "$CDX" | cut -c1-10)" = '-rw-------' ]; then
    ok "install --codex: merge replaces only its own entry, keeps the rest, the link, the file mode and a backup"; else bad "install --codex merge (rc=$rc)" "$T/rest"; fi
  cp "$CDX" "$T/cdx.before"; cp "$GRK" "$T/grk.before"
  run "$DEST" install --codex > /dev/null 2>&1; run "$DEST" install --grok --read-write > /dev/null 2>&1
  if cmp -s "$T/cdx.before" "$CDX" && cmp -s "$T/grk.before" "$GRK"; then ok "install --codex, --grok: running again changes nothing"; else bad "install TOML idempotent"; fi
  if python3 -I -c 'import tomllib' 2>/dev/null; then
    if python3 -I -c 'import sys,tomllib; [tomllib.load(open(f,"rb")) for f in sys.argv[1:]]' "$CDX" "$GRK" 2> "$T/x4.err"; then ok "install --codex, --grok: the files are valid TOML"; else bad "TOML parse" "$T/x4.err"; fi
  fi
  # A limit the user set stays; an [mcp] table without one gains it.
  printf '[mcp]\nmax_output_bytes = 5\n' > "$GRK"; run "$SRC" install --grok > /dev/null 2>&1; n1=$(grep -c max_output_bytes "$GRK"); v1=$(grep -cx 'max_output_bytes = 5' "$GRK")
  printf '[mcp] # mine\nfoo = 1\n' > "$GRK"; run "$SRC" install --grok > /dev/null 2>&1
  if [ "$n1$v1" = 11 ] && [ "$(head -n 3 "$GRK" | tr '\n' '|')" = '[mcp] # mine|max_output_bytes = 100000|foo = 1|' ]; then
    ok "install --grok: keeps a result limit that is set, adds it to an existing [mcp] table"; else bad "install --grok max_output_bytes" "$GRK"; fi
  # Names and values that look like something else: a folder name with a comma or an
  # equals sign, triple quotes in a comment or a string, a list line like a header,
  # a byte-order mark. Our entry is replaced once, and the rest stays as it was.
  ENTRY='[mcp_servers.s1-secops-mcp]\ncommand = "/old/s1-secops-mcp-launch.sh"\n'; n=0
  for body in "${ENTRY}[projects.\"/Users/a/Acme, Inc\"]\ntrust_level = \"trusted\"\n" "${ENTRY}[projects.\"/tmp/k=v\"]\ntrust_level = \"trusted\"\n" \
    "model = \"x\" # was \"\"\" before\n$ENTRY" "sep = '\"\"\"'\n$ENTRY" "x = [\n  [\"mcp\"]\n]\n$ENTRY" "\357\273\277$ENTRY"; do
    n=$((n + 1))
    # shellcheck disable=SC2059
    printf "$body" > "$CDX"; grep -v -e 's1-secops-mcp' "$CDX" > "$T/keep"
    run "$SRC" install --codex > /dev/null 2> "$T/x6.err"; rc=$?
    grep -v -e 's1-secops-mcp' -e '^startup_timeout_sec' -e '^tool_timeout_sec' -e '^default_tools' -e '^env_vars' "$CDX" > "$T/kept"
    if [ "$rc" = 0 ] && cmp -s "$T/keep" "$T/kept" && [ "$(grep -c 's1-secops-mcp\]' "$CDX")" = 1 ] && grep -qxF "command = \"$DEST\"" "$CDX"; then
      ok "install --codex: unusual but valid TOML $n"; else bad "install --codex unusual TOML $n (rc=$rc)" "$CDX"; fi
  done
  printf 'mcp.timeout = 5\n' > "$GRK"; run "$SRC" install --grok > /dev/null 2>&1
  if [ "$(head -n 2 "$GRK" | tr '\n' '|')" = 'mcp.max_output_bytes = 100000|mcp.timeout = 5|' ] && ! grep -q '^\[mcp\]' "$GRK"; then
    ok "install --grok: follows a dotted mcp setting"; else bad "install --grok dotted mcp" "$GRK"; fi
  # Settings someone changed in our entry stay, and install says so. Write access does not.
  printf '%benabled = false\ndisabled_tools = [\n  "a", # mine\n]\ntool_timeout_sec = 9\n\n[mcp_servers.s1-secops-mcp.env]\nS1_READ_ONLY = "false"\nMINE = "1"\n' "$ENTRY" > "$CDX"
  run "$SRC" install --codex > /dev/null 2> "$T/x7.err"
  if grep -qx 'enabled = false' "$CDX" && grep -qx '  "a", # mine' "$CDX" && grep -qx 'tool_timeout_sec = 9' "$CDX" && ! grep -q 'tool_timeout_sec = 300' "$CDX" && grep -qx 'MINE = "1"' "$CDX" \
     && ! grep -q S1_READ_ONLY "$CDX" && grep -q 'kept your own settings.*enabled, disabled_tools, tool_timeout_sec, env.MINE' "$T/x7.err"; then
    ok "install --codex: keeps settings changed in its entry, but not write access"; else bad "install --codex own settings" "$CDX"; fi
  # An approval setting someone chose stays, and install says what that means.
  printf '%bdefault_tools_approval_mode = "approve"\n' "$ENTRY" > "$CDX"
  run "$SRC" install --codex --read-write > /dev/null 2> "$T/xa.err"
  if grep -qx 'default_tools_approval_mode = "approve"' "$CDX" && grep -q 'NOTICE: your own default_tools_approval_mode decides' "$T/xa.err" && ! grep -q 'default_tools_approval_mode decides' "$T/x7.err"; then
    ok "install --codex: says so when your own approval setting is kept"; else bad "install --codex own approval mode" "$T/xa.err"; fi
  # A comment does not make an entry ours, and comments on replaced lines stay.
  printf '[mcp_servers.s1-secops-mcp]\ncommand = "node" # not s1-secops-mcp-launch\nargs = ["me.js"]\n' > "$CDX"; cp "$CDX" "$T/toml.orig"
  run "$SRC" install --codex > /dev/null 2> "$T/xb.err"; rc=$?
  if [ "$rc" != 0 ] && cmp -s "$CDX" "$T/toml.orig" && grep -q 'did not write' "$T/xb.err"; then ok "install --codex: a comment that names the launcher does not make an entry ours"; else bad "install --codex foreign entry with comment (rc=$rc)" "$T/xb.err"; fi
  printf '[mcp_servers.s1-secops-mcp] # c-head\ncommand = "/old/s1-secops-mcp-launch.sh" # c-cmd\nargs = [ # c-args\n  "s1-secops-mcp", # c-in\n] # c-end\n\n[mcp_servers.s1-secops-mcp.env] # c-env\nS1_READ_ONLY = "false" # c-ro\nMINE = "a # b"\n' > "$CDX"
  run "$SRC" install --codex > /dev/null 2>&1; cp "$CDX" "$T/cdx.before"; run "$SRC" install --codex > /dev/null 2>&1
  if [ "$(grep -c '^# c-' "$CDX")" = 7 ] && grep -qx 'MINE = "a # b"' "$CDX" && ! grep -q -e S1_READ_ONLY -e /old/ "$CDX" && cmp -s "$CDX" "$T/cdx.before"; then
    ok "install --codex: keeps the comments on lines it replaces"; else bad "install --codex trailing comments" "$CDX"; fi
  chmod 400 "$CDX"; run "$SRC" install --codex --read-write > /dev/null 2> "$T/xc.err"; rc=$?
  # shellcheck disable=SC2012
  if [ "$rc" = 0 ] && grep -q '^S1_READ_ONLY = "false"' "$CDX" && [ "$(ls -lL "$CDX" | cut -c1-10)" = '-r--------' ]; then
    ok "install --codex: updates a config marked read-only and keeps its mode"; else bad "install --codex read-only file (rc=$rc)" "$T/xc.err"; fi
  chmod 600 "$CDX"
  # The same when env is written inline or with dots, and comments stay.
  for body in 'env = { S1_READ_ONLY = "false", MINE = "1", "P" = "a,}" }' 'env.MINE = "1"\nenv.S1_READ_ONLY = "false"\nenv.P = "a,}"'; do
    printf '\357\273\277[mcp_servers.s1-secops-mcp]\n# pinned\ncommand = "/old/s1-secops-mcp-launch.sh"\n%b\n\n\n' "$body" > "$CDX"
    run "$SRC" install --codex > /dev/null 2> "$T/x9.err"
    if [ "$(grep -A9 -xF '[mcp_servers.s1-secops-mcp.env]' "$CDX" | grep -c -e '^MINE = "1"$' -e '^"*P"* = "a,}"$')" = 2 ] && ! grep -q -e S1_READ_ONLY -e '^env[. ]' "$CDX" && grep -qx '# pinned' "$CDX" \
       && [ "$(head -c 3 "$CDX" | od -An -tx1 | tr -d ' \n')" = efbbbf ] && [ "$(tail -c 2 "$CDX" | od -An -tx1 | tr -d ' \n')" = 0a0a ]; then
      ok "install --codex: keeps inline and dotted env values, comments, byte-order mark and last lines"; else bad "install --codex env forms" "$CDX"; fi
  done
  printf '[[mcp]]\nx = 1\n' > "$GRK"; run "$SRC" install --grok > /dev/null 2>&1
  if ! grep -q -e '^\[mcp\]' -e max_output "$GRK"; then ok "install --grok: adds no [mcp] table next to [[mcp]]"; else bad "install --grok [[mcp]]" "$GRK"; fi
  printf 'x = [\n' > "$CDX"; cp "$CDX" "$T/toml.orig"; run "$SRC" install --codex > /dev/null 2> "$T/x8.err"; rc=$?
  if [ "$rc" != 0 ] && cmp -s "$CDX" "$T/toml.orig" && grep -q "not valid TOML" "$T/x8.err"; then ok "install --codex: refuses a file with an unclosed list"; else bad "install --codex unclosed list (rc=$rc)" "$T/x8.err"; fi

  # Entries this launcher did not write, and forms it cannot edit: refused, file untouched.
  rm -f "$CDX" "$H"/.codex/*.bak-* "$H"/.grok/*.bak-*
  for tgt in codex grok; do
    [ "$tgt" = codex ] && f=$CDX || f=$GRK
    for body in '[mcp_servers.s1-secops-mcp]\nurl = "https://mcp.example.com/mcp"\n' 'mcp_servers = { s1-secops-mcp = { command = "x" } }\n' '[mcp_servers]\ns1-secops-mcp = { command = "x" }\n'; do
      # shellcheck disable=SC2059
      printf "$body" > "$f"; cp "$f" "$T/toml.orig"
      run "$SRC" install --$tgt > /dev/null 2> "$T/x5.err"; rc=$?
      if [ "$rc" != 0 ] && cmp -s "$f" "$T/toml.orig" && ! ls "$f".bak-* >/dev/null 2>&1 && grep -q "config not changed" "$T/x5.err"; then
        ok "install --$tgt: leaves alone $(printf '%s' "$body" | cut -c1-44)"; else bad "install --$tgt refused form (rc=$rc)" "$T/x5.err"; fi
    done
  done
  (cd "$T" && HOME="$H" CODEX_HOME="$T/cdxhome" GROK_HOME="$T/grkhome" S1_PROFILE=s1lt-nokey PATH="$ROOT/fakebin:$PATH" "$SHELL_BIN" "$SRC" install --codex </dev/null) > /dev/null 2>&1
  (cd "$T" && HOME="$H" CODEX_HOME="$T/cdxhome" GROK_HOME="$T/grkhome" S1_PROFILE=s1lt-nokey PATH="$ROOT/fakebin:$PATH" "$SHELL_BIN" "$SRC" install --grok </dev/null) > /dev/null 2>&1
  if [ -s "$T/cdxhome/config.toml" ] && [ -s "$T/grkhome/config.toml" ]; then ok "install --codex, --grok honour CODEX_HOME and GROK_HOME"; else bad "install CODEX_HOME / GROK_HOME"; fi

  # Option errors: one target at a time, targets are install-only.
  if ! run "$SRC" install --copilot --vscode >/dev/null 2>&1 && ! run "$SRC" install --quick --claude-code >/dev/null 2>&1 && ! run "$SRC" install --codex --grok >/dev/null 2>&1 && ! run "$SRC" config --codex >/dev/null 2>&1 && ! run "$SRC" config --vscode >/dev/null 2>&1; then
    ok "install: rejects two targets at once; config rejects a target"; else bad "install target option errors"; fi

  # Output folder: off by default; --default-output-dir shares ~/s1-secops-mcp/output
  # (created); an explicit --output-dir wins over it.
  rm -rf "$H/s1-secops-mcp/output"
  run "$SRC" config --default-output-dir > "$T/d1.json" 2>/dev/null
  run "$SRC" config --default-output-dir --output-dir "$T/mine" > "$T/d2.json" 2>/dev/null
  if py "$T/d1.json" "${E}['env']=={'S1_OUTPUT_DIR':'$H/s1-secops-mcp/output'}" && [ -d "$H/s1-secops-mcp/output" ] \
     && py "$T/d2.json" "${E}['env']=={'S1_OUTPUT_DIR':'$T/mine'}" && py "$T/c.json" "'env' not in $E"; then
    ok "config: output folder off by default, --default-output-dir under HOME, --output-dir overrides"; else bad "config --default-output-dir"; fi
  run "$SRC" install --vscode --default-output-dir --config-path "$T/vo/mcp.json" > /dev/null 2> "$T/t7.err"
  if py "$T/vo/mcp.json" "j['servers']['s1-secops-mcp']['env']=={'S1_OUTPUT_DIR':'$H/s1-secops-mcp/output'}" && grep -q "Output folder shared with the container: $H/s1-secops-mcp/output" "$T/t7.err"; then
    ok "install --vscode --default-output-dir: S1_OUTPUT_DIR in the entry and reported"; else bad "install --default-output-dir" "$T/t7.err"; fi
  # Runtime: S1_OUTPUT_DIR mounts the folder at the same path and allows it as the output root.
  (cd "$T" && HOME="$H" S1_PROFILE=s1lt-nokey S1_KEYCHAIN_TIMEOUT=3 S1_OUTPUT_DIR="$T/mine" PATH="$T/recbin:$PATH" "$SHELL_BIN" "$SRC" s1-secops-mcp </dev/null) >/dev/null 2>&1
  if grep -qxF "$T/mine:$T/mine" "$T/argv" && grep -qxF "S1_OUTPUT_DIRS=$T/mine" "$T/argv"; then
    ok "runtime: S1_OUTPUT_DIR is mounted at the same path and set as S1_OUTPUT_DIRS"; else bad "runtime output mount" "$T/argv"; fi
  (cd "$T" && env -u S1_OUTPUT_DIR HOME="$H" S1_PROFILE=s1lt-nokey S1_KEYCHAIN_TIMEOUT=3 PATH="$T/recbin:$PATH" "$SHELL_BIN" "$SRC" s1-secops-mcp </dev/null) >/dev/null 2>&1
  if ! grep -q 'S1_OUTPUT_DIRS' "$T/argv" && ! grep -qx -- '-v' "$T/argv"; then
    ok "runtime: no output mount unless S1_OUTPUT_DIR is set"; else bad "runtime output mount default" "$T/argv"; fi
  rm -f "$CFG"

  # Linux without python3: print the entries, do not write
  if [ "$(uname -s)" != Darwin ]; then
    mkdir -p "$T/nopy"
    for t in cat sed dirname basename mkdir cp mv chmod date mktemp rm uname grep head; do
      p=$(command -v "$t") && ln -sf "$p" "$T/nopy/$t"
    done
    cp "$ROOT/fakebin/docker" "$T/nopy/docker"
    rm -f "$CFG"
    (cd "$T" && HOME="$H" PATH="$T/nopy" "$SHELL_BIN" "$SRC" install </dev/null) > "$T/i5.out" 2> "$T/i5.err"; rc=$?
    if [ "$rc" = 0 ] && [ ! -e "$CFG" ] && py "$T/i5.out" "sorted(j['mcpServers'])==['s1-secops-mcp']" && grep -q "No JSON tool found" "$T/i5.err"; then
      ok "install: no JSON tool prints the entries instead"; else bad "install without python3 (rc=$rc)" "$T/i5.err"; fi
    rm -f "$VSC"
    (cd "$T" && HOME="$H" XDG_CONFIG_HOME='' PATH="$T/nopy" "$SHELL_BIN" "$SRC" install --vscode </dev/null) > "$T/i7.out" 2> "$T/i7.err"; rc=$?
    if [ "$rc" = 0 ] && [ ! -e "$VSC" ] && py "$T/i7.out" "j['servers']['s1-secops-mcp']['type']=='stdio'" && grep -q "was not edited. Add this entry to it" "$T/i7.err"; then
      ok "install --vscode: no JSON tool prints the VS Code entry instead"; else bad "install --vscode without python3 (rc=$rc)" "$T/i7.err"; fi
  fi
done

# WSL credentials (Linux only): a stand-in powershell.exe and a fake kernel
# release file put the launcher on its Windows Credential Manager path. With
# pwsh installed, the stand-in runs the launcher's real PowerShell script
# against a file store in place of the Win32 credential calls.
if [ "$(uname -s)" = Linux ]; then
  echo "== WSL credential path"
  W="$ROOT/wsl"; mkdir -p "$W/bin" "$W/store" "$W/home"
  echo "5.15.0-microsoft-standard-WSL2" > "$W/osrelease"
  wsl_run() { (cd "$W" && HOME="$W/home" XDG_CONFIG_HOME= S1_OSRELEASE_FILE="$W/osrelease" PATH="$W/bin:$ROOT/fakebin:/usr/bin:/bin" sh "$LAUNCHER" "$@" </dev/null); }
  # Never answers: the read must give up at S1_KEYCHAIN_TIMEOUT and report it.
  printf '#!/bin/sh\nsleep 30\n' > "$W/bin/powershell.exe"; chmod 755 "$W/bin/powershell.exe"
  s=$(date +%s); S1_KEYCHAIN_TIMEOUT=2 wsl_run status > /dev/null 2> "$W/hang.err"; e=$(( $(date +%s) - s ))
  if [ "$e" -le 6 ] && grep -q "Windows Credential Manager unreachable" "$W/hang.err"; then
    ok "wsl: a powershell.exe that never answers is abandoned after the timeout (${e}s)"; else bad "wsl: hang protection (${e}s)" "$W/hang.err"; fi
  if command -v pwsh >/dev/null 2>&1 && command -v iconv >/dev/null 2>&1 && command -v base64 >/dev/null 2>&1; then
    cat > "$W/bin/powershell.exe" <<'STUB'
#!/bin/sh
enc=""; while [ $# -gt 0 ]; do [ "$1" = -EncodedCommand ] && enc=$2; shift; done
body=$(printf '%s' "$enc" | base64 -d | iconv -f UTF-16LE -t UTF-8 | sed 's/\[S1Cred\]::/[FakeCred]::/g')
f=$(mktemp); printf '%s\n%s\n' 'class FakeCred { static [string] Read([string]$t) { $f=Join-Path $env:S1_FAKE_STORE $t; if (Test-Path -LiteralPath $f) { return [IO.File]::ReadAllText($f) } return $null }
 static [void] Write([string]$t,[string]$u,[string]$v) { [IO.File]::WriteAllText((Join-Path $env:S1_FAKE_STORE $t),$v) } }' "$body" > "$f.ps1"
pwsh -NoProfile -NonInteractive -File "$f.ps1"; rc=$?; rm -f "$f" "$f.ps1"; exit $rc
STUB
    chmod 755 "$W/bin/powershell.exe"
    export S1_FAKE_STORE="$W/store"
    printf 'https://usea1-test.sentinelone.net' > "$W/store/default:S1_CONSOLE_URL.sentinelone-mcp"
    printf 'tok_abcdefghijklmnopqrstuvwxyz' > "$W/store/default:S1_CONSOLE_API_TOKEN.sentinelone-mcp"
    for i in 1 2 3; do wsl_run status > "$W/st$i.out" 2>&1 & done; wait
    if grep -q 'S1_CONSOLE_URL *https://usea1-test.sentinelone.net' "$W/st1.out" && grep -q 'S1_CONSOLE_API_TOKEN *set (30 chars)' "$W/st2.out" && grep -q 'S1_CONSOLE_API_TOKEN *set (30 chars)' "$W/st3.out" && ! grep -q 'tok_' "$W"/st*.out; then
      ok "wsl: three concurrent reads from Windows Credential Manager, token never printed"; else bad "wsl: credential read" "$W/st1.out"; fi
    if command -v script >/dev/null 2>&1 && script -qec true /dev/null >/dev/null 2>&1; then
      printf '\n\n\n\n\nvtkey_abcdefghijklmnopqrstuv\n\n' > "$W/setup.in"
      (cd "$W" && HOME="$W/home" S1_OSRELEASE_FILE="$W/osrelease" PATH="$W/bin:$ROOT/fakebin:/usr/bin:/bin" script -qec "sh '$LAUNCHER' setup" /dev/null < "$W/setup.in") > "$W/setup.out" 2>&1
      if grep -q "stored VIRUSTOTAL_API_KEY" "$W/setup.out" && [ "$(cat "$W/store/default:VIRUSTOTAL_API_KEY.sentinelone-mcp" 2>/dev/null)" = vtkey_abcdefghijklmnopqrstuv ]; then
        ok "wsl: setup writes to Windows Credential Manager and reads it back"; else bad "wsl: setup write" "$W/setup.out"; fi
    else
      echo "  skip wsl setup write: needs util-linux script"
    fi
  else
    echo "  skip wsl read/write: needs pwsh, iconv and base64"
  fi
fi

# Live stdio check (Docker running and the image present): an MCP client keeps
# stdin open, so the initialize reply must arrive before stdin closes. Piping
# one line and closing stdin would hide a relay that buffers input.
IMAGE=${S1_MCP_IMAGE:-sentinelone/secops-mcps:1.7.10}
if command -v docker >/dev/null 2>&1 && docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "== live stdio"
  L="$ROOT/live"; mkdir -p "$L"; mkfifo "$L/in"
  sh "$LAUNCHER" --image "$IMAGE" s1-secops-mcp < "$L/in" > "$L/out" 2> "$L/err" &
  LPID=$!
  exec 4> "$L/in"   # hold stdin open
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"launcher-test","version":"0"}}}' >&4
  i=0; while [ $i -lt 450 ] && ! grep -q '"serverInfo"' "$L/out" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
  if grep -q '"serverInfo"' "$L/out"; then ok "stdio: initialize answered in about $((i / 10)) s with stdin still open"; else bad "stdio: no initialize reply within 45 s while stdin was open" "$L/err"; fi
  exec 4>&-
  w=0; while kill -0 "$LPID" 2>/dev/null && [ $w -lt 200 ]; do sleep 0.1; w=$((w + 1)); done
  kill "$LPID" 2>/dev/null || true
  # Claude Code connects stdio servers over a Unix socketpair, not pipes. Some
  # coreutils (uutils cat) never forward socket input, so test that path too.
  if command -v python3 >/dev/null 2>&1; then
    if python3 - "$LAUNCHER" "$IMAGE" > "$L/sock" 2>&1 <<'PY'
import json, socket, subprocess, sys, time
launcher, image = sys.argv[1:3]
init = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "launcher-test", "version": "0"}}}) + "\n"
a, b = socket.socketpair()
p = subprocess.Popen(["sh", launcher, "--image", image, "s1-secops-mcp"], stdin=b, stdout=b, stderr=subprocess.DEVNULL)
b.close(); a.sendall(init.encode()); a.settimeout(45)
t0 = time.time(); buf = b""
try:
    while b"\n" not in buf:
        c = a.recv(65536)
        if not c:
            break
        buf += c
except socket.timeout:
    pass
print("%.1f" % (time.time() - t0))
a.shutdown(socket.SHUT_WR)
try:
    p.wait(20)
except subprocess.TimeoutExpired:
    p.kill()
sys.exit(0 if b'"serverInfo"' in buf else 1)
PY
    then ok "stdio over a Unix socket (how Claude Code connects): initialize answered in about $(tail -1 "$L/sock") s"
    else bad "stdio over a Unix socket: no initialize reply within 45 s" "$L/sock"; fi
  else
    echo "  skip socket stdio: needs python3"
  fi
else
  echo "  skip stdio: needs Docker running and $IMAGE pulled"
fi

echo
echo "launcher-test: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
