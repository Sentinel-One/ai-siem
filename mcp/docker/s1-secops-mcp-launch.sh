#!/bin/sh
# s1-secops-mcp-launch.sh: run a bundled MCP server from the
# sentinelone/secops-mcps image with credentials from the OS keychain.
#
# Secrets are read from the macOS login keychain (/usr/bin/security) or the
# Linux Secret Service (secret-tool) and handed to the container over stdin
# (S1_SECRETS_STDIN=1, read by the server). They never appear on a command line, in the
# MCP client config, or in `docker inspect`.
#
# Usage
#   s1-secops-mcp-launch.sh [--image IMG] [--profile P] s1-secops-mcp [server args...]
#   s1-secops-mcp-launch.sh setup  [--profile P]   store values (prompts, no echo)
#   s1-secops-mcp-launch.sh status [--profile P]   show which values are stored
#   s1-secops-mcp-launch.sh versions | help        image versions / image help
#   s1-secops-mcp-launch.sh notices                third-party notices and licenses
#   s1-secops-mcp-launch.sh install [options]      copy to ~/.local/bin, pull the image,
#                                                  add s1-secops-mcp to the Claude
#                                                  Desktop config (backup kept), then
#                                                  run setup if no token is stored
#   s1-secops-mcp-launch.sh config  [options]      print the mcpServers JSON with this
#                                                  launcher's absolute path (other clients)
#     options: --image IMG  --profile P  --output-dir DIR  --claude-md FILE
#              --default-output-dir (share ~/s1-secops-mcp/output with the
#                            container so outputFile works; --output-dir wins)
#              --read-write (allow s1-secops-mcp tools that change the tenant;
#                            read-only is the default, see docs/read-only.md)
#              --config-path FILE (install only; the file the chosen client reads)
#     install targets (one at a time; default is Claude Desktop):
#              --claude-code (register with `claude mcp add-json --scope user`;
#                             automatic when install runs inside Claude Code)
#              --copilot     (GitHub Copilot CLI: ${COPILOT_HOME:-~/.copilot}/mcp-config.json)
#              --vscode      (VS Code agent mode: mcp.json in the VS Code user folder)
#              --quick       (AWS Quick desktop app: writes ~/s1-secops-mcp/aws-quick/mcp.json
#                             to import as a local connector)
#              --codex       (OpenAI Codex CLI, desktop app and IDE extension:
#                             ${CODEX_HOME:-~/.codex}/config.toml)
#              --grok        (xAI Grok Build: ${GROK_HOME:-~/.grok}/config.toml)
#              Only the Claude targets replace an s1-secops-mcp entry that
#              does not run this launcher; every other target leaves it alone.
#
# Credentials live in the macOS keychain, the Linux Secret Service, or, under
# WSL without a Secret Service, Windows Credential Manager via powershell.exe.
#
# From 1.6.0 the image runs one server, s1-secops-mcp. Purple AI, VirusTotal and
# Shodan are built-in tools: the VirusTotal and Shodan tools appear when
# VIRUSTOTAL_API_KEY / SHODAN_API_KEY are stored (setup). install removes older
# purple-mcp, virustotal and shodan entries that ran this launcher.
#
# MCP client config (Claude Desktop example; no secrets in it). JSON does not
# expand ~ or $HOME, which is why `install` and `config` write the real path:
#   "s1-secops-mcp": { "command": "/abs/path/s1-secops-mcp-launch.sh", "args": ["s1-secops-mcp"] }
#
# Environment
#   S1_MCP_IMAGE   image (default sentinelone/secops-mcps:1.7.10)
#   S1_PROFILE     keychain profile (default "default")
#   S1_OUTPUT_DIR  host directory mounted at the same path so outputFile works
#                  (off unless set; install --output-dir / --default-output-dir set it)
#   S1_CLAUDE_MD_PATH  host CLAUDE.md, mounted read-only into the container
#   S1_READ_ONLY   passed to s1-secops-mcp when set (default inside: true)
#   S1_MAX_TENANT_ACCOUNTS, S1_ALLOW_TENANT_WIDE  scope guard settings, passed
#                  to s1-secops-mcp when set (docs/scope.md)
#   S1_KEYCHAIN_TIMEOUT  keychain call timeout in SECONDS (default 15); the
#                  Node and Python clients read S1_KEYCHAIN_TIMEOUT_MS instead
#
# Keychain items: service "sentinelone-mcp", account "<profile>:<NAME>" (the
# same items `s1-secops-mcp setup` writes). S1_SCOPE is <accountId> or
# <accountId>:<siteId>.
set -eu

SERVICE=sentinelone-mcp
IMAGE=${S1_MCP_IMAGE:-sentinelone/secops-mcps:1.7.10}
PROFILE=${S1_PROFILE:-default}

die() { trace "die: $*"; echo "s1-secops-mcp-launch: $*" >&2; exit 2; }
# Opt-in timing trace for diagnosing slow starts: S1_LAUNCH_TRACE=/path/file.
# Stage names and durations only, never values.
trace() { [ -z "${S1_LAUNCH_TRACE:-}" ] || printf '%s pid=%s %s\n' "$(date +%H:%M:%S.%N 2>/dev/null || date +%H:%M:%S)" "$$" "$*" >>"$S1_LAUNCH_TRACE" 2>/dev/null || true; }
trace "start args: $*"

while [ $# -gt 0 ]; do
  case "$1" in
    --image) [ $# -ge 2 ] || die "--image needs a value"; IMAGE=$2; shift 2 ;;
    --profile) [ $# -ge 2 ] || die "--profile needs a value"; PROFILE=$2; shift 2 ;;
    -h|--help) sed -n '/^set -eu$/q;2,$p' "$0"; exit 0 ;;
    *) break ;;
  esac
done
[ $# -ge 1 ] || die "missing command (s1-secops-mcp | setup | status | install | config | versions | notices | help)"
CMD=$1; shift
OUTPUT_DIR=""; CLAUDE_MD=""; CONFIG_PATH=""; READ_WRITE=""; TARGET=""; DEFAULT_OUT=""
# The folder --default-output-dir shares with the container.
DEFAULT_OUTPUT_DIR="$HOME/s1-secops-mcp/output"
# setup, status, install and config take their options after the command too
# (`setup --profile P`); servers pass everything after the name through.
case "$CMD" in
  setup|status)
    while [ $# -gt 0 ]; do
      case "$1" in
        --profile) [ $# -ge 2 ] || die "--profile needs a value"; PROFILE=$2; shift 2 ;;
        *) die "unknown option for $CMD: $1" ;;
      esac
    done ;;
  install|config)
    while [ $# -gt 0 ]; do
      # The flags without a value. --with-shodan is accepted (scripts may still pass it) but
      # has no effect from 1.6.0: Shodan is a built-in tool, on whenever SHODAN_API_KEY is stored.
      if [ "$1" = --with-shodan ]; then echo "s1-secops-mcp-launch: --with-shodan is no longer needed: Shodan is built into s1-secops-mcp and is on when SHODAN_API_KEY is stored (setup)." >&2; shift; continue; fi
      if [ "$1" = --read-write ]; then READ_WRITE=1; shift; continue; fi
      if [ "$1" = --default-output-dir ]; then DEFAULT_OUT=1; shift; continue; fi
      case "$1" in
        --claude-code|--copilot|--vscode|--quick|--codex|--grok)
          [ "$CMD" = install ] || die "$1 is for install only"
          [ -z "$TARGET" ] || [ "$TARGET" = "${1#--}" ] || die "choose one install target: --claude-code, --copilot, --vscode, --quick, --codex or --grok"
          TARGET=${1#--}; shift; continue ;;
      esac
      [ $# -ge 2 ] || die "$1 needs a value"
      case "$1" in
        --image) IMAGE=$2 ;;
        --profile) PROFILE=$2 ;;
        --output-dir) OUTPUT_DIR=$2 ;;
        --claude-md) CLAUDE_MD=$2 ;;
        --config-path) [ "$CMD" = install ] || die "--config-path is for install only"; CONFIG_PATH=$2 ;;
        *) die "unknown option for $CMD: $1" ;;
      esac
      shift 2
    done
    # An explicit --output-dir wins over the default folder.
    [ -z "$DEFAULT_OUT" ] || [ -n "$OUTPUT_DIR" ] || OUTPUT_DIR=$DEFAULT_OUTPUT_DIR ;;
  s1-secops-mcp|s1|purple-mcp|purple|virustotal-mcp|virustotal|vt|shodan-mcp|shodan)
    case "${1:-}" in --image|--profile) die "put $1 before the server name: $0 $1 <value> $CMD" ;; esac ;;
esac

case "$PROFILE" in
  *[!A-Za-z0-9_.-]*|"") die "invalid profile name: $PROFILE" ;;
esac

OS=$(uname -s)

# Bounded keychain calls: a locked keyring waiting on an unlock prompt must not
# hang the MCP client. Portable (macOS has no `timeout`): run in the background
# with a watchdog. Exit 143 means the watchdog fired. Only the direct child is
# killed: security and secret-tool are single processes, but a wrapper script
# whose own children keep the output pipe open would delay the return.
KC_TIMEOUT=${S1_KEYCHAIN_TIMEOUT:-15}
case "$KC_TIMEOUT" in *[!0-9]*|"") KC_TIMEOUT=15 ;; esac
kc_run() {
  "$@" &
  _kp=$!
  # The watchdog kills its own sleep when it is cancelled, so no orphan sleeps remain.
  ( trap 'kill "$_ks" 2>/dev/null; exit 0' TERM
    sleep "$KC_TIMEOUT" & _ks=$!; wait "$_ks"; kill "$_kp" 2>/dev/null ) >/dev/null 2>&1 &
  _kw=$!
  # `|| ...` keeps set -e from aborting here: a killed watchdog makes wait
  # return 143, which must not be mistaken for the command's own status.
  _krc=0; wait "$_kp" || _krc=$?
  kill "$_kw" 2>/dev/null || true; wait "$_kw" 2>/dev/null || true
  return "$_krc"
}

ALL_NAMES="S1_CONSOLE_URL S1_CONSOLE_API_TOKEN S1_HEC_INGEST_URL S1_HEC_TOKEN S1_SCOPE VIRUSTOTAL_API_KEY SHODAN_API_KEY"
# A terminal reachable as /dev/tty even when stdin is a pipe (curl ... | sh).
# Never inside Claude Code or another agent's shell: secrets must not be typed
# where they could land in a transcript.
# (A subshell: a failed redirection on the special builtin `:` would end a POSIX shell.)
tty_usable() { [ -z "${CLAUDECODE:-}" ] && (true </dev/tty) 2>/dev/null; }

# WSL: Linux distributions under WSL rarely run a Secret Service. When none is
# available, use Windows Credential Manager through powershell.exe instead: the
# same items s1-secops-mcp-launch.ps1 and Cowork on Windows read and write
# ("<profile>:<NAME>.sentinelone-mcp", generic, UTF-16 blob).
IS_WSL=""
# S1_OSRELEASE_FILE overrides the kernel release file (tests only).
if [ "$OS" = Linux ] && grep -qi microsoft "${S1_OSRELEASE_FILE:-/proc/sys/kernel/osrelease}" 2>/dev/null && command -v powershell.exe >/dev/null 2>&1; then
  IS_WSL=1
fi
WC_CS='using System;
using System.Runtime.InteropServices;
public static class S1Cred {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct CREDENTIAL {
    public int Flags; public int Type; public string TargetName; public string Comment;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
    public int CredentialBlobSize; public IntPtr CredentialBlob; public int Persist;
    public int AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName;
  }
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern bool CredReadW(string target, int type, int flags, out IntPtr cred);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  static extern bool CredWriteW(ref CREDENTIAL cred, int flags);
  [DllImport("advapi32.dll")] static extern void CredFree(IntPtr p);
  public static string Read(string target) {
    IntPtr p;
    if (!CredReadW(target, 1, 0, out p)) {
      int e = Marshal.GetLastWin32Error();
      if (e == 1168) return null;
      throw new System.ComponentModel.Win32Exception(e);
    }
    try {
      var c = (CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL));
      if (c.CredentialBlobSize == 0) return "";
      return Marshal.PtrToStringUni(c.CredentialBlob, c.CredentialBlobSize / 2);
    } finally { CredFree(p); }
  }
  public static void Write(string target, string user, string value) {
    byte[] b = System.Text.Encoding.Unicode.GetBytes(value);
    var c = new CREDENTIAL();
    c.Type = 1; c.TargetName = target; c.UserName = user; c.Persist = 3;
    c.CredentialBlobSize = b.Length;
    c.CredentialBlob = Marshal.AllocHGlobal(b.Length);
    try {
      Marshal.Copy(b, 0, c.CredentialBlob, b.Length);
      if (!CredWriteW(ref c, 0)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
    } finally { Marshal.FreeHGlobal(c.CredentialBlob); }
  }
}'
# Encode a PowerShell body (plus the S1Cred type) for -EncodedCommand. Only
# names and the validated profile go in the script; secret values travel on
# stdin (write) or stdout (read), never argv.
wc_encode() {
  printf "\$ErrorActionPreference = 'Stop'\nAdd-Type -TypeDefinition @'\n%s\n'@\n%s\n" "$WC_CS" "$1" |
    iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n'
}
WC_CACHE=""; WC_LOADED=""
# One powershell.exe call reads every name; the result is cached in this shell
# (call it in the main shell, not in $( ), so subshells inherit the cache).
wc_load() {
  [ -z "$WC_LOADED" ] || return 0
  _wcmd=$(wc_encode "foreach (\$n in '$ALL_NAMES'.Split(' ')) { \$v = [S1Cred]::Read('$PROFILE:' + \$n + '.$SERVICE'); if (\$v) { [Console]::Out.Write(\$n + '=' + \$v + [char]10) } }")
  # Output goes to a private temp file, not a pipe: if powershell.exe hangs and
  # the watchdog kills it, a Windows-side child can keep a pipe open forever,
  # while a file needs no EOF. Calls from servers started together run in
  # parallel (serialising them multiplied the start-up time past the client's
  # connect timeout).
  _wdir=$(mktemp -d "${TMPDIR:-/tmp}/s1wc.XXXXXX") || return 1
  _wrc=0
  _wt0=$(date +%s)
  powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "$_wcmd" </dev/null >"$_wdir/out" 2>/dev/null &
  _wp=$!
  # The deadline is wall-clock time, so the limit holds whether or not this
  # system's sleep accepts fractions.
  while kill -0 "$_wp" 2>/dev/null; do
    if [ $(( $(date +%s) - _wt0 )) -ge "$KC_TIMEOUT" ]; then kill "$_wp" 2>/dev/null; _wrc=143; break; fi
    sleep 0.1 2>/dev/null || sleep 1
  done
  [ "$_wrc" = 143 ] || wait "$_wp" || _wrc=$?
  WC_CACHE=$(tr -d '\r' <"$_wdir/out" 2>/dev/null)
  rm -rf "$_wdir"
  # Visible in the MCP client's server log, so slow credential reads are easy to spot.
  _wsec=$(( $(date +%s) - _wt0 ))
  trace "wincred read rc=$_wrc secs=$_wsec names=$(printf '%s\n' "$WC_CACHE" | grep -c '=')"
  [ "$_wsec" -lt 3 ] || echo "s1-secops-mcp-launch: Windows Credential Manager read took ${_wsec}s" >&2
  [ "$_wrc" = 0 ] || { WC_CACHE=""; return "$_wrc"; }
  WC_LOADED=1
}

# One up-front health check so a missing tool, a missing D-Bus session or a
# locked keyring is reported as such, instead of every value reading as unset.
KC_ERR=""; KC_BACKEND=""
kc_check() {
  case "$OS" in
    Darwin)
      KC_BACKEND=macos
      [ -x /usr/bin/security ] || { KC_ERR="/usr/bin/security not found"; return; }
      _probe=$(kc_run /usr/bin/security find-generic-password -s "$SERVICE" -a "$PROFILE:__probe__" -w 2>&1) && return
      _rc=$?
      if [ "$_rc" = 143 ]; then KC_ERR="macOS keychain timed out after ${KC_TIMEOUT} s (locked, or waiting on a prompt?)"
      elif [ "$_rc" != 44 ]; then KC_ERR="macOS keychain unavailable: $_probe"; fi ;;
    Linux)
      _serr=""
      if command -v secret-tool >/dev/null 2>&1; then
        _rc=0
        _probe=$(kc_run secret-tool search --all service "$SERVICE" 2>&1 >/dev/null) || _rc=$?
        if [ "$_rc" = 143 ]; then _serr="Linux keyring timed out after ${KC_TIMEOUT} s (locked, or waiting on an unlock prompt?)"
        else
          case "$_probe" in
            *locked*) _serr="Linux keyring is locked; unlock it (log in to the desktop session or gnome-keyring-daemon --unlock)" ;;
            *D-Bus*|*DBUS*|*autolaunch*|*org.freedesktop.secrets*) _serr="Linux keyring unavailable: $_probe" ;;
          esac
        fi
      else
        _serr="no Linux keyring: secret-tool not found (install libsecret-tools and a Secret Service such as gnome-keyring)"
      fi
      [ -n "$_serr" ] || { KC_BACKEND=secret; return; }
      if [ -n "$IS_WSL" ]; then
        KC_BACKEND=wincred
        wc_load || KC_ERR="Windows Credential Manager unreachable through powershell.exe (WSL interop off?); Linux keyring: $_serr"
        return
      fi
      KC_ERR=$_serr ;;
    *) KC_ERR="unsupported OS $OS (use s1-secops-mcp-launch.ps1 on Windows)" ;;
  esac
}
# `config` only prints JSON: it must not wait on a locked keychain.
if [ "$CMD" != config ]; then
  trace "kc_check begin (os=$OS wsl=${IS_WSL:-0})"
  kc_check
  trace "kc_check end backend=${KC_BACKEND:-none} err=${KC_ERR:+yes}"
fi

kc_get() {
  [ -z "$KC_ERR" ] || return 0   # the health check already failed or timed out: do not wait again per name
  case "$KC_BACKEND" in
    macos) kc_run /usr/bin/security find-generic-password -s "$SERVICE" -a "$PROFILE:$1" -w 2>/dev/null || true ;;
    secret) kc_run secret-tool lookup service "$SERVICE" username "$PROFILE:$1" 2>/dev/null || true ;;
    wincred) printf '%s\n' "$WC_CACHE" | sed -n "s/^$1=//p" | head -n 1 ;;
    *) return 0 ;;
  esac
}

kc_set() { # name value(from stdin-safe variable)
  case "$KC_BACKEND" in
    wincred)
      # The value goes to powershell.exe on stdin; the script holds only names.
      printf '%s' "$2" | powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand \
        "$(wc_encode "\$v = [Console]::In.ReadToEnd(); [S1Cred]::Write('$PROFILE:$1.$SERVICE', '$PROFILE:$1', \$v)")" >/dev/null ||
        die "could not write $1 to Windows Credential Manager"
      WC_LOADED=""; wc_load || true ;;
    macos)
      # shellcheck disable=SC1003
      case "$2" in *'"'*|*'\'*) die "$1 contains a quote or backslash, which the macOS keychain CLI cannot take safely" ;; esac
      # printf is a shell builtin: the value goes to security's stdin, never argv.
      printf 'add-generic-password -U -s "%s" -a "%s" -l "SentinelOne MCP %s %s" -w "%s"\n' \
        "$SERVICE" "$PROFILE:$1" "$PROFILE" "$1" "$2" | /usr/bin/security -i >/dev/null ;;
    secret)
      printf '%s' "$2" | secret-tool store --label "SentinelOne MCP $PROFILE $1" service "$SERVICE" username "$PROFILE:$1" ;;
    *) die "${KC_ERR:-no credential store available}" ;;
  esac
  [ "$(kc_get "$1")" = "$2" ] || die "write for $1 did not read back"
}
is_secret() { case "$1" in *TOKEN*|*KEY*) return 0 ;; *) return 1 ;; esac; }

# ---- install / config ------------------------------------------------------
# Absolute path of a file whose directory exists, resolved from the caller's cwd.
abs_path() { _ad=$(cd "$(dirname "$1")" 2>/dev/null && pwd -P) || return 1; printf '%s/%s\n' "$_ad" "$(basename "$1")"; }
json_str() { printf '"%s"' "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"; }
# macOS privacy protection stops Claude Desktop's /bin/sh running a script there.
tcc_blocked() {
  [ "$OS" = Darwin ] || return 1
  case "$1" in "$HOME"/Documents/*|"$HOME"/Desktop/*|"$HOME"/Downloads/*) return 0 ;; esac
  return 1
}
# The client entry for launcher $1. No secrets: paths and names only.
# $2 is the top-level key (mcpServers, or servers for VS Code), $3 an optional
# "type" value, and $4 non-empty adds "tools": ["*"] and a timeout (GitHub Copilot CLI).
# One server from 1.6.0; the Claude Desktop merge below removes older purple-mcp,
# virustotal and shodan entries that ran this launcher.
mcp_json() {
  _l=$(json_str "$1"); _i=$(json_str "$IMAGE"); _p=""; _e=""
  _k=${2:-mcpServers}; _ty=${3:-}; _to=${4:-}
  [ "$PROFILE" = default ] || _p=", \"--profile\", $(json_str "$PROFILE")"
  [ -z "$OUTPUT_DIR" ] || _e="\"S1_OUTPUT_DIR\": $(json_str "$OUTPUT_DIR")"
  [ -z "$CLAUDE_MD" ] || _e="${_e:+$_e, }\"S1_CLAUDE_MD_PATH\": $(json_str "$CLAUDE_MD")"
  # Read-only is the default; only --read-write writes the opt-out.
  [ -z "$READ_WRITE" ] || _e="${_e:+$_e, }\"S1_READ_ONLY\": \"false\""
  printf '{\n  "%s": {\n    "s1-secops-mcp": {\n' "$_k"
  [ -z "$_ty" ] || printf '      "type": "%s",\n' "$_ty"
  printf '      "command": %s,\n      "args": ["--image", %s%s, "s1-secops-mcp"]' "$_l" "$_i" "$_p"
  [ -z "$_e" ] || printf ',\n      "env": {%s}' "$_e"
  # Copilot CLI ends a tool call after 180 s, before the server's own 300 s limit and its advice.
  [ -z "$_to" ] || printf ',\n      "tools": ["*"],\n      "timeout": 330000'
  printf '\n    }\n  }\n}\n'
}
# Merge: keep every other server and setting and replace our entry. Arguments:
# config file, new entries, top-level key, and a strict flag.
#   Claude Desktop (not strict): our name is always replaced, and older entries
#   that ran this launcher under another name are dropped (purple-mcp,
#   virustotal, shodan before 1.6.0; virustotal-mcp earlier still).
#   Copilot, VS Code and Quick (strict): an existing entry with our name is
#   replaced only when it runs this launcher; otherwise the merge fails and the
#   file is left alone. Nothing else is removed.
MERGE_JS='function run(argv) {
  ObjC.import("Foundation");
  function rd(p) { var s = $.NSString.stringWithContentsOfFileEncodingError(p, $.NSUTF8StringEncoding, null); return s.isNil() ? null : ObjC.unwrap(s); }
  var key = argv[2] || "mcpServers", strict = argv[3] === "1";
  var add = JSON.parse(rd(argv[1]))[key], raw = rd(argv[0]), cfg = {};
  if (raw !== null && raw.trim() !== "") {
    try { cfg = JSON.parse(raw); } catch (e) { throw new Error("invalid JSON in " + argv[0] + ": " + e.message); }
  }
  if (cfg === null || typeof cfg !== "object" || Array.isArray(cfg)) throw new Error(argv[0] + " is not a JSON object");
  var s = (cfg[key] && typeof cfg[key] === "object" && !Array.isArray(cfg[key])) ? cfg[key] : {};
  Object.keys(s).forEach(function (k) {
    var ours = JSON.stringify(s[k]).indexOf("s1-secops-mcp-launch") >= 0;
    if (strict) {
      if ((k in add) && !ours) throw new Error(argv[0] + " already has an entry named " + k + " that this launcher did not write. Rename or remove it, then run install again.");
    } else if (!(k in add) && ours) { delete s[k]; console.log("removed old entry " + k); }
  });
  Object.keys(add).forEach(function (k) { s[k] = add[k]; });
  cfg[key] = s;
  return JSON.stringify(cfg, null, 2);
}'
MERGE_PY='import json, sys
cfg_path, new_path, key, strict = (sys.argv[1:5] + ["mcpServers", ""])[:4]
strict = strict == "1"
add = json.load(open(new_path, encoding="utf-8"))[key]
try:
    raw = open(cfg_path, encoding="utf-8").read()
except FileNotFoundError:
    raw = ""
cfg = {}
if raw.strip():
    try:
        cfg = json.loads(raw)
    except ValueError as e:
        sys.exit("invalid JSON in %s: %s" % (cfg_path, e))
if not isinstance(cfg, dict):
    sys.exit("%s is not a JSON object" % cfg_path)
s = cfg.get(key) if isinstance(cfg.get(key), dict) else {}
for k in list(s):
    ours = "s1-secops-mcp-launch" in json.dumps(s[k])
    if strict:
        if k in add and not ours:
            sys.exit("%s already has an entry named %s that this launcher did not write. Rename or remove it, then run install again." % (cfg_path, k))
    elif k not in add and ours:
        del s[k]
        print("removed old entry " + k, file=sys.stderr)
s.update(add)
cfg[key] = s
print(json.dumps(cfg, indent=2))'

# The entry for launcher $1 as TOML (Codex and Grok Build). $2 is codex or grok.
mcp_toml() {
  _a="\"--image\", $(json_str "$IMAGE")"; _e=""
  _nl='
'
  [ "$PROFILE" = default ] || _a="$_a, \"--profile\", $(json_str "$PROFILE")"
  [ -z "$OUTPUT_DIR" ] || _e="S1_OUTPUT_DIR = $(json_str "$OUTPUT_DIR")$_nl"
  [ -z "$CLAUDE_MD" ] || _e="${_e}S1_CLAUDE_MD_PATH = $(json_str "$CLAUDE_MD")$_nl"
  [ -z "$READ_WRITE" ] || _e="${_e}S1_READ_ONLY = \"false\"$_nl"
  printf '[mcp_servers.s1-secops-mcp]\ncommand = %s\nargs = [%s, "s1-secops-mcp"]\n' "$(json_str "$1")" "$_a"
  # A cold Docker start plus a credential read can take longer than Codex allows (10 s).
  printf 'startup_timeout_sec = 60\n'
  if [ "$2" = codex ]; then
  # Codex ends a tool call after 60 s by default, which cuts off long queries.
  printf 'tool_timeout_sec = 300\ndefault_tools_approval_mode = "writes"\n'
  # Codex starts servers with a short list of variables. These reach the Linux
  # keyring, a Docker host other than the default one, and Windows from WSL.
  printf 'env_vars = ["DOCKER_HOST", "DOCKER_CONTEXT"'
  [ "$OS" != Linux ] || printf ', "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "WSL_INTEROP", "WSL_DISTRO_NAME"'
  printf ']\n'
  fi
  [ -z "$_e" ] || printf '[mcp_servers.s1-secops-mcp.env]\n%s' "$_e"
}
# Merge the TOML block NEW into a config read from stdin. The text is read one
# statement at a time (strings, arrays and quoted names are followed), and every
# line that is not ours is written back unchanged. In our own entry, command,
# args and the three env values this launcher sets are replaced; anything else
# set there stays, and so do tables the client adds under it, such as remembered
# approvals. Exit 3: an entry with our name that does not run this launcher.
# Exit 4: our name is written in a form this cannot edit. With GROK=1,
# [mcp] max_output_bytes is added when it is not set.
# shellcheck disable=SC2016
MERGE_AWK='
function ws(s, i) { while (substr(s, i, 1) == " " || substr(s, i, 1) == "\t") i++; return i }
# Dotted key at position i, as its parts joined by SUBSEP. KE is where it ends, K2
# where its second part starts.
function key(s, i,   p, c, q, seg, n) {
  p = ""; n = 0; K2 = 0
  while (1) {
    i = ws(s, i); c = substr(s, i, 1); seg = ""
    if (c == "\"" || c == "\047") {
      q = c; i++
      while (i <= length(s) && (c = substr(s, i, 1)) != q) { if (q == "\"" && c == "\\") { i++; c = substr(s, i, 1) } seg = seg c; i++ }
      i++
    } else while (substr(s, i, 1) ~ /[A-Za-z0-9_-]/) { seg = seg substr(s, i, 1); i++ }
    p = (n++ ? p SUBSEP : "") seg; i = ws(s, i)
    if (substr(s, i, 1) != ".") break
    i++; if (!K2) K2 = ws(s, i)
  }
  KE = i; return p
}
# Follow a value from position i: ml is the open multi-line quote, depth the open
# brackets, and CMT where a comment starts (0: none).
function scan(s, i,   c, n, q) {
  n = length(s); CMT = 0
  while (i <= n) {
    c = substr(s, i, 1)
    if (ml != "") {
      if (substr(s, i, 3) == ml) { i += 3; q = substr(ml, 1, 1); ml = ""; while (substr(s, i, 1) == q) i++ }
      else i += (c == "\\" && ml == DQ3) ? 2 : 1
    } else if (c == "#") { CMT = i; return }
    else if (c == "\"" || c == "\047") {
      if (substr(s, i, 3) == c c c) { ml = c c c; i += 3; continue }
      i++
      while (i <= n && substr(s, i, 1) != c) i += (c == "\"" && substr(s, i, 1) == "\\") ? 2 : 1
      i++
    } else { if (c == "[" || c == "{") depth++; else if (c == "]" || c == "}") depth--; i++ }
  }
}
function first(p,   a) { split(p, a, SUBSEP); return a[1] }
function under(p, root) { return p == root || index(p, root SUBSEP) == 1 }
function flush_held(   i) { for (i = 1; i <= nh; i++) out[++no] = held[i]; nh = 0 }
function put(l) { if (to == 1) km[++nkm] = l; else if (to == 2) ke[++nke] = l; else out[++no] = l }
function managed(k) { return k == "S1_READ_ONLY" || k == "S1_OUTPUT_DIR" || k == "S1_CLAUDE_MD_PATH" }
function noted(k) { note = note (note == "" ? "" : ", ") k; if (k == "default_tools_approval_mode") ownmode = 1 }
# The values of an inline env = { ... } at position i, as lines of the env table.
function inline_env(s, i,   b, c, d, k) {
  i = ws(s, i + 1)
  if (substr(s, i, 1) != "{") { bad = 1; return }
  i++
  while (1) {
    i = ws(s, i); c = substr(s, i, 1)
    if (c == "") { bad = 1; return }
    if (c == ",") { i++; continue }
    if (c == "}") break
    b = i; k = first(key(s, i)); i = KE; d = 0
    while ((c = substr(s, i, 1)) != "" && (d || (c != "," && c != "}"))) {
      if (c == "\"" || c == "\047") { i++; while (i <= length(s) && substr(s, i, 1) != c) i += (c == "\"" && substr(s, i, 1) == "\\") ? 2 : 1 }
      else if (c == "[" || c == "{") d++; else if (c == "]" || c == "}") d--
      i++
    }
    if (!managed(k)) { c = substr(s, b, i - b); sub(/[ \t]+$/, "", c); ke[++nke] = c cr; nev++; noted("env." k) }
  }
  i = ws(s, i + 1); if (substr(s, i, 1) == "#") ke[++nke] = substr(s, i) cr
}
function ours_out(   i) {
  for (i = 1; i <= nbm; i++) if (i == 1 || !(bmk[i] in kept)) print bm[i] cr
  for (i = 1; i <= nkm; i++) print km[i]
  if (nbe || nev) { print cr; print "[mcp_servers.s1-secops-mcp.env]" cr }
  for (i = 1; i <= nbe; i++) print be[i] cr
  for (i = 1; i <= nke; i++) print ke[i]
}
BEGIN {
  DQ3 = "\"\"\""; MS = "mcp_servers"; OUR = MS SUBSEP "s1-secops-mcp"; top = 1; depth = 0; ml = ""
  while ((getline l < NEW) > 0) {
    if (l ~ /^\[.*\.env\]$/) inenv = 1
    else if (inenv) be[++nbe] = l
    else { bm[++nbm] = l; bmk[nbm] = (l ~ /^\[/) ? "" : key(l, 1); isnew[l] = 1 }
  }
}
{
  raw = $0
  if (NR == 1) { if (substr(raw, 1, 3) == "\357\273\277") { bom = "\357\273\277"; raw = substr(raw, 4) } if (raw ~ /\r$/) cr = "\r" }
  line = raw; sub(/\r$/, "", line)
  if (ml == "" && depth <= 0) {
    depth = 0; i = ws(line, 1); c = substr(line, i, 1)
    if (c == "" || c == "#") { if (skip) held[++nh] = raw; else out[++no] = raw; next }
    if (c == "[") {
      aot = (substr(line, i + 1, 1) == "["); p = key(line, i + 1 + aot)
      if (skip == 1 && p == OUR SUBSEP "env") { for (i = 1; i <= nh; i++) if (held[i] ~ /#/) km[++nkm] = held[i]; nh = 0 }
      flush_held(); top = 0; skip = 0; tbl = p
      if (p == OUR && aot) bad = 1
      i = ws(line, KE + 1); c = (substr(line, i, 1) == "#") ? substr(line, i) cr : ""
      if (p == OUR) { skip = 1; main = 1; at = ++no; if (c != "") km[++nkm] = c; next }
      if (p == OUR SUBSEP "env") { skip = 2; if (c != "") ke[++nke] = c; next }
      if (p == "mcp" && aot) capped = 1
      out[++no] = raw; if (p == "mcp" && !aot) ins[no + 1] = "max_output_bytes"
      next
    }
    p = key(line, i); full = top ? p : tbl SUBSEP p; drop = 0; k = first(p); to = skip; end = KE
    runs = (skip == 1 && (k == "command" || k == "args")); inl = (skip == 1 && p == "env")
    if (skip == 1) {
      drop = (k == "command" || k == "args" || p == "env")
      if (p == "env") inline_env(line, end)
      else if (k == "env") {
        # env.NAME = value becomes a line of the env table.
        raw = substr(raw, K2); k = first(substr(p, 5)); to = 2; drop = managed(k)
        if (!drop) { nev++; noted("env." k) }
      } else if (!drop) { kept[k] = 1; if (!(line in isnew)) noted(k) }
    } else if (skip == 2) {
      drop = managed(k); if (!drop) { nev++; noted("env." k) }
    } else {
      if (full == MS || (under(full, OUR) && !under(tbl, OUR))) bad = 1
      if (full == "mcp" || full == "mcp" SUBSEP "max_output_bytes") capped = 1
      if (top && k == "mcp" && !dotted) { dotted = no + 1; ins[dotted] = "mcp.max_output_bytes" }
    }
    # Comments stay, also above a line that is replaced.
    if (skip) { for (i = 1; i <= nh; i++) if (!drop || held[i] ~ /#/) put(held[i]); nh = 0 }
    scan(line, end)
  } else scan(line, 1)
  # Only the command and its arguments say whose entry this is, not a comment.
  if (runs && index(CMT ? substr(line, 1, CMT - 1) : line, "s1-secops-mcp-launch")) ours = 1
  if (!skip || !drop) put(raw)
  else if (CMT && !inl) put(substr(line, CMT) cr)
}
END {
  if (bad) exit 4
  if (main && !ours) exit 3
  if (ml != "" || depth > 0) exit 5
  flush_held()
  if (!at) { if (no && out[no] !~ /^[ \t\r]*$/) out[++no] = cr; at = ++no }
  printf "%s", bom; done = 0
  for (i = 1; i <= no + 1; i++) {
    if (GROK && !capped && !done && (i in ins)) { print ins[i] " = 100000" cr; done = 1 }
    if (i == at) ours_out(); else if (i <= no) print out[i]
  }
  if (GROK && !capped && !done) { print cr; print "[mcp]" cr; print "max_output_bytes = 100000" cr }
  if (note != "") print "s1-secops-mcp-launch: kept your own settings in the s1-secops-mcp entry: " note > "/dev/stderr"
  if (ownmode) print "NOTICE: your own default_tools_approval_mode decides when Codex asks before a tool changes something. Set it to \"writes\" to be asked before every change." > "/dev/stderr"
}'
# toml_merge CONFIG NEW CLIENT > merged
toml_merge() {
  _g=0; [ "$3" != grok ] || _g=1
  _rc=0
  # LC_ALL=C: byte by byte in every awk, whatever the user's locale.
  if [ -f "$1" ]; then cat "$1"; fi | LC_ALL=C awk -v NEW="$2" -v GROK="$_g" "$MERGE_AWK" || _rc=$?
  case "$_rc" in
    0) return 0 ;;
    3) echo "s1-secops-mcp-launch: $1 already has an entry named s1-secops-mcp that this launcher did not write. Rename or remove it, then run install again." >&2 ;;
    4) echo "s1-secops-mcp-launch: $1 sets s1-secops-mcp (or mcp_servers) in a form this launcher cannot edit. Write it as a [mcp_servers.s1-secops-mcp] table or remove it, then run install again." >&2 ;;
    5) echo "s1-secops-mcp-launch: $1 is not valid TOML: a string or a list in it is not closed. Correct it, then run install again." >&2 ;;
    *) echo "s1-secops-mcp-launch: awk failed on $1 ($_rc)" >&2 ;;
  esac
  return 1
}

case "$CMD" in
  install|config)
    if [ -n "$OUTPUT_DIR" ]; then
      mkdir -p "$OUTPUT_DIR" || die "cannot create --output-dir $OUTPUT_DIR"
      OUTPUT_DIR=$(cd "$OUTPUT_DIR" && pwd -P)
    fi
    if [ -n "$CLAUDE_MD" ]; then
      [ -f "$CLAUDE_MD" ] || die "--claude-md $CLAUDE_MD is not a file"
      CLAUDE_MD=$(abs_path "$CLAUDE_MD")
    fi
    # $0 is the shell itself when the script arrives on a pipe (curl ... | sh):
    # check the file really is this launcher before copying or pointing at it.
    SELF=$(abs_path "$0" 2>/dev/null || true)
    { [ -n "$SELF" ] && [ -f "$SELF" ] && sed -n 2p "$SELF" 2>/dev/null | grep -q '^# s1-secops-mcp-launch.sh: run a bundled MCP server'; } ||
      die "cannot find this script on disk ($0). Download it to a file first, then run: sh <file> $CMD"
    ;;
esac

case "$CMD" in
  config)
    tcc_blocked "$SELF" && echo "s1-secops-mcp-launch: warning: $SELF is under ~/Documents, ~/Desktop or ~/Downloads, where macOS blocks Claude Desktop from running it. Run '$0 install' instead, which copies it to ~/.local/bin." >&2
    mcp_json "$SELF"
    exit 0 ;;
  install)
    BIN_DIR="$HOME/.local/bin"
    DEST="$BIN_DIR/s1-secops-mcp-launch.sh"
    mkdir -p "$BIN_DIR"
    if [ "$SELF" != "$(abs_path "$DEST")" ]; then
      cp "$SELF" "$DEST.tmp.$$" && mv -f "$DEST.tmp.$$" "$DEST"
    fi
    chmod 755 "$DEST"
    # Drop the download quarantine flag and other extended attributes.
    [ "$OS" != Darwin ] || xattr -c "$DEST" 2>/dev/null || true
    echo "Launcher installed: $DEST" >&2

    # Claude Code: register the server with `claude mcp add-json` (user scope)
    # instead of editing Claude Desktop's file. Chosen with --claude-code, or
    # automatically when install runs inside Claude Code (CLAUDECODE is set).
    if [ -z "$CONFIG_PATH" ] && [ -z "$TARGET" ] && [ -n "${CLAUDECODE:-}" ]; then
      TARGET=claude-code
      echo "Running inside Claude Code: registering s1-secops-mcp with Claude Code. The Claude Desktop config is not changed; to configure Claude Desktop too, run install again from a terminal without --claude-code." >&2
    fi
    [ -n "$TARGET" ] || TARGET=desktop
    if [ "$TARGET" = claude-code ]; then
      TMPD=$(mktemp -d "${TMPDIR:-/tmp}/s1mcp.XXXXXX")
      trap 'rm -rf "$TMPD"' EXIT
      mcp_json "$DEST" > "$TMPD/new.json"
      if command -v python3 >/dev/null 2>&1; then
        python3 -I -c 'import json,sys
for k,v in json.load(open(sys.argv[1]))["mcpServers"].items():
    v["type"]="stdio"; print(k+"\t"+json.dumps(v))' "$TMPD/new.json" > "$TMPD/servers.tsv" ||
          die "could not read the generated server entries"
      else
        die "python3 is needed to register the server with Claude Code"
      fi
      if command -v claude >/dev/null 2>&1; then
        # Older names are removed only when they run this launcher, so a user's
        # own server with one of those names (e.g. an official purple-mcp they
        # installed) is left alone. Our own name is replaced, as the Claude
        # Desktop merge does.
        for _old in purple-mcp virustotal shodan virustotal-mcp sentinelone-mcp; do
          if claude mcp get "$_old" 2>/dev/null | grep -q 's1-secops-mcp-launch'; then
            claude mcp remove --scope user "$_old" >/dev/null 2>&1 && echo "Claude Code: removed old entry $_old" >&2
          fi
        done
        while IFS="$(printf '\t')" read -r _name _json; do
          claude mcp remove --scope user "$_name" >/dev/null 2>&1 || true
          claude mcp add-json --scope user "$_name" "$_json" >/dev/null || die "claude mcp add-json $_name failed"
          echo "Claude Code: registered $_name (user scope)" >&2
        done < "$TMPD/servers.tsv"
      else
        echo "The claude CLI is not on PATH. Register the server with:" >&2
        while IFS="$(printf '\t')" read -r _name _json; do
          printf "claude mcp add-json --scope user %s '%s'\n" "$_name" "$_json"
        done < "$TMPD/servers.tsv"
      fi
      # Claude Code allows 30 s for a server to connect. A cold Docker start plus a
      # credential read (powershell.exe under WSL can take several seconds) can
      # exceed that, so raise MCP_TIMEOUT to 120 s in ~/.claude/settings.json
      # unless the user already set a larger value. MCP_TIMEOUT applies to every
      # MCP server in Claude Code. A symlinked settings file is updated in place.
      CC_SETTINGS="$HOME/.claude/settings.json"
      mkdir -p "$HOME/.claude"
      if python3 -I -c 'import json,os,sys
p=os.path.realpath(sys.argv[1])
try:
    raw=open(p,encoding="utf-8").read()
except FileNotFoundError:
    raw=""
cfg=json.loads(raw) if raw.strip() else {}
if not isinstance(cfg,dict): sys.exit("not a JSON object")
env=cfg.get("env") if isinstance(cfg.get("env"),dict) else {}
try: cur=int(env.get("MCP_TIMEOUT","0"))
except ValueError: cur=0
if cur>=120000: sys.exit(0)
env["MCP_TIMEOUT"]="120000"; cfg["env"]=env
tmp=p+".tmp"
open(tmp,"w",encoding="utf-8").write(json.dumps(cfg,indent=2)+"\n"); os.replace(tmp,p)' "$CC_SETTINGS"; then
        echo "Claude Code: MCP connect timeout is at least 120 s ($CC_SETTINGS, env.MCP_TIMEOUT; applies to all MCP servers)" >&2
      else
        echo "s1-secops-mcp-launch: warning: could not update $CC_SETTINGS; start Claude Code with MCP_TIMEOUT=120000 claude" >&2
      fi
      if [ -n "$READ_WRITE" ]; then
        echo "NOTICE: s1-secops-mcp is configured with write enabled (S1_READ_ONLY=false). Its tools can change your SentinelOne tenant; every change runs as the user that owns the API token and is written to the server audit log." >&2
      else
        echo "s1-secops-mcp is configured read-only (the default). To allow tenant changes, run install again with --read-write." >&2
      fi
    fi

    if [ "$TARGET" != claude-code ]; then
    # Every file-based client goes through the same merge: what differs is the
    # file, the top-level key, the entry's "type" and "tools", and whether an
    # existing entry with our name may be replaced (strict = only if ours).
    KEY=mcpServers; ETYPE=""; ETOOLS=""; STRICT=""
    case "$TARGET" in
      desktop)
        LABEL="Claude Desktop config"
        if [ -z "$CONFIG_PATH" ]; then
          case "$OS" in
            Darwin) CONFIG_PATH="$HOME/Library/Application Support/Claude/claude_desktop_config.json" ;;
            *) CONFIG_PATH="${XDG_CONFIG_HOME:-$HOME/.config}/Claude/claude_desktop_config.json" ;;
          esac
        fi ;;
      copilot)
        # GitHub Copilot CLI user config; COPILOT_HOME moves the ~/.copilot folder.
        LABEL="GitHub Copilot CLI config"; ETYPE=local; ETOOLS=1; STRICT=1
        [ -n "$CONFIG_PATH" ] || CONFIG_PATH="${COPILOT_HOME:-$HOME/.copilot}/mcp-config.json" ;;
      vscode)
        # The default profile's mcp.json sits next to the user settings.json.
        LABEL="VS Code user MCP config"; KEY=servers; ETYPE=stdio; STRICT=1
        if [ -z "$CONFIG_PATH" ]; then
          case "$OS" in
            Darwin) CONFIG_PATH="$HOME/Library/Application Support/Code/User/mcp.json" ;;
            *) CONFIG_PATH="${XDG_CONFIG_HOME:-$HOME/.config}/Code/User/mcp.json" ;;
          esac
        fi ;;
      quick)
        # A file of our own for the AWS Quick desktop app's Import dialog.
        LABEL="AWS Quick import file"; STRICT=1
        [ -n "$CONFIG_PATH" ] || CONFIG_PATH="$HOME/s1-secops-mcp/aws-quick/mcp.json" ;;
      codex)
        # The Codex CLI, desktop app and IDE extension share this file.
        LABEL="Codex config"
        [ -n "$CONFIG_PATH" ] || CONFIG_PATH="${CODEX_HOME:-$HOME/.codex}/config.toml" ;;
      grok)
        LABEL="Grok Build config"
        [ -n "$CONFIG_PATH" ] || CONFIG_PATH="${GROK_HOME:-$HOME/.grok}/config.toml" ;;
    esac
    TMPD=$(mktemp -d "${TMPDIR:-/tmp}/s1mcp.XXXXXX")
    trap 'rm -rf "$TMPD"' EXIT
    MERGED=""
    case "$TARGET" in
      codex|grok) mcp_toml "$DEST" "$TARGET" > "$TMPD/new.toml" ;;
      *) mcp_json "$DEST" "$KEY" "$ETYPE" "$ETOOLS" > "$TMPD/new.json" ;;
    esac
    if [ -f "$TMPD/new.toml" ]; then
      # The dot keeps blank lines at the end of the file, which $( ) removes.
      MERGED=$(toml_merge "$CONFIG_PATH" "$TMPD/new.toml" "$TARGET" && echo .) || die "config not changed: $CONFIG_PATH could not be merged (see the error above)"
      MERGED=${MERGED%??}
    elif [ "$OS" = Darwin ] && [ -x /usr/bin/osascript ]; then
      printf '%s\n' "$MERGE_JS" > "$TMPD/merge.js"
      MERGED=$(/usr/bin/osascript -l JavaScript "$TMPD/merge.js" "$CONFIG_PATH" "$TMPD/new.json" "$KEY" "$STRICT") || die "config not changed: $CONFIG_PATH could not be merged (see the error above)"
    elif command -v python3 >/dev/null 2>&1; then
      MERGED=$(python3 -I -c "$MERGE_PY" "$CONFIG_PATH" "$TMPD/new.json" "$KEY" "$STRICT") || die "config not changed: $CONFIG_PATH could not be merged (see the error above)"
    fi
    BAK=""
    if [ -n "$MERGED" ]; then
      mkdir -p "$(dirname "$CONFIG_PATH")"
      if [ -f "$CONFIG_PATH" ]; then
        BAK="$CONFIG_PATH.bak-$(date +%Y%m%d-%H%M%S)"
        while [ -e "$BAK" ]; do BAK="$BAK.1"; done
        cp -p "$CONFIG_PATH" "$BAK"
        echo "Backup of your previous config: $BAK" >&2
      fi
      # Replace the file in one step, so that a full disk or Ctrl+C cannot leave half
      # of it. The copy keeps the file mode (these files can hold keys for other
      # servers), and a symbolic link stays a link: the file it points to changes.
      _real=$CONFIG_PATH; _n=0
      while [ -L "$_real" ] && [ "$_n" -lt 20 ]; do
        _l=$(readlink "$_real"); _n=$((_n + 1))
        case "$_l" in /*) _real=$_l ;; *) _real=$(dirname "$_real")/$_l ;; esac
      done
      _tmp="$_real.tmp.$$"; _ro=""
      # A file marked read-only is replaced too, and stays read-only.
      if [ -f "$_real" ]; then [ -w "$_real" ] || _ro=1; cp -p "$_real" "$_tmp" && chmod u+w "$_tmp"; else (umask 077; : > "$_tmp"); fi &&
        printf '%s\n' "$MERGED" > "$_tmp" && { [ -z "$_ro" ] || chmod u-w "$_tmp"; } && mv -f "$_tmp" "$_real" || { rm -f "$_tmp"; false; } || die "could not write $CONFIG_PATH${BAK:+ (your previous config is in $BAK)}"
      echo "$LABEL updated: $CONFIG_PATH" >&2
      if [ -n "$READ_WRITE" ]; then
        echo "NOTICE: s1-secops-mcp is configured with write enabled (S1_READ_ONLY=false). Its tools can change your SentinelOne tenant; every change runs as the user that owns the API token and is written to the server audit log. Use a least-privilege service user. See docs/read-only.md." >&2
        [ "$TARGET" != grok ] || echo "NOTICE: a Grok Build session starts in auto-review mode, which can run a change without asking you. To be asked each time, set permission_mode = \"ask\" under [ui] in $CONFIG_PATH. See docs/grok.md, Write access." >&2
      else
        echo "s1-secops-mcp is configured read-only (the default): tools that change the tenant are refused. To allow them, run install again with --read-write." >&2
      fi
    else
      if [ "$TARGET" = desktop ]; then
        echo "No JSON tool found (osascript or python3), so the config was not edited. Add this entry to your MCP client config (and remove any older purple-mcp, virustotal or shodan entries that run this launcher):" >&2
      else
        echo "No JSON tool found (osascript or python3), so $CONFIG_PATH was not edited. Add this entry to it:" >&2
      fi
      cat "$TMPD/new.json"
    fi
    fi
    case "$TARGET" in
      claude-code) CLIENT="Claude Code" ;;
      copilot) CLIENT="GitHub Copilot CLI" ;;
      vscode) CLIENT="VS Code" ;;
      quick) CLIENT="the AWS Quick desktop app" ;;
      codex) CLIENT="Codex" ;;
      grok) CLIENT="Grok Build" ;;
      *) CLIENT="Claude Desktop" ;;
    esac

    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
      echo "Pulling $IMAGE ..." >&2
      if ! docker pull "$IMAGE" >&2; then
        # A locally built tag (e.g. a release candidate) is not on the registry; that is fine.
        if docker image inspect "$IMAGE" >/dev/null 2>&1; then
          echo "s1-secops-mcp-launch: $IMAGE is not on the registry; using the local image." >&2
        else
          echo "s1-secops-mcp-launch: warning: pull failed; the first start will retry it" >&2
        fi
      fi
    elif [ -n "$IS_WSL" ] && ! command -v docker >/dev/null 2>&1; then
      echo "s1-secops-mcp-launch: warning: docker is not available in this WSL distro. In Docker Desktop on Windows: Settings > Resources > WSL integration, switch on this distro, Apply & restart, then open a new WSL terminal." >&2
    else
      echo "s1-secops-mcp-launch: warning: Docker is not running. Start Docker Desktop (or the Docker service) before you open $CLIENT." >&2
    fi

    [ "$KC_BACKEND" != wincred ] || echo "Credentials: Windows Credential Manager (WSL), shared with the Windows launcher and Cowork." >&2
    if [ -n "$KC_ERR" ]; then
      echo "s1-secops-mcp-launch: warning: $KC_ERR" >&2
    elif [ -z "$(kc_get S1_CONSOLE_API_TOKEN)" ]; then
      if [ -t 0 ] || tty_usable; then
        echo "S1_CONSOLE_API_TOKEN is not stored for profile $PROFILE. Starting setup: press Enter to keep any value already stored." >&2
        if [ -t 0 ]; then "$DEST" --profile "$PROFILE" setup || true
        else "$DEST" --profile "$PROFILE" setup </dev/tty || true; fi
        [ -n "$(kc_get S1_CONSOLE_API_TOKEN)" ] || echo "s1-secops-mcp-launch: warning: S1_CONSOLE_API_TOKEN is still not stored. Run: $DEST setup" >&2
      else
        echo "Credentials are not stored yet, and this shell has no terminal to prompt in (for example a ! command in Claude Code)." >&2
        echo "Secrets are never typed into a chat or passed on a command line. In your own terminal, run once:  $DEST setup" >&2
      fi
    fi
    if [ -z "$KC_ERR" ]; then
      if [ -n "$(kc_get VIRUSTOTAL_API_KEY)" ]; then _vt=on; else _vt="off (no VIRUSTOTAL_API_KEY)"; fi
      if [ -n "$(kc_get SHODAN_API_KEY)" ]; then _sh=on; else _sh="off (no SHODAN_API_KEY)"; fi
      echo "Built-in tools: Purple AI on, VirusTotal $_vt, Shodan $_sh. To add a key: $DEST setup, then restart $CLIENT." >&2
    else
      echo "Built-in tools: Purple AI on, VirusTotal off, Shodan off until their keys can be stored (needs the keyring above, then $DEST setup)." >&2
    fi
    [ -z "$OUTPUT_DIR" ] || echo "Output folder shared with the container: $OUTPUT_DIR (pass outputFile paths inside it)." >&2
    case "$TARGET" in
      claude-code) echo "Done. Exit Claude Code and start it again; /mcp lists s1-secops-mcp. Nothing needs starting in Docker Desktop." >&2 ;;
      copilot) echo "Done. Start a new GitHub Copilot CLI session to load s1-secops-mcp. Nothing needs starting in Docker Desktop." >&2 ;;
      vscode) echo "Done. In VS Code, reload the window (or run MCP: List Servers and start s1-secops-mcp). Nothing needs starting in Docker Desktop." >&2 ;;
      quick)
        echo "Done. In the AWS Quick desktop app: Customize > Connectors > Create > Local connector > Import, and enter this path:" >&2
        echo "  $CONFIG_PATH" >&2
        echo "If the first start times out, edit the connector and raise Timeout (seconds) to 120. Nothing needs starting in Docker Desktop." >&2 ;;
      codex) echo "Done. Start a new Codex session, or quit and open the Codex app or your editor again; /mcp lists s1-secops-mcp. Codex asks before a tool changes anything, unless your own settings in the entry say otherwise. Nothing needs starting in Docker Desktop." >&2 ;;
      grok) echo "Done. Start a new Grok Build session; grok mcp list shows s1-secops-mcp. Nothing needs starting in Docker Desktop." >&2 ;;
      *) echo "Done. Quit Claude Desktop completely and open it again: it starts s1-secops-mcp itself. Nothing needs starting in Docker Desktop." >&2 ;;
    esac
    exit 0 ;;
esac

case "$CMD" in
  setup)
    if [ ! -t 0 ] && tty_usable; then exec </dev/tty; fi
    [ -t 0 ] || die "setup prompts for secrets, so it needs a terminal. Run it in your own terminal, not through a ! command in Claude Code or another tool: $0 setup"
    [ -z "$KC_ERR" ] || die "$KC_ERR"
    # Restore echo whatever happens (Ctrl-C mid-prompt must not leave the TTY silent).
    trap 'stty echo 2>/dev/null' EXIT
    trap 'stty echo 2>/dev/null; echo >&2; echo "setup cancelled" >&2; exit 130' INT TERM HUP
    echo "Profile: $PROFILE. Press Enter to keep a value. Secrets are not echoed." >&2
    for n in $ALL_NAMES; do
      cur=$(kc_get "$n")
      if [ -n "$cur" ]; then
        if is_secret "$n"; then hint="set, ${#cur} chars"; else hint=$cur; fi
      else hint="not set"; fi
      # Echo off BEFORE the prompt, so a secret typed ahead is not echoed.
      if is_secret "$n"; then stty -echo; fi
      printf '%s [%s]: ' "$n" "$hint" >&2
      IFS= read -r v || v=""
      if is_secret "$n"; then stty echo; echo >&2; fi
      [ -n "$v" ] || continue
      case "$n" in *URL) while [ "${v%/}" != "$v" ]; do v=${v%/}; done ;; esac
      # Same validation as `s1-secops-mcp setup`.
      case "$n" in
        S1_CONSOLE_URL|S1_HEC_INGEST_URL) printf '%s' "$v" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]+)?$' || { echo "  skip $n: must be an https:// origin" >&2; continue; } ;;
        S1_SCOPE) printf '%s' "$v" | grep -Eq '^[0-9]+(:[0-9]+)?$' || { echo "  skip $n: must be <accountId> or <accountId>:<siteId>" >&2; continue; } ;;
        *) case "$v" in *[[:space:]]*) echo "  skip $n: contains whitespace" >&2; continue ;; esac
           [ ${#v} -ge 16 ] || { echo "  skip $n: too short to be a real token" >&2; continue; } ;;
      esac
      kc_set "$n" "$v" && echo "  stored $n" >&2
    done
    exit 0 ;;
  status)
    [ -z "$KC_ERR" ] || { echo "keychain: $KC_ERR" >&2; exit 1; }
    for n in $ALL_NAMES; do
      v=$(kc_get "$n")
      if [ -z "$v" ]; then s="-"; elif is_secret "$n"; then s="set (${#v} chars)"; else s=$v; fi
      printf '%-34s %s\n' "$n" "$s"
    done
    printf '%-34s %s\n' "S1_READ_ONLY" "set in the MCP client config, not the keychain (default: read-only)"
    exit 0 ;;
  s1-secops-mcp|s1) NAMES="S1_CONSOLE_URL S1_CONSOLE_API_TOKEN S1_HEC_INGEST_URL S1_HEC_TOKEN S1_SCOPE VIRUSTOTAL_API_KEY SHODAN_API_KEY" ;;
  purple-mcp|purple|virustotal-mcp|virustotal|vt|shodan-mcp|shodan)
    # Removed in 1.6.0. A client still configured for the old entry gets one clear log line.
    echo "s1-secops-mcp-launch: '$CMD' was removed in 1.6.0. Purple AI, VirusTotal and Shodan are now built-in tools of s1-secops-mcp. Run '$0 install' again to update your MCP client config, then restart the client." >&2
    exit 78 ;;
  versions|help|notices) exec docker run --rm "$IMAGE" "$CMD" ;;
  *) die "unknown server '$CMD'" ;;
esac

if ! command -v docker >/dev/null 2>&1; then
  if [ -n "$IS_WSL" ]; then
    die "docker not found in this WSL distro. In Docker Desktop on Windows: Settings > Resources > WSL integration, switch on this distro, Apply & restart."
  fi
  die "docker not found. Install Docker Desktop (or Docker Engine) and make sure docker is on PATH."
fi

# Build the secrets payload in memory (shell variables are not exported, so
# they never reach the environment of docker or any other child).
PAYLOAD=""
NL='
'
missing=""
[ -z "$KC_ERR" ] || echo "s1-secops-mcp-launch: warning: $KC_ERR. Starting without keychain values." >&2
for n in $NAMES; do
  v=$(kc_get "$n")
  if [ -n "$v" ]; then PAYLOAD="$PAYLOAD$n=$v$NL"; else missing="$missing $n"; fi
done
# Only the console token is worth a warning: every other value is optional
# (the VirusTotal and Shodan tools are simply not listed without their keys).
[ -n "$KC_ERR" ] || case "$missing" in
  *S1_CONSOLE_API_TOKEN\ *|*S1_CONSOLE_API_TOKEN) echo "s1-secops-mcp-launch: warning: S1_CONSOLE_API_TOKEN not in the keychain for profile $PROFILE (run: $0 setup)" >&2 ;;
esac

# Final argv: docker run <docker opts> IMAGE CMD <server args>. "$@" holds the
# server args; prepend everything else (POSIX sh has no arrays).
CNAME="s1mcp-$$-$(date +%s)"
set -- "$IMAGE" "$CMD" "$@"
if [ -n "${S1_CLAUDE_MD_PATH:-}" ] && [ -f "$S1_CLAUDE_MD_PATH" ]; then
  set -- -v "$S1_CLAUDE_MD_PATH:/workspace/CLAUDE.md:ro" -e "S1_CLAUDE_MD_PATH=/workspace/CLAUDE.md" "$@"
fi
if [ -n "${S1_OUTPUT_DIR:-}" ]; then
  [ -d "$S1_OUTPUT_DIR" ] || die "S1_OUTPUT_DIR $S1_OUTPUT_DIR is not a directory"
  set -- -v "$S1_OUTPUT_DIR:$S1_OUTPUT_DIR" -e "S1_OUTPUT_DIRS=$S1_OUTPUT_DIR" "$@"
fi
# Read-only mode is decided inside the container (default true); forward the
# client's setting only when it set one.
if [ -n "${S1_READ_ONLY+x}" ]; then
  set -- -e "S1_READ_ONLY=$S1_READ_ONLY" "$@"
fi
# Scope guard settings (docs/scope.md), forwarded the same way.
if [ -n "${S1_MAX_TENANT_ACCOUNTS+x}" ]; then
  set -- -e "S1_MAX_TENANT_ACCOUNTS=$S1_MAX_TENANT_ACCOUNTS" "$@"
fi
if [ -n "${S1_ALLOW_TENANT_WIDE+x}" ]; then
  set -- -e "S1_ALLOW_TENANT_WIDE=$S1_ALLOW_TENANT_WIDE" "$@"
fi
set -- run -i --rm --name "$CNAME" -e S1_SECRETS_STDIN=1 "$@"
trace "docker run begin image=$IMAGE server=$CMD missing=${missing:-none}"

# Relay: secrets first, then the client's stdin. Docker and the relay run as two
# background jobs joined by a FIFO, and the launcher waits on docker, so:
#   - a TERM from the MCP client is handled (a foreground pipeline would defer
#     the trap) and the container is removed rather than orphaned;
#   - when the container exits on its own (a crash, or a Docker engine restart
#     that kills every container), the relay is stopped and the launcher exits
#     with docker's status. Joined by a pipe, the relay stays blocked reading
#     the client's stdin until the client next writes, so the launcher and its
#     stdout outlive the container and the client sees a server that is still
#     connected but answers nothing.
# The FIFO sits in a private (0700) directory, mode 0600, and holds no data at
# rest: the secrets pass through it as they did through the pipe.
exec 3<&0
# dd, not cat, forwards the client's stdin: Claude Code connects stdio servers
# over a Unix socket, and the uutils (Rust) cat that recent Ubuntu ships never
# forwards data arriving on a socket, so the server never saw initialize.
# dd copies each read as it arrives on pipes and sockets alike; its transfer
# summary on exit goes to /dev/null (macOS dd has no status=none).
RELAY_DIR=$(mktemp -d "${TMPDIR:-/tmp}/s1mcp.XXXXXX") || die "could not create a private directory for the stdin relay"
trap 'rm -rf "$RELAY_DIR"' EXIT
# Installed before either job starts. A signal that lands before docker is
# running stops the relay and exits; after that, the container is killed and
# the wait below sees docker exit.
PID=; RELAY=
trap 'docker kill "$CNAME" >/dev/null 2>&1 || true
  if [ -z "$PID" ]; then [ -z "$RELAY" ] || kill "$RELAY" 2>/dev/null || true; exit 143; fi
  kill "$PID" $RELAY 2>/dev/null || true' INT TERM HUP
mkfifo -m 600 "$RELAY_DIR/in" || die "could not create the stdin relay FIFO in $RELAY_DIR"
trace "relay begin"
{ printf '%s\n' "$PAYLOAD"; exec dd bs=65536 2>/dev/null <&3; } >"$RELAY_DIR/in" &
RELAY=$!
docker "$@" <"$RELAY_DIR/in" &
PID=$!
set +e
wait "$PID"; RC=$?
# A trapped signal interrupts wait with >128; wait again for docker to finish.
while kill -0 "$PID" 2>/dev/null; do wait "$PID"; RC=$?; done
# Docker has exited: stop the relay so nothing holds the client's stdout open.
kill "$RELAY" 2>/dev/null || true
trace "exit rc=$RC"
exit $RC
