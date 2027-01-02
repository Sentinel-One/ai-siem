#!/usr/bin/env bash
# Deploy the SentinelOne SecOps MCP server to Amazon ECS Fargate behind an Application Load
# Balancer, with the credentials in AWS Secrets Manager. See README.md in this folder.
#
#   ./deploy.sh up --domain mcp.example.com --hosted-zone-id <zone-id>
#   ./deploy.sh status | key | down | leftovers
#
# Works with bash 3.2 (macOS) and later.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="$SCRIPT_DIR/template.yaml"
TAG_KEY="s1-secops-mcp-kit"
# Marks the S3 bucket of the audit trail's write-once copy, next to TAG_KEY.
ROLE_TAG_KEY="s1-secops-mcp-kit-role"
TAB="$(printf '\t')"
KEY_TYPES="keyTypes=RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1"

# ---------------------------------------------------------------------------------------------
# Image source. The kit runs from deploy/<cloud>/ in an s1-secops-skills checkout, or from
# mcp/deploy/<cloud>/ in a Sentinel-One/ai-siem checkout. find_source_root walks up from this
# folder to the checkout root and sets the Dockerfile path and the build arguments for its layout.

SRC_ROOT=""
SRC_LAYOUT=""
DOCKER_DIR=""
MCP_DIR=""
SKILLS_DIR=""
PLUGIN_DIR=""
STAGE=""

find_source_root() {
  [ -z "$SRC_ROOT" ] || return 0
  local d="$SCRIPT_DIR"
  while :; do
    # Checked by the files the image copies from the root, so the mcp/ folder of an ai-siem
    # checkout (which has docker/ and s1-secops-mcp/ but no CLAUDE.md) is never taken for a root.
    if [ -f "$d/docker/Dockerfile" ] && [ -f "$d/s1-secops-mcp/package.json" ] \
      && [ -f "$d/CLAUDE.md" ] && [ -f "$d/LICENSE" ]; then
      SRC_ROOT="$d"; SRC_LAYOUT=s1-secops-skills
      DOCKER_DIR=docker; MCP_DIR=s1-secops-mcp; SKILLS_DIR=.; PLUGIN_DIR=.
      return 0
    fi
    if [ -f "$d/mcp/docker/Dockerfile" ] && [ -f "$d/mcp/s1-secops-mcp/package.json" ] \
      && [ -f "$d/plugins/s1-secops-skills/CLAUDE.md" ] && [ -f "$d/LICENSE" ]; then
      SRC_ROOT="$d"; SRC_LAYOUT=ai-siem
      DOCKER_DIR=mcp/docker; MCP_DIR=mcp/s1-secops-mcp
      SKILLS_DIR=plugins/s1-secops-skills/skills; PLUGIN_DIR=plugins/s1-secops-skills
      return 0
    fi
    [ "$d" != / ] || break
    d=$(dirname "$d")
  done
  die "could not find the checkout to build from: no folder above $SCRIPT_DIR holds docker/Dockerfile (s1-secops-skills) or mcp/docker/Dockerfile (ai-siem)"
}

# The server version, from the MCP package's package.json. Call find_source_root first in the
# main shell: this runs in a command substitution, so the paths it finds would not be kept.
source_version() {
  local v
  find_source_root
  v=$(sed -n 's/^  "version": "\([^"]*\)",$/\1/p' "$SRC_ROOT/$MCP_DIR/package.json" | head -n 1)
  case "$v" in
    ''|*[!A-Za-z0-9._-]*) die "could not read the version from $MCP_DIR/package.json" ;;
  esac
  printf '%s' "$v"
}

# The build arguments for the layout, the same on every build route.
build_args() { # <version> <vcs-ref>
  printf '%s\n' "MCP_DIR=$MCP_DIR" "DOCKER_DIR=$DOCKER_DIR" "SKILLS_DIR=$SKILLS_DIR" "PLUGIN_DIR=$PLUGIN_DIR" \
    "IMAGE_VERSION=$1" "VCS_REF=$2"
}

# What the build context may hold, and nothing else. Uploads (Cloud Build, az acr build) and local
# builds alike get a copy of the checkout with only the paths Dockerfile copies, read from its
# COPY lines, minus tests, evals, build output, caches, version control and anything that looks
# like a certificate, a key or a local secret. Cloud uploads do not read the repository's
# Dockerfile.dockerignore, so this copy is their allow-list.
STAGE_PRUNE_DIRS=(tests evals dist node_modules __pycache__ .git .github .venv .pytest_cache certs .certs)
STAGE_SKIP_FILES=(.DS_Store '*.pem' '*.key' '*.crt' '*.csr' '*.p12' '*.pfx' '*.jks' .env '.env.*' '*.env'
  '*.tfvars' '*.tfstate' '*credentials*.json' 'service-account*.json' '*.log' '*.swp')

stage_build_context() { # <empty folder>
  local dest="$1" dockerfile line p rel n=0 words
  # The COPY sources as they are written in Dockerfile.
  # shellcheck disable=SC2016  # literal text from the Dockerfile, not expansions
  local t_mcp='${MCP_DIR}/' t_skills='${SKILLS_DIR}/' t_plugin='${PLUGIN_DIR}/' t_docker='${DOCKER_DIR}/'
  find_source_root
  dockerfile="$DOCKER_DIR/Dockerfile"
  local paths=("$dockerfile" LICENSE)
  while IFS= read -r line; do
    case "$line" in COPY\ *) ;; *) continue ;; esac
    case "$line" in *--from=*) continue ;; esac
    read -r -a words <<<"$line"
    for p in "${words[@]}"; do
      case "$p" in
        "$t_mcp"*) rel="$MCP_DIR/${p#"$t_mcp"}" ;;
        "$t_skills"*) rel="$SKILLS_DIR/${p#"$t_skills"}" ;;
        "$t_plugin"*) rel="$PLUGIN_DIR/${p#"$t_plugin"}" ;;
        "$t_docker"*) rel="$DOCKER_DIR/${p#"$t_docker"}" ;;
        *) continue ;;
      esac
      rel="${rel#./}"; rel="${rel%/}"
      [ -e "$SRC_ROOT/$rel" ] || die "Dockerfile copies $rel, which is not in $SRC_ROOT"
      paths+=("$rel")
      n=$((n + 1))
    done
  done < "$SRC_ROOT/$dockerfile"
  [ "$n" -gt 0 ] || die "found no COPY lines in $dockerfile"

  local prune=() skip=() w
  for w in "${STAGE_PRUNE_DIRS[@]}"; do prune+=(-o -name "$w"); done
  for w in "${STAGE_SKIP_FILES[@]}"; do skip+=(-o -name "$w"); done
  (
    cd "$SRC_ROOT" || exit 1
    find "${paths[@]}" \( -type d \( "${prune[@]:1}" \) -prune \) -o \( -type f \( "${skip[@]:1}" \) \) \
      -o -type f -print0 | tar -cf - --null -T -
  ) | (cd "$dest" && tar -xf -) || die "could not copy the build files from $SRC_ROOT"

  # The same exclusions for the builder, should anything have slipped through.
  {
    printf '# Written by deploy.sh: the build context holds only what Dockerfile copies.\n'
    for w in "${STAGE_PRUNE_DIRS[@]}" "${STAGE_SKIP_FILES[@]}"; do printf '**/%s\n' "$w"; done
  } >"$dest/.dockerignore"
  printf 'Build context (%s layout): %s files from %s\n' "$SRC_LAYOUT" \
    "$(find "$dest" -type f ! -name .dockerignore | wc -l | tr -d ' ')" "$SRC_ROOT" >&2
}

usage() {
  printf 'Usage: %s <command> [options]\n' "$0"
  cat <<'EOF'

Commands:
  up          Build and push the image, store the secrets, deploy the stack, print the URL
  status      Run the four reverse-proxy checks against the URL (README.md in this folder)
  key         Print the API key, for pasting into a client
  down        Delete everything the kit created
  leftovers   List anything with the kit's name or tag that is still there

On a second up, every setting you leave out keeps the value the stack already has. Pass an
empty value ('') to clear a list or the certificate ARN or hosted zone.

Options:
  --name NAME               Name prefix for every resource (env S1_MCP_NAME, default s1-secops-mcp)
  --region REGION           AWS region (default: AWS_REGION, AWS_DEFAULT_REGION, the profile's
                            region, then us-east-1)
  --domain HOST             Public host name, for example mcp.example.com (up; also leftovers)
  --hosted-zone-id ID       Route 53 hosted zone for HOST: the stack requests and validates the
                            certificate there and creates the alias record (up; also leftovers)
  --certificate-arn ARN     Use an existing ACM certificate for HOST instead; point HOST at the
                            load balancer yourself unless --hosted-zone-id is also given
  --scheme SCHEME           internet-facing (default) or internal
  --allowed-cidr CIDR       IPv4 range allowed to reach the load balancer (default 0.0.0.0/0)
  --size SIZE               small (0.5 vCPU, 1 GiB; default) or medium (1 vCPU, 2 GiB)
  --max-replicas N          Scale out on CPU up to N tasks (default 3; 1 turns scaling off)
  --image URI@sha256:...    Deploy this image instead of building one; later runs keep it
  --build                   Build from this checkout even if the stack runs an image given by --image
  --auth MODE               bearer (default), entra or okta
  --entra-tenant-id ID      entra: directory id (a GUID)
  --entra-audience LIST     entra: accepted audiences, comma separated
  --entra-scopes LIST       entra: required delegated scopes (default mcp.access, or none when
                            --entra-roles is given without --entra-client-ids)
  --entra-client-ids LIST   entra: allowed client ids, comma separated
  --entra-roles LIST        entra: required app roles, comma separated
  --entra-write-roles LIST  entra: app roles that may make changes when --read-only is false.
                            Without it every accepted caller may
  --okta-issuer URL         okta: https://<okta domain>/oauth2/<id>, a custom authorization server
  --okta-audience LIST      okta: accepted audiences, comma separated
  --okta-scopes LIST        okta: required scopes (default mcp.access)
  --okta-client-ids LIST    okta: allowed client ids, comma separated
  --okta-groups-claim NAME  okta: the token claim that lists the groups (default groups)
  --okta-read-groups LIST   okta: groups that may call, comma separated (this or
                            --okta-client-ids is required)
  --okta-write-groups LIST  okta: groups that may also make changes (required when --read-only
                            is false)
  --read-only true|false    Keep the server read-only (default true)
  --skill-scripts | --no-skill-scripts
                            Offer the skill script tools (default on)
  --tool-allowlist LIST     Offer only these tools, comma separated
  --readonly-rootfs | --no-readonly-rootfs
                            Read-only root filesystem with a /tmp task volume (default off)
  --log-retention-days N    CloudWatch Logs retention (default 30)
  --audit-siem | --no-audit-siem
                            Send the audit trail to AI SIEM over HEC (default on)
  --audit-hec-url URL       AI SIEM ingest host, https://ingest.<region>.sentinelone.net
  --audit-fail-mode MODE    open (default), closed-write or closed-all
  --audit-worm-days N       Also keep a write-once copy of the audit trail in S3 with Object Lock
                            for N days (1 to 36500, governance mode); 0 turns it off (the copy
                            is kept). Default off
  --audit-worm-lock         Put the write-once copy in compliance mode: nobody, including the
                            account root user, can delete the records it receives after that
                            before their retention ends. Asks you to type the name; --yes answers it
  --audit-worm-buffer-seconds N
                            How long Firehose gathers records per S3 object (60 to 900, default 300)
  --audit-worm-block-public-access | --no-audit-worm-block-public-access
                            Make the explicit S3 Block Public Access call on the write-once copy's
                            bucket (default off: new buckets block public access already)
  --rotate-key              up: replace the API key with a new one
  --delete-validation-record
                            down: also delete the ACM validation CNAME, when no certificate in
                            any enabled region of the account still uses it
  --delete-audit-worm       down: also empty and delete the write-once copy (governance mode only)
  --yes                     up and down: do not ask for confirmation
  --dry-run                 Print the cloud commands instead of running them (secrets masked)
  -h, --help                Show this help

Credentials come from the environment, or are asked for when missing:
  S1_CONSOLE_URL, S1_CONSOLE_API_TOKEN (required on the first up)
  MCP_AUDIT_HEC_URL and MCP_AUDIT_HEC_TOKEN, the AI SIEM Log Write Key, for the audit trail
    (asked for on the first up unless --no-audit-siem). S1_HEC_INGEST_URL and S1_HEC_TOKEN are
    used only when the stack has no audit URL or stored audit key yet
  VIRUSTOTAL_API_KEY, SHODAN_API_KEY, S1_SCOPE (optional; S1_SCOPE='' clears the scope)
AWS_PROFILE, AWS_REGION and AWS_CONFIG_FILE are honoured. For status with --auth entra or okta, put an
access token in MCP_TEST_TOKEN.
EOF
}

die() { echo "error: $*" >&2; exit 1; }
note() { echo "$*" >&2; }

# ---------------------------------------------------------------------------------------------
# Options. Settings start empty: up fills each one from the command line, else from the
# existing stack, else from the default.

CMD=""
NAME="${S1_MCP_NAME:-s1-secops-mcp}"
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-}}"
DOMAIN=""
ZONE_ID=""
CERT_ARN=""
SCHEME=""
ALLOWED_CIDR=""
SIZE=""
MAX_REPLICAS=""
IMAGE=""
BUILD=false
AUTH=""
ENTRA_TENANT_ID=""
ENTRA_AUDIENCE=""
ENTRA_SCOPES=""
ENTRA_CLIENT_IDS=""
ENTRA_ROLES=""
ENTRA_WRITE_ROLES=""
OKTA_ISSUER=""
OKTA_AUDIENCE=""
OKTA_SCOPES=""
OKTA_CLIENT_IDS=""
OKTA_GROUPS_CLAIM=""
OKTA_READ_GROUPS=""
OKTA_WRITE_GROUPS=""
READ_ONLY=""
SKILL_SCRIPTS=""
TOOL_ALLOWLIST=""
RO_ROOTFS=""
LOG_DAYS=""
AUDIT_SIEM=""
AUDIT_URL=""
AUDIT_FAIL=""
AUDIT_WORM=""
AUDIT_WORM_DAYS=""
AUDIT_DAYS=""
AUDIT_WORM_LOCK=false
AUDIT_BUFFER=""
AUDIT_BPA=""
ROTATE_KEY=false
DELETE_VALIDATION_RECORD=false
DELETE_AUDIT_WORM=false
YES=false
DRY_RUN=false
ACCOUNT=""
SCOPE="${S1_SCOPE:-}"

# The audit trail's AI SIEM settings. The Log Write Key is read once and removed from the
# environment, so no command this script runs (aws, docker, git) inherits it. S1_HEC_INGEST_URL
# and S1_HEC_TOKEN, the ingest tools' settings, only fill a gap: they are used when the stack has
# no audit URL or no stored audit key yet, and never replace either.
AUDIT_URL_ENV="${MCP_AUDIT_HEC_URL:-}"
AUDIT_URL_S1="${S1_HEC_INGEST_URL:-}"
AUDIT_KEY_IN="${MCP_AUDIT_HEC_TOKEN:-}"
AUDIT_KEY_S1="${S1_HEC_TOKEN:-}"
unset MCP_AUDIT_HEC_TOKEN S1_HEC_TOKEN

GIVEN=" "
mark() { GIVEN="$GIVEN$1 "; }
given() { case "$GIVEN" in *" $1 "*) return 0 ;; esac; return 1; }
[ -z "${S1_SCOPE+x}" ] || mark scope

need_value() { [ "$#" -ge 2 ] && [ -n "$2" ] || die "$1 needs a value"; }
# For settings that can be cleared on a later up with an empty value.
need_arg() { [ "$#" -ge 2 ] || die "$1 needs a value (use '' to clear it)"; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    up|status|key|down|leftovers)
      [ -z "$CMD" ] || die "one command at a time ($CMD, $1)"
      CMD="$1" ;;
    --name) need_value "$@"; NAME="$2"; shift ;;
    --region) need_value "$@"; REGION="$2"; shift ;;
    --domain) need_value "$@"; DOMAIN="$2"; mark domain; shift ;;
    --hosted-zone-id) need_arg "$@"; ZONE_ID="${2#/hostedzone/}"; mark zone; shift ;;
    --certificate-arn) need_arg "$@"; CERT_ARN="$2"; mark cert; shift ;;
    --scheme) need_value "$@"; SCHEME="$2"; mark scheme; shift ;;
    --allowed-cidr) need_value "$@"; ALLOWED_CIDR="$2"; mark cidr; shift ;;
    --size) need_value "$@"; SIZE="$2"; mark size; shift ;;
    --max-replicas) need_value "$@"; MAX_REPLICAS="$2"; mark replicas; shift ;;
    --image) need_value "$@"; IMAGE="$2"; mark image; shift ;;
    --build) BUILD=true ;;
    --auth) need_value "$@"; AUTH="$2"; mark auth; shift ;;
    --entra-tenant-id) need_value "$@"; ENTRA_TENANT_ID="$2"; mark tenant; shift ;;
    --entra-audience) need_value "$@"; ENTRA_AUDIENCE="$2"; mark audience; shift ;;
    --entra-scopes) need_arg "$@"; ENTRA_SCOPES="$2"; mark scopes; shift ;;
    --entra-client-ids) need_arg "$@"; ENTRA_CLIENT_IDS="$2"; mark clients; shift ;;
    --entra-roles) need_arg "$@"; ENTRA_ROLES="$2"; mark roles; shift ;;
    --entra-write-roles) need_arg "$@"; ENTRA_WRITE_ROLES="$2"; mark writeroles; shift ;;
    --okta-issuer) need_value "$@"; OKTA_ISSUER="${2%/}"; mark oktaissuer; shift ;;
    --okta-audience) need_value "$@"; OKTA_AUDIENCE="$2"; mark oktaaudience; shift ;;
    --okta-scopes) need_value "$@"; OKTA_SCOPES="$2"; mark oktascopes; shift ;;
    --okta-client-ids) need_arg "$@"; OKTA_CLIENT_IDS="$2"; mark oktaclients; shift ;;
    --okta-groups-claim) need_value "$@"; OKTA_GROUPS_CLAIM="$2"; mark oktaclaim; shift ;;
    --okta-read-groups) need_arg "$@"; OKTA_READ_GROUPS="$2"; mark oktaread; shift ;;
    --okta-write-groups) need_arg "$@"; OKTA_WRITE_GROUPS="$2"; mark oktawrite; shift ;;
    --read-only) need_value "$@"; READ_ONLY="$2"; mark readonly; shift ;;
    --skill-scripts) SKILL_SCRIPTS=true; mark skills ;;
    --no-skill-scripts) SKILL_SCRIPTS=false; mark skills ;;
    --tool-allowlist) need_arg "$@"; TOOL_ALLOWLIST="$2"; mark tools; shift ;;
    --readonly-rootfs) RO_ROOTFS=true; mark rootfs ;;
    --no-readonly-rootfs) RO_ROOTFS=false; mark rootfs ;;
    --log-retention-days) need_value "$@"; LOG_DAYS="$2"; mark logdays; shift ;;
    --audit-siem) AUDIT_SIEM=true; mark auditsiem ;;
    --no-audit-siem) AUDIT_SIEM=false; mark auditsiem ;;
    --audit-hec-url) need_value "$@"; AUDIT_URL="$2"; mark auditurl; shift ;;
    --audit-fail-mode) need_value "$@"; AUDIT_FAIL="$2"; mark auditfail; shift ;;
    --audit-worm-days) need_value "$@"; AUDIT_WORM_DAYS="$2"; mark wormdays; shift ;;
    --audit-worm-lock) AUDIT_WORM_LOCK=true ;;
    --audit-worm-buffer-seconds) need_value "$@"; AUDIT_BUFFER="$2"; mark wormbuffer; shift ;;
    --audit-worm-block-public-access) AUDIT_BPA=true; mark wormbpa ;;
    --no-audit-worm-block-public-access) AUDIT_BPA=false; mark wormbpa ;;
    --rotate-key) ROTATE_KEY=true ;;
    --delete-validation-record) DELETE_VALIDATION_RECORD=true ;;
    --delete-audit-worm) DELETE_AUDIT_WORM=true ;;
    --yes) YES=true ;;
    --dry-run) DRY_RUN=true ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
  shift
done

[ -n "$CMD" ] || { usage >&2; exit 2; }

if [ -z "$REGION" ] && command -v aws >/dev/null 2>&1; then
  REGION="$(aws configure get region 2>/dev/null || true)"
fi
[ -n "$REGION" ] || REGION=us-east-1

[[ "$NAME" =~ ^[a-z][a-z0-9-]{1,22}$ ]] || die "--name must be 2 to 23 lowercase letters, digits or hyphens, starting with a letter"
[[ "$REGION" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]+$ ]] || die "--region does not look like an AWS region: $REGION"

normalize_domain() {
  local d
  d="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  printf '%s' "${d%.}"
}
check_domain() {
  [[ "$1" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || die "--domain is a host name such as mcp.example.com"
}
DOMAIN="$(normalize_domain "$DOMAIN")"
[ -z "$DOMAIN" ] || check_domain "$DOMAIN"

# Every AWS call names the region; AWS_PROFILE and AWS_CONFIG_FILE pass through the environment.
R=(--region "$REGION")
export AWS_PAGER=""

# ---------------------------------------------------------------------------------------------
# Temporary files for secret values: a private folder, removed on exit.

WORK="$(mktemp -d "${TMPDIR:-/tmp}/s1mcp-aws.XXXXXX")"
chmod 700 "$WORK"
cleanup() {
  case "$STAGE" in "$WORK"/?*) rm -rf -- "$STAGE" 2>/dev/null || true ;; esac
  if [ -d "$WORK" ]; then
    find "$WORK" -type f -exec rm -f {} + 2>/dev/null || true
    rmdir "$WORK" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# Writes a value to a mode-600 file without the value ever being a command argument.
secret_file() {
  local path="$WORK/$1"
  (umask 077 && printf '%s' "$2" > "$path")
  printf '%s' "$path"
}

# ---------------------------------------------------------------------------------------------
# Running commands. Secrets never appear in arguments (they go through files or stdin); the
# printed form masks any value registered here all the same.

MASKS=()
add_mask() { [ -n "${1:-}" ] && MASKS+=("$1"); return 0; }
add_mask "$AUDIT_KEY_IN"
add_mask "$AUDIT_KEY_S1"

show() {
  local line="+" a m
  for a in "$@"; do
    if [ "${#MASKS[@]}" -gt 0 ]; then
      for m in "${MASKS[@]}"; do a="${a//"$m"/****}"; done
    fi
    case "$a" in
      *[!A-Za-z0-9_./:=@,+%-]*|'')
        case "$a" in
          *\'*) case "$a" in *[\"\$\`\\]*) a="$(printf '%q' "$a")" ;; *) a="\"$a\"" ;; esac ;;
          *) a="'$a'" ;;
        esac
        line="$line $a" ;;
      *) line="$line $a" ;;
    esac
  done
  echo "$line" >&2
}

# Any call that changes something, or that should not run in a dry run.
run() {
  show "$@"
  $DRY_RUN && return 0
  "$@"
}

# A read whose output the script uses. In a dry run it prints the command and returns the
# placeholder given first. Any error is returned to the caller.
read_cmd() {
  local placeholder="$1"; shift
  if $DRY_RUN; then
    show "$@"
    printf '%s\n' "$placeholder"
    return 0
  fi
  "$@"
}

# The same, where "not found" is an answer: it gives empty output. Any other error is shown,
# recorded for lookups_failed and returned as 1, so a caller can act on this one lookup.
read_checked() {
  local placeholder="$1"; shift
  if $DRY_RUN; then
    show "$@"
    printf '%s\n' "$placeholder"
    return 0
  fi
  local errf="$WORK/lookup.err" out
  if out="$("$@" 2>"$errf")"; then
    printf '%s\n' "$out"
    return 0
  fi
  grep -qE 'NotFound|not found|does not exist|NoSuch' "$errf" && return 0
  note "warning: lookup failed: $(tr '\n' ' ' < "$errf" | cut -c1-300)"
  : > "$WORK/lookup-failed"
  return 1
}

# As read_checked, but always returns 0: callers check lookups_failed before acting on an empty
# answer.
read_or_empty() { read_checked "$@" || true; }

lookups_failed() { [ -f "$WORK/lookup-failed" ]; }
stop_if_lookups_failed() {
  if lookups_failed; then die "$1"; fi
  return 0
}

# Fails early, with the CLI's own message, when there are no usable AWS credentials.
check_account() {
  local account
  account="$(read_cmd "<account-id>" aws "${R[@]}" sts get-caller-identity --query Account --output text)" \
    || die "no usable AWS credentials (set AWS_PROFILE, or sign in with the AWS CLI)"
  note "Account $account, region $REGION, name $NAME."
  ACCOUNT="$account"
}

empty_none() { case "$1" in None|null) printf '' ;; *) printf '%s' "$1" ;; esac; }
# Field N of a tab-separated line, with None turned into empty.
field() { empty_none "$(printf '%s' "$2" | awk -F'\t' -v n="$1" 'NR == 1 { print $n }')"; }
# The strings of a JSON list printed by the CLI, one per line. JSON output is used where a query
# must see every page at once: text output applies --query to each page separately.
json_strings() { sed -n 's/^[[:space:]]*"\(.*\)",\{0,1\}$/\1/p'; }

require_tools() {
  local t
  for t in "$@"; do command -v "$t" >/dev/null 2>&1 || die "$t is not installed"; done
}

confirm() {
  $YES && return 0
  if $DRY_RUN; then note "(A real run asks here: $1 [y/N])"; return 0; fi
  [ -t 0 ] || die "$1 Pass --yes to go on without a terminal."
  local answer=""
  read -r -p "$1 [y/N] " answer
  case "$answer" in y|Y|yes|YES) return 0 ;; esac
  die "stopped; nothing was changed"
}

# ---------------------------------------------------------------------------------------------
# Lookups

# Prints "<status><TAB><kit tag value>" for the stack, or nothing when there is none.
stack_info() {
  read_or_empty "${1:-}" aws "${R[@]}" cloudformation describe-stacks --stack-name "$NAME" \
    --query "Stacks[0].[StackStatus, Tags[?Key=='$TAG_KEY'].Value | [0]]" --output text
}

stack_output() {
  read_or_empty "$2" aws "${R[@]}" cloudformation describe-stacks --stack-name "$NAME" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}

# The stack's parameters, one "Key<TAB>Value" line each, kept for prev / has_prev.
PREV="$WORK/prev-params"
: > "$PREV"
load_stack_params() {
  read_or_empty "${1:-}" aws "${R[@]}" cloudformation describe-stacks --stack-name "$NAME" \
    --query 'Stacks[0].Parameters[].[ParameterKey,ParameterValue]' --output text > "$PREV"
}
has_prev() { awk -F'\t' -v k="$1" '$1 == k { f = 1 } END { exit f ? 0 : 1 }' "$PREV"; }
prev() { empty_none "$(awk -F'\t' -v k="$1" '$1 == k { print $2; exit }' "$PREV")"; }

# Refuses a stack that exists without the kit's tag: the kit did not create it.
require_kit_stack() {
  local status="$1" tag="$2"
  [ -z "$status" ] || [ "$tag" = "$NAME" ] || $DRY_RUN \
    || die "a stack named $NAME exists in $REGION without the tag $TAG_KEY=$NAME, so the kit will not change or delete it. Choose another --name"
}

secret_id() { printf '%s/%s' "$NAME" "$1"; }

# Prints "<arn><TAB><deleted-date|None><TAB><kit tag value|None>", or nothing when there is none.
secret_state() {
  read_or_empty "" aws "${R[@]}" secretsmanager describe-secret --secret-id "$(secret_id "$1")" \
    --query "[ARN, DeletedDate, Tags[?Key=='$TAG_KEY'].Value | [0]]" --output text
}

# Refuses an existing secret without the kit's tag.
require_kit_secret() {
  local short="$1" state="$2"
  [ -n "$(field 1 "$state")" ] || return 0
  [ "$(field 3 "$state")" = "$NAME" ] \
    || die "the secret $(secret_id "$short") exists without the tag $TAG_KEY=$NAME, so the kit will not use or change it. Tag it, delete it, or choose another --name"
}

# The ARN of a secret that exists and is not scheduled for deletion, or nothing.
live_arn() {
  [ -z "$(field 2 "$1")" ] || return 0
  field 1 "$1"
}

# Stores a value in a secret: creates it, or restores it from scheduled deletion, or puts a new
# version when the value differs from the current one. Prints the ARN. Fails on any error.
store_secret() {
  local short="$1" file="$2" description="$3" state="$4" arn deleted current
  arn="$(field 1 "$state")"
  deleted="$(field 2 "$state")"
  if [ -z "$arn" ]; then
    read_cmd "arn:aws:secretsmanager:$REGION:<account-id>:secret:$(secret_id "$short")-<suffix>" \
      aws "${R[@]}" secretsmanager create-secret --name "$(secret_id "$short")" \
      --description "$description" --tags "Key=$TAG_KEY,Value=$NAME" \
      --secret-string "file://$file" --query ARN --output text || return 1
    return 0
  fi
  if [ -n "$deleted" ]; then
    run aws "${R[@]}" secretsmanager restore-secret --secret-id "$arn" --query ARN --output text >&2 || return 1
  elif ! $DRY_RUN; then
    current="$(aws "${R[@]}" secretsmanager get-secret-value --secret-id "$arn" \
      --query SecretString --output text)" || return 1
    if [ "$current" = "$(cat "$file")" ]; then
      current=""
      note "$(secret_id "$short") already holds this value."
      printf '%s' "$arn"
      return 0
    fi
    current=""
  fi
  run aws "${R[@]}" secretsmanager put-secret-value --secret-id "$arn" \
    --secret-string "file://$file" --query VersionId --output text >&2 || return 1
  printf '%s' "$arn"
}

# A short fingerprint of the current version of each secret the tasks read. It goes into the
# task definition, so any change to a secret, including one made by hand, replaces the tasks.
secret_versions() {
  local arn v all=""
  for arn in "$@"; do
    [ -n "$arn" ] || continue
    v="$(read_cmd "<version-id>" aws "${R[@]}" secretsmanager list-secret-version-ids --secret-id "$arn" \
      --query "Versions[?contains(VersionStages, 'AWSCURRENT')].VersionId" --output text)" || return 1
    v="$(printf '%s' "$v" | tr -s '\t\n ' '   ' | sed 's/^ //; s/ $//')"
    [ -n "$(empty_none "$v")" ] || return 1
    all="$all$arn=$v;"
  done
  printf '%s' "$all" | openssl dgst -sha256 | awk '{ print substr($NF, 1, 16) }'
}

prompt_secret() {
  local label="$1" value=""
  [ -t 0 ] || die "$label is not set and there is no terminal to ask for it"
  read -r -s -p "$label: " value
  echo >&2
  [ -n "$value" ] || die "$label is empty"
  printf '%s' "$value"
}

prompt_plain() {
  local label="$1" value=""
  [ -t 0 ] || die "$label is not set and there is no terminal to ask for it"
  read -r -p "$label: " value
  [ -n "$value" ] || die "$label is empty"
  printf '%s' "$value"
}

ecr_login() {
  local registry="$1"
  show aws "${R[@]}" ecr get-login-password '|' docker login --username AWS --password-stdin "$registry"
  $DRY_RUN && return 0
  aws "${R[@]}" ecr get-login-password | docker login --username AWS --password-stdin "$registry" >/dev/null
}

# Prints "<uri><TAB><arn><TAB><kit tag value|None>" for the kit's repository, or nothing. In a
# dry run, an argument makes the repository look present.
repo_state() {
  local repo arn tag sample=""
  [ -z "${1:-}" ] || sample="$ACCOUNT.dkr.ecr.$REGION.amazonaws.com/$NAME${TAB}arn:aws:ecr:$REGION:$ACCOUNT:repository/$NAME"
  repo="$(read_or_empty "$sample" aws "${R[@]}" ecr describe-repositories --repository-names "$NAME" \
    --query 'repositories[0].[repositoryUri,repositoryArn]' --output text)"
  arn="$(field 2 "$repo")"
  [ -n "$arn" ] || return 0
  tag="$(read_or_empty "$NAME" aws "${R[@]}" ecr list-tags-for-resource --resource-arn "$arn" \
    --query "tags[?Key=='$TAG_KEY'].Value | [0]" --output text)"
  printf '%s\t%s\t%s\n' "$(field 1 "$repo")" "$arn" "$(empty_none "$tag")"
}

wait_service() {
  local i
  for i in 1 2 3; do
    if run aws "${R[@]}" ecs wait services-stable --cluster "$NAME" --services "$NAME"; then return 0; fi
    note "The service is not stable yet (check $i of 3)."
  done
  return 1
}

# ---------------------------------------------------------------------------------------------
# up

# Fills each setting from the command line, else from the existing stack, else the default.
pick() {
  local var="$1" key="$2" opt="$3" def="$4"
  given "$opt" && return 0
  if [ -n "$key" ] && has_prev "$key"; then printf -v "$var" '%s' "$(prev "$key")"; else printf -v "$var" '%s' "$def"; fi
}

AUDIT_URL_PLACEHOLDER="https://ingest.<region>.sentinelone.net"

# The audit trail settings. A stack deployed before these settings existed has none of them, so
# the defaults apply: the AI SIEM copy on, fail mode open, the write-once copy off.
resolve_audit_settings() {
  pick AUDIT_SIEM AuditSiem auditsiem true
  pick AUDIT_FAIL AuditFailMode auditfail open
  pick AUDIT_BUFFER AuditWormBufferSeconds wormbuffer 300

  # Ingest URL: --audit-hec-url, else MCP_AUDIT_HEC_URL, else the stack's, else S1_HEC_INGEST_URL,
  # else asked for. It is kept while the AI SIEM copy is off, so turning it on again reuses it.
  if ! given auditurl; then
    if [ -n "$AUDIT_URL_ENV" ]; then AUDIT_URL="$AUDIT_URL_ENV"; else AUDIT_URL="$(prev AuditHecUrl)"; fi
    if [ -z "$AUDIT_URL" ]; then
      AUDIT_URL="$AUDIT_URL_S1"
    elif [ -z "$AUDIT_URL_ENV" ] && [ -n "$AUDIT_URL_S1" ] && [ "${AUDIT_URL_S1%/}" != "$AUDIT_URL" ]; then
      note "S1_HEC_INGEST_URL is ignored: the audit trail keeps the stack's ingest URL. Use MCP_AUDIT_HEC_URL or --audit-hec-url to change it."
    fi
  fi
  AUDIT_URL="${AUDIT_URL%/}"
  if [ "$AUDIT_SIEM" = true ] && [ -z "$AUDIT_URL" ]; then
    if $DRY_RUN; then
      AUDIT_URL="$AUDIT_URL_PLACEHOLDER"
    else
      AUDIT_URL="$(prompt_plain "AI SIEM ingest URL for the audit trail, MCP_AUDIT_HEC_URL (https://ingest.<region>.sentinelone.net; --no-audit-siem turns the AI SIEM copy off)")"
      AUDIT_URL="${AUDIT_URL%/}"
    fi
  fi

  # Write-once copy: --audit-worm-days N turns it on for N days and 0 turns it off; otherwise the
  # stack's setting stays. The days are kept while it is off. Once in compliance mode a bucket
  # stays there, because its existing records cannot leave it anyway. Turning the copy off and on
  # again starts a new bucket, in governance mode unless --audit-worm-lock is given again.
  AUDIT_WORM="$(prev AuditWorm)"
  [ -n "$AUDIT_WORM" ] || AUDIT_WORM=none
  if has_prev AuditWormDays; then AUDIT_DAYS="$(prev AuditWormDays)"; else AUDIT_DAYS=365; fi
  if given wormdays; then
    if [ "$AUDIT_WORM_DAYS" = 0 ]; then
      [ "$AUDIT_WORM" != COMPLIANCE ] || $AUDIT_WORM_LOCK \
        || note "The compliance-mode bucket is kept. Turning the copy on again starts a new bucket in governance mode; add --audit-worm-lock then to lock it too."
      AUDIT_WORM=none
    else
      AUDIT_DAYS="$AUDIT_WORM_DAYS"
      [ "$AUDIT_WORM" != none ] || AUDIT_WORM=GOVERNANCE
    fi
  fi
  if $AUDIT_WORM_LOCK; then
    [ "$AUDIT_WORM" != none ] || die "--audit-worm-lock needs the write-once copy: add --audit-worm-days N"
    AUDIT_WORM=COMPLIANCE
  fi

  # The explicit Block Public Access call on the copy's bucket. A new S3 bucket blocks public
  # access already; some organisations require the call, and some service control policies deny
  # it. A stack whose copy was made before this setting existed made the call, so it keeps it.
  if ! given wormbpa; then
    if has_prev AuditWormBlockPublicAccess; then AUDIT_BPA="$(prev AuditWormBlockPublicAccess)"
    elif has_prev AuditWorm && [ "$(prev AuditWorm)" != none ]; then AUDIT_BPA=true
    else AUDIT_BPA=false; fi
  fi
}

validate_audit_settings() {
  case "$AUDIT_SIEM" in true|false) ;; *) die "the stack's AuditSiem setting is not true or false" ;; esac
  case "$AUDIT_FAIL" in open|closed-write|closed-all) ;; *) die "--audit-fail-mode is open, closed-write or closed-all" ;; esac
  # The server refuses to start with a closed fail mode and no AI SIEM copy: nothing else can
  # acknowledge a record.
  [ "$AUDIT_FAIL" = open ] || [ "$AUDIT_SIEM" = true ] \
    || die "--audit-fail-mode $AUDIT_FAIL needs the AI SIEM copy: drop --no-audit-siem, or add --audit-fail-mode open"
  case "$AUDIT_WORM" in none|GOVERNANCE|COMPLIANCE) ;; *) die "the stack's AuditWorm setting is not none, GOVERNANCE or COMPLIANCE" ;; esac
  case "$AUDIT_BPA" in true|false) ;; *) die "the stack's AuditWormBlockPublicAccess setting is not true or false" ;; esac
  if given wormdays; then
    { [[ "$AUDIT_WORM_DAYS" =~ ^(0|[1-9][0-9]{0,4})$ ]] && [ "$AUDIT_WORM_DAYS" -le 36500 ]; } \
      || die "--audit-worm-days is 0 (off) or 1 to 36500"
  fi
  { [[ "$AUDIT_DAYS" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$AUDIT_DAYS" -le 36500 ]; } \
    || die "--audit-worm-days is 0 (off) or 1 to 36500"
  { [[ "$AUDIT_BUFFER" =~ ^[0-9]{2,3}$ ]] && [ "$AUDIT_BUFFER" -ge 60 ] && [ "$AUDIT_BUFFER" -le 900 ]; } \
    || die "--audit-worm-buffer-seconds is 60 to 900"
  # A host and an optional port only: no path, query, user name or line break. The message does
  # not repeat the value.
  if [ -n "$AUDIT_URL" ] && [ "$AUDIT_URL" != "$AUDIT_URL_PLACEHOLDER" ]; then
    [[ "$AUDIT_URL" =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]] \
      || die "the audit ingest URL (--audit-hec-url, MCP_AUDIT_HEC_URL or S1_HEC_INGEST_URL) must be https://<host> with no path, for example https://ingest.<region>.sentinelone.net"
  fi
}

resolve_settings() {
  pick DOMAIN DomainName domain ""
  DOMAIN="$(normalize_domain "$DOMAIN")"
  pick ZONE_ID HostedZoneId zone ""
  pick CERT_ARN CertificateArn cert ""
  pick SCHEME Scheme scheme internet-facing
  pick ALLOWED_CIDR AllowedCidr cidr 0.0.0.0/0
  pick MAX_REPLICAS MaxReplicas replicas 3
  pick RO_ROOTFS ReadonlyRootFilesystem rootfs false
  pick LOG_DAYS LogRetentionDays logdays 30
  pick AUTH AuthMode auth bearer
  # The stack's Entra settings count only when it already runs with Entra ID.
  local e=""
  [ "$(prev AuthMode)" != entra ] || e=Entra
  pick ENTRA_TENANT_ID "${e:+${e}TenantId}" tenant ""
  pick ENTRA_AUDIENCE "${e:+${e}Audience}" audience ""
  pick ENTRA_CLIENT_IDS "${e:+${e}AllowedClientIds}" clients ""
  pick ENTRA_ROLES "${e:+${e}RequiredRoles}" roles ""
  pick ENTRA_WRITE_ROLES "${e:+${e}WriteRoles}" writeroles ""
  # With app roles and no pinned calling apps the role is what admits a caller, so no scope is
  # required by default.
  local default_scopes=mcp.access
  if [ -n "$ENTRA_ROLES" ] && [ -z "$ENTRA_CLIENT_IDS" ]; then default_scopes=""; fi
  pick ENTRA_SCOPES "${e:+${e}RequiredScopes}" scopes "$default_scopes"
  # The same for Okta.
  local o=""
  [ "$(prev AuthMode)" != okta ] || o=Okta
  pick OKTA_ISSUER "${o:+${o}Issuer}" oktaissuer ""
  pick OKTA_AUDIENCE "${o:+${o}Audience}" oktaaudience ""
  pick OKTA_SCOPES "${o:+${o}RequiredScopes}" oktascopes mcp.access
  pick OKTA_CLIENT_IDS "${o:+${o}AllowedClientIds}" oktaclients ""
  pick OKTA_GROUPS_CLAIM "${o:+${o}GroupsClaim}" oktaclaim groups
  pick OKTA_READ_GROUPS "${o:+${o}ReadGroups}" oktaread ""
  pick OKTA_WRITE_GROUPS "${o:+${o}WriteGroups}" oktawrite ""
  pick READ_ONLY ReadOnly readonly true
  pick SKILL_SCRIPTS SkillScripts skills true
  pick TOOL_ALLOWLIST ToolAllowlist tools ""
  pick SCOPE S1Scope scope ""
  resolve_audit_settings

  local variant
  variant="$(prev ImageVariant)"
  if ! given size; then
    if has_prev ContainerSize; then SIZE="$(prev ContainerSize)"; else SIZE=small; fi
  fi
  if ! given image && ! $BUILD && [ "$variant" = external ]; then
    IMAGE="$(prev Image)"
    note "Keeping the image the stack runs ($IMAGE). Pass --build to build from this checkout instead."
  fi
}

validate_settings() {
  [ -n "$DOMAIN" ] || die "up needs --domain (the host name clients will use)"
  check_domain "$DOMAIN"
  [ -n "$ZONE_ID" ] || [ -n "$CERT_ARN" ] || die "up needs --hosted-zone-id, or --certificate-arn with your own DNS"
  case "$SCHEME" in internet-facing|internal) ;; *) die "--scheme is internet-facing or internal" ;; esac
  case "$AUTH" in bearer|entra|okta) ;; *) die "--auth is bearer, entra or okta" ;; esac
  # An option of another sign-in mode would be ignored, and with it the limit it asks for.
  local key
  if [ "$AUTH" != entra ]; then
    for key in tenant audience scopes clients roles writeroles; do
      ! given "$key" || die "the --entra- options need --auth entra (this run uses --auth $AUTH)"
    done
  fi
  if [ "$AUTH" != okta ]; then
    for key in oktaissuer oktaaudience oktascopes oktaclients oktaclaim oktaread oktawrite; do
      ! given "$key" || die "the --okta- options need --auth okta (this run uses --auth $AUTH)"
    done
  fi
  case "$READ_ONLY" in true|false) ;; *) die "--read-only is true or false" ;; esac
  case "$SIZE" in small|medium) ;; *) die "--size is small or medium" ;; esac
  case "$LOG_DAYS" in 1|3|5|7|14|30|60|90|120|150|180|365) ;; *) die "--log-retention-days is one of 1 3 5 7 14 30 60 90 120 150 180 365" ;; esac
  [[ "$MAX_REPLICAS" =~ ^([1-9]|10)$ ]] || die "--max-replicas is 1 to 10"
  [[ "$ALLOWED_CIDR" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$ ]] || die "--allowed-cidr must be an IPv4 CIDR"
  [ -z "$IMAGE" ] || [[ "$IMAGE" =~ ^.+@sha256:[a-f0-9]{64}$ ]] || die "--image must be pinned by digest (...@sha256:<64 hex digits>)"
  if [ "$AUTH" = entra ]; then
    [ -n "$ENTRA_TENANT_ID" ] && [ -n "$ENTRA_AUDIENCE" ] || die "--auth entra needs --entra-tenant-id and --entra-audience"
    [[ "$ENTRA_TENANT_ID" =~ ^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$ ]] \
      || die "--entra-tenant-id is the directory id, a GUID (not a domain name)"
    [ -n "$ENTRA_CLIENT_IDS" ] || [ -n "$ENTRA_ROLES" ] || die "--auth entra needs --entra-client-ids or --entra-roles"
    [ -n "$ENTRA_SCOPES" ] || [ -n "$ENTRA_ROLES" ] || die "--auth entra needs --entra-scopes or --entra-roles"
  fi
  if [ "$AUTH" = okta ]; then
    [ -n "$OKTA_ISSUER" ] && [ -n "$OKTA_AUDIENCE" ] || die "--auth okta needs --okta-issuer and --okta-audience"
    [[ "$OKTA_ISSUER" =~ ^https://[[:lower:][:digit:].-]+/oauth2/[A-Za-z0-9_-]+$ ]] \
      || die "--okta-issuer is a custom authorization server: https://<okta domain>/oauth2/<id>, with the domain in lower case"
    [ -n "$OKTA_SCOPES" ] || die "--auth okta needs --okta-scopes"
    [ -n "$OKTA_CLIENT_IDS" ] || [ -n "$OKTA_READ_GROUPS" ] || die "--auth okta needs --okta-client-ids or --okta-read-groups"
    [ "$READ_ONLY" = true ] || [ -n "$OKTA_WRITE_GROUPS" ] || die "--auth okta with --read-only false needs --okta-write-groups"
  fi
  validate_audit_settings
}

# Settings that decide who can reach the server, what it may do, or what is recorded about it:
# changing one on a running deployment asks first.
SECURITY_KEYS="Scheme AllowedCidr AuthMode ReadOnly SkillScripts ToolAllowlist EntraTenantId EntraAudience EntraRequiredScopes EntraAllowedClientIds EntraRequiredRoles EntraWriteRoles OktaIssuer OktaAudience OktaRequiredScopes OktaAllowedClientIds OktaGroupsClaim OktaReadGroups OktaWriteGroups AuditSiem AuditHecUrl AuditFailMode AuditWorm AuditWormDays AuditWormBlockPublicAccess"

show_changes() {
  local line key new old header=false risky=""
  [ -s "$PREV" ] || return 0
  for line in "$@"; do
    key="${line%%=*}"; new="${line#*=}"
    # A setting the deployed stack does not have yet (it came with a later kit) is listed, and
    # needs no confirmation: before, the server had no such setting at all.
    if ! has_prev "$key"; then
      if ! $header; then note "Changes to the deployed settings:"; header=true; fi
      note "  $key: (not set before) -> ${new:-(empty)}"
      continue
    fi
    old="$(prev "$key")"
    [ "$old" != "$new" ] || continue
    if ! $header; then note "Changes to the deployed settings:"; header=true; fi
    note "  $key: ${old:-(empty)} -> ${new:-(empty)}"
    case " $SECURITY_KEYS " in *" $key "*) risky="$risky $key" ;; esac
  done
  $header || note "No change to the deployed settings."
  risky="${risky# }"
  [ -z "$risky" ] || confirm "This changes who can reach the server, what it may do or what is recorded about it (${risky// /, }). Go on?"
}

# For a change that cannot be undone: the user types the kit name. --yes answers it.
confirm_name() {
  $YES && return 0
  if $DRY_RUN; then note "(A real run asks here to type the name $NAME: $1)"; return 0; fi
  [ -t 0 ] || die "$1 Pass --yes to go on without a terminal."
  note "$1"
  local answer=""
  read -r -p "Type the name ($NAME) to go on: " answer
  [ "$answer" = "$NAME" ] || die "stopped; nothing was changed"
}

cmd_up() {
  [ -f "$TEMPLATE" ] || die "template not found: $TEMPLATE"
  require_tools aws openssl

  local info status tag
  check_account
  info="$(stack_info "")"
  status="$(field 1 "$info")"; tag="$(field 2 "$info")"
  stop_if_lookups_failed "could not read the stack $NAME; nothing was changed"
  require_kit_stack "$status" "$tag"
  if [ -n "$status" ]; then
    load_stack_params
    stop_if_lookups_failed "could not read the settings of stack $NAME; nothing was changed"
  fi

  local recreate=false
  case "$status" in
    ''|CREATE_COMPLETE|UPDATE_COMPLETE|UPDATE_ROLLBACK_COMPLETE|IMPORT_COMPLETE|IMPORT_ROLLBACK_COMPLETE) ;;
    ROLLBACK_COMPLETE|REVIEW_IN_PROGRESS) recreate=true ;;
    UPDATE_ROLLBACK_FAILED)
      die "stack $NAME is in UPDATE_ROLLBACK_FAILED. Fix the cause in its events, run 'aws cloudformation continue-update-rollback --stack-name $NAME --region $REGION', wait for UPDATE_ROLLBACK_COMPLETE, then run up again" ;;
    *_IN_PROGRESS) die "stack $NAME is busy ($status). Wait for it to finish, then run up again" ;;
    *) die "stack $NAME is in $status. Run '$0 down' first, then up again" ;;
  esac

  resolve_settings
  validate_settings
  [ -n "$IMAGE" ] || require_tools docker

  # The certificate and the alias record need the public zone that serves the host name. An
  # account can also hold a private zone of the same name, which would never validate.
  if [ -n "$ZONE_ID" ]; then
    local zone zname
    zone="$(read_cmd "${DOMAIN#*.}.${TAB}False" aws "${R[@]}" route53 get-hosted-zone --id "$ZONE_ID" \
      --query '[HostedZone.Name, HostedZone.Config.PrivateZone]' --output text)" \
      || die "could not read the hosted zone $ZONE_ID; nothing was changed"
    zname="$(field 1 "$zone" | tr '[:upper:]' '[:lower:]')"
    [ "$(field 2 "$zone")" = False ] \
      || die "the hosted zone $ZONE_ID is private. Give the public zone for $DOMAIN (see the README for the lookup); nothing was changed"
    case "$DOMAIN." in "$zname"|*".$zname") ;; *) die "$DOMAIN is not in the hosted zone $ZONE_ID ($zname); nothing was changed" ;; esac
  fi

  local settings=(
    "DomainName=$DOMAIN" "HostedZoneId=$ZONE_ID" "CertificateArn=$CERT_ARN"
    "Scheme=$SCHEME" "AllowedCidr=$ALLOWED_CIDR" "ContainerSize=$SIZE" "MaxReplicas=$MAX_REPLICAS"
    "ReadonlyRootFilesystem=$RO_ROOTFS" "LogRetentionDays=$LOG_DAYS" "S1Scope=$SCOPE"
    "AuthMode=$AUTH" "EntraTenantId=$ENTRA_TENANT_ID" "EntraAudience=$ENTRA_AUDIENCE"
    "EntraRequiredScopes=$ENTRA_SCOPES" "EntraAllowedClientIds=$ENTRA_CLIENT_IDS"
    "EntraRequiredRoles=$ENTRA_ROLES" "EntraWriteRoles=$ENTRA_WRITE_ROLES"
    "OktaIssuer=$OKTA_ISSUER" "OktaAudience=$OKTA_AUDIENCE" "OktaRequiredScopes=$OKTA_SCOPES"
    "OktaAllowedClientIds=$OKTA_CLIENT_IDS" "OktaGroupsClaim=$OKTA_GROUPS_CLAIM"
    "OktaReadGroups=$OKTA_READ_GROUPS" "OktaWriteGroups=$OKTA_WRITE_GROUPS" "ReadOnly=$READ_ONLY" "SkillScripts=$SKILL_SCRIPTS"
    "ToolAllowlist=$TOOL_ALLOWLIST" "AuditSiem=$AUDIT_SIEM" "AuditHecUrl=$AUDIT_URL"
    "AuditFailMode=$AUDIT_FAIL" "AuditWorm=$AUDIT_WORM" "AuditWormDays=$AUDIT_DAYS"
    "AuditWormBufferSeconds=$AUDIT_BUFFER" "AuditWormBlockPublicAccess=$AUDIT_BPA"
  )
  show_changes "${settings[@]}"
  if [ "$AUDIT_WORM" = COMPLIANCE ] && [ "$(prev AuditWorm)" != COMPLIANCE ]; then
    confirm_name "Compliance mode for the write-once copy of the audit trail: every record it receives after this is kept for $AUDIT_DAYS days, and nobody, including the account root user, can delete it, or the bucket, before then. This cannot be undone. Records already in the copy keep governance mode until they expire."
  fi

  # Secrets: look every one up first, and stop on any failed lookup, so a lookup error is never
  # read as "no secret" (which would replace the API key or the console credentials).
  local url_state token_state bearer_state="" vt_state shodan_state audit_state=""
  url_state="$(secret_state s1-console-url)"
  token_state="$(secret_state s1-console-api-token)"
  [ "$AUTH" != bearer ] || bearer_state="$(secret_state mcp-bearer-tokens)"
  vt_state="$(secret_state virustotal-api-key)"
  shodan_state="$(secret_state shodan-api-key)"
  [ "$AUDIT_SIEM" != true ] || audit_state="$(secret_state audit-hec-token)"
  stop_if_lookups_failed "could not read the secrets in Secrets Manager; nothing was changed"
  require_kit_secret s1-console-url "$url_state"
  require_kit_secret s1-console-api-token "$token_state"
  require_kit_secret mcp-bearer-tokens "$bearer_state"
  require_kit_secret virustotal-api-key "$vt_state"
  require_kit_secret shodan-api-key "$shodan_state"
  require_kit_secret audit-hec-token "$audit_state"

  # The audit trail's Log Write Key: MCP_AUDIT_HEC_TOKEN, else the stored one, else S1_HEC_TOKEN,
  # else asked for. S1_HEC_TOKEN never replaces a stored key: that would hand the audit trail to
  # the ingest tools' key. It is read here, before anything changes, so a missing key stops up
  # with nothing changed.
  local audit_key=""
  if [ "$AUDIT_SIEM" = true ]; then
    audit_key="$AUDIT_KEY_IN"
    if [ -z "$audit_key" ] && [ -n "$(live_arn "$audit_state")" ]; then
      [ -z "$AUDIT_KEY_S1" ] \
        || note "S1_HEC_TOKEN is ignored: the audit trail keeps its stored key. Use MCP_AUDIT_HEC_TOKEN to replace it."
    elif [ -z "$audit_key" ]; then
      audit_key="$AUDIT_KEY_S1"
      if [ -n "$audit_key" ]; then
        note "The audit trail uses the key in S1_HEC_TOKEN. A Log Write Key of its own, minted in a site that holds nothing else, keeps the ingest tools from writing where the audit records land."
      elif $DRY_RUN; then audit_key="dry-run-hec-key"
      else audit_key="$(prompt_secret "AI SIEM Log Write Key for the audit trail, MCP_AUDIT_HEC_TOKEN (input hidden; --no-audit-siem turns the AI SIEM copy off)")"; fi
    fi
    if [ -n "$audit_key" ] && [ "$audit_key" != dry-run-hec-key ]; then
      add_mask "$audit_key"
      case "$audit_key" in *[[:space:]]*) die "the audit Log Write Key contains a space or a line break" ;; esac
      [ "${#audit_key}" -ge 16 ] || die "the audit Log Write Key is shorter than 16 characters"
    fi
  fi

  # Registry: the kit's own repository, created here and tagged; an untagged one is refused.
  local repo="" repo_uri="" repo_arn="" repo_tag=""
  repo="$(repo_state)"
  stop_if_lookups_failed "could not read the ECR repository $NAME; nothing was changed"
  repo_uri="$(field 1 "$repo")"; repo_arn="$(field 2 "$repo")"; repo_tag="$(field 3 "$repo")"
  if [ -n "$repo_arn" ] && [ "$repo_tag" != "$NAME" ]; then
    if [ -z "$IMAGE" ] || [[ "$IMAGE" == "$repo_uri@"* ]]; then
      die "the ECR repository $NAME exists without the tag $TAG_KEY=$NAME, so the kit will not push to it or use it. Tag it, or choose another --name"
    fi
    repo_uri=""; repo_arn=""
  fi

  # Every lookup and check passed: from here on the script makes changes.
  if $recreate; then
    note "Stack $NAME is in $status: a first deployment that did not complete. It holds no resources."
    note "The secrets and the repository are kept; only the stack is deleted, and up then starts again."
    confirm "Delete the stack $NAME and deploy it again?"
    run aws "${R[@]}" cloudformation delete-stack --stack-name "$NAME" || die "could not delete the stack $NAME"
    run aws "${R[@]}" cloudformation wait stack-delete-complete --stack-name "$NAME" \
      || die "the stack $NAME did not delete; see its events in the CloudFormation console"
  fi

  local url_arn token_arn bearer_arn="" vt_arn shodan_arn value file
  url_arn="$(live_arn "$url_state")"
  if [ -n "${S1_CONSOLE_URL:-}" ] || [ -z "$url_arn" ]; then
    value="${S1_CONSOLE_URL:-}"
    if [ -z "$value" ]; then
      if $DRY_RUN; then value="https://<console>.sentinelone.net"; else value="$(prompt_plain "S1 console URL (https://<name>.sentinelone.net)")"; fi
    fi
    [[ "$value" =~ ^https://[^/[:space:]]+/?$ ]] || $DRY_RUN || die "S1_CONSOLE_URL must be https://<name>.sentinelone.net"
    add_mask "$value"
    file="$(secret_file console-url "${value%/}")"
    url_arn="$(store_secret s1-console-url "$file" "SentinelOne console URL for $NAME" "$url_state")" \
      || die "could not store $(secret_id s1-console-url)"
  fi

  token_arn="$(live_arn "$token_state")"
  if [ -n "${S1_CONSOLE_API_TOKEN:-}" ] || [ -z "$token_arn" ]; then
    value="${S1_CONSOLE_API_TOKEN:-}"
    if [ -z "$value" ]; then
      if $DRY_RUN; then value="dry-run-token"; else value="$(prompt_secret "S1 console API token (input hidden)")"; fi
    fi
    add_mask "$value"
    file="$(secret_file console-token "$value")"
    token_arn="$(store_secret s1-console-api-token "$file" "SentinelOne console API token for $NAME" "$token_state")" \
      || die "could not store $(secret_id s1-console-api-token)"
  fi

  if [ "$AUTH" = bearer ]; then
    bearer_arn="$(live_arn "$bearer_state")"
    if [ -z "$bearer_arn" ] || $ROTATE_KEY; then
      value="$(openssl rand -hex 32)"
      add_mask "$value"
      file="$(secret_file bearer "$value")"
      bearer_arn="$(store_secret mcp-bearer-tokens "$file" "API key(s) callers send to $NAME" "$bearer_state")" \
        || die "could not store $(secret_id mcp-bearer-tokens)"
      note "A new API key is stored in Secrets Manager. Print it with: $0 key"
    fi
  fi

  vt_arn="$(live_arn "$vt_state")"
  if [ -n "${VIRUSTOTAL_API_KEY:-}" ]; then
    add_mask "$VIRUSTOTAL_API_KEY"
    file="$(secret_file vt "$VIRUSTOTAL_API_KEY")"
    vt_arn="$(store_secret virustotal-api-key "$file" "VirusTotal API key for $NAME" "$vt_state")" \
      || die "could not store $(secret_id virustotal-api-key)"
  fi
  shodan_arn="$(live_arn "$shodan_state")"
  if [ -n "${SHODAN_API_KEY:-}" ]; then
    add_mask "$SHODAN_API_KEY"
    file="$(secret_file shodan "$SHODAN_API_KEY")"
    shodan_arn="$(store_secret shodan-api-key "$file" "Shodan API key for $NAME" "$shodan_state")" \
      || die "could not store $(secret_id shodan-api-key)"
  fi

  # With the AI SIEM copy off the secret is left as it is and the task does not read it.
  local audit_arn=""
  if [ "$AUDIT_SIEM" = true ]; then
    audit_arn="$(live_arn "$audit_state")"
    if [ -n "$audit_key" ]; then
      file="$(secret_file audit-hec "$audit_key")"
      audit_arn="$(store_secret audit-hec-token "$file" "AI SIEM Log Write Key for the $NAME audit trail" "$audit_state")" \
        || die "could not store $(secret_id audit-hec-token)"
    fi
  fi

  local versions
  versions="$(secret_versions "$url_arn" "$token_arn" "$bearer_arn" "$vt_arn" "$shodan_arn" "$audit_arn")" \
    || die "could not read the current secret versions"

  # Image: build for linux/amd64, push, deploy by digest.
  local image_repo_arn="" variant=external
  if [ -z "$IMAGE" ]; then
    if [ -z "$repo_arn" ]; then
      repo="$(read_cmd "$ACCOUNT.dkr.ecr.$REGION.amazonaws.com/$NAME${TAB}arn:aws:ecr:$REGION:$ACCOUNT:repository/$NAME" \
        aws "${R[@]}" ecr create-repository --repository-name "$NAME" \
        --image-scanning-configuration scanOnPush=true --image-tag-mutability MUTABLE \
        --tags "Key=$TAG_KEY,Value=$NAME" \
        --query 'repository.[repositoryUri,repositoryArn]' --output text)" || die "could not create the ECR repository $NAME"
      repo_uri="$(field 1 "$repo")"; repo_arn="$(field 2 "$repo")"
    fi
    # Each build moves the version tag and leaves the previous image untagged: keep the last ten.
    local policy="$WORK/ecr-lifecycle.json"
    printf '%s\n' '{"rules":[{"rulePriority":1,"description":"Keep the ten most recent untagged images","selection":{"tagStatus":"untagged","countType":"imageCountMoreThan","countNumber":10},"action":{"type":"expire"}}]}' > "$policy"
    run aws "${R[@]}" ecr put-lifecycle-policy --repository-name "$NAME" \
      --lifecycle-policy-text "file://$policy" --query repositoryName --output text >/dev/null \
      || die "could not set the lifecycle policy on the ECR repository $NAME"

    local version tag digest vcs_ref arg bargs=()
    find_source_root
    version="$(source_version)"
    tag="$version"
    variant=default
    vcs_ref="$(git -C "$SRC_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
    while IFS= read -r arg; do bargs+=(--build-arg "$arg"); done <<EOF
$(build_args "$version" "$vcs_ref")
EOF
    STAGE="$WORK/build-context"
    mkdir "$STAGE"
    stage_build_context "$STAGE"
    ecr_login "${repo_uri%%/*}"
    run docker buildx build --platform linux/amd64 -f "$STAGE/$DOCKER_DIR/Dockerfile" \
      "${bargs[@]}" --provenance=false -t "$repo_uri:$tag" --push "$STAGE" \
      || die "the image build or push failed (see the error above)"
    digest="$(read_cmd "sha256:<digest>" aws "${R[@]}" ecr describe-images --repository-name "$NAME" \
      --image-ids "imageTag=$tag" --query 'imageDetails[0].imageDigest' --output text)" \
      || die "could not read the digest of $repo_uri:$tag"
    [[ "$digest" == sha256:* ]] || $DRY_RUN || die "could not read the digest of $repo_uri:$tag"
    IMAGE="$repo_uri@$digest"
    image_repo_arn="$repo_arn"
  elif [ -n "$repo_uri" ] && [[ "$IMAGE" == "$repo_uri@"* ]]; then
    image_repo_arn="$repo_arn"
  else
    note "The image is not in this kit's ECR repository, so the task gets no ECR pull permission: it must be public."
  fi
  note "Image: $IMAGE"

  # Stack. A change to any secret's version changes the task definition, which replaces the tasks.
  local params=(
    "Name=$NAME" "Image=$IMAGE" "ImageRepositoryArn=$image_repo_arn" "ImageVariant=$variant"
    "CpuArchitecture=X86_64" "ConsoleUrlSecretArn=$url_arn" "ConsoleTokenSecretArn=$token_arn"
    "BearerSecretArn=$bearer_arn" "VirusTotalSecretArn=$vt_arn" "ShodanSecretArn=$shodan_arn"
    "AuditHecTokenSecretArn=$audit_arn" "SecretVersions=$versions" "${settings[@]}"
  )
  note "Deploying stack $NAME. A new certificate waits for DNS validation, which can take several minutes."
  run aws "${R[@]}" cloudformation deploy --template-file "$TEMPLATE" --stack-name "$NAME" \
    --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset --tags "$TAG_KEY=$NAME" \
    --parameter-overrides "${params[@]}"

  wait_service || die "the service did not become stable. See the log group /ecs/$NAME and the ECS service events"

  local mcp_url lb_dns
  mcp_url="$(stack_output McpUrl "https://$DOMAIN/mcp")"
  lb_dns="$(stack_output LoadBalancerDnsName "<load-balancer-dns-name>")"
  echo
  echo "MCP URL: $mcp_url"
  if [ -z "$ZONE_ID" ]; then
    echo "Point $DOMAIN at $lb_dns (CNAME, or an alias record in Route 53) before clients connect."
  fi
  if [ "$AUTH" = bearer ]; then echo "API key: $0 key --name $NAME --region $REGION"; fi
  echo "Checks:  $0 status --name $NAME --region $REGION"
  if [ "$AUDIT_SIEM" = true ]; then
    echo "Audit:   AI SIEM, dataSource.name='SelfHosted SecOps MCP Audit Logs' (status shows whether records are arriving)"
  else
    echo "Audit:   the task log /ecs/$NAME only (--audit-siem sends it to AI SIEM)"
  fi
  if [ "$AUDIT_WORM" != none ]; then
    local bucket
    bucket="$(empty_none "$(stack_output AuditWormBucket "<bucket>")")"
    echo "Write-once copy: s3://${bucket:-<not found>} ($AUDIT_WORM mode, $AUDIT_DAYS days)"
  fi
}

# ---------------------------------------------------------------------------------------------
# key

cmd_key() {
  require_tools aws
  check_account
  local arn
  arn="$(live_arn "$(secret_state mcp-bearer-tokens)")"
  stop_if_lookups_failed "could not read $(secret_id mcp-bearer-tokens)"
  $DRY_RUN || [ -n "$arn" ] || die "no API key secret $(secret_id mcp-bearer-tokens) in $REGION (is the kit deployed with --auth bearer?)"
  note "API key for $NAME (keep it private):"
  run aws "${R[@]}" secretsmanager get-secret-value --secret-id "$(secret_id mcp-bearer-tokens)" \
    --query SecretString --output text
}

# ---------------------------------------------------------------------------------------------
# status: the four reverse-proxy checks (README.md, Check it). The URL is always https.

# The audit trail, for information: each running task's latest "audit sink:" line from its own
# log stream, and the AI SIEM query that proves the records arrive. A Log Write Key minted for
# another site can be answered with success while its records are dropped, so the query is the
# proof, not the line. With the write-once copy, Firehose's delivery errors of the last day.
# Reads the stack's settings, which cmd_status loads first.
audit_status() {
  local siem worm since lines tasks task id last bucket errors
  siem="$(prev AuditSiem)"; worm="$(prev AuditWorm)"
  since=$(( ($(date +%s) - 7 * 86400) * 1000 ))
  if [ "$siem" = true ]; then
    # Each task writes to its own stream, mcp/mcp/<task id>: keep the latest line of each.
    lines="$(read_or_empty "mcp/mcp/<task-id>${TAB}[s1-secops-mcp-http] audit sink: healthy" \
      aws "${R[@]}" logs filter-log-events --log-group-name "/ecs/$NAME" --start-time "$since" \
      --filter-pattern '"audit sink:"' --query 'events[].[logStreamName,message]' --output text \
      | awk -F'\t' 'NF >= 2 { s = $1; m = $2; for (i = 3; i <= NF; i++) m = m "\t" $i; last[s] = m; if (!(s in seen)) { seen[s] = 1; order[++n] = s } }
                    END { for (i = 1; i <= n; i++) print order[i] "\t" last[order[i]] }')"
    tasks="$(read_or_empty "arn:aws:ecs:$REGION:<account-id>:task/$NAME/<task-id>" aws "${R[@]}" ecs list-tasks \
      --cluster "$NAME" --service-name "$NAME" --desired-status RUNNING --query 'taskArns[]' --output text \
      | tr '\t' '\n' | sed '/^None$/d; /^$/d')"
    if [ -n "$tasks" ]; then
      for task in $tasks; do
        id="${task##*/}"
        last="$(printf '%s\n' "$lines" | awk -F'\t' -v s="mcp/mcp/$id" '$1 == s { sub(/^[^\t]*\t/, ""); print; exit }')"
        if [ -n "$last" ]; then echo "INFO audit trail, task $id, latest AI SIEM sink state: ${last#\[s1-secops-mcp-http\] }"
        else echo "INFO audit trail, task $id: no 'audit sink:' line in the last 7 days (the server writes 'healthy' once, when it first reaches AI SIEM or recovers, and 'unhealthy' every minute while it cannot)"; fi
      done
    elif [ -n "$lines" ]; then
      # No running task found: show every stream's latest line, which may be from stopped tasks.
      echo "INFO audit trail: no running task found; latest AI SIEM sink state per log stream, which may be from stopped tasks:"
      printf '%s\n' "$lines" | while IFS="$TAB" read -r task last; do echo "     $task: ${last#\[s1-secops-mcp-http\] }"; done
    else
      echo "INFO audit trail: no running task and no 'audit sink:' line in /ecs/$NAME in the last 7 days"
    fi
    echo "INFO to prove the records arrive, run this in AI SIEM, in the site that owns the Log Write Key:"
    echo "     dataSource.name='SelfHosted SecOps MCP Audit Logs' tag != 'logVolume' | group n=count() by metadata.uid | group records=count()"
  elif [ "$siem" = false ]; then
    echo "INFO audit trail: AI SIEM copy off; the records are in the task log /ecs/$NAME only"
  fi
  if [ -n "$worm" ] && [ "$worm" != none ]; then
    bucket="$(empty_none "$(stack_output AuditWormBucket "<bucket>")")"
    echo "INFO write-once copy: s3://${bucket:-<not found>} ($worm mode, $(prev AuditWormDays) days)"
    # Firehose retries a failed delivery for up to a day and then drops the records, and reports
    # each failure only in this stream. A failed lookup reads as unknown, never as no errors.
    since=$(( ($(date +%s) - 86400) * 1000 ))
    if errors="$(read_checked 0 aws "${R[@]}" logs filter-log-events --log-group-name "/ecs/$NAME" \
      --log-stream-names firehose-audit-errors --start-time "$since" --query 'length(events[])' --output text)"; then
      # Text output can give one count per page: add them up.
      [ -z "$errors" ] || errors="$(printf '%s\n' "$errors" | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+$/) t += $i } END { print t + 0 }')"
      if [ -z "$errors" ]; then echo "WARN write-once copy: the Firehose error stream firehose-audit-errors in /ecs/$NAME was not found"
      elif [ "$errors" = 0 ]; then echo "INFO write-once copy: no Firehose delivery errors in the last day"
      else echo "WARN write-once copy: $errors Firehose delivery error(s) in the last day; read them with: aws logs get-log-events --log-group-name /ecs/$NAME --log-stream-name firehose-audit-errors --region $REGION --limit 20"; fi
    else
      echo "WARN write-once copy: could not read the Firehose error stream firehose-audit-errors; check it by hand"
    fi
  fi
  return 0
}

cmd_status() {
  require_tools aws curl
  check_account
  local base auth_mode header="" fails=0 body code
  if [ -n "$DOMAIN" ]; then base="https://$DOMAIN"; else base="$(empty_none "$(stack_output PublicUrl "https://<domain>")")"; fi
  stop_if_lookups_failed "could not read the stack $NAME"
  [ -n "$base" ] || die "no stack $NAME in $REGION, and no --domain given"
  [[ "$base" == https://* ]] || die "the stack's URL is not https: $base"
  load_stack_params
  stop_if_lookups_failed "could not read the settings of the stack $NAME"
  auth_mode="$(prev AuthMode)"
  [ -n "$auth_mode" ] || auth_mode="${AUTH:-bearer}"

  # The credential goes into a mode-600 header file that curl reads, never on its command line.
  if [ "$auth_mode" = bearer ]; then
    header="$WORK/auth-header"
    (umask 077 && : > "$header")
    show aws "${R[@]}" secretsmanager get-secret-value --secret-id "$(secret_id mcp-bearer-tokens)" \
      --query SecretString --output text '>' "<private file>"
    if ! $DRY_RUN; then
      local key
      key="$(aws "${R[@]}" secretsmanager get-secret-value --secret-id "$(secret_id mcp-bearer-tokens)" \
        --query SecretString --output text)" || die "could not read the API key secret"
      key="${key%%,*}"
      printf 'Authorization: Bearer %s\n' "$key" > "$header"
      key=""
    fi
  elif [ -n "${MCP_TEST_TOKEN:-}" ]; then
    header="$WORK/auth-header"
    (umask 077 && printf 'Authorization: Bearer %s\n' "$MCP_TEST_TOKEN" > "$header")
  fi

  local svc
  svc="$(read_or_empty "<running> <desired>" aws "${R[@]}" ecs describe-services --cluster "$NAME" --services "$NAME" \
    --query 'services[0].[runningCount,desiredCount]' --output text)"
  [ -z "$(empty_none "$svc")" ] || note "ECS service $NAME: running/desired = $(printf '%s' "$svc" | tr '\t' '/')"
  note "Checking $base"

  local rpc='{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
  local accept='accept: application/json, text/event-stream'

  # 1. Readiness
  show curl -sS --max-time 30 "$base/readyz"
  if ! $DRY_RUN; then
    body="$(curl -sS --max-time 30 "$base/readyz" 2>&1 || true)"
    if printf '%s' "$body" | grep -q '"ready":true'; then echo "PASS 1 readyz returns {\"ready\":true}"
    else echo "FAIL 1 readyz: ${body:0:200}"; fails=$((fails + 1)); fi
  fi

  # 2. No key: 401
  show curl -sS -o /dev/null -w '%{http_code}' --max-time 30 -X POST "$base/mcp" -H 'content-type: application/json' -H "$accept" -d "$rpc"
  if ! $DRY_RUN; then
    code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 30 -X POST "$base/mcp" \
      -H 'content-type: application/json' -H "$accept" -d "$rpc" 2>/dev/null || true)"
    if [ "$code" = 401 ]; then echo "PASS 2 no credential is refused with 401"
    else echo "FAIL 2 no credential returned ${code:-no response}, expected 401"; fails=$((fails + 1)); fi
  fi

  # 3. With the key: the tool list
  if [ -n "$header" ]; then
    show curl -sS --max-time 60 -X POST "$base/mcp" -H "@$header" -H 'content-type: application/json' -H "$accept" -d "$rpc"
    if ! $DRY_RUN; then
      body="$(curl -sS --max-time 60 -X POST "$base/mcp" -H "@$header" \
        -H 'content-type: application/json' -H "$accept" -d "$rpc" 2>&1 || true)"
      if printf '%s' "$body" | grep -q '"tools"'; then echo "PASS 3 the credential returns the tool list"
      else echo "FAIL 3 the credential did not return a tool list: ${body:0:200}"; fails=$((fails + 1)); fi
    fi
  else
    echo "SKIP 3 callers sign in with an identity provider: set MCP_TEST_TOKEN to an access token for the server to run this check"
  fi

  # 4. Another Host: 403
  local h4=()
  [ -z "$header" ] || h4=(-H "@$header")
  show curl -sS -o /dev/null -w '%{http_code}' --max-time 30 -X POST "$base/mcp" -H 'Host: other.example' ${h4[@]+"${h4[@]}"} -H 'content-type: application/json' -d "$rpc"
  if ! $DRY_RUN; then
    code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 30 -X POST "$base/mcp" -H 'Host: other.example' \
      ${h4[@]+"${h4[@]}"} -H 'content-type: application/json' -d "$rpc" 2>/dev/null || true)"
    if [ "$code" = 403 ]; then echo "PASS 4 another Host header is refused with 403"
    else echo "FAIL 4 another Host header returned ${code:-no response}, expected 403"; fails=$((fails + 1)); fi
  fi

  audit_status

  $DRY_RUN && return 0
  if [ "$fails" -eq 0 ]; then echo "All checks passed."; else echo "$fails check(s) failed."; return 1; fi
}

# ---------------------------------------------------------------------------------------------
# down

# Finds the ACM validation CNAME for a host name in a zone when the certificate is already gone:
# a CNAME "_<token>.<host>." whose value ends in ".acm-validations.aws.". Prints its name.
find_validation_record() {
  local zone="$1" domain="$2" lines line name value found=""
  lines="$(read_cmd "    \"_<token>.$domain. _<token>.acm-validations.aws.\"" aws "${R[@]}" route53 list-resource-record-sets \
    --hosted-zone-id "$zone" --output json \
    --query "ResourceRecordSets[?Type=='CNAME' && ResourceRecords && starts_with(Name, '_') && ends_with(Name, '.$domain.')].join(' ', [Name, ResourceRecords[0].Value])" \
    | json_strings)" || return 1
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    name="${line%% *}"; value="${line#* }"
    case "$name" in "_"*".$domain.") ;; *) continue ;; esac
    case "${name%".$domain."}" in *.*) continue ;; esac
    case "$value" in *.acm-validations.aws.) ;; *) continue ;; esac
    [ -z "$found" ] || { note "More than one ACM validation record for $domain in zone $zone; leaving them."; return 1; }
    found="$name"
  done <<EOF
$lines
EOF
  printf '%s' "$found"
}

# Deletes the ACM validation CNAME, only if no certificate in any enabled region of the account
# still covers the host name (ACM uses one validation record per name, account-wide, and the same
# one for "*.<name>"). Any failed lookup keeps the record.
remove_validation_record() {
  local zone="$1" rname="$2" domain="$3" found ttl rvalue regions region others batch
  found="$(read_cmd "    \"300 _<token>.acm-validations.aws.\"" aws "${R[@]}" route53 list-resource-record-sets \
    --hosted-zone-id "$zone" --output json \
    --query "ResourceRecordSets[?Name=='$rname' && Type=='CNAME' && ResourceRecords].join(' ', [to_string(TTL), ResourceRecords[0].Value])" \
    | json_strings)" || { note "Could not read zone $zone, so $rname is kept"; return 1; }
  found="$(printf '%s\n' "$found" | head -n 1)"
  if [ -z "$found" ]; then
    note "The ACM validation record $rname is already gone."
    return 0
  fi
  ttl="${found%% *}"; rvalue="${found#* }"
  case "$rvalue" in *.acm-validations.aws.) ;; *) note "$rname does not point at ACM, so it is kept"; return 0 ;; esac
  [[ "$ttl" =~ ^[0-9]+$ ]] || { note "Unexpected TTL for $rname, so it is kept"; return 1; }

  regions="$(read_cmd "$REGION" aws "${R[@]}" ec2 describe-regions --query 'Regions[].RegionName' --output text)" \
    || { note "Could not list the account's regions, so $rname is kept"; return 1; }
  for region in $regions; do
    others="$(read_cmd "" aws --region "$region" acm list-certificates --includes "$KEY_TYPES" \
      --query "CertificateSummaryList[?DomainName=='$domain' || DomainName=='*.$domain' || contains(SubjectAlternativeNameSummaries || \`[]\`, '$domain') || contains(SubjectAlternativeNameSummaries || \`[]\`, '*.$domain') || HasAdditionalSubjectAlternativeNames == \`true\`].CertificateArn" \
      --output text)" || { note "Could not list certificates in $region, so $rname is kept"; return 1; }
    others="$(printf '%s' "$others" | tr '\t' '\n' | sed '/^None$/d; /^[[:space:]]*$/d')"
    if [ -n "$others" ]; then
      note "Keeping $rname: a certificate in $region may still use it ($(printf '%s' "$others" | tr '\n' ' '))."
      return 0
    fi
  done

  batch="$WORK/validation-delete.json"
  printf '{"Comment":"%s: remove the ACM validation record","Changes":[{"Action":"DELETE","ResourceRecordSet":{"Name":"%s","Type":"CNAME","TTL":%s,"ResourceRecords":[{"Value":"%s"}]}}]}\n' \
    "$NAME" "$rname" "$ttl" "$rvalue" > "$batch"
  run aws "${R[@]}" route53 change-resource-record-sets --hosted-zone-id "$zone" \
    --change-batch "file://$batch" --query 'ChangeInfo.Status' --output text
}

# Deletes every object version and delete marker in a bucket, bypassing governance retention,
# 1000 at a time. Any error, including a version still held in compliance mode, stops it.
# Needs s3:ListBucketVersions, s3:DeleteObjectVersion and s3:BypassGovernanceRetention.
empty_versioned_bucket() {
  local b="$1" batch="$WORK/audit-delete.json" kind n errs rounds=0
  if $DRY_RUN; then
    show aws "${R[@]}" s3api list-object-versions --bucket "$b" --max-items 1000 --output json \
      --query "{Objects: Versions[].{Key: Key, VersionId: VersionId}, Quiet: \`true\`}" '>' "$batch"
    show aws "${R[@]}" s3api delete-objects --bucket "$b" --bypass-governance-retention \
      --delete "file://$batch" --query 'Errors[].[Key,Code]' --output text
    note "(A real run repeats these until no version or delete marker is left.)"
    return 0
  fi
  for kind in Versions DeleteMarkers; do
    while :; do
      rounds=$((rounds + 1))
      [ "$rounds" -le 100000 ] || { note "s3://$b still holds versions after $rounds rounds."; return 1; }
      aws "${R[@]}" s3api list-object-versions --bucket "$b" --max-items 1000 --output json \
        --query "{Objects: ${kind}[].{Key: Key, VersionId: VersionId}, Quiet: \`true\`}" > "$batch" || return 1
      n="$(grep -c '"VersionId"' "$batch" || true)"
      [ "$n" -gt 0 ] || break
      show aws "${R[@]}" s3api delete-objects --bucket "$b" --bypass-governance-retention \
        --delete "file://$batch" --query 'Errors[].[Key,Code]' --output text
      errs="$(aws "${R[@]}" s3api delete-objects --bucket "$b" --bypass-governance-retention \
        --delete "file://$batch" --query 'Errors[].[Key,Code]' --output text)" || return 1
      errs="$(printf '%s\n' "$errs" | sed '/^[[:space:]]*$/d; /^None$/d')"
      if [ -n "$errs" ]; then
        note "S3 refused to delete $(printf '%s\n' "$errs" | wc -l | tr -d ' ') version(s) in s3://$b, for example:"
        printf '%s\n' "$errs" | head -n 3 | sed 's/^/  /' >&2
        return 1
      fi
    done
  done
}

# Write-once buckets found by name only: CloudFormation names the bucket
# <stack>-auditwormbucket-<suffix> and keeps it when a first deployment rolls back, and the tagging
# index may not list it. Prints "<bucket><TAB><region>", one per line, for the buckets in this
# region whose name matches.
named_worm_buckets() {
  local names b loc
  names="$(read_checked "$NAME-auditwormbucket-<suffix>" aws "${R[@]}" s3api list-buckets \
    --query "Buckets[?starts_with(Name, '$NAME-auditwormbucket-')].Name" --output text)" || return 1
  for b in $names; do
    case "$b" in None|null|'') continue ;; esac
    loc="$(read_checked "$REGION" aws "${R[@]}" s3api get-bucket-location --bucket "$b" \
      --query LocationConstraint --output text)" || return 1
    # No answer means the bucket is already deleted: S3 lists a deleted bucket for a short while.
    # us-east-1 answers "None", so an empty answer is never that region.
    [ -n "$loc" ] || { note "s3://$b no longer exists, skipping it."; continue; }
    loc="$(empty_none "$loc")"
    [ -n "$loc" ] || loc=us-east-1
    [ "$loc" = EU ] && loc=eu-west-1
    printf '%s\t%s\n' "$b" "$loc"
  done
}

# Prints "<versions> <delete markers>" for a bucket, counting at most one of each.
bucket_counts() {
  local out
  # shellcheck disable=SC2016  # backticks are JMESPath literals
  out="$(read_checked "0${TAB}0" aws "${R[@]}" s3api list-object-versions --bucket "$1" --max-items 1 --output text \
    --query '[length(Versions || `[]`), length(DeleteMarkers || `[]`)]')" || return 1
  printf '%s' "$out" | awk 'NR == 1 { print $1 + 0, $2 + 0 }'
}

# The write-once copies of the audit trail. The stack keeps its bucket when it is deleted, and
# when the copy is turned off, so down handles them here. They are found by the kit's two tags,
# plus the bucket the stack reported, and each one's tags are checked again before anything is
# done to it. Without --delete-audit-worm they are kept. A bucket in compliance mode is never
# deleted: with --delete-audit-worm it is listed and down fails.
handle_audit_worm() {
  local known="$1" arns a b list="" tags mode rc=0
  arns="$(read_checked "arn:aws:s3:::<audit-bucket>" aws "${R[@]}" resourcegroupstaggingapi get-resources \
    --resource-type-filters s3 --tag-filters "Key=$TAG_KEY,Values=$NAME" "Key=$ROLE_TAG_KEY,Values=audit-archive" \
    --query 'ResourceTagMappingList[].ResourceARN' --output text)" \
    || { note "Could not list the write-once audit copies, so none is deleted."; return 1; }
  for a in $known $arns; do
    case "$a" in None|null|'') continue ;; esac
    b="${a##*:::}"
    case " $list " in *" $b "*) ;; *) list="$list $b" ;; esac
  done
  # Buckets with the stack's bucket name that neither the stack nor the tagging index reported:
  # deleted only when they hold no object version and no delete marker, otherwise reported.
  local named loc counts
  named="$(named_worm_buckets)" || { note "Could not list the S3 buckets named $NAME-auditwormbucket-*, so none of them is deleted."; rc=1; named=""; }
  while IFS="$TAB" read -r b loc; do
    [ -n "$b" ] || continue
    case " $list " in *" $b "*) continue ;; esac
    if [ "$loc" != "$REGION" ]; then
      note "Leaving s3://$b: it is in $loc, not $REGION."
      continue
    fi
    counts="$(bucket_counts "$b")" || { note "Could not read the contents of s3://$b, so it is kept."; rc=1; continue; }
    # No answer means the bucket was deleted since it was listed.
    [ -n "$counts" ] || { note "s3://$b no longer exists, skipping it."; continue; }
    if [ "$counts" != "0 0" ]; then
      note "Keeping s3://$b: a write-once bucket from a stack that is gone (for example one that rolled back) that still holds"
      note "  object versions or delete markers. It is not deleted by name; check it with: aws s3api list-object-versions --bucket $b --region $REGION --max-items 5"
      rc=1; continue
    fi
    if ! $DELETE_AUDIT_WORM; then
      note "Keeping the empty bucket s3://$b, left by a stack that is gone. down --delete-audit-worm deletes it."
      continue
    fi
    note "Deleting the empty bucket s3://$b, left by a stack that is gone."
    run aws "${R[@]}" s3api delete-bucket --bucket "$b" || rc=1
  done <<EOF
$named
EOF

  for b in $list; do
    tags="$(read_checked "$NAME${TAB}audit-archive" aws "${R[@]}" s3api get-bucket-tagging --bucket "$b" \
      --query "[TagSet[?Key=='$TAG_KEY'].Value | [0], TagSet[?Key=='$ROLE_TAG_KEY'].Value | [0]]" --output text)" \
      || { note "Could not read the tags of s3://$b, so it is kept."; rc=1; continue; }
    if [ "$(field 1 "$tags")" != "$NAME" ] || [ "$(field 2 "$tags")" != audit-archive ]; then
      note "Leaving s3://$b: it is gone, or it does not carry the tags $TAG_KEY=$NAME and $ROLE_TAG_KEY=audit-archive."
      continue
    fi
    mode="$(read_checked "GOVERNANCE" aws "${R[@]}" s3api get-object-lock-configuration --bucket "$b" \
      --query 'ObjectLockConfiguration.Rule.DefaultRetention.Mode' --output text)" \
      || { note "Could not read the Object Lock mode of s3://$b, so it is kept."; rc=1; continue; }
    mode="$(empty_none "$mode")"
    if ! $DELETE_AUDIT_WORM; then
      note "Keeping the write-once audit copy s3://$b (${mode:-no default retention}). down --delete-audit-worm deletes it in governance mode."
      continue
    fi
    if [ "$mode" != GOVERNANCE ]; then
      note "Keeping s3://$b: it is in ${mode:-an unknown} mode, so its records cannot be deleted before their retention ends."
      note "S3 lifecycle removes them after that; then: aws s3api delete-bucket --bucket $b --region $REGION"
      rc=1; continue
    fi
    note "Emptying and deleting the write-once audit copy s3://$b (governance mode)."
    empty_versioned_bucket "$b" || { note "Could not empty s3://$b, so it is kept."; rc=1; continue; }
    run aws "${R[@]}" s3api delete-bucket --bucket "$b" || rc=1
  done
  return "$rc"
}

cmd_down() {
  require_tools aws
  check_account
  local info status tag zone="$ZONE_ID" domain="$DOMAIN" cert_param="" cert_by_stack="" cert_arn="" rec="" rname="" failed=false
  local worm_bucket=""
  info="$(stack_info "CREATE_COMPLETE${TAB}$NAME")"
  status="$(field 1 "$info")"; tag="$(field 2 "$info")"
  stop_if_lookups_failed "could not read the stack $NAME; nothing was deleted"
  require_kit_stack "$status" "$tag"

  if [ -n "$status" ]; then
    load_stack_params "DomainName${TAB}mcp.example.com
HostedZoneId${TAB}<zone-id>
CertificateArn${TAB}"
    [ -n "$zone" ] || zone="$(prev HostedZoneId)"
    [ -n "$domain" ] || domain="$(prev DomainName)"
    cert_param="$(prev CertificateArn)"
    cert_by_stack="$(empty_none "$(stack_output CertificateCreatedByStack "true")")"
    # A stack that rolled back has no outputs; an empty CertificateArn parameter means the
    # stack requested the certificate.
    if [ -z "$cert_by_stack" ] && has_prev CertificateArn && [ -z "$cert_param" ]; then cert_by_stack=true; fi
    if [ "$cert_by_stack" = true ] && [ -n "$zone" ] && $DELETE_VALIDATION_RECORD; then
      cert_arn="$(empty_none "$(stack_output CertificateArn "arn:aws:acm:$REGION:<account-id>:certificate/<id>")")"
      if [ -n "$cert_arn" ]; then
        rec="$(read_or_empty "_<token>.$domain.${TAB}_<token>.acm-validations.aws." aws "${R[@]}" acm describe-certificate \
          --certificate-arn "$cert_arn" \
          --query 'Certificate.DomainValidationOptions[0].ResourceRecord.[Name,Value]' --output text)"
        rname="$(field 1 "$rec")"
      fi
    fi
    # The stack keeps the write-once copy's bucket when it is deleted; note its name first, in
    # case the tagging index has not caught up with it yet.
    worm_bucket="$(empty_none "$(stack_output AuditWormBucket "")")"
    stop_if_lookups_failed "could not read the stack's settings; nothing was deleted"
  elif $DELETE_VALIDATION_RECORD && [ -n "$zone" ] && [ -n "$domain" ]; then
    # No stack: look for the record by its shape, from --domain and --hosted-zone-id.
    cert_by_stack=true
  fi

  if ! $YES && ! $DRY_RUN; then
    [ -t 0 ] || die "down asks for confirmation; pass --yes to run it without a terminal"
    echo "This deletes, in $REGION: the stack $NAME (${status:-not found}) and everything in it; the secrets $NAME/*"
    echo "that carry the tag $TAG_KEY=$NAME (with no recovery window); the ECR repository $NAME with its"
    echo "images, the log group /ecs/$NAME and the task definitions of family $NAME, each only if it carries that tag."
    if $DELETE_VALIDATION_RECORD; then echo "It also deletes the ACM validation record, if no certificate still uses it."; fi
    if $DELETE_AUDIT_WORM; then
      echo "It also empties and deletes the write-once audit copies (S3 buckets tagged $TAG_KEY=$NAME and"
      echo "$ROLE_TAG_KEY=audit-archive) that are in governance mode. Their records cannot be recovered."
    else
      echo "The write-once audit copies (S3 buckets tagged $TAG_KEY=$NAME) are kept; --delete-audit-worm deletes them."
    fi
    local answer=""
    read -r -p "Type the name ($NAME) to go on: " answer
    [ "$answer" = "$NAME" ] || die "stopped; nothing was deleted"
  fi

  if [ -n "$status" ]; then
    note "Deleting the stack. Connections drain for up to 300 seconds first."
    run aws "${R[@]}" cloudformation delete-stack --stack-name "$NAME" || die "could not delete the stack $NAME; nothing else was deleted"
    if ! run aws "${R[@]}" cloudformation wait stack-delete-complete --stack-name "$NAME"; then
      note "The stack did not delete cleanly. Its events say why:"
      aws "${R[@]}" cloudformation describe-stack-events --stack-name "$NAME" \
        --query "StackEvents[?ResourceStatus=='DELETE_FAILED'].[LogicalResourceId,ResourceStatusReason]" \
        --output text >&2 || true
      die "stopped. The secrets, the ECR repository and the log group are kept, because the stack may still use them. Fix the cause and run down again"
    fi
  else
    note "No stack $NAME in $REGION."
  fi

  if [ "$cert_by_stack" = true ] && [ -n "$zone" ] && [ -n "$domain" ]; then
    if $DELETE_VALIDATION_RECORD; then
      [ -n "$rname" ] || rname="$(find_validation_record "$zone" "$domain")" || { rname=""; failed=true; }
      if [ -n "$rname" ]; then remove_validation_record "$zone" "$rname" "$domain" || failed=true
      elif ! $failed; then note "No ACM validation record for $domain in zone $zone."; fi
    else
      note "The ACM validation CNAME for $domain stays in zone $zone: it is harmless, and another certificate"
      note "for the same name may use it. leftovers lists it; --delete-validation-record removes it when unused."
    fi
  fi

  handle_audit_worm "$worm_bucket" || failed=true

  local arns arn
  arns="$(read_or_empty "arn:aws:secretsmanager:$REGION:<account-id>:secret:$NAME/<secret>" \
    aws "${R[@]}" secretsmanager list-secrets --include-planned-deletion --filters "Key=name,Values=$NAME/" \
    --query "SecretList[?Tags[?Key=='$TAG_KEY' && Value=='$NAME']].ARN" --output text)"
  for arn in $arns; do
    case "$arn" in None|null) continue ;; esac
    run aws "${R[@]}" secretsmanager delete-secret --secret-id "$arn" --force-delete-without-recovery \
      --query Name --output text || failed=true
  done

  local repo
  repo="$(repo_state sample)"
  if [ -n "$(field 2 "$repo")" ]; then
    if [ "$(field 3 "$repo")" = "$NAME" ] || $DRY_RUN; then
      run aws "${R[@]}" ecr delete-repository --repository-name "$NAME" --force \
        --query 'repository.repositoryName' --output text || failed=true
    else
      note "Leaving the ECR repository $NAME: it does not carry the tag $TAG_KEY=$NAME."
    fi
  fi

  local lg lg_tag
  lg="$(empty_none "$(read_or_empty "arn:aws:logs:$REGION:<account-id>:log-group:/ecs/$NAME" aws "${R[@]}" logs describe-log-groups \
    --log-group-name-prefix "/ecs/$NAME" --query "logGroups[?logGroupName=='/ecs/$NAME'].logGroupArn" --output text)")"
  if [ -n "$lg" ]; then
    lg_tag="$(empty_none "$(read_or_empty "$NAME" aws "${R[@]}" logs list-tags-for-resource --resource-arn "$lg" \
      --query "tags.\"$TAG_KEY\"" --output text)")"
    if [ "$lg_tag" = "$NAME" ]; then
      run aws "${R[@]}" logs delete-log-group --log-group-name "/ecs/$NAME" || failed=true
    else
      note "Leaving the log group /ecs/$NAME: it does not carry the tag $TAG_KEY=$NAME."
    fi
  fi

  # Stack deletion deregisters the task definitions (INACTIVE); delete the kit's ones as well.
  local tds batch=() td td_tag
  tds="$(read_or_empty "arn:aws:ecs:$REGION:<account-id>:task-definition/$NAME:1" aws "${R[@]}" ecs list-task-definitions \
    --family-prefix "$NAME" --status INACTIVE --query 'taskDefinitionArns' --output text)"
  for td in $tds; do
    case "$td" in *":task-definition/$NAME:"*) ;; *) continue ;; esac
    td_tag="$(empty_none "$(read_or_empty "$NAME" aws "${R[@]}" ecs list-tags-for-resource --resource-arn "$td" \
      --query "tags[?key=='$TAG_KEY'].value | [0]" --output text)")"
    if [ "$td_tag" != "$NAME" ]; then note "Leaving $td: it does not carry the tag $TAG_KEY=$NAME."; continue; fi
    batch+=("$td")
    if [ "${#batch[@]}" -eq 10 ]; then
      run aws "${R[@]}" ecs delete-task-definitions --task-definitions "${batch[@]}" --query 'failures' --output text || failed=true
      batch=()
    fi
  done
  if [ "${#batch[@]}" -gt 0 ]; then
    run aws "${R[@]}" ecs delete-task-definitions --task-definitions "${batch[@]}" --query 'failures' --output text || failed=true
  fi

  echo
  DOMAIN="$domain"
  ZONE_ID="$zone"
  cmd_leftovers || failed=true
  if $failed; then return 1; fi
}

# ---------------------------------------------------------------------------------------------
# leftovers

cmd_leftovers() {
  require_tools aws
  [ -n "${ACCOUNT:-}" ] || check_account
  local found=0 out

  report() {
    local label="$1" value
    value="$(printf '%s\n' "$2" | sed '/^[[:space:]]*$/d; /^None$/d')"
    if [ -n "$value" ]; then
      echo "$label:"
      printf '%s\n' "$value" | sed 's/^/  /'
      found=$((found + 1))
    fi
  }

  echo "Looking for anything named $NAME or tagged $TAG_KEY=$NAME in $REGION."
  out="$(stack_info "")"
  report "CloudFormation stack" "$( [ -z "$(field 1 "$out")" ] || printf '%s (%s)' "$NAME" "$(field 1 "$out")")"

  # A deleted ECS cluster stays INACTIVE, and in the tagging index, for a while: it is reported
  # as index lag, not as a leftover.
  local arn kept="" lag="" cstatus
  out="$(read_or_empty "" aws "${R[@]}" resourcegroupstaggingapi get-resources \
    --tag-filters "Key=$TAG_KEY,Values=$NAME" --query 'ResourceTagMappingList[].ResourceARN' --output text)"
  for arn in $(printf '%s' "$out" | tr '\t' '\n' | sed '/^None$/d'); do
    case "$arn" in
      arn:aws:ecs:*:cluster/*)
        cstatus="$(empty_none "$(read_or_empty "" aws "${R[@]}" ecs describe-clusters --clusters "$arn" \
          --query 'clusters[0].status' --output text)")"
        if [ "$cstatus" = INACTIVE ]; then lag="$lag$arn
"; continue; fi ;;
    esac
    kept="$kept$arn
"
  done
  report "Tagged resources" "$kept"
  if [ -n "$lag" ]; then
    echo "Deleted, still in the tagging index (INACTIVE ECS clusters; the index catches up on its own):"
    printf '%s' "$lag" | sed 's/^/  /'
  fi

  out="$(read_or_empty "" aws "${R[@]}" secretsmanager list-secrets --include-planned-deletion \
    --filters "Key=name,Values=$NAME/" --query 'SecretList[].[Name,DeletedDate]' --output text)"
  report "Secrets (a date means scheduled for deletion)" "$(printf '%s' "$out" | sed "s/${TAB}None\$//")"

  out="$(read_or_empty "" aws "${R[@]}" ecr describe-repositories --repository-names "$NAME" \
    --query 'repositories[].repositoryUri' --output text)"
  report "ECR repository" "$out"

  out="$(read_or_empty "" aws "${R[@]}" logs describe-log-groups --log-group-name-prefix "/ecs/$NAME" \
    --query "logGroups[?logGroupName=='/ecs/$NAME'].logGroupName" --output text)"
  report "Log group" "$out"

  local st
  for st in ACTIVE INACTIVE; do
    out="$(read_or_empty "" aws "${R[@]}" ecs list-task-definitions --family-prefix "$NAME" --status "$st" \
      --query 'taskDefinitionArns' --output text)"
    report "Task definitions ($st)" "$(printf '%s' "$out" | tr '\t' '\n' | grep -F ":task-definition/$NAME:" || true)"
  done

  out="$(read_or_empty "" aws "${R[@]}" iam list-roles \
    --query "Roles[?starts_with(RoleName, '$NAME-ExecutionRole') || starts_with(RoleName, '$NAME-AuditFirehoseRole') || starts_with(RoleName, '$NAME-AuditSubscriptionRole')].RoleName" --output text)"
  report "IAM roles" "$(printf '%s' "$out" | tr '\t' '\n')"

  out="$(read_or_empty "" aws "${R[@]}" resourcegroupstaggingapi get-resources --resource-type-filters s3 \
    --tag-filters "Key=$TAG_KEY,Values=$NAME" "Key=$ROLE_TAG_KEY,Values=audit-archive" \
    --query 'ResourceTagMappingList[].ResourceARN' --output text)"
  report "Write-once audit copies (kept by down unless --delete-audit-worm; S3 storage is billed until they are empty)" \
    "$(printf '%s' "$out" | tr '\t' '\n')"

  # By name as well: a stack that rolled back keeps its bucket, and the tagging index may not list it.
  local worm_tagged="$out" named_out="" b loc
  out="$(named_worm_buckets)" || { : > "$WORK/lookup-failed"; out=""; }
  while IFS="$TAB" read -r b loc; do
    [ -n "$b" ] || continue
    case "$worm_tagged" in *":::$b"*) continue ;; esac
    named_out="$named_out$b $loc
"
  done <<EOF
$out
EOF
  out="$named_out"
  report "S3 buckets named $NAME-auditwormbucket-* (bucket, region; down deletes one only when it is empty, with --delete-audit-worm)" \
    "$out"

  out="$(read_or_empty "" aws "${R[@]}" firehose describe-delivery-stream --delivery-stream-name "$NAME-audit" \
    --query 'DeliveryStreamDescription.[DeliveryStreamName,DeliveryStreamStatus]' --output text)"
  report "Firehose stream" "$out"

  out="$(read_or_empty "" aws "${R[@]}" logs describe-subscription-filters --log-group-name "/ecs/$NAME" \
    --query 'subscriptionFilters[].filterName' --output text)"
  report "Subscription filters on /ecs/$NAME" "$(printf '%s' "$out" | tr '\t' '\n')"

  if [ -n "$DOMAIN" ]; then
    out="$(read_or_empty "" aws "${R[@]}" acm list-certificates --includes "$KEY_TYPES" \
      --query "CertificateSummaryList[?DomainName=='$DOMAIN'].[CertificateArn,Status]" --output text)"
    report "ACM certificates for $DOMAIN in $REGION" "$out"
    if [ -n "$ZONE_ID" ]; then
      out="$(read_or_empty "" aws "${R[@]}" route53 list-resource-record-sets --hosted-zone-id "$ZONE_ID" --output json \
        --query "ResourceRecordSets[?Name=='$DOMAIN.' || (Type=='CNAME' && starts_with(Name, '_') && ends_with(Name, '.$DOMAIN.'))].join(' ', [Name, Type])" \
        | json_strings)"
      report "DNS records in zone $ZONE_ID (an ACM validation CNAME is kept unless down --delete-validation-record removes it)" "$out"
    fi
  else
    echo "(Give --domain, and --hosted-zone-id, to also check certificates and DNS records.)"
  fi

  $DRY_RUN && return 0
  if lookups_failed; then
    echo "Some lookups failed (see the warnings above), so this list may be incomplete."
    return 1
  fi
  if [ "$found" -eq 0 ]; then echo "Nothing left."; else echo "Found $found kind(s) of leftover. The tagging index can lag a few minutes behind deletions."; fi
}

if $DRY_RUN; then note "Dry run: nothing is created, changed or deleted, and no AWS call is made."; fi
case "$CMD" in
  up) cmd_up ;;
  status) cmd_status ;;
  key) cmd_key ;;
  down) cmd_down ;;
  leftovers) cmd_leftovers ;;
esac
