#!/usr/bin/env bash
# SentinelOne SecOps MCP on Google Cloud Run.
#
#   ./deploy.sh up        --project <project-id> [options]   build, push and deploy
#   ./deploy.sh status    --project <project-id>             run the four checks
#   ./deploy.sh key       --project <project-id>             print the access key
#   ./deploy.sh down      --project <project-id> [--yes]     delete what 'up' created
#   ./deploy.sh leftovers --project <project-id>             list anything still there
#
# Add --dry-run to print the cloud commands instead of running them. See README.md in this folder.
#
# Secrets (console token, access key, threat-intelligence keys, the AI SIEM Log Write Key for the
# audit trail) go to Secret Manager on stdin and reach the service as environment variables
# through --set-secrets. They never appear in command arguments or the output, except the access
# key when you run 'key'. The audit key reaches the server as MCP_AUDIT_HEC_TOKEN only, never as
# S1_HEC_TOKEN, so the server's ingest tools cannot write with it. S1_HEC_TOKEN and
# S1_HEC_INGEST_URL are read only to set up a deployment that has no audit key or URL yet.
#
# The script only changes or deletes resources it created: each one carries the labels
# s1_kit=s1-secops-mcp-kit and s1_name=<name> (service accounts carry them in their description).
# A lookup that fails for any reason other than "not found" stops the script.

set -euo pipefail
umask 077

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

KIT_LABEL=s1-secops-mcp-kit
IMAGE_NAME=s1-secops-mcp-http
FRONT_DOOR_TIMEOUT=360 # seconds; the server's own limit (MCP_REQUEST_TIMEOUT_MS) is 300 s

# Options. An empty value means "not given": 'up' then keeps the running service's setting, or
# uses the default for a new service. GIVEN lists the settings given on the command line.
CMD=""
PROJECT=""
REGION="${S1_MCP_REGION:-us-central1}"
NAME="${S1_MCP_NAME:-s1-secops-mcp}"
DRY_RUN=false
ASSUME_YES=false
ROTATE_KEY=false
GIVEN=" "
SIZE=""
WARM=""
MAX_INSTANCES=""
LOCAL_BUILD=""
AUTH_MODE=""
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
TOOLS=""
SCOPE=""
SKILL_SCRIPTS=""
READ_ONLY=""
INVOKER_CHECK=""
AUDIT_SIEM=""
AUDIT_FAIL_MODE=""
AUDIT_WORM_DAYS=""
AUDIT_WORM_LOCK=false
DELETE_WORM=false
HEC_URL=""
HEC_TOKEN=""
HEC_URL_FALLBACK=""
HEC_TOKEN_FALLBACK=""
PREV_AUDIT_SIEM=""
PREV_WORM_DAYS=0
AUDIT_SINK_FOUND=false
AUDIT_SINK_ORPHAN=false
AUDIT_SINK_DISABLED=false
AUDIT_SINK_EXCLUDES=false
AUDIT_BUCKET_FOUND=false
AUDIT_LOCKED=false
AUDIT_PERIOD=""

usage() {
  printf 'Usage: %s <up|status|key|down|leftovers> --project <project-id> [options]\n' "$0"
  cat <<'EOF'

Common options:
  --project ID          Google Cloud project id (required)
  --region REGION       Region for every resource (default us-central1, or $S1_MCP_REGION)
  --name NAME           Name prefix for every resource (default s1-secops-mcp, or $S1_MCP_NAME)
  --dry-run             Print the cloud commands, run nothing, assume an empty project

Options for up. When the service already exists, every setting you leave out keeps its
current value; the defaults below apply to a new service.
  --size small|medium   small: 1 vCPU, 1 GiB (default); medium: 1 vCPU, 2 GiB
  --warm, --no-warm     Keep one instance running (--min-instances 1). Default off
  --max-instances N     Most instances, 1 to 10 (default 3)
  --local-build, --cloud-build
                        Build with local docker buildx and push, or with Cloud Build (default)
  --auth bearer|entra|okta
                        Caller authentication (default bearer)
  --entra-tenant-id ID  entra: directory (tenant) id
  --entra-audience LIST entra: accepted audiences, comma separated
  --entra-scopes LIST   entra: required delegated scopes (default mcp.access, or none when
                        only --entra-roles is given)
  --entra-client-ids L  entra: client ids of the apps allowed to call
  --entra-roles LIST    entra: app roles a caller must hold
  --entra-write-roles L entra: app roles that may make changes with --read-write. Without it
                        every accepted caller may
  --okta-issuer URL     okta: https://<okta domain>/oauth2/<id>, a custom authorization server
  --okta-audience LIST  okta: accepted audiences, comma separated
  --okta-scopes LIST    okta: required scopes (default mcp.access)
  --okta-client-ids L   okta: client ids of the apps allowed to call
  --okta-groups-claim N okta: the token claim that lists the groups (default groups)
  --okta-read-groups L  okta: groups that may call, comma separated (this or
                        --okta-client-ids is required)
  --okta-write-groups L okta: groups that may also make changes (required with --read-write)
  --tools LIST          Offer only these tools, comma separated ('' offers all tools again)
  --scope SCOPE         Default S1 scope, <accountId> or <accountId>:<siteId> (or $S1_SCOPE;
                        '' clears it)
  --no-skill-scripts, --skill-scripts
                        Leave out, or offer, the skill script tools. Default offered
  --read-write, --read-only
                        Turn read-only mode off (needs a console token whose role allows
                        writes) or back on. Default read-only
  --rotate-key          Replace the access key (clients need the new one)
  --no-invoker-iam-check, --invoker-iam-check
                        Make the service public by turning off the Cloud Run invoker check
                        instead of granting roles/run.invoker to allUsers (for organizations
                        whose policy blocks allUsers), or go back to the allUsers grant

Audit trail options for up (kept between runs like the others):
  --audit-siem, --no-audit-siem
                        Send audit records to AI SIEM over HEC (default on). Turning it off
                        asks for confirmation
  --audit-hec-url URL   AI SIEM ingest URL, https://ingest.<region>.sentinelone.net (or
                        $MCP_AUDIT_HEC_URL; $S1_HEC_INGEST_URL only when no URL is deployed)
  --audit-fail-mode MODE
                        open (default), closed-write or closed-all: whether calls are refused
                        when the audit record cannot be delivered
  --audit-worm-days N   Keep a write-once copy in a Cloud Storage bucket for N days (1 to
                        36500); 0 turns it off and keeps the bucket. Default off
  --audit-worm-lock     Lock the copy's retention policy. Irreversible; asks for confirmation

Options for down:
  --yes                 Do not ask for confirmation (also for up, when it turns off an audit
                        setting or locks the write-once copy)
  --delete-audit-worm   Also delete the write-once audit copy, unless it is locked

Credentials for up come from S1_CONSOLE_URL and S1_CONSOLE_API_TOKEN, or a prompt. Optional:
VIRUSTOTAL_API_KEY, SHODAN_API_KEY, S1_SCOPE. The AI SIEM Log Write Key comes from
MCP_AUDIT_HEC_TOKEN, or a prompt; it is never a command-line option. S1_HEC_TOKEN is used only
when no audit key is stored yet.
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}
say() { printf '%s\n' "$*" >&2; }

mark() { GIVEN="${GIVEN}$1 "; }
given() {
  case "$GIVEN" in *" $1 "*) return 0 ;; esac
  return 1
}

# ---------------------------------------------------------------------------------------------
# Command runners. Every cloud call goes through one of these, so --dry-run prints exactly what
# a real run would execute. Trace output goes to file descriptor 3 (a copy of stderr) so command
# substitutions stay clean and a '2>/dev/null' on a call does not hide it.

trace() {
  local prefix=$1
  shift
  printf '%s' "$prefix" >&3
  printf ' %q' "$@" >&3
  printf '\n' >&3
}

# run CMD...: a command that changes something.
run() {
  if $DRY_RUN; then
    trace '+' "$@"
    return 0
  fi
  "$@"
}

# run_secret LABEL VALUE CMD...: like run, with VALUE on the command's stdin. Never printed.
run_secret() {
  local label=$1 value=$2
  shift 2
  if $DRY_RUN; then
    printf '+ <%s on stdin> |' "$label" >&3
    trace '' "$@"
    return 0
  fi
  printf '%s' "$value" | "$@"
}

# query PLACEHOLDER CMD...: a read-only command whose output the script uses. In a dry run it is
# printed and PLACEHOLDER stands in for its output. Callers add '|| die' so a failed read stops.
query() {
  local placeholder=$1
  shift
  if $DRY_RUN; then
    trace '? (read)' "$@"
    printf '%s' "$placeholder"
    return 0
  fi
  "$@"
}

# not_found FILE: true when the gcloud error in FILE says the resource does not exist. Errors
# about permissions, sign-in or a disabled API are never read as "not found".
not_found() {
  local f=$1
  if grep -q -i -E 'PERMISSION_DENIED|permission .*denied|does not have .*access|UNAUTHENTICATED|SERVICE_DISABLED|has not been used|it is disabled|reauthentication|refresh.*token|HTTPError 40[13]' "$f"; then
    return 1
  fi
  grep -q -E 'NOT_FOUND|[Nn]ot found|Cannot find service|Unknown service account|does not exist' "$f"
}

# probe CMD...: run a describe command. Returns 0 with its output in PROBE_OUT when the resource
# exists, 1 when it does not, and stops the script on any other error. Call it directly (not in
# a command substitution) so that the stop works. A dry run assumes nothing exists yet.
PROBE_OUT=""
probe() {
  PROBE_OUT=""
  if $DRY_RUN; then
    trace '? (exists)' "$@"
    return 1
  fi
  local rc=0
  "$@" >"$TMP/probe.out" 2>"$TMP/probe.err" || rc=$?
  if [ "$rc" -eq 0 ]; then
    PROBE_OUT=$(cat "$TMP/probe.out")
    : >"$TMP/probe.out"
    return 0
  fi
  if not_found "$TMP/probe.err"; then
    return 1
  fi
  head -n 20 "$TMP/probe.err" >&2
  die "could not look up a resource (gcloud ${*:2:4}); stopping, because a failed lookup is not proof that it is absent"
}

# probe_sa EMAIL: probe for a service account, with its description in PROBE_OUT. A deleted
# account stays recoverable for 30 days, and during that time describing it returns
# PERMISSION_DENIED "(or it may not exist)" instead of NOT_FOUND, even to a project owner. So
# when describe is denied that way, the project's account list decides: an account missing from
# a list that succeeds does not exist, and 'up' can create it again under the same name. An
# account that is listed but cannot be described is a real permission problem and still stops.
probe_sa() {
  local email=$1 rc=0 listed
  PROBE_OUT=""
  if $DRY_RUN; then
    trace '? (exists)' gcloud iam service-accounts describe "$email"
    return 1
  fi
  gcloud iam service-accounts describe "$email" --format='value(description)' "${G[@]}" \
    >"$TMP/probe.out" 2>"$TMP/probe.err" || rc=$?
  if [ "$rc" -eq 0 ]; then
    PROBE_OUT=$(cat "$TMP/probe.out")
    : >"$TMP/probe.out"
    return 0
  fi
  if not_found "$TMP/probe.err"; then
    return 1
  fi
  if grep -q 'PERMISSION_DENIED' "$TMP/probe.err" && grep -q 'may not exist' "$TMP/probe.err" &&
    listed=$(gcloud iam service-accounts list --filter="email=$email" --format='value(email)' "${G[@]}" 2>"$TMP/probe.list.err"); then
    if [ -z "$listed" ]; then
      return 1
    fi
  fi
  head -n 20 "$TMP/probe.err" >&2
  die "could not look up service account $email; stopping, because a failed lookup is not proof that it is absent"
}

# retry TRIES DELAY CMD...: for the first calls after new service accounts and grants, which
# take a little while to apply everywhere.
retry() {
  local tries=$1 delay=$2 n=1
  shift 2
  if $DRY_RUN; then
    trace '+' "$@"
    return 0
  fi
  until "$@"; do
    if [ "$n" -ge "$tries" ]; then return 1; fi
    say "Retrying in ${delay}s (attempt $((n + 1)) of $tries)..."
    sleep "$delay"
    n=$((n + 1))
  done
}

# ---------------------------------------------------------------------------------------------
# Arguments

parse_args() {
  [ $# -gt 0 ] || {
    usage >&2
    exit 2
  }
  case "$1" in
    up | status | key | down | leftovers) CMD=$1 ;;
    -h | --help | help)
      usage
      exit 0
      ;;
    *) die "unknown command '$1' (expected up, status, key, down or leftovers)" ;;
  esac
  shift
  if [ -n "${S1_SCOPE:-}" ]; then
    SCOPE=$S1_SCOPE
    mark scope
  fi
  local need
  while [ $# -gt 0 ]; do
    need=""
    case "$1" in
      --project | --region | --name | --size | --max-instances | --auth | --entra-tenant-id | \
        --entra-audience | --entra-scopes | --entra-client-ids | --entra-roles | --entra-write-roles | \
        --okta-issuer | --okta-audience | --okta-scopes | --okta-client-ids | --okta-groups-claim | \
        --okta-read-groups | --okta-write-groups | --tools | --scope | \
        --audit-hec-url | --audit-fail-mode | --audit-worm-days)
        need=$1
        [ $# -ge 2 ] || die "$1 needs a value"
        ;;
    esac
    case "$1" in
      --project) PROJECT=$2 ;;
      --region) REGION=$2 ;;
      --name) NAME=$2 ;;
      --size) SIZE=$2 && mark size ;;
      --max-instances) MAX_INSTANCES=$2 && mark max-instances ;;
      --auth) AUTH_MODE=$2 && mark auth ;;
      --entra-tenant-id) ENTRA_TENANT_ID=$2 && mark entra-tenant-id ;;
      --entra-audience) ENTRA_AUDIENCE=$2 && mark entra-audience ;;
      --entra-scopes) ENTRA_SCOPES=$2 && mark entra-scopes ;;
      --entra-client-ids) ENTRA_CLIENT_IDS=$2 && mark entra-client-ids ;;
      --entra-roles) ENTRA_ROLES=$2 && mark entra-roles ;;
      --entra-write-roles) ENTRA_WRITE_ROLES=$2 && mark entra-write-roles ;;
      --okta-issuer) OKTA_ISSUER=${2%/} && mark okta-issuer ;;
      --okta-audience) OKTA_AUDIENCE=$2 && mark okta-audience ;;
      --okta-scopes) [ -n "$2" ] || die "$1 needs a value"; OKTA_SCOPES=$2 && mark okta-scopes ;;
      --okta-client-ids) OKTA_CLIENT_IDS=$2 && mark okta-client-ids ;;
      --okta-groups-claim) [ -n "$2" ] || die "$1 needs a value"; OKTA_GROUPS_CLAIM=$2 && mark okta-groups-claim ;;
      --okta-read-groups) OKTA_READ_GROUPS=$2 && mark okta-read-groups ;;
      --okta-write-groups) OKTA_WRITE_GROUPS=$2 && mark okta-write-groups ;;
      --tools) TOOLS=$2 && mark tools ;;
      --scope) SCOPE=$2 && mark scope ;;
      --dry-run) DRY_RUN=true ;;
      --yes | -y) ASSUME_YES=true ;;
      --warm) WARM=true && mark warm ;;
      --no-warm) WARM=false && mark warm ;;
      --local-build) LOCAL_BUILD=true && mark local-build ;;
      --cloud-build) LOCAL_BUILD=false && mark local-build ;;
      --no-skill-scripts) SKILL_SCRIPTS=false && mark skill-scripts ;;
      --skill-scripts) SKILL_SCRIPTS=true && mark skill-scripts ;;
      --read-write) READ_ONLY=false && mark read-only ;;
      --read-only) READ_ONLY=true && mark read-only ;;
      --rotate-key) ROTATE_KEY=true ;;
      --no-invoker-iam-check) INVOKER_CHECK=false && mark invoker-iam-check ;;
      --invoker-iam-check) INVOKER_CHECK=true && mark invoker-iam-check ;;
      --audit-siem) AUDIT_SIEM=true && mark audit-siem ;;
      --no-audit-siem) AUDIT_SIEM=false && mark audit-siem ;;
      --audit-hec-url) HEC_URL=$2 && mark audit-hec-url ;;
      --audit-fail-mode) AUDIT_FAIL_MODE=$2 && mark audit-fail-mode ;;
      --audit-worm-days) AUDIT_WORM_DAYS=$2 && mark audit-worm-days ;;
      --audit-worm-lock) AUDIT_WORM_LOCK=true ;;
      --delete-audit-worm) DELETE_WORM=true ;;
      -h | --help)
        usage
        exit 0
        ;;
      *) die "unknown option '$1'" ;;
    esac
    if [ -n "$need" ]; then shift 2; else shift; fi
  done

  [ -n "$PROJECT" ] || die "--project is required"
  [[ $PROJECT =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]] || die "--project: expected a project id (6 to 30 lowercase letters, digits and hyphens)"
  [[ $REGION =~ ^[a-z]+-[a-z]+[0-9]+$ ]] || die "--region: expected a region such as us-central1"
  # Service account ids are at most 30 characters, and this kit adds '-build' to the name.
  [[ $NAME =~ ^[a-z][a-z0-9-]{0,22}[a-z0-9]$ ]] || die "--name: expected 2 to 24 lowercase letters, digits and hyphens, starting with a letter"
  check_settings
}

# check_settings: validate the option values. Runs on the command line values, and again in
# 'up' after the running service's settings have filled in the rest.
check_settings() {
  [ -z "$MAX_INSTANCES" ] || [[ $MAX_INSTANCES =~ ^([1-9]|10)$ ]] || die "--max-instances: expected 1 to 10"
  case "$SIZE" in "" | small | medium) ;; *) die "--size: expected small or medium" ;; esac
  case "$AUTH_MODE" in "" | bearer | entra | okta) ;; *) die "--auth: expected bearer, entra or okta" ;; esac
  case "$AUDIT_FAIL_MODE" in "" | open | closed-write | closed-all) ;; *) die "--audit-fail-mode: expected open, closed-write or closed-all" ;; esac
  if [ -n "$AUDIT_WORM_DAYS" ]; then
    { [[ $AUDIT_WORM_DAYS =~ ^(0|[1-9][0-9]{0,4})$ ]] && [ "$AUDIT_WORM_DAYS" -le 36500 ]; } ||
      die "--audit-worm-days: expected 0 (off) or 1 to 36500 days"
  fi
  local v
  for v in "$WARM" "$LOCAL_BUILD" "$SKILL_SCRIPTS" "$READ_ONLY" "$INVOKER_CHECK" "$AUDIT_SIEM"; do
    case "$v" in "" | true | false) ;; *) die "unexpected setting value '$v' (expected true or false)" ;; esac
  done
  for v in "$ENTRA_TENANT_ID" "$ENTRA_AUDIENCE" "$ENTRA_SCOPES" "$ENTRA_CLIENT_IDS" "$ENTRA_ROLES" "$ENTRA_WRITE_ROLES" \
    "$OKTA_ISSUER" "$OKTA_AUDIENCE" "$OKTA_SCOPES" "$OKTA_CLIENT_IDS" "$OKTA_GROUPS_CLAIM" "$TOOLS" "$SCOPE"; do
    [[ $v =~ ^[A-Za-z0-9_.,:/@\ -]*$ ]] || die "an option value has characters other than letters, digits and . , : / @ _ -"
  done
  # Group names are free text: only control characters are refused.
  for v in "$OKTA_READ_GROUPS" "$OKTA_WRITE_GROUPS"; do
    [[ ! $v =~ [[:cntrl:]] ]] || die "a group name has a control character"
  done
  check_hec_url
}

# check_hec_url: the AI SIEM ingest URL is a host with an optional port, nothing else (no path,
# query, user info or line break). A trailing slash is dropped. The value is never echoed.
check_hec_url() {
  [ -n "$HEC_URL" ] || return 0
  [[ $HEC_URL =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?/?$ ]] ||
    die "--audit-hec-url (or MCP_AUDIT_HEC_URL): expected https://ingest.<region>.sentinelone.net"
  HEC_URL=${HEC_URL%/}
}

# ---------------------------------------------------------------------------------------------
# Names. Every resource carries the NAME prefix, and every resource that takes labels carries
# s1_kit and s1_name, so 'down' and 'leftovers' find it.

set_names() {
  LABELS="s1_kit=${KIT_LABEL},s1_name=${NAME}"
  SERVICE=$NAME
  REPO=$NAME
  BUCKET="${NAME}-${PROJECT}-build"
  RUN_SA_ID="${NAME}-run"
  BUILD_SA_ID="${NAME}-build"
  RUN_SA="${RUN_SA_ID}@${PROJECT}.iam.gserviceaccount.com"
  BUILD_SA="${BUILD_SA_ID}@${PROJECT}.iam.gserviceaccount.com"
  SA_MARK="($KIT_LABEL, name $NAME)"
  SECRET_URL="${NAME}-s1-console-url"
  SECRET_TOKEN="${NAME}-s1-console-api-token"
  SECRET_KEY="${NAME}-mcp-bearer-tokens"
  SECRET_VT="${NAME}-virustotal-api-key"
  SECRET_SHODAN="${NAME}-shodan-api-key"
  SECRET_HEC_TOKEN="${NAME}-audit-hec-token"
  # The write-once audit copy: a bucket with a retention policy, fed by a Cloud Logging sink.
  # Bucket names are global, hence the project id (at most 24 + 1 + 30 + 6 = 61 characters).
  AUDIT_BUCKET="${NAME}-${PROJECT}-audit"
  AUDIT_SINK="${NAME}-audit"
  REGISTRY_HOST="${REGION}-docker.pkg.dev"
  # --no-log-http: a gcloud configuration with log_http on would otherwise log secret payloads.
  G=(--project="$PROJECT" --quiet --no-log-http)
}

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

TMP=""
cleanup() {
  case "$STAGE" in "$TMP"/?*) rm -rf -- "$STAGE" 2>/dev/null || true ;; esac
  if [ -n "$TMP" ] && [ -d "$TMP" ]; then
    rm -f "$TMP"/* 2>/dev/null || true
    rmdir "$TMP" 2>/dev/null || true
  fi
}

make_tmp() {
  local base=${TMPDIR:-/tmp}
  TMP=$(mktemp -d "${base%/}/s1mcp-gcp.XXXXXX")
  chmod 700 "$TMP"
}

need_tools() {
  local t
  for t in "$@"; do
    command -v "$t" >/dev/null 2>&1 || die "$t is not installed"
  done
}

# YAML single-quoted scalar.
yaml_quote() {
  local s=${1//\'/\'\'}
  printf "'%s'" "$s"
}

# labels_owned "KIT<tab>NAME": true when a value(labels.s1_kit,labels.s1_name) read shows the
# kit's labels for this name.
labels_owned() {
  [ "$1" = "${KIT_LABEL}"$'\t'"${NAME}" ]
}

sa_owned() {
  case "$1" in *"$SA_MARK"*) return 0 ;; esac
  return 1
}

not_ours() {
  die "$1 exists but was not created by this kit for the name $NAME (it lacks the s1_kit=$KIT_LABEL and s1_name=$NAME labels). It was left as it is; choose another --name, or remove it yourself if it is yours."
}

# confirm LINE...: print the lines and ask for the name. With --yes the option given is the
# confirmation; a dry run only prints the lines.
confirm() {
  local line answer
  for line in "$@"; do say "$line"; done
  if $ASSUME_YES || $DRY_RUN; then return 0; fi
  [ -t 0 ] || die "add --yes to confirm without a prompt"
  read -r -p "Type the name ($NAME) to continue: " answer
  [ "$answer" = "$NAME" ] || die "not confirmed"
}

# ---------------------------------------------------------------------------------------------
# The running service. It is read once with the flattened format (one 'key: value' line per
# field) and the values below come from that text: no secrets are in it, only references.

SVC_FOUND=false
SVC_DUMP=""
load_service() {
  SVC_FOUND=false
  SVC_DUMP=""
  if probe gcloud run services describe "$SERVICE" --region="$REGION" \
    --format='flattened[no-pad]' "${G[@]}"; then
    SVC_FOUND=true
    SVC_DUMP=$PROBE_OUT
  fi
}

# svc_get KEY: the value of one field, for example metadata.labels.s1_kit.
svc_get() {
  printf '%s\n' "$SVC_DUMP" | awk -v k="$1: " 'index($0, k) == 1 { print substr($0, length(k) + 1); exit }'
}

# svc_env NAME [FIELD]: the value (or FIELD, such as valueFrom.secretKeyRef.key) of the
# container's environment variable NAME.
svc_env() {
  printf '%s\n' "$SVC_DUMP" | awk -v p='spec.template.spec.containers[0].env[' -v n="$1" -v f="${2:-value}" '
    index($0, p) == 1 {
      rest = substr($0, length(p) + 1)
      i = substr(rest, 1, index(rest, "]") - 1)
      kv = substr(rest, index(rest, "]") + 2)
      sep = index(kv, ": ")
      if (sep == 0) next
      key = substr(kv, 1, sep - 1)
      val = substr(kv, sep + 2)
      if (key == "name") names[i] = val
      else if (key == f) vals[i] = val
    }
    END { for (i in names) if (names[i] == n) { print vals[i]; exit } }'
}

svc_owned() {
  [ "$(svc_get metadata.labels.s1_kit)" = "$KIT_LABEL" ] && [ "$(svc_get metadata.labels.s1_name)" = "$NAME" ]
}

# svc_urls: the service's https URLs, the preferred one first. Cloud Run lists them in the
# run.googleapis.com/urls annotation (a JSON list); status.url is the fallback.
svc_urls() {
  local ann st u out="" list
  ann=$(svc_get 'metadata.annotations.run.googleapis.com/urls')
  st=$(svc_get status.url)
  list=$(printf '%s' "$ann" | tr -d '[]" ' | tr ',' '\n')
  list=$(printf '%s\n%s\n' "$list" "$st")
  while IFS= read -r u; do
    [[ $u =~ ^https://[a-z0-9.-]+$ ]] || continue
    case " $out " in *" $u "*) ;; *) out="$out $u" ;; esac
  done <<<"$list"
  printf '%s' "${out# }"
}

url_host() {
  local h=${1#https://}
  printf '%s' "${h%%/*}"
}

# ---------------------------------------------------------------------------------------------
# up

# Credentials are copied out of the environment and the exported variables are removed, so the
# gcloud, docker and curl processes this script starts do not inherit them.
capture_credentials() {
  CONSOLE_URL=${S1_CONSOLE_URL:-}
  CONSOLE_TOKEN=${S1_CONSOLE_API_TOKEN:-}
  VT_KEY=${VIRUSTOTAL_API_KEY:-}
  SHODAN_KEY=${SHODAN_API_KEY:-}
  # The AI SIEM Log Write Key for the audit trail. The service gets it as MCP_AUDIT_HEC_TOKEN,
  # never as S1_HEC_TOKEN. S1_HEC_TOKEN and S1_HEC_INGEST_URL (the general ingest settings) are
  # kept aside: they are used only when no audit key or URL exists yet, so a later 'up' from a
  # shell that exports them does not replace a dedicated audit key or URL.
  HEC_TOKEN=${MCP_AUDIT_HEC_TOKEN:-}
  HEC_TOKEN_FALLBACK=${S1_HEC_TOKEN:-}
  unset S1_CONSOLE_API_TOKEN VIRUSTOTAL_API_KEY SHODAN_API_KEY MCP_AUDIT_HEC_TOKEN S1_HEC_TOKEN
  if ! given audit-hec-url; then
    if [ -n "${MCP_AUDIT_HEC_URL:-}" ]; then
      HEC_URL=$MCP_AUDIT_HEC_URL
      mark audit-hec-url
    else
      HEC_URL_FALLBACK=${S1_HEC_INGEST_URL:-}
    fi
  fi
  check_credentials
}

check_credentials() {
  if [ -n "$CONSOLE_URL" ]; then
    [[ $CONSOLE_URL =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?/?$ ]] || die "S1_CONSOLE_URL: expected https://<name>.sentinelone.net"
  fi
  check_hec_url
  local v
  for v in "$CONSOLE_TOKEN" "$VT_KEY" "$SHODAN_KEY" "$HEC_TOKEN"; do
    case "$v" in *$'\n'* | *$'\r'*) die "a credential contains a line break" ;; esac
  done
  # The server refuses a key with any whitespace in it, so the kit does too.
  if [ -n "$HEC_TOKEN" ] && { [ "${#HEC_TOKEN}" -lt 16 ] || [[ $HEC_TOKEN =~ [[:space:]] ]]; }; then
    die "the AI SIEM Log Write Key (MCP_AUDIT_HEC_TOKEN): expected at least 16 characters with no spaces"
  fi
}

# secret_exists ID: true when the secret exists. Stops when it exists without the kit's labels.
secret_exists() {
  if probe gcloud secrets describe "$1" --format='value(labels.s1_kit,labels.s1_name)' "${G[@]}"; then
    labels_owned "$PROBE_OUT" || not_ours "Secret $1"
    return 0
  fi
  return 1
}

# Prompts only for secrets that do not exist yet. Values from the environment always win.
prompt_credentials() {
  if [ -z "$CONSOLE_URL" ] && ! secret_exists "$SECRET_URL"; then
    if $DRY_RUN; then
      CONSOLE_URL="https://<console>.sentinelone.net"
    else
      [ -t 0 ] || die "set S1_CONSOLE_URL (no terminal to prompt on)"
      read -r -p "SentinelOne console URL (https://<name>.sentinelone.net): " CONSOLE_URL
    fi
  fi
  if [ -z "$CONSOLE_TOKEN" ] && ! secret_exists "$SECRET_TOKEN"; then
    if $DRY_RUN; then
      CONSOLE_TOKEN="<prompted>"
    else
      [ -t 0 ] || die "set S1_CONSOLE_API_TOKEN (no terminal to prompt on)"
      read -r -s -p "SentinelOne console API token (input hidden): " CONSOLE_TOKEN
      printf '\n' >&2
    fi
  fi
  if $AUDIT_SIEM; then
    local hint="set MCP_AUDIT_HEC_URL (or pass --audit-hec-url) and MCP_AUDIT_HEC_TOKEN, or pass --no-audit-siem"
    if [ -z "$HEC_URL" ]; then
      if $DRY_RUN; then
        HEC_URL="https://ingest.<region>.sentinelone.net"
      else
        [ -t 0 ] || die "audit records go to AI SIEM by default: $hint (no terminal to prompt on)"
        read -r -p "AI SIEM ingest URL (https://ingest.<region>.sentinelone.net): " HEC_URL
        [ -n "$HEC_URL" ] || die "no AI SIEM ingest URL given: $hint"
      fi
    fi
    if [ -z "$HEC_TOKEN" ] && [ -n "$HEC_TOKEN_FALLBACK" ]; then
      if secret_exists "$SECRET_HEC_TOKEN"; then
        say "Ignoring S1_HEC_TOKEN: the Log Write Key in secret $SECRET_HEC_TOKEN is kept (set MCP_AUDIT_HEC_TOKEN to replace it)"
      else
        say "Using S1_HEC_TOKEN as the AI SIEM Log Write Key for the audit trail (MCP_AUDIT_HEC_TOKEN is not set)."
        say "A key of its own, created in a site used for nothing else, keeps other ingest out of the audit records."
        HEC_TOKEN=$HEC_TOKEN_FALLBACK
      fi
    fi
    HEC_TOKEN_FALLBACK=""
    if [ -z "$HEC_TOKEN" ] && ! secret_exists "$SECRET_HEC_TOKEN"; then
      if $DRY_RUN; then
        HEC_TOKEN="dry-run-hec-key"
      else
        [ -t 0 ] || die "audit records go to AI SIEM by default: $hint (no terminal to prompt on)"
        read -r -s -p "AI SIEM Log Write Key for the audit trail (input hidden): " HEC_TOKEN
        printf '\n' >&2
        [ -n "$HEC_TOKEN" ] || die "no AI SIEM Log Write Key given: $hint"
      fi
    fi
  elif [ -n "$HEC_TOKEN" ]; then
    say "AI SIEM sending is off, so the Log Write Key in the environment is not used"
    HEC_TOKEN=""
  fi
  HEC_TOKEN_FALLBACK=""
  $DRY_RUN || check_credentials
}

newest_version() {
  query "<version>" gcloud secrets versions list "$1" --filter="state:ENABLED" \
    --sort-by="~createTime" --limit=1 --format="value(name.basename())" "${G[@]}"
}

# ensure_secret ID VALUE: create the secret, or add a version when VALUE differs from the newest
# enabled one. An empty VALUE keeps whatever is there. Sets SECRET_VERSION to the version to
# deploy and records it in PINNED, so the versions it replaces can be disabled after the deploy.
PINNED=""
ensure_secret() {
  local id=$1 value=$2 current="" latest
  if secret_exists "$id"; then
    if [ -n "$value" ]; then
      latest=$(newest_version "$id") || die "could not list the versions of secret $id"
      if [ -n "$latest" ]; then
        current=$(gcloud secrets versions access "$latest" --secret="$id" "${G[@]}") ||
          die "could not read version $latest of secret $id to compare it"
      fi
      if [ -z "$latest" ] || [ "$current" != "$value" ]; then
        say "Adding a new version of secret $id"
        run_secret "$id" "$value" gcloud secrets versions add "$id" --data-file=- "${G[@]}" >/dev/null ||
          die "could not add a version to secret $id"
      fi
      current=""
    fi
  else
    [ -n "$value" ] || die "secret $id does not exist and no value was given"
    say "Creating secret $id"
    run_secret "$id" "$value" gcloud secrets create "$id" --data-file=- \
      --replication-policy=automatic --labels="$LABELS" "${G[@]}" >/dev/null ||
      die "could not create secret $id"
  fi
  SECRET_VERSION=$(newest_version "$id") || die "could not list the versions of secret $id"
  [ -n "$SECRET_VERSION" ] || die "secret $id has no enabled version"
  PINNED="${PINNED} ${id}:${SECRET_VERSION}"
  retry 5 10 gcloud secrets add-iam-policy-binding "$id" --member="serviceAccount:${RUN_SA}" \
    --role=roles/secretmanager.secretAccessor "${G[@]}" >/dev/null ||
    die "could not let $RUN_SA read secret $id"
}

# After a successful deploy, only the pinned version of each secret stays enabled: an old console
# token or access key can no longer be read.
disable_replaced_versions() {
  local pair id ver vers v
  for pair in $PINNED; do
    id=${pair%%:*}
    ver=${pair##*:}
    vers=$(query "" gcloud secrets versions list "$id" --filter="state:ENABLED" \
      --format="value(name.basename())" "${G[@]}") ||
      die "the service is deployed, but listing the versions of secret $id failed; disable the replaced versions yourself"
    for v in $vers; do
      [ "$v" = "$ver" ] && continue
      say "Disabling version $v of secret $id (the service uses version $ver)"
      run gcloud secrets versions disable "$v" --secret="$id" "${G[@]}" >/dev/null ||
        die "the service is deployed, but disabling version $v of secret $id failed; disable it yourself"
    done
  done
}

# revoke_hec_key_access: with AI SIEM sending off, the runtime service account loses its read
# access to the Log Write Key. The secret itself is kept, so --audit-siem can turn sending back
# on without the key; ensure_secret grants the access again then. Runs after the deploy, because
# the revision it replaces still reads the key.
revoke_hec_key_access() {
  local members
  secret_exists "$SECRET_HEC_TOKEN" || return 0
  members=$(query "" gcloud secrets get-iam-policy "$SECRET_HEC_TOKEN" --flatten="bindings[].members" \
    --filter="bindings.role=roles/secretmanager.secretAccessor" --format="value(bindings.members)" "${G[@]}") ||
    die "the service is deployed, but the IAM policy of secret $SECRET_HEC_TOKEN could not be read; remove $RUN_SA's access to it yourself"
  case $'\n'"$members"$'\n' in
    *$'\n'"serviceAccount:${RUN_SA}"$'\n'*) ;;
    *) return 0 ;;
  esac
  say "Removing $RUN_SA's read access to secret $SECRET_HEC_TOKEN (AI SIEM sending is off; the key is kept)"
  run gcloud secrets remove-iam-policy-binding "$SECRET_HEC_TOKEN" --member="serviceAccount:${RUN_SA}" \
    --role=roles/secretmanager.secretAccessor "${G[@]}" >/dev/null ||
    die "the service is deployed, but removing $RUN_SA's access to secret $SECRET_HEC_TOKEN failed; remove it yourself"
}

ensure_service_account() {
  local id=$1 email=$2 desc=$3
  if probe_sa "$email"; then
    sa_owned "$PROBE_OUT" || not_ours "Service account $email"
    return 0
  fi
  say "Creating service account $email"
  run gcloud iam service-accounts create "$id" --display-name="$NAME $desc" \
    --description="Created by deploy/gcp/deploy.sh $SA_MARK" "${G[@]}" >/dev/null ||
    die "could not create service account $email"
  NEW_IAM=true
}

# check_ownership: before 'up' changes anything, stop if any resource with one of the kit's names
# exists without the kit's labels (or, for a service account, its description).
check_ownership() {
  local s
  for s in "$SECRET_URL" "$SECRET_TOKEN" "$SECRET_KEY" "$SECRET_VT" "$SECRET_SHODAN" "$SECRET_HEC_TOKEN"; do
    secret_exists "$s" || true
  done
  # The audit sink was looked up earlier (read_audit_sink). The bucket is read here when the
  # write-once copy is on.
  if [ "$AUDIT_WORM_DAYS" -gt 0 ]; then
    read_audit_bucket
    if $AUDIT_LOCKED && [ -n "$AUDIT_PERIOD" ] && [ $((AUDIT_WORM_DAYS * 86400)) -lt "$AUDIT_PERIOD" ]; then
      die "gs://$AUDIT_BUCKET has a locked retention policy of $(((AUDIT_PERIOD + 86399) / 86400)) days, which can only be raised: pass --audit-worm-days $(((AUDIT_PERIOD + 86399) / 86400)) or more"
    fi
  fi
  if probe gcloud artifacts repositories describe "$REPO" --location="$REGION" \
    --format='value(labels.s1_kit,labels.s1_name)' "${G[@]}"; then
    labels_owned "$PROBE_OUT" || not_ours "Artifact Registry repository $REPO"
  fi
  if ! $LOCAL_BUILD && probe gcloud storage buckets describe "gs://$BUCKET" \
    --format='value(labels.s1_kit,labels.s1_name)' "${G[@]}"; then
    labels_owned "$PROBE_OUT" || not_ours "Bucket gs://$BUCKET"
  fi
  for s in "$RUN_SA" "$BUILD_SA"; do
    if probe_sa "$s"; then
      sa_owned "$PROBE_OUT" || not_ours "Service account $s"
    fi
  done
}

# read_audit_sink: look up the audit log sink. 'up' does this whatever the settings say, so a sink
# left by an earlier run that stopped part-way is found too. Sets AUDIT_SINK_FOUND (the kit's
# sink exists), AUDIT_SINK_ORPHAN (it exists while the copy is off), AUDIT_SINK_DISABLED and
# AUDIT_SINK_EXCLUDES (someone turned it off or added exclusions). Stops when a sink with the
# kit's name but without its mark is in the way, or when a read fails.
read_audit_sink() {
  local disabled excl
  AUDIT_SINK_FOUND=false
  AUDIT_SINK_ORPHAN=false
  AUDIT_SINK_DISABLED=false
  AUDIT_SINK_EXCLUDES=false
  probe gcloud logging sinks describe "$AUDIT_SINK" --format='value(description)' "${G[@]}" || return 0
  if ! sa_owned "$PROBE_OUT"; then
    # Someone else's sink matters only when the kit would create, change or delete one of this name.
    if [ "$AUDIT_WORM_DAYS" -gt 0 ] || [ "$PREV_WORM_DAYS" -gt 0 ]; then
      not_ours "Log sink $AUDIT_SINK"
    fi
    return 0
  fi
  AUDIT_SINK_FOUND=true
  if [ "$AUDIT_WORM_DAYS" -eq 0 ] && [ "$PREV_WORM_DAYS" -eq 0 ]; then
    AUDIT_SINK_ORPHAN=true
  fi
  disabled=$(query "" gcloud logging sinks describe "$AUDIT_SINK" --format='value(disabled)' "${G[@]}") ||
    die "could not read whether log sink $AUDIT_SINK is turned off"
  case "$disabled" in
    True | true) AUDIT_SINK_DISABLED=true ;;
    "" | False | false) ;;
    *) die "unexpected state '$disabled' of log sink $AUDIT_SINK" ;;
  esac
  excl=$(query "" gcloud logging sinks describe "$AUDIT_SINK" --format='value(exclusions[].name)' "${G[@]}") ||
    die "could not read the exclusions of log sink $AUDIT_SINK"
  [ -z "$excl" ] || AUDIT_SINK_EXCLUDES=true
}

# read_audit_bucket: look up the audit bucket. Sets AUDIT_BUCKET_FOUND, AUDIT_LOCKED and
# AUDIT_PERIOD (the retention period in seconds, empty when there is no policy). Stops when the
# bucket exists without the kit's labels, or when a read fails.
read_audit_bucket() {
  local locked period
  AUDIT_BUCKET_FOUND=false
  AUDIT_LOCKED=false
  AUDIT_PERIOD=""
  probe gcloud storage buckets describe "gs://$AUDIT_BUCKET" \
    --format='value(labels.s1_kit,labels.s1_name)' "${G[@]}" || return 0
  labels_owned "$PROBE_OUT" || not_ours "Bucket gs://$AUDIT_BUCKET"
  AUDIT_BUCKET_FOUND=true
  locked=$(query "" gcloud storage buckets describe "gs://$AUDIT_BUCKET" \
    --format='value(retention_policy.isLocked)' "${G[@]}") ||
    die "could not read the retention policy of gs://$AUDIT_BUCKET"
  period=$(query "" gcloud storage buckets describe "gs://$AUDIT_BUCKET" \
    --format='value(retention_policy.retentionPeriod)' "${G[@]}") ||
    die "could not read the retention policy of gs://$AUDIT_BUCKET"
  case "$locked" in True | true) AUDIT_LOCKED=true ;; "" | False | false) ;; *) die "unexpected lock state '$locked' on gs://$AUDIT_BUCKET" ;; esac
  period=${period%s}
  [ -z "$period" ] || [[ $period =~ ^[0-9]+$ ]] || die "unexpected retention period '$period' on gs://$AUDIT_BUCKET"
  AUDIT_PERIOD=$period
}

# The audit filter: the server's audit lines only. Each one is a JSON line with the constant
# top-level key mcp_audit, which Cloud Run keeps in jsonPayload.
audit_filter() {
  printf 'resource.type="cloud_run_revision" AND resource.labels.service_name="%s" AND jsonPayload.mcp_audit="v1"' "$SERVICE"
}

# setup_audit_archive PROJECT_NUMBER: the write-once copy. The bucket's retention policy is set
# when it is created and is not locked (--audit-worm-lock locks it at the end of 'up'). The sink
# copies the audit lines into it, and its writer identity may only create objects there. The
# runtime service account gets no role on the bucket.
setup_audit_archive() {
  local want=$((AUDIT_WORM_DAYS * 86400)) filter writer
  if $AUDIT_BUCKET_FOUND; then
    if [ "$AUDIT_PERIOD" != "$want" ]; then
      say "Setting the retention period of gs://$AUDIT_BUCKET to $AUDIT_WORM_DAYS days"
      run gcloud storage buckets update "gs://$AUDIT_BUCKET" --retention-period="${AUDIT_WORM_DAYS}d" "${G[@]}" ||
        die "could not set the retention period of gs://$AUDIT_BUCKET (a locked period can only be raised)"
    fi
  else
    say "Creating audit bucket gs://$AUDIT_BUCKET (retention $AUDIT_WORM_DAYS days, not locked)"
    run gcloud storage buckets create "gs://$AUDIT_BUCKET" --location="$REGION" \
      --uniform-bucket-level-access --public-access-prevention --soft-delete-duration=0 \
      --retention-period="${AUDIT_WORM_DAYS}d" --labels="$LABELS" "${G[@]}" ||
      die "could not create bucket gs://$AUDIT_BUCKET"
  fi
  filter=$(audit_filter)
  if $AUDIT_SINK_FOUND; then
    # The update sets the destination and the filter again. A sink someone turned off, or gave
    # exclusions, is put back as the kit made it.
    local repair=()
    if $AUDIT_SINK_DISABLED; then
      say "Log sink $AUDIT_SINK is turned off; turning it back on"
      repair+=(--no-disabled)
    fi
    if $AUDIT_SINK_EXCLUDES; then
      say "Log sink $AUDIT_SINK has exclusions, which would keep audit records out of the copy; removing them"
      repair+=(--clear-exclusions)
    fi
    run gcloud logging sinks update "$AUDIT_SINK" "storage.googleapis.com/$AUDIT_BUCKET" \
      --log-filter="$filter" ${repair[@]+"${repair[@]}"} "${G[@]}" || die "could not update log sink $AUDIT_SINK"
  else
    say "Creating log sink $AUDIT_SINK to gs://$AUDIT_BUCKET"
    run gcloud logging sinks create "$AUDIT_SINK" "storage.googleapis.com/$AUDIT_BUCKET" \
      --log-filter="$filter" --description="Created by deploy/gcp/deploy.sh $SA_MARK" "${G[@]}" ||
      die "could not create log sink $AUDIT_SINK"
  fi
  writer=$(query "serviceAccount:service-$1@gcp-sa-logging.iam.gserviceaccount.com" \
    gcloud logging sinks describe "$AUDIT_SINK" --format='value(writerIdentity)' "${G[@]}") ||
    die "could not read the writer identity of log sink $AUDIT_SINK"
  [[ $writer == serviceAccount:* ]] || die "log sink $AUDIT_SINK has no service account writer identity"
  retry 5 10 gcloud storage buckets add-iam-policy-binding "gs://$AUDIT_BUCKET" \
    --member="$writer" --role=roles/storage.objectCreator "${G[@]}" >/dev/null ||
    die "could not let the log sink's writer identity create objects in gs://$AUDIT_BUCKET"
}

# Fill in every setting not given on the command line from the running service (environment
# variables and s1_* labels), or the default for a new service.
KEPT=""
setting() {
  local var=$1 key=$2 prev=$3 def=$4
  given "$key" && return 0
  if $SVC_FOUND && [ -n "$prev" ]; then
    printf -v "$var" '%s' "$prev"
    KEPT="$KEPT $key"
  else
    printf -v "$var" '%s' "$def"
  fi
}

apply_settings() {
  local prev_auth prev_iam was_entra=false key
  prev_auth=$(svc_env MCP_AUTH)
  [ -n "$prev_auth" ] || prev_auth=$(svc_get metadata.labels.s1_auth)
  prev_iam=$(svc_get metadata.labels.s1_iam_check)
  if [ -z "$prev_iam" ] && [ "$(svc_get 'metadata.annotations.run.googleapis.com/invoker-iam-disabled')" = true ]; then
    prev_iam=false
  fi
  setting AUTH_MODE auth "$prev_auth" bearer
  setting TOOLS tools "$(svc_env MCP_TOOLS)" ""
  setting SCOPE scope "$(svc_env S1_SCOPE)" ""
  setting READ_ONLY read-only "$(svc_env S1_READ_ONLY)" true
  setting SKILL_SCRIPTS skill-scripts "$(svc_env MCP_SKILL_SCRIPTS)" true
  setting WARM warm "$(svc_get metadata.labels.s1_warm)" false
  setting MAX_INSTANCES max-instances "$(svc_get metadata.labels.s1_max)" 3
  setting LOCAL_BUILD local-build "$(svc_get metadata.labels.s1_local_build)" false
  setting INVOKER_CHECK invoker-iam-check "$prev_iam" true
  # Audit trail. The environment variables are the record; the s1_audit_* labels back them up.
  PREV_AUDIT_SIEM=$(svc_env MCP_AUDIT_SIEM)
  case "$PREV_AUDIT_SIEM" in
    on) PREV_AUDIT_SIEM=true ;;
    off) PREV_AUDIT_SIEM=false ;;
    *) PREV_AUDIT_SIEM=$(svc_get metadata.labels.s1_audit_siem) ;;
  esac
  local prev_fail
  prev_fail=$(svc_env MCP_AUDIT_FAIL_MODE)
  [ -n "$prev_fail" ] || prev_fail=$(svc_get metadata.labels.s1_audit_fail)
  PREV_WORM_DAYS=$(svc_get metadata.labels.s1_audit_worm)
  setting AUDIT_SIEM audit-siem "$PREV_AUDIT_SIEM" true
  setting AUDIT_FAIL_MODE audit-fail-mode "$prev_fail" open
  setting AUDIT_WORM_DAYS audit-worm-days "$PREV_WORM_DAYS" 0
  setting HEC_URL audit-hec-url "$(svc_env MCP_AUDIT_HEC_URL)" ""
  # S1_HEC_INGEST_URL only fills in a URL that is not deployed yet; it never replaces one.
  if [ -n "$HEC_URL_FALLBACK" ] && [ "$AUDIT_SIEM" = true ]; then
    if [ -z "$HEC_URL" ]; then
      say "Using S1_HEC_INGEST_URL as the AI SIEM ingest URL (MCP_AUDIT_HEC_URL is not set)"
      HEC_URL=$HEC_URL_FALLBACK
    elif [ "${HEC_URL_FALLBACK%/}" != "$HEC_URL" ]; then
      say "Ignoring S1_HEC_INGEST_URL: the deployed AI SIEM ingest URL is kept (pass --audit-hec-url to change it)"
    fi
  fi
  HEC_URL_FALLBACK=""
  [[ $PREV_WORM_DAYS =~ ^[0-9]{1,6}$ ]] || PREV_WORM_DAYS=0
  if ! given size; then
    setting SIZE size "$(svc_get metadata.labels.s1_size)" small
  fi

  if $SVC_FOUND && [ -n "$prev_auth" ] && [ "$prev_auth" != "$AUTH_MODE" ]; then
    say "Changing caller authentication from $prev_auth to $AUTH_MODE (--auth)"
    if [ "$AUTH_MODE" = bearer ]; then
      # The key from before the switch may have been treated as retired: make a new one.
      ROTATE_KEY=true
      say "Switching back to an access key: a new key is made (deploy.sh key prints it)"
    fi
  fi
  # An option of another sign-in mode would be ignored, and with it the limit it asks for.
  if [ "$AUTH_MODE" != entra ]; then
    for key in tenant-id audience scopes client-ids roles write-roles; do
      ! given "entra-$key" || die "--entra-$key needs --auth entra (this run uses --auth $AUTH_MODE)"
    done
  fi
  if [ "$AUTH_MODE" != okta ]; then
    for key in issuer audience scopes client-ids groups-claim read-groups write-groups; do
      ! given "okta-$key" || die "--okta-$key needs --auth okta (this run uses --auth $AUTH_MODE)"
    done
  fi
  if [ "$AUTH_MODE" = entra ]; then
    $SVC_FOUND && [ "$prev_auth" = entra ] && was_entra=true
    if $was_entra; then
      given entra-tenant-id || ENTRA_TENANT_ID=$(svc_env MCP_ENTRA_TENANT_ID)
      given entra-audience || ENTRA_AUDIENCE=$(svc_env MCP_ENTRA_AUDIENCE)
      given entra-scopes || ENTRA_SCOPES=$(svc_env MCP_ENTRA_REQUIRED_SCOPES)
      given entra-client-ids || ENTRA_CLIENT_IDS=$(svc_env MCP_ENTRA_ALLOWED_CLIENT_IDS)
      given entra-roles || ENTRA_ROLES=$(svc_env MCP_ENTRA_REQUIRED_ROLES)
      given entra-write-roles || ENTRA_WRITE_ROLES=$(svc_env MCP_ENTRA_WRITE_ROLES)
      KEPT="$KEPT entra-settings"
    elif ! given entra-scopes; then
      # With only app roles and no pinned calling apps, the role is the check: no scope default.
      if [ -n "$ENTRA_ROLES" ] && [ -z "$ENTRA_CLIENT_IDS" ]; then ENTRA_SCOPES=""; else ENTRA_SCOPES=mcp.access; fi
    fi
    [[ $ENTRA_TENANT_ID =~ ^[0-9a-fA-F-]{36}$ ]] || die "--auth entra needs --entra-tenant-id (a directory id, not a domain name)"
    [ -n "$ENTRA_AUDIENCE" ] || die "--auth entra needs --entra-audience"
    [ -n "$ENTRA_SCOPES$ENTRA_ROLES" ] || die "--auth entra needs --entra-scopes or --entra-roles"
    [ -n "$ENTRA_CLIENT_IDS$ENTRA_ROLES" ] || die "--auth entra needs --entra-client-ids or --entra-roles"
  fi
  if [ "$AUTH_MODE" = okta ]; then
    if $SVC_FOUND && [ "$prev_auth" = okta ]; then
      given okta-issuer || OKTA_ISSUER=$(svc_env MCP_OKTA_ISSUER)
      given okta-audience || OKTA_AUDIENCE=$(svc_env MCP_OKTA_AUDIENCE)
      given okta-scopes || OKTA_SCOPES=$(svc_env MCP_OKTA_REQUIRED_SCOPES)
      given okta-client-ids || OKTA_CLIENT_IDS=$(svc_env MCP_OKTA_ALLOWED_CLIENT_IDS)
      given okta-groups-claim || OKTA_GROUPS_CLAIM=$(svc_env MCP_OKTA_GROUPS_CLAIM)
      given okta-read-groups || OKTA_READ_GROUPS=$(svc_env MCP_OKTA_READ_GROUPS)
      given okta-write-groups || OKTA_WRITE_GROUPS=$(svc_env MCP_OKTA_WRITE_GROUPS)
      KEPT="$KEPT okta-settings"
    fi
    [ -n "$OKTA_SCOPES" ] || OKTA_SCOPES=mcp.access
    [ -n "$OKTA_GROUPS_CLAIM" ] || OKTA_GROUPS_CLAIM=groups
    [[ $OKTA_ISSUER =~ ^https://[[:lower:][:digit:].-]+/oauth2/[A-Za-z0-9_-]+$ ]] ||
      die "--auth okta needs --okta-issuer, a custom authorization server: https://<okta domain>/oauth2/<id>, with the domain in lower case"
    [ -n "$OKTA_AUDIENCE" ] || die "--auth okta needs --okta-audience"
    [ -n "$OKTA_CLIENT_IDS$OKTA_READ_GROUPS" ] || die "--auth okta needs --okta-client-ids or --okta-read-groups"
    [ "$READ_ONLY" = true ] || [ -n "$OKTA_WRITE_GROUPS" ] || die "--auth okta with --read-write needs --okta-write-groups"
  fi
  check_settings
  if $AUDIT_WORM_LOCK && [ "$AUDIT_WORM_DAYS" -eq 0 ]; then
    die "--audit-worm-lock needs the write-once copy: add --audit-worm-days <days>"
  fi
  # Only AI SIEM can acknowledge a record, so the server refuses to start with a closed fail mode
  # and sending off. Stop here, before anything changes.
  if ! $AUDIT_SIEM && [ "$AUDIT_FAIL_MODE" != open ]; then
    if given audit-fail-mode; then
      die "--audit-fail-mode $AUDIT_FAIL_MODE needs AI SIEM sending, which is off: use it with --audit-siem, or pass --audit-fail-mode open"
    fi
    die "the service's audit fail mode is $AUDIT_FAIL_MODE, which needs AI SIEM sending: add --audit-fail-mode open to turn sending off"
  fi
  case "$SIZE" in
    small) MEMORY=1Gi ;;
    medium) MEMORY=2Gi ;;
  esac
}

build_image() {
  local version tag vcs_ref arg bargs=() yargs=""
  find_source_root
  version=$(source_version)
  tag="$version"
  vcs_ref=$(git -C "$SRC_ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)
  IMAGE="${REGISTRY_HOST}/${PROJECT}/${REPO}/${IMAGE_NAME}:${tag}"
  while IFS= read -r arg; do
    bargs+=("--build-arg=$arg")
    yargs="$yargs '--build-arg', '$arg',"
  done < <(build_args "$version" "$vcs_ref")

  # Cloud Build uploads its source folder, so it gets the limited copy, never the checkout.
  STAGE="$TMP/build-context"
  mkdir "$STAGE"
  stage_build_context "$STAGE"
  cp "$SCRIPT_DIR/gcloudignore" "$STAGE/.gcloudignore"

  if $LOCAL_BUILD; then
    say "Building $IMAGE locally for linux/amd64 and pushing it"
    run gcloud auth configure-docker "$REGISTRY_HOST" --quiet --no-log-http
    run docker buildx build --platform=linux/amd64 -f "$STAGE/$DOCKER_DIR/Dockerfile" \
      "${bargs[@]}" -t "$IMAGE" --push "$STAGE" ||
      die "the local build or push failed"
  else
    say "Building $IMAGE with Cloud Build"
    cat >"$TMP/cloudbuild.yaml" <<EOF
# Generated by deploy/gcp/deploy.sh
steps:
  - name: gcr.io/cloud-builders/docker
    env: ['DOCKER_BUILDKIT=1']
    args: ['build', '--platform=linux/amd64', '-f', '$DOCKER_DIR/Dockerfile',
          $yargs '-t', '$IMAGE', '.']
images: ['$IMAGE']
serviceAccount: 'projects/$PROJECT/serviceAccounts/$BUILD_SA'
logsBucket: 'gs://$BUCKET'
options:
  logging: GCS_ONLY
timeout: 1800s
EOF
    if $DRY_RUN; then
      say "--- generated cloudbuild.yaml ---"
      cat "$TMP/cloudbuild.yaml" >&2
      say "---"
    fi
    retry 2 30 gcloud builds submit "$STAGE" --config="$TMP/cloudbuild.yaml" \
      --ignore-file=.gcloudignore --gcs-source-staging-dir="gs://$BUCKET/source" \
      --region="$REGION" "${G[@]}" || die "the Cloud Build build failed (see its log above)"
  fi

  rm -rf -- "$STAGE"
  STAGE=""

  DIGEST=$(query "sha256:<digest>" gcloud artifacts docker images describe "$IMAGE" \
    --format="value(image_summary.digest)" "${G[@]}") || die "could not read the digest of $IMAGE"
  [[ $DIGEST == sha256:* ]] || die "could not read the digest of $IMAGE"
  IMAGE_REF="${REGISTRY_HOST}/${PROJECT}/${REPO}/${IMAGE_NAME}@${DIGEST}"
  say "Image: $IMAGE_REF"
}

write_env_file() {
  local public_url=$1 hosts=$2 f="$TMP/env.yaml"
  {
    printf 'MCP_HOST: %s\n' "$(yaml_quote 0.0.0.0)"
    printf 'MCP_PORT: %s\n' "$(yaml_quote 8080)"
    printf 'MCP_PUBLIC_URL: %s\n' "$(yaml_quote "$public_url")"
    printf 'MCP_ALLOWED_HOSTS: %s\n' "$(yaml_quote "$hosts")"
    printf 'MCP_TRUST_PROXY: %s\n' "$(yaml_quote true)"
    printf 'MCP_AUTH: %s\n' "$(yaml_quote "$AUTH_MODE")"
    printf 'S1_READ_ONLY: %s\n' "$(yaml_quote "$READ_ONLY")"
    # The server refuses to start with write open to every caller unless this says so.
    if [ "$READ_ONLY" = false ]; then
      case "$AUTH_MODE:$ENTRA_WRITE_ROLES" in
        bearer:* | entra:) printf 'MCP_ALLOW_ALL_CALLERS_WRITE: %s\n' "$(yaml_quote true)" ;;
      esac
    fi
    printf 'MCP_SKILL_SCRIPTS: %s\n' "$(yaml_quote "$SKILL_SCRIPTS")"
    # Audit trail. The Log Write Key comes from Secret Manager as MCP_AUDIT_HEC_TOKEN. Cloud Run
    # gives an instance CPU only while it handles a request, so each reply waits for AI SIEM to
    # acknowledge its audit records (sync delivery) instead of relying on a background flush.
    if $AUDIT_SIEM; then
      printf 'MCP_AUDIT_SIEM: %s\n' "$(yaml_quote on)"
    else
      printf 'MCP_AUDIT_SIEM: %s\n' "$(yaml_quote off)"
    fi
    [ -z "$HEC_URL" ] || printf 'MCP_AUDIT_HEC_URL: %s\n' "$(yaml_quote "$HEC_URL")"
    printf 'MCP_AUDIT_FAIL_MODE: %s\n' "$(yaml_quote "$AUDIT_FAIL_MODE")"
    printf 'MCP_AUDIT_CLOUD: %s\n' "$(yaml_quote GCP)"
    printf 'MCP_AUDIT_DELIVERY: %s\n' "$(yaml_quote sync)"
    [ -z "$SCOPE" ] || printf 'S1_SCOPE: %s\n' "$(yaml_quote "$SCOPE")"
    [ -z "$TOOLS" ] || printf 'MCP_TOOLS: %s\n' "$(yaml_quote "$TOOLS")"
    if [ "$AUTH_MODE" = entra ]; then
      printf 'MCP_ENTRA_TENANT_ID: %s\n' "$(yaml_quote "$ENTRA_TENANT_ID")"
      printf 'MCP_ENTRA_AUDIENCE: %s\n' "$(yaml_quote "$ENTRA_AUDIENCE")"
      [ -z "$ENTRA_SCOPES" ] || printf 'MCP_ENTRA_REQUIRED_SCOPES: %s\n' "$(yaml_quote "$ENTRA_SCOPES")"
      [ -z "$ENTRA_CLIENT_IDS" ] || printf 'MCP_ENTRA_ALLOWED_CLIENT_IDS: %s\n' "$(yaml_quote "$ENTRA_CLIENT_IDS")"
      [ -z "$ENTRA_ROLES" ] || printf 'MCP_ENTRA_REQUIRED_ROLES: %s\n' "$(yaml_quote "$ENTRA_ROLES")"
      [ -z "$ENTRA_WRITE_ROLES" ] || printf 'MCP_ENTRA_WRITE_ROLES: %s\n' "$(yaml_quote "$ENTRA_WRITE_ROLES")"
    fi
    if [ "$AUTH_MODE" = okta ]; then
      printf 'MCP_OKTA_ISSUER: %s\n' "$(yaml_quote "$OKTA_ISSUER")"
      printf 'MCP_OKTA_AUDIENCE: %s\n' "$(yaml_quote "$OKTA_AUDIENCE")"
      printf 'MCP_OKTA_REQUIRED_SCOPES: %s\n' "$(yaml_quote "$OKTA_SCOPES")"
      printf 'MCP_OKTA_GROUPS_CLAIM: %s\n' "$(yaml_quote "$OKTA_GROUPS_CLAIM")"
      [ -z "$OKTA_CLIENT_IDS" ] || printf 'MCP_OKTA_ALLOWED_CLIENT_IDS: %s\n' "$(yaml_quote "$OKTA_CLIENT_IDS")"
      [ -z "$OKTA_READ_GROUPS" ] || printf 'MCP_OKTA_READ_GROUPS: %s\n' "$(yaml_quote "$OKTA_READ_GROUPS")"
      [ -z "$OKTA_WRITE_GROUPS" ] || printf 'MCP_OKTA_WRITE_GROUPS: %s\n' "$(yaml_quote "$OKTA_WRITE_GROUPS")"
    fi
  } >"$f"
  if $DRY_RUN; then
    say "--- generated env.yaml (no secrets in it) ---"
    cat "$f" >&2
    say "---"
  fi
  ENV_FILE=$f
}

# hosts_for URL...: the comma separated hosts of the URLs plus the predictable run.app host.
hosts_for() {
  local u h out=""
  for u in "$@" "$DET_URL"; do
    h=$(url_host "$u")
    case ",$out," in *",$h,"*) ;; *) out="${out:+$out,}$h" ;; esac
  done
  printf '%s' "$out"
}

cmd_up() {
  if ! $DRY_RUN; then
    need_tools gcloud curl openssl
  fi
  capture_credentials
  NEW_IAM=false

  local project_number
  project_number=$(query "<project-number>" gcloud projects describe "$PROJECT" \
    --format="value(projectNumber)" --quiet --no-log-http) || die "could not read project $PROJECT"
  [[ $project_number =~ ^[0-9]+$ ]] || $DRY_RUN || die "could not read the project number of $PROJECT"

  # Cloud Logging holds the service's logs and the audit records in every deployment, and 'up'
  # reads the project's log sinks, so its API is always on.
  say "Enabling the APIs this kit uses (they stay enabled after 'down')"
  run gcloud services enable run.googleapis.com secretmanager.googleapis.com \
    artifactregistry.googleapis.com iam.googleapis.com logging.googleapis.com "${G[@]}" ||
    die "could not enable the APIs"

  load_service
  if $SVC_FOUND; then
    svc_owned || not_ours "Cloud Run service $SERVICE"
  fi
  apply_settings
  read_audit_sink
  if $LOCAL_BUILD && ! $DRY_RUN; then need_tools docker git; fi
  say "Project $PROJECT, region $REGION, name $NAME"
  say "Settings: auth $AUTH_MODE, size $SIZE, warm $WARM, max instances $MAX_INSTANCES," \
    "read-only $READ_ONLY, skill scripts $SKILL_SCRIPTS, tools ${TOOLS:-all}, scope ${SCOPE:-none}," \
    "invoker IAM check $INVOKER_CHECK, local build $LOCAL_BUILD"
  local worm_text="off" siem_text="off"
  [ "$AUDIT_WORM_DAYS" -eq 0 ] || worm_text="$AUDIT_WORM_DAYS days"
  if $AUDIT_SIEM; then siem_text=on; fi
  say "Audit trail: AI SIEM $siem_text, fail mode $AUDIT_FAIL_MODE, write-once copy $worm_text"
  [ -z "$KEPT" ] || say "Kept from the running service:$KEPT"

  # Security settings that weaken the audit trail, or cannot be undone, need a confirmation.
  if ! $AUDIT_SIEM && [ "$PREV_AUDIT_SIEM" != false ]; then
    confirm "This turns off sending audit records to AI SIEM (--no-audit-siem). The records still" \
      "go to Cloud Logging, but no longer to the read-only store in AI SIEM."
  fi
  if [ "$AUDIT_WORM_DAYS" -eq 0 ] && [ "$PREV_WORM_DAYS" -gt 0 ]; then
    confirm "This stops the write-once audit copy (--audit-worm-days 0): the log sink $AUDIT_SINK is" \
      "deleted. The bucket gs://$AUDIT_BUCKET and the records in it are kept."
  elif $AUDIT_SINK_ORPHAN; then
    confirm "The log sink $AUDIT_SINK still copies audit records to gs://$AUDIT_BUCKET, but the write-once" \
      "copy is off for this service (an earlier 'up' may have stopped part-way). The sink is deleted;" \
      "the bucket and the records in it are kept. To keep the copy, pass --audit-worm-days <days> instead."
  fi

  if [ "$AUDIT_WORM_DAYS" -gt 0 ] || [ "$PREV_WORM_DAYS" -gt 0 ]; then
    run gcloud services enable storage.googleapis.com "${G[@]}" ||
      die "could not enable the Cloud Storage API"
  fi

  check_ownership

  if $AUDIT_WORM_LOCK && ! $AUDIT_LOCKED; then
    confirm "This locks the retention policy of gs://$AUDIT_BUCKET ($AUDIT_WORM_DAYS days). It cannot be" \
      "undone: the period can then only be raised, no object can be deleted before it is older than" \
      "the period, the bucket cannot be deleted until then, and Cloud Storage puts a lien on project" \
      "$PROJECT that blocks deleting the project."
  fi

  if ! $LOCAL_BUILD; then
    run gcloud services enable cloudbuild.googleapis.com "${G[@]}" || die "could not enable the Cloud Build API"
  fi

  prompt_credentials

  if probe gcloud artifacts repositories describe "$REPO" --location="$REGION" \
    --format='value(labels.s1_kit,labels.s1_name)' "${G[@]}"; then
    labels_owned "$PROBE_OUT" || not_ours "Artifact Registry repository $REPO"
  else
    say "Creating Artifact Registry repository $REPO"
    run gcloud artifacts repositories create "$REPO" --location="$REGION" \
      --repository-format=docker --description="SentinelOne SecOps MCP images ($KIT_LABEL)" \
      --labels="$LABELS" "${G[@]}" || die "could not create repository $REPO"
  fi

  if ! $LOCAL_BUILD; then
    if probe gcloud storage buckets describe "gs://$BUCKET" \
      --format='value(labels.s1_kit,labels.s1_name)' "${G[@]}"; then
      labels_owned "$PROBE_OUT" || not_ours "Bucket gs://$BUCKET"
    else
      say "Creating Cloud Build staging bucket gs://$BUCKET"
      run gcloud storage buckets create "gs://$BUCKET" --location="$REGION" \
        --uniform-bucket-level-access --public-access-prevention --soft-delete-duration=0 \
        --labels="$LABELS" "${G[@]}" || die "could not create bucket gs://$BUCKET"
    fi
    ensure_service_account "$BUILD_SA_ID" "$BUILD_SA" "image builds"
    # Bucket and repository level grants only: nothing at the project level. A new service
    # account can be refused as a member for a short while, hence the retries.
    local role
    for role in roles/storage.objectAdmin roles/storage.legacyBucketReader; do
      retry 5 10 gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" \
        --member="serviceAccount:${BUILD_SA}" --role="$role" "${G[@]}" >/dev/null ||
        die "could not grant $role on gs://$BUCKET to $BUILD_SA"
    done
    retry 5 10 gcloud artifacts repositories add-iam-policy-binding "$REPO" --location="$REGION" \
      --member="serviceAccount:${BUILD_SA}" --role=roles/artifactregistry.writer "${G[@]}" >/dev/null ||
      die "could not grant roles/artifactregistry.writer on $REPO to $BUILD_SA"
  fi
  ensure_service_account "$RUN_SA_ID" "$RUN_SA" "Cloud Run runtime"

  # Secrets, each readable by the runtime service account only (secret-level grants).
  local secrets key=""
  ensure_secret "$SECRET_URL" "$CONSOLE_URL"
  secrets="S1_CONSOLE_URL=${SECRET_URL}:${SECRET_VERSION}"
  ensure_secret "$SECRET_TOKEN" "$CONSOLE_TOKEN"
  secrets="${secrets},S1_CONSOLE_API_TOKEN=${SECRET_TOKEN}:${SECRET_VERSION}"
  CONSOLE_TOKEN=""
  if [ "$AUTH_MODE" = bearer ]; then
    if $ROTATE_KEY || ! secret_exists "$SECRET_KEY"; then
      if $DRY_RUN; then key="<generated>"; else key=$(openssl rand -hex 32); fi
      $ROTATE_KEY && say "Rotating the access key: clients need the new key (deploy.sh key)"
    fi
    ensure_secret "$SECRET_KEY" "$key"
    key=""
    secrets="${secrets},MCP_BEARER_TOKENS=${SECRET_KEY}:${SECRET_VERSION}"
  fi
  if [ -n "$VT_KEY" ] || secret_exists "$SECRET_VT"; then
    ensure_secret "$SECRET_VT" "$VT_KEY"
    secrets="${secrets},VIRUSTOTAL_API_KEY=${SECRET_VT}:${SECRET_VERSION}"
  fi
  if [ -n "$SHODAN_KEY" ] || secret_exists "$SECRET_SHODAN"; then
    ensure_secret "$SECRET_SHODAN" "$SHODAN_KEY"
    secrets="${secrets},SHODAN_API_KEY=${SECRET_SHODAN}:${SECRET_VERSION}"
  fi
  VT_KEY=""
  SHODAN_KEY=""
  if $AUDIT_SIEM; then
    ensure_secret "$SECRET_HEC_TOKEN" "$HEC_TOKEN"
    secrets="${secrets},MCP_AUDIT_HEC_TOKEN=${SECRET_HEC_TOKEN}:${SECRET_VERSION}"
  fi
  HEC_TOKEN=""

  # The write-once copy goes in place before the deploy, so the sink exists when the new revision
  # writes its first audit record.
  if [ "$AUDIT_WORM_DAYS" -gt 0 ]; then
    setup_audit_archive "$project_number"
  elif $AUDIT_SINK_FOUND || { $DRY_RUN && [ "$PREV_WORM_DAYS" -gt 0 ]; }; then
    say "Deleting log sink $AUDIT_SINK; the bucket gs://$AUDIT_BUCKET and its records are kept"
    run gcloud logging sinks delete "$AUDIT_SINK" "${G[@]}" || die "could not delete log sink $AUDIT_SINK"
  fi

  if $NEW_IAM && ! $DRY_RUN; then
    say "Waiting 30s for the new service accounts and grants to apply"
    sleep 30
  fi

  build_image

  # The public URL. Cloud Run's predictable URL is known before the first deploy; the URLs the
  # service reports are read afterwards, and the settings are updated if they differ.
  local public_url hosts min_instances urls
  DET_URL="https://${SERVICE}-${project_number}.${REGION}.run.app"
  public_url=$DET_URL
  urls=$(svc_urls)
  [ -z "$urls" ] || public_url=${urls%% *}
  # shellcheck disable=SC2086 # urls is a space separated list of https URLs
  hosts=$(hosts_for $urls)
  write_env_file "$public_url" "$hosts"

  if $WARM; then min_instances=1; else min_instances=0; fi
  local access_flags=(--no-invoker-iam-check)
  if $INVOKER_CHECK; then
    access_flags=(--allow-unauthenticated)
    if [ "$(svc_get 'metadata.annotations.run.googleapis.com/invoker-iam-disabled')" = true ]; then
      access_flags+=(--invoker-iam-check)
    fi
  fi

  say "Deploying Cloud Run service $SERVICE"
  # The image runs the stdio server by default; --args=serve runs MCP over HTTP.
  retry 2 30 gcloud run deploy "$SERVICE" --image="$IMAGE_REF" --args=serve --region="$REGION" \
    --service-account="$RUN_SA" "${access_flags[@]}" --ingress=all --port=8080 \
    --cpu=1 --memory="$MEMORY" --concurrency=20 --timeout="$FRONT_DOOR_TIMEOUT" \
    --min-instances="$min_instances" --max-instances="$MAX_INSTANCES" \
    --execution-environment=gen2 --cpu-boost \
    --startup-probe="httpGet.path=/healthz,httpGet.port=8080,periodSeconds=5,failureThreshold=24" \
    --liveness-probe="httpGet.path=/healthz,httpGet.port=8080,periodSeconds=30" \
    --env-vars-file="$ENV_FILE" --set-secrets="$secrets" \
    --labels="${LABELS},s1_auth=${AUTH_MODE},s1_size=${SIZE},s1_warm=${WARM},s1_max=${MAX_INSTANCES},s1_local_build=${LOCAL_BUILD},s1_iam_check=${INVOKER_CHECK},s1_audit_siem=${AUDIT_SIEM},s1_audit_worm=${AUDIT_WORM_DAYS},s1_audit_fail=${AUDIT_FAIL_MODE}" \
    "${G[@]}" || die "the Cloud Run deploy failed"

  local new_public new_hosts
  load_service
  if $DRY_RUN; then
    urls=$DET_URL
  else
    $SVC_FOUND || die "the deploy finished but the service $SERVICE cannot be found"
    urls=$(svc_urls)
    [ -n "$urls" ] || die "the deploy finished but the service reports no https URL; run 'status' later"
  fi
  new_public=${urls%% *}
  # shellcheck disable=SC2086 # urls is a space separated list of https URLs
  new_hosts=$(hosts_for $urls)
  if [ "$new_public" != "$public_url" ] || [ "$new_hosts" != "$hosts" ]; then
    write_env_file "$new_public" "$new_hosts"
    say "Setting MCP_PUBLIC_URL to $new_public and MCP_ALLOWED_HOSTS to $new_hosts"
    run gcloud run services update "$SERVICE" --region="$REGION" --env-vars-file="$ENV_FILE" "${G[@]}" ||
      die "could not update MCP_PUBLIC_URL; run 'up' again"
    public_url=$new_public
  fi

  disable_replaced_versions
  $AUDIT_SIEM || revoke_hec_key_access

  if $AUDIT_WORM_LOCK; then
    if $AUDIT_LOCKED; then
      say "The retention policy of gs://$AUDIT_BUCKET is already locked"
    else
      say "Locking the retention policy of gs://$AUDIT_BUCKET ($AUDIT_WORM_DAYS days)"
      run gcloud storage buckets update "gs://$AUDIT_BUCKET" --lock-retention-period "${G[@]}" ||
        die "the service is deployed, but locking the retention policy of gs://$AUDIT_BUCKET failed; run 'up' with --audit-worm-lock again"
    fi
  fi

  if $INVOKER_CHECK; then
    local policy
    policy=$(query '"allUsers"' gcloud run services get-iam-policy "$SERVICE" --region="$REGION" \
      --format=json "${G[@]}") || die "the service is deployed, but its IAM policy could not be read"
    if [[ $policy != *'"allUsers"'* ]]; then
      say "warning: the service does not let allUsers call it, so every request gets 403 from Google's"
      say "front end. If your organization's policy blocks allUsers, run 'up' again with"
      say "--no-invoker-iam-check."
    fi
  fi

  say ""
  say "MCP URL: ${public_url}/mcp"
  if [ "$AUTH_MODE" = bearer ]; then
    say "Access key: run '$0 key --project $PROJECT --region $REGION --name $NAME'"
  fi
  say ""
  if ! $DRY_RUN; then
    check_url "$public_url" || true
  fi
}

# ---------------------------------------------------------------------------------------------
# status: the four reverse-proxy checks (README.md, Check it)

# load_own_service: read the service for status and key; stop when it is missing or not ours.
load_own_service() {
  load_service
  if $DRY_RUN; then return 0; fi
  $SVC_FOUND || die "service $SERVICE not found in $REGION (pass the --region and --name used for 'up')"
  svc_owned || not_ours "Cloud Run service $SERVICE"
}

# read_key: the access key version the service is pinned to.
read_key() {
  local ref ver
  ref=$(svc_env MCP_BEARER_TOKENS valueFrom.secretKeyRef.name)
  ver=$(svc_env MCP_BEARER_TOKENS valueFrom.secretKeyRef.key)
  if ! $DRY_RUN; then
    [ "$(svc_env MCP_AUTH)" != entra ] || die "the service uses Entra ID authentication; there is no access key"
    [ "$(svc_env MCP_AUTH)" != okta ] || die "the service uses Okta authentication; there is no access key"
    if [ -z "$ref" ] || [ -z "$ver" ]; then
      ver=$(newest_version "$SECRET_KEY") || die "could not list the versions of secret $SECRET_KEY"
      [ -n "$ver" ] || die "secret $SECRET_KEY has no enabled version"
      say "warning: could not read which key version the service uses; showing version $ver, the newest enabled one"
    elif [ "${ref##*/}" != "$SECRET_KEY" ]; then
      die "the service reads its key from secret ${ref##*/}, not $SECRET_KEY"
    fi
  fi
  query "<access-key>" gcloud secrets versions access "${ver:-<version>}" --secret="$SECRET_KEY" "${G[@]}"
}

check_url() {
  local url=$1 auth pass=0 fail=0 code body hdr
  auth=$(svc_env MCP_AUTH)
  [ -n "$auth" ] || auth=$(svc_get metadata.labels.s1_auth)
  [ -n "$auth" ] || auth=bearer
  local list='{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
  local ct='content-type: application/json' acc='accept: application/json, text/event-stream'

  if $DRY_RUN; then
    trace '+' curl -sS --max-time 90 "$url/readyz"
    trace '+' curl -sS -o /dev/null -w '%{http_code}' -X POST "$url/mcp" -H "$ct" -H "$acc" -d "$list"
    trace '+' curl -sS -X POST "$url/mcp" -H "@<header file: Authorization: Bearer ****>" -H "$ct" -H "$acc" -d "$list"
    trace '+' curl -sS --http1.1 -o /dev/null -w '%{http_code}' -X POST "$url/mcp" -H 'Host: other.example' \
      -H "@<header file: Authorization: Bearer ****>" -H "$ct" -d "$list"
    return 0
  fi

  say "Checking $url (a cold start can take a few seconds)"
  report() {
    if [ "$1" = pass ]; then
      pass=$((pass + 1))
      say "PASS  $2"
    elif [ "$1" = skip ]; then
      say "SKIP  $2"
    else
      fail=$((fail + 1))
      say "FAIL  $2"
    fi
  }

  body=$(curl -sS --max-time 90 "$url/readyz" 2>/dev/null || true)
  if [[ $body == *'"ready":true'* ]]; then
    report pass "1. /readyz returns {\"ready\":true}"
  else
    report fail "1. /readyz returned '${body:0:80}' (expected {\"ready\":true}: check the console secrets)"
  fi

  code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 60 -X POST "$url/mcp" \
    -H "$ct" -H "$acc" -d "$list" 2>/dev/null || true)
  if [ "$code" = 401 ]; then
    report pass "2. a call with no credentials gets 401"
  elif [ "$code" = 403 ]; then
    report fail "2. a call with no credentials got 403 (expected 401). Google's front end refused it: the service does not let allUsers call it. If your organization's policy blocks allUsers, run 'up' again with --no-invoker-iam-check"
  else
    report fail "2. a call with no credentials got $code (expected 401)"
  fi

  hdr="$TMP/auth-header"
  if [ "$auth" = bearer ]; then
    local key
    key=$(read_key) || die "could not read the access key from secret $SECRET_KEY"
    [ -n "$key" ] || die "secret $SECRET_KEY is empty"
    printf 'Authorization: Bearer %s\n' "$key" >"$hdr"
    chmod 600 "$hdr"
    key=""
    # For a few minutes after a deploy, some of Google's front ends have not yet received the
    # allUsers grant and answer a call that carries the key with their own 401 page instead of
    # passing it on, so one good call proves little. Wait until 10 calls in a row list the tools
    # (at most 5 minutes). Only the front end's HTML refusal is retried: a refusal from the
    # server itself, or anything else, fails at once.
    local streak=0 refused=0 deadline=$((SECONDS + 300))
    while [ "$streak" -lt 10 ]; do
      body=$(curl -sS --max-time 90 -X POST "$url/mcp" -H @"$hdr" -H "$ct" -H "$acc" \
        -d "$list" 2>/dev/null | head -c 2000 || true)
      if [[ $body == *'"tools"'* ]]; then
        streak=$((streak + 1))
      elif [[ $body == *'<html'* ]] && [ "$SECONDS" -lt "$deadline" ]; then
        streak=0
        refused=$((refused + 1))
        sleep 3
      else
        break
      fi
    done
    if [ "$streak" -ge 10 ] && [ "$refused" -eq 0 ]; then
      report pass "3. a call with the key lists the tools (10 calls in a row)"
    elif [ "$streak" -ge 10 ]; then
      report pass "3. a call with the key lists the tools (10 calls in a row, after Google's front end refused $refused while the new grant reached it)"
    elif [[ $body == *'<html'* ]]; then
      report fail "3. Google's front end still refuses calls with the key after 5 minutes ($refused refused): run 'status' in a few minutes"
    else
      report fail "3. a call with the key did not list the tools: '${body:0:120}'"
    fi
  else
    : >"$hdr"
    report skip "3. listing the tools needs an access token from the identity provider; test it from the client"
  fi

  # HTTP/1.1 so the Host header is sent as written (over HTTP/2 curl turns it into :authority).
  code=$(curl -sS --http1.1 -o /dev/null -w '%{http_code}' --max-time 60 -X POST "$url/mcp" \
    -H 'Host: other.example' -H @"$hdr" -H "$ct" -d "$list" 2>/dev/null || true)
  rm -f "$hdr"
  case "$code" in
    403) report pass "4. another Host header gets 403" ;;
    401) report fail "4. another Host header got 401: the request reached the server's sign-in check without a Host check" ;;
    4??) report pass "4. another Host header gets $code: Google's front end has no route for it, so it never reaches the server" ;;
    *) report fail "4. another Host header got $code (expected a 4xx other than 401; 200 means any Host is accepted)" ;;
  esac

  say "$pass passed, $fail failed"
  [ "$fail" -eq 0 ]
}

cmd_status() {
  $DRY_RUN || need_tools gcloud curl
  local url urls
  load_own_service
  if $DRY_RUN; then
    url="https://${SERVICE}-<project-number>.${REGION}.run.app"
  else
    urls=$(svc_urls)
    [ -n "$urls" ] || die "service $SERVICE has no https URL yet"
    url=${urls%% *}
  fi
  say "MCP URL: ${url}/mcp"
  local rc=0
  check_url "$url" || rc=1
  check_audit || rc=1
  [ "$rc" -eq 0 ]
}

# check_audit: the latest health line of the server's AI SIEM sender, from Cloud Logging, and the
# PowerQuery that confirms the records landed. An accepted upload does not prove the records are
# stored in the site where you look (a key from another scope can be accepted too), so the query
# is the proof.
check_audit() {
  local filter line
  filter="resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"$SERVICE\" AND \"audit sink:\""
  if ! $DRY_RUN; then
    case "$(svc_env MCP_AUDIT_SIEM)" in
      on) ;;
      off)
        say "SKIP  5. audit records are not sent to AI SIEM (--no-audit-siem)"
        return 0
        ;;
      "")
        say "SKIP  5. the service was deployed without the audit settings; run 'up' to add them"
        return 0
        ;;
      *)
        say "SKIP  5. MCP_AUDIT_SIEM on the service is not 'on'; run 'up' to set it"
        return 0
        ;;
    esac
  fi
  if ! line=$(query "" gcloud logging read "$filter" --limit=1 --freshness=7d \
    --format='value(timestamp,textPayload,jsonPayload.message)' "${G[@]}"); then
    say "FAIL  5. could not read the service's logs from Cloud Logging (this needs the Logs Viewer role)"
    return 1
  fi
  line=$(printf '%s' "$line" | tr '\t\r\n' '   ' | sed 's/ *$//')
  case "$line" in
    *"audit sink: unhealthy"*)
      say "FAIL  5. the audit sender reports AI SIEM unhealthy: ${line:0:200}"
      say "      Check the Log Write Key (secret $SECRET_HEC_TOKEN) and MCP_AUDIT_HEC_URL"
      return 1
      ;;
    *"audit sink: internal error"*)
      say "FAIL  5. the audit sender stopped with an internal error: ${line:0:200}"
      say "      Read the service's logs around that time in Cloud Logging"
      return 1
      ;;
    *"audit sink: healthy"*) say "PASS  5. the audit sender reports AI SIEM healthy: ${line:0:200}" ;;
    "")
      $DRY_RUN || say "SKIP  5. no audit sender health line in the last 7 days; it is written after the first" \
        "delivery, so call the server and run status again"
      ;;
    *) say "SKIP  5. the latest audit sender line was not recognised: ${line:0:200}" ;;
  esac
  say ""
  say "To confirm the records landed, run this PowerQuery in the AI SIEM site that owns the Log Write Key:"
  say "  dataSource.name='SelfHosted SecOps MCP Audit Logs' tag != 'logVolume' | group n=count() by metadata.uid | group records=count()"
}

cmd_key() {
  $DRY_RUN || need_tools gcloud
  load_own_service
  if [ -t 1 ]; then say "The access key for $SERVICE (a secret: paste it into the client, do not share it):"; fi
  read_key || die "could not read the access key from secret $SECRET_KEY"
  if ! $DRY_RUN && [ -t 1 ]; then printf '\n'; fi
}

# ---------------------------------------------------------------------------------------------
# down and leftovers

cmd_down() {
  $DRY_RUN || need_tools gcloud
  if ! $ASSUME_YES && ! $DRY_RUN; then
    [ -t 0 ] || die "add --yes to delete without a prompt"
    say "This deletes the Cloud Run service $SERVICE, its secrets, the repository $REPO, the bucket"
    say "gs://$BUCKET, the log sink $AUDIT_SINK and the service accounts $RUN_SA_ID and $BUILD_SA_ID"
    say "in project $PROJECT."
    if $DELETE_WORM; then
      say "It also deletes the write-once audit copy gs://$AUDIT_BUCKET and every record in it, unless"
      say "its retention policy is locked."
    else
      say "The write-once audit copy gs://$AUDIT_BUCKET is kept (add --delete-audit-worm to delete it)."
    fi
    say "Only resources this kit created (labelled s1_kit=$KIT_LABEL, s1_name=$NAME) are deleted."
    local answer
    read -r -p "Type the name ($NAME) to continue: " answer
    [ "$answer" = "$NAME" ] || die "not confirmed"
  fi

  local skipped="" locked="" kept="" unchecked=""
  load_service
  if $SVC_FOUND; then
    svc_owned || not_ours "Cloud Run service $SERVICE"
  fi

  # Look up the audit log sink and the audit bucket before deleting anything, so a lookup that
  # fails (a missing role, for example) stops 'down' while everything is still in place. Sinks
  # take no labels: the kit's mark is in the description. With the Cloud Logging API off, the
  # sinks cannot be read; that is reported at the end instead of read as "no sink".
  local sink_state=absent worm_state=absent
  if ! logging_api_on; then
    sink_state=unchecked
  elif probe gcloud logging sinks describe "$AUDIT_SINK" --format='value(description)' "${G[@]}"; then
    if sa_owned "$PROBE_OUT"; then sink_state=ours; else sink_state=foreign; fi
  fi
  if probe gcloud storage buckets describe "gs://$AUDIT_BUCKET" \
    --format='value(labels.s1_kit,labels.s1_name)' "${G[@]}"; then
    if ! labels_owned "$PROBE_OUT"; then
      worm_state=foreign
    elif ! $DELETE_WORM; then
      worm_state=keep
    else
      read_audit_bucket
      if $AUDIT_LOCKED; then worm_state=locked; else worm_state=delete; fi
    fi
  fi

  # The service first. If it cannot be deleted, stop: the secrets it reads stay in place.
  if $SVC_FOUND || $DRY_RUN; then
    say "Deleting Cloud Run service $SERVICE"
    run gcloud run services delete "$SERVICE" --region="$REGION" "${G[@]}" ||
      die "could not delete the Cloud Run service $SERVICE. Stopped here, so its secrets and the rest are untouched; fix the error and run 'down' again"
  fi

  # The audit log sink next, so nothing new reaches the audit bucket.
  case "$sink_state" in
    ours)
      say "Deleting log sink $AUDIT_SINK"
      run gcloud logging sinks delete "$AUDIT_SINK" "${G[@]}" || die "could not delete log sink $AUDIT_SINK"
      ;;
    foreign) skipped="$skipped log-sink:$AUDIT_SINK" ;;
    unchecked) unchecked="log-sink:$AUDIT_SINK" ;;
    absent)
      if $DRY_RUN; then
        say "Deleting log sink $AUDIT_SINK"
        run gcloud logging sinks delete "$AUDIT_SINK" "${G[@]}"
      fi
      ;;
  esac

  # Secrets with both kit labels. A secret with one of the kit's names but not its labels is left.
  # Secret Manager deletes at once and keeps no recoverable copy.
  local s list
  list=$(query "$SECRET_URL $SECRET_TOKEN $SECRET_KEY $SECRET_HEC_TOKEN" gcloud secrets list \
    --filter="labels.s1_kit~\"^${KIT_LABEL}\$\" AND labels.s1_name~\"^${NAME}\$\"" \
    --format="value(name.basename(),labels.s1_kit,labels.s1_name)" "${G[@]}") ||
    die "could not list the secrets"
  # Check the labels again here, exactly, whatever the filter matched.
  $DRY_RUN || list=$(printf '%s\n' "$list" | awk -F '\t' -v k="$KIT_LABEL" -v n="$NAME" '$2 == k && $3 == n { print $1 }')
  for s in $list; do
    say "Deleting secret $s"
    run gcloud secrets delete "$s" "${G[@]}" || die "could not delete secret $s"
  done
  for s in "$SECRET_URL" "$SECRET_TOKEN" "$SECRET_KEY" "$SECRET_VT" "$SECRET_SHODAN" "$SECRET_HEC_TOKEN"; do
    case " $(printf '%s' "$list" | tr '\n' ' ') " in *" $s "*) continue ;; esac
    if probe gcloud secrets describe "$s" --format='value(labels.s1_kit,labels.s1_name)' "${G[@]}"; then
      skipped="$skipped secret:$s"
    fi
  done

  if probe gcloud artifacts repositories describe "$REPO" --location="$REGION" \
    --format='value(labels.s1_kit,labels.s1_name)' "${G[@]}"; then
    if labels_owned "$PROBE_OUT"; then
      say "Deleting Artifact Registry repository $REPO and its images"
      run gcloud artifacts repositories delete "$REPO" --location="$REGION" "${G[@]}" ||
        die "could not delete repository $REPO"
    else
      skipped="$skipped repository:$REPO"
    fi
  elif $DRY_RUN; then
    say "Deleting Artifact Registry repository $REPO and its images"
    run gcloud artifacts repositories delete "$REPO" --location="$REGION" "${G[@]}"
  fi

  if probe gcloud storage buckets describe "gs://$BUCKET" \
    --format='value(labels.s1_kit,labels.s1_name)' "${G[@]}"; then
    if labels_owned "$PROBE_OUT"; then
      say "Deleting bucket gs://$BUCKET with the uploaded build sources and build logs"
      run gcloud storage rm --recursive "gs://$BUCKET" "${G[@]}" || die "could not delete bucket gs://$BUCKET"
    else
      skipped="$skipped bucket:gs://$BUCKET"
    fi
  elif $DRY_RUN; then
    say "Deleting bucket gs://$BUCKET with the uploaded build sources and build logs"
    run gcloud storage rm --recursive "gs://$BUCKET" "${G[@]}"
  fi

  # The write-once audit copy (looked up above): kept unless --delete-audit-worm. An unlocked
  # retention policy is removed first, because no object younger than the period can be deleted
  # while it is set. A locked one cannot be removed, so that bucket stays and is listed.
  case "$worm_state" in
    foreign) skipped="$skipped bucket:gs://$AUDIT_BUCKET" ;;
    keep) kept="gs://$AUDIT_BUCKET" ;;
    locked) locked="gs://$AUDIT_BUCKET" ;;
    delete) delete_audit_bucket ;;
    absent)
      if $DRY_RUN; then
        if $DELETE_WORM; then
          query "" gcloud storage buckets describe "gs://$AUDIT_BUCKET" \
            --format='value(retention_policy.isLocked)' "${G[@]}" >/dev/null
          delete_audit_bucket
        else
          say "Keeping the write-once audit copy gs://$AUDIT_BUCKET (add --delete-audit-worm to delete it)"
        fi
      fi
      ;;
  esac

  for s in "$RUN_SA" "$BUILD_SA"; do
    if probe_sa "$s"; then
      if sa_owned "$PROBE_OUT"; then
        say "Deleting service account $s"
        run gcloud iam service-accounts delete "$s" "${G[@]}" || die "could not delete service account $s"
      else
        skipped="$skipped service-account:$s"
      fi
    elif $DRY_RUN; then
      say "Deleting service account $s"
      run gcloud iam service-accounts delete "$s" "${G[@]}"
    fi
  done

  if [ -n "$kept" ]; then
    say "Kept the write-once audit copy $kept and the records in it. Delete it with"
    say "'down --delete-audit-worm' once you no longer need the records."
  fi
  if [ -n "$skipped" ]; then
    say "Left alone, because they lack this kit's labels (or, for service accounts and log sinks, its"
    say "description):"
    for s in $skipped; do say "  - $s"; done
    say "They were not created by this kit for the name $NAME. Remove them yourself if they are yours."
  fi
  if [ -n "$locked" ]; then
    say "Left alone, because its retention policy is locked: $locked"
    say "No object can be deleted before it is older than the retention period, so the bucket cannot"
    say "be deleted until every object is. Cloud Storage also keeps a lien on project $PROJECT, which"
    say "blocks deleting the project. Run 'down --delete-audit-worm' again after that."
  fi
  if [ -n "$unchecked" ]; then
    say "Not checked, because the Cloud Logging API is off in project $PROJECT: $unchecked"
    say "Turn it on (gcloud services enable logging.googleapis.com) and run 'down' again, or check the"
    say "project's log sinks yourself."
  fi
  if [ -n "$skipped" ] || [ -n "$locked" ] || [ -n "$unchecked" ]; then
    exit 1
  fi
  say "Done. The APIs stay enabled; disable them yourself if nothing else in the project uses them."
  say "Run 'leftovers' to check that nothing is left."
}

# logging_api_on: true when the Cloud Logging API is on in the project. 'down' and 'leftovers'
# never turn it on, and with it off the log sinks cannot be read. A failed check stops the script.
logging_api_on() {
  local out
  out=$(query "logging.googleapis.com" gcloud services list --enabled \
    --filter="config.name=logging.googleapis.com" --format="value(config.name)" "${G[@]}") ||
    die "could not check whether the Cloud Logging API is on (gcloud services list); stopping before any change"
  [ "$out" = logging.googleapis.com ]
}

# delete_audit_bucket: remove the unlocked retention policy, then the bucket and its objects.
delete_audit_bucket() {
  say "Removing the retention policy of gs://$AUDIT_BUCKET (it is not locked)"
  run gcloud storage buckets update "gs://$AUDIT_BUCKET" --clear-retention-period "${G[@]}" ||
    die "could not remove the retention policy of gs://$AUDIT_BUCKET"
  say "Deleting bucket gs://$AUDIT_BUCKET with the audit records in it"
  run gcloud storage rm --recursive "gs://$AUDIT_BUCKET" "${G[@]}" ||
    die "could not delete bucket gs://$AUDIT_BUCKET"
}

cmd_leftovers() {
  $DRY_RUN || need_tools gcloud
  local out found=0 unchecked=0 audit_left=0 cfg_region
  show() {
    if $DRY_RUN; then
      say "$1: (dry run, not listed)"
    elif [ -n "$2" ]; then
      found=1
      say "$1:"
      printf '%s\n' "$2" | sed 's/^/  /' >&2
    else
      say "$1: none"
    fi
  }
  # Cloud Run lists every region when no region is given, unless run/region is set in the
  # gcloud configuration, which limits the list to that region (a local read, not a cloud call).
  cfg_region=""
  $DRY_RUN || cfg_region=$(gcloud config get-value run/region 2>/dev/null || true)
  out=$(query "" gcloud run services list \
    --filter="metadata.labels.s1_name~\"^${NAME}\$\" OR metadata.name~\"^${SERVICE}\$\"" \
    --format="value(metadata.name,metadata.labels.s1_name)" "${G[@]}") ||
    die "could not list the Cloud Run services"
  if [ -n "$cfg_region" ]; then
    show "Cloud Run services (only in $cfg_region, the run/region in your gcloud configuration)" "$out"
  else
    show "Cloud Run services" "$out"
  fi
  out=$(query "" gcloud secrets list \
    --filter="labels.s1_name~\"^${NAME}\$\" OR name~\"^projects/[^/]+/secrets/${NAME}-(s1-console-url|s1-console-api-token|mcp-bearer-tokens|virustotal-api-key|shodan-api-key|audit-hec-token)\$\"" \
    --format="value(name.basename())" "${G[@]}") || die "could not list the secrets"
  show "Secret Manager secrets" "$out"
  if logging_api_on; then
    out=$(query "" gcloud logging sinks list --filter="name~\"^${AUDIT_SINK}\$\"" \
      --format="value(name,destination)" "${G[@]}") || die "could not list the Cloud Logging sinks"
    show "Cloud Logging sinks" "$out"
  else
    unchecked=1
    say "Cloud Logging sinks: not checked, because the Cloud Logging API is off"
  fi
  out=$(query "" gcloud artifacts repositories list --location=all \
    --filter="labels.s1_name~\"^${NAME}\$\"" --format="value(name)" "${G[@]}") ||
    die "could not list the Artifact Registry repositories"
  show "Artifact Registry repositories" "$out"
  out=$(query "" gcloud storage buckets list \
    --filter="labels.s1_name~\"^${NAME}\$\" OR name~\"^${BUCKET}\$\" OR name~\"^${AUDIT_BUCKET}\$\"" \
    --format="value(name)" "${G[@]}") || die "could not list the buckets"
  show "Cloud Storage buckets" "$out"
  case $'\n'"$out"$'\n' in *$'\n'"$AUDIT_BUCKET"$'\n'*) audit_left=1 ;; esac
  out=$(query "" gcloud iam service-accounts list --filter="email~\"^${NAME}-(run|build)@\"" \
    --format="value(email)" "${G[@]}") || die "could not list the service accounts"
  show "Service accounts" "$out"

  say ""
  say "Not listed, and nothing to remove:"
  say "  - Deleted service accounts can be restored for 30 days (gcloud iam service-accounts undelete)"
  say "    and are then removed for good. This list does not show them."
  say "  - Cloud Build keeps each build in its build history, which cannot be deleted."
  say "  - Cloud Run and Cloud Build log entries stay in Cloud Logging until its retention ends."
  say "  - Secrets, repositories and the buckets (created with soft delete off) leave no"
  say "    soft-deleted copies."
  say "  - The audit log sink writes as the project's shared Cloud Logging service agent. Deleting the"
  say "    sink does not remove that agent, and it has no role left once the audit bucket is gone."
  say "  - A write-once audit bucket whose retention policy is locked cannot be deleted until every"
  say "    object in it is older than the retention period; until then Cloud Storage keeps a lien on"
  say "    the project. 'down' lists such a bucket and leaves it."
  say "  - Audit records already sent to AI SIEM stay there until that site's retention ends."
  if [ "$found" -eq 1 ]; then
    say ""
    say "Something is left. Run 'down' with the same --project, --region and --name."
    if [ "$audit_left" -eq 1 ]; then
      say "'down' keeps the write-once audit bucket gs://$AUDIT_BUCKET unless you add"
      say "--delete-audit-worm, and it cannot delete it while its locked retention period runs."
    fi
  fi
  if [ "$unchecked" -eq 1 ]; then
    say ""
    say "The log sinks were not checked: turn the Cloud Logging API on (gcloud services enable"
    say "logging.googleapis.com) and run 'leftovers' again, or check the project's log sinks yourself."
  fi
  [ "$found" -eq 0 ] && [ "$unchecked" -eq 0 ]
}

# ---------------------------------------------------------------------------------------------

main() {
  exec 3>&2
  parse_args "$@"
  set_names
  trap cleanup EXIT
  make_tmp
  if $DRY_RUN; then
    say "Dry run: printing the commands, running nothing in the cloud."
    say "Lines starting with '+' change something; lines starting with '?' only read."
  fi
  case "$CMD" in
    up) cmd_up ;;
    status) cmd_status ;;
    key) cmd_key ;;
    down) cmd_down ;;
    leftovers) cmd_leftovers ;;
  esac
}

main "$@"
