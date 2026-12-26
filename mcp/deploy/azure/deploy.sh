#!/usr/bin/env bash
# Deploy the SentinelOne SecOps MCP server to Azure Container Apps with main.bicep in this folder.
#
#   ./deploy.sh up          build the image, store the secrets, deploy, check
#   ./deploy.sh status      run the reverse-proxy checks against the app
#   ./deploy.sh key         print the API key for a client
#   ./deploy.sh down        delete everything the script created
#   ./deploy.sh leftovers   list anything the script created that is still there
#
# Run with --help for the options. Add --dry-run to print the commands without running them.
# Works with bash 3.2 (macOS) and later.

set -euo pipefail
umask 077

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
TEMPLATE="$SCRIPT_DIR/main.bicep"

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


# "-" means "not given": up then keeps the value from the existing deployment, or uses the default.
NAME="${S1_MCP_NAME:-s1-secops-mcp}"
SUBSCRIPTION="${AZURE_SUBSCRIPTION_ID:-}"
LOCATION="${AZURE_LOCATION:--}"
AUTH_MODE="${MCP_AUTH:--}"
ENTRA_TENANT_ID="${MCP_ENTRA_TENANT_ID:--}"
ENTRA_AUDIENCE="${MCP_ENTRA_AUDIENCE:--}"
ENTRA_SCOPES="${MCP_ENTRA_REQUIRED_SCOPES:--}"
ENTRA_CLIENT_IDS="${MCP_ENTRA_ALLOWED_CLIENT_IDS:--}"
ENTRA_ROLES="${MCP_ENTRA_REQUIRED_ROLES:--}"
ENTRA_WRITE_ROLES="${MCP_ENTRA_WRITE_ROLES:--}"
OKTA_ISSUER="${MCP_OKTA_ISSUER:--}"
OKTA_AUDIENCE="${MCP_OKTA_AUDIENCE:--}"
OKTA_SCOPES="${MCP_OKTA_REQUIRED_SCOPES:--}"
OKTA_CLIENT_IDS="${MCP_OKTA_ALLOWED_CLIENT_IDS:--}"
OKTA_GROUPS_CLAIM="${MCP_OKTA_GROUPS_CLAIM:--}"
OKTA_READ_GROUPS="${MCP_OKTA_READ_GROUPS:--}"
OKTA_WRITE_GROUPS="${MCP_OKTA_WRITE_GROUPS:--}"
READ_ONLY=-
SKILL_SCRIPTS=-
TOOL_ALLOWLIST="${MCP_TOOLS:--}"
S1_SCOPE_VALUE="${S1_SCOPE:--}"
SIZE=-
MAX_REPLICAS=-
LOCAL_BUILD=-
PURGE_PROTECTION=0
AUDIT_SIEM=-
AUDIT_URL="${MCP_AUDIT_HEC_URL:--}"
# S1_HEC_INGEST_URL and S1_HEC_TOKEN are the hec_ingest tool's settings. They stand in for the
# audit URL and key only when the app has no audit URL and the vault has no audit key, so a shell
# that sets them for other work never replaces a dedicated audit key on a later run.
AUDIT_URL_FALLBACK="${S1_HEC_INGEST_URL:--}"
AUDIT_TOKEN=""
AUDIT_TOKEN_FALLBACK=""
AUDIT_FAIL_MODE=-
AUDIT_WORM_DAYS=-
AUDIT_WORM_LOCK=0
DELETE_AUDIT_WORM=0
DRY_RUN=0
ASSUME_YES=0
KEEP_SECRETS=0
ROTATE_KEY=0
STATUS_URL=""
STATUS_AUTH=""
STATUS_TOKEN=""

# Fixed names, shared with main.bicep defaults.
REPO_NAME="s1-secops-mcp-http"
SECRET_URL="s1-console-url"
SECRET_TOKEN="s1-console-api-token"
SECRET_KEY="s1-mcp-api-key"
SECRET_VT="virustotal-api-key"
SECRET_SHODAN="shodan-api-key"
SECRET_AUDIT_TOKEN="s1-audit-hec-token"
TAG_KIT="s1-secops-kit"
TAG_NAME="s1-secops-name"
TAG_LOCAL_BUILD="s1-secops-local-build"
TAG_AUDIT_WORM="s1-secops-audit-worm-days"
TAG_ROLE="s1-secops-role"
KV_OFFICER_ROLE="Key Vault Secrets Officer"
KV_USER_ROLE="Key Vault Secrets User"
# Azure Monitor writes ContainerAppConsoleLogs to this container; audit-archive.bicep creates it.
AUDIT_CONTAINER="insights-logs-containerappconsolelogs"
AUDIT_DATASOURCE="SelfHosted SecOps MCP Audit Logs"

usage() {
  printf 'Usage: %s <command> [options]\n' "$0"
  cat <<'EOF'

Commands:
  up          Create the resource group, Key Vault and registry, build and push the image,
              store the secrets and deploy main.bicep. Safe to run again to update: settings
              you leave out keep the values of the existing deployment.
  status      Run the four reverse-proxy checks (and a 1 MiB body check) against the app, and
              show the state of the audit records sent to the AI SIEM.
  key         Print the API key (bearer mode) for pasting into a client.
  down        Delete the resource group and everything in it, then purge the Key Vault (a vault
              with purge protection stays soft-deleted until its retention ends, and up with
              the same --name recovers it). The
              write-once audit copy is kept unless you pass --delete-audit-worm.
  leftovers   List resource groups, resources, role assignments and soft-deleted items
              that this script created and that are still there. Exit code 2 when found.

up and down only act on a resource group that carries the tags s1-secops-kit=azure and
s1-secops-name=<prefix>, which up sets when it creates the group.

Options:
  --name <prefix>          Name prefix for every resource (env S1_MCP_NAME, default s1-secops-mcp)
  --location <region>      Azure region for a new deployment (env AZURE_LOCATION, default eastus)
  --subscription <id>      Subscription id or name (env AZURE_SUBSCRIPTION_ID, default: the CLI's
                           current subscription). The CLI's own defaults are never changed.
  --auth bearer|entra|okta Caller authentication (env MCP_AUTH, default bearer)
  --entra-tenant-id <id>   entra: directory id (default: the subscription's tenant)
  --entra-audience <list>  entra: accepted audiences, comma separated (required for entra)
  --entra-scopes <list>    entra: required delegated scopes (default mcp.access, or none when
                           --entra-roles is given without --entra-client-ids)
  --entra-client-ids <l>   entra: client ids allowed to call (this or --entra-roles is required)
  --entra-roles <list>     entra: app roles a caller must hold
  --entra-write-roles <l>  entra: app roles that may make changes when --read-only is false.
                           Without it every accepted caller may
  --okta-issuer <url>      okta: https://<okta domain>/oauth2/<id>, a custom authorization server
  --okta-audience <list>   okta: accepted audiences, comma separated (required for okta)
  --okta-scopes <list>     okta: required scopes (default mcp.access)
  --okta-client-ids <l>    okta: client ids allowed to call (this or --okta-read-groups is required)
  --okta-groups-claim <n>  okta: the token claim that lists the groups (default groups)
  --okta-read-groups <l>   okta: groups that may call, comma separated
  --okta-write-groups <l>  okta: groups that may also make changes (required when --read-only is
                           false)
  --read-only true|false   Keep the server read-only (default true)
  --skill-scripts true|false  Offer the skill script tools (default true)
  --tools <list>           Only offer these tools, comma separated (env MCP_TOOLS)
  --s1-scope <id>          Default scope, <accountId> or <accountId>:<siteId> (env S1_SCOPE)
  --size small|medium      Container size (default small)
  --max-replicas <n>       1 to 10 (default 3)
  --local-build            Build with docker buildx on this machine and push, instead of
                           az acr build (for subscriptions without ACR Tasks)
  --acr-build              Build with az acr build again after --local-build
  --purge-protection       Create the Key Vault with purge protection, for subscriptions whose
                           policy requires it (also used on its own when Azure Policy refuses the
                           vault without it). down then leaves the vault soft-deleted until its
                           7-day retention ends; up with the same --name recovers it
  --keep-secrets           Keep the console URL and token in the Key Vault, ignoring
                           S1_CONSOLE_URL and S1_CONSOLE_API_TOKEN
  --rotate-key             Generate a new API key (bearer mode) and restart the app
  --audit-siem, --no-audit-siem
                           Send the audit records to the AI SIEM over HEC (default), or keep
                           them in the container logs only. Turning it off asks to confirm.
  --audit-hec-url <url>    AI SIEM ingest URL, https://ingest.<region>.sentinelone.net (env
                           MCP_AUDIT_HEC_URL, then the deployed value, then S1_HEC_INGEST_URL)
  --audit-fail-mode <mode> open (default), closed-write or closed-all: what the server does when
                           the AI SIEM cannot take audit records. closed-write and closed-all
                           need the AI SIEM copy on
  --audit-worm-days <n>    Keep a write-once copy of the console output, audit records included,
                           for n days (1 to 146000) in <prefix>-audit-rg. 0 stops the copy and
                           keeps what was written. Default: no copy
  --audit-worm-lock        Lock the copy's retention policy. Irreversible: the copy can then
                           not be deleted until its retention ends. Asks you to type the prefix
  --delete-audit-worm      down: also delete the write-once copy, unless its policy is locked
  --url <https-url>        status: check this https:// base URL instead of looking it up
  --yes                    down, and up when it turns the AI SIEM copy off or locks the
                           write-once copy: do not ask for confirmation
  --dry-run                Print the commands without running them. Secrets are never printed.
  -h, --help               Show this help

Pass an empty value ('') to --entra-scopes, --entra-client-ids, --entra-roles,
--entra-write-roles, --okta-client-ids, --okta-read-groups, --okta-write-groups, --tools or
--s1-scope to clear a setting kept from the existing deployment.

Credentials come from S1_CONSOLE_URL and S1_CONSOLE_API_TOKEN, or a prompt on the first run.
On later runs the values in Key Vault are kept unless you set new ones. Optional:
VIRUSTOTAL_API_KEY, SHODAN_API_KEY. For status, MCP_STATUS_TOKEN overrides the key read from
Key Vault; in entra or okta mode, put an access token there to run the authenticated checks.

The SDL Log Write Key for the audit records comes from MCP_AUDIT_HEC_TOKEN, which also replaces
the key in Key Vault. When the vault has no key yet, S1_HEC_TOKEN is used if set, else a hidden
prompt asks for it. It is never a command line option.
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
note() { printf '%s\n' "$*" >&2; }

# ---- Secrets are kept in shell variables (not exported) and masked in anything printed. ----
MASK_VALUES=""
add_mask() { if [[ -n "$1" ]]; then MASK_VALUES="${MASK_VALUES}${1}"$'\n'; fi; }
mask() {
  local s="$1" v
  while IFS= read -r v; do
    if [[ -n "$v" ]]; then s="${s//"$v"/****}"; fi
  done <<<"$MASK_VALUES"
  printf '%s' "$s"
}
quote_cmd() {
  local out="" a q sq="'\\''"
  for a in "$@"; do
    if [[ "$a" =~ ^[A-Za-z0-9_./:=@,+%-]+$ ]]; then out+=" $a"
    elif [[ "$a" != *"'"* ]]; then out+=" '$a'"
    elif [[ "$a" != *[\"\$\`\\]* ]]; then out+=" \"$a\""
    else q=${a//\'/$sq}; out+=" '$q'"; fi
  done
  printf '%s' "${out# }"
}
show() { printf '+ %s\n' "$(mask "$(quote_cmd "$@")")" >&2; }

# run: a command that changes something. With --dry-run it is only printed.
run() {
  show "$@"
  if (( DRY_RUN )); then return 0; fi
  "$@"
}
# query <placeholder> <command...>: a command whose output is used. With --dry-run it is printed
# and the placeholder stands in for its output. Callers treat a failure as an error.
query() {
  local placeholder="$1"; shift
  show "$@"
  if (( DRY_RUN )); then printf '%s\n' "$placeholder"; return 0; fi
  "$@"
}

WORK=""
cleanup() {
  case "$STAGE" in "$WORK"/?*) rm -rf -- "$STAGE" 2>/dev/null || true ;; esac
  if [[ -n "$WORK" && -d "$WORK" ]]; then
    rm -f -- "$WORK"/* 2>/dev/null || true
    rmdir -- "$WORK" 2>/dev/null || true
  fi
}
trap cleanup EXIT
make_work() {
  local base="${TMPDIR:-/tmp}"
  if [[ -n "$WORK" && -d "$WORK" ]]; then return 0; fi
  WORK=$(mktemp -d "${base%/}/s1mcp-azure.XXXXXX")
  chmod 700 "$WORK"
}
# write_secret_file <file> <value>: mode 600, no trailing newline. printf is a shell builtin,
# so the value never appears in a process list.
write_secret_file() {
  : >"$1"
  chmod 600 "$1"
  printf '%s' "$2" >"$1"
}

lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

# A Key Vault this kit created and down left soft-deleted (purge protection keeps it for its
# retention) is recovered with its secrets, so up with the same --name works again at once.
# A soft-deleted vault of that name without the kit's tags stops up.
recover_vault() {
  local out loc kit tname vid protected vrg
  out=$(query "" az keyvault list-deleted --resource-type vault \
    --query "[?name=='$KV'] | [0].[properties.location, properties.tags.\"$TAG_KIT\" || '-', properties.tags.\"$TAG_NAME\" || '-', properties.vaultId, properties.purgeProtectionEnabled || \`false\`]" \
    -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"} | tr '\t' '\n') || die "could not list soft-deleted Key Vaults (see the error above)"
  { IFS= read -r loc; IFS= read -r kit; IFS= read -r tname; IFS= read -r vid; IFS= read -r protected; } <<<"$out" || true
  [[ -n "${loc:-}" ]] || return 0
  if [[ "${kit:-}" != azure || "${tname:-}" != "$NAME" ]]; then
    die "Key Vault $KV is soft-deleted and does not carry this kit's tags. Wait for its purge date (az keyvault list-deleted) or choose another --name"
  fi
  # The CLI fills -g from a configured default group and refuses a group other than the vault's,
  # so pass the group from the vault's own id, exactly as Azure returns it.
  vrg=$(printf '%s' "${vid:-}" | sed -n 's#.*/resourceGroups/\([^/]*\)/.*#\1#ip')
  [[ -n "$vrg" ]] || die "could not read the resource group of soft-deleted Key Vault $KV"
  [[ "$(lower "$vrg")" == "$(lower "$RG")" ]] \
    || die "Key Vault $KV is soft-deleted from resource group $vrg, not $RG; recover it there or choose another --name"
  note "Recovering soft-deleted Key Vault $KV and its secrets from an earlier run."
  run az keyvault recover -n "$KV" -g "$vrg" -l "$loc" ${AZ_SUB[@]+"${AZ_SUB[@]}"} -o none \
    || die "could not recover Key Vault $KV (see the error above)"
  # A recovered vault comes back without tags: restore them so down still recognises it.
  run az tag update --resource-id "$vid" --operation Merge --tags "$TAG_KIT=azure" "$TAG_NAME=$NAME" \
    ${AZ_SUB[@]+"${AZ_SUB[@]}"} -o none || die "could not restore the tags on recovered Key Vault $KV (see the error above)"
  if [[ "$(lower "${protected:-false}")" == true ]]; then PURGE_PROTECTION=1; fi
}
sha6() { printf '%s' "$1" | openssl dgst -sha256 | awk '{print $NF}' | cut -c1-6; }
json_str() {
  local s="$1"
  if [[ "$s" =~ [[:cntrl:]] ]]; then die "control characters are not allowed in parameter values"; fi
  s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
  printf '"%s"' "$s"
}
is_bool() { [[ "$1" == true || "$1" == false ]]; }
GUID_RE='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
is_guid() { [[ "$1" =~ $GUID_RE ]]; }

# ---- Options ----
COMMAND="${1:-}"
if [[ -z "$COMMAND" || "$COMMAND" == -h || "$COMMAND" == --help ]]; then usage; exit 0; fi
shift
case "$COMMAND" in up|status|key|down|leftovers) ;; *) usage >&2; die "unknown command: $COMMAND";; esac

need_arg() { if [[ $# -lt 2 || -z "$2" ]]; then die "$1 needs a value"; fi; }
need_list() { if [[ $# -lt 2 ]]; then die "$1 needs a value ('' to clear it)"; fi; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --name) need_arg "$@"; NAME="$2"; shift 2;;
    --location) need_arg "$@"; LOCATION="$2"; shift 2;;
    --subscription) need_arg "$@"; SUBSCRIPTION="$2"; shift 2;;
    --auth) need_arg "$@"; AUTH_MODE="$2"; shift 2;;
    --entra-tenant-id) need_arg "$@"; ENTRA_TENANT_ID="$2"; shift 2;;
    --entra-audience) need_arg "$@"; ENTRA_AUDIENCE="$2"; shift 2;;
    --entra-scopes) need_list "$@"; ENTRA_SCOPES="$2"; shift 2;;
    --entra-client-ids) need_list "$@"; ENTRA_CLIENT_IDS="$2"; shift 2;;
    --entra-roles) need_list "$@"; ENTRA_ROLES="$2"; shift 2;;
    --entra-write-roles) need_list "$@"; ENTRA_WRITE_ROLES="$2"; shift 2;;
    --okta-issuer) need_arg "$@"; OKTA_ISSUER="$2"; shift 2;;
    --okta-audience) need_arg "$@"; OKTA_AUDIENCE="$2"; shift 2;;
    --okta-scopes) need_arg "$@"; OKTA_SCOPES="$2"; shift 2;;
    --okta-client-ids) need_list "$@"; OKTA_CLIENT_IDS="$2"; shift 2;;
    --okta-groups-claim) need_arg "$@"; OKTA_GROUPS_CLAIM="$2"; shift 2;;
    --okta-read-groups) need_list "$@"; OKTA_READ_GROUPS="$2"; shift 2;;
    --okta-write-groups) need_list "$@"; OKTA_WRITE_GROUPS="$2"; shift 2;;
    --read-only) need_arg "$@"; READ_ONLY="$2"; shift 2;;
    --skill-scripts) need_arg "$@"; SKILL_SCRIPTS="$2"; shift 2;;
    --tools) need_list "$@"; TOOL_ALLOWLIST="$2"; shift 2;;
    --s1-scope) need_list "$@"; S1_SCOPE_VALUE="$2"; shift 2;;
    --size) need_arg "$@"; SIZE="$2"; shift 2;;
    --max-replicas) need_arg "$@"; MAX_REPLICAS="$2"; shift 2;;
    --local-build) LOCAL_BUILD=1; shift;;
    --acr-build) LOCAL_BUILD=0; shift;;
    --purge-protection) PURGE_PROTECTION=1; shift;;
    --keep-secrets) KEEP_SECRETS=1; shift;;
    --rotate-key) ROTATE_KEY=1; shift;;
    --audit-siem) AUDIT_SIEM=1; shift;;
    --no-audit-siem) AUDIT_SIEM=0; shift;;
    --audit-hec-url) need_arg "$@"; AUDIT_URL="$2"; shift 2;;
    --audit-fail-mode) need_arg "$@"; AUDIT_FAIL_MODE="$2"; shift 2;;
    --audit-worm-days) need_arg "$@"; AUDIT_WORM_DAYS="$2"; shift 2;;
    --audit-worm-lock) AUDIT_WORM_LOCK=1; shift;;
    --delete-audit-worm) DELETE_AUDIT_WORM=1; shift;;
    --url) need_arg "$@"; STATUS_URL="${2%/}"; shift 2;;
    --yes|-y) ASSUME_YES=1; shift;;
    --dry-run) DRY_RUN=1; shift;;
    -h|--help) usage; exit 0;;
    *) die "unknown option: $1 (see --help)";;
  esac
done

# Container Apps names: lower case letters, digits and hyphens, start with a letter, end with a
# letter or digit, no "--". 28 characters at most, so "<name>-env" stays within 32.
[[ "$NAME" =~ ^[a-z][a-z0-9-]{0,26}[a-z0-9]$ && "$NAME" != *--* ]] \
  || die "--name must be 2 to 28 lower case letters, digits or single hyphens, starting with a letter"
[[ "$LOCATION" == - || "$LOCATION" =~ ^[a-z0-9]+$ ]] || die "--location must be a region name such as eastus"
[[ "$AUTH_MODE" == - || "$AUTH_MODE" == bearer || "$AUTH_MODE" == entra || "$AUTH_MODE" == okta ]] || die "--auth must be bearer, entra or okta"
[[ "$ENTRA_TENANT_ID" == - ]] || is_guid "$ENTRA_TENANT_ID" \
  || die "--entra-tenant-id must be a directory id (a GUID), not a domain name"
[[ "$READ_ONLY" == - ]] || is_bool "$READ_ONLY" || die "--read-only must be true or false"
[[ "$SKILL_SCRIPTS" == - ]] || is_bool "$SKILL_SCRIPTS" || die "--skill-scripts must be true or false"
[[ "$MAX_REPLICAS" == - || "$MAX_REPLICAS" =~ ^([1-9]|10)$ ]] || die "--max-replicas must be 1 to 10"
[[ "$SIZE" == - || "$SIZE" == small || "$SIZE" == medium ]] || die "--size must be small or medium"
if [[ -n "$STATUS_URL" && ! "$STATUS_URL" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]]; then
  die "--url must be https://<host>[:port] with no path (the API key is sent to it)"
fi
# The ingest URL is not a secret, but the Log Write Key is sent to it, so only https:// with a
# host name and no path, query or line break.
HEC_URL_RE='^https://[A-Za-z0-9.-]+(:[0-9]+)?$'
if [[ "$COMMAND" == up && "$AUDIT_URL" != - ]]; then
  AUDIT_URL="${AUDIT_URL%/}"
  [[ -z "$AUDIT_URL" || "$AUDIT_URL" =~ $HEC_URL_RE ]] \
    || die "the audit ingest URL must look like https://ingest.<region>.sentinelone.net, with no path"
fi
if [[ "$AUDIT_URL_FALLBACK" != - ]]; then AUDIT_URL_FALLBACK="${AUDIT_URL_FALLBACK%/}"; fi
[[ "$AUDIT_FAIL_MODE" == - || "$AUDIT_FAIL_MODE" == open || "$AUDIT_FAIL_MODE" == closed-write || "$AUDIT_FAIL_MODE" == closed-all ]] \
  || die "--audit-fail-mode must be open, closed-write or closed-all"
if [[ "$AUDIT_WORM_DAYS" != - ]]; then
  if [[ ! "$AUDIT_WORM_DAYS" =~ ^(0|[1-9][0-9]{0,5})$ ]] || (( AUDIT_WORM_DAYS > 146000 )); then
    die "--audit-worm-days must be 0 (no copy) or 1 to 146000"
  fi
fi

AZ_SUB=()
if [[ -n "$SUBSCRIPTION" ]]; then AZ_SUB=(--subscription "$SUBSCRIPTION"); fi
# Bash 3.2 treats an empty array as unset under set -u; this expands to nothing in that case.
az_() { az "$@" ${AZ_SUB[@]+"${AZ_SUB[@]}"}; }

RG="${NAME}-rg"
APP="$NAME"
ENV_NAME="${NAME}-env"
WORKSPACE="${NAME}-logs"
DEPLOYMENT="$NAME"
# The write-once audit copy lives in its own group, so down can remove the server while a locked
# copy stays. The two diagnostic settings on the environment feed the workspace and the copy.
AUDIT_RG="${NAME}-audit-rg"
DIAG_LOGS="${NAME}-logs"
DIAG_ARCHIVE="${NAME}-audit-archive"

# ---- Azure context ----
SUB_ID=""; TENANT_ID=""; USER_NAME=""; USER_TYPE=""
load_context() {
  command -v az >/dev/null 2>&1 || { (( DRY_RUN )) || die "the Azure CLI (az) is not installed"; }
  command -v openssl >/dev/null 2>&1 || die "openssl is not installed"
  local out
  if (( DRY_RUN )); then
    show az account show ${AZ_SUB[@]+"${AZ_SUB[@]}"} --query '[id,tenantId,user.name,user.type]' -o tsv
    SUB_ID="${SUBSCRIPTION:-<subscription-id>}"
    is_guid "$SUB_ID" || SUB_ID="<subscription-id>"
    TENANT_ID="<tenant-id>"; USER_NAME="<signed-in-user>"; USER_TYPE="user"
  else
    # az prints a list of values one per line in tsv; tabs are turned into lines as well.
    out=$(az_ account show --query '[id,tenantId,user.name,user.type]' -o tsv | tr '\t' '\n') \
      || die "not signed in to Azure: run 'az login' first"
    { IFS= read -r SUB_ID; IFS= read -r TENANT_ID; IFS= read -r USER_NAME; IFS= read -r USER_TYPE; } <<<"$out" || true
    is_guid "$SUB_ID" || die "could not read the subscription id from 'az account show'"
    is_guid "$TENANT_ID" || die "could not read the tenant id from 'az account show'"
  fi
  local h; h=$(sha6 "$SUB_ID/$NAME")
  local short="${NAME:0:17}"; short="${short%-}"
  KV="${short}-${h}"
  local flat="${NAME//-/}"
  ACR="${flat:0:40}${h}"
  # Storage account names: 3 to 24 lower case letters and digits, unique across Azure.
  AUDIT_SA="${flat:0:15}aud${h}"
  RG_ID="/subscriptions/${SUB_ID}/resourceGroups/${RG}"
  VAULT_ID="${RG_ID}/providers/Microsoft.KeyVault/vaults/${KV}"
  ACR_ID="${RG_ID}/providers/Microsoft.ContainerRegistry/registries/${ACR}"
  ENV_ID="${RG_ID}/providers/Microsoft.App/managedEnvironments/${ENV_NAME}"
  AUDIT_RG_ID="/subscriptions/${SUB_ID}/resourceGroups/${AUDIT_RG}"
}

# rg_state <dry-run answer true|false>: sets RG_EXISTS and, when it exists, RG_LOCATION and the
# tag values ("-" when a tag is missing). A failed lookup stops the script.
RG_EXISTS=0; RG_LOCATION=""; RG_KIT="-"; RG_TAGNAME="-"; RG_LOCAL_BUILD="-"; RG_AUDIT_WORM="-"
rg_state() {
  local ex out
  ex=$(query "$1" az group exists -n "$RG" -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) \
    || die "could not check whether resource group $RG exists (see the error above)"
  case "$ex" in
    true) RG_EXISTS=1;;
    false) RG_EXISTS=0; return 0;;
    *) die "unexpected answer from 'az group exists': $ex";;
  esac
  local loc="$LOCATION"; [[ "$loc" != - ]] || loc=eastus
  out=$(query "$(printf '%s\n%s\n%s\n-\n-' "$loc" azure "$NAME")" az group show -n "$RG" \
    --query "[location, tags.\"$TAG_KIT\" || '-', tags.\"$TAG_NAME\" || '-', tags.\"$TAG_LOCAL_BUILD\" || '-', tags.\"$TAG_AUDIT_WORM\" || '-']" \
    -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"} | tr '\t' '\n') \
    || die "could not read resource group $RG (see the error above)"
  { IFS= read -r RG_LOCATION; IFS= read -r RG_KIT; IFS= read -r RG_TAGNAME; IFS= read -r RG_LOCAL_BUILD
    IFS= read -r RG_AUDIT_WORM; } <<<"$out" || true
  RG_AUDIT_WORM="${RG_AUDIT_WORM:--}"
}
# Refuse to touch a group this kit did not create.
require_owned() {
  (( RG_EXISTS )) || return 0
  if [[ "$RG_KIT" != azure || "$RG_TAGNAME" != "$NAME" ]]; then
    die "resource group $RG exists but does not carry the tags $TAG_KIT=azure and $TAG_NAME=$NAME, so this script did not create it. Refusing to change or delete it; choose another --name."
  fi
}

# resource_exists <type> <name> [dry-run answer]. A failed lookup stops the script.
resource_exists() {
  local out
  out=$(query "${3:-}" az resource list -g "$RG" --resource-type "$1" --name "$2" --query '[].name' -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) \
    || die "could not list resources in $RG (see the error above)"
  [[ -n "$out" ]]
}

# ---- Write-once audit copy ----
# audit_state <dry-run answer for the group> <dry-run answer for the account>: reads the audit
# group, its tags, the storage account and the retention policy of its container. Sets
# AUDIT_RG_EXISTS, AUDIT_RG_OWNED, AUDIT_SA_EXISTS, AUDIT_SA_LOCATION, AUDIT_POLICY (none, Unlocked
# or Locked), AUDIT_POLICY_DAYS and AUDIT_POLICY_ETAG. A failed lookup stops the script; an answer
# that the policy does not exist is read as no policy.
AUDIT_RG_EXISTS=0; AUDIT_RG_OWNED=0; AUDIT_SA_EXISTS=0; AUDIT_SA_LOCATION=""; AUDIT_POLICY=none; AUDIT_POLICY_DAYS=-; AUDIT_POLICY_ETAG=""
audit_state() {
  local ex out kit tname errf
  AUDIT_RG_EXISTS=0; AUDIT_RG_OWNED=0; AUDIT_SA_EXISTS=0; AUDIT_SA_LOCATION=""; AUDIT_POLICY=none; AUDIT_POLICY_DAYS=-; AUDIT_POLICY_ETAG=""
  ex=$(query "$1" az group exists -n "$AUDIT_RG" -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) \
    || die "could not check whether resource group $AUDIT_RG exists (see the error above)"
  case "$ex" in
    true) AUDIT_RG_EXISTS=1;;
    false) return 0;;
    *) die "unexpected answer from 'az group exists': $ex";;
  esac
  out=$(query "$(printf 'azure\n%s' "$NAME")" az group show -n "$AUDIT_RG" \
    --query "[tags.\"$TAG_KIT\" || '-', tags.\"$TAG_NAME\" || '-']" -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"} | tr '\t' '\n') \
    || die "could not read resource group $AUDIT_RG (see the error above)"
  { IFS= read -r kit; IFS= read -r tname; } <<<"$out" || true
  if [[ "${kit:-}" == azure && "${tname:-}" == "$NAME" ]]; then AUDIT_RG_OWNED=1; else return 0; fi
  out=$(query "$2" az resource list -g "$AUDIT_RG" --resource-type Microsoft.Storage/storageAccounts --name "$AUDIT_SA" \
    --query '[].[name,location]' -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) || die "could not list resources in $AUDIT_RG (see the error above)"
  [[ -n "$out" ]] || return 0
  AUDIT_SA_EXISTS=1
  IFS=$'\t' read -r _ AUDIT_SA_LOCATION <<<"$out" || true
  AUDIT_SA_LOCATION=$(lower "${AUDIT_SA_LOCATION:-}")
  ex=$(query true az storage container-rm exists --storage-account "$AUDIT_SA" -g "$AUDIT_RG" -n "$AUDIT_CONTAINER" \
    --query exists -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) || die "could not check container $AUDIT_CONTAINER in $AUDIT_SA (see the error above)"
  case "$ex" in
    true) ;;
    false) return 0;;
    *) die "unexpected answer from 'az storage container-rm exists': $ex";;
  esac
  # The CLI prints the policy's properties at the top level; the properties.* forms cover a CLI
  # that keeps them nested. The error output is kept aside so that a "not found" answer (no policy,
  # for example after an earlier down deleted it) can be told apart from a failed lookup.
  local pq="[state || properties.state || '-', immutabilityPeriodSinceCreationInDays || properties.immutabilityPeriodSinceCreationInDays || '-', etag || '-']"
  if (( DRY_RUN )); then
    out=$(query "$(printf 'Unlocked\n1\n"<etag>"')" az storage container immutability-policy show -g "$AUDIT_RG" \
      --account-name "$AUDIT_SA" -c "$AUDIT_CONTAINER" --query "$pq" -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"})
  else
    make_work
    errf="$WORK/policy.err"
    show az storage container immutability-policy show -g "$AUDIT_RG" --account-name "$AUDIT_SA" -c "$AUDIT_CONTAINER" \
      --query "$pq" -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}
    if ! out=$(az_ storage container immutability-policy show -g "$AUDIT_RG" --account-name "$AUDIT_SA" -c "$AUDIT_CONTAINER" \
        --query "$pq" -o tsv 2>"$errf" | tr '\t' '\n'); then
      if grep -qiE 'NotFound|not found|\(404\)|status code: 404' "$errf"; then
        out=""
      else
        cat "$errf" >&2; rm -f -- "$errf"
        die "could not read the retention policy of $AUDIT_SA/$AUDIT_CONTAINER (see the error above)"
      fi
    fi
    rm -f -- "$errf"
  fi
  { IFS= read -r AUDIT_POLICY; IFS= read -r AUDIT_POLICY_DAYS; IFS= read -r AUDIT_POLICY_ETAG; } <<<"$out" || true
  case "${AUDIT_POLICY:-}" in
    Locked|Unlocked) ;;
    ''|-|Deleted) AUDIT_POLICY=none;;
    *) die "unexpected retention policy state for $AUDIT_SA/$AUDIT_CONTAINER: $AUDIT_POLICY";;
  esac
  # A period of 0 days is no policy at all.
  if [[ "$AUDIT_POLICY_DAYS" == 0 ]]; then AUDIT_POLICY=none; fi
}

# The two diagnostic settings this kit puts on the environment, those that exist, one per line.
# A failed lookup stops the script.
kit_diag_settings() {
  local out s
  out=$(query "$(printf '%s\n%s' "$DIAG_LOGS" "$DIAG_ARCHIVE")" az monitor diagnostic-settings list --resource "$ENV_ID" \
    --query '[].name || value[].name' -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"} | tr '\t' '\n') \
    || die "could not list the diagnostic settings of $ENV_NAME (see the error above)"
  for s in "$DIAG_ARCHIVE" "$DIAG_LOGS"; do
    if grep -qx "$s" <<<"$out"; then printf '%s\n' "$s"; fi
  done
}

# delete_diag_settings <why> <names>: deletes the kit's diagnostic settings named in <names> (one per
# line, as kit_diag_settings prints them, the copy first). Stops the script when a delete fails.
delete_diag_settings() {
  local s list="$2"
  while IFS= read -r s; do
    [[ -n "$s" ]] || continue
    run az monitor diagnostic-settings delete --resource "$ENV_ID" -n "$s" ${AZ_SUB[@]+"${AZ_SUB[@]}"} \
      || die "could not delete diagnostic setting $s on $ENV_NAME; $1"
  done <<<"$list"
}

# ---- up: settings ----
# Previous values from the deployed app ("-" when unknown). Lists read "-" as empty.
PREV_AUTH=-; PREV_TENANT=-; PREV_AUDIENCE=-; PREV_SCOPES=-; PREV_CLIENT_IDS=-; PREV_ROLES=-; PREV_WRITE_ROLES=-
PREV_OKTA_ISSUER=-; PREV_OKTA_AUDIENCE=-; PREV_OKTA_SCOPES=-; PREV_OKTA_CLIENT_IDS=-
PREV_OKTA_CLAIM=-; PREV_OKTA_READ=-; PREV_OKTA_WRITE=-
PREV_READ_ONLY=-; PREV_SKILL_SCRIPTS=-; PREV_TOOLS=-; PREV_S1_SCOPE=-; PREV_SIZE=-; PREV_MAX_REPLICAS=-
PREV_AUDIT_SIEM=-; PREV_AUDIT_URL=-; PREV_AUDIT_FAIL=-; PREV_AUDIT_TOKEN=0
APP_EXISTS=0
load_previous() {
  (( RG_EXISTS )) || return 0
  resource_exists Microsoft.App/containerApps "$APP" || return 0
  APP_EXISTS=1
  local e="properties.template.containers[0].env" q="" v out cpu token_ref
  for v in MCP_AUTH MCP_ENTRA_TENANT_ID MCP_ENTRA_AUDIENCE MCP_ENTRA_REQUIRED_SCOPES MCP_ENTRA_ALLOWED_CLIENT_IDS \
           MCP_ENTRA_REQUIRED_ROLES S1_READ_ONLY MCP_SKILL_SCRIPTS MCP_TOOLS S1_SCOPE; do
    q+="${e}[?name=='${v}'].value | [0] || '-', "
  done
  q+="properties.template.containers[0].resources.cpu || '-', properties.template.scale.maxReplicas || '-', "
  for v in MCP_AUDIT_SIEM MCP_AUDIT_HEC_URL MCP_AUDIT_FAIL_MODE MCP_ENTRA_WRITE_ROLES MCP_OKTA_ISSUER MCP_OKTA_AUDIENCE \
           MCP_OKTA_REQUIRED_SCOPES MCP_OKTA_ALLOWED_CLIENT_IDS MCP_OKTA_GROUPS_CLAIM MCP_OKTA_READ_GROUPS MCP_OKTA_WRITE_GROUPS; do
    q+="${e}[?name=='${v}'].value | [0] || '-', "
  done
  q="[${q}${e}[?name=='MCP_AUDIT_HEC_TOKEN'].secretRef | [0] || '-']"
  out=$(query "" az containerapp show -g "$RG" -n "$APP" --query "$q" -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"} | tr '\t' '\n') \
    || die "could not read the settings of the existing app $APP (see the error above)"
  { IFS= read -r PREV_AUTH; IFS= read -r PREV_TENANT; IFS= read -r PREV_AUDIENCE; IFS= read -r PREV_SCOPES
    IFS= read -r PREV_CLIENT_IDS; IFS= read -r PREV_ROLES; IFS= read -r PREV_READ_ONLY; IFS= read -r PREV_SKILL_SCRIPTS
    IFS= read -r PREV_TOOLS; IFS= read -r PREV_S1_SCOPE; IFS= read -r cpu; IFS= read -r PREV_MAX_REPLICAS
    IFS= read -r PREV_AUDIT_SIEM; IFS= read -r PREV_AUDIT_URL; IFS= read -r PREV_AUDIT_FAIL
    IFS= read -r PREV_WRITE_ROLES; IFS= read -r PREV_OKTA_ISSUER; IFS= read -r PREV_OKTA_AUDIENCE; IFS= read -r PREV_OKTA_SCOPES
    IFS= read -r PREV_OKTA_CLIENT_IDS; IFS= read -r PREV_OKTA_CLAIM; IFS= read -r PREV_OKTA_READ; IFS= read -r PREV_OKTA_WRITE
    IFS= read -r token_ref; } <<<"$out" || true
  # An app without the audit settings gets the defaults.
  case "${PREV_AUDIT_SIEM:-}" in on) PREV_AUDIT_SIEM=1;; off) PREV_AUDIT_SIEM=0;; *) PREV_AUDIT_SIEM=-;; esac
  [[ "${PREV_AUDIT_URL:-}" =~ $HEC_URL_RE ]] || PREV_AUDIT_URL=-
  case "${PREV_AUDIT_FAIL:-}" in open|closed-write|closed-all) ;; *) PREV_AUDIT_FAIL=-;; esac
  if [[ -n "${token_ref:-}" && "$token_ref" != - ]]; then PREV_AUDIT_TOKEN=1; fi
  # The app's own values for the lists; "-" there means empty.
  for v in PREV_TOOLS PREV_S1_SCOPE; do if [[ "${!v}" == - ]]; then printf -v "$v" '%s' ""; fi; done
  if [[ "$PREV_AUTH" == entra ]]; then
    for v in PREV_AUDIENCE PREV_SCOPES PREV_CLIENT_IDS PREV_ROLES PREV_WRITE_ROLES; do if [[ "${!v}" == - ]]; then printf -v "$v" '%s' ""; fi; done
  else
    PREV_TENANT=-; PREV_AUDIENCE=-; PREV_SCOPES=-; PREV_CLIENT_IDS=-; PREV_ROLES=-; PREV_WRITE_ROLES=-
  fi
  if [[ "$PREV_AUTH" == okta ]]; then
    for v in PREV_OKTA_CLIENT_IDS PREV_OKTA_READ PREV_OKTA_WRITE; do if [[ "${!v}" == - ]]; then printf -v "$v" '%s' ""; fi; done
  else
    PREV_OKTA_ISSUER=-; PREV_OKTA_AUDIENCE=-; PREV_OKTA_SCOPES=-; PREV_OKTA_CLIENT_IDS=-
    PREV_OKTA_CLAIM=-; PREV_OKTA_READ=-; PREV_OKTA_WRITE=-
  fi
  case "${cpu:-}" in 0.5) PREV_SIZE=small;; 1|1.0) PREV_SIZE=medium;; *) PREV_SIZE=-;; esac
  [[ "$PREV_MAX_REPLICAS" =~ ^([1-9]|10)$ ]] || PREV_MAX_REPLICAS=-
  is_bool "$PREV_READ_ONLY" || PREV_READ_ONLY=-
  is_bool "$PREV_SKILL_SCRIPTS" || PREV_SKILL_SCRIPTS=-
  [[ "$PREV_AUTH" == bearer || "$PREV_AUTH" == entra || "$PREV_AUTH" == okta ]] || PREV_AUTH=-
}

# setting <variable> <previous> <default>: a value given on this run wins, then the previous one.
setting() {
  if [[ "${!1}" != - ]]; then return 0; fi
  if [[ "$2" != - ]]; then printf -v "$1" '%s' "$2"; else printf -v "$1" '%s' "$3"; fi
}

resolve_settings() {
  local scopes_given=0 kept v
  [[ "$ENTRA_SCOPES" == - ]] || scopes_given=1

  if (( RG_EXISTS )); then
    if [[ "$LOCATION" != - && "$LOCATION" != "$RG_LOCATION" ]]; then
      die "resource group $RG is in $RG_LOCATION; leave out --location or pass --location $RG_LOCATION"
    fi
    LOCATION="$RG_LOCATION"
  fi
  setting LOCATION - eastus
  case "$RG_LOCAL_BUILD" in true) kept=1;; false) kept=0;; *) kept=-;; esac
  setting LOCAL_BUILD "$kept" 0
  setting AUTH_MODE "$PREV_AUTH" bearer
  # A setting of another sign-in mode would be ignored, and with it the limit it asks for.
  if [[ "$AUTH_MODE" != entra ]]; then
    for v in ENTRA_TENANT_ID ENTRA_AUDIENCE ENTRA_SCOPES ENTRA_CLIENT_IDS ENTRA_ROLES ENTRA_WRITE_ROLES; do
      [[ "${!v}" == - ]] || die "the --entra- options and MCP_ENTRA_ variables need --auth entra (this run uses --auth $AUTH_MODE)"
    done
  fi
  if [[ "$AUTH_MODE" != okta ]]; then
    for v in OKTA_ISSUER OKTA_AUDIENCE OKTA_SCOPES OKTA_CLIENT_IDS OKTA_GROUPS_CLAIM OKTA_READ_GROUPS OKTA_WRITE_GROUPS; do
      [[ "${!v}" == - ]] || die "the --okta- options and MCP_OKTA_ variables need --auth okta (this run uses --auth $AUTH_MODE)"
    done
  fi
  setting ENTRA_TENANT_ID "$PREV_TENANT" "$TENANT_ID"
  setting ENTRA_AUDIENCE "$PREV_AUDIENCE" ""
  setting ENTRA_CLIENT_IDS "$PREV_CLIENT_IDS" ""
  setting ENTRA_ROLES "$PREV_ROLES" ""
  setting ENTRA_WRITE_ROLES "$PREV_WRITE_ROLES" ""
  setting OKTA_ISSUER "$PREV_OKTA_ISSUER" ""
  OKTA_ISSUER="${OKTA_ISSUER%/}"
  setting OKTA_AUDIENCE "$PREV_OKTA_AUDIENCE" ""
  setting OKTA_SCOPES "$PREV_OKTA_SCOPES" mcp.access
  setting OKTA_CLIENT_IDS "$PREV_OKTA_CLIENT_IDS" ""
  setting OKTA_GROUPS_CLAIM "$PREV_OKTA_CLAIM" groups
  setting OKTA_READ_GROUPS "$PREV_OKTA_READ" ""
  setting OKTA_WRITE_GROUPS "$PREV_OKTA_WRITE" ""
  # With roles and no pinned client apps, the role is what limits callers. Do not add a default
  # scope then: a token that carries only the scope must not be enough.
  if [[ -z "$ENTRA_CLIENT_IDS" && -n "$ENTRA_ROLES" ]]; then
    setting ENTRA_SCOPES "$PREV_SCOPES" ""
  else
    setting ENTRA_SCOPES "$PREV_SCOPES" mcp.access
  fi
  setting READ_ONLY "$PREV_READ_ONLY" true
  setting SKILL_SCRIPTS "$PREV_SKILL_SCRIPTS" true
  setting TOOL_ALLOWLIST "$PREV_TOOLS" ""
  setting S1_SCOPE_VALUE "$PREV_S1_SCOPE" ""
  setting MAX_REPLICAS "$PREV_MAX_REPLICAS" 3
  setting SIZE "$PREV_SIZE" small

  # Audit trail: the AI SIEM copy is on unless turned off, and the write-once copy is off unless
  # turned on. The days are kept as a tag on the group, the rest in the app's settings.
  setting AUDIT_SIEM "$PREV_AUDIT_SIEM" 1
  # The deployed URL wins over S1_HEC_INGEST_URL, which only fills in a URL the app does not have.
  if [[ "$AUDIT_URL" == - && "$PREV_AUDIT_URL" == - && "$AUDIT_URL_FALLBACK" != - && -n "$AUDIT_URL_FALLBACK" ]]; then
    [[ "$AUDIT_URL_FALLBACK" =~ $HEC_URL_RE ]] \
      || die "S1_HEC_INGEST_URL must look like https://ingest.<region>.sentinelone.net, with no path, to be used for the audit records; set MCP_AUDIT_HEC_URL instead"
    AUDIT_URL="$AUDIT_URL_FALLBACK"
  fi
  setting AUDIT_URL "$PREV_AUDIT_URL" ""
  setting AUDIT_FAIL_MODE "$PREV_AUDIT_FAIL" open
  # Only the AI SIEM can acknowledge a record, so the server refuses to start with a closed fail
  # mode and the AI SIEM copy off.
  if (( ! AUDIT_SIEM )) && [[ "$AUDIT_FAIL_MODE" != open ]]; then
    die "--audit-fail-mode $AUDIT_FAIL_MODE needs the AI SIEM copy of the audit records: keep it on, or pass --audit-fail-mode open with --no-audit-siem"
  fi

  # The write-once copy: what is deployed decides, not only the tag that keeps its days, so a copy
  # that is on is never turned off unless --audit-worm-days 0 says so. AUDIT_DIAG holds the kit's
  # diagnostic settings on the environment, read here so a failed lookup stops the script before
  # anything is changed.
  if (( RG_EXISTS )) && resource_exists Microsoft.App/managedEnvironments "$ENV_NAME"; then
    AUDIT_DIAG=$(kit_diag_settings) || exit 1
  fi
  kept=-; if [[ "$RG_AUDIT_WORM" =~ ^(0|[1-9][0-9]{0,5})$ ]]; then kept="$RG_AUDIT_WORM"; fi
  if [[ "$AUDIT_WORM_DAYS" == - ]] && [[ ! "$kept" =~ ^[1-9] ]] && grep -qx "$DIAG_ARCHIVE" <<<"$AUDIT_DIAG"; then
    # The copy is on, but the tag is missing or says 0 (a tag update failed earlier). Take the days
    # from the retention policy of the copy; without one, ask.
    audit_state false ""
    if (( AUDIT_RG_OWNED )) && [[ "$AUDIT_POLICY" != none && "$AUDIT_POLICY_DAYS" =~ ^[1-9][0-9]{0,5}$ ]]; then
      kept="$AUDIT_POLICY_DAYS"
      note "The write-once audit copy is on and its tag $TAG_AUDIT_WORM on $RG is ${RG_AUDIT_WORM/#-/missing}; keeping the copy at $(days "$kept"), the days of its retention policy."
    else
      die "the write-once audit copy is on, but the tag $TAG_AUDIT_WORM on $RG does not hold its days and no retention policy was found: pass --audit-worm-days <n>, or 0 to stop the copy"
    fi
  fi
  setting AUDIT_WORM_DAYS "$kept" 0
  if (( AUDIT_WORM_LOCK && AUDIT_WORM_DAYS == 0 )); then
    die "--audit-worm-lock needs a write-once copy: add --audit-worm-days <n>"
  fi

  if [[ -n "$S1_SCOPE_VALUE" && ! "$S1_SCOPE_VALUE" =~ ^[0-9]+(:[0-9]+)?$ ]]; then
    die "the S1 scope must be <accountId> or <accountId>:<siteId>"
  fi
  [[ "$TOOL_ALLOWLIST" =~ ^[A-Za-z0-9_.,\ -]*$ ]] || die "--tools must be tool names separated by commas"
  if (( ROTATE_KEY )) && [[ "$AUTH_MODE" != bearer ]]; then
    die "--rotate-key applies to bearer mode only; with Entra ID or Okta there is no API key"
  fi
  if [[ "$AUTH_MODE" == okta ]]; then
    [[ "$OKTA_ISSUER" =~ ^https://[[:lower:][:digit:].-]+/oauth2/[A-Za-z0-9_-]+$ ]] \
      || die "okta mode needs --okta-issuer, a custom authorization server: https://<okta domain>/oauth2/<id>, with the domain in lower case"
    [[ -n "$OKTA_AUDIENCE" ]] || die "okta mode needs --okta-audience"
    [[ -n "$OKTA_SCOPES" ]] || die "okta mode needs --okta-scopes"
    [[ -n "$OKTA_CLIENT_IDS" || -n "$OKTA_READ_GROUPS" ]] || die "okta mode needs --okta-client-ids or --okta-read-groups"
    [[ "$READ_ONLY" == true || -n "$OKTA_WRITE_GROUPS" ]] || die "okta mode with --read-only false needs --okta-write-groups"
  fi
  if [[ "$AUTH_MODE" == entra ]]; then
    (( DRY_RUN )) || is_guid "$ENTRA_TENANT_ID" || die "the Entra tenant id must be a GUID"
    [[ -n "$ENTRA_AUDIENCE" ]] || die "entra mode needs --entra-audience"
    [[ -n "$ENTRA_CLIENT_IDS" || -n "$ENTRA_ROLES" ]] || die "entra mode needs --entra-client-ids or --entra-roles"
    [[ -n "$ENTRA_SCOPES" || -n "$ENTRA_ROLES" ]] || die "entra mode needs --entra-scopes or --entra-roles"
    local id ids=()
    IFS=', ' read -r -a ids <<<"$ENTRA_CLIENT_IDS" || true
    for id in ${ids[@]+"${ids[@]}"}; do is_guid "$id" || die "--entra-client-ids: '$id' is not a client id (GUID)"; done
    if (( ! scopes_given )) && [[ -z "$ENTRA_SCOPES" && "$PREV_SCOPES" == - ]]; then
      note "No required scope is set because only --entra-roles limits callers: every token must carry the app role."
    fi
  fi
}

# Security settings that need a typed confirmation, asked before anything is changed.
confirm_audit_changes() {
  local answer
  if (( ASSUME_YES || DRY_RUN )); then return 0; fi
  if (( ! AUDIT_SIEM )) && [[ "$PREV_AUDIT_SIEM" != 0 ]]; then
    [[ -t 0 ]] || die "turning off the AI SIEM copy of the audit records needs confirmation: run in a terminal, or pass --yes"
    read -rp "Audit records will no longer be sent to the AI SIEM; they stay only in the container logs. Type off to continue: " answer
    [[ "$answer" == off ]] || die "not confirmed"
  fi
  if (( AUDIT_WORM_LOCK )) && [[ "$AUDIT_POLICY" != Locked ]]; then
    [[ -t 0 ]] || die "--audit-worm-lock needs confirmation: run in a terminal, or pass --yes"
    note "Locking the retention policy of $AUDIT_SA/$AUDIT_CONTAINER cannot be undone. Afterwards the"
    note "retention can only be extended, and neither the blobs, the storage account nor $AUDIT_RG can be"
    note "deleted until the retention of every blob has ended. Everything the server prints in that time,"
    note "audit records and operational log lines alike, is kept that long."
    read -rp "Type the name prefix ($NAME) to lock it: " answer
    [[ "$answer" == "$NAME" ]] || die "not confirmed"
  fi
}

# ---- up: secrets ----
read_inputs() {
  CONSOLE_URL="${S1_CONSOLE_URL:-}"
  CONSOLE_TOKEN="${S1_CONSOLE_API_TOKEN:-}"
  VT_KEY="${VIRUSTOTAL_API_KEY:-}"
  SHODAN_KEY="${SHODAN_API_KEY:-}"
  AUDIT_TOKEN="${MCP_AUDIT_HEC_TOKEN:-}"
  # S1_HEC_TOKEN is used only when the vault has no audit key yet; that is decided in cmd_up.
  AUDIT_TOKEN_FALLBACK="${S1_HEC_TOKEN:-}"
  # Keep secrets out of the environment of every command this script runs.
  unset S1_CONSOLE_API_TOKEN VIRUSTOTAL_API_KEY SHODAN_API_KEY MCP_STATUS_TOKEN MCP_AUDIT_HEC_TOKEN S1_HEC_TOKEN || true
  if (( KEEP_SECRETS )); then
    CONSOLE_URL=""; CONSOLE_TOKEN=""
  elif (( ! APP_EXISTS )); then
    # A new deployment needs both. An existing one keeps what is stored unless given here.
    if [[ -z "$CONSOLE_URL" ]]; then
      if (( DRY_RUN )); then CONSOLE_URL="https://<console>.sentinelone.net"
      else
        [[ -t 0 ]] || die "set S1_CONSOLE_URL, or run in a terminal to be prompted"
        read -rp "SentinelOne console URL (https://<name>.sentinelone.net): " CONSOLE_URL
      fi
    fi
    if [[ -z "$CONSOLE_TOKEN" ]]; then
      if (( DRY_RUN )); then CONSOLE_TOKEN="dry-run-token-not-real"
      else
        [[ -t 0 ]] || die "set S1_CONSOLE_API_TOKEN, or run in a terminal to be prompted"
        read -rsp "Console API token (input hidden): " CONSOLE_TOKEN; printf '\n' >&2
      fi
    fi
    [[ -n "$CONSOLE_TOKEN" ]] || die "the console API token is empty"
  fi
  CONSOLE_URL="${CONSOLE_URL%/}"
  if [[ -n "$CONSOLE_URL" ]] && ! (( DRY_RUN )) && [[ ! "$CONSOLE_URL" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]]; then
    die "the console URL must look like https://<name>.sentinelone.net"
  fi
  add_mask "$CONSOLE_TOKEN"; add_mask "$VT_KEY"; add_mask "$SHODAN_KEY"; add_mask "$AUDIT_TOKEN"; add_mask "$AUDIT_TOKEN_FALLBACK"

  # Audit trail: the ingest URL and the SDL Log Write Key.
  if (( ! AUDIT_SIEM )); then
    if [[ -n "$AUDIT_TOKEN" ]]; then note "MCP_AUDIT_HEC_TOKEN is not used: the AI SIEM copy of the audit records is off"; fi
    AUDIT_TOKEN=""; AUDIT_TOKEN_FALLBACK=""
    return 0
  fi
  if [[ -z "$AUDIT_URL" ]]; then
    if (( DRY_RUN )); then AUDIT_URL="https://ingest.<region>.sentinelone.net"
    else
      [[ -t 0 ]] || die "set MCP_AUDIT_HEC_URL or pass --audit-hec-url (https://ingest.<region>.sentinelone.net), or pass --no-audit-siem"
      read -rp "AI SIEM ingest URL for the audit records (https://ingest.<region>.sentinelone.net): " AUDIT_URL
      AUDIT_URL="${AUDIT_URL%/}"
      [[ "$AUDIT_URL" =~ $HEC_URL_RE ]] || die "the audit ingest URL must look like https://ingest.<region>.sentinelone.net, with no path"
    fi
  fi
  if [[ -n "$AUDIT_TOKEN" ]]; then check_audit_token MCP_AUDIT_HEC_TOKEN "$AUDIT_TOKEN"; return 0; fi
  # Without MCP_AUDIT_HEC_TOKEN: S1_HEC_TOKEN, when set, is checked now, in case it is needed once
  # the vault can be read. A new app without either gets the prompt now, before anything changes.
  # For an existing app a key already in the vault is kept; that is checked once the vault can be
  # read.
  if [[ -n "$AUDIT_TOKEN_FALLBACK" ]]; then
    if (( ! PREV_AUDIT_TOKEN )); then check_audit_token S1_HEC_TOKEN "$AUDIT_TOKEN_FALLBACK"; fi
  elif (( ! APP_EXISTS )); then
    read_audit_token
  fi
}

# use_audit_token_fallback: once the vault is listed, with no MCP_AUDIT_HEC_TOKEN. A key already in
# the vault is kept, and S1_HEC_TOKEN never replaces it. Without one, S1_HEC_TOKEN is stored, or
# the hidden prompt asks for the key.
use_audit_token_fallback() {
  (( AUDIT_SIEM )) && [[ -z "$AUDIT_TOKEN" ]] || return 0
  if in_vault "$SECRET_AUDIT_TOKEN"; then
    if [[ -n "$AUDIT_TOKEN_FALLBACK" ]]; then
      note "S1_HEC_TOKEN is not used for the audit records: Key Vault $KV already holds $SECRET_AUDIT_TOKEN. Set MCP_AUDIT_HEC_TOKEN to replace that key."
    fi
  elif [[ -n "$AUDIT_TOKEN_FALLBACK" ]]; then
    check_audit_token S1_HEC_TOKEN "$AUDIT_TOKEN_FALLBACK"
    AUDIT_TOKEN="$AUDIT_TOKEN_FALLBACK"
    note "Using S1_HEC_TOKEN for the audit records. A Log Write Key minted only for them, in a site no other key writes to, keeps other writers out of that data; put such a key in MCP_AUDIT_HEC_TOKEN to replace this one."
  else
    read_audit_token
  fi
  AUDIT_TOKEN_FALLBACK=""
}

# read_audit_token: the SDL Log Write Key from a hidden prompt.
read_audit_token() {
  if (( DRY_RUN )); then AUDIT_TOKEN="dry-run-hec-key"; return 0; fi
  [[ -t 0 ]] || die "set MCP_AUDIT_HEC_TOKEN to the SDL Log Write Key for the audit records, run in a terminal to be prompted, or pass --no-audit-siem"
  read -rsp "SDL Log Write Key for the audit records (input hidden): " AUDIT_TOKEN; printf '\n' >&2
  add_mask "$AUDIT_TOKEN"
  check_audit_token "the key entered" "$AUDIT_TOKEN"
}
check_audit_token() { # <where it came from> <value>
  (( DRY_RUN )) && [[ "$2" == dry-run-hec-key ]] && return 0
  [[ ! "$2" =~ [[:space:][:cntrl:]] ]] || die "the SDL Log Write Key ($1) contains spaces or control characters"
  (( ${#2} >= 16 )) || die "the SDL Log Write Key ($1) is shorter than 16 characters"
}

register_providers() {
  local ns state list="Microsoft.App Microsoft.OperationalInsights Microsoft.KeyVault Microsoft.ContainerRegistry Microsoft.ManagedIdentity"
  # The write-once copy needs diagnostic settings and a storage account.
  if (( AUDIT_WORM_DAYS > 0 )); then list="$list Microsoft.Insights Microsoft.Storage"; fi
  for ns in $list; do
    state=$(query NotRegistered az provider show -n "$ns" --query registrationState -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) \
      || die "could not read the registration state of $ns (see the error above)"
    if [[ "$state" != Registered ]]; then
      note "Registering resource provider $ns (once per subscription, can take a few minutes)"
      run az provider register -n "$ns" --wait ${AZ_SUB[@]+"${AZ_SUB[@]}"}
    fi
  done
}

SIGNED_IN_OID=""
signed_in_object_id() {
  if (( DRY_RUN )); then
    show az ad signed-in-user show --query id -o tsv
    SIGNED_IN_OID="<signed-in-object-id>"; return 0
  fi
  case "$USER_NAME" in
    systemAssignedIdentity|userAssignedIdentity)
      die "signing in with a managed identity is not supported; sign in as a user or a service principal";;
  esac
  if [[ "$USER_TYPE" == servicePrincipal ]]; then
    show az ad sp show --id "$USER_NAME" --query id -o tsv
    SIGNED_IN_OID=$(az ad sp show --id "$USER_NAME" --query id -o tsv) \
      || die "could not look up service principal $USER_NAME in Microsoft Entra ID; it needs Microsoft Graph permission to read service principals (Application.Read.All), or sign in as a user"
  else
    show az ad signed-in-user show --query id -o tsv
    SIGNED_IN_OID=$(az ad signed-in-user show --query id -o tsv) \
      || die "could not read your object id from Microsoft Entra ID (see the error above)"
  fi
  is_guid "$SIGNED_IN_OID" || die "unexpected object id for the signed-in account: $SIGNED_IN_OID"
}

wait_for_vault_access() {
  note "Waiting for the Key Vault role assignment to take effect"
  if (( DRY_RUN )); then show az keyvault secret list --vault-name "$KV" -o none ${AZ_SUB[@]+"${AZ_SUB[@]}"}; return 0; fi
  local _
  for _ in $(seq 1 36); do
    if az_ keyvault secret list --vault-name "$KV" -o none 2>/dev/null; then return 0; fi
    sleep 10
  done
  die "no access to Key Vault $KV after 6 minutes; check the $KV_OFFICER_ROLE role assignment"
}

# Versions of the secrets the app uses, as JSON members for the secretVersions parameter.
SECRET_VERSIONS=""
SECRETS_CHANGED=0
add_version() { # <name> <secret id>
  local v="${2##*/}"
  if (( DRY_RUN )); then v="<version>"
  else [[ "$v" =~ ^[0-9a-fA-F]{32}$ ]] || die "unexpected Key Vault secret id for $1: $2"; fi
  SECRET_VERSIONS="${SECRET_VERSIONS:+$SECRET_VERSIONS, }$(json_str "$1"): $(json_str "$v")"
}
in_vault() { grep -qx "$1" <<<"$EXISTING_SECRETS"; }

# Key Vault references the running app uses, one per line (empty for a new app).
DEPLOYED_REFS=""
DEPLOYED_REFS_READ=0
deployed_refs() {
  (( DEPLOYED_REFS_READ )) && return 0
  DEPLOYED_REFS_READ=1
  (( APP_EXISTS )) || return 0
  DEPLOYED_REFS=$(query "" az containerapp show -g "$RG" -n "$APP" \
    --query "properties.configuration.secrets[].keyVaultUrl" -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"} | tr '\t' '\n') \
    || die "could not read the secrets of app $APP (see the error above)"
}

# keep_secret <name>: use the version already in the vault. When the app runs another version
# (the secret was changed by hand), the app is restarted so it reads this one.
keep_secret() {
  local id
  in_vault "$1" || (( DRY_RUN )) || die "secret $1 is not in Key Vault $KV; set it (see --help)"
  id=$(query "<secret-id>" az keyvault secret show --vault-name "$KV" -n "$1" --query id -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) \
    || die "could not read secret $1 from Key Vault $KV (see the error above)"
  add_version "$1" "$id"
  if ! (( DRY_RUN )); then
    deployed_refs
    if (( APP_EXISTS )) && ! grep -qx "https://.*/secrets/$1/${id##*/}" <<<"$DEPLOYED_REFS"; then
      note "Secret $1 has a version the app does not run yet; the app will restart"
      SECRETS_CHANGED=1
    fi
  fi
}

# put_secret <name> <value>: write a new version only when the value differs from the stored one.
put_secret() {
  local id cur
  if in_vault "$1" && ! (( DRY_RUN )); then
    cur=$(az_ keyvault secret show --vault-name "$KV" -n "$1" --query value -o tsv) \
      || die "could not read secret $1 from Key Vault $KV (see the error above)"
    if [[ "$cur" == "$2" ]]; then cur=""; note "Secret $1 is unchanged"; keep_secret "$1"; return 0; fi
    cur=""
  fi
  if ! (( DRY_RUN )); then write_secret_file "$WORK/secret" "$2"; fi
  id=$(query "<secret-id>" az keyvault secret set --vault-name "$KV" -n "$1" --file "$WORK/secret" --encoding utf-8 \
    --query id -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) || { rm -f -- "$WORK/secret"; die "could not write secret $1 (see the error above)"; }
  rm -f -- "$WORK/secret"
  add_version "$1" "$id"
  SECRETS_CHANGED=1
}

# Build the image on this machine and push it. Reads bargs and ref from build_image.
local_build_push() {
  run az acr login -n "$ACR" ${AZ_SUB[@]+"${AZ_SUB[@]}"}
  (cd "$STAGE" && run docker buildx build --platform linux/amd64 -f "$DOCKER_DIR/Dockerfile" \
    "${bargs[@]}" --provenance=false -t "${ACR}.azurecr.io/${ref}" --push .) \
    || die "docker buildx build failed (see the error above)"
}

build_image() {
  local version ref vcs arg bargs=()
  find_source_root
  version=$(source_version)
  ref="${REPO_NAME}:${version}"
  vcs=$(git -C "$SRC_ROOT" rev-parse --short HEAD 2>/dev/null || printf unknown)
  while IFS= read -r arg; do bargs+=(--build-arg "$arg"); done < <(build_args "$version" "$vcs")
  # az acr build uploads its source folder, so it gets the limited copy, never the checkout.
  make_work
  STAGE="$WORK/build-context"
  mkdir "$STAGE"
  stage_build_context "$STAGE"
  local acr_build=(az acr build -r "$ACR" -t "$ref" -f "$DOCKER_DIR/Dockerfile"
    --platform linux/amd64 "${bargs[@]}" ${AZ_SUB[@]+"${AZ_SUB[@]}"} .)
  if (( LOCAL_BUILD )); then
    command -v docker >/dev/null 2>&1 || { (( DRY_RUN )) || die "--local-build needs docker with buildx"; }
    local_build_push
  elif (( DRY_RUN )); then
    (cd "$STAGE" && run "${acr_build[@]}")
    note "(If the subscription does not allow ACR Tasks and docker is installed, a real run builds locally instead.)"
  else
    show "${acr_build[@]}"
    if ! (cd "$STAGE" && "${acr_build[@]}" 2>"$WORK/acr-build.err"); then
      cat "$WORK/acr-build.err" >&2
      if grep -q TasksOperationsNotAllowed "$WORK/acr-build.err" && command -v docker >/dev/null 2>&1; then
        # Trial and some enterprise subscriptions do not allow ACR Tasks. The local-build tag
        # (save_build_settings) keeps later runs on this route.
        note "This subscription does not allow ACR Tasks; building with docker buildx on this machine instead."
        LOCAL_BUILD=1
        local_build_push
      else
        die "az acr build failed. If ACR Tasks are not available in this subscription, run again with --local-build"
      fi
    else
      cat "$WORK/acr-build.err" >&2
    fi
    rm -f -- "$WORK/acr-build.err"
  fi
  rm -rf -- "$STAGE"
  STAGE=""
  local digest
  digest=$(query "sha256:<digest>" az acr repository show -n "$ACR" --image "$ref" --query digest -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) \
    || die "could not read the image digest for $ref (see the error above)"
  [[ "$digest" == sha256:* ]] || die "could not read the image digest for $ref"
  IMAGE="${ACR}.azurecr.io/${REPO_NAME}@${digest}"
  note "Image: $IMAGE ($ref)"
}

compile_template() {
  if command -v bicep >/dev/null 2>&1; then
    run bicep build "$TEMPLATE" --outfile "$WORK/main.json"
  else
    run az bicep build --file "$TEMPLATE" --outfile "$WORK/main.json"
  fi
}

write_parameters() { # non-secret values only: secrets are referenced by name and version
  local f="$WORK/parameters.json"
  {
    # shellcheck disable=SC2016  # "$schema" is a literal JSON key
    printf '{\n  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",\n'
    printf '  "contentVersion": "1.0.0.0",\n  "parameters": {\n'
    printf '    "name": { "value": %s },\n' "$(json_str "$NAME")"
    printf '    "location": { "value": %s },\n' "$(json_str "$LOCATION")"
    printf '    "image": { "value": %s },\n' "$(json_str "$IMAGE")"
    printf '    "acrName": { "value": %s },\n' "$(json_str "$ACR")"
    printf '    "keyVaultName": { "value": %s },\n' "$(json_str "$KV")"
    printf '    "consoleUrlSecretName": { "value": %s },\n' "$(json_str "$SECRET_URL")"
    printf '    "consoleTokenSecretName": { "value": %s },\n' "$(json_str "$SECRET_TOKEN")"
    printf '    "virusTotalSecretName": { "value": %s },\n' "$(json_str "$VT_NAME")"
    printf '    "shodanSecretName": { "value": %s },\n' "$(json_str "$SHODAN_NAME")"
    printf '    "secretVersions": { "value": { %s } },\n' "$SECRET_VERSIONS"
    printf '    "s1Scope": { "value": %s },\n' "$(json_str "$S1_SCOPE_VALUE")"
    printf '    "authMode": { "value": %s },\n' "$(json_str "$AUTH_MODE")"
    if [[ "$AUTH_MODE" == entra ]]; then
      printf '    "entraTenantId": { "value": %s },\n' "$(json_str "$ENTRA_TENANT_ID")"
      printf '    "entraAudience": { "value": %s },\n' "$(json_str "$ENTRA_AUDIENCE")"
      printf '    "entraRequiredScopes": { "value": %s },\n' "$(json_str "$ENTRA_SCOPES")"
      printf '    "entraAllowedClientIds": { "value": %s },\n' "$(json_str "$ENTRA_CLIENT_IDS")"
      printf '    "entraRequiredRoles": { "value": %s },\n' "$(json_str "$ENTRA_ROLES")"
      printf '    "entraWriteRoles": { "value": %s },\n' "$(json_str "$ENTRA_WRITE_ROLES")"
    elif [[ "$AUTH_MODE" == okta ]]; then
      printf '    "oktaIssuer": { "value": %s },\n' "$(json_str "$OKTA_ISSUER")"
      printf '    "oktaAudience": { "value": %s },\n' "$(json_str "$OKTA_AUDIENCE")"
      printf '    "oktaRequiredScopes": { "value": %s },\n' "$(json_str "$OKTA_SCOPES")"
      printf '    "oktaAllowedClientIds": { "value": %s },\n' "$(json_str "$OKTA_CLIENT_IDS")"
      printf '    "oktaGroupsClaim": { "value": %s },\n' "$(json_str "$OKTA_GROUPS_CLAIM")"
      printf '    "oktaReadGroups": { "value": %s },\n' "$(json_str "$OKTA_READ_GROUPS")"
      printf '    "oktaWriteGroups": { "value": %s },\n' "$(json_str "$OKTA_WRITE_GROUPS")"
    else
      printf '    "bearerSecretName": { "value": %s },\n' "$(json_str "$SECRET_KEY")"
    fi
    printf '    "readOnly": { "value": %s },\n' "$READ_ONLY"
    printf '    "skillScripts": { "value": %s },\n' "$SKILL_SCRIPTS"
    printf '    "toolAllowlist": { "value": %s },\n' "$(json_str "$TOOL_ALLOWLIST")"
    printf '    "containerSize": { "value": %s },\n' "$(json_str "$SIZE")"
    printf '    "maxReplicas": { "value": %s },\n' "$MAX_REPLICAS"
    printf '    "auditSiem": { "value": %s },\n' "$(if (( AUDIT_SIEM )); then printf true; else printf false; fi)"
    printf '    "auditHecUrl": { "value": %s },\n' "$(json_str "$AUDIT_URL")"
    printf '    "auditHecTokenSecretName": { "value": %s },\n' "$(json_str "$SECRET_AUDIT_TOKEN")"
    printf '    "auditFailMode": { "value": %s },\n' "$(json_str "$AUDIT_FAIL_MODE")"
    printf '    "auditArchiveDays": { "value": %s },\n' "$AUDIT_WORM_DAYS"
    printf '    "auditArchiveResourceGroup": { "value": %s },\n' "$(json_str "$AUDIT_RG")"
    printf '    "auditArchiveAccountName": { "value": %s },\n' "$(json_str "$AUDIT_SA")"
    printf '    "auditArchiveManagePolicy": { "value": %s }\n' "$AUDIT_MANAGE_POLICY"
    printf '  }\n}\n'
  } >"$f"
  if (( DRY_RUN )); then note "Parameters file ($f), no secret values in it:"; sed 's/^/    /' "$f" >&2; fi
}

deploy_template() {
  local attempt url
  for attempt in 1 2 3; do
    if url=$(query "https://${APP}.<environment-domain>.${LOCATION}.azurecontainerapps.io/mcp" \
        az deployment group create -g "$RG" -n "$DEPLOYMENT" -f "$WORK/main.json" -p "@$WORK/parameters.json" \
        --query properties.outputs.mcpUrl.value -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}); then
      MCP_URL="$url"; return 0
    fi
    # New role assignments for the app's identity can take a few minutes to reach Key Vault and
    # the registry; the deployment is idempotent, so try again.
    if (( attempt < 3 )); then note "Deployment failed (attempt $attempt of 3); trying again in 60 seconds"; sleep 60; fi
  done
  if (( DIAG_REMOVED )); then
    note "The diagnostic settings of $ENV_NAME were removed before the deployment, and the environment still sends"
    note "its logs through Azure Monitor, so the app's console output (the audit records' copy there included) is"
    note "not stored anywhere until '$0 up' succeeds. Audit records still go to the AI SIEM when that copy is on."
    note "Run '$0 up' again once the cause is fixed, or with --audit-worm-days <n> to restore the write-once copy."
  fi
  die "deployment failed; see the error above"
}

# Secret changes do not create a revision. The template now points at the new secret versions;
# restarting the running revision makes it read them.
restart_app() {
  local rev
  rev=$(query "<revision>" az containerapp show -g "$RG" -n "$APP" --query properties.latestRevisionName -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) \
    || die "could not read the latest revision of $APP (see the error above)"
  [[ -n "$rev" ]] || return 0
  note "Restarting revision $rev so it reads the new secret versions"
  run az containerapp revision restart -g "$RG" -n "$APP" --revision "$rev" -o none ${AZ_SUB[@]+"${AZ_SUB[@]}"} \
    || die "could not restart revision $rev; run: az containerapp revision restart -g $RG -n $APP --revision $rev"
}

# Keep the settings that the app itself does not show, as tags on the group.
save_build_settings() {
  local l=false
  if (( LOCAL_BUILD )); then l=true; fi
  if [[ "$RG_LOCAL_BUILD" == "$l" && "$RG_AUDIT_WORM" == "$AUDIT_WORM_DAYS" ]]; then return 0; fi
  run az tag update --resource-id "$RG_ID" --operation Merge --tags "$TAG_LOCAL_BUILD=$l" \
    "$TAG_AUDIT_WORM=$AUDIT_WORM_DAYS" -o none ${AZ_SUB[@]+"${AZ_SUB[@]}"} \
    || note "Could not save $TAG_LOCAL_BUILD and $TAG_AUDIT_WORM on $RG; pass --local-build/--acr-build and --audit-worm-days next time"
}

# ---- up: audit trail ----
days() { if [[ "$1" == 1 ]]; then printf '1 day'; else printf '%s days' "$1"; fi; }

# Before anything is changed: with the write-once copy on, read its group and policy, and refuse a
# group this kit did not create or a storage account in another region. (With the copy off,
# resolve_settings has read the diagnostic settings that fed it into AUDIT_DIAG.)
AUDIT_MANAGE_POLICY=true; AUDIT_DIAG=""; DIAG_REMOVED=0
check_audit_archive() {
  (( AUDIT_WORM_DAYS > 0 )) || return 0
  audit_state false ""
  if (( AUDIT_RG_EXISTS && ! AUDIT_RG_OWNED )); then
    die "resource group $AUDIT_RG exists but does not carry the tags $TAG_KIT=azure and $TAG_NAME=$NAME, so this script did not create it. Refusing to use it; choose another --name."
  fi
  # A diagnostic setting writes only to a storage account in the environment's region.
  if (( AUDIT_SA_EXISTS )) && [[ -n "$AUDIT_SA_LOCATION" && "$AUDIT_SA_LOCATION" != "$(lower "$LOCATION")" ]]; then
    die "the write-once audit copy $AUDIT_SA is in $AUDIT_SA_LOCATION, and a copy must be in the region of the app ($LOCATION): pass --location $AUDIT_SA_LOCATION, or choose another --name"
  fi
  if [[ "$AUDIT_POLICY" == Locked ]]; then
    AUDIT_MANAGE_POLICY=false
    if [[ "$AUDIT_POLICY_DAYS" != "$AUDIT_WORM_DAYS" ]]; then
      note "The retention policy of $AUDIT_SA is locked at $(days "$AUDIT_POLICY_DAYS") and a deployment does not change it."
      note "A locked policy can only be extended: az storage container immutability-policy extend -g $AUDIT_RG --account-name $AUDIT_SA -c $AUDIT_CONTAINER --period <days> --if-match <etag>"
    fi
  fi
}

# Just before the deployment: create the group of the write-once copy, or, with the copy off,
# remove the diagnostic settings that fed it.
prepare_audit_archive() {
  if (( AUDIT_WORM_DAYS == 0 )); then
    # Diagnostic settings exist only with the azure-monitor destination, and a deployment does not
    # delete what it no longer declares, so they are removed before the environment goes back to
    # sending its logs to the workspace. The copy itself is kept.
    delete_diag_settings "the deployment was not started. Run '$0 up' again" "$AUDIT_DIAG"
    if [[ -n "$AUDIT_DIAG" ]]; then DIAG_REMOVED=1; fi
    if grep -qx "$DIAG_ARCHIVE" <<<"$AUDIT_DIAG"; then
      note "The write-once copy stops. What it holds stays in $AUDIT_RG; '$0 down --delete-audit-worm' removes it unless it is locked."
    fi
    return 0
  fi
  if (( ! AUDIT_RG_EXISTS )); then
    run az group create -n "$AUDIT_RG" -l "$LOCATION" \
      --tags "$TAG_KIT=azure" "$TAG_NAME=$NAME" "$TAG_ROLE=audit-archive" -o none ${AZ_SUB[@]+"${AZ_SUB[@]}"}
  fi
}

# After the deployment, only with --audit-worm-lock: lock the retention policy of the copy.
lock_audit_archive() {
  (( AUDIT_WORM_LOCK )) || return 0
  audit_state true "$AUDIT_SA"
  (( AUDIT_SA_EXISTS )) || die "storage account $AUDIT_SA was not found in $AUDIT_RG, so the copy was not locked"
  case "$AUDIT_POLICY" in
    Locked) note "The retention policy of $AUDIT_SA/$AUDIT_CONTAINER is already locked ($(days "$AUDIT_POLICY_DAYS"))";;
    Unlocked)
      run az storage container immutability-policy lock -g "$AUDIT_RG" --account-name "$AUDIT_SA" -c "$AUDIT_CONTAINER" \
        --if-match "$AUDIT_POLICY_ETAG" -o none ${AZ_SUB[@]+"${AZ_SUB[@]}"} \
        || die "could not lock the retention policy of $AUDIT_SA/$AUDIT_CONTAINER (see the error above); it is still unlocked"
      note "Locked the retention policy of $AUDIT_SA/$AUDIT_CONTAINER at $(days "$AUDIT_POLICY_DAYS")";;
    *) die "no retention policy was found on $AUDIT_SA/$AUDIT_CONTAINER, so there is nothing to lock";;
  esac
}

# After the deployment, when the AI SIEM copy was turned off: the app's identity no longer needs
# to read the Log Write Key, so its role assignment on that secret is removed. The secret stays.
revoke_audit_token_read() {
  (( ! AUDIT_SIEM && PREV_AUDIT_TOKEN )) || return 0
  local rows id role
  rows=$(role_assignments_at "$VAULT_ID/secrets/$SECRET_AUDIT_TOKEN") || exit 1
  if (( DRY_RUN )); then
    show az role assignment delete --ids "<each $KV_USER_ROLE assignment on secret $SECRET_AUDIT_TOKEN>" ${AZ_SUB[@]+"${AZ_SUB[@]}"}
  fi
  while IFS=$'\t' read -r id _ role; do
    [[ -n "$id" && "$role" == "$KV_USER_ROLE" ]] || continue
    run az role assignment delete --ids "$id" ${AZ_SUB[@]+"${AZ_SUB[@]}"} \
      || die "could not remove role assignment $id on secret $SECRET_AUDIT_TOKEN (see the error above); run: az role assignment delete --ids $id"
  done <<<"$rows"
}

wait_ready() { # <base-url>
  if (( DRY_RUN )); then show curl -s "$1/readyz"; return 0; fi
  local _
  for _ in $(seq 1 30); do
    if [[ "$(curl -s --max-time 10 "$1/readyz" 2>/dev/null || true)" == *'"ready":true'* ]]; then return 0; fi
    sleep 10
  done
  note "The app did not report ready within 5 minutes; the checks below show where it stands"
}

cmd_up() {
  load_context
  rg_state false
  require_owned
  load_previous
  resolve_settings
  check_audit_archive
  confirm_audit_changes
  read_inputs
  make_work
  note "Subscription $SUB_ID, region $LOCATION, resource group $RG, Key Vault $KV, registry $ACR"
  local siem_word=off worm_word=off
  if (( AUDIT_SIEM )); then siem_word="on ($AUDIT_URL)"; fi
  if (( AUDIT_WORM_DAYS > 0 )); then worm_word="$(days "$AUDIT_WORM_DAYS") in $AUDIT_RG"; fi
  note "Settings: auth $AUTH_MODE, read-only $READ_ONLY, skill scripts $SKILL_SCRIPTS, size $SIZE, max replicas $MAX_REPLICAS"
  note "Audit trail: AI SIEM $siem_word, fail mode $AUDIT_FAIL_MODE, write-once copy $worm_word"
  register_providers

  if (( ! RG_EXISTS )); then
    local l=false
    if (( LOCAL_BUILD )); then l=true; fi
    run az group create -n "$RG" -l "$LOCATION" \
      --tags "$TAG_KIT=azure" "$TAG_NAME=$NAME" "$TAG_LOCAL_BUILD=$l" "$TAG_AUDIT_WORM=$AUDIT_WORM_DAYS" \
      -o none ${AZ_SUB[@]+"${AZ_SUB[@]}"}
    RG_LOCAL_BUILD="$l"; RG_AUDIT_WORM="$AUDIT_WORM_DAYS"
  fi

  if ! resource_exists Microsoft.KeyVault/vaults "$KV"; then
    recover_vault
  fi
  if ! resource_exists Microsoft.KeyVault/vaults "$KV"; then
    local kv_args=(-n "$KV" -g "$RG" -l "$LOCATION" --sku standard --enable-rbac-authorization true
      --retention-days 7 --tags "$TAG_KIT=azure" "$TAG_NAME=$NAME" -o none)
    if (( PURGE_PROTECTION )); then
      run az keyvault create "${kv_args[@]}" --enable-purge-protection true ${AZ_SUB[@]+"${AZ_SUB[@]}"} \
        || die "could not create Key Vault $KV (see the error above)"
    elif (( DRY_RUN )); then
      run az keyvault create "${kv_args[@]}" ${AZ_SUB[@]+"${AZ_SUB[@]}"}
      note "(If Azure Policy refuses the vault with RequestDisallowedByPolicy, a real run creates it again with --enable-purge-protection true.)"
    else
      # A policy such as "Key vaults should have deletion protection enabled" refuses a vault
      # without purge protection: create it with purge protection then.
      make_work
      show az keyvault create "${kv_args[@]}" ${AZ_SUB[@]+"${AZ_SUB[@]}"}
      if ! az keyvault create "${kv_args[@]}" ${AZ_SUB[@]+"${AZ_SUB[@]}"} 2>"$WORK/kv-create.err"; then
        if grep -q RequestDisallowedByPolicy "$WORK/kv-create.err"; then
          note "Azure Policy refuses Key Vault $KV without purge protection; creating it with purge protection."
          note "down then leaves the vault soft-deleted until its 7-day retention ends (pass --purge-protection to choose this up front)."
          PURGE_PROTECTION=1
          run az keyvault create "${kv_args[@]}" --enable-purge-protection true ${AZ_SUB[@]+"${AZ_SUB[@]}"} \
            || die "could not create Key Vault $KV with purge protection (see the error above)"
        else
          cat "$WORK/kv-create.err" >&2
          die "could not create Key Vault $KV (see the error above)"
        fi
      fi
      rm -f -- "$WORK/kv-create.err"
    fi
  fi
  if ! resource_exists Microsoft.ContainerRegistry/registries "$ACR"; then
    run az acr create -n "$ACR" -g "$RG" -l "$LOCATION" --sku Basic --admin-enabled false \
      --tags "$TAG_KIT=azure" "$TAG_NAME=$NAME" -o none ${AZ_SUB[@]+"${AZ_SUB[@]}"}
  fi

  # Let the signed-in account write the secrets. The app's own identity gets read access to each
  # secret it uses, from main.bicep.
  local have principal_type=User
  if [[ "$USER_TYPE" == servicePrincipal ]]; then principal_type=ServicePrincipal; fi
  signed_in_object_id
  have=$(query "" az role assignment list --scope "$VAULT_ID" --assignee-object-id "$SIGNED_IN_OID" --role "$KV_OFFICER_ROLE" \
    --fill-principal-name false --query '[].id' -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) \
    || die "could not list role assignments on Key Vault $KV (see the error above)"
  if [[ -z "$have" ]]; then
    run az role assignment create --scope "$VAULT_ID" --role "$KV_OFFICER_ROLE" --assignee-object-id "$SIGNED_IN_OID" \
      --assignee-principal-type "$principal_type" -o none ${AZ_SUB[@]+"${AZ_SUB[@]}"}
  fi
  wait_for_vault_access

  EXISTING_SECRETS=$(query "" az keyvault secret list --vault-name "$KV" --query '[].name' -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) \
    || die "could not list the secrets in Key Vault $KV (see the error above)"
  # The audit key, before the build: the one in the vault, or S1_HEC_TOKEN or a prompt when it has none.
  use_audit_token_fallback

  build_image

  # Secrets. Each one the app uses is pinned to its current version in the template.
  if [[ -n "$CONSOLE_URL" ]]; then put_secret "$SECRET_URL" "$CONSOLE_URL"; else keep_secret "$SECRET_URL"; fi
  if [[ -n "$CONSOLE_TOKEN" ]]; then put_secret "$SECRET_TOKEN" "$CONSOLE_TOKEN"; else keep_secret "$SECRET_TOKEN"; fi
  VT_NAME=""; SHODAN_NAME=""
  if [[ -n "$VT_KEY" ]]; then put_secret "$SECRET_VT" "$VT_KEY"; VT_NAME="$SECRET_VT"
  elif in_vault "$SECRET_VT"; then keep_secret "$SECRET_VT"; VT_NAME="$SECRET_VT"; fi
  if [[ -n "$SHODAN_KEY" ]]; then put_secret "$SECRET_SHODAN" "$SHODAN_KEY"; SHODAN_NAME="$SECRET_SHODAN"
  elif in_vault "$SECRET_SHODAN"; then keep_secret "$SECRET_SHODAN"; SHODAN_NAME="$SECRET_SHODAN"; fi
  if [[ "$AUTH_MODE" == bearer ]]; then
    if (( ROTATE_KEY )) || ! in_vault "$SECRET_KEY"; then
      local key; key=$(openssl rand -hex 32); add_mask "$key"
      note "+ openssl rand -hex 32   (new API key, kept in memory and written only to Key Vault)"
      put_secret "$SECRET_KEY" "$key"
      key=""
    else
      keep_secret "$SECRET_KEY"
    fi
  fi
  # The SDL Log Write Key for the audit records, pinned like the others, so a new key restarts
  # the app. With the AI SIEM copy off it stays in the vault, unused.
  if (( AUDIT_SIEM )); then
    if [[ -n "$AUDIT_TOKEN" ]]; then put_secret "$SECRET_AUDIT_TOKEN" "$AUDIT_TOKEN"; else keep_secret "$SECRET_AUDIT_TOKEN"; fi
    AUDIT_TOKEN=""
  fi

  prepare_audit_archive
  compile_template
  write_parameters
  deploy_template
  if (( APP_EXISTS && SECRETS_CHANGED )); then restart_app; fi
  save_build_settings
  revoke_audit_token_read
  lock_audit_archive

  local base="${MCP_URL%/mcp}" checks=0
  note ""
  note "MCP endpoint: $MCP_URL"
  wait_ready "$base"
  STATUS_URL="$base"
  STATUS_AUTH="$AUTH_MODE"
  STATUS_TOKEN=""
  run_checks || checks=1
  note ""
  if [[ "$AUTH_MODE" == bearer ]]; then
    local next=("$0" key)
    if [[ "$NAME" != s1-secops-mcp ]]; then next+=(--name "$NAME"); fi
    if [[ -n "$SUBSCRIPTION" ]]; then next+=(--subscription "$SUBSCRIPTION"); fi
    note "Next: $(quote_cmd "${next[@]}") prints the API key to paste into Copilot Studio, VS Code or the Copilot CLI."
  fi
  if (( AUDIT_SIEM )); then
    note "Audit records go to the AI SIEM. '$0 status' shows whether the collector accepts them; to see"
    note "that they landed in the scope of the key, run this PowerQuery in AI SIEM: $(audit_query)"
  fi
  if (( checks )); then die "the app is deployed but at least one check failed (see above)"; fi
}

# ---- status ----
CHECK_FAILS=0
report() { # <PASS|FAIL|SKIP> <text>
  printf '%-4s  %s\n' "$1" "$2"
  if [[ "$1" == FAIL ]]; then CHECK_FAILS=$((CHECK_FAILS + 1)); fi
}

app_auth_mode() {
  query bearer az containerapp show -g "$RG" -n "$APP" \
    --query "properties.template.containers[0].env[?name=='MCP_AUTH'].value | [0]" -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}
}

lookup_app() {
  STATUS_AUTH=$(app_auth_mode) || die "could not read app $APP in $RG (see the error above)"
  if [[ -z "$STATUS_URL" ]]; then
    local fqdn
    fqdn=$(query "<app-fqdn>" az containerapp show -g "$RG" -n "$APP" --query properties.configuration.ingress.fqdn -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) \
      || die "could not read app $APP in $RG (see the error above)"
    [[ -n "$fqdn" ]] || die "no app $APP in $RG"
    STATUS_URL="https://$fqdn"
  fi
}

# Load the key (bearer) or token (entra, okta) into a mode-600 header file for curl. Returns 1 if none.
auth_header_file() {
  local cred=""
  if [[ -n "${STATUS_TOKEN:-}" || "$STATUS_AUTH" == entra || "$STATUS_AUTH" == okta ]]; then
    cred="${STATUS_TOKEN:-}"
  elif (( DRY_RUN )); then
    show az keyvault secret show --vault-name "$KV" -n "$SECRET_KEY" --query value -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}
    cred="dry-run-key-not-real"
  else
    cred=$(az_ keyvault secret show --vault-name "$KV" -n "$SECRET_KEY" --query value -o tsv 2>/dev/null) \
      || { note "Could not read the API key from Key Vault $KV; the checks that need it are skipped"; cred=""; }
  fi
  [[ -n "$cred" ]] || return 1
  add_mask "$cred"
  write_secret_file "$WORK/auth.h" "Authorization: Bearer $cred"
  return 0
}

http_code() { # curl args...; prints the status code (000 when there is no answer)
  if (( DRY_RUN )); then show curl "$@"; printf '000'; return 0; fi
  local c
  c=$(curl -s -o "$WORK/body" -w '%{http_code}' --max-time 60 "$@" 2>/dev/null || true)
  printf '%s' "${c:-000}"
}

run_checks() {
  local u="$STATUS_URL" code have_auth=0 list='{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
  [[ -n "$WORK" ]] || make_work
  : >"$WORK/body"
  if auth_header_file; then have_auth=1; fi
  printf 'Checks against %s (auth %s), as in the self-hosting reverse proxy guide\n' "$u" "${STATUS_AUTH:-bearer}"

  code=$(http_code "$u/readyz")
  if [[ "$code" == 200 ]] && grep -q '"ready":true' "$WORK/body"; then report PASS "1 /readyz returns {\"ready\":true}"
  elif (( DRY_RUN )); then report SKIP "1 /readyz (dry run)"
  else report FAIL "1 /readyz returned $code $(head -c 200 "$WORK/body")"; fi

  code=$(http_code -X POST "$u/mcp" -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' -d "$list")
  if [[ "$code" == 401 ]]; then report PASS "2 POST /mcp without a key returns 401"
  elif (( DRY_RUN )); then report SKIP "2 POST /mcp without a key (dry run)"
  else report FAIL "2 POST /mcp without a key returned $code, expected 401"; fi

  if (( have_auth )); then
    code=$(http_code -X POST "$u/mcp" -H @"$WORK/auth.h" -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' -d "$list")
    if [[ "$code" == 200 ]] && grep -q '"tools"' "$WORK/body"; then report PASS "3 POST /mcp with the key lists the tools"
    elif (( DRY_RUN )); then report SKIP "3 POST /mcp with the key (dry run)"
    else report FAIL "3 POST /mcp with the key returned $code"; fi
  else
    report SKIP "3 POST /mcp with a key: no credential (set MCP_STATUS_TOKEN)"
  fi

  # 4: a Host the server does not know. The server answers 403; Container Apps' front door
  # may answer 404 itself because it routes by host name. Either way the request is refused.
  local hargs=(-X POST "$u/mcp" -H 'Host: other.example' -H 'content-type: application/json' -d "$list")
  if (( have_auth )); then hargs+=(-H @"$WORK/auth.h"); fi
  code=$(http_code "${hargs[@]}")
  case "$code" in
    403) report PASS "4 an unknown Host header is refused by the server (403)";;
    404) report PASS "4 an unknown Host header is refused by the front door (404, no route for that host)";;
    *) if (( DRY_RUN )); then report SKIP "4 unknown Host header (dry run)"
       else report FAIL "4 an unknown Host header returned $code, expected 403 or 404"; fi;;
  esac

  # Extra: a request body just under the server's 1 MiB limit passes the front door.
  if (( have_auth )); then
    if ! (( DRY_RUN )); then { printf '%s' "$list"; head -c 1040000 /dev/zero | tr '\0' ' '; } >"$WORK/big.json"; fi
    code=$(http_code -X POST "$u/mcp" -H @"$WORK/auth.h" -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' --data-binary @"$WORK/big.json")
    if [[ "$code" == 200 ]]; then report PASS "5 a 1 MiB request body reaches the server"
    elif (( DRY_RUN )); then report SKIP "5 1 MiB request body (dry run)"
    else report FAIL "5 a 1 MiB request body returned $code (413 means a front door limit)"; fi
  else
    report SKIP "5 1 MiB request body: no credential"
  fi
  printf 'Note: Container Apps ends HTTP requests after 240 seconds, below the server timeout of 300 seconds.\n'
  rm -f -- "$WORK/auth.h" "$WORK/body" "$WORK/big.json"
  [[ "$CHECK_FAILS" -eq 0 ]]
}

# The PowerQuery that counts the audit records that landed, once each (a retried batch can store a
# record twice; both copies carry the same metadata.uid).
audit_query() {
  printf "dataSource.name='%s' tag != 'logVolume' | group n=count() by metadata.uid | group records=count()" "$AUDIT_DATASOURCE"
}

# 6: the audit records' way to the AI SIEM. The server prints "audit sink: healthy" or
# "audit sink: unhealthy (<status>/<code>)" when the collector first accepts a batch and whenever
# that changes. The console log stream shows one replica, so this reads that replica's last lines.
audit_status() {
  local siem out line
  siem=$(query on az containerapp show -g "$RG" -n "$APP" \
    --query "properties.template.containers[0].env[?name=='MCP_AUDIT_SIEM'].value | [0]" -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) \
    || die "could not read app $APP in $RG (see the error above)"
  case "$siem" in
    off) report SKIP "6 audit records to the AI SIEM: off (turn on with up --audit-siem)"; return 0;;
    on) ;;
    *) report FAIL "6 audit records to the AI SIEM: the app has no audit settings; run up to set them"; return 0;;
  esac
  if ! out=$(query "audit sink: healthy" az containerapp logs show -g "$RG" -n "$APP" --type console --format text \
      --tail 300 ${AZ_SUB[@]+"${AZ_SUB[@]}"}); then
    report FAIL "6 audit records to the AI SIEM: could not read the app's console log (see the error above)"
    return 0
  fi
  # Only the state and the status/code pair are shown, never the rest of the line. The status is an
  # HTTP status, or network, timeout or gzip when no answer came back.
  line=$(printf '%s\n' "$out" \
    | grep -oE 'audit sink: (healthy|unhealthy)( \(([0-9]{3}|network|timeout|gzip)(/[A-Za-z0-9_.-]{1,8})?\))?' | tail -n 1 || true)
  if (( DRY_RUN )); then report SKIP "6 audit records to the AI SIEM (dry run)"
  else
    case "$line" in
      "audit sink: healthy"*) report PASS "6 the AI SIEM collector accepts the audit records ($line)";;
      "audit sink: unhealthy"*) report FAIL "6 the AI SIEM collector refuses the audit records ($line); check the ingest URL and the Log Write Key";;
      *) report SKIP "6 no 'audit sink:' line in the last 300 console lines of one replica";;
    esac
  fi
  printf 'A 200 from the collector does not prove the records landed where you look: a key minted for\n'
  printf 'another scope is answered the same way. Confirm in AI SIEM, in the scope of the key, with:\n'
  printf '  %s\n' "$(audit_query)"
}

cmd_status() {
  load_context
  make_work
  STATUS_TOKEN="${MCP_STATUS_TOKEN:-}"; unset MCP_STATUS_TOKEN || true
  add_mask "$STATUS_TOKEN"
  lookup_app
  local rc=0
  run_checks || rc=1
  audit_status
  [[ "$rc" -eq 0 && "$CHECK_FAILS" -eq 0 ]]
}

# ---- key ----
cmd_key() {
  load_context
  local auth key
  rg_state true
  (( RG_EXISTS )) || die "resource group $RG does not exist; run '$0 up' first"
  if resource_exists Microsoft.App/containerApps "$APP" "$APP"; then
    auth=$(app_auth_mode) || die "could not read app $APP in $RG (see the error above)"
    [[ "$auth" != entra ]] || die "$APP uses Entra ID: there is no API key, clients sign in with Entra ID"
    [[ "$auth" != okta ]] || die "$APP uses Okta: there is no API key, clients sign in with Okta"
  fi
  key=$(query "<api-key>" az keyvault secret show --vault-name "$KV" -n "$SECRET_KEY" --query value -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) \
    || die "could not read the API key from Key Vault $KV (see the error above)"
  note "The API key for $APP. Treat it like a password."
  printf '%s\n' "$key"
}

# ---- down ----
# id<TAB>scope<TAB>role for every role assignment at or below the given scopes (case-insensitive).
role_assignments_at() { # <scope>...
  local out scopes="" s
  out=$(query "" az role assignment list --all --fill-principal-name false --query '[].[id,scope,roleDefinitionName]' \
    -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"}) || die "could not list role assignments (see the error above)"
  for s in "$@"; do scopes="${scopes:+$scopes|}$(lower "$s")"; done
  printf '%s\n' "$out" | awk -F'\t' -v p="$scopes" 'BEGIN { n = split(p, a, "|") }
    NF >= 2 { s = tolower($2); for (i = 1; i <= n; i++) if (s == a[i] || index(s, a[i] "/") == 1) { print; next } }'
}

# down_audit_archive: keeps the write-once copy, or with --delete-audit-worm deletes it when its
# policy is unlocked (or absent). A locked copy is never deleted. Returns 1 when something was
# skipped or failed. It uses the state cmd_down read before it changed anything.
down_audit_archive() {
  (( AUDIT_RG_EXISTS )) || return 0
  if (( ! AUDIT_RG_OWNED )); then
    note "Resource group $AUDIT_RG does not carry the tags $TAG_KIT=azure and $TAG_NAME=$NAME, so this script did not create it; it was not touched"
    return 1
  fi
  local where="$AUDIT_RG"
  if (( AUDIT_SA_EXISTS )); then where="storage account $AUDIT_SA in $AUDIT_RG"; fi
  if (( ! DELETE_AUDIT_WORM )); then
    case "$AUDIT_POLICY" in
      none) note "Kept the write-once audit copy: $where (no retention policy).";;
      *) note "Kept the write-once audit copy: $where ($AUDIT_POLICY retention policy, $(days "$AUDIT_POLICY_DAYS")).";;
    esac
    if [[ "$AUDIT_POLICY" != Locked ]]; then note "'$0 down --delete-audit-worm' deletes it."; fi
    return 0
  fi
  case "$AUDIT_POLICY" in
    Locked)
      note "The write-once audit copy $where is locked ($(days "$AUDIT_POLICY_DAYS")): Azure keeps it until the retention of every blob has ended, so it was not deleted. '$0 leftovers' lists it."
      return 1;;
    Unlocked)
      # An unlocked policy is removed first, so nothing blocks deleting the container and account.
      if ! run az storage container immutability-policy delete -g "$AUDIT_RG" --account-name "$AUDIT_SA" -c "$AUDIT_CONTAINER" \
          --if-match "$AUDIT_POLICY_ETAG" -o none ${AZ_SUB[@]+"${AZ_SUB[@]}"}; then
        note "Could not delete the retention policy of $AUDIT_SA/$AUDIT_CONTAINER, so $AUDIT_RG was not deleted"
        return 1
      fi;;
  esac
  if ! run az group delete -n "$AUDIT_RG" --yes ${AZ_SUB[@]+"${AZ_SUB[@]}"}; then
    note "Could not delete resource group $AUDIT_RG (see the error above)"
    return 1
  fi
  return 0
}

cmd_down() {
  load_context
  rg_state true
  require_owned
  # The write-once copy is read first, so a failed lookup stops the script before anything is deleted.
  audit_state true "$AUDIT_SA"
  if ! (( ASSUME_YES || DRY_RUN )); then
    [[ -t 0 ]] || die "run in a terminal to confirm, or pass --yes"
    local answer
    if (( DELETE_AUDIT_WORM )); then
      note "This also deletes the write-once audit copy in $AUDIT_RG, unless its retention policy is locked."
    fi
    read -rp "This deletes resource group $RG and everything in it, and purges Key Vault $KV. Type the group name to continue: " answer
    [[ "$answer" == "$RG" ]] || die "not confirmed"
  fi
  local warn=0
  if (( RG_EXISTS )); then
    # Diagnostic settings first: they outlive the environment and would apply to a new one with
    # the same name.
    if resource_exists Microsoft.App/managedEnvironments "$ENV_NAME" "$ENV_NAME"; then
      local diag; diag=$(kit_diag_settings) || exit 1
      delete_diag_settings "nothing else was deleted. Run '$0 down' again" "$diag"
    fi
    # Deleting a workspace, or its group, only soft-deletes it for 14 days unless forced.
    if resource_exists Microsoft.OperationalInsights/workspaces "$WORKSPACE" "$WORKSPACE"; then
      run az monitor log-analytics workspace delete -g "$RG" -n "$WORKSPACE" --force true --yes ${AZ_SUB[@]+"${AZ_SUB[@]}"} \
        || die "could not delete workspace $WORKSPACE; nothing else was deleted. Run '$0 down' again"
    fi
    run az group delete -n "$RG" --yes ${AZ_SUB[@]+"${AZ_SUB[@]}"} \
      || die "could not delete resource group $RG; the Key Vault was not purged and the app may still be running. Run '$0 down' again"
  else
    note "Resource group $RG does not exist"
  fi

  # Role assignments this script and main.bicep made, at the vault, its secrets and the registry.
  # Azure may already have removed them with the group; anything left is deleted here.
  local rows id
  rows=$(role_assignments_at "$VAULT_ID" "$ACR_ID")
  if [[ -n "$rows" ]]; then
    while IFS=$'\t' read -r id _; do
      [[ -n "$id" ]] || continue
      run az role assignment delete --ids "$id" ${AZ_SUB[@]+"${AZ_SUB[@]}"} \
        || { note "Could not delete role assignment $id"; warn=1; }
    done <<<"$rows"
  elif (( DRY_RUN )); then
    show az role assignment delete --ids '<each id from the list above under the vault or registry>' ${AZ_SUB[@]+"${AZ_SUB[@]}"}
  fi

  # Purge the soft-deleted vault, only when it carries this kit's tags.
  local out loc kit tname protected purge_date
  out=$(query "$(printf 'eastus\nazure\n%s\nfalse\n-' "$NAME")" az keyvault list-deleted --resource-type vault \
    --query "[?name=='$KV'] | [0].[properties.location, properties.tags.\"$TAG_KIT\" || '-', properties.tags.\"$TAG_NAME\" || '-', properties.purgeProtectionEnabled || \`false\`, properties.scheduledPurgeDate || '-']" \
    -o tsv ${AZ_SUB[@]+"${AZ_SUB[@]}"} | tr '\t' '\n') || die "could not list soft-deleted Key Vaults (see the error above)"
  { IFS= read -r loc; IFS= read -r kit; IFS= read -r tname; IFS= read -r protected; IFS= read -r purge_date; } <<<"$out" || true
  if [[ -n "${loc:-}" ]]; then
    if [[ "$(lower "${protected:-false}")" == true ]]; then
      # Purge protection: nobody can purge the vault early. Azure removes it at the purge date.
      note "Key Vault $KV has purge protection, so it stays soft-deleted until ${purge_date:-its retention ends}; Azure then removes it."
      note "An up with the same --name before then recovers the vault and its secrets."
    elif [[ "${kit:-}" == azure && "${tname:-}" == "$NAME" ]]; then
      run az keyvault purge -n "$KV" -l "$loc" ${AZ_SUB[@]+"${AZ_SUB[@]}"} \
        || { note "Could not purge Key Vault $KV (purge protection or a policy may block it); it is removed when its retention ends"; warn=1; }
    else
      note "Soft-deleted Key Vault $KV does not carry this kit's tags; it was not purged"; warn=1
    fi
  fi

  # The write-once audit copy, last, once nothing writes to it any more.
  down_audit_archive || warn=1
  if (( warn )); then die "finished with warnings (see above); '$0 leftovers' lists what is still there"; fi
  note "Done. '$0 leftovers' lists anything that is still there."
}

# ---- leftovers ----
cmd_leftovers() {
  load_context
  local found=0 out names
  # Exact names this script and main.bicep use, lower case.
  names="$(lower "$RG")|$(lower "$APP")|$(lower "$WORKSPACE")|$(lower "$ENV_NAME")|$(lower "${NAME}-id")|$(lower "$KV")|$(lower "$ACR")"
  names="$names|$(lower "$AUDIT_RG")|$(lower "$AUDIT_SA")"
  # Rows whose first column is one of the names, or whose third column (group) is one of the kit's groups.
  pick() { awk -F'\t' -v p="$names" -v rg="$(lower "$RG")" -v arg="$(lower "$AUDIT_RG")" \
    'BEGIN { n = split(p, a, "|"); for (i = 1; i <= n; i++) want[a[i]] = 1 }
    { if ((tolower($1) in want) || (NF >= 3 && (tolower($3) == rg || tolower($3) == arg))) print }'; }
  # has <name> <type> <group> <rows>: a row with that name, type and group (case-insensitive).
  has() { printf '%s\n' "$4" | awk -F'\t' -v n="$(lower "$1")" -v t="$(lower "$2")" -v g="$(lower "$3")" \
    'tolower($1) == n && tolower($2) == t && tolower($3) == g { f = 1 } END { exit !f }'; }
  section() { # <title> <lines>
    if [[ -n "$2" ]]; then printf '%s:\n' "$1"; printf '%s\n' "$2" | sed 's/^/  /'; found=1; fi
  }
  lookup() { # <what> <command...>: output of a read-only command; a failure stops the script
    local what="$1"; shift
    query "" "$@" ${AZ_SUB[@]+"${AZ_SUB[@]}"} || die "could not list $what (see the error above)"
  }
  local a b
  a=$(lookup "resource groups" az group list --tag "$TAG_NAME=$NAME" --query '[].name' -o tsv)
  b=$(lookup "resource groups" az group list --query '[].name' -o tsv)
  out=$(printf '%s\n%s\n' "$a" "$(printf '%s\n' "$b" | pick)" | sed '/^$/d' | sort -u)
  section "Resource groups" "$out"

  a=$(lookup "resources" az resource list --tag "$TAG_NAME=$NAME" --query '[].[name,type,resourceGroup]' -o tsv)
  b=$(lookup "resources" az resource list --query '[].[name,type,resourceGroup]' -o tsv)
  local resources="$b"
  out=$(printf '%s\n%s\n' "$a" "$(printf '%s\n' "$b" | pick)" | sed '/^$/d' | sort -u)
  section "Resources (name, type, group)" "$out"

  out=$(role_assignments_at "$RG_ID" "$AUDIT_RG_ID")
  section "Role assignments at or below $RG or $AUDIT_RG (id, scope, role)" "$out"

  # Diagnostic settings outlive the environment; they are listed while it exists.
  if has "$ENV_NAME" Microsoft.App/managedEnvironments "$RG" "$resources"; then
    out=$(kit_diag_settings) || exit 1
    section "Diagnostic settings on $ENV_NAME. Remove with: az monitor diagnostic-settings delete --resource $ENV_ID -n <name>" "$out"
  fi
  # The write-once copy: its policy decides whether it can be deleted yet.
  if has "$AUDIT_SA" Microsoft.Storage/storageAccounts "$AUDIT_RG" "$resources"; then
    audit_state true "$AUDIT_SA"
    if (( AUDIT_SA_EXISTS )); then
      out="$AUDIT_SA in $AUDIT_RG: retention policy $AUDIT_POLICY"
      if [[ "$AUDIT_POLICY" != none ]]; then out="$out, $(days "$AUDIT_POLICY_DAYS")"; fi
      if [[ "$AUDIT_POLICY" == Locked ]]; then out="$out. Azure keeps it until the retention of every blob has ended"
      else out="$out. Remove with: $0 down --delete-audit-worm"; fi
    else
      out="$AUDIT_SA in $AUDIT_RG, a group without this kit's tags: not inspected"
    fi
    section "Write-once audit copy" "$out"
  fi

  b=$(lookup "soft-deleted Key Vaults" az keyvault list-deleted --resource-type vault --query '[].[name,properties.location,properties.scheduledPurgeDate]' -o tsv)
  out=$(printf '%s\n' "$b" | pick)
  section "Soft-deleted Key Vaults (name, region, purge date). Remove with: az keyvault purge -n <name> -l <region>" "$out"

  b=$(lookup "soft-deleted Log Analytics workspaces" az monitor log-analytics workspace list-deleted-workspaces --query '[].[name,id]' -o tsv)
  out=$(printf '%s\n' "$b" | pick)
  section "Soft-deleted Log Analytics workspaces (removed automatically after 14 days)" "$out"

  if (( DRY_RUN )); then note "(dry run: nothing was queried)"; return 0; fi
  if (( found )); then return 2; fi
  printf 'Nothing found for %s in subscription %s\n' "$NAME" "$SUB_ID"
}

case "$COMMAND" in
  up) cmd_up;;
  status) cmd_status;;
  key) cmd_key;;
  down) cmd_down;;
  leftovers) cmd_leftovers;;
esac
