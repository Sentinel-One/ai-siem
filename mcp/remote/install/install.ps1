<#
.SYNOPSIS
  One-step install of the SentinelOne SecOps MCP server (remote edition, over HTTP) and the skills
  for GitHub Copilot (Windows).

.DESCRIPTION
  1. Builds the container image from this repository (Docker Desktop must be running), or uses the
     image named with -Image. A name with a registry path, such as the published
     sentinelone/secops-mcps:<version>-http or :<version>-http-reports, is used as it is and not
     built here.
  2. Asks once for the console URL and API token (the token is not echoed) and stores them,
     with a generated access key, in a file only your user can read.
  3. Runs the server on http://127.0.0.1:<Port>/mcp, read-only, reachable from this machine only.
  4. Registers it with GitHub Copilot (~/.copilot/mcp-config.json). The access key is read from
     the user environment variable S1_SECOPS_MCP_KEY, so it is not written into the config file.
  5. Copies the 10 skills to ~/.copilot/skills and the sentinelone-soc agent to ~/.copilot/agents,
     from the Copilot build of the skills (dist/copilot).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File install\install.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File install\install.ps1 -EnableWrite
  Second step, optional: restart the installed server with write access (asks to confirm).
  -DisableWrite returns it to read-only. -ReadWrite on the first run does both steps at once.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File install\install.ps1 -Reports
  Uses the larger image with the document libraries, so the report scripts (Word, PowerPoint,
  charts, PDF) can run.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File install\install.ps1 -Upgrade
  Updates the copy (git pull), rebuilds and restarts the server, and refreshes the skills and the
  agent. Keeps the credentials, port, read or write mode and public URL. A plain re-run keeps them too.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File install\install.ps1 -PublicUrl https://mcp.example.com
  Serves the server behind a tunnel or reverse proxy at that https URL, for Copilot Studio
  (install\studio-tunnel.ps1 does this for you). -NoPublicUrl returns it to local only.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File install\install.ps1 -Image sentinelone/secops-mcps:<version>-http
  Runs the published image instead of building one.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File install\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
  [int]$Port = 8080,
  [string]$Image = 's1-secops-mcp-http:local',
  [switch]$SkipBuild,
  [switch]$Reports,
  [switch]$Reconfigure,
  [switch]$ReadWrite,
  [switch]$EnableWrite,
  [switch]$DisableWrite,
  [switch]$Yes,
  [switch]$Upgrade,
  [switch]$NoPull,
  [string]$PublicUrl = '',
  [switch]$NoPublicUrl,
  [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 turns anything a native tool writes to stderr into an error, which 'Stop'
# makes fatal, so a warning from docker, git or devtunnel would end the run. Native tools run with
# 'Continue' instead, and the caller checks $LASTEXITCODE.
function Invoke-Native {
  # Always an array: a single string would be splatted one character at a time.
  $exe = $args[0]; $rest = @(if ($args.Count -gt 1) { $args[1..($args.Count - 1)] })
  $pref = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  try { & $exe @rest } finally { $ErrorActionPreference = $pref }
}
$OnWindows = $env:OS -eq 'Windows_NT'
function Say($m) { Write-Host "[s1-secops] $m" }
# Joins path parts; an array argument is flattened into its parts.
function Join-Parts { [System.IO.Path]::Combine([string[]]@($args | ForEach-Object { $_ })) }

# The repository root and its layout, found by walking up from this script: this repository
# (docker\, s1-secops-mcp\, the skill folders at the top) or a Sentinel-One/ai-siem checkout
# (mcp\docker\, mcp\s1-secops-mcp\, plugins\s1-secops-skills\).
$Root = $null; $Layout = $null
$d = $PSScriptRoot
while ($d) {
  if ((Test-Path (Join-Parts $d 'docker' 'Dockerfile.http')) -and (Test-Path (Join-Path $d 's1-secops-skills-plugin'))) { $Root = $d; $Layout = 'source'; break }
  if ((Test-Path (Join-Parts $d 'mcp' 'docker' 'Dockerfile.http')) -and (Test-Path (Join-Parts $d 'plugins' 's1-secops-skills'))) { $Root = $d; $Layout = 'ai-siem'; break }
  $d = Split-Path -Parent $d
}
if (-not $Root) { throw "Could not find docker\Dockerfile.http or mcp\docker\Dockerfile.http above $PSScriptRoot. Run this script from a full copy of the repository." }
if ($Layout -eq 'source') {
  $DockerDir = 'docker'; $McpDir = 's1-secops-mcp'; $SkillsSrcDir = '.'; $PluginDir = '.'
  $DistRel = 's1-secops-skills-plugin/dist/copilot'; $GuideRel = 'docs/remote-server.md'
} else {
  $DockerDir = 'mcp/docker'; $McpDir = 'mcp/s1-secops-mcp'; $SkillsSrcDir = 'plugins/s1-secops-skills/skills'; $PluginDir = 'plugins/s1-secops-skills'
  $DistRel = 'plugins/s1-secops-skills/dist/copilot'; $GuideRel = 'plugins/s1-secops-skills/docs/remote-server.md'
}
$CopilotDist = Join-Parts (@($Root) + ($DistRel -split '/'))

$Name = 's1-secops-mcp'
$ServerKey = 's1-secops'
$DataRoot = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME '.config' }
$ConfigDir = Join-Path $DataRoot 's1-secops-mcp-http'
$OldConfigDir = Join-Path $DataRoot 's1-secops-mcp-copilot'
$Secrets = Join-Path $ConfigDir 'secrets.env'
$State = Join-Path $ConfigDir 'install.json'
$StudioSums = Join-Path $ConfigDir 'studio-files.json'
$Version = (Get-Content -Raw (Join-Parts (@($Root) + ($McpDir -split '/') + 'package.json')) | ConvertFrom-Json).version
$VcsRef = 'unknown'
if (Get-Command git -ErrorAction SilentlyContinue) {
  $r = Invoke-Native git -C $Root rev-parse --short HEAD 2>$null
  if ($LASTEXITCODE -eq 0 -and $r) { $VcsRef = ([string]$r).Trim() }
}

# Settings kept in the s1-secops-mcp-copilot folder move to s1-secops-mcp-http once.
if ((Test-Path $OldConfigDir) -and -not (Test-Path $ConfigDir)) {
  try { Move-Item -Path $OldConfigDir -Destination $ConfigDir }
  catch { throw "Could not move $OldConfigDir to $ConfigDir. Close programs that use it (a running dev tunnel) and run this again." }
  if ((-not $OnWindows) -and (Test-Path (Join-Path $ConfigDir 'secrets.env'))) { Invoke-Native chmod 600 (Join-Path $ConfigDir 'secrets.env') }
  Say "Moved the settings from $OldConfigDir to $ConfigDir."
}
$CopilotHome = if ($env:COPILOT_HOME) { $env:COPILOT_HOME } else { Join-Path $HOME '.copilot' }
$McpConfig = Join-Path $CopilotHome 'mcp-config.json'
$SkillsDir = Join-Path $CopilotHome 'skills'
$AgentsDir = Join-Path $CopilotHome 'agents'
$Skills = 'soc-investigator','threat-hunter','powerquery','detection-lab','mgmt-console-api','sdl-api','sdl-dashboard','sdl-log-parser','sdl-solutions','hyperautomation'

function Invoke-Docker { Invoke-Native docker @args; if ($LASTEXITCODE -ne 0) { throw "docker $($args[0]) failed (exit $LASTEXITCODE)" } }
function DistPath { [System.IO.Path]::Combine([string[]](@($CopilotDist) + $args)) }

# What was chosen at install time is kept, so a re-run, -Upgrade and -EnableWrite / -DisableWrite
# reuse it: port, image, read or write mode and public URL.
function Save-State([string]$Mode) {
  $o = @{ port = $Port; image = $Image; mode = $Mode; publicUrl = $PublicUrl }
  [System.IO.File]::WriteAllText($State, ($o | ConvertTo-Json), (New-Object System.Text.UTF8Encoding($false)))
}
$saved = $null
if (Test-Path $State) {
  $saved = Get-Content -Raw $State | ConvertFrom-Json
  if (-not $PSBoundParameters.ContainsKey('Port') -and $saved.port) { $Port = [int]$saved.port }
  if (-not $PSBoundParameters.ContainsKey('Image') -and -not $Reports -and $saved.image) { $Image = [string]$saved.image }
  if (-not $PSBoundParameters.ContainsKey('PublicUrl') -and -not $NoPublicUrl -and $saved.publicUrl) { $PublicUrl = [string]$saved.publicUrl }
}
$SavedWrite = $saved -and $saved.mode -eq 'write'
# An install that saved no mode keeps write access when the running server has it.
if ($saved -and -not $saved.mode -and (Get-Command docker -ErrorAction SilentlyContinue)) {
  $envs = Invoke-Native docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' $Name 2>$null
  if ($LASTEXITCODE -eq 0 -and (@($envs) -contains 'S1_READ_ONLY=false')) { $SavedWrite = $true }
}
$WantWrite = $ReadWrite -or ($SavedWrite -and -not $DisableWrite)
if ($NoPublicUrl) { $PublicUrl = '' }
$PublicUrl = $PublicUrl.TrimEnd('/')
if ($PublicUrl -and $PublicUrl -notmatch '^https://[A-Za-z0-9.-]+(:[0-9]+)?$') { throw '-PublicUrl must be an https origin such as https://mcp.example.com' }
if ($Reports -and -not $PSBoundParameters.ContainsKey('Image')) { $Image = 's1-secops-mcp-http:local-reports' }
$Target = if ($Image -like '*-reports') { 'reports' } else { 'default' }
# An image name with a registry path (a slash) is a published image: docker run pulls it, and it
# is never built or tagged here.
if ($Image -like '*/*') { $SkipBuild = [switch]::Present }

function Read-McpConfig {
  if (Test-Path $McpConfig) {
    $raw = Get-Content -Raw -Path $McpConfig
    if ($raw.Trim()) { return ($raw | ConvertFrom-Json) }
  }
  return [pscustomobject]@{ mcpServers = [pscustomobject]@{} }
}
function Write-McpConfig($cfg) {
  New-Item -ItemType Directory -Force -Path $CopilotHome | Out-Null
  $json = $cfg | ConvertTo-Json -Depth 20
  [System.IO.File]::WriteAllText($McpConfig, $json, (New-Object System.Text.UTF8Encoding($false)))
}

if ($Upgrade) {
  if (-not (Test-Path $Secrets)) { throw 'Nothing to upgrade: install first (run without -Upgrade).' }
  if (-not $NoPull -and (Test-Path (Join-Path $Root '.git'))) {
    Say "Updating $Root..."
    Invoke-Native git -C $Root pull --ff-only --quiet
    if ($LASTEXITCODE -ne 0) { throw 'git pull failed: no access to the repository, or local changes in the copy. Fix that and run again, or add -NoPull to upgrade from this copy as it is.' }
    # Run the updated installer, which may itself have changed.
    $shell = (Get-Process -Id $PID).Path
    # Pass on every option given to this run, so the new installer sees the same request.
    $pass = @('-Upgrade', '-NoPull')
    foreach ($k in $PSBoundParameters.Keys) {
      if ($k -in 'Upgrade', 'NoPull') { continue }
      $v = $PSBoundParameters[$k]
      if ($v -is [System.Management.Automation.SwitchParameter]) { if ($v.IsPresent) { $pass += "-$k" } }
      elseif ("$v" -ne '') { $pass += "-$k"; $pass += "$v" }
    }
    Invoke-Native $shell -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath @pass
    exit $LASTEXITCODE
  }
}

if ($Uninstall) {
  # Stop serving a Copilot Studio dev tunnel (install\studio-tunnel.ps1) and delete it.
  $tunnelPid = Join-Path $ConfigDir 'tunnel.pid'
  $tunnelState = Join-Path $ConfigDir 'tunnel.json'
  if (Test-Path $tunnelPid) {
    $tp = 0
    if ([int]::TryParse(([string](Get-Content $tunnelPid -TotalCount 1)).Trim(), [ref]$tp)) {
      $p = Get-Process -Id $tp -ErrorAction SilentlyContinue
      if ($p -and $p.ProcessName -like 'devtunnel*') { Stop-Process -Id $tp -Force -ErrorAction SilentlyContinue }
    }
  }
  if (Test-Path $tunnelState) {
    $tid = [string](Get-Content -Raw $tunnelState | ConvertFrom-Json).id
    if ($tid) {
      $deleted = $false
      if (Get-Command devtunnel -ErrorAction SilentlyContinue) { Invoke-Native devtunnel delete $tid -f *> $null; $deleted = $LASTEXITCODE -eq 0 }
      if ($deleted) { Say 'Deleted the dev tunnel.' } else { Say "Stopped the dev tunnel. To delete it as well, run: devtunnel delete $tid" }
    }
  }
  foreach ($f in $tunnelPid, $tunnelState, (Join-Path $ConfigDir 'tunnel.log'), (Join-Path $ConfigDir 'tunnel.log.err')) { if (Test-Path $f) { Remove-Item -Force $f } }
  Invoke-Native docker rm -f $Name 2>$null | Out-Null
  $cfg = Read-McpConfig
  if ($cfg.mcpServers.PSObject.Properties[$ServerKey]) { $cfg.mcpServers.PSObject.Properties.Remove($ServerKey); Write-McpConfig $cfg }
  foreach ($s in $Skills) { $d = Join-Path $SkillsDir $s; if (Test-Path $d) { Remove-Item -Recurse -Force $d } }
  $a = Join-Path $AgentsDir 'sentinelone-soc.agent.md'; if (Test-Path $a) { Remove-Item -Force $a }
  if ($OnWindows) { [Environment]::SetEnvironmentVariable('S1_SECOPS_MCP_KEY', $null, 'User') }
  foreach ($f in $Secrets, $State, $StudioSums) { if (Test-Path $f) { Remove-Item -Force $f } }
  Say 'Removed the container, the Copilot registration, the skills, the agent and the stored credentials.'
  exit 0
}

# ── Server start, used by the install and by -EnableWrite / -DisableWrite ──
function Start-McpServer([bool]$ReadOnly) {
  Invoke-Native docker rm -f $Name 2>$null | Out-Null
  $ro = if ($ReadOnly) { 'true' } else { 'false' }
  $hosts = '127.0.0.1,localhost'
  $publicArgs = @()
  if ($PublicUrl) {
    $hosts = ([uri]$PublicUrl).Host + ',' + $hosts
    $publicArgs = @('-e', "MCP_PUBLIC_URL=$PublicUrl", '-e', 'MCP_TRUST_PROXY=true')
  }
  Invoke-Docker run -d --name $Name --restart unless-stopped `
    -p "127.0.0.1:${Port}:8080" `
    -v "${Secrets}:/run/secrets/s1.env:ro" `
    -e S1_SECRETS_FILE=/run/secrets/s1.env -e MCP_AUTH=bearer -e "S1_READ_ONLY=$ro" `
    -e "MCP_ALLOWED_HOSTS=$hosts" @publicArgs `
    --read-only --tmpfs '/tmp:rw,size=256m,mode=1777' --cap-drop ALL --security-opt no-new-privileges --pids-limit 512 `
    $Image | Out-Null
  $ready = $false
  for ($i = 0; $i -lt 30; $i++) {
    try { $r = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$Port/readyz" -TimeoutSec 2; if ($r.StatusCode -eq 200) { $ready = $true; break } } catch { }
    Start-Sleep -Seconds 1
  }
  if (-not $ready) { Invoke-Native docker logs --tail 20 $Name; throw 'The server did not become ready. The log is above.' }
  $mode = if ($ReadOnly) { 'READ-ONLY' } else { 'WRITE ENABLED' }
  Say "Server running at http://127.0.0.1:$Port/mcp ($mode)."
  if ($PublicUrl) { Say "Public URL: $PublicUrl/mcp" }
  Save-State $(if ($ReadOnly) { 'read' } else { 'write' })
}

function Confirm-Write {
  Write-Host ''
  Write-Host 'Write access lets Copilot change your SentinelOne tenant (alerts, cases, rules, files, dashboards),'
  Write-Host 'as the service user that owns the console token. Use a token whose role allows only the writes you intend.'
  if ($Yes) { return }
  $a = Read-Host 'Type WRITE to enable write access'
  if ("$a".Trim() -cne 'WRITE') { throw 'Not confirmed. The server was left as it was.' }
}

# -PublicUrl / -NoPublicUrl on an existing install only restart the server.
$UrlOnly = ($PSBoundParameters.ContainsKey('PublicUrl') -or $NoPublicUrl) -and -not $Upgrade -and -not $Reconfigure -and (Test-Path $Secrets) -and (Test-Path $State)
if ($EnableWrite -or $DisableWrite -or $UrlOnly) {
  if ($EnableWrite -and $DisableWrite) { throw 'Pass -EnableWrite or -DisableWrite, not both.' }
  if (-not (Test-Path $Secrets)) { throw 'Install first (run without -EnableWrite / -DisableWrite).' }
  if ($EnableWrite) { Confirm-Write; Start-McpServer $false }
  elseif ($DisableWrite) { Start-McpServer $true }
  else {
    if ($WantWrite -and -not $SavedWrite) { Confirm-Write }
    Start-McpServer (-not $WantWrite)
  }
  Say 'Copilot keeps its registration. Restart VS Code to refresh the tool list.'
  exit 0
}

# ── 1. Docker ────────────────────────────────────────────────────────────────
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw 'Docker is not installed. Install Docker Desktop, start it, and run this again.' }
Invoke-Native docker info *> $null
if ($LASTEXITCODE -ne 0) { throw 'Docker is not running. Start Docker Desktop and run this again.' }
# The skills and the agent come from the Copilot build of the skills (dist/copilot).
if (-not (Test-Path (DistPath 'skills')) -or -not (Test-Path (DistPath 'agents-remote' 'sentinelone-soc.agent.md'))) {
  if ($Layout -eq 'source') { throw "$DistRel is missing or incomplete. Build it first with: s1-secops-skills-plugin/scripts/build.sh" }
  throw "$DistRel is missing or incomplete in $Root. Download the repository again."
}
if (-not $SkipBuild) {
  Say "Building $Image (first build takes a minute)..."
  $dockerfile = Join-Parts (@($Root) + ($DockerDir -split '/') + 'Dockerfile.http')
  Invoke-Docker build -q -f $dockerfile --target $Target `
    --build-arg "DOCKER_DIR=$DockerDir" --build-arg "MCP_DIR=$McpDir" `
    --build-arg "SKILLS_DIR=$SkillsSrcDir" --build-arg "PLUGIN_DIR=$PluginDir" `
    --build-arg "IMAGE_VERSION=$Version" --build-arg "VCS_REF=$VcsRef" `
    -t $Image $Root | Out-Null
}

# ── 2. Credentials ───────────────────────────────────────────────────────────
New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
$FirstInstall = -not (Test-Path $Secrets)
if ($Reconfigure -or -not (Test-Path $Secrets)) {
  $url = if ($env:S1_CONSOLE_URL) { $env:S1_CONSOLE_URL } else { Read-Host 'SentinelOne console URL (https://<name>.sentinelone.net)' }
  $url = $url.Trim().TrimEnd('/')
  if ($url -notmatch '^https://[A-Za-z0-9.-]+$') { throw 'The console URL must look like https://<name>.sentinelone.net' }
  if ($env:S1_CONSOLE_API_TOKEN) { $token = $env:S1_CONSOLE_API_TOKEN } else {
    $sec = Read-Host 'Console API token (input hidden)' -AsSecureString
    $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
  }
  if (-not $token) { throw 'No token entered.' }
  $bytes = New-Object byte[] 32
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  $key = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
  $lines = @("S1_CONSOLE_URL=$url", "S1_CONSOLE_API_TOKEN=$token", "MCP_BEARER_TOKENS=$key")
  foreach ($n in 'VIRUSTOTAL_API_KEY','SHODAN_API_KEY','S1_SCOPE','MCP_AUDIT_HEC_URL','MCP_AUDIT_HEC_TOKEN','MCP_AUDIT_SIEM') { $v = [Environment]::GetEnvironmentVariable($n); if ($v) { $lines += "$n=$v" } }
  # Create the file empty and restrict it to this user first, then write the secrets into it.
  [System.IO.File]::WriteAllText($Secrets, '')
  if ($OnWindows) {
    # Grant by SID: a user name alone can match a local account of the same name on a domain machine.
    $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Invoke-Native icacls $Secrets /inheritance:r /grant:r "*$($sid):(R,W)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not restrict access to $Secrets." }
  } else { Invoke-Native chmod 600 $Secrets }
  [System.IO.File]::WriteAllText($Secrets, ($lines -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))
  Remove-Variable token, lines -ErrorAction SilentlyContinue
  Say "Stored the credentials in $Secrets (readable by your user only)."
}
$key = ((Get-Content $Secrets) | Where-Object { $_ -like 'MCP_BEARER_TOKENS=*' } | Select-Object -First 1) -replace '^MCP_BEARER_TOKENS=', ''
if (-not $key) { throw "No access key in $Secrets. Run again with -Reconfigure." }

# Confirmed when write was first enabled; asked again when new credentials replace the token.
if ($WantWrite -and (-not $SavedWrite -or $Reconfigure)) { Confirm-Write }
Start-McpServer (-not $WantWrite)

# ── 4. Register with GitHub Copilot ──────────────────────────────────────────
# A per-user environment variable, so the key is not written into Copilot's config file.
# On Windows it persists for new processes; elsewhere it is set for this session only.
[Environment]::SetEnvironmentVariable('S1_SECOPS_MCP_KEY', $key, $(if ($OnWindows) { 'User' } else { 'Process' }))
$cfg = Read-McpConfig
if (-not $cfg.PSObject.Properties['mcpServers']) { $cfg | Add-Member -NotePropertyName mcpServers -NotePropertyValue ([pscustomobject]@{}) }
$entry = [pscustomobject]@{
  type = 'http'
  url = "http://127.0.0.1:$Port/mcp"
  headers = [pscustomobject]@{ Authorization = 'Bearer ${S1_SECOPS_MCP_KEY}' }
  tools = @('*')
}
if ($cfg.mcpServers.PSObject.Properties[$ServerKey]) { $cfg.mcpServers.PSObject.Properties.Remove($ServerKey) }
$cfg.mcpServers | Add-Member -NotePropertyName $ServerKey -NotePropertyValue $entry
Write-McpConfig $cfg
Say "Registered '$ServerKey' in $McpConfig."

# ── 5. Skills and agent ──────────────────────────────────────────────────────
New-Item -ItemType Directory -Force -Path $SkillsDir, $AgentsDir | Out-Null
foreach ($s in $Skills) {
  $src = DistPath 'skills' $s
  $dst = Join-Path $SkillsDir $s
  if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
  New-Item -ItemType Directory -Force -Path $dst | Out-Null
  Get-ChildItem -Force $src | Where-Object { $_.Name -notin @('tests', 'evals') -and -not $_.Name.StartsWith('.') } |
    ForEach-Object { Copy-Item -Recurse -Force $_.FullName $dst }
  if (-not (Test-Path (Join-Path $dst 'SKILL.md'))) { throw "Copying the $s skill failed: $dst\SKILL.md is missing." }
}
Copy-Item -Force (DistPath 'agents-remote' 'sentinelone-soc.agent.md') $AgentsDir
Say "Installed $($Skills.Count) skills in $SkillsDir and the sentinelone-soc agent in $AgentsDir."

# Copilot Studio keeps its own copies of the instructions, skills and knowledge file. The installer
# records a hash of each, so an upgrade can name the ones to update in the agent. Every run that
# installs files reports the changes, so a plain re-run that updates does not hide them.
$studio = [ordered]@{}
$studioFiles = @(Get-Item (DistPath 'studio' 'agent-instructions.md')) +
  @(Get-ChildItem (DistPath 'studio' 'knowledge') -Filter *.md) +
  @(Get-ChildItem (DistPath 'studio' 'skills') -Filter *.zip)
$distFull = (Get-Item $CopilotDist).FullName
foreach ($f in $studioFiles) {
  $rel = $f.FullName.Substring($distFull.Length).TrimStart('\', '/') -replace '\\', '/'
  $studio[$rel] = (Get-FileHash -Algorithm SHA256 $f.FullName).Hash
}
# Paths are relative to dist/copilot; a record that names them under copilot/ is read the same way.
$oldStudio = $null
if (Test-Path $StudioSums) {
  $oldStudio = [pscustomobject]@{}
  foreach ($p in (Get-Content -Raw $StudioSums | ConvertFrom-Json).PSObject.Properties) {
    $oldStudio | Add-Member -Force -NotePropertyName ($p.Name -replace '^copilot/studio/', 'studio/') -NotePropertyValue $p.Value
  }
}
[System.IO.File]::WriteAllText($StudioSums, ($studio | ConvertTo-Json), (New-Object System.Text.UTF8Encoding($false)))

function Write-StudioReport {
  if (-not $oldStudio) {
    # Nothing recorded yet: quiet on a first install, otherwise the whole agent needs the update.
    if (-not $FirstInstall) { Say "If you use Copilot Studio, update the agent from $DistRel/studio: replace each skill, paste the instructions, and keep only the knowledge files that its knowledge folder holds." }
    return
  }
  $changed = @($studio.Keys | Where-Object { -not $oldStudio.PSObject.Properties[$_] -or $oldStudio.$_ -ne $studio[$_] })
  $removed = @($oldStudio.PSObject.Properties.Name | Where-Object { -not $studio.Contains($_) })
  if ($changed.Count) {
    Say "If you use Copilot Studio, update these files from $DistRel in the agent ($GuideRel shows how):"
    $changed | ForEach-Object { Write-Host "      $_" }
  }
  if ($removed.Count) {
    Say 'If you use Copilot Studio, remove these from the agent (no longer part of this version):'
    $removed | ForEach-Object { Write-Host "      $_" }
  }
  if (-not $changed.Count -and -not $removed.Count -and $Upgrade) {
    Say 'Copilot Studio: the instructions, skills and knowledge file are unchanged, so the agent needs no update.'
  }
}

if ($Upgrade) {
  Say "Upgrade to version $Version done. Restart VS Code to load the new skills and tools."
  Write-StudioReport
  exit 0
}

Write-Host ''
Write-Host "Done (version $Version). Next:"
Write-Host '  1. Quit VS Code completely and start it again (it reads S1_SECOPS_MCP_KEY at start).'
Write-Host '  2. Open Copilot Chat, pick the agent "sentinelone-soc", and ask: "List the data sources in my tenant."'
Write-Host '  3. The first time, allow the s1-secops tools when Copilot asks.'
Write-StudioReport
