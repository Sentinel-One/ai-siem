<#
.SYNOPSIS
  Publish the local SentinelOne SecOps MCP server to Copilot Studio through a Microsoft dev tunnel
  (Windows). For trials and testing: for production, host the server in your cloud with one of
  the deployment kits (Azure, AWS, Google Cloud).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File install\studio-tunnel.ps1 up
  Creates or reuses the tunnel, serves the server on it, prints the URL for Copilot Studio and
  copies the access key to the clipboard.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File install\studio-tunnel.ps1 down
  Stops serving; the server goes back to local only. "status" shows the URL, "delete" also
  deletes the tunnel (the next "up" gets a new URL).

.NOTES
  Needs install\install.ps1 run first and the devtunnel CLI signed in (devtunnel user login).
  The tunnel allows anonymous connections, so the server's access key is the only gate: keep it
  secret, and stop the tunnel when you are done.
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)][ValidateSet('up', 'down', 'status', 'delete')][string]$Command = 'status',
  [string]$Expiration = '7d'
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
$DataRoot = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME '.config' }
$ConfigDir = Join-Path $DataRoot 's1-secops-mcp-http'
$Secrets = Join-Path $ConfigDir 'secrets.env'
$State = Join-Path $ConfigDir 'install.json'
$TunnelState = Join-Path $ConfigDir 'tunnel.json'
$PidFile = Join-Path $ConfigDir 'tunnel.pid'
$LogFile = Join-Path $ConfigDir 'tunnel.log'
$Installer = Join-Path $PSScriptRoot 'install.ps1'
$Shell = (Get-Process -Id $PID).Path

function Say($m) { Write-Host "[s1-secops] $m" }
function Read-Json($p) { if (Test-Path $p) { Get-Content -Raw $p | ConvertFrom-Json } else { $null } }
function Invoke-Installer { Invoke-Native $Shell -NoProfile -ExecutionPolicy Bypass -File $Installer @args; if ($LASTEXITCODE -ne 0) { throw 'install.ps1 failed.' } }
# The pid file is trusted only while that pid is still a devtunnel process.
function Test-Hosting {
  if (-not (Test-Path $PidFile)) { return $false }
  $id = 0; if (-not [int]::TryParse(([string](Get-Content $PidFile -TotalCount 1)).Trim(), [ref]$id)) { return $false }
  $p = Get-Process -Id $id -ErrorAction SilentlyContinue
  [bool]($p -and $p.ProcessName -like 'devtunnel*')
}
function Stop-Hosting {
  if (Test-Hosting) { Stop-Process -Id ([int](Get-Content $PidFile)) -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 1 }
  if (Test-Path $PidFile) { Remove-Item -Force $PidFile }
}
function Get-PortUrl([string]$Id, [int]$Port) {
  $raw = Invoke-Native devtunnel show $Id --json 2>$null
  if ($LASTEXITCODE -ne 0 -or -not $raw) { return '' }
  $t = ($raw | Out-String | ConvertFrom-Json).tunnel
  foreach ($p in $t.ports) { if ([int]$p.portNumber -eq $Port -and $p.portUri) { return ([string]$p.portUri).TrimEnd('/') } }
  return ''
}

# True when the tunnel already has the port (it may not have a URL yet).
function Test-Port([string]$Id, [int]$Port) {
  $raw = Invoke-Native devtunnel show $Id --json 2>$null
  if ($LASTEXITCODE -ne 0 -or -not $raw) { return $false }
  $t = ($raw | Out-String | ConvertFrom-Json).tunnel
  foreach ($p in $t.ports) { if ([int]$p.portNumber -eq $Port) { return $true } }
  return $false
}

$install = Read-Json $State
switch ($Command) {
  'up' {
    if (-not (Test-Path $Secrets) -or -not $install) { throw 'Install the server first: install\install.ps1' }
    if (-not (Get-Command devtunnel -ErrorAction SilentlyContinue)) { throw 'The devtunnel CLI is not installed. Run: winget install Microsoft.devtunnel' }
    if (-not ((Invoke-Native devtunnel user show 2>&1 | Out-String) -match 'Logged in as')) { throw 'Sign in to dev tunnels first: devtunnel user login' }
    $port = if ($install.port) { [int]$install.port } else { 8080 }
    $tunnel = Read-Json $TunnelState
    $id = if ($tunnel) { [string]$tunnel.id } else { '' }
    if ($id) { Invoke-Native devtunnel show $id *> $null; if ($LASTEXITCODE -ne 0) { $id = '' } }
    if (-not $id) {
      Say "Creating a dev tunnel (anonymous access, expires in $Expiration)..."
      $created = Invoke-Native devtunnel create -a -e $Expiration -d 'SentinelOne SecOps MCP' --json | Out-String | ConvertFrom-Json
      $id = [string]$created.tunnel.tunnelId
      New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
      [System.IO.File]::WriteAllText($TunnelState, (@{ id = $id } | ConvertTo-Json))
    }
    # Without these two options the tunnel sends localhost as the Host and Origin, and the server
    # answers 403 or sends sign-in to localhost. A port made by an earlier version is updated. This
    # also stops here, before the server changes, when the tunnel belongs to another account.
    $otherAccount = 'If you signed in to dev tunnels with a different account, this tunnel belongs to the old one: sign in with that account again, or run install\studio-tunnel.ps1 delete and then up for a new tunnel (the server URL changes).'
    if (Test-Port $id $port) { Invoke-Native devtunnel port update $id -p $port --host-header unchanged --origin-header unchanged | Out-Null }
    else { Invoke-Native devtunnel port create $id -p $port --protocol http --host-header unchanged --origin-header unchanged | Out-Null }
    if ($LASTEXITCODE -ne 0) { throw "Could not set up port $port on tunnel $id. $otherAccount" }

    # A new tunnel reports its port URL only once a host is connected, so start hosting first.
    Stop-Hosting
    $proc = Start-Process -FilePath (Get-Command devtunnel).Source -ArgumentList @('host', $id) -WindowStyle Hidden -PassThru -RedirectStandardOutput $LogFile -RedirectStandardError "$LogFile.err"
    Set-Content -Path $PidFile -Value $proc.Id
    $stopped = "devtunnel host stopped; its log is above. $otherAccount"
    $url = ''
    for ($i = 0; $i -lt 30 -and -not $url; $i++) { $url = Get-PortUrl $id $port; if (-not $url) { if ($proc.HasExited) { break }; Start-Sleep -Seconds 2 } }
    if ($proc.HasExited) {
      Get-Content -Tail 20 $LogFile, "$LogFile.err" -ErrorAction SilentlyContinue
      Remove-Item -Force $PidFile -ErrorAction SilentlyContinue
      throw $stopped
    }
    if (-not $url) { Get-Content -Tail 20 $LogFile; throw "Could not read the tunnel URL (devtunnel show $id)." }

    # Restart the server so it accepts requests addressed to the tunnel host.
    if ([string]$install.publicUrl -ne $url) { Invoke-Installer -PublicUrl $url }
    $ok = $false
    for ($i = 0; $i -lt 30; $i++) {
      if ($proc.HasExited) { break }
      try { if ((Invoke-WebRequest -UseBasicParsing -Uri "$url/healthz" -TimeoutSec 5).StatusCode -eq 200) { $ok = $true; break } } catch { }
      Start-Sleep -Seconds 2
    }
    if (-not $ok) { Get-Content -Tail 20 $LogFile, "$LogFile.err" -ErrorAction SilentlyContinue; if ($proc.HasExited) { Remove-Item -Force $PidFile -ErrorAction SilentlyContinue; throw $stopped }; throw 'The tunnel did not come up. The log is above.' }

    $key = ((Get-Content $Secrets) | Where-Object { $_ -like 'MCP_BEARER_TOKENS=*' } | Select-Object -First 1) -replace '^MCP_BEARER_TOKENS=', ''
    $copied = $false
    if (Get-Command Set-Clipboard -ErrorAction SilentlyContinue) { Set-Clipboard -Value $key; $copied = $true }
    Remove-Variable key
    $mode = if ((Read-Json $State).mode -eq 'write') { 'WRITE ENABLED' } else { 'read-only' }
    Write-Host ''
    Write-Host "Serving the MCP server ($mode) at:"
    Write-Host ''
    Write-Host "  Server URL   $url/mcp"
    Write-Host ''
    Write-Host 'In Copilot Studio, add a tool > Model Context Protocol, with:'
    Write-Host '  Authentication  API key'
    Write-Host '  Parameter type  Header'
    Write-Host '  Header name     x-api-key'
    if ($copied) { Write-Host '  Key value       the access key, now on your clipboard' } else { Write-Host "  Key value       the value of MCP_BEARER_TOKENS in $Secrets" }
    Write-Host ''
    if ($mode -eq 'read-only') {
      Write-Host 'Read-only: the tools that change the tenant are not listed. Copilot Studio keeps the tool list'
      Write-Host 'it sees first for up to 24 hours, so to let the agent create content, run install\install.ps1'
      Write-Host '-EnableWrite before you add the server in Copilot Studio.'
      Write-Host ''
    }
    Write-Host 'The tunnel runs in the background until you run: install\studio-tunnel.ps1 down'
  }
  'down' {
    Stop-Hosting
    if ($install -and $install.publicUrl) { Invoke-Installer -NoPublicUrl }
    Say 'Stopped serving the tunnel. The server is local only again.'
  }
  'delete' {
    Stop-Hosting
    $tunnel = Read-Json $TunnelState
    $doneMsg = 'Deleted the tunnel.'
    if ($tunnel -and $tunnel.id) {
      Invoke-Native devtunnel delete ([string]$tunnel.id) -f *> $null
      if ($LASTEXITCODE -ne 0) { $doneMsg = "devtunnel could not delete tunnel $($tunnel.id), so it stays until it expires. This computer no longer uses it." }
      Remove-Item -Force $TunnelState
    }
    if ($install -and $install.publicUrl) { Invoke-Installer -NoPublicUrl }
    Say "$doneMsg The server is local only again."
  }
  'status' {
    $tunnel = Read-Json $TunnelState
    if (-not $tunnel) { Say 'No tunnel. Start one with: install\studio-tunnel.ps1 up'; break }
    if (Test-Hosting) { Say "Serving $($install.publicUrl)/mcp (tunnel $($tunnel.id))." }
    else { Say "Tunnel $($tunnel.id) exists but is not being served. Run: install\studio-tunnel.ps1 up" }
  }
}
