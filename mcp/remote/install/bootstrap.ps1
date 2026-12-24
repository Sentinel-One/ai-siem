<#
.SYNOPSIS
  One-command install from GitHub (Windows): downloads the public Sentinel-One/ai-siem repository,
  or updates the copy it downloaded before, then runs mcp\remote\install\install.ps1 from it with
  the same options.

.EXAMPLE
  & ([scriptblock]::Create((Invoke-RestMethod https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/remote/install/bootstrap.ps1)))
.EXAMPLE
  & ([scriptblock]::Create((Invoke-RestMethod https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/remote/install/bootstrap.ps1))) -ReadWrite
  Any install.ps1 option can follow: -ReadWrite, -EnableWrite, -Port 9090, -Uninstall.

.NOTES
  Needs Docker Desktop. With Git for Windows the copy is a shallow clone that install.ps1 -Upgrade
  can update; without it the repository zip is downloaded. $env:S1_AI_SIEM_DIR changes where the
  copy goes (default %LOCALAPPDATA%\sentinelone-ai-siem).
#>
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
$RepoUrl = 'https://github.com/Sentinel-One/ai-siem'
$ZipUrl = 'https://codeload.github.com/Sentinel-One/ai-siem/zip/refs/heads/main'
$Root = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME '.local/share' }
$Dir = if ($env:S1_AI_SIEM_DIR) { $env:S1_AI_SIEM_DIR } else { Join-Path $Root 'sentinelone-ai-siem' }
$Installer = [System.IO.Path]::Combine($Dir, 'mcp', 'remote', 'install', 'install.ps1')

# A folder is replaced only when it is empty or holds a copy of this repository.
function Test-Replaceable {
  if (-not (Test-Path $Dir)) { return $true }
  if (Test-Path $Installer) { return $true }
  return -not (Get-ChildItem -Force $Dir | Select-Object -First 1)
}
# The download goes beside the destination, so the final move stays on one drive. The name is
# short because Windows PowerShell 5.1 limits paths to 260 characters, and the deepest file in
# the repository sits about 150 characters below it.
function New-TempDir {
  $parent = Split-Path -Parent $Dir
  # Only when missing: creating a drive root such as C:\ fails.
  if (-not (Test-Path $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
  $t = Join-Path $parent ('.ai-siem-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
  New-Item -ItemType Directory -Path $t | Out-Null
  $t
}
function Set-Copy([string]$From) {
  if (Test-Path $Dir) { Remove-Item -Recurse -Force $Dir }
  Move-Item -Path $From -Destination $Dir
}

if (Get-Command git -ErrorAction SilentlyContinue) {
  if (Test-Path (Join-Path $Dir '.git')) {
    # Update and run only a copy of this repository, never another working copy in that folder.
    # The configured URL, not the one after insteadOf rewrites, which a git setup may add.
    $origin = (& git -C $Dir config --get remote.origin.url 2>$null | Out-String).Trim() -replace '^(https?://)[^/@]*@', '$1'
    $key = { param($u) ($u.TrimEnd('/') -replace '\.git$', '' -replace '^ssh://git@github\.com/', 'git@github.com:').ToLowerInvariant() }
    $sshUrl = $RepoUrl -replace '^https://github\.com/', 'git@github.com:'
    if ((& $key $origin) -ne (& $key $RepoUrl) -and (& $key $origin) -ne (& $key $sshUrl)) {
      throw "$Dir is a git copy of $(if ($origin) { $origin } else { 'an unknown repository' }), not $RepoUrl. Set S1_AI_SIEM_DIR to another folder."
    }
    Write-Host "[s1-secops] Updating $Dir"
    Invoke-Native git -C $Dir pull --ff-only --quiet
    if ($LASTEXITCODE -ne 0) { throw "git pull failed in $Dir. Fix that (local changes in the copy) and run this again." }
  } else {
    if (-not (Test-Replaceable)) { throw "$Dir exists and is not a copy of the repository. Set S1_AI_SIEM_DIR to another folder." }
    Write-Host "[s1-secops] Cloning $RepoUrl into $Dir"
    $tmp = New-TempDir
    # A failed clone removes its temporary folder instead of leaving it beside the copy.
    try {
      Invoke-Native git clone --depth 1 --quiet "$RepoUrl.git" (Join-Path $tmp 'ai-siem')
      if ($LASTEXITCODE -ne 0) { throw "git clone of $RepoUrl failed." }
      Set-Copy (Join-Path $tmp 'ai-siem')
    } finally { if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp } }
  }
} else {
  if (-not (Test-Replaceable)) { throw "$Dir exists and is not a copy of the repository. Set S1_AI_SIEM_DIR to another folder." }
  Write-Host "[s1-secops] Downloading the repository into $Dir"
  $tmp = New-TempDir
  # A failed download removes its temporary folder instead of leaving it beside the copy.
  try {
    $zip = Join-Path $tmp 'ai-siem.zip'
    $pp = $ProgressPreference; $ProgressPreference = 'SilentlyContinue'
    try { Invoke-WebRequest -UseBasicParsing -Uri $ZipUrl -OutFile $zip }
    finally { $ProgressPreference = $pp }
    # .NET's extractor, not Expand-Archive: in Windows PowerShell 5.1 Expand-Archive is slow, and
    # when one entry fails it reports a cleanup error instead of the cause.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $tmp)
    $extracted = Join-Path $tmp 'ai-siem-main'
    if (-not (Test-Path ([System.IO.Path]::Combine($extracted, 'mcp', 'remote', 'install', 'install.ps1')))) { throw 'The download does not contain mcp\remote\install\install.ps1.' }
    Set-Copy $extracted
  } finally { if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp } }
}

# Run the installer in a new PowerShell with the execution policy relaxed for that process only,
# since Windows blocks local scripts by default.
$shell = (Get-Process -Id $PID).Path
Invoke-Native $shell -NoProfile -ExecutionPolicy Bypass -File $Installer @args
exit $LASTEXITCODE
