# Used by the double-click launchers (*-Windows.cmd) in the folder above this one: starts Docker Desktop
# when it is installed but not running, and waits for it. Native tools write warnings to stderr,
# so this script judges docker by its exit code and leaves $ErrorActionPreference at Continue.
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
  Write-Host 'Docker is not installed. Install Docker Desktop from https://www.docker.com/products/docker-desktop/ and run this again.'
  exit 1
}
& docker info *> $null
if ($LASTEXITCODE -ne 0) {
  $desktop = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
  if (Test-Path $desktop) {
    Write-Host 'Starting Docker Desktop...'
    Start-Process $desktop
    for ($i = 0; $i -lt 60 -and $LASTEXITCODE -ne 0; $i++) { Start-Sleep -Seconds 3; & docker info *> $null }
  }
  if ($LASTEXITCODE -ne 0) { Write-Host 'Docker is not running. Start Docker Desktop and run this again.'; exit 1 }
}
exit 0
