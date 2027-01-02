<#
  launcher-test.ps1: hermetic tests for `s1-secops-mcp-launch.ps1 install` and
  `config`. Runs each case in a child PowerShell whose HOME, USERPROFILE and
  APPDATA point at a temp directory, so the real Claude Desktop config is never
  touched. Input is redirected, so install never prompts for credentials.
  A stand-in `docker` that reports "not running" is first on PATH, so install
  never pulls. Needs no network; Credential Manager is only read.

  Usage: pwsh -NoProfile -File docker/launcher-test.ps1
         (Windows PowerShell 5.1: powershell -NoProfile -ExecutionPolicy Bypass -File ...)
#>
$ErrorActionPreference = 'Stop'
$launcher = Join-Path $PSScriptRoot 's1-secops-mcp-launch.ps1'
$psExe = (Get-Process -Id $PID).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ("s1launch-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$script:pass = 0; $script:fail = 0
function Ok([string]$m) { $script:pass++; Write-Host "  ok   $m" }
function Bad([string]$m, [string]$detail) { $script:fail++; Write-Host "  FAIL $m"; if ($detail) { Write-Host "       $detail" } }

$homeDir = Join-Path $root 'home with space'
$appData = Join-Path $homeDir 'AppData'
$localAppData = Join-Path $homeDir 'LocalAppData'
New-Item -ItemType Directory -Force -Path $homeDir, $appData, $localAppData | Out-Null
$cfg = Join-Path (Join-Path $appData 'Claude') 'claude_desktop_config.json'
# Stand-in docker: `docker info` fails, so install reports Docker is not running.
$fakeBin = Join-Path $root 'fakebin'
New-Item -ItemType Directory -Force -Path $fakeBin | Out-Null
[IO.File]::WriteAllText((Join-Path $fakeBin 'docker.cmd'), "@exit /b 1`r`n")
[IO.File]::WriteAllText((Join-Path $fakeBin 'docker'), "#!/bin/sh`nexit 1`n")
if ($env:OS -ne 'Windows_NT') { & chmod 755 (Join-Path $fakeBin 'docker') }
$dest = Join-Path (Join-Path $homeDir 'bin') 's1-secops-mcp-launch.ps1'

# Run the launcher in a child PowerShell with a temp HOME. Returns stdout; stderr lands in $root\err.txt.
function Invoke-Launcher([string]$Script, [string[]]$LauncherArgs, [hashtable]$ExtraEnv = @{}) {
  $saved = @{ HOME = $env:HOME; USERPROFILE = $env:USERPROFILE; APPDATA = $env:APPDATA; LOCALAPPDATA = $env:LOCALAPPDATA
    PATH = $env:PATH; COPILOT_HOME = $env:COPILOT_HOME; CODEX_HOME = $env:CODEX_HOME; GROK_HOME = $env:GROK_HOME; XDG_CONFIG_HOME = $env:XDG_CONFIG_HOME }
  $env:HOME = $homeDir; $env:USERPROFILE = $homeDir; $env:APPDATA = $appData; $env:LOCALAPPDATA = $localAppData
  $env:PATH = $fakeBin + [IO.Path]::PathSeparator + $env:PATH
  Remove-Item env:COPILOT_HOME, env:CODEX_HOME, env:GROK_HOME, env:XDG_CONFIG_HOME -ErrorAction SilentlyContinue
  foreach ($k in $ExtraEnv.Keys) { Set-Item "env:$k" $ExtraEnv[$k] }
  # Windows PowerShell 5.1 turns redirected native stderr into error records,
  # which 'Stop' would make fatal: the launcher writes its progress to stderr.
  $ErrorActionPreference = 'Continue'
  try {
    # Piped (empty) stdin: the child sees redirected input, so install never
    # starts the interactive credential setup, and -NonInteractive makes any
    # stray prompt fail instead of waiting on the keyboard.
    $out = '' | & $psExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Script @LauncherArgs 2> (Join-Path $root 'err.txt')
    $script:rc = $LASTEXITCODE
    ($out | Out-String)
  } finally {
    foreach ($k in $saved.Keys) { if ($null -eq $saved[$k]) { Remove-Item "env:$k" -ErrorAction SilentlyContinue } else { Set-Item "env:$k" $saved[$k] } }
  }
}
# Whitespace removed: Windows PowerShell 5.1 wraps redirected stderr at the
# console width, even mid-word, so the patterns below are written without spaces.
function ErrText { (Get-Content -Raw (Join-Path $root 'err.txt') -ErrorAction SilentlyContinue) -replace '\s+', '' }

try {
  # config: one entry (1.6.0), absolute path, powershell.exe -File <launcher>.
  $j = Invoke-Launcher $launcher @('config', '-Profile', 's1lt-nokey') | ConvertFrom-Json
  $names = @($j.mcpServers.PSObject.Properties.Name)
  $a = $j.mcpServers.'s1-secops-mcp'.args
  if (($names -join ',') -eq 's1-secops-mcp' -and $j.mcpServers.'s1-secops-mcp'.command -eq 'powershell.exe' -and $a[4] -eq $launcher -and $a[-1] -eq 's1-secops-mcp') {
    Ok 'config: one s1-secops-mcp entry, absolute path' } else { Bad 'config' (ErrText) }

  # -WithShodan is accepted for old scripts but adds nothing (Shodan is built in)
  $j = Invoke-Launcher $launcher @('config', '-Profile', 's1lt-nokey', '-WithShodan') | ConvertFrom-Json
  $names = @($j.mcpServers.PSObject.Properties.Name)
  if (($names -join ',') -eq 's1-secops-mcp' -and (ErrText) -match 'nolongerneeded') {
    Ok 'config: -WithShodan accepted, no extra entry, says why' } else { Bad 'config -WithShodan' (ErrText) }

  # Read-only is the default (no env written); -ReadWrite writes the opt-out
  $j0 = Invoke-Launcher $launcher @('config', '-Profile', 's1lt-nokey') | ConvertFrom-Json
  $j = Invoke-Launcher $launcher @('config', '-Profile', 's1lt-nokey', '-ReadWrite') | ConvertFrom-Json
  if (-not $j0.mcpServers.'s1-secops-mcp'.env -and $j.mcpServers.'s1-secops-mcp'.env.S1_READ_ONLY -eq 'false' -and
      @($j.mcpServers.'s1-secops-mcp'.env.PSObject.Properties).Count -eq 1) {
    Ok 'config: read-only by default, -ReadWrite sets S1_READ_ONLY=false' } else { Bad 'config -ReadWrite' (ErrText) }

  # config options
  $md = Join-Path $root 'CLAUDE.md'; Set-Content -Path $md -Value '# x'
  $out = Join-Path $root 'out dir'
  $j = Invoke-Launcher $launcher @('config', '-Profile', 'prod', '-OutputDir', $out, '-ClaudeMd', $md, '-Image', 'sentinelone/secops-mcps:9.9.9') | ConvertFrom-Json
  $e = $j.mcpServers.'s1-secops-mcp'.env
  if ((Test-Path $out) -and $e.S1_OUTPUT_DIR -eq (Resolve-Path $out).ProviderPath -and $e.S1_CLAUDE_MD_PATH -eq (Resolve-Path $md).ProviderPath -and
      ($j.mcpServers.'s1-secops-mcp'.args -join ' ') -match '-Image sentinelone/secops-mcps:9\.9\.9 -Profile prod s1-secops-mcp$') {
    Ok 'config: -Profile -OutputDir -ClaudeMd -Image' } else { Bad 'config options' (ErrText) }

  # install, fresh
  [void](Invoke-Launcher $launcher @('install'))
  $j = Get-Content -Raw $cfg | ConvertFrom-Json
  $cmds = @($j.mcpServers.PSObject.Properties | ForEach-Object { $_.Value.args[4] } | Select-Object -Unique)
  if ($rc -eq 0 -and (Test-Path $dest) -and ($cmds -join '') -eq $dest -and -not (Get-ChildItem "$cfg.bak-*" -ErrorAction SilentlyContinue)) {
    Ok 'install: fresh config under APPDATA, launcher copied to HOME\bin' } else { Bad "install fresh (rc=$rc)" (ErrText) }
  if ((ErrText) -match 'QuitClaudeDesktopcompletely' -and (ErrText) -match 'configuredread-only\(thedefault\)' -and (ErrText) -match 'Built-intools:PurpleAIon') { Ok 'install: read-only notice, built-in tools line and restart instruction' } else { Bad 'install messages' (ErrText) }
  if ((ErrText) -notmatch 'Startingsetup') { Ok 'install: no credential prompt when input is redirected' } else { Bad 'install prompted for credentials' (ErrText) }

  # install merge. The fixture below is a DELIBERATE pre-1.6.0 config, not what 1.6.0
  # writes: the test asserts install removes the old entries that ran this launcher
  # (virustotal-mcp, purple-mcp, shodan) and keeps the user's own servers (my-purple, other).
  $orig = @'
{"globalShortcut": "Alt+Space",
 "mcpServers": {
   "other": {"command": "node", "args": ["x.js"]},
   "my-purple": {"command": "uvx", "args": ["--from", "git+https://github.com/Sentinel-One/purple-mcp.git", "purple-mcp"]},
   "virustotal-mcp": {"command": "powershell.exe", "args": ["-File", "C:\\old\\s1-secops-mcp-launch.ps1", "virustotal-mcp"]},
   "purple-mcp": {"command": "powershell.exe", "args": ["-File", "C:\\Users\\x\\bin\\s1-secops-mcp-launch.ps1", "-Image", "sentinelone/secops-mcps:1.5.7", "purple-mcp"]},
   "shodan": {"command": "powershell.exe", "args": ["-File", "C:\\Users\\x\\bin\\s1-secops-mcp-launch.ps1", "-Image", "sentinelone/secops-mcps:1.5.7", "shodan-mcp"]},
   "s1-secops-mcp": {"command": "docker", "args": ["run", "sentinelone/secops-mcps:1.4.0"]}},
 "preferences": {"a": 1}}
'@
  [IO.File]::WriteAllText($cfg, $orig)
  [void](Invoke-Launcher $launcher @('install'))
  $j = Get-Content -Raw $cfg | ConvertFrom-Json
  $names = @($j.mcpServers.PSObject.Properties.Name | Sort-Object)
  if ($j.globalShortcut -eq 'Alt+Space' -and $j.preferences.a -eq 1 -and $j.mcpServers.other.command -eq 'node' -and
      ($names -join ',') -eq 'my-purple,other,s1-secops-mcp' -and $j.mcpServers.'s1-secops-mcp'.args[4] -eq $dest) {
    Ok 'install: merge keeps others, replaces ours, drops pre-1.6.0 entries' } else { Bad 'install merge' (ErrText) }
  $bak = @(Get-ChildItem "$cfg.bak-*" -ErrorAction SilentlyContinue)
  if ($bak.Count -eq 1 -and [IO.File]::ReadAllText($bak[0].FullName) -eq $orig -and (ErrText) -match 'removedoldentryvirustotal-mcp' -and (ErrText) -match 'removedoldentrypurple-mcp' -and (ErrText) -match 'removedoldentryshodan') {
    Ok 'install: backup identical to previous config' } else { Bad 'install backup' (ErrText) }
  $bak | Remove-Item

  # idempotent from the installed copy
  $before = [IO.File]::ReadAllText($cfg)
  [void](Invoke-Launcher $dest @('install'))
  if ([IO.File]::ReadAllText($cfg) -eq $before) { Ok 'install: idempotent from the installed copy' } else { Bad 'install idempotent' }
  Get-ChildItem "$cfg.bak-*" -ErrorAction SilentlyContinue | Remove-Item

  # UTF-8 without BOM
  $bytes = [IO.File]::ReadAllBytes($cfg)
  if (-not ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB)) { Ok 'install: config written as UTF-8 without BOM' } else { Bad 'install BOM' }

  # invalid JSON left untouched
  [IO.File]::WriteAllText($cfg, '{ "mcpServers": ')
  [void](Invoke-Launcher $launcher @('install'))
  if ($rc -ne 0 -and [IO.File]::ReadAllText($cfg) -eq '{ "mcpServers": ' -and (ErrText) -match 'confignotchanged' -and -not (Get-ChildItem "$cfg.bak-*" -ErrorAction SilentlyContinue)) {
    Ok "install: invalid JSON left untouched (rc=$rc)" } else { Bad 'install invalid JSON' (ErrText) }

  # -ConfigPath
  $alt = Join-Path $root 'alt\c.json'
  [void](Invoke-Launcher $launcher @('install', '-ConfigPath', $alt))
  if (@((Get-Content -Raw $alt | ConvertFrom-Json).mcpServers.PSObject.Properties).Count -eq 1) { Ok 'install: -ConfigPath' } else { Bad 'install -ConfigPath' (ErrText) }

  # -ReadWrite: writes the opt-out and prints the write NOTICE
  $rwc = Join-Path $root 'rwi\c.json'
  [void](Invoke-Launcher $launcher @('install', '-ReadWrite', '-ConfigPath', $rwc))
  if ((Get-Content -Raw $rwc | ConvertFrom-Json).mcpServers.'s1-secops-mcp'.env.S1_READ_ONLY -eq 'false' -and (ErrText) -match 'NOTICE:s1-secops-mcpisconfiguredwithwriteenabled') {
    Ok 'install: -ReadWrite writes S1_READ_ONLY=false and the NOTICE' } else { Bad 'install -ReadWrite' (ErrText) }

  # MSIX install (claude.ai installer): the packaged app reads its virtualized
  # copy, so install writes it too, keeping the app's own preferences.
  $msixCfg = Join-Path (Join-Path (Join-Path (Join-Path (Join-Path (Join-Path $localAppData 'Packages') 'Claude_pzs8sxrjxfjjc') 'LocalCache') 'Roaming') 'Claude') 'claude_desktop_config.json'
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $msixCfg) | Out-Null
  [IO.File]::WriteAllText($msixCfg, '{"preferences": {"sidebarMode": "chat"}}')
  [IO.File]::WriteAllText($cfg, '{}')
  [void](Invoke-Launcher $launcher @('install'))
  $m = Get-Content -Raw $msixCfg | ConvertFrom-Json
  $a2 = Get-Content -Raw $cfg | ConvertFrom-Json
  if ($rc -eq 0 -and $m.preferences.sidebarMode -eq 'chat' -and $m.mcpServers.'s1-secops-mcp'.args[4] -eq $dest -and $a2.mcpServers.'s1-secops-mcp'.args[4] -eq $dest -and (ErrText) -match 'MSIXpackagecopy') {
    Ok 'install: MSIX install gets the virtualized config too, preferences kept' } else { Bad 'install MSIX' (ErrText) }
  Remove-Item -Recurse -Force (Join-Path $localAppData 'Packages')
  Get-ChildItem "$cfg.bak-*" -ErrorAction SilentlyContinue | Remove-Item

  # Claude-Data per-account folder (user data kept outside the MSIX package).
  $cdCfg = Join-Path (Join-Path (Join-Path $localAppData 'Claude-Data') 'claude_pzs8sxrjxfjjc') 'claude_desktop_config.json'
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $cdCfg) | Out-Null
  [IO.File]::WriteAllText($cdCfg, '{"userDataOutsidePackageAnswer": true}')
  [IO.File]::WriteAllText((Join-Path (Join-Path $localAppData 'Claude-Data') 'README.txt'), 'x')
  [void](Invoke-Launcher $launcher @('install'))
  $c = Get-Content -Raw $cdCfg | ConvertFrom-Json
  if ($rc -eq 0 -and $c.userDataOutsidePackageAnswer -eq $true -and $c.mcpServers.'s1-secops-mcp'.args[4] -eq $dest -and (ErrText) -match 'Claude-Dataper-accountfolder' -and (ErrText) -notmatch 'noexistingClaudeDesktopconfig') {
    Ok 'install: Claude-Data config gets the server too, settings kept' } else { Bad 'install Claude-Data' (ErrText) }
  Remove-Item -Recurse -Force (Join-Path $localAppData 'Claude-Data')
  Get-ChildItem "$cfg.bak-*" -ErrorAction SilentlyContinue | Remove-Item

  # No config anywhere: install still writes %APPDATA% and warns how to point it elsewhere.
  Remove-Item -Force $cfg -ErrorAction SilentlyContinue
  [void](Invoke-Launcher $launcher @('install'))
  if ($rc -eq 0 -and (Test-Path -LiteralPath $cfg) -and (ErrText) -match 'noexistingClaudeDesktopconfigwasfound') {
    Ok 'install: warns when no existing config was found' } else { Bad 'install no-config warning' (ErrText) }

  # -ConfigPath is install-only
  [void](Invoke-Launcher $launcher @('config', '-ConfigPath', $alt))
  if ($rc -ne 0) { Ok 'config: rejects -ConfigPath' } else { Bad 'config -ConfigPath accepted' }

  # File-based targets: GitHub Copilot CLI, VS Code and AWS Quick. Each writes the
  # same launcher entry in its client's shape, keeps everything else in the file,
  # and never replaces an s1-secops-mcp entry that does not run this launcher.
  $cop = Join-Path (Join-Path $homeDir '.copilot') 'mcp-config.json'
  $vsc = if ($IsMacOS) { Join-Path $homeDir 'Library/Application Support/Code/User/mcp.json' }
         elseif ($IsLinux) { Join-Path $homeDir '.config/Code/User/mcp.json' }
         else { Join-Path (Join-Path (Join-Path $appData 'Code') 'User') 'mcp.json' }
  $qck = Join-Path (Join-Path (Join-Path $homeDir 's1-secops-mcp') 'aws-quick') 'mcp.json'
  Remove-Item -Force $cfg -ErrorAction SilentlyContinue
  [void](Invoke-Launcher $launcher @('install', '-Copilot'))
  $e = (Get-Content -Raw $cop | ConvertFrom-Json).mcpServers.'s1-secops-mcp'
  if ($rc -eq 0 -and $e.type -eq 'local' -and (@($e.tools) -join ',') -eq '*' -and $e.timeout -eq 330000 -and $e.args[4] -eq $dest -and -not $e.env -and
      -not (Test-Path -LiteralPath $cfg) -and (ErrText) -match 'GitHubCopilotCLIconfigupdated' -and (ErrText) -match 'StartanewGitHubCopilotCLIsession') {
    Ok 'install -Copilot: .copilot\mcp-config.json, type local, tools *, Claude Desktop untouched' } else { Bad "install -Copilot (rc=$rc)" (ErrText) }
  [void](Invoke-Launcher $launcher @('install', '-VSCode', '-ReadWrite'))
  $j = Get-Content -Raw $vsc | ConvertFrom-Json
  $e = $j.servers.'s1-secops-mcp'
  if ($rc -eq 0 -and -not $j.mcpServers -and $e.type -eq 'stdio' -and $e.args[4] -eq $dest -and $e.env.S1_READ_ONLY -eq 'false' -and -not $e.tools -and
      (ErrText) -match 'NOTICE:s1-secops-mcpisconfiguredwithwriteenabled' -and (ErrText) -match 'MCP:ListServers') {
    Ok 'install -VSCode -ReadWrite: user mcp.json, servers key, type stdio, write opt-out' } else { Bad "install -VSCode (rc=$rc)" (ErrText) }
  [void](Invoke-Launcher $launcher @('install', '-Quick'))
  $e = (Get-Content -Raw $qck | ConvertFrom-Json).mcpServers.'s1-secops-mcp'
  if ($rc -eq 0 -and (@($e.PSObject.Properties.Name) -join ',') -eq 'command,args' -and $e.args[4] -eq $dest -and
      (ErrText) -match 'Localconnector>Import' -and (ErrText) -match [regex]::Escape(($qck -replace '\s+', ''))) {
    Ok 'install -Quick: writes an importable mcpServers file and prints its path' } else { Bad "install -Quick (rc=$rc)" (ErrText) }

  # Merge into an existing VS Code file: inputs and other servers stay, our entry is replaced, a backup is kept.
  $vscOrig = '{"inputs":[{"id":"k","type":"promptString"}],"servers":{"other":{"type":"stdio","command":"node"},"s1-secops-mcp":{"type":"stdio","command":"powershell.exe","args":["-File","C:\\old\\s1-secops-mcp-launch.ps1","s1-secops-mcp"]}}}'
  [IO.File]::WriteAllText($vsc, $vscOrig)
  [void](Invoke-Launcher $launcher @('install', '-VSCode'))
  $j = Get-Content -Raw $vsc | ConvertFrom-Json
  $bak = @(Get-ChildItem "$vsc.bak-*" -ErrorAction SilentlyContinue)
  if ($j.inputs[0].id -eq 'k' -and (@($j.servers.PSObject.Properties.Name | Sort-Object) -join ',') -eq 'other,s1-secops-mcp' -and $j.servers.other.command -eq 'node' -and
      $j.servers.'s1-secops-mcp'.args[4] -eq $dest -and -not $j.servers.'s1-secops-mcp'.env -and $bak.Count -eq 1 -and [IO.File]::ReadAllText($bak[0].FullName) -eq $vscOrig) {
    Ok 'install -VSCode: merge keeps inputs and other servers, replaces its own entry, keeps a backup' } else { Bad 'install -VSCode merge' (ErrText) }
  $bak | Remove-Item
  $before = [IO.File]::ReadAllText($cop)
  [void](Invoke-Launcher $dest @('install', '-Copilot'))
  if ([IO.File]::ReadAllText($cop) -eq $before) { Ok 'install -Copilot: idempotent from the installed copy' } else { Bad 'install -Copilot idempotent' }
  Get-ChildItem "$cop.bak-*" -ErrorAction SilentlyContinue | Remove-Item

  # An s1-secops-mcp entry the launcher did not write: refused, file untouched, no backup.
  foreach ($case in @(@('Copilot', $cop, 'mcpServers'), @('VSCode', $vsc, 'servers'), @('Quick', $qck, 'mcpServers'))) {
    $f = $case[1]
    $foreign = '{"' + $case[2] + '":{"s1-secops-mcp":{"command":"docker","args":["run","-i","--rm","my/own-image"]}}}'
    [IO.File]::WriteAllText($f, $foreign)
    [void](Invoke-Launcher $launcher @('install', "-$($case[0])"))
    if ($rc -ne 0 -and [IO.File]::ReadAllText($f) -eq $foreign -and -not (Get-ChildItem "$f.bak-*" -ErrorAction SilentlyContinue) -and
        (ErrText) -match 'confignotchanged' -and (ErrText) -match 'didnotwrite') {
      Ok "install -$($case[0]): an s1-secops-mcp entry it did not write is left alone (rc=$rc)" } else { Bad "install -$($case[0]) foreign entry (rc=$rc)" (ErrText) }
  }
  # A VS Code file with comments: refused, file untouched (PowerShell 7 would otherwise drop them).
  $jsonc = "{`n  // my servers`n  `"servers`": {}`n}`n"
  [IO.File]::WriteAllText($vsc, $jsonc)
  [void](Invoke-Launcher $launcher @('install', '-VSCode'))
  if ($rc -ne 0 -and [IO.File]::ReadAllText($vsc) -eq $jsonc -and (ErrText) -match 'confignotchanged') {
    Ok "install -VSCode: a file with comments is left untouched (rc=$rc)" } else { Bad 'install -VSCode comments' (ErrText) }

  # COPILOT_HOME moves the Copilot config; -ConfigPath overrides any target's file.
  Remove-Item -Force $cop
  $copHome = Join-Path $root 'cophome'
  [void](Invoke-Launcher $launcher @('install', '-Copilot') @{ COPILOT_HOME = $copHome })
  $qalt = Join-Path (Join-Path $root 'q alt') 'mcp.json'
  [void](Invoke-Launcher $launcher @('install', '-Quick', '-ConfigPath', $qalt))
  if ((Get-Content -Raw (Join-Path $copHome 'mcp-config.json') | ConvertFrom-Json).mcpServers.'s1-secops-mcp'.type -eq 'local' -and -not (Test-Path -LiteralPath $cop) -and
      (Get-Content -Raw $qalt | ConvertFrom-Json).mcpServers.'s1-secops-mcp') {
    Ok 'install -Copilot honours COPILOT_HOME; -ConfigPath works with -Quick' } else { Bad 'install COPILOT_HOME / -ConfigPath' (ErrText) }

  # Codex and Grok Build: the same entry as TOML, merged as text.
  $cdx = Join-Path (Join-Path $homeDir '.codex') 'config.toml'
  $grk = Join-Path (Join-Path $homeDir '.grok') 'config.toml'
  $destToml = '"' + $dest.Replace('\', '\\') + '"'
  [void](Invoke-Launcher $launcher @('install', '-Codex'))
  $x = if (Test-Path -LiteralPath $cdx) { [IO.File]::ReadAllText($cdx) } else { '' }
  if ($rc -eq 0 -and $x.StartsWith("[mcp_servers.s1-secops-mcp]`ncommand = `"powershell.exe`"`n") -and $x.Contains($destToml) -and $x.Contains("`ntool_timeout_sec = 300`n") -and
      $x.Contains("`ndefault_tools_approval_mode = `"writes`"`n") -and -not $x.Contains('mcp.env]') -and (ErrText) -match 'Codexconfigupdated') {
    Ok 'install -Codex: new config.toml, read-only, limits and approvals set' } else { Bad "install -Codex (rc=$rc)" ((ErrText) + $x) }
  [void](Invoke-Launcher $launcher @('install', '-Grok', '-ReadWrite'))
  $x = if (Test-Path -LiteralPath $grk) { [IO.File]::ReadAllText($grk) } else { '' }
  if ($rc -eq 0 -and $x.Contains("[mcp_servers.s1-secops-mcp.env]`nS1_READ_ONLY = `"false`"`n") -and $x.EndsWith("`n`n[mcp]`nmax_output_bytes = 100000`n") -and -not $x.Contains('default_tools')) {
    Ok 'install -Grok -ReadWrite: write opt-out and a larger result limit' } else { Bad "install -Grok (rc=$rc)" ((ErrText) + $x) }
  if ((ErrText) -match 'permission_mode="ask"under\[ui\]in.*config\.toml') { Ok 'install -Grok -ReadWrite: says how to be asked before a change' } else { Bad 'install -Grok approval notice' (ErrText) }
  foreach ($nl in "`n", "`r`n") {
    $before = ('# mine', 'notes = """', '[mcp_servers.s1-secops-mcp]', '"""', '', '[mcp_servers.other]', 'command = "node" # keep', '', '# ours') -join $nl
    $after = ('[mcp_servers.s1-secops-mcp.tools.powerquery_run]', 'approval_mode = "approve"', '', '# next', '[features]', 'a = true') -join $nl
    $old = ('[mcp_servers."s1-secops-mcp"]', 'command = "powershell.exe"', "args = ['-File', 'C:\old\s1-secops-mcp-launch.ps1']", '', '[mcp_servers.s1-secops-mcp.env]', 'S1_READ_ONLY = "false"', '') -join $nl
    $orig = $before + $nl + $old + $nl + $after + $nl
    [IO.File]::WriteAllText($cdx, $orig)
    [void](Invoke-Launcher $launcher @('install', '-Codex'))
    $x = [IO.File]::ReadAllText($cdx); $bak = @(Get-ChildItem "$cdx.bak-*" -ErrorAction SilentlyContinue)
    $kind = if ($nl.Length -eq 2) { 'CRLF' } else { 'LF' }
    if ($rc -eq 0 -and $x.StartsWith($before + $nl + '[mcp_servers.s1-secops-mcp]' + $nl) -and $x.TrimEnd().EndsWith($after) -and $x.Contains($destToml) -and -not $x.Contains('S1_READ_ONLY') -and
        -not $x.Contains('C:\old') -and $bak.Count -eq 1 -and [IO.File]::ReadAllText($bak[0].FullName) -ceq $orig) {
      Ok "install -Codex: merge replaces only its own entry and keeps the rest ($kind)" } else { Bad "install -Codex merge $kind (rc=$rc)" ((ErrText) + $x) }
    $bak | Remove-Item
    [void](Invoke-Launcher $dest @('install', '-Codex'))
    if ([IO.File]::ReadAllText($cdx) -ceq $x) { Ok "install -Codex: running again changes nothing ($kind)" } else { Bad "install -Codex idempotent $kind" }
    Get-ChildItem "$cdx.bak-*" -ErrorAction SilentlyContinue | Remove-Item
  }
  [IO.File]::WriteAllText($grk, "[mcp]`nmax_output_bytes = 5`n"); [void](Invoke-Launcher $launcher @('install', '-Grok')); $g1 = [IO.File]::ReadAllText($grk)
  [IO.File]::WriteAllText($grk, "[mcp] # mine`nfoo = 1`n"); [void](Invoke-Launcher $launcher @('install', '-Grok')); $g2 = [IO.File]::ReadAllText($grk)
  if ($g1.StartsWith("[mcp]`nmax_output_bytes = 5`n") -and -not $g1.Contains('100000') -and $g2.StartsWith("[mcp] # mine`nmax_output_bytes = 100000`nfoo = 1`n")) {
    Ok 'install -Grok: keeps a result limit that is set, adds it to an existing [mcp] table' } else { Bad 'install -Grok max_output_bytes' ($g1 + $g2) }
  Get-ChildItem "$grk.bak-*" -ErrorAction SilentlyContinue | Remove-Item
  # The same unusual but valid TOML as in launcher-test.sh.
  $entry = "[mcp_servers.s1-secops-mcp]`ncommand = `"C:\\old\\s1-secops-mcp-launch.ps1`"`n"; $n = 0
  foreach ($body in "$entry[projects.`"/Users/a/Acme, Inc`"]`ntrust_level = `"trusted`"`n", "$entry[projects.`"/tmp/k=v`"]`ntrust_level = `"trusted`"`n",
    "model = `"x`" # was `"`"`" before`n$entry", "sep = '`"`"`"'`n$entry", "x = [`n  [`"mcp`"]`n]`n$entry", ([string][char]0xFEFF + $entry)) {
    $n++; [IO.File]::WriteAllText($cdx, $body)
    [void](Invoke-Launcher $launcher @('install', '-Codex')); $x = [IO.File]::ReadAllText($cdx)
    $rest = $body.TrimStart([char]0xFEFF).Replace($entry, '')
    if ($rc -eq 0 -and $x.Contains($rest) -and $x.Contains($destToml) -and -not $x.Contains('C:\\old') -and ([regex]::Matches($x, 's1-secops-mcp\]')).Count -eq 1) {
      Ok "install -Codex: unusual but valid TOML $n" } else { Bad "install -Codex unusual TOML $n (rc=$rc)" ((ErrText) + $x) }
  }
  [IO.File]::WriteAllText($grk, "mcp.timeout = 5`n"); [void](Invoke-Launcher $launcher @('install', '-Grok')); $x = [IO.File]::ReadAllText($grk)
  if ($x.StartsWith("mcp.max_output_bytes = 100000`nmcp.timeout = 5`n") -and -not $x.Contains("`n[mcp]")) { Ok 'install -Grok: follows a dotted mcp setting' } else { Bad 'install -Grok dotted mcp' $x }
  [IO.File]::WriteAllText($cdx, $entry + "enabled = false`ndisabled_tools = [`n  `"a`", # mine`n]`ntool_timeout_sec = 9`n`n[mcp_servers.s1-secops-mcp.env]`nS1_READ_ONLY = `"false`"`nMINE = `"1`"`n")
  [void](Invoke-Launcher $launcher @('install', '-Codex')); $x = [IO.File]::ReadAllText($cdx)
  if ($x.Contains("`nenabled = false`ndisabled_tools = [`n  `"a`", # mine`n]`ntool_timeout_sec = 9`n") -and -not $x.Contains('= 300') -and $x.Contains("`nMINE = `"1`"`n") -and -not $x.Contains('S1_READ_ONLY') -and
      (ErrText) -match 'keptyourownsettings.*enabled,disabled_tools,tool_timeout_sec,env\.MINE') {
    Ok 'install -Codex: keeps settings changed in its entry, but not write access' } else { Bad 'install -Codex own settings' ((ErrText) + $x) }
  [IO.File]::WriteAllText($cdx, $entry + "default_tools_approval_mode = `"approve`"`n"); [void](Invoke-Launcher $launcher @('install', '-Codex', '-ReadWrite')); $x = [IO.File]::ReadAllText($cdx)
  if ($x.Contains("`ndefault_tools_approval_mode = `"approve`"`n") -and (ErrText) -match 'NOTICE:yourowndefault_tools_approval_modedecides') { Ok 'install -Codex: says so when your own approval setting is kept' } else { Bad 'install -Codex own approval mode' ((ErrText) + $x) }
  $foreign = "[mcp_servers.s1-secops-mcp]`ncommand = `"node`" # not s1-secops-mcp-launch`nargs = [`"me.js`"]`n"
  [IO.File]::WriteAllText($cdx, $foreign); [void](Invoke-Launcher $launcher @('install', '-Codex'))
  if ($rc -ne 0 -and [IO.File]::ReadAllText($cdx) -ceq $foreign -and (ErrText) -match 'didnotwrite') { Ok 'install -Codex: a comment that names the launcher does not make an entry ours' } else { Bad "install -Codex foreign entry with comment (rc=$rc)" (ErrText) }
  [IO.File]::WriteAllText($cdx, "[mcp_servers.s1-secops-mcp] # c-head`ncommand = `"C:\\old\\s1-secops-mcp-launch.ps1`" # c-cmd`nargs = [ # c-args`n  `"s1-secops-mcp`", # c-in`n] # c-end`n`n[mcp_servers.s1-secops-mcp.env] # c-env`nS1_READ_ONLY = `"false`" # c-ro`nMINE = `"a # b`"`n")
  [void](Invoke-Launcher $launcher @('install', '-Codex')); $x = [IO.File]::ReadAllText($cdx); [void](Invoke-Launcher $launcher @('install', '-Codex'))
  if (([regex]::Matches($x, '(?m)^# c-')).Count -eq 7 -and $x.Contains("`nMINE = `"a # b`"`n") -and $x -cnotmatch 'S1_READ_ONLY|C:\\\\old' -and $x -ceq [IO.File]::ReadAllText($cdx)) { Ok 'install -Codex: keeps the comments on lines it replaces' } else { Bad 'install -Codex trailing comments' ((ErrText) + $x) }
  foreach ($body in 'env = { S1_READ_ONLY = "false", MINE = "1", "P" = "a,}" }', "env.MINE = `"1`"`nenv.S1_READ_ONLY = `"false`"`nenv.P = `"a,}`"") {
    [IO.File]::WriteAllText($cdx, [string][char]0xFEFF + $entry.Replace('command', "# pinned`ncommand") + $body + "`n`n`n")
    [void](Invoke-Launcher $launcher @('install', '-Codex')); $x = [IO.File]::ReadAllText($cdx); $first = ([IO.File]::ReadAllBytes($cdx))[0..2] -join ','
    if ($x -cmatch '(?s)\n\[mcp_servers\.s1-secops-mcp\.env\]\n(?=.*\nP = "a,\}"\n|.*\n"P" = "a,\}"\n).*MINE = "1"\n' -and $x -cnotmatch '(?m)S1_READ_ONLY|^env[. ]' -and $x.Contains("`n# pinned`n") -and $first -eq '239,187,191' -and $x.EndsWith("`n`n")) {
      Ok 'install -Codex: keeps inline and dotted env values, comments, byte-order mark and last lines' } else { Bad 'install -Codex env forms' ((ErrText) + $x) }
  }
  [IO.File]::WriteAllText($grk, "[[mcp]]`nx = 1`n"); [void](Invoke-Launcher $launcher @('install', '-Grok')); $x = [IO.File]::ReadAllText($grk)
  if ($x -cnotmatch '(?m)^\[mcp\]|max_output') { Ok 'install -Grok: adds no [mcp] table next to [[mcp]]' } else { Bad 'install -Grok [[mcp]]' $x }
  [IO.File]::WriteAllText($cdx, "x = [`n"); [void](Invoke-Launcher $launcher @('install', '-Codex'))
  if ($rc -ne 0 -and [IO.File]::ReadAllText($cdx) -ceq "x = [`n" -and (ErrText) -match 'notvalidTOML') { Ok 'install -Codex: refuses a file with an unclosed list' } else { Bad "install -Codex unclosed list (rc=$rc)" (ErrText) }
  Get-ChildItem "$cdx.bak-*", "$grk.bak-*" -ErrorAction SilentlyContinue | Remove-Item
  foreach ($case in @(@('Codex', $cdx), @('Grok', $grk))) {
    foreach ($body in "[mcp_servers.s1-secops-mcp]`nurl = `"https://mcp.example.com/mcp`"`n", "mcp_servers = { s1-secops-mcp = { command = `"x`" } }`n", "[mcp_servers]`ns1-secops-mcp = { command = `"x`" }`n") {
      [IO.File]::WriteAllText($case[1], $body)
      [void](Invoke-Launcher $launcher @('install', "-$($case[0])"))
      if ($rc -ne 0 -and [IO.File]::ReadAllText($case[1]) -ceq $body -and -not (Get-ChildItem "$($case[1]).bak-*" -ErrorAction SilentlyContinue) -and (ErrText) -match 'confignotchanged') {
        Ok "install -$($case[0]): leaves alone $($body.Split("`n")[0])" } else { Bad "install -$($case[0]) refused form (rc=$rc)" (ErrText) }
    }
  }
  $tomlHome = Join-Path $root 'tomlhome'
  [void](Invoke-Launcher $launcher @('install', '-Codex') @{ CODEX_HOME = $tomlHome }); $c1 = Test-Path -LiteralPath (Join-Path $tomlHome 'config.toml')
  Remove-Item -Recurse -Force $tomlHome -ErrorAction SilentlyContinue
  [void](Invoke-Launcher $launcher @('install', '-Grok') @{ GROK_HOME = $tomlHome }); $c2 = Test-Path -LiteralPath (Join-Path $tomlHome 'config.toml')
  if ($c1 -and $c2) { Ok 'install -Codex, -Grok honour CODEX_HOME and GROK_HOME' } else { Bad "install CODEX_HOME / GROK_HOME ($c1, $c2)" }

  # One target at a time; targets are install-only.
  [void](Invoke-Launcher $launcher @('install', '-Copilot', '-VSCode')); $rc1 = $rc
  [void](Invoke-Launcher $launcher @('config', '-Quick')); $rc2 = $rc
  [void](Invoke-Launcher $launcher @('install', '-Codex', '-Grok')); $rc3 = $rc
  if ($rc1 -ne 0 -and $rc2 -ne 0 -and $rc3 -ne 0) { Ok 'install: rejects two targets at once; config rejects a target' } else { Bad "install target option errors ($rc1, $rc2)" }

  # Output folder: off by default; -DefaultOutputDir shares $HOME\s1-secops-mcp\output (created); -OutputDir wins.
  $defOut = Join-Path (Join-Path $homeDir 's1-secops-mcp') 'output'
  $mine = Join-Path $root 'mine'
  $d1 = Invoke-Launcher $launcher @('config', '-Profile', 's1lt-nokey', '-DefaultOutputDir') | ConvertFrom-Json
  $d2 = Invoke-Launcher $launcher @('config', '-Profile', 's1lt-nokey', '-DefaultOutputDir', '-OutputDir', $mine) | ConvertFrom-Json
  if ((Test-Path -LiteralPath $defOut -PathType Container) -and $d1.mcpServers.'s1-secops-mcp'.env.S1_OUTPUT_DIR -eq (Resolve-Path $defOut).ProviderPath -and
      $d2.mcpServers.'s1-secops-mcp'.env.S1_OUTPUT_DIR -eq (Resolve-Path $mine).ProviderPath -and -not $j0.mcpServers.'s1-secops-mcp'.env) {
    Ok 'config: output folder off by default, -DefaultOutputDir under HOME, -OutputDir overrides' } else { Bad 'config -DefaultOutputDir' (ErrText) }
  $vo = Join-Path (Join-Path $root 'vo') 'mcp.json'
  [void](Invoke-Launcher $launcher @('install', '-VSCode', '-DefaultOutputDir', '-ConfigPath', $vo))
  if ((Get-Content -Raw $vo | ConvertFrom-Json).servers.'s1-secops-mcp'.env.S1_OUTPUT_DIR -eq (Resolve-Path $defOut).ProviderPath -and (ErrText) -match 'Outputfoldersharedwiththecontainer') {
    Ok 'install -VSCode -DefaultOutputDir: S1_OUTPUT_DIR in the entry and reported' } else { Bad 'install -DefaultOutputDir' (ErrText) }
  # Live stdio check (Windows with Docker running and the image present): an MCP
  # client keeps stdin open, so the initialize reply must arrive before stdin
  # closes. Piping one line and closing stdin hides a relay that buffers input.
  $image = if ($env:S1_MCP_IMAGE) { $env:S1_MCP_IMAGE } else { 'sentinelone/secops-mcps:1.7.11' }
  $dockerOk = $false
  if ($env:OS -eq 'Windows_NT' -and (Get-Command docker -ErrorAction SilentlyContinue)) {
    $ErrorActionPreference = 'Continue'
    & docker image inspect $image *> $null; $dockerOk = ($LASTEXITCODE -eq 0)
    $ErrorActionPreference = 'Stop'
  }
  if ($dockerOk) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $psExe
    $psi.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$launcher`" -Image $image s1-secops-mcp"
    $psi.UseShellExecute = $false; $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $null = $p.StandardError.ReadToEndAsync()
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p.StandardInput.WriteLine('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"launcher-test","version":"0"}}}')
    $p.StandardInput.Flush()
    $line = $p.StandardOutput.ReadLineAsync()
    $got = $line.Wait(45000)
    $secs = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    if ($got -and $line.Result -match '"serverInfo"') { Ok "stdio: initialize answered in $secs s with stdin still open" } else { Bad "stdio: no initialize reply within 45 s while stdin was open" }
    $p.StandardInput.Close()
    if (-not $p.WaitForExit(20000)) { try { $p.Kill() } catch { } }
  } else { Write-Host '  skip stdio: needs Windows, Docker running and the image pulled' }
} finally { Remove-Item -Recurse -Force $root -ErrorAction SilentlyContinue }

Write-Host ''
Write-Host "launcher-test.ps1: $($script:pass) passed, $($script:fail) failed (PowerShell $($PSVersionTable.PSVersion))"
if ($script:fail) { exit 1 }
