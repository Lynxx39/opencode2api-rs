# Plug-and-play setup helper for opencode2api-rs on Windows (PowerShell 5.1+).
# Checks & installs missing tools from official releases (never uses irm | iex),
# builds opencode2api-rs.exe if missing, scaffolds config, adds OpenCode provider,
# and starts bun_tls_relay.js + opencode2api-rs.exe in the background.
param(
  [switch]$NoStart,
  [switch]$NoOpenCodeConfig,
  [switch]$ForceBuild
)

$ErrorActionPreference = "Stop"
$RepoDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$AppDir  = Join-Path $env:LOCALAPPDATA "opencode2api-rs"
$BinDir  = Join-Path $AppDir "bin"
$VpnDir  = Join-Path $AppDir "vpn"
$CfgPath = Join-Path $AppDir "config.rs.json"
$LogDir  = Join-Path $AppDir "logs"
$TmpDir  = Join-Path $env:TEMP ("oc2rs-setup-" + [guid]::NewGuid().ToString("N"))

New-Item -ItemType Directory -Force -Path $BinDir, (Join-Path $VpnDir "configs"), (Join-Path $VpnDir "state"), $LogDir, $TmpDir | Out-Null
$env:PATH = "$BinDir;$env:PATH"

function Write-Step($msg) { Write-Host "`n=== $msg ===" -ForegroundColor Cyan }

try {
  Write-Step "[1/4] Checking & installing missing dependencies"

  # 1a. Bun (required for bun_tls_relay.js TLS JA4 fingerprint)
  $bunCmd = Get-Command bun -ErrorAction SilentlyContinue
  if ($bunCmd) {
    Write-Host "  [OK] bun present ($(bun --version))"
  } else {
    Write-Host "  [INSTALL] bun (official oven-sh/bun windows-x64 release)"
    $bunZip = Join-Path $TmpDir "bun.zip"
    Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/oven-sh/bun/releases/latest/download/bun-windows-x64.zip" -OutFile $bunZip
    Expand-Archive -Path $bunZip -DestinationPath (Join-Path $TmpDir "bun") -Force
    $bunExe = Get-ChildItem -Path (Join-Path $TmpDir "bun") -Recurse -Filter "bun.exe" | Select-Object -First 1
    if (-not $bunExe) { throw "bun.exe not found inside downloaded archive" }
    Copy-Item -Force $bunExe.FullName (Join-Path $BinDir "bun.exe")
    Write-Host "  [OK] bun installed -> $BinDir\bun.exe"
  }

  # 1b. sing-box (optional helper binary for SOCKS5/VLESS proxy pools)
  $sbCmd = Get-Command sing-box -ErrorAction SilentlyContinue
  $sbLocal = Join-Path $BinDir "sing-box.exe"
  if ($sbCmd -or (Test-Path $sbLocal)) {
    Write-Host "  [OK] sing-box present"
  } else {
    Write-Host "  [INSTALL] sing-box (official SagerNet/sing-box windows-amd64 release)"
    $sbMeta = Invoke-RestMethod -UseBasicParsing -Uri "https://api.github.com/repos/SagerNet/sing-box/releases/latest"
    $sbVer  = $sbMeta.tag_name.TrimStart("v")
    $sbZip  = Join-Path $TmpDir "sing-box.zip"
    Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/SagerNet/sing-box/releases/download/v$sbVer/sing-box-$sbVer-windows-amd64.zip" -OutFile $sbZip
    Expand-Archive -Path $sbZip -DestinationPath (Join-Path $TmpDir "sb") -Force
    $sbExe = Get-ChildItem -Path (Join-Path $TmpDir "sb") -Recurse -Filter "sing-box.exe" | Select-Object -First 1
    if ($sbExe) {
      Copy-Item -Force $sbExe.FullName $sbLocal
      Write-Host "  [OK] sing-box v$sbVer installed -> $sbLocal"
    } else {
      Write-Host "  [WARN] sing-box.exe not found in archive; continuing without it."
    }
  }

  # 1c. opencode2api-rs.exe (build from source with cargo if missing or -ForceBuild)
  $gwExe = Join-Path $BinDir "opencode2api-rs.exe"
  if ((Test-Path $gwExe) -and (-not $ForceBuild)) {
    Write-Host "  [OK] opencode2api-rs.exe present -> $gwExe"
  } else {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
      if (Get-Command winget -ErrorAction SilentlyContinue) {
        Write-Host "  [INSTALL] Rust toolchain (Rustlang.Rustup via winget)"
        winget install -e --id Rustlang.Rustup --accept-package-agreements --accept-source-agreements
        $env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
      } else {
        throw "cargo not found and winget is unavailable. Install Rust from https://rustup.rs and re-run setup.ps1."
      }
    }
    Write-Host "  [BUILD] Building opencode2api-rs.exe (cargo build --release)..."
    cargo build --release --manifest-path (Join-Path $RepoDir "Cargo.toml")
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed (exit $LASTEXITCODE)" }
    Copy-Item -Force (Join-Path $RepoDir "target\release\opencode2api-rs.exe") $gwExe
    Write-Host "  [OK] Built & installed -> $gwExe"
  }

  Write-Step "[2/4] Preparing config & proxy files"
  $relayDst = Join-Path $AppDir "bun_tls_relay.js"
  Copy-Item -Force (Join-Path $RepoDir "bun_tls_relay.js") $relayDst
  $vlessFile = Join-Path $AppDir "vless_proxies.txt"
  $udpFile   = Join-Path $AppDir "udp_proxies.txt"
  if (-not (Test-Path $vlessFile)) { "" | Out-File -Encoding ascii $vlessFile }
  if (-not (Test-Path $udpFile))   { "" | Out-File -Encoding ascii $udpFile }

  if (-not (Test-Path $CfgPath)) {
    $bytes = New-Object byte[] 16
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $genKey = "sk-oc2rs-" + (-join ($bytes | ForEach-Object { $_.ToString("x2") }))
    $cfg = Get-Content -Raw (Join-Path $RepoDir "config.example.json") | ConvertFrom-Json
    $cfg.server_keys = @($genKey)
    $cfg.warp.register_proxy_file = $vlessFile
    $cfg.warp.udp_proxy_file = $udpFile
    $jsonOut = $cfg | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($CfgPath, $jsonOut + "`n", (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "  [OK] Created $CfgPath (key: $genKey)"
  } else {
    Write-Host "  [OK] Keeping existing $CfgPath"
  }

  $activeKey = ""
  try {
    $existingCfg = Get-Content -Raw $CfgPath | ConvertFrom-Json
    if ($existingCfg.server_keys -and $existingCfg.server_keys.Count -gt 0) {
      $activeKey = [string]$existingCfg.server_keys[0]
    }
  } catch {}

  Write-Step "[3/4] Configuring OpenCode provider"
  if (-not $NoOpenCodeConfig) {
    $ocDir = Join-Path $env:USERPROFILE ".config\opencode"
    New-Item -ItemType Directory -Force -Path $ocDir | Out-Null
    $ocJsonc = Join-Path $ocDir "opencode.jsonc"
    $ocJson  = Join-Path $ocDir "opencode.json"
    $ocTarget = if (Test-Path $ocJsonc) { $ocJsonc } elseif (Test-Path $ocJson) { $ocJson } else { $null }

    $opts = [ordered]@{ baseURL = "http://127.0.0.1:20129/v1" }
    if ($activeKey) { $opts.apiKey = $activeKey }
    $provObj = [ordered]@{ name = "opencode2api-rs"; dynamic = $true; options = $opts }

    if (-not $ocTarget) {
      $root = [ordered]@{ provider = [ordered]@{ "opencode2api-rs" = $provObj } }
      [System.IO.File]::WriteAllText($ocJsonc, (($root | ConvertTo-Json -Depth 10) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
      Write-Host "  [OK] Created $ocJsonc with provider 'opencode2api-rs'"
    } else {
      $raw = Get-Content -Raw $ocTarget
      try {
        $parsed = $raw | ConvertFrom-Json
        if (-not $parsed.provider) {
          $parsed | Add-Member -NotePropertyName "provider" -NotePropertyValue ([pscustomobject]@{})
        }
        if ($parsed.provider.PSObject.Properties["opencode2api-rs"]) {
          Write-Host "  [OK] Provider 'opencode2api-rs' already present in $ocTarget"
        } else {
          $parsed.provider | Add-Member -NotePropertyName "opencode2api-rs" -NotePropertyValue ([pscustomobject]$provObj)
          [System.IO.File]::WriteAllText($ocTarget, (($parsed | ConvertTo-Json -Depth 20) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
          Write-Host "  [OK] Added provider 'opencode2api-rs' to $ocTarget"
        }
      } catch {
        Write-Host "  [MANUAL] $ocTarget contains JSONC comments; leaving it untouched. Add this provider manually:"
        Write-Host (([ordered]@{ provider = [ordered]@{ "opencode2api-rs" = $provObj } }) | ConvertTo-Json -Depth 10)
      }
    }
  } else {
    Write-Host "  [SKIP] -NoOpenCodeConfig set"
  }

  Write-Step "[4/4] Starting bun_tls_relay.js & opencode2api-rs.exe"
  if (-not $NoStart) {
    $bunExePath = (Get-Command bun).Source
    Start-Process -FilePath $bunExePath -ArgumentList "`"$relayDst`"" -WindowStyle Hidden `
      -RedirectStandardOutput (Join-Path $LogDir "bun_tls_relay.out.log") `
      -RedirectStandardError  (Join-Path $LogDir "bun_tls_relay.err.log") | Out-Null
    Start-Sleep -Seconds 1
    Start-Process -FilePath $gwExe -ArgumentList "--config `"$CfgPath`"" -WindowStyle Hidden `
      -RedirectStandardOutput (Join-Path $LogDir "opencode2api-rs.out.log") `
      -RedirectStandardError  (Join-Path $LogDir "opencode2api-rs.err.log") | Out-Null
    Start-Sleep -Seconds 2
    try {
      $hz = Invoke-RestMethod -UseBasicParsing -Uri "http://127.0.0.1:20129/healthz" -TimeoutSec 4
      Write-Host "  [OK] Gateway healthy: status=$($hz.status) ready=$($hz.ready) models=$($hz.models_cached)"
    } catch {
      Write-Host "  [INFO] Gateway starting in background. Check logs in $LogDir"
    }
  } else {
    Write-Host "  [SKIP] -NoStart set"
  }

  Write-Host "`nNOTE: Automatic VLESS/UDP proxy farming (harvest_v2ray.py + refresh_vless_pool.py) requires Linux/WSL2." -ForegroundColor Yellow
  Write-Host "On native Windows, populate $vlessFile and $udpFile with SOCKS5 proxies (or run scripts/setup.sh in WSL2 Ubuntu)." -ForegroundColor Yellow
} finally {
  Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
