# Plug-and-play setup helper for opencode2api-rs on Windows (PowerShell 5.1+).
# Checks & installs missing tools from official releases (never uses irm | iex),
# builds opencode2api-rs.exe if missing, scaffolds config, adds OpenCode provider,
# and starts bun_tls_relay.js + opencode2api-rs.exe in the background.
param(
  [switch]$NoStart,
  [switch]$NoFarm,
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

function Assert-Sha256($path, $expected, $label) {
  $actual = (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLower()
  if ($actual -ne $expected.ToLower()) {
    throw "SHA256 mismatch for $label (expected $expected, got $actual)"
  }
  Write-Host "  [OK] SHA256 verified for $label"
}

$BunVersion = "1.5.0"
$BunSha256  = "a0d14cdac6a3b97cb232fa0786fd371f2634241067e3e6b7f0ed73dcb3054511"
$SbVersion  = "1.14.12"
$SbSha256   = "9ac21f14aa2b5e7c9f93109959403fcdbce16932af774e134c34f0ee0da89a47"

try {
  Write-Step "[1/5] Checking & installing missing dependencies"

  # 1a. Python 3 (required for proxy farming)
  $pyCmd = Get-Command python -ErrorAction SilentlyContinue
  if (-not $pyCmd) { $pyCmd = Get-Command python3 -ErrorAction SilentlyContinue }
  if ($pyCmd) {
    Write-Host "  [OK] python present ($($pyCmd.Source))"
  } elseif (Get-Command winget -ErrorAction SilentlyContinue) {
    Write-Host "  [INSTALL] Python 3 (Python.Python.3.12 via winget)"
    winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
    $env:PATH = "$env:LOCALAPPDATA\Programs\Python\Python312;$env:LOCALAPPDATA\Programs\Python\Python312\Scripts;$env:PATH"
    $pyCmd = Get-Command python -ErrorAction SilentlyContinue
  } else {
    Write-Host "  [WARN] python not found and winget unavailable; install Python 3 for auto proxy farming."
  }

  # 1a. Bun (pinned + SHA256 verified, required for bun_tls_relay.js TLS JA4 fingerprint)
  $bunCmd = Get-Command bun -ErrorAction SilentlyContinue
  if ($bunCmd) {
    Write-Host "  [OK] bun present ($(bun --version))"
  } else {
    Write-Host "  [INSTALL] bun v$BunVersion (official oven-sh/bun windows-x64 release)"
    $bunZip = Join-Path $TmpDir "bun.zip"
    Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/oven-sh/bun/releases/download/bun-v$BunVersion/bun-windows-x64.zip" -OutFile $bunZip
    Assert-Sha256 $bunZip $BunSha256 "bun-windows-x64.zip"
    Expand-Archive -Path $bunZip -DestinationPath (Join-Path $TmpDir "bun") -Force
    $bunExe = Get-ChildItem -Path (Join-Path $TmpDir "bun") -Recurse -Filter "bun.exe" | Select-Object -First 1
    if (-not $bunExe) { throw "bun.exe not found inside downloaded archive" }
    Copy-Item -Force $bunExe.FullName (Join-Path $BinDir "bun.exe")
    Write-Host "  [OK] bun installed -> $BinDir\bun.exe"
  }

  # 1b. sing-box (pinned + SHA256 verified, optional helper binary for SOCKS5/VLESS proxy pools)
  $sbCmd = Get-Command sing-box -ErrorAction SilentlyContinue
  $sbLocal = Join-Path $BinDir "sing-box.exe"
  if ($sbCmd -or (Test-Path $sbLocal)) {
    Write-Host "  [OK] sing-box present"
  } else {
    Write-Host "  [INSTALL] sing-box v$SbVersion (official SagerNet/sing-box windows-amd64 release)"
    $sbZip  = Join-Path $TmpDir "sing-box.zip"
    Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/SagerNet/sing-box/releases/download/v$SbVersion/sing-box-$SbVersion-windows-amd64.zip" -OutFile $sbZip
    Assert-Sha256 $sbZip $SbSha256 "sing-box-$SbVersion-windows-amd64.zip"
    Expand-Archive -Path $sbZip -DestinationPath (Join-Path $TmpDir "sb") -Force
    $sbExe = Get-ChildItem -Path (Join-Path $TmpDir "sb") -Recurse -Filter "sing-box.exe" | Select-Object -First 1
    if ($sbExe) {
      Copy-Item -Force $sbExe.FullName $sbLocal
      Write-Host "  [OK] sing-box v$SbVersion installed -> $sbLocal"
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

  Write-Step "[2/5] Preparing config & proxy scripts"
  Copy-Item -Force (Join-Path $RepoDir "scripts\harvest_v2ray.py") (Join-Path $VpnDir "harvest_v2ray.py")
  Copy-Item -Force (Join-Path $RepoDir "scripts\refresh_vless_pool.py") (Join-Path $VpnDir "refresh_vless_pool.py")
  Copy-Item -Force (Join-Path $RepoDir "scripts\rescan_udp_proxies.py") (Join-Path $VpnDir "rescan_udp_proxies.py")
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

  Write-Step "[3/5] Farming VLESS/UDP SOCKS5 proxies"
  if ((-not $NoFarm) -and $pyCmd -and ((Get-Command sing-box -ErrorAction SilentlyContinue) -or (Test-Path $sbLocal))) {
    $env:OPENCODE2API_VPN_DIR = $VpnDir
    $env:SING_BOX_BIN = if (Test-Path $sbLocal) { $sbLocal } else { (Get-Command sing-box).Source }
    $env:PROXY_FILE = $vlessFile
    $env:UDP_FILE = $udpFile
    & $pyCmd.Source (Join-Path $VpnDir "harvest_v2ray.py") fetch
    & $pyCmd.Source (Join-Path $VpnDir "refresh_vless_pool.py") --no-fetch
  } else {
    Write-Host "  [SKIP] Proxy farming skipped (-NoFarm set, or python/sing-box unavailable)"
  }

  Write-Step "[4/5] Configuring OpenCode provider"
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

  Write-Step "[5/5] Starting bun_tls_relay.js & opencode2api-rs.exe"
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

  Write-Host "`nDone! Logs are in $LogDir (sing-box pool log in $VpnDir\state\sing-box.log)." -ForegroundColor Green
} finally {
  Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
