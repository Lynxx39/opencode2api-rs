#!/usr/bin/env bash
# Plug-and-play setup helper for opencode2api-rs on Linux (amd64 / arm64).
# Checks dependencies, auto-installs only what is missing (skips if present),
# scaffolds config + proxy scripts, and optionally runs the first proxy harvest.
# Downloads official release archives to a temp dir (never pipes curl | sh).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_SLUG="${OPENCODE2API_REPO:-Lynxx39/opencode2api-rs}"
VPN_DIR="${OPENCODE2API_VPN_DIR:-/opt/opencode2api-vpn}"
CFG_DIR="${OPENCODE2API_CFG_DIR:-/etc/opencode2api}"
BIN_DIR="${OPENCODE2API_BIN_DIR:-/usr/local/bin}"
AUTO_INSTALL="${AUTO_INSTALL:-1}"
FORCE_BUILD="${FORCE_BUILD:-0}"
RUN_FARM="${RUN_FARM:-1}"

SUDO=""
if [ "${EUID:-$(id -u)}" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
fi

if [ ! -d "$BIN_DIR" ]; then
  $SUDO mkdir -p "$BIN_DIR" 2>/dev/null || { BIN_DIR="$HOME/.local/bin"; mkdir -p "$BIN_DIR"; }
fi
if [ ! -w "$BIN_DIR" ] && [ -z "$SUDO" ]; then
  BIN_DIR="$HOME/.local/bin"
  mkdir -p "$BIN_DIR"
fi
export PATH="$BIN_DIR:$PATH"

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64)   ARCH_SB="amd64"; ARCH_BUN="x64" ;;
  aarch64|arm64)  ARCH_SB="arm64"; ARCH_BUN="aarch64" ;;
  *)              ARCH_SB=""; ARCH_BUN="" ;;
esac

TMP_DIR="$(mktemp -d)"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

install_bin() {
  local src="$1" dst="$2"
  $SUDO install -m 0755 "$src" "$dst"
}

pkg_install() {
  local pkgs=("$@")
  [ "${#pkgs[@]}" -eq 0 ] && return 0
  if command -v apt-get >/dev/null 2>&1; then
    $SUDO apt-get update -qq
    $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkgs[@]}"
  elif command -v dnf >/dev/null 2>&1; then
    $SUDO dnf install -y -q "${pkgs[@]}"
  elif command -v yum >/dev/null 2>&1; then
    $SUDO yum install -y -q "${pkgs[@]}"
  elif command -v apk >/dev/null 2>&1; then
    $SUDO apk add --no-cache "${pkgs[@]}"
  else
    echo "ERROR: No supported package manager found. Please install: ${pkgs[*]}"
    return 1
  fi
}

echo "=== [1/4] Checking & installing missing dependencies ==="

# 1a. Base utilities (python3, curl, tar, unzip, ca-certificates)
MISSING_PKGS=()
command -v python3 >/dev/null 2>&1 || MISSING_PKGS+=(python3)
command -v curl    >/dev/null 2>&1 || MISSING_PKGS+=(curl)
command -v tar     >/dev/null 2>&1 || MISSING_PKGS+=(tar)
command -v unzip   >/dev/null 2>&1 || MISSING_PKGS+=(unzip)

if [ "${#MISSING_PKGS[@]}" -eq 0 ]; then
  echo "  [OK] base tools present (python3, curl, tar, unzip)"
elif [ "$AUTO_INSTALL" = "1" ]; then
  echo "  [INSTALL] base tools: ${MISSING_PKGS[*]}"
  pkg_install "${MISSING_PKGS[@]}"
else
  echo "  [MISSING] base tools: ${MISSING_PKGS[*]} (AUTO_INSTALL=0)"
  exit 1
fi

# 1b. Bun (required for bun_tls_relay.js TLS JA4 fingerprint)
if command -v bun >/dev/null 2>&1; then
  echo "  [OK] bun present ($(bun --version))"
elif [ "$AUTO_INSTALL" = "1" ] && [ -n "$ARCH_BUN" ]; then
  echo "  [INSTALL] bun (official oven-sh/bun release, linux-${ARCH_BUN})"
  BUN_ZIP="$TMP_DIR/bun.zip"
  curl -fsSL "https://github.com/oven-sh/bun/releases/latest/download/bun-linux-${ARCH_BUN}.zip" -o "$BUN_ZIP"
  unzip -qo "$BUN_ZIP" -d "$TMP_DIR/bun"
  install_bin "$TMP_DIR/bun/bun-linux-${ARCH_BUN}/bun" "$BIN_DIR/bun"
  echo "  [OK] bun installed ($("$BIN_DIR/bun" --version))"
else
  echo "  [WARN] bun missing (install manually from https://github.com/oven-sh/bun/releases)"
fi

# 1c. sing-box (required for VLESS/VMess/Trojan/SS UDP pool farming)
if command -v sing-box >/dev/null 2>&1; then
  echo "  [OK] sing-box present ($(sing-box version | head -n1))"
elif [ -x "$VPN_DIR/bin/sing-box" ]; then
  echo "  [OK] sing-box present ($VPN_DIR/bin/sing-box)"
elif [ "$AUTO_INSTALL" = "1" ] && [ -n "$ARCH_SB" ]; then
  echo "  [INSTALL] sing-box (official SagerNet/sing-box release, linux-${ARCH_SB})"
  SB_VER="$(curl -fsSL "https://api.github.com/repos/SagerNet/sing-box/releases/latest" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"].lstrip("v"))')"
  SB_TGZ="$TMP_DIR/sing-box.tar.gz"
  curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v${SB_VER}/sing-box-${SB_VER}-linux-${ARCH_SB}.tar.gz" -o "$SB_TGZ"
  tar -xzf "$SB_TGZ" -C "$TMP_DIR"
  $SUDO mkdir -p "$VPN_DIR/bin"
  install_bin "$TMP_DIR/sing-box-${SB_VER}-linux-${ARCH_SB}/sing-box" "$VPN_DIR/bin/sing-box"
  $SUDO ln -sf "$VPN_DIR/bin/sing-box" "$BIN_DIR/sing-box"
  echo "  [OK] sing-box v${SB_VER} installed -> $BIN_DIR/sing-box"
else
  echo "  [WARN] sing-box missing (install manually from https://github.com/SagerNet/sing-box/releases)"
fi

# 1d. opencode2api-rs binary
if command -v opencode2api-rs >/dev/null 2>&1 && [ "$FORCE_BUILD" != "1" ]; then
  echo "  [OK] opencode2api-rs present ($(command -v opencode2api-rs))"
elif [ "$AUTO_INSTALL" = "1" ]; then
  INSTALLED_BIN=0
  if [ "$FORCE_BUILD" != "1" ] && [ "$ARCH_SB" = "arm64" ]; then
    echo "  [INSTALL] opencode2api-rs (prebuilt aarch64-musl from ${REPO_SLUG})"
    REL_BASE="https://github.com/${REPO_SLUG}/releases/latest/download"
    if curl -fsSL "${REL_BASE}/opencode2api-rs-aarch64-musl" -o "$TMP_DIR/opencode2api-rs" \
       && curl -fsSL "${REL_BASE}/SHA256SUMS.txt" -o "$TMP_DIR/SHA256SUMS.txt"; then
      EXPECTED="$(grep 'opencode2api-rs-aarch64-musl' "$TMP_DIR/SHA256SUMS.txt" | awk '{print $1}' | head -n1)"
      if [ -n "$EXPECTED" ] && command -v sha256sum >/dev/null 2>&1; then
        ACTUAL="$(sha256sum "$TMP_DIR/opencode2api-rs" | awk '{print $1}')"
        if [ "$ACTUAL" != "$EXPECTED" ]; then
          echo "  [ERROR] SHA256 mismatch for opencode2api-rs-aarch64-musl!"
          exit 1
        fi
        echo "  [OK] SHA256 verified"
      fi
      install_bin "$TMP_DIR/opencode2api-rs" "$BIN_DIR/opencode2api-rs"
      INSTALLED_BIN=1
      echo "  [OK] opencode2api-rs installed -> $BIN_DIR/opencode2api-rs"
    else
      echo "  [WARN] Prebuilt download failed; falling back to source build."
    fi
  fi

  if [ "$INSTALLED_BIN" -eq 0 ]; then
    if ! command -v cargo >/dev/null 2>&1; then
      echo "  [INSTALL] cargo + rustc (for building opencode2api-rs from source)"
      pkg_install cargo rustc gcc pkg-config || {
        echo "  [WARN] Could not install cargo/rustc automatically; build manually with: cargo build --release"
      }
    fi
    if command -v cargo >/dev/null 2>&1 && [ -f "$REPO_DIR/Cargo.toml" ]; then
      echo "  [BUILD] cargo build --release (this may take a few minutes)"
      cargo build --release --manifest-path "$REPO_DIR/Cargo.toml"
      install_bin "$REPO_DIR/target/release/opencode2api-rs" "$BIN_DIR/opencode2api-rs"
      echo "  [OK] opencode2api-rs built & installed -> $BIN_DIR/opencode2api-rs"
    fi
  fi
else
  echo "  [WARN] opencode2api-rs missing (AUTO_INSTALL=0)"
fi

echo "=== [2/4] Preparing directories & config ==="
$SUDO mkdir -p "$VPN_DIR/configs" "$VPN_DIR/state" "$CFG_DIR"
$SUDO cp -f "$REPO_DIR/scripts/harvest_v2ray.py" "$VPN_DIR/harvest_v2ray.py"
$SUDO cp -f "$REPO_DIR/scripts/refresh_vless_pool.py" "$VPN_DIR/refresh_vless_pool.py"
$SUDO cp -f "$REPO_DIR/scripts/rescan_udp_proxies.py" "$VPN_DIR/rescan_udp_proxies.py"
$SUDO chmod +x "$VPN_DIR/harvest_v2ray.py" "$VPN_DIR/refresh_vless_pool.py" "$VPN_DIR/rescan_udp_proxies.py"

if [ ! -f "$CFG_DIR/config.rs.json" ]; then
  $SUDO cp "$REPO_DIR/config.example.json" "$CFG_DIR/config.rs.json"
  GEN_KEY="sk-oc2rs-$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
  $SUDO python3 - "$CFG_DIR/config.rs.json" "$GEN_KEY" "$CFG_DIR" <<'PY'
import json, sys
p, key, cfg_dir = sys.argv[1], sys.argv[2], sys.argv[3]
c = json.load(open(p, "r", encoding="utf-8"))
c["server_keys"] = [key]
c.setdefault("warp", {})["register_proxy_file"] = f"{cfg_dir}/vless_proxies.txt"
c.setdefault("warp", {})["udp_proxy_file"] = f"{cfg_dir}/udp_proxies.txt"
with open(p, "w", encoding="utf-8", newline="\n") as f:
    json.dump(c, f, indent=2)
    f.write("\n")
print(f"Created {p} with generated server key: {key}")
PY
  $SUDO chmod 600 "$CFG_DIR/config.rs.json"
else
  echo "  [OK] Keeping existing $CFG_DIR/config.rs.json"
fi

echo "=== [3/4] Optional proxy harvest ==="
if [ "$RUN_FARM" = "1" ]; then
  OPENCODE2API_VPN_DIR="$VPN_DIR" python3 "$VPN_DIR/harvest_v2ray.py" fetch
  OPENCODE2API_VPN_DIR="$VPN_DIR" PROXY_FILE="$CFG_DIR/vless_proxies.txt" UDP_FILE="$CFG_DIR/udp_proxies.txt" \
    python3 "$VPN_DIR/refresh_vless_pool.py" --no-fetch
else
  echo "  [SKIP] RUN_FARM=0 set; skipping initial proxy harvest."
fi

echo "=== [4/4] Done — next steps ==="
ACTIVE_KEY="$(python3 -c 'import json; c=json.load(open("'"$CFG_DIR"'/config.rs.json")); print((c.get("server_keys") or ["<YOUR_SERVER_KEY>"])[0])' 2>/dev/null || echo '<YOUR_SERVER_KEY>')"
cat <<EOF
1. Start the loopback Bun TLS relay:
     bun $REPO_DIR/bun_tls_relay.js
2. Start opencode2api-rs:
     opencode2api-rs --config $CFG_DIR/config.rs.json
3. Add this provider to OpenCode (~/.config/opencode/opencode.jsonc) — no 9Router needed:
     {
       "provider": {
         "opencode2api-rs": {
           "name": "opencode2api-rs",
           "dynamic": true,
           "options": {
             "baseURL": "http://127.0.0.1:20129/v1",
             "apiKey": "$ACTIVE_KEY"
           }
         }
       }
     }
   (Or copy $REPO_DIR/opencode-plugin/ into ~/.config/opencode/plugins/opencode2api-rs/ with OPENCODE2API_KEY=$ACTIVE_KEY)
4. Recommended Linux sysctl (prevent ephemeral port collisions with sing-box 10811-20250):
     echo -e "net.ipv4.ip_local_port_range = 21000 65535\nnet.ipv4.ip_local_reserved_ports = 10811-20250" | sudo tee /etc/sysctl.d/99-opencode2api-ports.conf
     sudo sysctl --system
5. Optional auto-refresh timers:
     - Every 2h (zero-restart UDP rescan): python3 $VPN_DIR/rescan_udp_proxies.py --input $CFG_DIR/vless_proxies.txt --output $CFG_DIR/udp_proxies.txt
     - Every 6h (full proxy refresh):      OPENCODE2API_VPN_DIR=$VPN_DIR python3 $VPN_DIR/refresh_vless_pool.py
EOF
