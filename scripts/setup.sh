#!/usr/bin/env bash
# Plug-and-play setup helper for opencode2api-rs on Linux.
# Does NOT install arbitrary remote scripts; checks prerequisites, scaffolds
# config directories, copies scripts, and optionally runs the first proxy harvest.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VPN_DIR="${OPENCODE2API_VPN_DIR:-/opt/opencode2api-vpn}"
CFG_DIR="${OPENCODE2API_CFG_DIR:-/etc/opencode2api}"
RUN_FARM="${RUN_FARM:-0}"

echo "=== [1/4] Checking prerequisites ==="
for cmd in python3; do
  command -v "$cmd" >/dev/null || { echo "Missing required command: $cmd"; exit 1; }
done
if ! command -v bun >/dev/null; then
  echo "WARNING: 'bun' not found in PATH. Required for bun_tls_relay.js (TLS JA4 fingerprint)."
fi
if ! command -v sing-box >/dev/null && [ ! -x "$VPN_DIR/bin/sing-box" ]; then
  echo "WARNING: 'sing-box' not found. Install sing-box to use auto VLESS/UDP pool farming."
fi

echo "=== [2/4] Preparing directories ==="
mkdir -p "$VPN_DIR/configs" "$VPN_DIR/state" "$CFG_DIR"
cp -f "$REPO_DIR/scripts/harvest_v2ray.py" "$VPN_DIR/harvest_v2ray.py"
cp -f "$REPO_DIR/scripts/refresh_vless_pool.py" "$VPN_DIR/refresh_vless_pool.py"
cp -f "$REPO_DIR/scripts/rescan_udp_proxies.py" "$VPN_DIR/rescan_udp_proxies.py"
chmod +x "$VPN_DIR/harvest_v2ray.py" "$VPN_DIR/refresh_vless_pool.py" "$VPN_DIR/rescan_udp_proxies.py"

if [ ! -f "$CFG_DIR/config.rs.json" ]; then
  cp "$REPO_DIR/config.example.json" "$CFG_DIR/config.rs.json"
  GEN_KEY="sk-oc2rs-$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
  python3 - "$CFG_DIR/config.rs.json" "$GEN_KEY" "$CFG_DIR" <<'PY'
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
  chmod 600 "$CFG_DIR/config.rs.json"
else
  echo "Keeping existing $CFG_DIR/config.rs.json"
fi

echo "=== [3/4] Optional proxy harvest ==="
if [ "$RUN_FARM" = "1" ]; then
  OPENCODE2API_VPN_DIR="$VPN_DIR" python3 "$VPN_DIR/harvest_v2ray.py" fetch
  OPENCODE2API_VPN_DIR="$VPN_DIR" PROXY_FILE="$CFG_DIR/vless_proxies.txt" UDP_FILE="$CFG_DIR/udp_proxies.txt" \
    python3 "$VPN_DIR/refresh_vless_pool.py" --no-fetch
else
  echo "Skipped auto-harvest. Run with RUN_FARM=1 bash scripts/setup.sh (after installing sing-box) to farm proxies."
fi

echo "=== [4/4] Next steps ==="
cat <<EOF
1. Start the loopback Bun TLS relay:
     bun $REPO_DIR/bun_tls_relay.js
2. Start opencode2api-rs:
     opencode2api-rs --config $CFG_DIR/config.rs.json
3. Recommended Linux sysctl (prevent ephemeral port collisions with sing-box 10811-20250):
     echo -e "net.ipv4.ip_local_port_range = 21000 65535\nnet.ipv4.ip_local_reserved_ports = 10811-20250" | sudo tee /etc/sysctl.d/99-opencode2api-ports.conf
     sudo sysctl --system
4. Optional auto-refresh timers:
     - Every 2h (zero-restart UDP rescan): python3 $VPN_DIR/rescan_udp_proxies.py --input $CFG_DIR/vless_proxies.txt --output $CFG_DIR/udp_proxies.txt
     - Every 6h (full proxy refresh):      OPENCODE2API_VPN_DIR=$VPN_DIR python3 $VPN_DIR/refresh_vless_pool.py
EOF
