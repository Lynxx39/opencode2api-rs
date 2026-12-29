# opencode2api-rs

Low-memory Rust rewrite of `opencode2api`: a headless OpenAI- and Anthropic-compatible API gateway for `https://opencode.ai/inference` free-tier models, built for constrained ARM64 devices (e.g. 1.8 GiB RAM STB).

## Features

- Endpoints: `/v1/chat/completions`, `/v1/messages`, `/v1/responses`, `/v1/models`, `/healthz`.
- Up to **512** per-exit Cloudflare WARP IPv6 userspace tunnels (`boringtun` + `smoltcp`) via SOCKS5 `UDP ASSOCIATE`, deduplicated by public `/64`.
- `InFlightGuard` draining (no mid-stream cut on `429`), `UdpLease` exclusive relay leasing, 15s keepalive, healthy-exit-first routing, and `429` refill jitter.
- Paired with loopback `bun_tls_relay.js` (`2.8 KB`) to preserve Bun's TLS JA4 fingerprint.
- Auto-merges required OpenCode v2 tools and retries transparently on `429`, `5xx`, and `RegionError` before the first SSE chunk.
- Includes `scripts/` proxy-farming pipeline and a zero-dependency `opencode-plugin/`.

## Go vs Rust (Measured on 1.8 GiB ARM64 STB)

| Metric | Go (`opencode2api`, `PID 1850`) | Rust (`opencode2api-rs`) |
| :--- | :--- | :--- |
| **Binary size** | `13 MB` (+ WebUI) | **`2.9 MB`** + `bun_tls_relay.js` (`2.8 KB`) |
| **In-memory log buffer** | Up to 10K req / 20K logs | None (streams to stdout/`journald`) |
| **Max request body** | 32 MiB | 16 MiB (256 KiB/conn backpressure) |
| **Startup RAM** | `~129 MB` RSS (`88.9%` CPU) | **`~6.1 MB`** (0 tunnels) |
| **Load RAM** | `~367 MB` RSS (`131%` CPU, avail `460 MiB`) | **`~133 MB`** (507/512 WARP tunnels) |
| **Companion `bun-tls-relay`** | Not used (single process) | **`~54 MB`** |
| **Combined total** | **`~367 MB`** | **`~187 MB`** (avail `~721–737 MiB`) |

## Quick Start (No 9Router Needed)

1. **Clone the repo**
   ```bash
   git clone https://github.com/Lynxx39/opencode2api-rs.git
   cd opencode2api-rs
   ```

2. **Run one-command setup**
   ```bash
   bash scripts/setup.sh
   ```
   Auto-checks & installs missing deps (`python3`, `curl`, `tar`, `unzip`, `bun`, `sing-box`, and SHA256-verified `opencode2api-rs` `aarch64-musl` or source build), skips existing ones, creates `/etc/opencode2api/config.rs.json`, and runs the initial proxy harvest (`RUN_FARM=1` default). Flags: `RUN_FARM=0`, `AUTO_INSTALL=0`, `FORCE_BUILD=1`.

3. **Start the gateway (2 processes)**
   ```bash
   bun bun_tls_relay.js
   opencode2api-rs --config /etc/opencode2api/config.rs.json
   ```
   WARP registration and rotation start automatically once running.

4. **Connect OpenCode (choose one)**
   - **Plugin (`opencode-plugin/` or `opencode-plugin.zip` in Releases):** adds `opencode2api_status` & `opencode2api_models` tools and auto-registers the `opencode2api-rs` provider in OpenCode 2.x (`ctx.config.transform`). No background loops or startup calls.
     ```powershell
     # Windows
     Copy-Item -Recurse -Force ".\opencode-plugin" "$env:USERPROFILE\.config\opencode\plugins\opencode2api-rs"
     ```
     ```bash
     # Linux / macOS
     cp -r ./opencode-plugin ~/.config/opencode/plugins/opencode2api-rs
     ```
   - **Manual `opencode.jsonc`:** paste the provider block printed at the end of `setup.sh` (`"baseURL": "http://127.0.0.1:20129/v1"`, `"dynamic": true`).
   - Env vars for the plugin: `OPENCODE2API_URL` (default `http://127.0.0.1:20129`), `OPENCODE2API_KEY` (only needed if `server_keys` is non-empty).

## Key Config & Scripts

- **Auth:** on loopback (`127.0.0.1:20129`), `server_keys: []` allows keyless local use; non-loopback binds (`0.0.0.0` / LAN) fail closed unless `server_keys` is set.
- **Tuning (`config.rs.json`):** `warp.{pool_size,preload_cap,max_refill_workers,bun_relay_url}`, `performance.{attempt_timeout_seconds,first_event_timeout_seconds,stream_idle_timeout_seconds,stream_max_seconds,max_concurrent_requests,max_concurrent_uploads}`.
- **Proxy scripts (`scripts/`):**
  - `harvest_v2ray.py` — pulls public VLESS/VMess/Trojan/SS subscriptions into `configs/outbounds.json` (override with `SUB_SOURCES_FILE`).
  - `refresh_vless_pool.py` — `sing-box check` (binary-split), anti-SSRF `is_global` filter, real `UDP ASSOCIATE` + DNS probe, atomic pool swap.
  - `rescan_udp_proxies.py` — zero-downtime RTT-sorted UDP rescan (hot-reloaded by `mtime`).
- **Linux systemd:** set `LimitNOFILE=65535` (`8192` on `bun-tls-relay`), `MemoryHigh=300M`, `MemoryMax=450M`. Reserve `sing-box` ports:
  ```bash
  echo -e "net.ipv4.ip_local_port_range = 21000 65535\nnet.ipv4.ip_local_reserved_ports = 10811-20250" | sudo tee /etc/sysctl.d/99-opencode2api-ports.conf && sudo sysctl --system
  ```

## API Check & Build

```bash
curl http://127.0.0.1:20129/healthz
```

Build from source on Linux: `cargo build --release` (or cross-compile `aarch64-unknown-linux-musl` using Zig `CC`/`AR`/`LINKER` wrappers with `RUSTFLAGS="-C link-self-contained=no"`).

## Troubleshooting & Security

- `429 FreeUsageLimitError`: ensure `bun_tls_relay.js` is running and `warp.bun_relay_url` is set.
- `RegionError`: geo-blocked relay node; cooled and retried automatically.
- `os error 24`: raise `LimitNOFILE=65535`.
- Never commit `server_keys` or private proxy lists; keep both services on `127.0.0.1` unless protected by strong keys. `bun_tls_relay.js` only forwards to `https://opencode.ai/inference/` and `/zen/`.

## License & Credits

[GPL-3.0](LICENSE). Inspired by and ported in Rust from [jasonxu114514/opencode2api](https://github.com/jasonxu114514/opencode2api) (GPL-3.0).
