# opencode2api-rs (opencode2api-rust)

Low-memory Rust rewrite of `opencode2api`: an OpenAI- and Anthropic-compatible local API gateway for `https://opencode.ai/inference` free-tier models, built to run reliably on constrained ARM64 devices (e.g. Debian STB with 1.8 GiB RAM).

## What It Does

- Exposes OpenAI/Anthropic-compatible endpoints locally:
  - `POST /v1/chat/completions`
  - `POST /v1/messages`
  - `POST /v1/responses`
  - `GET /v1/models` (polls upstream `models.refresh_seconds`, optional `free_only`)
  - `GET /healthz` (aggregate health and WARP pool counters)
- Manages up to **512** per-exit Cloudflare WARP IPv6 userspace tunnels (`boringtun` + `smoltcp`) routed through SOCKS5 `UDP ASSOCIATE` relays (`udp_proxy_file`), deduplicating exits by **probed public egress `/64`**.
- Uses **RAII exclusive UDP proxy leasing** (`UdpLease`) and **reference-counted draining** (`InFlightGuard`) so concurrent refill workers do not fight over the same relay node and in-flight SSE streams are not cut mid-response on `429` eviction.
- Applies bounded TCP backpressure (`mpsc::channel(16)` x 16 KiB = 256 KiB per connection) in the userspace tunnel instead of dropping large coding prompts mid-upload (HTTP body limit is **16 MiB**).
- Pairs with `bun_tls_relay.js` (loopback-only Bun `fetch()` relay) to preserve Bun's native TLS JA4 fingerprint when forwarding to `https://opencode.ai/inference/` or `/zen/`.
- Automatically injects OpenCode v2 canonical headers/prompt and merges any missing official v2 tool definitions when callers supply custom tools, while preserving `tool_calls` when collapsing SSE streams for `stream: false`.
- Retries and cools exits automatically on `429 FreeUsageLimitError`, `5xx`, and geo-block `RegionError` (`not available in your country`).

## Architecture

```text
Client (OpenCode PC / router9-lite / SDK)
   |
   v
opencode2api-rs (127.0.0.1:20129)
   |-- WARP pool (boringtun + smoltcp, up to 512 exits via SOCKS5 UDP relay)
   |-- bun_tls_relay.js (127.0.0.1:20141, loopback-only Bun fetch JA4 relay)
   v
https://opencode.ai/inference/...
```

## Memory & Footprint Comparison

Measured live on the same **Armbian Debian 12 STB** (`aarch64`, 4x Cortex-A53, 1.8 GiB RAM, `pool_size: 512`):

| Metric | Previous Go build (`opencode2api`, `PID 1850`) | `opencode2api-rs` (this repo) |
| :--- | :--- | :--- |
| **Runtime** | Go 1.24+ (GC runtime, `GOMEMLIMIT=420MiB`) | Rust (`musl` static, no GC, LTO + stripped) |
| **Binary size** | **`13 MB`** (`/usr/local/bin/opencode2api` + embedded WebUI) | **`2.9 MB`** (`2,945,664` B) + `bun_tls_relay.js` (`2.8 KB`) |
| **Embedded WebUI** | Yes | No (headless API gateway + `/healthz`) |
| **In-memory log/metrics buffers** | Up to 10,000 requests / 20,000 logs in RAM | None (logs stream to stdout/journald) |
| **Max request body** | 32 MiB | 16 MiB (with bounded 256 KiB/conn tunnel backpressure) |
| **Measured RAM (startup / early)** | **`~129 MB` RSS** (early startup, `88.9%` CPU) | **`~6.1 MB`** (0 tunnels, `MemoryCurrent=6,406,144` B) |
| **Measured RAM (under load)** | **`~367 MB` RSS** (`131%` CPU, STB avail `460 MiB`) | **`~133 MB`** (**507/512** active WARP tunnels, 6 req / 5 uploads) |
| **Companion `bun-tls-relay` RAM** | Not used (single process) | **`~54 MB`** (`MemoryCurrent=56,836,096` B, `TasksCurrent=6`) |
| **Combined total** | **`~367 MB`** | **`~187 MB`** (STB avail **`~721–737 MiB`**) |

> On the same 1.8 GiB STB, switching from the Go build (`~367 MB` RSS) to `opencode2api-rs` (`~133 MB` at 507/512 tunnels, or `~187 MB` combined with the loopback Bun TLS relay) cut RAM usage roughly in half and left ~260 MiB more free memory for other services.

## Key Advantages Over Upstream Go

- **~2x–2.7x lower RAM under heavy WARP pool load:** `~133 MB` (`~187 MB` with Bun relay) vs `~367 MB` RSS measured on the same STB.
- **No GC pauses or in-memory log bloat:** logs stream directly to stdout/`journald` instead of keeping 10K/20K entries in RAM.
- **Safe tunnel draining on `429`:** `InFlightGuard` keeps exits alive until active SSE streams finish, while `UdpLease` stops refill workers from fighting over the same relay node.
- **Faster recovery & fewer dropped streams:** 15s WireGuard keepalive, healthy-exit-first routing, `429` refill jitter coalescing, and automatic retry before the first SSE chunk.

## Quick Start

### 0. One-Command Setup (Recommended)

```bash
git clone https://github.com/Lynxx39/opencode2api-rs.git
cd opencode2api-rs
bash scripts/setup.sh
```

`setup.sh` checks `python3`, `curl`, `tar`, `unzip`, `bun`, `sing-box`, and `opencode2api-rs` (auto-installs missing ones, skips existing ones, SHA256-verifies the prebuilt ARM64 binary), generates `/etc/opencode2api/config.rs.json` with a random `server_keys` token, and runs the initial proxy harvest (`RUN_FARM=1` by default). Use `RUN_FARM=0` to skip harvesting, `AUTO_INSTALL=0` for check-only mode, or `FORCE_BUILD=1` to compile from source.

### 1. Configuration

Copy `config.example.json` to `config.rs.json` and edit it:

- `listen`: Bind address (defaults to `127.0.0.1:20129`). Binding non-loopback with empty `server_keys` fails closed.
- `server_keys`: Allowed bearer/`x-api-key` tokens.
- `warp.enabled`: Enable the userspace WARP pool.
- `warp.pool_size` / `warp.preload_cap`: Target/preloaded tunnel count (1..512).
- `warp.max_refill_workers`: Concurrent registration/probe workers (default `8`, max `32`).
- `warp.register_proxy_file`: Newline-delimited `host:port` SOCKS5 proxies for Cloudflare `/reg`.
- `warp.udp_proxy_file`: Newline-delimited `host:port` SOCKS5 proxies supporting `UDP ASSOCIATE` for WireGuard tunnels.
- `warp.bun_relay_url`: Loopback URL of `bun_tls_relay.js` (e.g. `http://127.0.0.1:20141`).
- `performance.attempt_timeout_seconds`: Caps per-attempt header wait (scaled `25s` for `<256 KiB` bodies, `45s` for `>=256 KiB` bodies).
- `performance.first_event_timeout_seconds`: Max wait for the first non-empty SSE chunk (default `60s`, clamped `15..=300`); retries on the next exit transparently if stalled.
- `performance.stream_idle_timeout_seconds`: Max silence gap between SSE chunks (default `120s`, clamped `15..=600`).
- `performance.stream_max_seconds`: Hard total wall-clock cap per stream (default `300s`, `0` to disable, else clamped `30..=1800`).
- `performance.max_concurrent_requests`: Admission cap for concurrent active requests/streams (default `64`, clamped `1..=256`); excess receives `503` + `Retry-After: 2`.
- `performance.max_concurrent_uploads`: Caps simultaneous JSON DOM parses and upstream body uploads (default `16`, clamped `1..=64`); released as soon as upstream headers arrive so all active sessions continue streaming in parallel.
- `reasoning.effort` / `reasoning.effort_by_model`: Default `reasoning_effort` injected when omitted.

### 2. Run

```bash
# Start loopback Bun TLS relay
bun bun_tls_relay.js

# Start Rust gateway
./opencode2api-rs --config /etc/opencode2api/config.rs.json
```

### 3. Build for ARM64 Linux (`aarch64-unknown-linux-musl`)

Example cross-compile on Windows using Zig as C compiler/linker wrapper:

```powershell
$env:RUSTFLAGS = "-C link-self-contained=no"
$env:CC_aarch64_unknown_linux_musl = "<path-to-zig-aarch64-cc.cmd>"
$env:AR_aarch64_unknown_linux_musl = "<path-to-zig-ar.cmd>"
$env:CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER = "<path-to-zig-aarch64-cc.cmd>"
cargo build --release --target aarch64-unknown-linux-musl
```

On Linux (`aarch64`), a standard `cargo build --release` works directly.

### 4. Plug-and-Play Proxy Farming (`scripts/`)

`opencode2api-rs` comes with the full proxy-farming pipeline in [`scripts/`](scripts/) so new users can go from zero to a working WARP + SOCKS5 UDP pool:

1. **`scripts/setup.sh`** — checks `python3`, `curl`, `tar`, `unzip`, `bun`, `sing-box`, and `opencode2api-rs`. **Skips anything already installed** and auto-installs missing dependencies from official packages/releases (verified via SHA256 for prebuilt `aarch64-musl`, with no `curl | sh`), scaffolds `/opt/opencode2api-vpn` & `/etc/opencode2api/config.rs.json` (auto-generates a random `server_keys` token if missing), and runs the first proxy harvest automatically (`RUN_FARM=1` by default; pass `RUN_FARM=0` to skip). Set `AUTO_INSTALL=0` for check-only mode or `FORCE_BUILD=1` to build from source instead of downloading the prebuilt binary.
2. **`scripts/harvest_v2ray.py`** — fetches public VLESS/VMess/Trojan/SS subscription lists into `configs/outbounds.json` (override sources anytime via `SUB_SOURCES_FILE`).
3. **`scripts/refresh_vless_pool.py`** — validates candidates in batches (`sing-box check` with binary-split), filters non-global IPs (anti-SSRF), probes real SOCKS5 `UDP ASSOCIATE` + DNS (`1.1.1.1:53` with `txid`/`QR=1` check), prioritizes unique server IPs for `/64` diversity, and atomically swaps `vless_pool.json`, `vless_proxies.txt`, and `udp_proxies.txt`.
4. **`scripts/rescan_udp_proxies.py`** — fast zero-downtime UDP+DNS rescan sorted by RTT (`opencode2api-rs` hot-reloads `udp_proxies.txt` by `mtime` with no restart).

```bash
# One-command setup + auto-install deps + first proxy harvest
bash scripts/setup.sh

# Optional: skip initial proxy harvest
RUN_FARM=0 bash scripts/setup.sh

# Or run each step manually:
OPENCODE2API_VPN_DIR=/opt/opencode2api-vpn python3 scripts/harvest_v2ray.py fetch
OPENCODE2API_VPN_DIR=/opt/opencode2api-vpn python3 scripts/refresh_vless_pool.py --no-fetch
python3 scripts/rescan_udp_proxies.py \
  --input /etc/opencode2api/vless_proxies.txt \
  --output /etc/opencode2api/udp_proxies.txt
```

> Tip: On Linux, reserve the `sing-box` listener port range so kernel ephemeral ports never collide with it:
> ```bash
> echo -e "net.ipv4.ip_local_port_range = 21000 65535\nnet.ipv4.ip_local_reserved_ports = 10811-20250" | sudo tee /etc/sysctl.d/99-opencode2api-ports.conf
> sudo sysctl --system
> ```

All script paths are configurable via env vars (`OPENCODE2API_VPN_DIR`, `SING_BOX_BIN`, `PROXY_FILE`, `UDP_FILE`, `VLESS_POOL_SERVICE`, `LAN_BIND_IP`, `SUB_SOURCES_FILE`).

### 5. systemd Notes

Set `LimitNOFILE=65535` on `opencode2api-rs.service` (and `LimitNOFILE=8192` on `bun-tls-relay.service`). Each active WARP exit holds local sockets and a SOCKS5 UDP relay control stream; the default `1024` FD limit will exhaust quickly at `pool_size: 512`.

```ini
[Service]
ExecStart=/usr/local/bin/opencode2api-rs --config /etc/opencode2api/config.rs.json
LimitNOFILE=65535
MemoryHigh=300M
MemoryMax=450M
Restart=always
```

## OpenCode Plugin

A zero-dependency OpenCode plugin (compatible with OpenCode 2.x and 1.x) is included in [`opencode-plugin/`](opencode-plugin/) and attached to GitHub Releases as `opencode-plugin.zip`:

- **`opencode2api_status`** — queries `GET <url>/healthz` (status, uptime, active/cooling WARP exits, egress proxy counts, active requests/uploads).
- **`opencode2api_models`** — lists available models from `GET <url>/v1/models` (uses `OPENCODE2API_KEY` if set).
- **Auto provider registration (OpenCode 2.x):** if `ctx.config.transform` is available, automatically registers the `opencode2api-rs` dynamic provider (`baseURL: <url>/v1`) without overwriting any existing entry in `opencode.jsonc`.

Install (no background loops or startup network calls):

```powershell
# Windows (PowerShell)
Copy-Item -Recurse -Force ".\opencode-plugin" "$env:USERPROFILE\.config\opencode\plugins\opencode2api-rs"
```

```bash
# Linux / macOS
cp -r ./opencode-plugin ~/.config/opencode/plugins/opencode2api-rs
```

Set `OPENCODE2API_URL` (default `http://127.0.0.1:20129`) and optional `OPENCODE2API_KEY`, then restart OpenCode. See [`opencode-plugin/README.md`](opencode-plugin/README.md) for the `opencode.jsonc` provider snippet.

## API Usage

```bash
curl http://127.0.0.1:20129/healthz

curl http://127.0.0.1:20129/v1/chat/completions \
  -H "Authorization: Bearer <YOUR_SERVER_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "deepseek-v4.1-flash-free",
    "stream": true,
    "messages": [{"role": "user", "content": "Hello"}]
  }'
```

## Troubleshooting

- **`429 FreeUsageLimitError`**: Triggered by an exhausted `/64` exit, non-canonical session ID, non-Bun TLS fingerprint (ensure `bun_tls_relay.js` is running and `warp.bun_relay_url` is set), or missing official v2 tool names (auto-merged by `gateway.rs`).
- **`RegionError: This model is not available in your country`**: Some public UDP relays exit in geo-blocked regions; `opencode2api-rs` cools those exits and retries automatically.
- **`ECONNRESET` on large prompts**: Fixed by replacing the old 512 KiB pending buffer drop with bounded channel backpressure (`mpsc::channel(16)`). Upstream model token limits still apply (`HTTP 400 context_length_exceeded`).
- **`os error 24` (Too many open files)**: Raise `LimitNOFILE=65535` in systemd.

## Security Notes

- Never commit real `server_keys`, `zen_keys`, `go_keys`, or private proxy lists (`vless_proxies.txt`, `udp_proxies.txt`).
- Keep `opencode2api-rs` and `bun_tls_relay.js` bound to loopback (`127.0.0.1`) unless protected by strong `server_keys` and an authenticating reverse proxy.
- `bun_tls_relay.js` strictly restricts forwarding to `https://opencode.ai/inference/` and `/zen/`.

## License & Credits

Licensed under the [GNU General Public License v3.0 (GPL-3.0)](LICENSE).

Inspired by and ported in Rust from the Go project [jasonxu114514/opencode2api](https://github.com/jasonxu114514/opencode2api) (GPL-3.0).
