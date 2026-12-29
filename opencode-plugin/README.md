# OpenCode Plugin for `opencode2api-rs`

Lightweight, zero-dependency plugin for OpenCode (2.x and 1.x compatible) that adds two helper tools:

- **`opencode2api_status`** — checks `GET <url>/healthz` (status, uptime, active/cooling WARP exits, egress proxy counts, active requests/uploads).
- **`opencode2api_models`** — lists available models from `GET <url>/v1/models`.

## Install

Copy this folder into your global OpenCode plugins directory:

- **Windows (PowerShell):**
  ```powershell
  Copy-Item -Recurse -Force ".\opencode-plugin" "$env:USERPROFILE\.config\opencode\plugins\opencode2api-rs"
  ```
- **Linux / macOS:**
  ```bash
  cp -r ./opencode-plugin ~/.config/opencode/plugins/opencode2api-rs
  ```

## Environment Variables (Optional)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `OPENCODE2API_URL` | `http://127.0.0.1:20129` | Base URL of your `opencode2api-rs` instance (LAN or local). |
| `OPENCODE2API_KEY` | *(empty)* | Bearer token sent to `/v1/models` when `server_keys` is set. |

## Provider Configuration (`opencode.jsonc`)

```jsonc
{
  "provider": {
    "opencode2api-rs": {
      "name": "opencode2api-rs",
      "dynamic": true,
      "options": {
        "baseURL": "http://127.0.0.1:20129/v1",
        "apiKey": "<YOUR_SERVER_KEY>"
      }
    }
  }
}
```

Restart OpenCode after copying the plugin.
