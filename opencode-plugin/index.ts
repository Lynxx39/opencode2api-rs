// OpenCode plugin for opencode2api-rs (OpenCode 2.x compatible, zero dependencies).
// Install by copying this directory to:
//   Linux/macOS: ~/.config/opencode/plugins/opencode2api-rs/
//   Windows:     %USERPROFILE%\.config\opencode\plugins\opencode2api-rs\
// Configure via environment variables:
//   OPENCODE2API_URL  (default: http://127.0.0.1:20129)
//   OPENCODE2API_KEY  (optional bearer token for /v1/models)

const DEFAULT_BASE_URL = "http://127.0.0.1:20129"
const TIMEOUT_MS = 5000

function getBaseUrl(): string {
  const raw = (process.env.OPENCODE2API_URL || DEFAULT_BASE_URL).trim()
  return raw.replace(/\/+$/, "").replace(/\/v1$/, "")
}

function getAuthHeaders(): Record<string, string> {
  const key = (process.env.OPENCODE2API_KEY || "").trim()
  return key ? { Authorization: `Bearer ${key}` } : {}
}

async function fetchJson(url: string, headers: Record<string, string> = {}): Promise<any> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS)
  try {
    const resp = await fetch(url, {
      method: "GET",
      headers,
      signal: controller.signal,
    })
    const text = await resp.text()
    let data: any = null
    try {
      data = JSON.parse(text)
    } catch {
      data = text
    }
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}: ${typeof data === "string" ? data.slice(0, 200) : JSON.stringify(data).slice(0, 200)}`)
    }
    return data
  } finally {
    clearTimeout(timer)
  }
}

async function getGatewayStatus(baseUrl: string): Promise<string> {
  const hz = await fetchJson(`${baseUrl}/healthz`)
  const warp = hz?.warp ?? {}
  const lines = [
    `opencode2api-rs @ ${baseUrl}`,
    `status: ${hz?.status ?? "unknown"} (ready=${Boolean(hz?.ready)}, uptime=${hz?.uptime_seconds ?? 0}s)`,
    `models_cached: ${hz?.models_cached ?? 0}`,
    `requests: ${hz?.active_requests ?? 0}/${hz?.max_concurrent_requests ?? 0} active | uploads: ${hz?.active_uploads ?? 0}/${hz?.max_concurrent_uploads ?? 0}`,
    `egress_proxies: ${hz?.egress_proxies_loaded ?? 0} loaded (${hz?.egress_proxies_cooling ?? 0} cooling)`,
    `warp_pool: ${warp?.active ?? 0}/${warp?.size ?? 0} active (${warp?.cooling ?? 0} cooling, udp=${warp?.udp_proxies_loaded ?? 0}, stack=${warp?.stack ?? "-"})`,
    `transport_mode: ${warp?.transport_mode ?? "-"}`,
  ]
  return lines.join("\n")
}

async function getGatewayModels(baseUrl: string): Promise<string> {
  const res = await fetchJson(`${baseUrl}/v1/models`, getAuthHeaders())
  const items = Array.isArray(res?.data) ? res.data : []
  if (items.length === 0) {
    return `No models returned from ${baseUrl}/v1/models`
  }
  const ids = items.map((m: any) => `- ${m?.id ?? "unknown"}`)
  return `Models from ${baseUrl}/v1/models (${ids.length}):\n${ids.join("\n")}`
}

function buildTools() {
  return {
    opencode2api_status: {
      description: "Check live health, WARP pool exits, and concurrency of the opencode2api-rs gateway.",
      parameters: { type: "object", properties: {} },
      async execute() {
        const baseUrl = getBaseUrl()
        try {
          return await getGatewayStatus(baseUrl)
        } catch (err: any) {
          return `Failed to reach ${baseUrl}/healthz: ${err?.message ?? String(err)}`
        }
      },
    },
    opencode2api_models: {
      description: "List available models served by the configured opencode2api-rs gateway.",
      parameters: { type: "object", properties: {} },
      async execute() {
        const baseUrl = getBaseUrl()
        try {
          return await getGatewayModels(baseUrl)
        } catch (err: any) {
          return `Failed to query ${baseUrl}/v1/models: ${err?.message ?? String(err)}`
        }
      },
    },
  }
}

const Opencode2ApiPlugin = {
  id: "opencode2api-rs",

  // OpenCode 2.x entrypoint
  async setup(ctx: any) {
    // Auto-register the custom provider in-memory if OpenCode exposes config.transform
    // and the user has not already defined an "opencode2api-rs" provider.
    if (typeof ctx?.config?.transform === "function") {
      const baseUrl = getBaseUrl()
      const apiKey = (process.env.OPENCODE2API_KEY || "").trim()
      await ctx.config.transform((config: any) => {
        if (!config || typeof config !== "object") return
        config.provider = config.provider || {}
        if (!config.provider["opencode2api-rs"]) {
          const options: Record<string, any> = {
            baseURL: `${baseUrl}/v1`,
          }
          if (apiKey) options.apiKey = apiKey
          config.provider["opencode2api-rs"] = {
            name: "opencode2api-rs",
            dynamic: true,
            options,
          }
        }
      })
    }

    const tools = buildTools()
    if (typeof ctx?.tool?.register === "function") {
      for (const [name, def] of Object.entries(tools)) {
        await ctx.tool.register(name, def)
      }
    }
    return { tool: tools }
  },

  // OpenCode 1.x compatibility entrypoint
  async server() {
    return { tool: buildTools() }
  },
}

export default Opencode2ApiPlugin
export { Opencode2ApiPlugin }
