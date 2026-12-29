// Loopback-only Bun 1.4.x fetch relay for opencode2api-rs.
// Preserves Bun's exact native BoringSSL JA4 (t13d1713h1_5b57614c22b0_6a3d802a7139)
// by forwarding strictly to https://opencode.ai via http://127.0.0.1:<warp_port>
// (HTTP CONNECT served directly by opencode2api-rs's WireGuard tunnel listener).

const LISTEN_HOST = "127.0.0.1";
const LISTEN_PORT = Number(process.env.BUN_RELAY_PORT || 20141);
const UPSTREAM_ORIGIN = "https://opencode.ai";

Bun.serve({
  hostname: LISTEN_HOST,
  port: LISTEN_PORT,
  idleTimeout: 240,
  async fetch(req) {
    const u = new URL(req.url);
    if (u.pathname === "/healthz") {
      return Response.json({ status: "ok", bun: Bun.version });
    }
    if (!u.pathname.startsWith("/inference/") && !u.pathname.startsWith("/zen/")) {
      return new Response("forbidden path", { status: 403 });
    }
    const portHdr = req.headers.get("x-warp-socks-port");
    const direct = req.headers.get("x-relay-direct") === "1";
    const proxyPort = portHdr ? Number(portHdr) : 0;
    if (!direct && (!Number.isInteger(proxyPort) || proxyPort < 1 || proxyPort > 65535)) {
      return new Response("missing or invalid x-warp-socks-port", { status: 400 });
    }

    const fwdHeaders = {};
    for (const [k, v] of req.headers.entries()) {
      const lk = k.toLowerCase();
      if (
        lk === "host" ||
        lk === "content-length" ||
        lk === "connection" ||
        lk === "transfer-encoding" ||
        lk === "x-warp-socks-port" ||
        lk === "x-relay-direct" ||
        lk === "accept-encoding"
      ) {
        continue;
      }
      fwdHeaders[k] = v;
    }

    const hasBody = req.method !== "GET" && req.method !== "HEAD";
    const targetUrl = UPSTREAM_ORIGIN + u.pathname + u.search;
    const opts = {
      method: req.method,
      headers: fwdHeaders,
      body: hasBody ? req.body : undefined,
      redirect: "manual",
      signal: req.signal,
    };
    if (hasBody) {
      // Stream request bodies without buffering full 2-3 MB payloads in RAM.
      opts.duplex = "half";
    }
    if (!direct) {
      opts.proxy = `http://127.0.0.1:${proxyPort}`;
    }

    try {
      const resp = await fetch(targetUrl, opts);
      const outHeaders = new Headers();
      const ct = resp.headers.get("content-type");
      if (ct) outHeaders.set("content-type", ct);
      const cc = resp.headers.get("cache-control");
      if (cc) outHeaders.set("cache-control", cc);
      return new Response(resp.body, { status: resp.status, headers: outHeaders });
    } catch (e) {
      const msg = String(e?.message || e);
      if (e?.name !== "AbortError") {
        console.error(`relay 502 port=${proxyPort} path=${u.pathname}: ${msg.slice(0, 200)}`);
      }
      return Response.json({ error: msg }, { status: 502 });
    }
  },
});

console.log(`bun-tls-relay (native fetch JA4) listening on http://${LISTEN_HOST}:${LISTEN_PORT} (bun ${Bun.version})`);
