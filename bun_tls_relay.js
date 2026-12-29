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
    const noGzip = req.headers.get("x-relay-no-gzip") === "1";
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
        lk === "x-relay-no-gzip" ||
        lk === "accept-encoding"
      ) {
        continue;
      }
      fwdHeaders[k] = v;
    }

    const rawBody = req.method === "GET" || req.method === "HEAD" ? undefined : await req.arrayBuffer();
    const targetUrl = UPSTREAM_ORIGIN + u.pathname + u.search;
    let body = rawBody;
    let usedGzip = false;
    const hasEncoding = Object.keys(fwdHeaders).some((k) => k.toLowerCase() === "content-encoding");
    if (rawBody && !hasEncoding && !noGzip && rawBody.byteLength >= 32768) {
      const gz = Bun.gzipSync(new Uint8Array(rawBody), { level: 1 });
      if (gz.byteLength < rawBody.byteLength) {
        body = gz;
        fwdHeaders["content-encoding"] = "gzip";
        usedGzip = true;
      }
    }
    const opts = {
      method: req.method,
      headers: fwdHeaders,
      body,
      redirect: "manual",
      signal: req.signal,
    };
    if (!direct) {
      opts.proxy = `http://127.0.0.1:${proxyPort}`;
    }

    try {
      let resp = await fetch(targetUrl, opts);
      // Safety fallback: if upstream rejects gzipped request body, retry uncompressed once.
      if (usedGzip && (resp.status === 400 || resp.status === 415 || resp.status === 422)) {
        const plainHeaders = { ...fwdHeaders };
        delete plainHeaders["content-encoding"];
        const retryOpts = { ...opts, headers: plainHeaders, body: rawBody };
        resp = await fetch(targetUrl, retryOpts);
      }
      const outHeaders = new Headers();
      for (const h of ["content-type", "cache-control", "retry-after"]) {
        const v = resp.headers.get(h);
        if (v) outHeaders.set(h, v);
      }
      for (const [k, v] of resp.headers.entries()) {
        if (k.toLowerCase().startsWith("x-ratelimit-")) {
          outHeaders.set(k, v);
        }
      }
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
