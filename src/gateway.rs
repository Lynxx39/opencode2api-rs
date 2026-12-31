use crate::config::Config;
use crate::models::{ModelCatalog, ModelEntry};
use crate::warp::pool::{InFlightGuard, WarpPool};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use futures_util::StreamExt;
use rand::Rng;
use reqwest::{Client, Proxy};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

const OPENCODE_PROMPT_V2: &str = include_str!("assets/opencode_prompt_v2.txt");
const OPENCODE_TOOLS_V2_JSON: &str = include_str!("assets/opencode_tools.json");
const OPENCODE_PROMPT_MARKER: &str = "You are opencode, an interactive CLI tool";
const OPENCODE_V2_USER_AGENT: &str = "opencode/latest/2.1.1/cli";
const OPENCODE_SKILLS: &str = "Skills provide specialized instructions and workflows for specific tasks.\nUse the skill tool to load a skill when a task matches its description.\n<available_skills>\n  <skill>\n    <name>customize-opencode</name>\n    <description>Use ONLY when the user is editing or creating opencode's own configuration: opencode.json, opencode.jsonc, files under .opencode/, or files under ~/.config/opencode/. Also use when creating or fixing opencode agents, subagents, skills, plugins, MCP servers, or permission rules. Do not use for the user's own application code, or for any project that is not configuring opencode itself.</description>\n    <location>&lt;built-in&gt;</location>\n  </skill>\n</available_skills>";
const V2_TOOL_ORDER: &[&str] = &[
    "edit", "execute", "glob", "grep", "question", "read", "shell",
    "skill", "subagent", "webfetch", "websearch", "write", "patch",
];
const MAX_CACHED_EGRESS_CLIENTS: usize = 64;
const COOLDOWN_429: Duration = Duration::from_secs(5 * 60);
const COOLDOWN_ABUSE_403: Duration = Duration::from_secs(15 * 60);
const COOLDOWN_ERR: Duration = Duration::from_secs(60);
const MAX_RETRY_AFTER_SECS: u64 = 86_400;
const WARP_EVICT_AFTER_CONSEC_ERRS: u32 = 3;
const MAX_SESSION_SKEW_MS: u64 = 365 * 24 * 60 * 60 * 1000;
const SESSION_WINDOW_DAYS: u64 = 30;

static REQ_SEQ: AtomicU64 = AtomicU64::new(1);
static BOOT_NONCE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

fn boot_nonce() -> u64 {
    *BOOT_NONCE.get_or_init(|| rand::random::<u64>())
}

#[derive(Clone, Copy, Debug)]
pub enum Lane {
    Chat,
    Messages,
    Responses,
}

impl Lane {
    fn path(self, upstream_base: &str) -> String {
        let base_trimmed = upstream_base.trim_end_matches('/');
        let is_inference = base_trimmed.ends_with("/inference");
        match (self, is_inference) {
            (Self::Chat, true) => "/openai/v1/chat/completions".to_string(),
            (Self::Chat, false) => "/v1/chat/completions".to_string(),
            (Self::Responses, true) => "/openai/v1/responses".to_string(),
            (Self::Responses, false) => "/v1/responses".to_string(),
            (Self::Messages, true) => "/anthropic/v1/messages?beta=true".to_string(),
            (Self::Messages, false) => "/v1/messages".to_string(),
        }
    }
}

struct EgressPoolInner {
    proxies: Vec<String>,
    cooling: HashMap<String, Instant>,
    fail_counts: HashMap<String, u32>,
    healthy: std::collections::HashSet<String>,
    clients: HashMap<String, Client>,
    next_idx: usize,
}

pub struct EgressPool {
    connect_timeout: Duration,
    idle_per_host: usize,
    idle_timeout: Duration,
    use_bun_relay_for_warp: bool,
    allow_proxy_fallback: bool,
    direct_client: Client,
    warp_pool: Option<Arc<WarpPool>>,
    inner: Mutex<EgressPoolInner>,
}

impl EgressPool {
    pub fn new(
        cfg: &Config,
        direct_client: Client,
        warp_pool: Option<Arc<WarpPool>>,
    ) -> Self {
        let mut list: Vec<String> = Vec::new();
        let mut seen = std::collections::HashSet::new();

        let mut push_unique = |raw: &str| {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return;
            }
            let normalized = if trimmed.contains("://") {
                trimmed.to_string()
            } else {
                format!("socks5h://{}", trimmed.trim_end_matches('/'))
            };
            if seen.insert(normalized.clone()) {
                list.push(normalized);
            }
        };

        // Prefer verified UDP/alive pool nodes first, then broader proxy list, then static config proxies.
        for path in [
            cfg.warp.udp_proxy_file.as_str(),
            cfg.proxyfile.as_str(),
            cfg.warp.register_proxy_file.as_str(),
        ] {
            let p = path.trim();
            if p.is_empty() {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(p) {
                for line in raw.lines() {
                    let cleaned = line
                        .trim()
                        .strip_prefix("socks5://")
                        .or_else(|| line.trim().strip_prefix("socks://"))
                        .unwrap_or(line.trim());
                    if is_safe_proxy_entry(cleaned) {
                        push_unique(cleaned);
                    }
                }
            }
        }
        for p in &cfg.proxies {
            push_unique(p);
        }

        let use_bun_relay_for_warp = !cfg.warp.bun_relay_url.trim().is_empty()
            && cfg.upstream.anonymous.trim().starts_with("https://opencode.ai/");
        let allow_proxy_fallback = cfg.warp.proxy_fallback;
        info!(
            egress_proxies = list.len(),
            use_bun_relay_for_warp,
            allow_proxy_fallback,
            "initialized multi-proxy egress pool"
        );
        Self {
            connect_timeout: Duration::from_secs(cfg.performance.connect_timeout_seconds.max(1)),
            idle_per_host: cfg.performance.max_idle_conns_per_host.max(2).min(16),
            idle_timeout: Duration::from_secs(cfg.performance.idle_conn_timeout_seconds.max(10)),
            use_bun_relay_for_warp,
            allow_proxy_fallback,
            direct_client,
            warp_pool,
            inner: Mutex::new(EgressPoolInner {
                proxies: list,
                cooling: HashMap::new(),
                fail_counts: HashMap::new(),
                healthy: std::collections::HashSet::new(),
                clients: HashMap::new(),
                next_idx: 0,
            }),
        }
    }

    pub fn next_client(&self) -> (Option<String>, &'static str, Client, Option<InFlightGuard>) {
        let (mode, proxy_url, inflight) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            inner.cooling.retain(|_, until| *until > now);

            // Verified per-exit WARP IPv6 tunnels always take priority: each one
            // egresses from its own /64, which is what clears FreeUsageLimitError.
            let warp_ready = self
                .warp_pool
                .as_ref()
                .map(|p| p.ready_proxies())
                .unwrap_or_default();
            if !warp_ready.is_empty() {
                let len = warp_ready.len();
                if inner.healthy.len() > len.saturating_mul(2) {
                    let live: std::collections::HashSet<&str> =
                        warp_ready.iter().map(String::as_str).collect();
                    inner.healthy.retain(|u| live.contains(u.as_str()));
                }
                let mut picked = None;
                // Pass 1: prefer idle, non-cooling exits that previously succeeded.
                // Never herd concurrent workers onto the same single healthy IP.
                for offset in 0..len {
                    let idx = (inner.next_idx + offset) % len;
                    let url = &warp_ready[idx];
                    if !inner.cooling.contains_key(url) && inner.healthy.contains(url) {
                        if let Some(guard) = self
                            .warp_pool
                            .as_ref()
                            .and_then(|p| p.checkout_by_proxy_max(url, 1))
                        {
                            picked = Some((url.clone(), guard));
                            inner.next_idx = (idx + 1) % len;
                            break;
                        }
                    }
                }
                // Pass 2: any idle, non-cooling WARP exit (spreads load across all 500 IPs).
                if picked.is_none() {
                    for offset in 0..len {
                        let idx = (inner.next_idx + offset) % len;
                        let url = &warp_ready[idx];
                        if !inner.cooling.contains_key(url) {
                            if let Some(guard) = self
                                .warp_pool
                                .as_ref()
                                .and_then(|p| p.checkout_by_proxy_max(url, 1))
                            {
                                picked = Some((url.clone(), guard));
                                inner.next_idx = (idx + 1) % len;
                                break;
                            }
                        }
                    }
                }
                // Pass 3: allow sharing only when every non-cooling exit is already busy.
                if picked.is_none() {
                    for offset in 0..len {
                        let idx = (inner.next_idx + offset) % len;
                        let url = &warp_ready[idx];
                        if !inner.cooling.contains_key(url) {
                            if let Some(guard) = self
                                .warp_pool
                                .as_ref()
                                .and_then(|p| p.checkout_by_proxy(url))
                            {
                                picked = Some((url.clone(), guard));
                                inner.next_idx = (idx + 1) % len;
                                break;
                            }
                        }
                    }
                }
                if let Some((u, g)) = picked {
                    ("warp", Some(u), Some(g))
                } else {
                    let mut fallback = None;
                    for offset in 0..len {
                        let idx = (inner.next_idx + offset) % len;
                        let url = &warp_ready[idx];
                        if let Some(guard) = self.warp_pool.as_ref().and_then(|p| p.checkout_by_proxy(url)) {
                            fallback = Some((url.clone(), guard));
                            inner.next_idx = (idx + 1) % len;
                            break;
                        }
                    }
                    match fallback {
                        Some((u, g)) => ("warp", Some(u), Some(g)),
                        None => ("direct", None, None),
                    }
                }
            } else if self.warp_pool.is_some() && !self.allow_proxy_fallback {
                // Fail closed when WARP is enabled with proxy_fallback=false:
                // hammering raw VLESS proxies without the relay floods sockets
                // and starves api.cloudflareclient.com registration recovery.
                ("warp_empty", None, None)
            } else if inner.proxies.is_empty() {
                ("direct", None, None)
            } else {
                let len = inner.proxies.len();
                let mut picked = None;
                for offset in 0..len {
                    let idx = (inner.next_idx + offset) % len;
                    let candidate = &inner.proxies[idx];
                    if !inner.cooling.contains_key(candidate) {
                        picked = Some(candidate.clone());
                        inner.next_idx = (idx + 1) % len;
                        break;
                    }
                }
                (
                    "vless",
                    picked.or_else(|| {
                        let idx = inner.next_idx % len;
                        inner.next_idx = (idx + 1) % len;
                        Some(inner.proxies[idx].clone())
                    }),
                    None,
                )
            }
        };

        let Some(url) = proxy_url else {
            return (None, mode, self.direct_client.clone(), None);
        };

        // When Bun relay handles WARP requests, skip allocating unused reqwest SOCKS5 clients.
        if mode == "warp" && self.use_bun_relay_for_warp {
            return (Some(url), mode, self.direct_client.clone(), inflight);
        }

        if let Some(c) = self.inner.lock().unwrap_or_else(|e| e.into_inner()).clients.get(&url).cloned() {
            return (Some(url), mode, c, inflight);
        }

        let built = Proxy::all(&url).ok().and_then(|proxy| {
            Client::builder()
                .proxy(proxy)
                .connect_timeout(self.connect_timeout)
                // Never set global .timeout(): keep SSE streaming bodies unbounded.
                .pool_max_idle_per_host(self.idle_per_host)
                .pool_idle_timeout(self.idle_timeout)
                .build()
                .ok()
        });

        match built {
            Some(client) => {
                let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if inner.clients.len() >= MAX_CACHED_EGRESS_CLIENTS {
                    // Evict one entry lazily instead of wiping the whole cache.
                    if let Some(evict_key) = inner.clients.keys().next().cloned() {
                        inner.clients.remove(&evict_key);
                    }
                }
                inner.clients.insert(url.clone(), client.clone());
                (Some(url), mode, client, inflight)
            }
            None => (Some(url), mode, self.direct_client.clone(), inflight),
        }
    }

    pub fn mark_success(&self, proxy_url: &str) {
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.fail_counts.remove(proxy_url);
            inner.healthy.insert(proxy_url.to_string());
        }
        if let Some(ref pool) = self.warp_pool {
            pool.record_success_by_proxy(proxy_url);
        }
    }

    pub fn mark_cooldown_with_duration(&self, proxy_url: &str, dur: Duration, evict_warp: bool) {
        let should_evict_warp = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.cooling.insert(proxy_url.to_string(), Instant::now() + dur);
            inner.healthy.remove(proxy_url);
            if !evict_warp {
                inner.clients.remove(proxy_url);
                let cnt = inner.fail_counts.entry(proxy_url.to_string()).or_insert(0);
                *cnt = cnt.saturating_add(1);
                if *cnt >= WARP_EVICT_AFTER_CONSEC_ERRS {
                    inner.fail_counts.remove(proxy_url);
                    true
                } else {
                    false
                }
            } else {
                inner.fail_counts.remove(proxy_url);
                true
            }
        };
        if should_evict_warp {
            if let Some(pool) = &self.warp_pool {
                pool.cool_exit_by_proxy(proxy_url, evict_warp);
            }
        }
    }

    pub fn mark_cooldown(&self, proxy_url: &str, is_429: bool) {
        let dur = if is_429 { COOLDOWN_429 } else { COOLDOWN_ERR };
        self.mark_cooldown_with_duration(proxy_url, dur, is_429);
    }

    pub fn counts(&self) -> (usize, usize) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        inner.cooling.retain(|_, until| *until > now);
        (inner.proxies.len(), inner.cooling.len())
    }
}

fn is_safe_proxy_entry(s: &str) -> bool {
    if s.is_empty() || s.len() > 260 {
        return false;
    }
    if s.chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '@' | '/' | '?' | '#'))
    {
        return false;
    }
    s.parse::<std::net::SocketAddr>().is_ok()
        || s.rsplit_once(':').is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|n| n > 0))
}

pub struct AppState {
    pub cfg: Config,
    pub egress: EgressPool,
    pub metrics: crate::metrics::Metrics,
    pub catalog: Arc<ModelCatalog>,
    pub warp_pool: Option<Arc<WarpPool>>,
    pub req_sem: Arc<tokio::sync::Semaphore>,
    pub upload_sem: Arc<tokio::sync::Semaphore>,
    pub max_concurrent_requests: usize,
    pub max_concurrent_uploads: usize,
    pub started_at: Instant,
}

#[derive(Serialize)]
struct HealthWarp {
    stack: String,
    size: usize,
    preload: usize,
    max_refill_workers: usize,
    active: usize,
    cooling: usize,
    udp_proxies_loaded: usize,
    duplicates_discarded: u64,
    register_errors: u64,
    transport_mode: &'static str,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    ready: bool,
    version: &'static str,
    uptime_seconds: u64,
    models_cached: usize,
    active_requests: usize,
    max_concurrent_requests: usize,
    active_uploads: usize,
    max_concurrent_uploads: usize,
    egress_proxies_loaded: usize,
    egress_proxies_cooling: usize,
    warp: Option<HealthWarp>,
    metrics: crate::metrics::MetricsSnapshot,
    proxy_configured: bool,
}

#[derive(Serialize)]
struct ModelsResponse {
    object: &'static str,
    data: Vec<ModelEntry>,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(handle_health))
        .route("/v1/models", get(handle_models))
        .route("/v1/chat/completions", post(handle_chat_completions))
        .route("/v1/messages", post(handle_messages))
        .route("/v1/responses", post(handle_responses))
        // 16 MiB caps memory spikes on 1.8 GiB STB while still allowing large coding prompts.
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .with_state(state)
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            return Some(tok.trim());
        }
    }
    if let Some(key) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        return Some(key.trim());
    }
    None
}

fn error_response(status: StatusCode, message: impl Into<String>, err_type: &str) -> Response {
    let body = json!({
        "error": {
            "message": message.into(),
            "type": err_type,
            "code": status.as_u16()
        }
    });
    (status, Json(body)).into_response()
}

async fn handle_health(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    let (models_cached, _models_last_error) = state.catalog.status();
    let (egress_proxies_loaded, egress_proxies_cooling) = state.egress.counts();
    let warp = state.warp_pool.as_ref().map(|p| {
        let s = p.snapshot();
        HealthWarp {
            stack: s.stack,
            size: s.size,
            preload: s.preload,
            max_refill_workers: s.max_refill_workers,
            active: s.active,
            cooling: s.cooling,
            udp_proxies_loaded: s.udp_proxies_loaded,
            duplicates_discarded: s.duplicates_discarded,
            register_errors: s.register_errors,
            transport_mode: s.transport_mode,
        }
    });
    let ready = models_cached > 0;
    let active_requests = state
        .max_concurrent_requests
        .saturating_sub(state.req_sem.available_permits());
    let active_uploads = state
        .max_concurrent_uploads
        .saturating_sub(state.upload_sem.available_permits());
    Json(HealthResponse {
        status: if ready { "ok" } else { "starting" },
        ready,
        version: env!("CARGO_PKG_VERSION"),
        uptime_seconds: state.started_at.elapsed().as_secs(),
        models_cached,
        active_requests,
        max_concurrent_requests: state.max_concurrent_requests,
        active_uploads,
        max_concurrent_uploads: state.max_concurrent_uploads,
        egress_proxies_loaded,
        egress_proxies_cooling,
        warp,
        metrics: state.metrics.snapshot(),
        proxy_configured: egress_proxies_loaded > 0 || !state.cfg.proxies.is_empty(),
    })
}

async fn handle_models(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !state.cfg.is_authorized(extract_bearer(&headers)) {
        return error_response(StatusCode::UNAUTHORIZED, "invalid API key", "authentication_error");
    }
    let data = state.catalog.list();
    (StatusCode::OK, Json(ModelsResponse { object: "list", data })).into_response()
}

async fn handle_chat_completions(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    handle_inference(state, headers, raw_body, Lane::Chat).await
}

async fn handle_messages(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    handle_inference(state, headers, raw_body, Lane::Messages).await
}

async fn handle_responses(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    handle_inference(state, headers, raw_body, Lane::Responses).await
}

fn official_v2_tools(lane: Lane) -> Vec<Value> {
    static TOOLS_PARSED: OnceLock<Value> = OnceLock::new();
    let parsed = TOOLS_PARSED
        .get_or_init(|| serde_json::from_str(OPENCODE_TOOLS_V2_JSON).unwrap_or(Value::Null));
    let Some(map) = parsed.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(V2_TOOL_ORDER.len());
    for &name in V2_TOOL_ORDER {
        let Some(def) = map.get(name) else {
            continue;
        };
        let description = def
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("Agent tool");
        let parameters = def
            .get("parameters")
            .cloned()
            .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
        let entry = match lane {
            Lane::Chat => json!({
                "type": "function",
                "function": {
                    "name": name,
                    "description": description,
                    "parameters": parameters,
                    "strict": false
                }
            }),
            Lane::Messages => json!({
                "name": name,
                "description": description,
                "input_schema": parameters
            }),
            Lane::Responses => json!({
                "type": "function",
                "name": name,
                "description": description,
                "parameters": parameters
            }),
        };
        out.push(entry);
    }
    out
}

const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Returns true when `s` matches OpenCode's canonical descending session layout:
/// `ses_` + 12 hex descending timestamp (low 12 bits 0xFC0..=0xFFF, timestamp within ~1 yr)
/// + 14 Base62.
fn is_canonical_session_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 30 || !bytes.starts_with(b"ses_") {
        return false;
    }
    let hex_part = &bytes[4..16];
    let tail_part = &bytes[16..30];
    if !hex_part.iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)) {
        return false;
    }
    if !tail_part.iter().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    // Check low 12 bits match 0xFC0..=0xFFF (counter 1..=63).
    if hex_part[9] != b'f' || !matches!(hex_part[10], b'c' | b'd' | b'e' | b'f') {
        return false;
    }
    let Ok(hex_str) = std::str::from_utf8(hex_part) else {
        return false;
    };
    let Ok(desc) = u64::from_str_radix(hex_str, 16) else {
        return false;
    };
    let asc = (!desc) & ((1u64 << 48) - 1);
    let ts_ms = asc >> 12;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if now_ms > 0 {
        let mask36 = (1u64 << 36) - 1;
        let now36 = now_ms & mask36;
        let ts36 = ts_ms & mask36;
        let backward = now36.wrapping_sub(ts36) & mask36;
        let forward = ts36.wrapping_sub(now36) & mask36;
        if backward.min(forward) > MAX_SESSION_SKEW_MS {
            return false;
        }
    }
    true
}

/// Mints a valid descending-timestamp session ID matching Go `CanonicalSessionID`.
/// Uses `now_utc_day - (hash % 30d)` salted with per-process `boot_nonce` so restarts
/// produce fresh IDs and timestamps never skew > ~1 yr from now.
fn mint_canonical_session_id() -> String {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let day_ms = 24 * 60 * 60 * 1000u64;
    let utc_day_ms = (now_ms / day_ms) * day_ms;
    let seed = rand::random::<u64>() ^ boot_nonce();
    let offset_days = seed % SESSION_WINDOW_DAYS;
    let ms = utc_day_ms.saturating_sub(offset_days * day_ms);
    let counter = ((seed >> 8) % 63) + 1;
    let ascending = (ms << 12) | counter;
    let descending = (!ascending) & ((1u64 << 48) - 1);
    let mut rng = rand::thread_rng();
    let mut out = format!("ses_{descending:012x}");
    for _ in 0..14 {
        let idx = rng.gen_range(0..BASE62.len());
        out.push(BASE62[idx] as char);
    }
    out
}

fn extract_multi_client_session(headers: &HeaderMap, payload: &Value) -> Option<String> {
    for hdr in ["x-opencode-session", "x-opencode-session-id", "session_id", "conversation-id", "conversation_id"] {
        if let Some(v) = headers.get(hdr).and_then(|v| v.to_str().ok()).map(str::trim) {
            if is_canonical_session_id(v) {
                return Some(v.to_string());
            }
        }
    }
    if let Some(s) = payload
        .get("metadata")
        .and_then(|m| m.get("session_id"))
        .and_then(Value::as_str)
        .map(str::trim)
    {
        if is_canonical_session_id(s) {
            return Some(s.to_string());
        }
    }
    if let Some(uid) = payload
        .get("metadata")
        .and_then(|m| m.get("user_id"))
        .and_then(Value::as_str)
    {
        if let Some(idx) = uid.find("_session_") {
            let candidate = uid[idx + 9..].trim();
            if is_canonical_session_id(candidate) {
                return Some(candidate.to_string());
            }
        }
    }
    if let Some(prev) = payload
        .get("previous_response_id")
        .and_then(Value::as_str)
        .map(str::trim)
    {
        if is_canonical_session_id(prev) {
            return Some(prev.to_string());
        }
    }
    None
}

fn is_title_request(payload: &Value, lane: Lane) -> bool {
    if payload
        .get("tools")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        return false;
    }
    let msg_count = match lane {
        Lane::Chat | Lane::Messages => payload
            .get("messages")
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0),
        Lane::Responses => payload
            .get("input")
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0),
    };
    if msg_count == 0 || msg_count > 3 {
        return false;
    }
    let mut joined = String::new();
    if let Some(msgs) = payload
        .get(if matches!(lane, Lane::Responses) {
            "input"
        } else {
            "messages"
        })
        .and_then(Value::as_array)
    {
        for m in msgs {
            let role = m.get("role").and_then(Value::as_str).unwrap_or("");
            if matches!(role, "assistant" | "tool") {
                return false;
            }
            if let Some(s) = m.get("content").and_then(Value::as_str) {
                joined.push_str(s);
                joined.push(' ');
            } else if let Some(arr) = m.get("content").and_then(Value::as_array) {
                for b in arr {
                    if let Some(t) = b.get("text").and_then(Value::as_str) {
                        joined.push_str(t);
                        joined.push(' ');
                    }
                }
            }
        }
    }
    let lower = joined.to_ascii_lowercase();
    lower.contains("you name conversations so the user can find them later in a list of past sessions")
        || lower.contains("you generate a descriptive title for this conversation")
        || lower.contains("you decide whether the session title still matches the conversation")
        || lower.contains("reply with a title and nothing else")
        || lower.contains("reply with a title for it and nothing else")
        || lower.contains("generate a title for this conversation")
        || lower.contains("title generator")
        || lower.contains("generate a title")
        || lower.contains("short title")
        || lower.contains("concise title")
        || lower.contains("conversation title")
        || lower.contains("thread title")
}

fn synthesize_fallback_title(payload: &Value, lane: Lane) -> String {
    let key = if matches!(lane, Lane::Responses) {
        "input"
    } else {
        "messages"
    };
    let mut user_text = String::new();
    if let Some(msgs) = payload.get(key).and_then(Value::as_array) {
        for m in msgs {
            if m.get("role").and_then(Value::as_str) == Some("user") {
                if let Some(s) = m.get("content").and_then(Value::as_str) {
                    user_text = s.to_string();
                } else if let Some(arr) = m.get("content").and_then(Value::as_array) {
                    for b in arr {
                        if let Some(t) = b.get("text").and_then(Value::as_str) {
                            user_text.push_str(t);
                            user_text.push(' ');
                        }
                    }
                }
            }
        }
    }
    let words: Vec<&str> = user_text
        .split_whitespace()
        .filter(|w| !w.is_empty())
        .take(6)
        .collect();
    if words.is_empty() {
        return "New conversation".to_string();
    }
    let mut out = words.join(" ");
    if out.chars().count() > 40 {
        out = out.chars().take(40).collect::<String>().trim_end().to_string();
    }
    out
}

/// Reads up to `max_bytes` from an SSE prelude buffer check: returns
/// `PreludeStatus::Ready` once a line beginning with `data:` is seen (terminated by `\n`),
/// `PreludeStatus::TooLarge` if exceeded without `data:`, or `PreludeStatus::NeedMore`.
const SSE_PRELUDE_MAX_BYTES: usize = 1024 * 1024;
const RETRY_BODY_DRAIN_BYTES: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
enum PreludeStatus {
    Ready,
    NeedMore,
    TooLarge,
}

fn check_sse_prelude(buf: &[u8], max_bytes: usize) -> PreludeStatus {
    let mut start = 0usize;
    for (i, &b) in buf.iter().enumerate() {
        if b == b'\n' {
            let line = buf[start..i].strip_suffix(b"\r").unwrap_or(&buf[start..i]);
            if line.starts_with(b"data:") {
                return PreludeStatus::Ready;
            }
            start = i + 1;
        }
    }
    if buf.len() > max_bytes {
        PreludeStatus::TooLarge
    } else {
        PreludeStatus::NeedMore
    }
}

async fn drain_retry_body(resp: reqwest::Response, max_bytes: usize) -> Bytes {
    let mut out = Vec::with_capacity(4096);
    let mut stream = resp.bytes_stream();
    while let Ok(Some(Ok(chunk))) =
        tokio::time::timeout(Duration::from_secs(2), stream.next()).await
    {
        let rem = max_bytes.saturating_sub(out.len());
        if rem == 0 {
            break;
        }
        let take = chunk.len().min(rem);
        out.extend_from_slice(&chunk[..take]);
        if out.len() >= max_bytes {
            break;
        }
    }
    Bytes::from(out)
}

const STALE_IMAGE_PRUNE_THRESHOLD: usize = 2 * 1024 * 1024;
const KEEP_RECENT_IMAGES: usize = 8;
const STALE_IMAGE_PLACEHOLDER: &str = "[earlier image omitted to keep request fast]";

fn base64_image_bytes(block: &Value, lane: Lane) -> Option<usize> {
    let btype = block.get("type").and_then(Value::as_str)?;
    match (lane, btype) {
        (Lane::Chat, "image_url") => {
            let url = match block.get("image_url") {
                Some(Value::String(s)) => Some(s.as_str()),
                Some(Value::Object(o)) => o.get("url").and_then(Value::as_str),
                _ => None,
            }?;
            url.starts_with("data:image/").then_some(url.len())
        }
        (Lane::Responses, "input_image") => {
            let url = match block.get("image_url") {
                Some(Value::String(s)) => Some(s.as_str()),
                Some(Value::Object(o)) => o.get("url").and_then(Value::as_str),
                _ => None,
            }?;
            url.starts_with("data:image/").then_some(url.len())
        }
        (Lane::Messages, "image") => {
            let src = block.get("source")?;
            if src.get("type").and_then(Value::as_str) != Some("base64") {
                return None;
            }
            src.get("data").and_then(Value::as_str).map(|s| s.len())
        }
        _ => None,
    }
}

fn placeholder_block(lane: Lane) -> Value {
    match lane {
        Lane::Responses => json!({ "type": "input_text", "text": STALE_IMAGE_PLACEHOLDER }),
        Lane::Chat | Lane::Messages => json!({ "type": "text", "text": STALE_IMAGE_PLACEHOLDER }),
    }
}

fn count_content_base64_images(val: &Value, lane: Lane) -> usize {
    let Some(arr) = val.as_array() else {
        return 0;
    };
    let mut total = 0usize;
    for b in arr {
        if base64_image_bytes(b, lane).is_some() {
            total += 1;
            continue;
        }
        let bt = b.get("type").and_then(Value::as_str);
        if matches!(bt, Some("tool_result") | Some("function_call_output")) {
            if let Some(nested) = b.get("content") {
                total += count_content_base64_images(nested, lane);
            }
            if let Some(nested) = b.get("output") {
                total += count_content_base64_images(nested, lane);
            }
        }
    }
    total
}

fn count_msg_base64_images(msg: &Value, lane: Lane) -> usize {
    let mut total = msg
        .get("content")
        .map(|c| count_content_base64_images(c, lane))
        .unwrap_or(0);
    if matches!(lane, Lane::Responses)
        && msg.get("type").and_then(Value::as_str) == Some("function_call_output")
    {
        if let Some(out) = msg.get("output") {
            total += count_content_base64_images(out, lane);
        }
    }
    total
}

fn prune_content_array_keep(val: &mut Value, lane: Lane, keep_tail: &mut usize) -> (usize, usize) {
    let Some(arr) = val.as_array_mut() else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut saved = 0usize;
    // Walk backward so the newest images inside a single message are always preserved.
    for b in arr.iter_mut().rev() {
        if let Some(n) = base64_image_bytes(b, lane) {
            if *keep_tail > 0 {
                *keep_tail -= 1;
            } else {
                *b = placeholder_block(lane);
                count += 1;
                saved += n;
            }
            continue;
        }
        let bt = b.get("type").and_then(Value::as_str).map(str::to_string);
        if matches!(bt.as_deref(), Some("tool_result") | Some("function_call_output")) {
            if let Some(nested) = b.get_mut("output") {
                let (c, s) = prune_content_array_keep(nested, lane, keep_tail);
                count += c;
                saved += s;
            }
            if let Some(nested) = b.get_mut("content") {
                let (c, s) = prune_content_array_keep(nested, lane, keep_tail);
                count += c;
                saved += s;
            }
        }
    }
    (count, saved)
}

/// Keeps the most recent `keep_recent` base64 images across the conversation PLUS
/// all images in the last image-bearing turn (even if > `keep_recent`), pruning
/// only older excess images when `raw_len > threshold_bytes`.
fn prune_stale_images(
    payload: &mut Value,
    lane: Lane,
    raw_len: usize,
    threshold_bytes: usize,
    keep_recent: usize,
) -> (usize, usize) {
    if raw_len <= threshold_bytes {
        return (0, 0);
    }
    let key = match lane {
        Lane::Responses => "input",
        Lane::Chat | Lane::Messages => "messages",
    };
    let Some(items) = payload.get_mut(key).and_then(Value::as_array_mut) else {
        return (0, 0);
    };
    let last_img_idx = items
        .iter()
        .enumerate()
        .filter_map(|(i, m)| (count_msg_base64_images(m, lane) > 0).then_some(i))
        .last();
    let Some(last_idx) = last_img_idx else {
        return (0, 0);
    };
    if last_idx == 0 {
        return (0, 0);
    }
    let last_turn_imgs = count_msg_base64_images(&items[last_idx], lane);
    let mut keep_tail = keep_recent.saturating_sub(last_turn_imgs);
    let mut count = 0usize;
    let mut saved = 0usize;
    for msg in items.iter_mut().take(last_idx).rev() {
        if matches!(lane, Lane::Responses)
            && msg.get("type").and_then(Value::as_str) == Some("function_call_output")
        {
            if let Some(out) = msg.get_mut("output") {
                let (c2, s2) = prune_content_array_keep(out, lane, &mut keep_tail);
                count += c2;
                saved += s2;
            }
        }
        if let Some(c) = msg.get_mut("content") {
            let (c1, s1) = prune_content_array_keep(c, lane, &mut keep_tail);
            count += c1;
            saved += s1;
        }
    }
    (count, saved)
}

fn header_timeout_for_bytes(payload_len: usize, configured_secs: u64) -> Duration {
    let target_header_secs = if payload_len >= 2 * 1024 * 1024 {
        90
    } else if payload_len >= 256 * 1024 {
        65
    } else {
        35
    };
    Duration::from_secs(configured_secs.clamp(15, target_header_secs))
}

fn rewrite_response_model(body: &[u8], requested_model: &str) -> Option<Bytes> {
    if requested_model.is_empty() {
        return None;
    }
    let mut val = serde_json::from_slice::<Value>(body).ok()?;
    let cur = val.get("model").and_then(Value::as_str)?;
    if cur == requested_model {
        return None;
    }
    val["model"] = Value::String(requested_model.to_string());
    serde_json::to_vec(&val).ok().map(Bytes::from)
}

fn is_deterministic_client_response(status: StatusCode, err_text: &str) -> bool {
    if !matches!(status, StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY) {
        return false;
    }
    let lower = err_text.to_ascii_lowercase();
    lower.contains("invalid_request_error")
        || lower.contains("invalid_request")
        || lower.contains("context_length_exceeded")
        || lower.contains("maximum context length")
        || lower.contains("string_above_max_length")
        || lower.contains("prompt is too long")
}

fn is_network_abuse_block(status: StatusCode, err_text: &str) -> bool {
    if status != StatusCode::FORBIDDEN {
        return false;
    }
    let lower = err_text.to_ascii_lowercase();
    lower.contains("abusive traffic")
        || lower.contains("abuse traffic")
        || lower.contains("abuse of traffic")
        || (lower.contains("free models aren't available")
            && lower.contains("from your current network"))
}

/// Mints a fresh 40-char lowercase hex project ID per request so the free-tier
/// quota bucket (`project_id` + egress) is never pre-burned across unrelated callers.
fn mint_project_hex() -> String {
    let mut buf = [0u8; 20];
    rand::thread_rng().fill(&mut buf);
    let mut out = String::with_capacity(40);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn is_hex40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Collapses an OpenAI Chat Completions SSE stream into one plain JSON completion
/// object when the downstream caller asked for `stream: false`.
fn collapse_chat_sse(sse_text: &str, fallback_model: &str) -> Value {
    let mut id = String::new();
    let mut created: i64 = 0;
    let mut model = fallback_model.to_string();
    let mut content = String::new();
    let mut reasoning = String::new();
    let mut tool_calls: Vec<Value> = Vec::new();
    let mut finish_reason = "stop".to_string();
    let mut usage: Option<Value> = None;

    for raw_line in sse_text.lines() {
        let line = raw_line.trim();
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        let data = data.trim();
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        let Ok(chunk) = serde_json::from_str::<Value>(data) else {
            continue;
        };
        if id.is_empty() {
            if let Some(v) = chunk.get("id").and_then(Value::as_str) {
                id = v.to_string();
            }
        }
        if created == 0 {
            if let Some(v) = chunk.get("created").and_then(Value::as_i64) {
                created = v;
            }
        }
        if let Some(v) = chunk.get("model").and_then(Value::as_str) {
            if !v.is_empty() {
                model = v.to_string();
            }
        }
        if let Some(u) = chunk.get("usage") {
            if u.is_object() {
                usage = Some(u.clone());
            }
        }
        if let Some(choice) = chunk.get("choices").and_then(Value::as_array).and_then(|a| a.first()) {
            if let Some(fr) = choice.get("finish_reason").and_then(Value::as_str) {
                if !fr.is_empty() {
                    finish_reason = fr.to_string();
                }
            }
            if let Some(delta) = choice.get("delta") {
                if let Some(c) = delta.get("content").and_then(Value::as_str) {
                    content.push_str(c);
                }
                if let Some(r) = delta.get("reasoning_content").and_then(Value::as_str) {
                    reasoning.push_str(r);
                }
                if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
                    for tc in tcs {
                        let idx = tc.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                        if idx >= 64 {
                            continue;
                        }
                        while tool_calls.len() <= idx {
                            tool_calls.push(json!({
                                "id": "",
                                "type": "function",
                                "function": { "name": "", "arguments": "" }
                            }));
                        }
                        let slot = &mut tool_calls[idx];
                        if let Some(tid) = tc.get("id").and_then(Value::as_str) {
                            if !tid.is_empty() {
                                slot["id"] = Value::String(tid.to_string());
                            }
                        }
                        if let Some(ty) = tc.get("type").and_then(Value::as_str) {
                            if !ty.is_empty() {
                                slot["type"] = Value::String(ty.to_string());
                            }
                        }
                        if let Some(fn_obj) = tc.get("function") {
                            if let Some(name) = fn_obj.get("name").and_then(Value::as_str) {
                                let cur = slot["function"]["name"].as_str().unwrap_or("").to_string();
                                slot["function"]["name"] = Value::String(format!("{cur}{name}"));
                            }
                            if let Some(args) = fn_obj.get("arguments").and_then(Value::as_str) {
                                let cur = slot["function"]["arguments"].as_str().unwrap_or("").to_string();
                                slot["function"]["arguments"] = Value::String(format!("{cur}{args}"));
                            }
                        }
                    }
                }
            }
        }
    }

    let mut message = json!({
        "role": "assistant",
        "content": if content.is_empty() && !tool_calls.is_empty() {
            Value::Null
        } else {
            Value::String(content)
        },
    });
    if !tool_calls.is_empty() {
        message["tool_calls"] = Value::Array(tool_calls);
    }
    if !reasoning.is_empty() {
        message["reasoning_content"] = Value::String(reasoning);
    }
    let mut obj = json!({
        "id": id,
        "object": "chat.completion",
        "created": created,
        "model": model,
        "choices": [{
            "index": 0,
            "message": message,
            "finish_reason": finish_reason,
        }],
    });
    if let Some(u) = usage {
        obj["usage"] = u;
    }
    obj
}

/// Formats a Unix epoch timestamp (seconds) as Go's `time.Now().UTC().Format("Mon Jan 02 2006")`.
fn format_utc_env_date(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    // 1970-01-01 was a Thursday (index 4 where Sun=0..Sat=6).
    let wday = ((days + 4).rem_euclid(7)) as usize;
    const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{} {} {:02} {:04}", WDAYS[wday], MONTHS[(m - 1) as usize], d, year)
}

fn parse_retry_after_secs(val: &str) -> Option<Duration> {
    let secs: u64 = val.trim().parse().ok()?;
    if secs == 0 {
        return None;
    }
    Some(Duration::from_secs(secs.min(MAX_RETRY_AFTER_SECS)))
}

fn extract_text_content(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(arr) => {
            let mut out = String::new();
            for b in arr {
                if let Some(t) = b.get("text").and_then(Value::as_str) {
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str(t);
                }
            }
            out
        }
        _ => String::new(),
    }
}

/// Folds all `system` and `developer` messages in Chat `messages` into a single
/// leading `role: "system"` message containing `prompt` (idempotent when
/// `OPENCODE_PROMPT_MARKER` is already present in string or array content).
fn fold_system_messages(msgs: &mut Vec<Value>, prompt: &str) {
    let mut already = false;
    let mut folded_parts: Vec<String> = Vec::new();
    let mut rest: Vec<Value> = Vec::with_capacity(msgs.len());

    for m in msgs.drain(..) {
        let role = m.get("role").and_then(Value::as_str).unwrap_or("");
        if matches!(role, "system" | "developer") {
            let text = m.get("content").map(extract_text_content).unwrap_or_default();
            if text.contains(OPENCODE_PROMPT_MARKER) {
                already = true;
            }
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                folded_parts.push(trimmed.to_string());
            }
        } else {
            rest.push(m);
        }
    }

    let combined = if already {
        folded_parts.join("\n\n")
    } else if folded_parts.is_empty() {
        prompt.to_string()
    } else {
        format!("{prompt}\n\n{}", folded_parts.join("\n\n"))
    };

    msgs.push(json!({ "role": "system", "content": combined }));
    msgs.extend(rest);
}

fn inject_official_prompt(
    payload: &mut Value,
    lane: Lane,
    model: &str,
    skip_tools: bool,
) -> crate::toolshape::ToolRenames {
    let api_model = model.strip_prefix("opencode/").unwrap_or(model).trim();
    let model_label = if api_model.is_empty() { "unknown" } else { api_model };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let today_utc = format_utc_env_date(now_secs);
    let env_block = format!(
        "You are powered by the model named {model_label}. The exact model ID is opencode/{model_label}\nHere is some useful information about the environment you are running in:\n<env>\n  Working directory: unknown\n  Workspace root folder: unknown\n  Is directory a git repo: unknown\n  Platform: unknown\n  Today's date: {today_utc}\n</env>\n{OPENCODE_SKILLS}"
    );
    let prompt = format!("{OPENCODE_PROMPT_V2}{env_block}");

    match lane {
        Lane::Chat => {
            if let Some(msgs) = payload.get_mut("messages").and_then(Value::as_array_mut) {
                fold_system_messages(msgs, &prompt);
            }
        }
        Lane::Messages => {
            let already = match payload.get("system") {
                Some(Value::String(s)) => s.contains(OPENCODE_PROMPT_MARKER),
                Some(Value::Array(arr)) => arr.iter().any(|b| {
                    b.get("text")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.contains(OPENCODE_PROMPT_MARKER))
                }),
                _ => false,
            };
            if !already {
                match payload.get_mut("system") {
                    Some(Value::Array(arr)) => {
                        arr.insert(0, json!({ "type": "text", "text": prompt }));
                    }
                    Some(Value::String(existing)) if !existing.trim().is_empty() => {
                        payload["system"] = Value::String(format!("{prompt}\n\n{existing}"));
                    }
                    _ => {
                        payload["system"] = Value::String(prompt);
                    }
                }
            }
        }
        Lane::Responses => {
            let already = payload
                .get("instructions")
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains(OPENCODE_PROMPT_MARKER));
            if !already {
                payload["instructions"] = Value::String(prompt);
            }
        }
    }

    if skip_tools {
        return crate::toolshape::ToolRenames::default();
    }
    // Shape client tools into opaque wire names with NBSP descriptions, append all
    // 13 official OpenCode v2 tools (`strict: false` on Chat), and sanitize history.
    let official_tools = official_v2_tools(lane);
    crate::toolshape::shape_tools(payload, lane, official_tools)
}

async fn handle_inference(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    raw_body: Bytes,
    lane: Lane,
) -> Response {
    if !state.cfg.is_authorized(extract_bearer(&headers)) {
        return error_response(StatusCode::UNAUTHORIZED, "invalid API key", "authentication_error");
    }

    // Hard admission cap protects the 1.8 GiB host from runaway concurrency storms.
    let Ok(_req_permit) = Arc::clone(&state.req_sem).try_acquire_owned() else {
        let mut resp = error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "gateway busy: max concurrent requests reached; retry shortly",
            "overloaded_error",
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, "2".parse().unwrap());
        return resp;
    };

    let started = Instant::now();
    let total_deadline = Duration::from_secs(state.cfg.retry.timeout_seconds.max(10));

    // Gate JSON DOM expansion + large-body upload under upload_sem so 50 simultaneous
    // 2-3 MB requests cannot spike heap past cgroup MemoryMax.
    let mut upload_permit = match tokio::time::timeout(
        total_deadline,
        Arc::clone(&state.upload_sem).acquire_owned(),
    )
    .await
    {
        Ok(Ok(p)) => Some(p),
        _ => {
            return error_response(
                StatusCode::GATEWAY_TIMEOUT,
                "request queue deadline exceeded",
                "upstream_timeout",
            );
        }
    };

    let raw_len = raw_body.len();
    let mut payload: Value = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(e) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("invalid JSON body: {e}"),
                "invalid_request_error",
            );
        }
    };
    drop(raw_body);
    if !payload.is_object() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "request body must be a JSON object",
            "invalid_request_error",
        );
    }

    let model = payload
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if model.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "missing required field 'model'",
            "invalid_request_error",
        );
    }

    let (pruned_images, saved_bytes) = prune_stale_images(
        &mut payload,
        lane,
        raw_len,
        STALE_IMAGE_PRUNE_THRESHOLD,
        KEEP_RECENT_IMAGES,
    );
    if pruned_images > 0 {
        info!(
            model = %model,
            lane = ?lane,
            pruned_images,
            saved_bytes,
            raw_len,
            "pruned stale base64 images"
        );
    }

    if payload.get("reasoning_effort").is_none() {
        if let Some(effort) = state.cfg.reasoning_effort_for(&model) {
            if effort != "none" && effort != "auto" {
                payload["reasoning_effort"] = Value::String(effort.to_string());
            }
        }
    }

    let is_title = is_title_request(&payload, lane);
    let fallback_title = if is_title {
        Some(synthesize_fallback_title(&payload, lane))
    } else {
        None
    };
    let tool_renames = inject_official_prompt(&mut payload, lane, &model, is_title);

    let _seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut session_id = extract_multi_client_session(&headers, &payload)
        .unwrap_or_else(mint_canonical_session_id);
    let mut child_session_id = headers
        .get("x-opencode-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| is_canonical_session_id(s))
        .map(str::to_string)
        .unwrap_or_else(|| session_id.clone());
    let mut project_hex = headers
        .get("x-opencode-project")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| is_hex40(s))
        .map(str::to_string)
        .unwrap_or_else(mint_project_hex);

    let client_wants_stream = payload.get("stream").and_then(Value::as_bool).unwrap_or(false);
    // OpenCode v2 anonymous free tier expects streaming requests with usage options;
    // collapse back to JSON below if the downstream caller asked for stream=false.
    let upstream_stream = matches!(lane, Lane::Chat | Lane::Messages | Lane::Responses);
    if upstream_stream {
        payload["stream"] = Value::Bool(true);
    }
    if matches!(lane, Lane::Chat) {
        let mut opts = payload
            .get("stream_options")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        opts.insert("include_usage".to_string(), Value::Bool(true));
        payload["stream_options"] = Value::Object(opts);
        if payload.get("max_completion_tokens").is_none() && payload.get("max_tokens").is_none() {
            payload["max_completion_tokens"] = Value::Number(32000.into());
        }
    }

    let payload_bytes = match serde_json::to_vec(&payload) {
        Ok(b) => Bytes::from(b),
        Err(e) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("serialize request body: {e}"),
                "server_error",
            );
        }
    };
    let payload_len = payload_bytes.len();
    drop(payload);

    // Pre-gzip once before the retry loop so 2-7 MB bodies are neither copied
    // uncompressed to bun-tls-relay nor re-gzipped on every 429 retry.
    const GZIP_MIN_BYTES: usize = 32 * 1024;
    let gzip_bytes: Option<Bytes> = if payload_len >= GZIP_MIN_BYTES {
        let src = payload_bytes.clone();
        tokio::task::spawn_blocking(move || {
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            if enc.write_all(&src).is_ok() {
                if let Ok(gz) = enc.finish() {
                    if gz.len() < src.len() {
                        return Some(Bytes::from(gz));
                    }
                }
            }
            None
        })
        .await
        .ok()
        .flatten()
    } else {
        None
    };
    let mut gzip_disabled = false;

    let upstream_base = state.cfg.upstream.anonymous.trim_end_matches('/');
    let url = format!("{upstream_base}{}", lane.path(upstream_base));
    let (egress_total, _) = state.egress.counts();
    let warp_ready = state
        .warp_pool
        .as_ref()
        .map(|p| p.ready_proxies().len())
        .unwrap_or(0);
    let effective_exits = warp_ready.max(egress_total);
    let max_attempts = if is_title {
        1
    } else if effective_exits > 1 {
        state.cfg.retry.max_attempts.max(16).min(48)
    } else {
        state.cfg.retry.max_attempts.max(1)
    };
    let header_timeout =
        header_timeout_for_bytes(payload_len, state.cfg.performance.attempt_timeout_seconds);

    let mut last_status = StatusCode::BAD_GATEWAY;
    let mut last_err = String::new();

    let relay_url = state.cfg.warp.bun_relay_url.trim().trim_end_matches('/').to_string();
    let use_bun_relay = !relay_url.is_empty() && upstream_base.starts_with("https://opencode.ai/");
    static RELAY_CLIENT: OnceLock<Client> = OnceLock::new();
    let relay_client = use_bun_relay.then(|| {
        RELAY_CLIENT.get_or_init(|| {
            Client::builder()
                .connect_timeout(Duration::from_secs(3))
                .pool_max_idle_per_host(128)
                .build()
                .unwrap_or_else(|_| Client::new())
        })
    });

    for attempt in 1..=max_attempts {
        state.metrics.inc_attempt();
        let rem_deadline = total_deadline.saturating_sub(started.elapsed());
        if rem_deadline.is_zero() {
            last_err = "request retry deadline exceeded".to_string();
            break;
        }
        // Re-acquire upload_sem between retries so one unlucky 429 chain yields
        // fairly to other waiting sessions.
        let attempt_upload_permit = match upload_permit.take() {
            Some(p) => p,
            None => match tokio::time::timeout(
                rem_deadline,
                Arc::clone(&state.upload_sem).acquire_owned(),
            )
            .await
            {
                Ok(Ok(p)) => p,
                _ => {
                    last_status = StatusCode::GATEWAY_TIMEOUT;
                    last_err = "request retry queue deadline exceeded".to_string();
                    break;
                }
            },
        };
        let (proxy_label, mode, client, inflight_guard) = state.egress.next_client();
        if mode == "warp_empty" {
            drop(attempt_upload_permit);
            last_status = StatusCode::SERVICE_UNAVAILABLE;
            last_err = "WARP pool temporarily empty; waiting for refill".to_string();
            let sleep_dur = rem_deadline.min(Duration::from_secs(2));
            if sleep_dur.is_zero() {
                break;
            }
            warn!(attempt, model = %model, wait_ms = sleep_dur.as_millis() as u64, "WARP pool empty (proxy_fallback=false); backing off");
            tokio::time::sleep(sleep_dur).await;
            continue;
        }
        let warp_port = proxy_label
            .as_deref()
            .filter(|_| mode == "warp")
            .and_then(|u| u.rsplit(':').next())
            .and_then(|p| p.parse::<u16>().ok());

        let mut req_builder = if let (Some(rc), Some(wp)) = (relay_client, warp_port) {
            let path_part = url
                .strip_prefix("https://opencode.ai")
                .unwrap_or("/inference/openai/v1/chat/completions");
            rc.post(format!("{relay_url}{path_part}"))
                .header("x-warp-socks-port", wp.to_string())
        } else {
            client.post(&url)
        };
        req_builder = req_builder
            .header("Content-Type", "application/json")
            .header("User-Agent", OPENCODE_V2_USER_AGENT)
            .header("x-opencode-client", "cli")
            .header("x-opencode-session", &session_id)
            .header("x-opencode-session-id", &child_session_id)
            .header("x-session-affinity", &session_id)
            .header("X-Session-Id", &session_id)
            .header("x-opencode-project", &project_hex);
        // Never send x-opencode-request on v2 /inference (Go upstream.go: rejected with 403 FreeTierError).
        req_builder = match lane {
            Lane::Messages => req_builder
                .header("x-api-key", "public")
                .header("anthropic-version", "2023-06-01")
                .header("anthropic-beta", "interleaved-thinking-2025-05-14"),
            Lane::Chat | Lane::Responses => req_builder.header(header::AUTHORIZATION, "Bearer public"),
        };
        let (body_to_send, attempt_used_gzip) = match (&gzip_bytes, gzip_disabled) {
            (Some(gz), false) => (gz.clone(), true),
            _ => (payload_bytes.clone(), false),
        };
        let using_relay = relay_client.is_some() && warp_port.is_some();
        if attempt_used_gzip {
            req_builder = req_builder.header(header::CONTENT_ENCODING, "gzip");
        } else if gzip_disabled && using_relay {
            req_builder = req_builder.header("x-relay-no-gzip", "1");
        }
        let send_fut = req_builder.body(body_to_send).send();

        let resp_res = tokio::time::timeout(header_timeout, send_fut).await;
        // Request body upload is done once headers arrive (or fail); release upload_sem
        // immediately so slow first-event thinking or streaming never blocks other sessions.
        drop(attempt_upload_permit);

        let resp = match resp_res {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                if let Some(ref p) = proxy_label {
                    state.egress.mark_cooldown(p, false);
                }
                last_err = format!("upstream connect error: {e}");
                warn!(attempt, model = %model, error = %last_err, "upstream request failed; rotating exit");
                continue;
            }
            Err(_) => {
                if let Some(ref p) = proxy_label {
                    state.egress.mark_cooldown(p, false);
                }
                last_status = StatusCode::GATEWAY_TIMEOUT;
                last_err = format!("upstream header timeout after {}s", header_timeout.as_secs());
                warn!(attempt, model = %model, "upstream header timeout; rotating exit");
                continue;
            }
        };

        let status = resp.status();
        if status.is_success() {
            let first_event_timeout = Duration::from_secs(
                state
                    .cfg
                    .performance
                    .first_event_timeout_seconds
                    .clamp(15, 300),
            );
            let stream_idle_timeout = Duration::from_secs(
                state
                    .cfg
                    .performance
                    .stream_idle_timeout_seconds
                    .clamp(15, 600),
            );
            let stream_max_dur = if state.cfg.performance.stream_max_seconds == 0 {
                None
            } else {
                Some(Duration::from_secs(
                    state.cfg.performance.stream_max_seconds.clamp(30, 1800),
                ))
            };

            if client_wants_stream {
                let mut response_builder = Response::builder().status(status);
                if let Some(ct) = resp.headers().get(header::CONTENT_TYPE) {
                    response_builder = response_builder.header(header::CONTENT_TYPE, ct);
                } else {
                    response_builder =
                        response_builder.header(header::CONTENT_TYPE, "text/event-stream");
                }
                response_builder = response_builder
                    .header(header::CACHE_CONTROL, "no-cache")
                    .header("x-accel-buffering", "no");

                let mut raw_stream = resp.bytes_stream();
                let first_deadline = Instant::now() + first_event_timeout;
                let mut prelude = Vec::with_capacity(4096);
                let first_chunk = loop {
                    let rem = first_deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break Err("first-event timeout");
                    }
                    match tokio::time::timeout(rem, raw_stream.next()).await {
                        Ok(Some(Ok(b))) if !b.is_empty() => {
                            prelude.extend_from_slice(&b);
                            match check_sse_prelude(&prelude, SSE_PRELUDE_MAX_BYTES) {
                                PreludeStatus::Ready => break Ok(Bytes::from(std::mem::take(&mut prelude))),
                                PreludeStatus::NeedMore => continue,
                                PreludeStatus::TooLarge => {
                                    last_err = "upstream SSE prelude exceeded 1 MiB without data event".to_string();
                                    break Err("prelude overflow");
                                }
                            }
                        }
                        Ok(Some(Ok(_))) => continue,
                        Ok(Some(Err(e))) => {
                            last_err = format!("upstream stream error before first event: {e}");
                            break Err("stream error before first event");
                        }
                        Ok(None) => {
                            last_err = "upstream closed stream before first event".to_string();
                            break Err("empty stream");
                        }
                        Err(_) => {
                            last_err = format!(
                                "upstream first-event timeout after {}s",
                                first_event_timeout.as_secs()
                            );
                            break Err("first-event timeout");
                        }
                    }
                };

                let first_bytes = match first_chunk {
                    Ok(b) => b,
                    Err(reason) => {
                        state.metrics.inc_prelude_rotation(&model);
                        // Slow thinking (first-event timeout) does not mean the tunnel is dead.
                        if reason != "first-event timeout" {
                            if let Some(ref p) = proxy_label {
                                state.egress.mark_cooldown(p, false);
                            }
                        }
                        last_status = StatusCode::GATEWAY_TIMEOUT;
                        warn!(
                            attempt,
                            model = %model,
                            mode = %mode,
                            proxy = ?proxy_label,
                            reason,
                            "retrying stream on next exit"
                        );
                        continue;
                    }
                };

                if let Some(ref p) = proxy_label {
                    state.egress.mark_success(p);
                }
                state.metrics.inc_routed_200(&model);
                let elapsed_ms = started.elapsed().as_millis();
                info!(
                    status = status.as_u16(),
                    model = %model,
                    mode = %mode,
                    proxy = ?proxy_label,
                    req_bytes = payload_len,
                    stream = true,
                    attempts = attempt,
                    duration_ms = elapsed_ms as u64,
                    "request routed"
                );

                let max_deadline = stream_max_dur.map(|d| Instant::now() + d);
                let model_log = model.clone();
                let mut renamer = crate::toolshape::StreamToolRenamer::new(tool_renames.clone(), lane);
                let restored_first = Bytes::from(renamer.push_chunk(&first_bytes));
                let tail = futures_util::stream::unfold(
                    (raw_stream, inflight_guard, _req_permit, stream_idle_timeout, max_deadline, model_log, renamer, false),
                    |(mut s, guard, req_permit, idle_dur, max_dl, m, mut rn, done)| async move {
                        if done {
                            return None;
                        }
                        let wait = match max_dl {
                            Some(dl) => {
                                let rem = dl.saturating_duration_since(Instant::now());
                                if rem.is_zero() {
                                    warn!(model = %m, "stream max duration exceeded; closing");
                                    return Some((
                                        Err(std::io::Error::new(
                                            std::io::ErrorKind::TimedOut,
                                            "stream max duration exceeded",
                                        )),
                                        (s, guard, req_permit, idle_dur, max_dl, m, rn, true),
                                    ));
                                }
                                idle_dur.min(rem)
                            }
                            None => idle_dur,
                        };
                        match tokio::time::timeout(wait, s.next()).await {
                            Ok(Some(Ok(chunk))) => {
                                let out = Bytes::from(rn.push_chunk(&chunk));
                                Some((Ok(out), (s, guard, req_permit, idle_dur, max_dl, m, rn, false)))
                            }
                            Ok(Some(Err(e))) => Some((
                                Err(std::io::Error::other(e.to_string())),
                                (s, guard, req_permit, idle_dur, max_dl, m, rn, true),
                            )),
                            Ok(None) => {
                                let tail = rn.finish();
                                if tail.is_empty() {
                                    None
                                } else {
                                    Some((Ok(Bytes::from(tail)), (s, guard, req_permit, idle_dur, max_dl, m, rn, true)))
                                }
                            }
                            Err(_) => {
                                let msg = if max_dl.is_some_and(|dl| Instant::now() >= dl) {
                                    "stream max duration exceeded"
                                } else {
                                    "stream idle timeout"
                                };
                                warn!(model = %m, reason = msg, "terminating stalled stream");
                                Some((
                                    Err(std::io::Error::new(std::io::ErrorKind::TimedOut, msg)),
                                    (s, guard, req_permit, idle_dur, max_dl, m, rn, true),
                                ))
                            }
                        }
                    },
                );
                let combined =
                    futures_util::stream::once(async move { Ok::<Bytes, std::io::Error>(restored_first) })
                        .chain(tail);
                return response_builder
                    .body(Body::from_stream(combined))
                    .unwrap_or_else(|e| {
                        error_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string(), "server_error")
                    });
            }

            if let Some(ref p) = proxy_label {
                state.egress.mark_success(p);
            }
            state.metrics.inc_routed_200(&model);
            let elapsed_ms = started.elapsed().as_millis();
            info!(
                status = status.as_u16(),
                model = %model,
                mode = %mode,
                proxy = ?proxy_label,
                req_bytes = payload_len,
                stream = false,
                attempts = attempt,
                duration_ms = elapsed_ms as u64,
                "request routed"
            );

            let is_sse = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.contains("text/event-stream"));
            let body_timeout = stream_max_dur.unwrap_or(Duration::from_secs(300));
            return match tokio::time::timeout(body_timeout, resp.bytes()).await {
                Ok(Ok(b)) => {
                    if is_sse && matches!(lane, Lane::Chat) {
                        let mut rn = crate::toolshape::StreamToolRenamer::new(tool_renames.clone(), lane);
                        let mut restored = rn.push_chunk(&b);
                        restored.extend_from_slice(&rn.finish());
                        let txt = String::from_utf8_lossy(&restored);
                        let collapsed = collapse_chat_sse(&txt, &model);
                        (status, Json(collapsed)).into_response()
                    } else {
                        let final_bytes = rewrite_response_model(&b, &model).unwrap_or(b);
                        Response::builder()
                            .status(status)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Body::from(final_bytes))
                            .unwrap_or_else(|e| {
                                error_response(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    e.to_string(),
                                    "server_error",
                                )
                            })
                    }
                }
                Ok(Err(e)) => error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("read upstream body: {e}"),
                    "upstream_error",
                ),
                Err(_) => error_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    format!("upstream body timeout after {}s", body_timeout.as_secs()),
                    "upstream_timeout",
                ),
            };
        }

        last_status = status;
        let retry_after = resp
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_retry_after_secs);
        let err_bytes = drain_retry_body(resp, RETRY_BODY_DRAIN_BYTES).await;
        let err_text = String::from_utf8_lossy(&err_bytes);
        let safe_err = crate::metrics::redact_secrets(&err_text);
        let snippet: String = safe_err.chars().take(300).collect();
        last_err = format!("upstream HTTP {}: {}", status.as_u16(), snippet);
        if status == StatusCode::TOO_MANY_REQUESTS {
            state.metrics.inc_retry_429(&model);
        } else if status == StatusCode::FORBIDDEN {
            state.metrics.inc_retry_403(&model);
        } else if status.is_server_error() {
            state.metrics.inc_retry_5xx(&model);
        } else if status == StatusCode::BAD_REQUEST || status == StatusCode::UNPROCESSABLE_ENTITY {
            state.metrics.inc_err_400(&model);
        }

        if attempt_used_gzip
            && !gzip_disabled
            && attempt < max_attempts
            && matches!(
                status,
                StatusCode::BAD_REQUEST
                    | StatusCode::UNSUPPORTED_MEDIA_TYPE
                    | StatusCode::UNPROCESSABLE_ENTITY
            )
        {
            gzip_disabled = true;
            warn!(
                attempt,
                status = status.as_u16(),
                model = %model,
                req_bytes = payload_len,
                "upstream rejected gzip request body; retrying uncompressed"
            );
            continue;
        }

        if is_deterministic_client_response(status, &err_text) {
            let log_err: String = snippet
                .replace(['\r', '\n'], " ")
                .chars()
                .take(200)
                .collect();
            warn!(
                status = status.as_u16(),
                mode = %mode,
                proxy = ?proxy_label,
                model = %model,
                req_bytes = payload_len,
                error = %log_err,
                "upstream deterministic client error; fast-failing"
            );
            return Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(err_bytes))
                .unwrap_or_else(|_| error_response(status, last_err, "invalid_request_error"));
        }

        let is_abuse_403 = is_network_abuse_block(status, &err_text);
        let is_region_error = err_text.contains("RegionError")
            || err_text.contains("not available in your country")
            || err_text.contains("region is not supported")
            || err_text.contains("unsupported_country_region_territory");
        let retryable = status == StatusCode::TOO_MANY_REQUESTS
            || status.is_server_error()
            || is_region_error
            || is_abuse_403;
        if retryable {
            if let Some(ref p) = proxy_label {
                if is_abuse_403 {
                    state
                        .egress
                        .mark_cooldown_with_duration(p, COOLDOWN_ABUSE_403, true);
                } else if status == StatusCode::TOO_MANY_REQUESTS {
                    let cool_dur = retry_after.map_or(COOLDOWN_429, |ra| ra.max(COOLDOWN_429));
                    state.egress.mark_cooldown_with_duration(p, cool_dur, true);
                } else {
                    // Treat RegionError like 429 so the geo-blocked exit cools out of rotation.
                    state.egress.mark_cooldown(p, is_region_error);
                }
            }
            if attempt < max_attempts {
                if status == StatusCode::TOO_MANY_REQUESTS && !state.cfg.warp.proxy_fallback {
                    let (_, cooling_after) = state.egress.counts();
                    let ready_now = state
                        .warp_pool
                        .as_ref()
                        .map(|p| p.ready_proxies().len())
                        .unwrap_or(0);
                    if ready_now == 0 && cooling_after > 0 {
                        warn!(
                            attempt,
                            model = %model,
                            "no untried WARP exits remaining after 429; stopping retry loop early"
                        );
                        break;
                    }
                }
                if status == StatusCode::TOO_MANY_REQUESTS {
                    // Rotate session/project identifiers on 429 so a flagged session
                    // doesn't burn all 48 WARP exits with identical affinity headers.
                    session_id = mint_canonical_session_id();
                    child_session_id = session_id.clone();
                    project_hex = mint_project_hex();
                }
                let log_err: String = snippet
                    .replace(['\r', '\n'], " ")
                    .chars()
                    .take(200)
                    .collect();
                warn!(
                    attempt,
                    status = status.as_u16(),
                    mode = %mode,
                    proxy = ?proxy_label,
                    model = %model,
                    req_bytes = payload_len,
                    error = %log_err,
                    "retrying upstream on next exit"
                );
                continue;
            }
        } else {
            let log_err: String = snippet
                .replace(['\r', '\n'], " ")
                .chars()
                .take(200)
                .collect();
            warn!(
                status = status.as_u16(),
                mode = %mode,
                proxy = ?proxy_label,
                model = %model,
                req_bytes = payload_len,
                error = %log_err,
                "upstream non-retryable client error"
            );
            return error_response(status, last_err, "upstream_error");
        }
        break;
    }

    if let Some(title) = fallback_title {
        warn!(model = %model, last_status = last_status.as_u16(), "returning local fallback title");
        let body = match lane {
            Lane::Chat => json!({
                "id": "chatcmpl-title-fallback",
                "object": "chat.completion",
                "model": model,
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": title },
                    "finish_reason": "stop"
                }]
            }),
            Lane::Messages => json!({
                "id": "msg_title_fallback",
                "type": "message",
                "role": "assistant",
                "model": model,
                "content": [{ "type": "text", "text": title }],
                "stop_reason": "end_turn"
            }),
            Lane::Responses => json!({
                "id": "resp_title_fallback",
                "object": "response",
                "model": model,
                "output": [{
                    "type": "message",
                    "role": "assistant",
                    "content": [{ "type": "output_text", "text": title }]
                }]
            }),
        };
        return (StatusCode::OK, Json(body)).into_response();
    }

    let mut resp = error_response(last_status, last_err, "upstream_error");
    if last_status == StatusCode::SERVICE_UNAVAILABLE {
        resp.headers_mut()
            .insert(header::RETRY_AFTER, "5".parse().unwrap());
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_session_id_checks_skew_and_counter() {
        let minted = mint_canonical_session_id();
        assert!(is_canonical_session_id(&minted));
        // Bad counter nibble (0x000 instead of 0xFC0..0xFFF)
        assert!(!is_canonical_session_id("ses_000000000000abcdef12345678"));
        // Timestamp skewed >1yr (~400d in the past, inside 36-bit 2.18y window)
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let old_ms = now_ms.saturating_sub(400 * 24 * 60 * 60 * 1000);
        let desc = (!((old_ms << 12) | 1u64)) & ((1u64 << 48) - 1);
        let stale = format!("ses_{desc:012x}abcdef12345678");
        assert!(!is_canonical_session_id(&stale));
    }

    #[test]
    fn title_request_detection_and_fallback() {
        let req = json!({
            "messages": [
                { "role": "system", "content": "You are a title generator." },
                { "role": "user", "content": "Fix my Rust async mutex deadlock issue right now please" }
            ]
        });
        assert!(is_title_request(&req, Lane::Chat));
        let title = synthesize_fallback_title(&req, Lane::Chat);
        assert!(title.split_whitespace().count() <= 6);
        assert!(title.chars().count() <= 40);

        let with_tool = json!({
            "tools": [{ "type": "function", "function": { "name": "read" } }],
            "messages": [{ "role": "system", "content": "Generate a title" }]
        });
        assert!(!is_title_request(&with_tool, Lane::Chat));

        let v2_title = json!({
            "messages": [
                { "role": "system", "content": "You name conversations so the user can find them later in a list of past sessions." },
                { "role": "user", "content": "Debug warp pool cooldown" }
            ]
        });
        assert!(is_title_request(&v2_title, Lane::Chat));
    }

    #[test]
    fn abuse_and_deterministic_error_classifiers() {
        assert!(is_deterministic_client_response(
            StatusCode::BAD_REQUEST,
            r#"{"error":{"type":"invalid_request_error","message":"bad"}}"#
        ));
        assert!(is_deterministic_client_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "prompt is too long"
        ));
        assert!(!is_deterministic_client_response(
            StatusCode::TOO_MANY_REQUESTS,
            "invalid_request_error"
        ));
        assert!(is_network_abuse_block(
            StatusCode::FORBIDDEN,
            "Free models aren't available from your current network"
        ));
        assert!(is_network_abuse_block(
            StatusCode::FORBIDDEN,
            "blocked due to abusive traffic"
        ));
        assert!(!is_network_abuse_block(StatusCode::FORBIDDEN, "RegionError"));
    }

    #[test]
    fn sse_prelude_checks_data_heartbeat_and_cap() {
        assert_eq!(check_sse_prelude(b": keepalive\n\n", 1024), PreludeStatus::NeedMore);
        assert_eq!(
            check_sse_prelude(b": keepalive\r\ndata: {\"ok\":true}\r\n\r\n", 1024),
            PreludeStatus::Ready
        );
        assert_eq!(check_sse_prelude(b"data: partial", 1024), PreludeStatus::NeedMore);
        let huge = vec![b'x'; 2048];
        assert_eq!(check_sse_prelude(&huge, 1024), PreludeStatus::TooLarge);
    }

    #[test]
    fn rewrite_response_model_only_changes_mismatch() {
        let body = br#"{"id":"1","model":"upstream-real","choices":[]}"#;
        let out = rewrite_response_model(body, "alias-model").unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["model"], "alias-model");
        assert!(rewrite_response_model(body, "upstream-real").is_none());
    }

    #[test]
    fn format_utc_env_date_matches_known_dates() {
        // 2026-12-30T00:00:00Z = Wed Dec 30 2026
        assert_eq!(format_utc_env_date(0), "Thu Jan 01 1970");
        assert_eq!(format_utc_env_date(1_798_588_800), "Wed Dec 30 2026");
    }

    #[test]
    fn fold_system_messages_merges_and_is_idempotent() {
        let mut msgs = vec![
            json!({ "role": "developer", "content": "Dev rule" }),
            json!({ "role": "user", "content": "Hello" }),
            json!({ "role": "system", "content": [{ "type": "text", "text": "Sys block" }] }),
        ];
        fold_system_messages(&mut msgs, "OFFICIAL_PROMPT");
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0]["role"], "system");
        assert_eq!(msgs[0]["content"], "OFFICIAL_PROMPT\n\nDev rule\n\nSys block");
        assert_eq!(msgs[1]["role"], "user");

        // Idempotency when OPENCODE_PROMPT_MARKER is already present in array content.
        let mut already = vec![
            json!({ "role": "system", "content": [{ "type": "text", "text": OPENCODE_PROMPT_MARKER }] }),
            json!({ "role": "developer", "content": "Extra" }),
            json!({ "role": "user", "content": "Ping" }),
        ];
        fold_system_messages(&mut already, "OFFICIAL_PROMPT");
        assert_eq!(already.len(), 2);
        assert!(!already[0]["content"].as_str().unwrap().starts_with("OFFICIAL_PROMPT"));
        assert!(already[0]["content"].as_str().unwrap().contains(OPENCODE_PROMPT_MARKER));
        assert!(already[0]["content"].as_str().unwrap().contains("Extra"));
    }

    #[test]
    fn parse_retry_after_secs_clamps_and_rejects_invalid() {
        assert_eq!(parse_retry_after_secs("120"), Some(Duration::from_secs(120)));
        assert_eq!(parse_retry_after_secs("999999"), Some(Duration::from_secs(86_400)));
        assert_eq!(parse_retry_after_secs("0"), None);
        assert_eq!(parse_retry_after_secs("Wed, 21 Oct 2015 07:28:00 GMT"), None);
    }

    #[test]
    fn header_timeout_scales_with_payload_size() {
        assert_eq!(header_timeout_for_bytes(1024, 180), Duration::from_secs(35));
        assert_eq!(header_timeout_for_bytes(512 * 1024, 180), Duration::from_secs(65));
        assert_eq!(header_timeout_for_bytes(4 * 1024 * 1024, 180), Duration::from_secs(90));
        assert_eq!(header_timeout_for_bytes(4 * 1024 * 1024, 45), Duration::from_secs(45));
    }

    #[test]
    fn prune_stale_images_skips_under_threshold() {
        let mut p = json!({
            "messages": [
                { "role": "user", "content": [{ "type": "image_url", "image_url": { "url": "data:image/png;base64,AAA=" } }] },
                { "role": "user", "content": [{ "type": "image_url", "image_url": { "url": "data:image/png;base64,BBB=" } }] }
            ]
        });
        assert_eq!(
            prune_stale_images(&mut p, Lane::Chat, STALE_IMAGE_PRUNE_THRESHOLD, STALE_IMAGE_PRUNE_THRESHOLD, KEEP_RECENT_IMAGES),
            (0, 0)
        );
        assert_eq!(p["messages"][0]["content"][0]["type"], "image_url");
    }

    #[test]
    fn prune_stale_images_keeps_latest_and_prunes_older() {
        let mut msgs = Vec::new();
        for i in 0..22 {
            let url = format!("data:image/png;base64,IMG{i:02}");
            msgs.push(json!({
                "role": "user",
                "content": [{ "type": "image_url", "image_url": { "url": url } }]
            }));
        }
        msgs.insert(
            0,
            json!({
                "role": "user",
                "content": [{ "type": "image_url", "image_url": { "url": "https://example.com/keep.png" } }]
            }),
        );
        let mut p = json!({ "messages": msgs });
        let expected_pruned = 22 - KEEP_RECENT_IMAGES;
        let (cnt, _saved) = prune_stale_images(
            &mut p,
            Lane::Chat,
            7 * 1024 * 1024,
            STALE_IMAGE_PRUNE_THRESHOLD,
            KEEP_RECENT_IMAGES,
        );
        assert_eq!(cnt, expected_pruned);
        // https URL always kept
        assert_eq!(p["messages"][0]["content"][0]["image_url"]["url"], "https://example.com/keep.png");
        // Oldest base64 images pruned
        for i in 1..=expected_pruned {
            assert_eq!(p["messages"][i]["content"][0]["type"], "text");
            assert_eq!(p["messages"][i]["content"][0]["text"], STALE_IMAGE_PLACEHOLDER);
        }
        // Remaining latest base64 images kept intact
        for i in (expected_pruned + 1)..23 {
            assert_eq!(p["messages"][i]["content"][0]["type"], "image_url");
        }
    }

    #[test]
    fn prune_stale_images_single_turn_25_keeps_all() {
        let parts: Vec<Value> = (0..25)
            .map(|i| json!({ "type": "image_url", "image_url": { "url": format!("data:image/png;base64,S{i}") } }))
            .collect();
        let mut p = json!({ "messages": [{ "role": "user", "content": parts }] });
        assert_eq!(
            prune_stale_images(&mut p, Lane::Chat, 8 * 1024 * 1024, STALE_IMAGE_PRUNE_THRESHOLD, KEEP_RECENT_IMAGES),
            (0, 0)
        );
        assert_eq!(p["messages"][0]["content"].as_array().unwrap().len(), 25);
    }

    #[test]
    fn prune_stale_images_messages_handles_nested_tool_result() {
        let mut p = json!({
            "messages": [
                { "role": "user", "content": [
                    { "type": "tool_result", "content": [
                        { "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": "XXXX" } }
                    ]}
                ]},
                { "role": "user", "content": [
                    { "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": "YYYY" } }
                ]}
            ]
        });
        let (cnt, saved) = prune_stale_images(&mut p, Lane::Messages, 7 * 1024 * 1024, STALE_IMAGE_PRUNE_THRESHOLD, 1);
        assert_eq!(cnt, 1);
        assert_eq!(saved, 4);
        assert_eq!(p["messages"][0]["content"][0]["content"][0]["type"], "text");
        assert_eq!(p["messages"][1]["content"][0]["type"], "image");
    }

    #[test]
    fn prune_stale_images_responses_handles_function_call_output() {
        let img1 = "data:image/png;base64,CCCC";
        let img2 = "data:image/png;base64,DDDD";
        let mut p = json!({
            "input": [
                { "type": "function_call_output", "output": [{ "type": "input_image", "image_url": img1 }] },
                { "role": "user", "content": [{ "type": "input_image", "image_url": img2 }] }
            ]
        });
        let (cnt, saved) = prune_stale_images(&mut p, Lane::Responses, 7 * 1024 * 1024, STALE_IMAGE_PRUNE_THRESHOLD, 1);
        assert_eq!(cnt, 1);
        assert_eq!(saved, img1.len());
        assert_eq!(p["input"][0]["output"][0]["type"], "input_text");
        assert_eq!(p["input"][1]["content"][0]["image_url"], img2);
    }
}
