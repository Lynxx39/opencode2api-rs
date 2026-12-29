use crate::warp::Registration;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rand::rngs::OsRng;
use reqwest::{Client, Method, Proxy, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};
use x25519_dalek::{PublicKey, StaticSecret};

const MAX_CACHED_PROXY_CLIENTS: usize = 64;

pub const DEFAULT_API_BASE: &str = "https://api.cloudflareclient.com/v0i1909051800";
pub const DEFAULT_PEER: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
pub const DEFAULT_RATE_LIMIT_PAUSE: Duration = Duration::from_secs(12);
pub const MAX_RATE_LIMIT_PAUSE: Duration = Duration::from_secs(300);

const FALLBACK_ENDPOINTS: &[&str] = &[
    "162.159.192.1:2408",
    "[2606:4700:d0::a29f:c001]:2408",
    "162.159.193.1:2408",
    "engage.cloudflareclient.com:2408",
];

#[derive(Debug)]
pub enum RegisterError {
    Paused { retry_after: Duration, reason: String },
    Other(String),
}

impl std::fmt::Display for RegisterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Paused { retry_after, reason } => {
                write!(f, "Cloudflare registration paused for {}s: {reason}", retry_after.as_secs())
            }
            Self::Other(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for RegisterError {}

#[derive(Default)]
struct ProxyState {
    loaded: bool,
    mtime: Option<SystemTime>,
    list: Vec<String>,
    idx: usize,
    clients: HashMap<String, Client>,
    cooling: HashMap<String, Instant>,
}

const REG_PROXY_ERR_COOLDOWN: Duration = Duration::from_secs(120);
const REG_PROXY_429_COOLDOWN: Duration = Duration::from_secs(300);

fn select_registration_proxies(
    proxies: &[String],
    start: usize,
    cooling: &HashMap<String, Instant>,
    now: Instant,
    max_attempts: usize,
) -> (Vec<String>, bool) {
    let mut picked = Vec::with_capacity(max_attempts.min(proxies.len()));
    for i in 0..proxies.len() {
        if picked.len() >= max_attempts {
            break;
        }
        let addr = &proxies[(start + i) % proxies.len()];
        if cooling.get(addr).is_some_and(|&until| until > now) {
            continue;
        }
        picked.push(addr.clone());
    }
    if !picked.is_empty() || proxies.is_empty() {
        return (picked, false);
    }
    // All proxies are cooling: fall back cleanly so workers never deadlock.
    for i in 0..max_attempts.min(proxies.len()) {
        picked.push(proxies[(start + i) % proxies.len()].clone());
    }
    (picked, true)
}

fn format_send_error(e: &reqwest::Error) -> String {
    let kind = if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else if e.is_status() {
        "status"
    } else if e.is_request() {
        "request"
    } else {
        "send"
    };
    format!("({kind}) {e}")
}

pub struct Registrar {
    base: String,
    direct_client: Client,
    proxy_file: Option<PathBuf>,
    proxy_state: Mutex<ProxyState>,
    blocked_till: Mutex<Option<Instant>>,
}

impl Registrar {
    pub fn new(proxy_file: &str) -> Result<Self, String> {
        let direct_client = Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .pool_max_idle_per_host(4)
            .build()
            .map_err(|e| format!("build direct WARP registrar client: {e}"))?;
        let trimmed = proxy_file.trim();
        let pf = if trimmed.is_empty() {
            None
        } else {
            Some(PathBuf::from(trimmed))
        };
        Ok(Self {
            base: DEFAULT_API_BASE.to_string(),
            direct_client,
            proxy_file: pf,
            proxy_state: Mutex::new(ProxyState::default()),
            blocked_till: Mutex::new(None),
        })
    }

    /// Reloads SOCKS5 proxy lines from `register_proxy_file` when its mtime changes.
    pub fn load_proxies(&self) -> Vec<String> {
        let Some(ref path) = self.proxy_file else {
            return Vec::new();
        };
        let Ok(meta) = fs::metadata(path) else {
            return Vec::new();
        };
        let mtime = meta.modified().ok();
        let mut st = self.proxy_state.lock().unwrap_or_else(|e| e.into_inner());
        if st.loaded && st.mtime == mtime {
            return st.list.clone();
        }
        let Ok(raw) = fs::read_to_string(path) else {
            return Vec::new();
        };
        let list: Vec<String> = raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| {
                let stripped = l
                    .strip_prefix("socks5://")
                    .or_else(|| l.strip_prefix("socks://"))
                    .unwrap_or(l)
                    .trim_end_matches('/');
                stripped.to_string()
            })
            .filter(|l| !l.is_empty())
            .collect();
        st.loaded = true;
        st.mtime = mtime;
        st.list = list.clone();
        if !st.list.is_empty() {
            st.idx %= st.list.len();
        } else {
            st.idx = 0;
        }
        list
    }

    fn blocked_remaining(&self) -> Option<Duration> {
        let guard = self.blocked_till.lock().unwrap_or_else(|e| e.into_inner());
        let until = (*guard)?;
        until.checked_duration_since(Instant::now())
    }

    fn pause(&self, wait: Duration) {
        if wait.is_zero() {
            return;
        }
        let mut guard = self.blocked_till.lock().unwrap_or_else(|e| e.into_inner());
        let candidate = Instant::now() + wait;
        match *guard {
            Some(existing) if existing >= candidate => {}
            _ => *guard = Some(candidate),
        }
    }

    pub async fn register(&self) -> Result<Registration, RegisterError> {
        let proxies = self.load_proxies();
        if proxies.is_empty() {
            if let Some(wait) = self.blocked_remaining() {
                return Err(RegisterError::Paused {
                    retry_after: wait,
                    reason: "Cloudflare rate limit".to_string(),
                });
            }
            return self.register_once(&self.direct_client, false).await;
        }

        let (selected, cleared_all) = {
            let mut st = self.proxy_state.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            st.cooling.retain(|_, until| *until > now);
            let s = st.idx % proxies.len();
            st.idx = (st.idx + 16) % proxies.len();
            let (picked, all_cooling) =
                select_registration_proxies(&proxies, s, &st.cooling, now, 16.min(proxies.len()));
            if all_cooling {
                st.cooling.clear();
            }
            (picked, all_cooling)
        };
        if cleared_all {
            tracing::warn!(count = proxies.len(), "all registration proxies cooling; resetting cooldown map");
        }
        let mut last_err: Option<RegisterError> = None;
        let mut saw_429 = false;

        for proxy_addr in &selected {
            let client = match self.proxy_client(proxy_addr) {
                Ok(c) => c,
                Err(e) => {
                    last_err = Some(RegisterError::Other(e));
                    continue;
                }
            };
            match self.register_once(&client, true).await {
                Ok(reg) => return Ok(reg),
                Err(err) => {
                    let is_429 = err.to_string().contains("429");
                    if is_429 {
                        saw_429 = true;
                    }
                    let mut st = self.proxy_state.lock().unwrap_or_else(|e| e.into_inner());
                    let dur = if is_429 {
                        REG_PROXY_429_COOLDOWN
                    } else {
                        REG_PROXY_ERR_COOLDOWN
                    };
                    st.cooling.insert(proxy_addr.clone(), Instant::now() + dur);
                    last_err = Some(err);
                }
            }
        }

        if saw_429 {
            return Err(RegisterError::Paused {
                retry_after: Duration::from_secs(3),
                reason: "Cloudflare rate limit via registration proxies".to_string(),
            });
        }
        Err(last_err.unwrap_or_else(|| RegisterError::Other("Cloudflare API request failed".to_string())))
    }

    fn proxy_client(&self, proxy_addr: &str) -> Result<Client, String> {
        if !is_safe_proxy_addr(proxy_addr) {
            return Err(format!("rejected malformed proxy address: {proxy_addr:?}"));
        }
        {
            let st = self.proxy_state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = st.clients.get(proxy_addr) {
                return Ok(c.clone());
            }
        }
        let proxy_url = format!("socks5h://{proxy_addr}");
        let proxy = Proxy::all(&proxy_url)
            .map_err(|e| format!("invalid proxy {proxy_addr}: {e}"))?;
        let client = Client::builder()
            .proxy(proxy)
            .timeout(Duration::from_secs(12))
            .connect_timeout(Duration::from_secs(5))
            .pool_max_idle_per_host(1)
            .pool_idle_timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("build proxy client: {e}"))?;
        let mut st = self.proxy_state.lock().unwrap_or_else(|e| e.into_inner());
        if st.clients.len() >= MAX_CACHED_PROXY_CLIENTS {
            st.clients.clear();
        }
        st.clients.insert(proxy_addr.to_string(), client.clone());
        Ok(client)
    }

    async fn register_once(&self, client: &Client, rotate: bool) -> Result<Registration, RegisterError> {
        let (private_key, public_key) = wireguard_keypair();
        let req_body = CreateDeviceRequest {
            key: &public_key,
            install_id: "",
            fcm_token: "",
            tos: "2021-09-14T17:00:00.000+00:00",
            model: "PC",
            serial_number: "",
            locale: "en_US",
        };
        let created: DeviceEnvelope = self
            .do_json(client, rotate, Method::POST, "/reg", Some(&req_body), None)
            .await?;
        let id = created.result.id;
        let token = created.result.token;
        if id.is_empty() || token.is_empty() {
            return Err(RegisterError::Other(
                "create WARP device: response omitted id or token".to_string(),
            ));
        }

        let patch_body = PatchDeviceRequest { warp_enabled: true };
        let _: DeviceEnvelope = self
            .do_json(
                client,
                rotate,
                Method::PATCH,
                &format!("/reg/{id}"),
                Some(&patch_body),
                Some(&token),
            )
            .await?;

        let current: DeviceEnvelope = self
            .do_json(client, rotate, Method::GET, &format!("/reg/{id}"), None::<&()>, Some(&token))
            .await?;
        if !current.result.warp_enabled {
            return Err(RegisterError::Other(
                "read WARP device: WARP is not enabled".to_string(),
            ));
        }

        let addr_v4 = current.result.config.interface.addresses.v4;
        let addr_v6 = current.result.config.interface.addresses.v6;
        if addr_v4.is_empty() && addr_v6.is_empty() {
            return Err(RegisterError::Other(
                "read WARP device: config omitted both IP addresses".to_string(),
            ));
        }

        let mut peer_public_key = String::new();
        let mut endpoints = Vec::new();
        if let Some(peer) = current.result.config.peers.first() {
            peer_public_key = peer.public_key.clone();
            let bases = [
                peer.endpoint.v4.as_str(),
                peer.endpoint.v6.as_str(),
                peer.endpoint.host.as_str(),
            ];
            let mut ports = vec![2408u16];
            for &port in &peer.endpoint.ports {
                if port > 0 && port != 2408 {
                    ports.push(port);
                }
            }
            for port in ports {
                for base in bases {
                    let ep = replace_endpoint_port(base, port);
                    if !ep.is_empty() {
                        endpoints.push(ep);
                    }
                }
            }
            for base in bases {
                if !base.trim().is_empty() {
                    endpoints.push(base.trim().to_string());
                }
            }
        }
        for fb in FALLBACK_ENDPOINTS {
            endpoints.push((*fb).to_string());
        }
        endpoints = unique_endpoints(endpoints);
        if peer_public_key.is_empty() {
            peer_public_key = DEFAULT_PEER.to_string();
        }
        let endpoint = endpoints.first().cloned().unwrap_or_default();

        Ok(Registration {
            id,
            token,
            private_key,
            public_key,
            address_v4: addr_v4,
            address_v6: addr_v6,
            peer_public_key,
            endpoint,
            endpoints,
        })
    }

    async fn do_json<B: Serialize + ?Sized>(
        &self,
        client: &Client,
        rotate: bool,
        method: Method,
        path: &str,
        body: Option<&B>,
        token: Option<&str>,
    ) -> Result<DeviceEnvelope, RegisterError> {
        let max_attempts = if rotate { 1 } else { 4 };
        let url = format!("{}{path}", self.base.trim_end_matches('/'));
        let mut last_err = String::new();

        for attempt in 0..max_attempts {
            if attempt > 0 {
                let wait = Duration::from_secs(1 << attempt);
                tokio::time::sleep(wait).await;
            }
            if !rotate {
                if let Some(wait) = self.blocked_remaining() {
                    return Err(RegisterError::Paused {
                        retry_after: wait,
                        reason: "Cloudflare rate limit".to_string(),
                    });
                }
            }
            let mut req = client
                .request(method.clone(), &url)
                .header("Content-Type", "application/json")
                .header("CF-Client-Version", "a-6.10-2158")
                .header("User-Agent", "okhttp/3.12.1");
            if let Some(tok) = token {
                req = req.header("Authorization", format!("Bearer {tok}"));
            }
            if let Some(b) = body {
                req = req.json(b);
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = format_send_error(&e);
                    continue;
                }
            };
            let status = resp.status();
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after);
            let bytes = match resp.bytes().await {
                Ok(b) => b,
                Err(e) => {
                    last_err = e.to_string();
                    continue;
                }
            };
            if !status.is_success() {
                if status == StatusCode::TOO_MANY_REQUESTS {
                    if rotate {
                        return Err(RegisterError::Other(
                            "Cloudflare API HTTP 429 via registration proxy".to_string(),
                        ));
                    }
                    let pause = retry_after
                        .unwrap_or(DEFAULT_RATE_LIMIT_PAUSE)
                        .min(MAX_RATE_LIMIT_PAUSE);
                    self.pause(pause);
                    return Err(RegisterError::Paused {
                        retry_after: pause,
                        reason: "Cloudflare rate limit".to_string(),
                    });
                }
                last_err = format!("Cloudflare API HTTP {}", status.as_u16());
                if status.is_client_error() {
                    return Err(RegisterError::Other(last_err));
                }
                continue;
            }
            return serde_json::from_slice(&bytes)
                .map_err(|e| RegisterError::Other(format!("decode Cloudflare API response: {e}")));
        }

        if last_err.is_empty() {
            last_err = "Cloudflare API request failed".to_string();
        }
        Err(RegisterError::Other(last_err))
    }
}

fn is_safe_proxy_addr(addr: &str) -> bool {
    if addr.is_empty() || addr.len() > 260 {
        return false;
    }
    if addr
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '@' | '/' | '?' | '#'))
    {
        return false;
    }
    addr.parse::<std::net::SocketAddr>()
        .is_ok_and(|sa| sa.port() > 0)
        || addr.rsplit_once(':').is_some_and(|(host, port)| {
            !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p > 0)
        })
}

pub fn wireguard_keypair() -> (String, String) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    (BASE64.encode(secret.to_bytes()), BASE64.encode(public.to_bytes()))
}

fn parse_retry_after(value: &str) -> Option<Duration> {
    let secs: u64 = value.trim().parse().ok()?;
    (secs > 0).then(|| Duration::from_secs(secs))
}

fn replace_endpoint_port(endpoint: &str, port: u16) -> String {
    let ep = endpoint.trim();
    if ep.is_empty() {
        return String::new();
    }
    if let Ok(sock) = ep.parse::<std::net::SocketAddr>() {
        return std::net::SocketAddr::new(sock.ip(), port).to_string();
    }
    if let Ok(ip) = ep.parse::<std::net::IpAddr>() {
        return std::net::SocketAddr::new(ip, port).to_string();
    }
    let host = ep.split(':').next().unwrap_or(ep);
    format!("{host}:{port}")
}

fn unique_endpoints(endpoints: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(endpoints.len());
    for ep in endpoints {
        let t = ep.trim().to_string();
        if !t.is_empty() && seen.insert(t.clone()) {
            out.push(t);
        }
    }
    out
}

#[derive(Serialize)]
struct CreateDeviceRequest<'a> {
    key: &'a str,
    install_id: &'a str,
    fcm_token: &'a str,
    tos: &'a str,
    model: &'a str,
    serial_number: &'a str,
    locale: &'a str,
}

#[derive(Serialize)]
struct PatchDeviceRequest {
    warp_enabled: bool,
}

#[derive(Deserialize, Default)]
struct DeviceEnvelope {
    #[serde(default)]
    result: DeviceResult,
}

#[derive(Deserialize, Default)]
struct DeviceResult {
    #[serde(default)]
    id: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    warp_enabled: bool,
    #[serde(default)]
    config: DeviceConfig,
}

#[derive(Deserialize, Default)]
struct DeviceConfig {
    #[serde(default)]
    interface: DeviceInterface,
    #[serde(default)]
    peers: Vec<DevicePeer>,
}

#[derive(Deserialize, Default)]
struct DeviceInterface {
    #[serde(default)]
    addresses: DeviceAddresses,
}

#[derive(Deserialize, Default)]
struct DeviceAddresses {
    #[serde(default)]
    v4: String,
    #[serde(default)]
    v6: String,
}

#[derive(Deserialize, Default)]
struct DevicePeer {
    #[serde(default)]
    public_key: String,
    #[serde(default)]
    endpoint: DeviceEndpoint,
}

#[derive(Deserialize, Default)]
struct DeviceEndpoint {
    #[serde(default)]
    v4: String,
    #[serde(default)]
    v6: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    ports: Vec<u16>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_x25519_keypair() {
        let (priv_b64, pub_b64) = wireguard_keypair();
        assert_eq!(BASE64.decode(priv_b64).unwrap().len(), 32);
        assert_eq!(BASE64.decode(pub_b64).unwrap().len(), 32);
    }

    #[test]
    fn endpoint_port_replacement_handles_v4_v6_host() {
        assert_eq!(replace_endpoint_port("162.159.192.1:0", 2408), "162.159.192.1:2408");
        assert_eq!(
            replace_endpoint_port("2606:4700:d0::a29f:c001", 2408),
            "[2606:4700:d0::a29f:c001]:2408"
        );
        assert_eq!(
            replace_endpoint_port("engage.cloudflareclient.com:500", 2408),
            "engage.cloudflareclient.com:2408"
        );
    }

    #[test]
    fn validates_proxy_addr_against_url_injection() {
        assert!(is_safe_proxy_addr("127.0.0.1:10811"));
        assert!(is_safe_proxy_addr("[::1]:10811"));
        assert!(is_safe_proxy_addr("proxy.local:1080"));
        assert!(!is_safe_proxy_addr("user:pass@127.0.0.1:10811"));
        assert!(!is_safe_proxy_addr("127.0.0.1:10811/path"));
        assert!(!is_safe_proxy_addr("127.0.0.1:0"));
        assert!(!is_safe_proxy_addr("127.0.0.1"));
    }

    #[test]
    fn cooling_skips_dead_proxies_and_resets_when_all_cooling() {
        let proxies = vec![
            "127.0.0.1:1081".to_string(),
            "127.0.0.1:1082".to_string(),
            "127.0.0.1:1083".to_string(),
        ];
        let now = Instant::now();
        let mut cooling = HashMap::new();
        cooling.insert("127.0.0.1:1081".to_string(), now + Duration::from_secs(60));
        let (picked, all_cooling) = select_registration_proxies(&proxies, 0, &cooling, now, 3);
        assert!(!all_cooling);
        assert_eq!(picked, vec!["127.0.0.1:1082", "127.0.0.1:1083"]);

        cooling.insert("127.0.0.1:1082".to_string(), now + Duration::from_secs(60));
        cooling.insert("127.0.0.1:1083".to_string(), now + Duration::from_secs(60));
        let (picked_all, all_cooling2) = select_registration_proxies(&proxies, 0, &cooling, now, 2);
        assert!(all_cooling2);
        assert_eq!(picked_all, vec!["127.0.0.1:1081", "127.0.0.1:1082"]);
    }
}
